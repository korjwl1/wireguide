package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrClientClosed is the sentinel returned (possibly wrapped) when a
// caller's RPC was aborted because the client was Close()d — either
// explicitly, or because the helper went away (ForceShutdown, crash,
// helper-recovery swap).
//
// Use errors.Is(err, ErrClientClosed) to detect this case. Wrap with
// fmt.Errorf("…: %w", ErrClientClosed) when adding context so the
// sentinel still surfaces through errors.Is.
var ErrClientClosed = errors.New("client closed")

// EventHandler is called when an event notification is received.
type EventHandler func(method string, params json.RawMessage)

// DefaultCallTimeout is the default timeout for RPC calls when no context is provided.
const DefaultCallTimeout = 10 * time.Second

// Client is an IPC client with a control connection and optional event stream.
type Client struct {
	addr        string
	controlGate chan struct{}
	controlConn net.Conn

	nextID uint64

	// Event stream setup and reads have separate lifetimes from control RPCs.
	subscribeGate chan struct{}
	eventMu       sync.Mutex
	events        *eventSubscription

	// Pending requests waiting for responses
	pendingMu sync.Mutex
	pending   map[uint64]chan *Response

	// transient marks every request this client sends with
	// Request.Transient, keeping the helper from treating it as a control
	// connection. Set by NewTransientClient; see Request.Transient.
	transient bool
	handshake PingResponse

	// Lifecycle
	closeOnce sync.Once
	closed    chan struct{}
}

// NewClient creates a client connected to addr. It performs an initial Ping
// to verify the helper is responsive and that the protocol version matches.
//
// The resulting client counts as a control connection: while it is attached
// the helper's shutdown grace window stays cancelled. Use it for the GUI —
// the process whose presence means "the user wants WireGuide running".
func NewClient(addr string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return NewClientContext(ctx, addr)
}

// NewTransientClient is NewClient for short-lived callers — the `wireguide
// ctl` CLI. Its requests carry Request.Transient, so the helper does not
// treat the connection as a control connection and the client's exit does
// not re-arm the shutdown grace window. See Request.Transient.
func NewTransientClient(addr string) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return newClient(ctx, addr, true)
}

// NewTransientClientContext is NewTransientClient with the caller's context
// bounding the dial and initial Ping (the CLI needs longer than 5s on macOS,
// where the dial itself may start the helper).
func NewTransientClientContext(ctx context.Context, addr string) (*Client, error) {
	return newClient(ctx, addr, true)
}

// NewClientContext bounds both connection and the initial RPC handshake.
func NewClientContext(ctx context.Context, addr string) (*Client, error) {
	return newClient(ctx, addr, false)
}

// ProbeHelper verifies actual RPC health without taking a GUI control lease.
func ProbeHelper(ctx context.Context, addr string) (PingResponse, error) {
	c, err := newClient(ctx, addr, true)
	if err != nil {
		return PingResponse{}, err
	}
	defer c.Close()
	return c.Handshake(), nil
}

func newClient(ctx context.Context, addr string, transient bool) (*Client, error) {
	conn, err := DialContext(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}

	c := &Client{
		addr:          addr,
		controlGate:   make(chan struct{}, 1),
		subscribeGate: make(chan struct{}, 1),
		controlConn:   conn,
		pending:       make(map[uint64]chan *Response),
		closed:        make(chan struct{}),
		// Must be set before the initial Ping below: that Ping is the very
		// request the server inspects to decide whether this connection is
		// a control connection.
		transient: transient,
	}

	go c.readLoop()

	// Verify the helper is alive and speaks the same protocol version.
	var ping PingResponse
	if err := c.CallWithContext(ctx, MethodPing, nil, &ping); err != nil {
		c.Close()
		return nil, fmt.Errorf("initial ping failed: %w", err)
	}
	// Major-version mismatch is fatal; minor-version difference is OK
	// (newer side ignores fields it doesn't recognize). Parse the dotted
	// version cheaply rather than pulling in a semver dependency.
	if !MajorVersionMatches(ping.Version, ProtocolVersion) {
		c.Close()
		return nil, fmt.Errorf("protocol major-version mismatch: helper=%q client=%q", ping.Version, ProtocolVersion)
	}

	c.handshake = ping
	return c, nil
}

// Handshake returns the verified initial Ping without another round trip.
func (c *Client) Handshake() PingResponse {
	out := c.handshake
	out.WantedTunnels = append([]string(nil), out.WantedTunnels...)
	return out
}

func (c *Client) Address() string { return c.addr }

// Close terminates all connections. Safe to call multiple times.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		// Log caller so we can tell WHY a client was closed — shutdown,
		// health-monitor swap, or something unexpected. Transient clients
		// (ProbeHelper, every health tick) close routinely, so they log
		// at Debug and do not flood the GUI log view.
		level := slog.LevelInfo
		if c.transient {
			level = slog.LevelDebug
		}
		slog.Log(context.Background(), level, "ipc client: Close() called", "addr", c.addr)
		close(c.closed)
		if c.controlConn != nil {
			c.controlConn.Close()
		}
		c.eventMu.Lock()
		sub := c.events
		c.events = nil
		c.eventMu.Unlock()
		if sub != nil {
			sub.conn.Close()
		}
	})
	return nil
}

// IsClosed reports whether the client has been closed.
func (c *Client) IsClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// Call makes an RPC call with the default timeout.
func (c *Client) Call(method string, params interface{}, result interface{}) error {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultCallTimeout)
	defer cancel()
	return c.CallWithContext(ctx, method, params, result)
}

// CallWithContext makes an RPC call with explicit context for cancellation/timeout.
func (c *Client) CallWithContext(ctx context.Context, method string, params interface{}, result interface{}) error {
	if c.IsClosed() {
		return ErrClientClosed
	}

	id := atomic.AddUint64(&c.nextID, 1)
	req, err := NewRequest(id, method, params)
	if err != nil {
		return err
	}
	req.Transient = c.transient

	respCh := make(chan *Response, 1)
	c.pendingMu.Lock()
	c.pending[id] = respCh
	c.pendingMu.Unlock()

	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
	}()

	err = c.writeRequest(ctx, req)
	if err != nil {
		return fmt.Errorf("write request: %w", err)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return ErrClientClosed
	case resp, ok := <-respCh:
		if !ok {
			return ErrClientClosed
		}
		if resp.Error != nil {
			return resp.Error
		}
		if result != nil && len(resp.Result) > 0 {
			return json.Unmarshal(resp.Result, result)
		}
		return nil
	}
}

// writeRequest bounds both the serialization wait and socket write by ctx.
// A peer that has stopped reading must not trap recovery, Quit or another
// request behind a mutex after their advertised deadlines have expired.
func (c *Client) writeRequest(ctx context.Context, req *Request) error {
	select {
	case c.controlGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return ErrClientClosed
	}
	defer func() { <-c.controlGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, hasDeadline := ctx.Deadline()
	if err := c.controlConn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	woken := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.controlConn.SetWriteDeadline(time.Now())
		close(woken)
	})
	err := WriteFrame(c.controlConn, req)
	if !stop() {
		<-woken
	}
	resetErr := c.controlConn.SetWriteDeadline(time.Time{})
	if err != nil || resetErr != nil {
		// An interrupted frame may have been only partly written. Reusing
		// this byte stream would corrupt framing for the next request.
		_ = c.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if hasDeadline && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
		return errors.Join(err, resetErr)
	}
	return nil
}

func (c *Client) readLoop() {
	var exitErr error
	defer func() {
		slog.Debug("ipc client: readLoop exiting", "addr", c.addr, "error", exitErr)
		c.pendingMu.Lock()
		for _, ch := range c.pending {
			close(ch)
		}
		c.pending = make(map[uint64]chan *Response) // reset, don't set to nil
		c.pendingMu.Unlock()

		// M19: Signal client closure when readLoop exits due to an error.
		// Without this, callers waiting on c.closed would hang indefinitely
		// if the connection drops unexpectedly.
		c.Close()
	}()

	for {
		var resp Response
		if err := ReadFrame(c.controlConn, &resp); err != nil {
			exitErr = err
			return
		}

		c.pendingMu.Lock()
		ch, ok := c.pending[resp.ID]
		c.pendingMu.Unlock()
		if ok {
			respCopy := resp
			select {
			case ch <- &respCopy:
			default:
				// Receiver gave up (timeout); drop
			}
		}
	}
}

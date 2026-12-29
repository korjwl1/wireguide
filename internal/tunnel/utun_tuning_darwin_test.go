//go:build darwin

package tunnel

import (
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// scriptedTUN is a tun.Device whose Write follows a script. Each step
// accepts up to n packets and then returns err; the last step repeats.
type scriptedTUN struct {
	mu      sync.Mutex
	steps   []writeStep
	calls   int
	written [][]byte // packets accepted, in order
	file    *os.File
	closed  int
	onWrite func(call int)
}

type writeStep struct {
	n   int
	err error
}

func (s *scriptedTUN) Write(bufs [][]byte, offset int) (int, error) {
	s.mu.Lock()
	step := s.steps[min(s.calls, len(s.steps)-1)]
	s.calls++
	call := s.calls
	n := min(step.n, len(bufs))
	for _, b := range bufs[:n] {
		s.written = append(s.written, b[offset:])
	}
	cb := s.onWrite
	s.mu.Unlock()
	if cb != nil {
		cb(call)
	}
	if step.err == nil && n < len(bufs) {
		panic("script step accepts fewer packets than given without an error")
	}
	return n, step.err
}

func (s *scriptedTUN) File() *os.File                         { return s.file }
func (s *scriptedTUN) Read([][]byte, []int, int) (int, error) { return 0, io.EOF }
func (s *scriptedTUN) MTU() (int, error)                      { return 1420, nil }
func (s *scriptedTUN) Name() (string, error)                  { return "utun99", nil }
func (s *scriptedTUN) Events() <-chan tun.Event               { return nil }
func (s *scriptedTUN) BatchSize() int                         { return 1 }
func (s *scriptedTUN) Close() error                           { s.mu.Lock(); s.closed++; s.mu.Unlock(); return nil }
func (s *scriptedTUN) callCount() int                         { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }
func (s *scriptedTUN) accepted() [][]byte                     { s.mu.Lock(); defer s.mu.Unlock(); return s.written }
func (s *scriptedTUN) setOnWrite(f func(int))                 { s.mu.Lock(); s.onWrite = f; s.mu.Unlock() }
func (s *scriptedTUN) closeCount() int                        { s.mu.Lock(); defer s.mu.Unlock(); return s.closed }

var _ tun.Device = (*scriptedTUN)(nil)

// enobufsErr is what os.File.Write returns for ENOBUFS on the utun fd.
var enobufsErr = &os.PathError{Op: "write", Path: "", Err: unix.ENOBUFS}

const testOffset = 16

func packets(n int) [][]byte {
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, testOffset+1)
		bufs[i][testOffset] = byte(i)
	}
	return bufs
}

func acceptedIDs(s *scriptedTUN) []byte {
	var ids []byte
	for _, p := range s.accepted() {
		ids = append(ids, p[0])
	}
	return ids
}

func TestENOBUFSRetryTUNSuccessDoesNotRetry(t *testing.T) {
	inner := &scriptedTUN{steps: []writeStep{{n: 1 << 30}}}
	w := newENOBUFSRetryTUN(inner, time.Hour, 5)
	n, err := w.Write(packets(3), testOffset)
	if n != 3 || err != nil {
		t.Fatalf("Write = %d, %v; want 3, nil", n, err)
	}
	if inner.callCount() != 1 {
		t.Fatalf("inner Write called %d times; want 1", inner.callCount())
	}
}

func TestENOBUFSRetryTUNRetriesRemainingPackets(t *testing.T) {
	// 1 packet in, ENOBUFS; then 0 in, ENOBUFS; then the rest.
	inner := &scriptedTUN{steps: []writeStep{
		{n: 1, err: enobufsErr},
		{n: 0, err: enobufsErr},
		{n: 1 << 30},
	}}
	w := newENOBUFSRetryTUN(inner, time.Microsecond, 5)
	n, err := w.Write(packets(4), testOffset)
	if n != 4 || err != nil {
		t.Fatalf("Write = %d, %v; want 4, nil", n, err)
	}
	if got := acceptedIDs(inner); string(got) != "\x00\x01\x02\x03" {
		t.Fatalf("accepted packets %v; want each packet once, in order", got)
	}
	if inner.callCount() != 3 {
		t.Fatalf("inner Write called %d times; want 3", inner.callCount())
	}
}

func TestENOBUFSRetryTUNGivesUpAfterBudget(t *testing.T) {
	inner := &scriptedTUN{steps: []writeStep{{n: 1, err: enobufsErr}, {n: 0, err: enobufsErr}}}
	w := newENOBUFSRetryTUN(inner, time.Microsecond, 3)
	n, err := w.Write(packets(3), testOffset)
	if n != 1 {
		t.Fatalf("Write returned %d; want 1 (packets written before the persistent ENOBUFS)", n)
	}
	if !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("Write error %v; want ENOBUFS", err)
	}
	if inner.callCount() != 4 {
		t.Fatalf("inner Write called %d times; want 1 + 3 retries", inner.callCount())
	}
}

func TestENOBUFSRetryTUNOtherErrorsPassThrough(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"EAFNOSUPPORT", unix.EAFNOSUPPORT},
		{"closed", os.ErrClosed},
		{"short buffer", io.ErrShortBuffer},
		{"EIO", &os.PathError{Op: "write", Err: unix.EIO}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inner := &scriptedTUN{steps: []writeStep{{n: 2, err: tc.err}}}
			w := newENOBUFSRetryTUN(inner, time.Hour, 5)
			n, err := w.Write(packets(5), testOffset)
			if n != 2 || err != tc.err {
				t.Fatalf("Write = %d, %v; want 2, %v unchanged", n, err, tc.err)
			}
			if inner.callCount() != 1 {
				t.Fatalf("inner Write called %d times; want 1", inner.callCount())
			}
		})
	}
}

func TestENOBUFSRetryTUNCloseStopsRetry(t *testing.T) {
	inner := &scriptedTUN{steps: []writeStep{{n: 0, err: enobufsErr}}}
	// A delay and budget that would block for hours if Close were ignored.
	w := newENOBUFSRetryTUN(inner, time.Hour, 1000)
	firstWrite := make(chan struct{})
	var once sync.Once
	inner.setOnWrite(func(int) { once.Do(func() { close(firstWrite) }) })

	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := w.Write(packets(2), testOffset)
		done <- result{n, err}
	}()
	<-firstWrite
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case r := <-done:
		if r.n != 0 || !errors.Is(r.err, unix.ENOBUFS) {
			t.Fatalf("Write = %d, %v; want 0, ENOBUFS", r.n, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write still retrying after Close")
	}
	if inner.callCount() != 1 {
		t.Fatalf("inner Write called %d times; want 1", inner.callCount())
	}
	// Close is forwarded each time; NativeTun.Close is itself idempotent.
	if err := w.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if inner.closeCount() != 2 {
		t.Fatalf("inner Close called %d times; want 2", inner.closeCount())
	}
}

func TestENOBUFSRetryTUNWriteAfterCloseDoesNotSleep(t *testing.T) {
	inner := &scriptedTUN{steps: []writeStep{{n: 0, err: enobufsErr}}}
	w := newENOBUFSRetryTUN(inner, time.Hour, 1000)
	_ = w.Close()
	n, err := w.Write(packets(1), testOffset)
	if n != 0 || !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("Write = %d, %v; want 0, ENOBUFS", n, err)
	}
}

func TestENOBUFSRetryTUNForwardsOtherMethods(t *testing.T) {
	inner := &scriptedTUN{steps: []writeStep{{n: 1 << 30}}}
	var dev tun.Device = wrapPlatformTUN(inner, "utun99")
	if name, _ := dev.Name(); name != "utun99" {
		t.Fatalf("Name = %q", name)
	}
	if mtu, _ := dev.MTU(); mtu != 1420 {
		t.Fatalf("MTU = %d", mtu)
	}
	if dev.BatchSize() != 1 {
		t.Fatalf("BatchSize = %d", dev.BatchSize())
	}
	if dev.File() != nil || dev.Events() != nil {
		t.Fatal("File/Events not forwarded")
	}
}

func TestRaiseSocketBufferOnUDPSocket(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no UDP socket: %v", err)
	}
	defer c.Close()
	f, err := c.File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())

	// A request far above kern.ipc.maxsockbuf must not fail outright.
	if err := raiseSocketBuffer(fd, unix.SO_RCVBUF, 1<<30); err != nil {
		t.Fatalf("raiseSocketBuffer: %v", err)
	}
	got, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	if got < utunSocketBufferFloor {
		t.Fatalf("SO_RCVBUF = %d; want at least %d", got, utunSocketBufferFloor)
	}

	// A buffer already above the target is left alone.
	if err := raiseSocketBuffer(fd, unix.SO_RCVBUF, got/2); err != nil {
		t.Fatalf("raiseSocketBuffer: %v", err)
	}
	if again, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF); again != got {
		t.Fatalf("SO_RCVBUF changed from %d to %d", got, again)
	}

	// The tun.Device path works on any socket file and does not panic.
	tuneUtunSocketBuffers(&scriptedTUN{file: f}, "utun99")
	tuneUtunSocketBuffers(&scriptedTUN{}, "utun99")
}

func TestGrowSocketBufferOnlyAttemptsIncreases(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name                   string
		current, target, limit int
		reject, wantErr        error
		want                   []int
	}{
		{"already large", 9 * mib, 8 * mib, 8 * mib, unix.ENOBUFS, nil, nil},
		{"equal", 8 * mib, 8 * mib, 8 * mib, unix.ENOBUFS, nil, nil},
		{"fallback below current", 8 * mib, 12 * mib, 8 * mib, unix.ENOBUFS, unix.ENOBUFS, []int{12 * mib}},
		{"fallback equals current", 4 * mib, 8 * mib, 4 * mib, unix.ENOBUFS, unix.ENOBUFS, []int{8 * mib}},
		{"fallback increases", 3 * mib, 8 * mib, 4 * mib, unix.ENOBUFS, nil, []int{8 * mib, 4 * mib}},
		{"minimum", 0, mib, 0, unix.ENOBUFS, unix.ENOBUFS, []int{mib, mib / 2, mib / 4}},
		{"other error", 0, 8 * mib, 4 * mib, unix.EBADF, unix.EBADF, []int{8 * mib}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts []int
			err := growSocketBuffer(tc.current, tc.target, func(size int) error {
				attempts = append(attempts, size)
				if size > tc.limit {
					return tc.reject
				}
				return nil
			})
			if !errors.Is(err, tc.wantErr) || !slices.Equal(attempts, tc.want) {
				t.Fatalf("tried %v, error %v, want %v and %v", attempts, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestRaiseSocketBufferReadFailure(t *testing.T) {
	if err := raiseSocketBuffer(-1, unix.SO_RCVBUF, utunSocketBufferTarget); !errors.Is(err, unix.EBADF) {
		t.Fatalf("expected invalid descriptor, got %v", err)
	}
}

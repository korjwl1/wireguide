//go:build darwin

package tunnel

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// utunSocketBufferTarget is the SO_SNDBUF/SO_RCVBUF size requested for the
// utun control socket. 8 MiB equals the default kern.ipc.maxsockbuf on
// macOS; a request above that limit fails with ENOBUFS, so
// tuneUtunSocketBuffers halves the request until the kernel accepts it.
const utunSocketBufferTarget = 8 << 20

// utunSocketBufferFloor stops the halving: below 256 KiB the request is
// unlikely to exceed the kernel's own default for the socket.
const utunSocketBufferFloor = 256 << 10

// ENOBUFS retry bounds for writes to the utun device (issue #83).
//
// wireguard-go's darwin NativeTun.Write returns ENOBUFS when the kernel
// cannot take another packet, and device.RoutineSequentialReceiver then
// drops that packet and the rest of the batch. Under sustained load the
// drops make TCP back off far below link speed.
//
// One Write call sleeps at most utunENOBUFSMaxRetries times, so it adds at
// most ~4 ms (plus timer slack) before giving up and dropping as before.
// 200 µs is long enough for the stack to drain a few dozen packets at
// 1 Gb/s and short next to TCP's minimum RTO. While one peer's receive
// goroutine waits, its inbound queue (1024 elements) holds the arriving
// packets; other peers have their own goroutines. Writes that succeed
// first time never sleep.
const (
	utunENOBUFSRetryDelay = 200 * time.Microsecond
	utunENOBUFSMaxRetries = 20
)

// wrapPlatformTUN applies macOS-specific tuning to a freshly created utun
// device. Buffer tuning is best-effort and never fails the connect.
func wrapPlatformTUN(dev tun.Device, ifaceName string) tun.Device {
	tuneUtunSocketBuffers(dev, ifaceName)
	return newENOBUFSRetryTUN(dev, utunENOBUFSRetryDelay, utunENOBUFSMaxRetries)
}

// tuneUtunSocketBuffers raises SO_SNDBUF and SO_RCVBUF on the utun control
// socket and logs the sizes the kernel reports afterwards. It never lowers
// a buffer that is already larger than the target.
func tuneUtunSocketBuffers(dev tun.Device, ifaceName string) {
	f := dev.File()
	if f == nil {
		slog.Debug("utun buffer tuning skipped: no file", "interface", ifaceName)
		return
	}
	rc, err := f.SyscallConn()
	if err != nil {
		slog.Debug("utun buffer tuning skipped", "interface", ifaceName, "error", err)
		return
	}
	attrs := []any{"interface", ifaceName, "requested", utunSocketBufferTarget}
	ctrlErr := rc.Control(func(fd uintptr) {
		for _, opt := range []struct {
			name string
			opt  int
		}{{"sndbuf", unix.SO_SNDBUF}, {"rcvbuf", unix.SO_RCVBUF}} {
			if err := raiseSocketBuffer(int(fd), opt.opt, utunSocketBufferTarget); err != nil {
				attrs = append(attrs, opt.name+"_error", err)
			}
			v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt.opt)
			if err != nil {
				attrs = append(attrs, opt.name+"_error", err)
				continue
			}
			attrs = append(attrs, opt.name, v)
		}
	})
	if ctrlErr != nil {
		attrs = append(attrs, "error", ctrlErr)
	}
	slog.Debug("utun socket buffers", attrs...)
}

// raiseSocketBuffer sets opt to target, halving the request while the
// kernel rejects it, and leaves the buffer alone when it is already at
// least target. It returns the last setsockopt error when no size was
// accepted.
func raiseSocketBuffer(fd, opt, target int) error {
	if cur, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt); err == nil && cur >= target {
		return nil
	}
	var lastErr error
	for size := target; size >= utunSocketBufferFloor; size /= 2 {
		lastErr = unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, size)
		if lastErr == nil {
			return nil
		}
	}
	return lastErr
}

// enobufsRetryTUN retries tun.Device.Write when the device reports ENOBUFS.
// Every other method is the wrapped device's own.
//
// Write keeps the tun.Device contract: it returns how many leading bufs were
// written and, if not all of them, the error that stopped it. After an
// ENOBUFS at index i the remaining bufs[i:] are written again; a packet that
// got ENOBUFS was not accepted by the kernel, so the retry cannot duplicate
// it. Retries stop when the budget is used up or Close is called.
type enobufsRetryTUN struct {
	tun.Device

	delay      time.Duration
	maxRetries int

	closeOnce sync.Once
	closed    chan struct{}
}

func newENOBUFSRetryTUN(dev tun.Device, delay time.Duration, maxRetries int) *enobufsRetryTUN {
	return &enobufsRetryTUN{
		Device:     dev,
		delay:      delay,
		maxRetries: maxRetries,
		closed:     make(chan struct{}),
	}
}

func (t *enobufsRetryTUN) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for retries := 0; ; retries++ {
		n, err := t.Device.Write(bufs[written:], offset)
		if n > 0 {
			written += min(n, len(bufs)-written)
		}
		if err == nil || !errors.Is(err, unix.ENOBUFS) || written >= len(bufs) ||
			retries >= t.maxRetries || !t.sleep() {
			return written, err
		}
	}
}

// sleep waits for the retry delay and reports false if Close was called
// first.
func (t *enobufsRetryTUN) sleep() bool {
	timer := time.NewTimer(t.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-t.closed:
		return false
	}
}

func (t *enobufsRetryTUN) Close() error {
	t.closeOnce.Do(func() { close(t.closed) })
	return t.Device.Close()
}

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
// utun control socket. The effective limit varies with the system's
// kern.ipc.maxsockbuf and available kernel resources.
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
// One Write call requests at most 20 delays of 200 µs each. The scheduled
// delays total 4 ms. Timer and scheduler latency can extend the elapsed time.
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
// socket and logs the sizes the kernel reports afterwards. A rejected
// request must not result in a smaller buffer.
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

// Only attempt a raise when we know how much space is already reserved.
func raiseSocketBuffer(fd, opt, target int) error {
	current, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt)
	if err != nil {
		return err
	}
	return growSocketBuffer(current, target, func(size int) error {
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, size)
	})
}

// On ENOBUFS, try progressively smaller increases. If none fit, leave
// the existing reservation intact and report the kernel's last error.
func growSocketBuffer(current, target int, set func(int) error) error {
	var err error
	for size := target; size >= utunSocketBufferFloor && size > current; size /= 2 {
		err = set(size)
		if !errors.Is(err, unix.ENOBUFS) {
			break
		}
	}
	return err
}

// enobufsRetryTUN retries tun.Device.Write when the device reports ENOBUFS.
// Close also ends a retry in progress; every other method is the wrapped
// device's own.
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

package tunnel

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// wgLogRepeatWindow is how long a wireguard-go Errorf line is held back
// after it was last written before an identical line is written again.
const wgLogRepeatWindow = 60 * time.Second

// wgLogKey identifies a wireguard-go Errorf line for rate limiting. The
// key is the format string, except for UAPI errors (bare "%v"), which are
// keyed on their text, and per-peer lines ("%v - ..."), which are keyed on
// the peer plus the format string.
func wgLogKey(format string, args []any) string {
	switch {
	case format == "%v":
		return fmt.Sprint(args...)
	case strings.HasPrefix(format, "%v - ") && len(args) > 0:
		if p, ok := args[0].(fmt.Stringer); ok {
			return p.String() + format
		}
	}
	return format
}

// wgLogLimiter rate-limits the Errorf lines of one userspace engine. It
// lives exactly as long as that engine, so a reconnect starts unlimited.
//
// A key's first line is written. Further lines with the same key within
// window of the last written line are held back: counted, not formatted.
// suppressed_repeats=N means N occurrences were held back since the
// previous line written for that key. The count rides on the next line
// written for that key, or is written by a flush (window after suppression
// begins, or on close) as the text of the most recent held-back
// occurrence. After close every line is written unlimited and no flush
// runs.
type wgLogLimiter struct {
	window time.Duration
	now    func() time.Time
	// report writes one line; set by newWireguardSlogLogger.
	report func(format string, args []any, suppressed int)

	mu      sync.Mutex
	entries map[string]*wgLogEntry
	timer   *time.Timer
	closed  bool
}

type wgLogEntry struct {
	written    time.Time
	suppressed int
	// format/args of the most recent held-back occurrence.
	format string
	args   []any
}

func newWGLogLimiter() *wgLogLimiter {
	return &wgLogLimiter{
		window:  wgLogRepeatWindow,
		now:     time.Now,
		report:  func(string, []any, int) {},
		entries: make(map[string]*wgLogEntry),
	}
}

// allow reports whether a line with key should be written now and, if so,
// how many earlier occurrences were held back since the last written one.
func (l *wgLogLimiter) allow(key, format string, args []any) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return true, 0
	}
	now := l.now()
	e := l.entries[key]
	if e == nil {
		l.entries[key] = &wgLogEntry{written: now}
		return true, 0
	}
	if now.Sub(e.written) >= l.window {
		n := e.suppressed
		e.written, e.suppressed, e.format, e.args = now, 0, "", nil
		return true, n
	}
	e.suppressed++
	e.format, e.args = format, args
	if l.timer == nil {
		l.timer = time.AfterFunc(l.window, l.flush)
	}
	return false, 0
}

// flush writes every held-back line. It runs from the window timer.
func (l *wgLogLimiter) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.timer = nil
	if l.closed {
		return
	}
	now := l.now()
	for key, e := range l.entries {
		if e.suppressed > 0 {
			l.report(e.format, e.args, e.suppressed)
			e.written, e.suppressed, e.format, e.args = now, 0, "", nil
		} else if now.Sub(e.written) >= l.window {
			delete(l.entries, key)
		}
	}
}

// close writes every held-back line, stops the window timer and switches
// the limiter to pass-through. No line is written by the limiter after
// close returns. Safe to call more than once.
func (l *wgLogLimiter) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	for _, e := range l.entries {
		if e.suppressed > 0 {
			l.report(e.format, e.args, e.suppressed)
		}
	}
	l.entries = nil
}

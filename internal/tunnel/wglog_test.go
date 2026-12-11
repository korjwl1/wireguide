package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

const testWGIface = "wglogtest0"

// wgLogRecord is one captured Warn record from the test interface.
type wgLogRecord struct {
	msg        string
	suppressed int64 // -1 when the attribute is absent
}

// wgLogCapture is a slog.Handler that keeps the wireguard-go records
// logged for testWGIface.
type wgLogCapture struct {
	level *slog.LevelVar
	mu    sync.Mutex
	recs  []wgLogRecord
}

func (c *wgLogCapture) Enabled(_ context.Context, l slog.Level) bool {
	return l >= c.level.Level()
}

func (c *wgLogCapture) Handle(_ context.Context, r slog.Record) error {
	var component, iface string
	rec := wgLogRecord{msg: r.Message, suppressed: -1}
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "component":
			component = a.Value.String()
		case "iface":
			iface = a.Value.String()
		case "suppressed_repeats":
			rec.suppressed = a.Value.Int64()
		}
		return true
	})
	if component != "wireguard-go" || iface != testWGIface {
		return nil
	}
	c.mu.Lock()
	c.recs = append(c.recs, rec)
	c.mu.Unlock()
	return nil
}

func (c *wgLogCapture) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *wgLogCapture) WithGroup(string) slog.Handler      { return c }

func (c *wgLogCapture) records() []wgLogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]wgLogRecord(nil), c.recs...)
}

func captureWGLog(t *testing.T) *wgLogCapture {
	t.Helper()
	c := &wgLogCapture{level: new(slog.LevelVar)}
	prev := slog.Default()
	slog.SetDefault(slog.New(c))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return c
}

// fakeClock is a settable time source for wgLogLimiter.now.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

// newTestWGEngine returns a userspace-style Engine (no device) with a
// limiter, and the wireguard-go logger bound to it.
func newTestWGEngine(window time.Duration, clock *fakeClock) (*Engine, *device.Logger) {
	logger, lim := newWireguardSlogLogger(testWGIface)
	lim.window = window
	if clock != nil {
		lim.now = clock.now
	}
	return &Engine{ifaceName: testWGIface, logLimiter: lim}, logger
}

// fakePeer prints like wireguard-go's *device.Peer.
type fakePeer string

func (p fakePeer) String() string { return "peer(" + string(p) + ")" }

const handshakeFmt = "%v - Failed to send handshake initiation: %v"

func TestWGLogRepeatsSuppressedUntilNextEmission(t *testing.T) {
	c := captureWGLog(t)
	clock := &fakeClock{t: time.Unix(1000, 0)}
	e, log := newTestWGEngine(time.Minute, clock)
	defer e.Close()

	peer := fakePeer("AAAA...BBBB")
	sendErr := errors.New("sendto: no route to host")
	for i := 0; i < 4; i++ {
		log.Errorf(handshakeFmt, peer, sendErr)
		clock.advance(5 * time.Second)
	}
	if got := c.records(); len(got) != 1 || got[0].suppressed != -1 {
		t.Fatalf("records inside window = %+v, want one line without suppressed_repeats", got)
	}

	clock.advance(time.Minute)
	log.Errorf(handshakeFmt, peer, sendErr)
	got := c.records()
	if len(got) != 2 || got[1].suppressed != 3 {
		t.Fatalf("records after window = %+v, want second line with suppressed_repeats=3", got)
	}
	want := "[wg:" + testWGIface + "] " + fmt.Sprintf(handshakeFmt, peer, sendErr)
	if got[1].msg != want {
		t.Fatalf("message = %q, want %q", got[1].msg, want)
	}
}

func TestWGLogTimerFlushesHeldBackRepeats(t *testing.T) {
	c := captureWGLog(t)
	// Real clock and timer. The window is 1s so the three calls land inside
	// it even on a slow -race runner, and the timer still fires well before
	// the 5s deadline below.
	e, log := newTestWGEngine(time.Second, nil)
	defer e.Close()

	for i := 0; i < 3; i++ {
		log.Errorf("%v", "Failed to read packet from TUN device: boom")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(c.records()) < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := c.records()
	if len(got) != 2 {
		t.Fatalf("records = %+v, want first line plus one flushed line", got)
	}
	if got[1].suppressed != 2 {
		t.Fatalf("flushed suppressed_repeats = %d, want 2", got[1].suppressed)
	}
}

func TestWGLogCloseReportsPendingCounts(t *testing.T) {
	c := captureWGLog(t)
	e, log := newTestWGEngine(time.Hour, nil)

	peer := fakePeer("AAAA...BBBB")
	for i := 0; i < 5; i++ {
		log.Errorf(handshakeFmt, peer, errors.New("send failed"))
	}
	e.Close()
	got := c.records()
	if len(got) != 2 || got[1].suppressed != 4 {
		t.Fatalf("records after Close = %+v, want a second line with suppressed_repeats=4", got)
	}
}

func TestWGLogNothingWrittenByLimiterAfterClose(t *testing.T) {
	c := captureWGLog(t)
	e, log := newTestWGEngine(20*time.Millisecond, &fakeClock{t: time.Unix(1000, 0)})

	log.Errorf("%v", "UAPI error")
	log.Errorf("%v", "UAPI error")
	e.Close()
	n := len(c.records())
	if n != 2 {
		t.Fatalf("records at Close = %d, want first line plus close flush", n)
	}
	time.Sleep(100 * time.Millisecond)
	if got := c.records(); len(got) != n {
		t.Fatalf("records grew after Close: %+v", got[n:])
	}

	// A closed limiter passes lines through unlimited.
	log.Errorf("%v", "Bind close failed")
	log.Errorf("%v", "Bind close failed")
	if got := c.records(); len(got) != n+2 {
		t.Fatalf("records after Close = %d, want %d", len(got), n+2)
	}
}

func TestWGLogReconnectWithinWindowLogsFirstFailure(t *testing.T) {
	c := captureWGLog(t)
	peer := fakePeer("AAAA...BBBB")

	old, oldLog := newTestWGEngine(time.Minute, nil)
	oldLog.Errorf(handshakeFmt, peer, errors.New("sendto 192.0.2.1:51820: no route"))
	old.Close()

	// Same interface name and peer, endpoint changed, reconnect in window.
	fresh, freshLog := newTestWGEngine(time.Minute, nil)
	defer fresh.Close()
	freshLog.Errorf(handshakeFmt, peer, errors.New("sendto 198.51.100.7:51820: no route"))

	got := c.records()
	if len(got) != 2 {
		t.Fatalf("records = %+v, want the new engine's first failure logged", got)
	}
}

func TestWGLogPeersDifferingOnlyInDigitsAreSeparate(t *testing.T) {
	c := captureWGLog(t)
	e, log := newTestWGEngine(time.Minute, nil)
	defer e.Close()

	sendErr := errors.New("send failed")
	log.Errorf(handshakeFmt, fakePeer("Ab1d...Wx2z"), sendErr)
	log.Errorf(handshakeFmt, fakePeer("Ab7d...Wx9z"), sendErr)
	log.Errorf(handshakeFmt, fakePeer("Ab1d...Wx2z"), sendErr)
	if got := c.records(); len(got) != 2 {
		t.Fatalf("records = %+v, want one line per peer", got)
	}
}

func TestWGLogDistinctUAPIErrorsStayDistinct(t *testing.T) {
	c := captureWGLog(t)
	e, log := newTestWGEngine(time.Minute, nil)
	defer e.Close()

	log.Errorf("%v", errors.New("IpcSetOperation: invalid UAPI device key: a"))
	log.Errorf("%v", errors.New("IpcSetOperation: invalid UAPI device key: b"))
	log.Errorf("%v", errors.New("IpcSetOperation: invalid UAPI device key: a"))
	if got := c.records(); len(got) != 2 {
		t.Fatalf("records = %+v, want one line per distinct UAPI error", got)
	}
}

func TestWGLogSummariesRespectLevel(t *testing.T) {
	c := captureWGLog(t)
	clock := &fakeClock{t: time.Unix(1000, 0)}
	e, log := newTestWGEngine(time.Minute, clock)

	log.Errorf("%v", "first")
	log.Errorf("%v", "first")
	log.Errorf("%v", "second")
	log.Errorf("%v", "second")
	log.Errorf("%v", "second")
	n := len(c.records())

	c.level.Set(slog.LevelError + 4)
	clock.advance(2 * time.Minute)
	log.Errorf("%v", "first") // next emission carrying a count
	e.logLimiter.flush()      // timer flush ("second")
	log.Errorf("%v", "third")
	log.Errorf("%v", "third")
	e.Close() // close flush ("third")
	if got := c.records(); len(got) != n {
		t.Fatalf("records written above the level: %+v", got[n:])
	}
}

func TestWGLogConcurrentUseAndClose(t *testing.T) {
	captureWGLog(t)
	e, log := newTestWGEngine(time.Millisecond, nil)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			peer := fakePeer(fmt.Sprintf("P%03d...Z", g%3))
			for i := 0; i < 500; i++ {
				log.Errorf(handshakeFmt, peer, errors.New("send failed"))
				log.Errorf("%v", "UAPI error")
				if i == 250 && g == 0 {
					e.Close()
				}
			}
		}(g)
	}
	wg.Wait()
	e.Close()
}

func TestWGLogFlushWaitsForEachKeysWindow(t *testing.T) {
	c := captureWGLog(t)
	t0 := time.Unix(1000, 0)
	clock := &fakeClock{t: t0}
	e, log := newTestWGEngine(time.Minute, clock)
	defer e.Close()

	log.Errorf("%v", "A") // A written at t0
	clock.advance(time.Second)
	log.Errorf("%v", "A") // A held back; its window ends at t0+60s
	clock.advance(49 * time.Second)
	log.Errorf("%v", "B") // B written at t0+50s
	clock.advance(5 * time.Second)
	log.Errorf("%v", "B") // B held back; its window ends at t0+110s

	// The timer waits for A's window, the earlier of the two.
	e.logLimiter.mu.Lock()
	timerAt := e.logLimiter.timerAt
	e.logLimiter.mu.Unlock()
	if want := t0.Add(time.Minute); !timerAt.Equal(want) {
		t.Fatalf("timer armed for %v, want %v", timerAt, want)
	}

	clock.advance(6 * time.Second) // t0+61s
	e.logLimiter.flush()
	e.logLimiter.mu.Lock()
	timerAt = e.logLimiter.timerAt
	e.logLimiter.mu.Unlock()
	if want := t0.Add(110 * time.Second); !timerAt.Equal(want) {
		t.Fatalf("timer re-armed for %v, want %v (B's window end)", timerAt, want)
	}
	got := c.records()
	if len(got) != 3 || got[2].msg != "[wg:"+testWGIface+"] A" || got[2].suppressed != 1 {
		t.Fatalf("records after A's window = %+v, want only A's summary added", got)
	}

	clock.advance(50 * time.Second) // t0+111s
	e.logLimiter.flush()
	got = c.records()
	if len(got) != 4 || got[3].msg != "[wg:"+testWGIface+"] B" || got[3].suppressed != 1 {
		t.Fatalf("records after B's window = %+v, want B's summary added", got)
	}
}

func TestWGLogTimerMovesToEarlierWindowEnd(t *testing.T) {
	captureWGLog(t)
	t0 := time.Unix(1000, 0)
	clock := &fakeClock{t: t0}
	e, log := newTestWGEngine(time.Minute, clock)
	defer e.Close()
	timerAt := func() time.Time {
		e.logLimiter.mu.Lock()
		defer e.logLimiter.mu.Unlock()
		return e.logLimiter.timerAt
	}

	log.Errorf("%v", "A") // A's window ends at t0+60s
	clock.advance(10 * time.Second)
	log.Errorf("%v", "B") // B's window ends at t0+70s
	clock.advance(time.Second)
	log.Errorf("%v", "B")
	if want := t0.Add(70 * time.Second); !timerAt().Equal(want) {
		t.Fatalf("timer armed for %v, want %v", timerAt(), want)
	}
	clock.advance(9 * time.Second)
	log.Errorf("%v", "A")
	if want := t0.Add(time.Minute); !timerAt().Equal(want) {
		t.Fatalf("timer armed for %v, want %v", timerAt(), want)
	}
}

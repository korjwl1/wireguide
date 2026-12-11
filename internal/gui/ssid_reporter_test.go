package gui

import (
	"sync"
	"testing"
	"time"
)

type ssidRecorder struct {
	mu   sync.Mutex
	sent []string
	ch   chan string
}

func newSSIDRecorder() *ssidRecorder { return &ssidRecorder{ch: make(chan string, 8)} }

func (r *ssidRecorder) report(ssid string) {
	r.mu.Lock()
	r.sent = append(r.sent, ssid)
	r.mu.Unlock()
	r.ch <- ssid
}

func (r *ssidRecorder) wait(t *testing.T) string {
	t.Helper()
	select {
	case s := <-r.ch:
		return s
	case <-time.After(2 * time.Second):
		t.Fatal("no SSID re-sent")
		return ""
	}
}

func (r *ssidRecorder) none(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case s := <-r.ch:
		t.Fatalf("unexpected SSID report %q", s)
	case <-time.After(d):
	}
}

func runResend(t *testing.T, grants chan struct{}, read func() string, rec *ssidRecorder, delays []time.Duration) func() {
	t.Helper()
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		resendSSIDOnLocationGrant(done, grants, read, rec.report, delays)
	}()
	return func() {
		close(done)
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatal("resendSSIDOnLocationGrant did not return after done")
		}
	}
}

func TestLocationGrantResendsSSID(t *testing.T) {
	grants := make(chan struct{}, 1)
	rec := newSSIDRecorder()
	stop := runResend(t, grants, func() string { return "HomeWiFi" }, rec, []time.Duration{0})
	defer stop()

	rec.none(t, 50*time.Millisecond)
	grants <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}
	grants <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("second grant: got %q", got)
	}
}

func TestLocationGrantBeforeReporterStartsIsNotLost(t *testing.T) {
	grants := make(chan struct{}, 1)
	grants <- struct{}{} // granted before the reporter runs
	rec := newSSIDRecorder()
	stop := runResend(t, grants, func() string { return "HomeWiFi" }, rec, []time.Duration{0})
	defer stop()
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}
}

func TestLocationGrantRetriesUntilNameIsReadable(t *testing.T) {
	grants := make(chan struct{}, 1)
	var mu sync.Mutex
	reads := 0
	read := func() string {
		mu.Lock()
		defer mu.Unlock()
		reads++
		if reads < 3 {
			return ""
		}
		return "HomeWiFi"
	}
	rec := newSSIDRecorder()
	stop := runResend(t, grants, read, rec, []time.Duration{0, 5 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond})
	defer stop()

	grants <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}
	rec.none(t, 50*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if reads != 3 {
		t.Fatalf("reads = %d, want 3 (stop at the first non-empty name)", reads)
	}
}

func TestLocationGrantNeverReportsEmptyName(t *testing.T) {
	grants := make(chan struct{}, 1)
	rec := newSSIDRecorder()
	stop := runResend(t, grants, func() string { return "" }, rec, []time.Duration{0, time.Millisecond})
	defer stop()
	grants <- struct{}{}
	rec.none(t, 50*time.Millisecond)
}

func TestLocationGrantResendStopsDuringRetryWait(t *testing.T) {
	grants := make(chan struct{}, 1)
	rec := newSSIDRecorder()
	stop := runResend(t, grants, func() string { return "" }, rec, []time.Duration{0, time.Hour})
	grants <- struct{}{}
	time.Sleep(20 * time.Millisecond)
	stop() // fails if it is stuck in the hour-long wait
}

// A grant that delivers the name must not hide a later disconnect: the
// event loop compares against what the helper was last sent, not against
// its own last event.
func TestLeavingWiFiAfterLocationGrantIsReported(t *testing.T) {
	rec := newSSIDRecorder()
	st := newSSIDReportState(rec.report)
	st.report("") // launch: name unreadable
	if got := rec.wait(t); got != "" {
		t.Fatalf("startup report: got %q", got)
	}

	grants := make(chan struct{}, 1)
	done := make(chan struct{})
	defer close(done)
	go resendSSIDOnLocationGrant(done, grants, func() string { return "HomeWiFi" }, st.report, []time.Duration{0})
	grants <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("grant resend: got %q", got)
	}

	events := make(chan string, 2)
	exited := make(chan bool, 1)
	go func() { exited <- forwardSSIDEvents(done, events, st) }()
	events <- "" // user leaves Wi-Fi
	if got := rec.wait(t); got != "" {
		t.Fatalf("disconnect after grant: got %q, want empty name reported", got)
	}
	events <- "" // a repeat is still deduplicated
	rec.none(t, 50*time.Millisecond)
	close(events)
	select {
	case closedByDone := <-exited:
		if closedByDone {
			t.Fatal("forwardSSIDEvents should report a closed channel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("forwardSSIDEvents did not return after its channel closed")
	}
}

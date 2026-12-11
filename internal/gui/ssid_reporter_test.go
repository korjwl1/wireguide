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

func (r *ssidRecorder) report(ssid string) bool {
	r.mu.Lock()
	r.sent = append(r.sent, ssid)
	r.mu.Unlock()
	r.ch <- ssid
	return true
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

// runningState returns a report state whose sender delivers to rec, and
// stops the sender when the test ends.
func runningState(t *testing.T, rec *ssidRecorder) *ssidReportState {
	t.Helper()
	st := newSSIDReportState()
	runSender(t, st, rec.report)
	return st
}

// runSender runs st's sender with send, and stops it when the test ends,
// failing the test if it does not stop promptly.
func runSender(t *testing.T, st *ssidReportState, send func(string) bool) {
	t.Helper()
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		st.run(done, send)
	}()
	t.Cleanup(func() {
		close(done)
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Error("run did not return after done")
		}
	})
}

func runResend(t *testing.T, signals chan struct{}, st *ssidReportState, read func() string, delays []time.Duration, helperReset bool) func() {
	t.Helper()
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		resendSSIDOnSignal(done, signals, st, read, delays, helperReset, "test resend")
	}()
	return func() {
		close(done)
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
			t.Fatal("resendSSIDOnSignal did not return after done")
		}
	}
}

func TestLocationGrantResendsSSID(t *testing.T) {
	grants := make(chan struct{}, 1)
	rec := newSSIDRecorder()
	stop := runResend(t, grants, runningState(t, rec), func() string { return "HomeWiFi" }, []time.Duration{0}, false)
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
	stop := runResend(t, grants, runningState(t, rec), func() string { return "HomeWiFi" }, []time.Duration{0}, false)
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
	stop := runResend(t, grants, runningState(t, rec), read, []time.Duration{0, 5 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond}, false)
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
	stop := runResend(t, grants, runningState(t, rec), func() string { return "" }, []time.Duration{0, time.Millisecond}, false)
	defer stop()
	grants <- struct{}{}
	rec.none(t, 50*time.Millisecond)
}

func TestLocationGrantResendStopsDuringRetryWait(t *testing.T) {
	grants := make(chan struct{}, 1)
	rec := newSSIDRecorder()
	stop := runResend(t, grants, runningState(t, rec), func() string { return "" }, []time.Duration{0, time.Hour}, false)
	grants <- struct{}{}
	time.Sleep(20 * time.Millisecond)
	stop() // fails if it is stuck in the hour-long wait
}

// A grant that delivers the name must not hide a later disconnect: the
// event loop compares against what the helper was last sent, not against
// its own last event.
func TestLeavingWiFiAfterLocationGrantIsReported(t *testing.T) {
	rec := newSSIDRecorder()
	st := runningState(t, rec)
	st.report("") // launch: name unreadable
	if got := rec.wait(t); got != "" {
		t.Fatalf("startup report: got %q", got)
	}

	grants := make(chan struct{}, 1)
	stop := runResend(t, grants, st, func() string { return "HomeWiFi" }, []time.Duration{0}, false)
	defer stop()
	grants <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("grant resend: got %q", got)
	}

	done := make(chan struct{})
	defer close(done)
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

// A "left Wi-Fi" event recorded while a resend is reading the name is
// newer than that read; the read must not overwrite it.
func TestResendDoesNotOverwriteNewerLeftWiFiEvent(t *testing.T) {
	rec := newSSIDRecorder()
	st := runningState(t, rec)
	st.report("HomeWiFi")
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}

	var once sync.Once
	read := func() string {
		once.Do(func() { st.reportIfChanged("") }) // CoreWLAN event lands mid-read
		return "HomeWiFi"                          // what the read saw before it
	}
	if st.retryRead(nil, read, []time.Duration{0}) {
		t.Fatal("a read overtaken by a newer report must not be recorded")
	}
	if got := rec.wait(t); got != "" {
		t.Fatalf("got %q, want the left-Wi-Fi event", got)
	}
	rec.none(t, 50*time.Millisecond)

	// once already fired: no event this time, so the read is current.
	if name, ok := st.reportRead(read); !ok || name != "HomeWiFi" {
		t.Fatalf("reportRead = %q, %v; want it recorded", name, ok)
	}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}
}

// After a helper restart the reporter forgets the name it sent the old
// helper: a name that reads "" at first is retried, and an event with the
// old name is sent rather than dropped as unchanged.
func TestHelperRestartResendsThroughSharedState(t *testing.T) {
	rec := newSSIDRecorder()
	st := runningState(t, rec)
	st.report("HomeWiFi")
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("got %q", got)
	}

	var mu sync.Mutex
	name := ""
	read := func() string {
		mu.Lock()
		defer mu.Unlock()
		return name
	}
	restarts := make(chan struct{}, 1)
	stop := runResend(t, restarts, st, read, []time.Duration{0, 10 * time.Millisecond, 20 * time.Millisecond}, true)
	defer stop()

	restarts <- struct{}{}
	rec.none(t, 50*time.Millisecond) // name unreadable: nothing sent

	st.reportIfChanged("HomeWiFi") // CoreWLAN event with the old name
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("event after restart: got %q, want it sent", got)
	}

	mu.Lock()
	name = "HomeWiFi"
	mu.Unlock()
	restarts <- struct{}{}
	if got := rec.wait(t); got != "HomeWiFi" {
		t.Fatalf("restart resend: got %q", got)
	}
}

// A slow helper call must not block recording, and the helper must still
// end up with the newest name.
func TestSlowSendDoesNotBlockReportsAndEndsWithLatest(t *testing.T) {
	st := newSSIDReportState()
	release := make(chan struct{})
	var mu sync.Mutex
	var sent []string
	firstSend := make(chan struct{})
	var firstOnce sync.Once
	send := func(s string) bool {
		firstOnce.Do(func() {
			close(firstSend)
			<-release
		})
		mu.Lock()
		sent = append(sent, s)
		mu.Unlock()
		return true
	}
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		st.run(done, send)
	}()
	defer func() {
		close(done)
		<-exited
	}()

	st.report("A")
	<-firstSend // the sender is stuck in the IPC call for "A"

	recorded := make(chan struct{})
	go func() {
		st.reportIfChanged("B")
		st.reportIfChanged("")
		close(recorded)
	}()
	select {
	case <-recorded:
	case <-time.After(time.Second):
		t.Fatal("recording blocked on a slow send")
	}
	close(release)

	deadline := time.After(2 * time.Second)
	for {
		mu.Lock()
		last := ""
		if len(sent) > 0 {
			last = sent[len(sent)-1]
		}
		n := len(sent)
		mu.Unlock()
		if n >= 2 && last == "" {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("sent = %q, want it to end with the newest name \"\"", sent)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// The restart signal can be handled after an event already told the new
// helper a name. Forgetting then must not make a later "left Wi-Fi" event
// look unchanged: the helper would keep the old name.
func TestLeftWiFiAfterRestartRaceIsReported(t *testing.T) {
	rec := newSSIDRecorder()
	st := runningState(t, rec)
	st.report("A")
	if got := rec.wait(t); got != "A" {
		t.Fatalf("got %q", got)
	}

	st.reportIfChanged("B") // CoreWLAN event, sent to the new helper
	if got := rec.wait(t); got != "B" {
		t.Fatalf("got %q", got)
	}
	st.forgetHelperName() // the restart signal is handled only now
	if st.retryRead(nil, func() string { return "" }, []time.Duration{0, time.Millisecond}) {
		t.Fatal("an empty read must not be recorded")
	}
	rec.none(t, 20*time.Millisecond)

	st.reportIfChanged("") // the user really leaves Wi-Fi
	if got := rec.wait(t); got != "" {
		t.Fatalf("got %q, want the left-Wi-Fi event sent", got)
	}
	st.reportIfChanged("") // a repeat is deduplicated again
	rec.none(t, 50*time.Millisecond)
}

// failingSender fails its first n sends, then delivers to ch.
type failingSender struct {
	mu       sync.Mutex
	failures int
	attempts []string
	ch       chan string
}

func newFailingSender(n int) *failingSender {
	return &failingSender{failures: n, ch: make(chan string, 16)}
}

func (f *failingSender) send(ssid string) bool {
	f.mu.Lock()
	f.attempts = append(f.attempts, ssid)
	fail := f.failures > 0
	if fail {
		f.failures--
	}
	f.mu.Unlock()
	if !fail {
		f.ch <- ssid
	}
	return !fail
}

func (f *failingSender) attemptList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.attempts...)
}

// A failed send (helper unreachable, IPC error) must not count as sent:
// the name is sent again after a backoff until the helper takes it.
func TestFailedSendIsRetried(t *testing.T) {
	st := newSSIDReportState()
	st.retryMin, st.retryMax = time.Millisecond, 4*time.Millisecond
	f := newFailingSender(3)
	runSender(t, st, f.send)

	st.report("HomeWiFi")
	select {
	case got := <-f.ch:
		if got != "HomeWiFi" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("never delivered; attempts = %q", f.attemptList())
	}
	time.Sleep(30 * time.Millisecond)
	if got := f.attemptList(); len(got) != 4 {
		t.Fatalf("attempts = %q, want 3 failures and 1 success, then no more", got)
	}
	st.reportIfChanged("HomeWiFi") // delivered, so now deduplicated
	time.Sleep(20 * time.Millisecond)
	if got := f.attemptList(); len(got) != 4 {
		t.Fatalf("attempts = %q after a duplicate report", got)
	}
}

// A name recorded during the backoff replaces the failed one: only the
// newer name is retried.
func TestFailedSendRetriesNewestName(t *testing.T) {
	st := newSSIDReportState()
	st.retryMin, st.retryMax = 20*time.Millisecond, 20*time.Millisecond
	f := newFailingSender(1)
	runSender(t, st, f.send)

	st.report("A")
	deadline := time.After(2 * time.Second)
	for len(f.attemptList()) == 0 {
		select {
		case <-deadline:
			t.Fatal("no send attempt")
		case <-time.After(time.Millisecond):
		}
	}
	st.reportIfChanged("B")
	select {
	case got := <-f.ch:
		if got != "B" {
			t.Fatalf("got %q, want B", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("B never delivered")
	}
	time.Sleep(50 * time.Millisecond)
	if got := f.attemptList(); len(got) != 2 || got[0] != "A" || got[1] != "B" {
		t.Fatalf("attempts = %q, want [A B]", got)
	}
}

// A sender waiting to retry still stops when done closes.
func TestFailedSendRetryStopsOnDone(t *testing.T) {
	st := newSSIDReportState()
	st.retryMin, st.retryMax = time.Hour, time.Hour
	f := newFailingSender(1 << 30)
	runSender(t, st, f.send) // cleanup fails the test if run hangs
	st.report("A")
	time.Sleep(20 * time.Millisecond)
	if got := f.attemptList(); len(got) != 1 {
		t.Fatalf("attempts = %q, want 1 (no busy retry)", got)
	}
}

func TestResendSSIDToHelperNeverBlocks(t *testing.T) {
	for i := 0; i < 3; i++ {
		ResendSSIDToHelper()
	}
	select {
	case <-helperRestarted:
	default:
	}
}

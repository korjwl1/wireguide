package gui

import (
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/wifi"
)

// startSSIDReporter forwards the current SSID to the helper via
// MethodReportSSID. This is required on macOS 14+ because the helper
// (root LaunchDaemon) cannot read SSID via CoreWLAN — Location Services
// permission is scoped to the GUI .app bundle. On non-darwin platforms
// this is a no-op since the helper can read SSID directly.
//
// Prefers CoreWLAN's event-driven CWEventDelegate subscription (wakes
// only when the SSID actually changes — saves ~17k cgo round trips/day
// vs the previous 5 s polling loop). Falls back to polling if the
// event subscription fails (e.g., Location Services not yet granted).
//
// done: closed when the GUI is shutting down. The reporter exits cleanly.
// wg: caller has already Add(1)-d before invoking; the reporter calls
// Done() on exit so the GUI shutdown path can Wait() for clean termination.
func startSSIDReporter(clients *ipc.ClientHolder, done <-chan struct{}, wg *sync.WaitGroup) {
	go func() {
		defer wg.Done()
		if runtime.GOOS != "darwin" {
			return
		}
		st := newSSIDReportState()
		goTracked(wg, func() { st.run(done, func(ssid string) bool { return reportSSID(clients, ssid) }) })
		goTracked(wg, func() {
			resendSSIDOnSignal(done, wifi.LocationAuthorizationGranted(), st, wifi.CurrentSSID, resendRetryDelays, false,
				"re-sent SSID after Location Services was allowed")
		})
		goTracked(wg, func() {
			resendSSIDOnSignal(done, helperRestarted, st, wifi.CurrentSSID, resendRetryDelays, true,
				"re-sent SSID to restarted helper")
		})

		// Send the initial SSID immediately so the helper starts with the
		// right state. At GUI launch CoreWLAN sometimes reads "" (Location
		// Services warm-up, or we raced a helper upgrade). The event loop
		// below only fires on CHANGE, so an already-associated machine would
		// otherwise leave the helper SSID-less until the next roam —
		// observed live as `ssid=(none)` right after a dev upgrade. Retry
		// briefly until a real value appears.
		if ssid, ok := st.reportRead(wifi.CurrentSSID); ok && ssid == "" {
			goTracked(wg, func() { st.retryRead(done, wifi.CurrentSSID, startupRetryDelays) })
		}

		if ch, err := wifi.StartCoreWLANSSIDMonitor(); err == nil {
			slog.Info("SSID reporter started (event-driven via CoreWLAN)")
			defer wifi.StopCoreWLANSSIDMonitor()
			if !forwardSSIDEvents(done, ch, st) {
				return
			}
			// Channel unexpectedly closed — degrade to polling.
			slog.Warn("SSID event channel closed; falling back to poll")
			pollSSID(st, done)
			return
		}
		slog.Info("SSID reporter started (polling)")
		pollSSID(st, done)
	}()
}

func goTracked(wg *sync.WaitGroup, f func()) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		f()
	}()
}

// ssidReportState is the Wi-Fi name last recorded for the helper. Every
// reporter path (startup and its retries, CoreWLAN events, polling, the
// Location Services grant, a helper restart) records through it, so
// "changed" always compares against what the helper was last told.
//
// Recording never waits for IPC: run is the only sender, and it always
// sends the latest recorded name, so the helper ends up with the newest
// name even when a send is slow and names recorded meanwhile are
// coalesced.
type ssidReportState struct {
	mu   sync.Mutex
	last string
	// seq counts records; a read started at an older seq is stale.
	seq uint64
	// pending: last has not been handed to run's send yet.
	pending bool
	// helperUnknown: the helper restarted and nothing has been recorded
	// since, so last ("") is not what the helper holds and must not
	// deduplicate the next report.
	helperUnknown bool
	wake          chan struct{}
	// retryMin, retryMax bound run's wait before re-sending after a failed
	// send; the wait doubles per failure and resets on success.
	retryMin, retryMax time.Duration
}

func newSSIDReportState() *ssidReportState {
	return &ssidReportState{
		wake:     make(chan struct{}, 1),
		retryMin: time.Second,
		retryMax: 30 * time.Second,
	}
}

// recordLocked stores ssid and wakes run. r.mu must be held.
func (r *ssidReportState) recordLocked(ssid string) {
	r.last = ssid
	r.seq++
	r.pending = true
	r.helperUnknown = false
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// report records ssid to be sent even when it equals the last name.
func (r *ssidReportState) report(ssid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recordLocked(ssid)
}

// reportIfChanged records ssid only when it differs from the last name,
// or when the helper restarted and has been told nothing since.
func (r *ssidReportState) reportIfChanged(ssid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ssid != r.last || r.helperUnknown {
		r.recordLocked(ssid)
	}
}

// reportRead calls read and records the name it returns, unless another
// report was recorded while read ran: that report is newer (for example a
// CoreWLAN "left Wi-Fi" event), and recording the older read over it would
// tell the helper a stale name. ok reports whether the name was recorded.
// read runs without the lock, so a slow CoreWLAN call blocks no one.
func (r *ssidReportState) reportRead(read func() string) (ssid string, ok bool) {
	return r.reportReadIf(read, true)
}

func (r *ssidReportState) reportReadIf(read func() string, allowEmpty bool) (string, bool) {
	r.mu.Lock()
	seq := r.seq
	r.mu.Unlock()
	ssid := read()
	if ssid == "" && !allowEmpty {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seq != seq {
		return ssid, false
	}
	r.recordLocked(ssid)
	return ssid, true
}

// forgetHelperName records that the helper restarted and what it holds is
// unknown, without sending anything: the next event is then sent even when
// it equals the name recorded before (including ""), instead of being
// dropped as unchanged.
func (r *ssidReportState) forgetHelperName() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = ""
	r.seq++
	r.pending = false
	r.helperUnknown = true
}

// retryRead reads the name at each offset in delays (measured from the
// call) and records the first non-empty name read as in reportRead; an
// empty name is never recorded. Returns whether a name was recorded:
// false when the offsets ran out or done closed.
func (r *ssidReportState) retryRead(done <-chan struct{}, read func() string, delays []time.Duration) bool {
	var waited time.Duration
	for _, d := range delays {
		if d > waited {
			select {
			case <-done:
				return false
			case <-time.After(d - waited):
			}
			waited = d
		}
		if _, ok := r.reportReadIf(read, false); ok {
			return true
		}
	}
	return false
}

// run sends each recorded name with send until done closes. It is the
// only caller of send, so names reach the helper in the order recorded.
// send reports whether the helper got the name. After a failure the same
// name is sent again after a backoff (retryMin doubling up to retryMax,
// reset by a success), unless a newer record replaced it meanwhile: that
// one is sent right away instead.
func (r *ssidReportState) run(done <-chan struct{}, send func(string) bool) {
	var backoff time.Duration
	var retry *time.Timer
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	for {
		var retryC <-chan time.Time
		if retry != nil {
			retryC = retry.C
		}
		select {
		case <-done:
			return
		case <-r.wake:
		case <-retryC:
		}
		if retry != nil {
			retry.Stop()
			retry = nil
		}
		r.mu.Lock()
		ssid, pending, seq := r.last, r.pending, r.seq
		r.pending = false
		r.mu.Unlock()
		if !pending {
			continue
		}
		if send(ssid) {
			backoff = 0
			continue
		}
		r.mu.Lock()
		if r.seq == seq {
			r.pending = true
		}
		r.mu.Unlock()
		backoff = min(max(2*backoff, r.retryMin), r.retryMax)
		retry = time.NewTimer(backoff)
	}
}

// forwardSSIDEvents reports each CoreWLAN SSID event that differs from the
// last name sent. Returns true when done is closed, false when ch closes.
func forwardSSIDEvents(done <-chan struct{}, ch <-chan string, st *ssidReportState) bool {
	for {
		select {
		case <-done:
			return true
		case ssid, ok := <-ch:
			if !ok {
				return false
			}
			st.reportIfChanged(ssid)
		}
	}
}

// startupRetryDelays: when to read the Wi-Fi name again after the startup
// read returned "", as offsets from that read.
var startupRetryDelays = []time.Duration{2 * time.Second, 7 * time.Second, 22 * time.Second}

// resendRetryDelays: when to read the Wi-Fi name after a Location Services
// grant or a helper restart, as offsets from it. CoreWLAN can still return
// "" for a moment afterwards, so the name is read again at the later
// offsets until non-empty.
var resendRetryDelays = []time.Duration{0, 2 * time.Second, 5 * time.Second, 15 * time.Second}

// helperRestarted carries ResendSSIDToHelper's requests to the reporter.
// Capacity 1: requests made before the reporter reads coalesce.
var helperRestarted = make(chan struct{}, 1)

// resendSSIDOnSignal sends the Wi-Fi name to the helper each time signals
// fires. Without it the helper can keep an empty name until the next Wi-Fi
// change, because the event-driven reporter only sends on change: after a
// Location Services grant (the helper started while the name was
// unreadable) and after a helper restart (a new helper process starts with
// no name). helperReset is set for the restart: st first forgets the name
// the old helper had. For each signal the name is read at the offsets in
// delays and the first non-empty value is sent; an empty name is never sent.
// Returns when done is closed.
func resendSSIDOnSignal(done <-chan struct{}, signals <-chan struct{}, st *ssidReportState, read func() string, delays []time.Duration, helperReset bool, logMsg string) {
	for {
		select {
		case <-done:
			return
		case <-signals:
		}
		if helperReset {
			st.forgetHelperName()
		}
		if st.retryRead(done, read, delays) {
			slog.Info(logMsg)
		}
	}
}

func pollSSID(st *ssidReportState, done <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
		}
		st.reportIfChanged(wifi.CurrentSSID())
	}
}

// reportSSID sends ssid to the helper and reports whether it got there.
func reportSSID(clients *ipc.ClientHolder, ssid string) bool {
	c := clients.Get()
	if c == nil {
		return false
	}
	if err := c.Call(ipc.MethodReportSSID, ipc.ReportSSIDRequest{SSID: ssid}, nil); err != nil {
		slog.Debug("SSID report to helper failed", "error", err)
		return false
	}
	return true
}

// ResendSSIDToHelper asks the reporter to send the CURRENT SSID again.
// Called by the health monitor right after it reconnects to a (re)started
// helper: a fresh helper process starts with no SSID, and the event-driven
// reporter only sends on CHANGE — so without this, a helper restart under
// a running GUI would leave SSID rules dead until the next real Wi-Fi
// transition. The reporter forgets the name it last sent, so a later event
// with that name is sent rather than dropped, and retries while the name
// reads "". It never blocks.
func ResendSSIDToHelper() {
	if runtime.GOOS != "darwin" {
		return
	}
	select {
	case helperRestarted <- struct{}{}:
	default:
	}
}

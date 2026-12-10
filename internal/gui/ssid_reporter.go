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
		st := newSSIDReportState(func(ssid string) { reportSSID(clients, ssid) })

		wg.Add(1)
		go func() {
			defer wg.Done()
			resendSSIDOnLocationGrant(done, wifi.LocationAuthorizationGranted(), wifi.CurrentSSID,
				func(ssid string) {
					st.report(ssid)
					slog.Info("re-sent SSID after Location Services was allowed")
				}, locationGrantRetryDelays)
		}()

		// Send the initial SSID immediately so the helper starts with the right state.
		st.report(wifi.CurrentSSID())
		if !st.changed("") {
			// At GUI launch CoreWLAN sometimes reads "" (Location Services
			// warm-up, or we raced a helper upgrade). The event loop below
			// only fires on CHANGE, so an already-associated machine would
			// otherwise leave the helper SSID-less until the next roam —
			// observed live as `ssid=(none)` right after a dev upgrade.
			// Retry briefly until a real value appears.
			wg.Add(1)
			go func() {
				defer wg.Done()
				for _, d := range []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second} {
					select {
					case <-done:
						return
					case <-time.After(d):
					}
					if s := wifi.CurrentSSID(); s != "" {
						st.reportIfChanged(s)
						return
					}
				}
			}()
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

// ssidReportState is the Wi-Fi name last sent to the helper. Every reporter
// path (startup and its retries, CoreWLAN events, polling, the Location
// Services grant) sends through it, so "changed" always compares against
// what the helper was last told. mu is held across the send so reports
// reach the helper in the order they were recorded; the send is a bounded
// IPC call.
type ssidReportState struct {
	mu   sync.Mutex
	last string
	send func(string)
}

func newSSIDReportState(send func(string)) *ssidReportState {
	return &ssidReportState{send: send}
}

// changed reports whether ssid differs from the last name sent.
func (r *ssidReportState) changed(ssid string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ssid != r.last
}

// report sends ssid unconditionally and records it.
func (r *ssidReportState) report(ssid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = ssid
	r.send(ssid)
}

// reportIfChanged sends ssid only when it differs from the last name sent.
func (r *ssidReportState) reportIfChanged(ssid string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ssid == r.last {
		return
	}
	r.last = ssid
	r.send(ssid)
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

// locationGrantRetryDelays: when to read the Wi-Fi name after a grant, as
// offsets from the grant. CoreWLAN can still return "" for a moment after
// it, so the name is read again at the later offsets until non-empty.
var locationGrantRetryDelays = []time.Duration{0, 2 * time.Second, 5 * time.Second, 15 * time.Second}

// resendSSIDOnLocationGrant sends the Wi-Fi name to the helper each time
// grants fires (Location Services became authorized for this process).
// Without it a helper that started while the name was unreadable keeps an
// empty name until the next Wi-Fi change, because the event-driven reporter
// only sends on change. For each grant it reads the name at the offsets in
// delays and reports the first non-empty value; an empty name is never
// reported. Returns when done is closed.
func resendSSIDOnLocationGrant(done <-chan struct{}, grants <-chan struct{}, read func() string, report func(string), delays []time.Duration) {
	for {
		select {
		case <-done:
			return
		case <-grants:
		}
		var waited time.Duration
		for _, d := range delays {
			if d > waited {
				select {
				case <-done:
					return
				case <-time.After(d - waited):
				}
				waited = d
			}
			if ssid := read(); ssid != "" {
				report(ssid)
				break
			}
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

func reportSSID(clients *ipc.ClientHolder, ssid string) {
	c := clients.Get()
	if c == nil {
		return
	}
	if err := c.Call(ipc.MethodReportSSID, ipc.ReportSSIDRequest{SSID: ssid}, nil); err != nil {
		slog.Debug("SSID report to helper failed", "error", err)
	}
}

// ResendSSIDToHelper pushes the CURRENT SSID to the helper once. Called by
// the health monitor right after it reconnects to a (re)started helper: a
// fresh helper process starts with no SSID, and the event-driven reporter
// above only sends on CHANGE — so without this, a helper restart under a
// running GUI would leave SSID rules dead until the next real Wi-Fi
// transition. Only a non-empty SSID is sent: "" here just means the GUI
// couldn't read it (permission, momentary), and reporting that would
// clobber nothing-into-nothing at best.
func ResendSSIDToHelper(clients *ipc.ClientHolder) {
	if runtime.GOOS != "darwin" {
		return
	}
	if ssid := wifi.CurrentSSID(); ssid != "" {
		reportSSID(clients, ssid)
		slog.Info("re-sent SSID to restarted helper", "ssid", ssid)
	}
}

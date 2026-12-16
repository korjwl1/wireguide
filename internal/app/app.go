// Package app exposes the GUI's Wails service facade. It coordinates local
// configuration/history storage and forwards privileged network operations to
// the helper through a replaceable IPC client.
package app

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/update"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// TunnelService is the Wails-bound service.
// GUI edits use local storage; the helper also reads it for automation/recovery.
// Tunnel operations go through the helper via an ipc.ClientHolder (so the
// helper can be re-spawned and the connection swapped without rebuilding
// the whole service graph).
type TunnelService struct {
	tunnelStore   *storage.TunnelStore
	settingsStore *storage.SettingsStore
	historyStore  *storage.HistoryStore
	clients       *ipc.ClientHolder
	app           *application.App

	// userActions records connects/disconnects the user (window, tray)
	// made in THIS process, so the notifier can tell them apart from
	// automatic changes (automation, wake, health check, CLI).
	userActions *UserActions

	// updateScheduler + updateStore are wired in by the GUI Run() entry
	// after the Wails service registers (we can't inject them at
	// construction time because the scheduler needs the app reference to
	// emit events). Both may stay nil in non-GUI test contexts; the
	// CheckForUpdate / DismissUpdate methods fall back to one-shot
	// behaviour in that case.
	updateScheduler *update.Scheduler
	updateStore     *update.StateStore

	// updateRunning guards RunUpdate against a second concurrent run.
	updateRunning atomic.Bool

	// folderWatcher imports configs from the watch folder; nil outside the GUI.
	folderWatcher *FolderWatcher

	// activeSessions maps tunnel name → open history session ID. Used by
	// ReconcileHistoryFromStatus to identify which row to close when a
	// tunnel disappears from the active set; sync.Map keeps the per-event
	// lookup lock-free against concurrent Connect / Disconnect.
	activeSessions sync.Map

	// lastKnownStats caches the most recent rx/tx + reason hint (see
	// lastKnownTunnelStats) for each currently-active tunnel. The reconcile
	// path looks this up when a tunnel disappears so the closed history
	// session reflects real bytes transferred — without it, helper-driven
	// disconnects (Wi-Fi rule, auto-reconnect cycle, etc.) would record
	// sessions with rx=0/tx=0 because the disappearance status event itself
	// doesn't carry the gone tunnel's counters.
	lastKnownStats sync.Map

	// reconcileMu serializes history reconciliation, reason hints and shutdown.
	// lastReconcileSig is used by ReconcileHistoryFromStatus
	// to fast-skip the active-set diff when nothing changed since the prior
	// status event. The status stream is 1 Hz; without the skip every event
	// would walk the activeSessions sync.Map even in the steady state.
	reconcileMu      sync.Mutex
	lastReconcileSig string
	historyClosed    bool
	closedPeaks      map[string]map[string]counterPeak
	closedWatermarks map[string]counterWatermark

	// lifetime is the Wails application context from ServiceStartup; it is
	// cancelled at shutdown. Nil before startup and outside the GUI.
	lifetime atomic.Pointer[context.Context]
}

// lastKnownTunnelStats is the value type for TunnelService.lastKnownStats.
//
// reason is a hint set by user-initiated Disconnect / DisconnectTunnel
// before the IPC tear-down call. Reconcile reads it on close so the
// resulting history row is labelled "user" instead of the default
// "reconnect" — without this, every user disconnect would look
// indistinguishable from a helper-driven one in the timeline.
//
// rx/tx are the SESSION totals; rawRx/rawTx are the last raw counter reading
// from the helper. They differ because the helper's per-device counters are
// not monotonic over a session: a tunnel in the Connecting/Disconnecting
// state reports 0/0 while still listed as active, and a reconnect builds a
// fresh WireGuard device whose counters restart from zero. The cache therefore
// folds each raw reading into the totals (see merge) rather than storing it.
type lastKnownTunnelStats struct {
	rx     int64
	tx     int64
	rawRx  int64
	rawTx  int64
	reason string
	epoch  string
	epochs map[string]counterPeak
}

// merge folds a fresh raw counter reading into the session totals. A reading
// below the previous one means the underlying counters were reset (teardown or
// a new device), so everything counted so far is carried over as a base.
//
// A reset is recognised only when a counter goes backwards. A new device whose
// first reading is at or above the previous reading in both directions looks
// like continued traffic, so the bytes counted before it are not added (for
// example 1000 -> 0/0 -> 5000 keeps 5000, not 6000). Totals are therefore not
// guaranteed to survive every reconnect. A 0/0 reading is deliberately not
// treated as a reset: a transient failed read would count the session twice.
// Closing this gap needs a device generation or transition identifier from
// the helper.
func (st lastKnownTunnelStats) merge(rawRx, rawTx int64) lastKnownTunnelStats {
	// A 0/0 reading is a failed or mid-transition read, not evidence of a
	// counter reset: keep what we have so a one-tick blip does not make the
	// next real reading count the whole session again.
	if rawRx == 0 && rawTx == 0 {
		return st
	}
	// A new device resets both directions together, so a drop in either
	// counter means both bases must carry the totals counted so far.
	reset := rawRx < st.rawRx || rawTx < st.rawTx
	baseRx, baseTx := st.rx-st.rawRx, st.tx-st.rawTx
	if reset {
		baseRx, baseTx = st.rx, st.tx
	}
	return lastKnownTunnelStats{
		rx: baseRx + rawRx, tx: baseTx + rawTx,
		rawRx: rawRx, rawTx: rawTx,
		reason: st.reason, epoch: st.epoch, epochs: st.epochs,
	}
}

// NewTunnelService creates a service. Set the app reference via SetApp()
// after application.New() for dialog support.
type counterWatermark struct {
	incarnation string
	sequence    uint64
}

type counterPeak struct {
	baseRx, baseTx int64
	rx, tx         int64
	inherited      bool
	terminal       bool
	historyID      string
}

func (st *lastKnownTunnelStats) ensureEpochIdentity(epoch string) {
	if epoch == "" {
		return
	}
	if _, seen := st.epochs[epoch]; seen {
		return
	}
	if st.epochs == nil {
		st.epochs = make(map[string]counterPeak)
	}
	st.epochs[epoch] = counterPeak{}
}

func (st lastKnownTunnelStats) mergeEpoch(rx, tx int64, epoch string) lastKnownTunnelStats {
	if epoch == "" {
		return st.merge(rx, tx)
	}
	if st.epochs == nil {
		if rx == 0 && tx == 0 {
			if !earlierCounterEpoch(epoch, st.epoch) {
				st.epoch = epoch
			}
			return st
		}
		previousEpoch := st.epoch
		st = st.merge(rx, tx)
		st.epochs = map[string]counterPeak{epoch: {rx: st.rawRx, tx: st.rawTx}}
		if earlierCounterEpoch(epoch, previousEpoch) {
			st.ensureEpochIdentity(previousEpoch)
			st.epoch, st.rawRx, st.rawTx = previousEpoch, 0, 0
		} else {
			st.epoch = epoch
		}
		return st
	}
	peak := st.epochs[epoch]
	if peak.terminal {
		return st
	}
	if rx > peak.rx {
		st.rx += rx - peak.rx
		peak.rx = rx
	}
	if tx > peak.tx {
		st.tx += tx - peak.tx
		peak.tx = tx
	}
	st.epochs[epoch] = peak
	if !earlierCounterEpoch(epoch, st.epoch) {
		st.epoch = epoch
	}
	current := st.epochs[st.epoch]
	st.rawRx, st.rawTx = current.rx, current.tx
	return st
}

func NewTunnelService(ts *storage.TunnelStore, ss *storage.SettingsStore, hs *storage.HistoryStore, clients *ipc.ClientHolder) *TunnelService {
	return &TunnelService{
		tunnelStore:   ts,
		settingsStore: ss,
		historyStore:  hs,
		clients:       clients,
		userActions:   NewUserActions(),
	}
}

// ServiceStartup records the application context, which Wails cancels at
// shutdown, so diagnostics started from the UI stop with the app.
func (s *TunnelService) ServiceStartup(ctx context.Context, _ application.ServiceOptions) error {
	s.lifetime.Store(&ctx)
	return nil
}

// lifetimeContext returns the application context, or context.Background()
// before ServiceStartup and outside the GUI.
func (s *TunnelService) lifetimeContext() context.Context {
	if ctx := s.lifetime.Load(); ctx != nil {
		return *ctx
	}
	return context.Background()
}

// UserActions exposes the record of user-initiated connects/disconnects
// to the GUI's notifier. Not bound to the frontend.
//
//wails:ignore
func (s *TunnelService) UserActions() *UserActions { return s.userActions }

// SetApp injects the Wails app for dialog access.
func (s *TunnelService) SetApp(app *application.App) {
	s.app = app
}

// SetUpdateScheduler injects the periodic update-check scheduler and its
// persistent state store. Called once from gui.Run() after the Wails app
// is constructed. The frontend's "Check now" / dismiss / last-checked
// queries route through these.
func (s *TunnelService) SetUpdateScheduler(sched *update.Scheduler, store *update.StateStore) {
	s.updateScheduler = sched
	s.updateStore = store
}

// errHelperUnavailable is the error returned when the IPC client has been
// torn down (e.g. during app shutdown). Using a sentinel keeps every RPC
// wrapper method uniform.
var errHelperUnavailable = fmt.Errorf("helper connection not available")

// call performs an RPC against the current helper client. Fetches the client
// fresh each call so a helper restart (which swaps the holder's client)
// takes effect immediately. Returns `errHelperUnavailable` if the holder has
// been closed — this prevents nil-pointer panics in the narrow window
// between doShutdown() and Wails app termination.
func (s *TunnelService) call(method string, params interface{}, result interface{}) error {
	if s.clients == nil {
		return errHelperUnavailable
	}
	c := s.clients.Get()
	if c == nil {
		return errHelperUnavailable
	}
	return c.Call(method, params, result)
}

func (s *TunnelService) callWithContext(ctx context.Context, method string, params, result interface{}) error {
	if s.clients == nil {
		return errHelperUnavailable
	}
	c := s.clients.Get()
	if c == nil {
		return errHelperUnavailable
	}
	err := c.CallWithContext(ctx, method, params, result)
	if s.clients.Get() != c {
		return ipc.ErrClientClosed
	}
	return err
}

// callLong performs an RPC with a generous timeout for operations that may
// take many seconds (Connect, Disconnect). The default 10-second timeout
// is too short for Connect, which involves DNS resolution + route setup +
// networksetup DNS configuration across all services (can take 15+ seconds
// on a Mac with many network services). If the client times out before the
// server finishes, the tunnel gets connected server-side but the GUI sees
// a false error, and the health monitor may trigger unnecessary recovery.
func (s *TunnelService) callLong(method string, params interface{}, result interface{}) error {
	c := s.clients.Get()
	if c == nil {
		return errHelperUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err := c.CallWithContext(ctx, method, params, result)
	if s.clients.Get() != c {
		return ipc.ErrClientClosed
	}
	return err
}

// TunnelInfo is the summary shown in the tunnel list.
type TunnelInfo struct {
	Name               string `json:"name"`
	IsConnected        bool   `json:"is_connected"`
	Endpoint           string `json:"endpoint"`
	Notes              string `json:"notes,omitempty"`
	LatencyProbeTarget string `json:"latency_probe_target,omitempty"`
	// CreatedAtUnix is the .conf file's mtime; LastUsedUnix is the most
	// recent connection start from history (0 if never connected). Both
	// feed the tunnel-list "date added" / "last used" sort (issue #17).
	CreatedAtUnix int64 `json:"created_at_unix,omitempty"`
	LastUsedUnix  int64 `json:"last_used_unix,omitempty"`
	// DNSMode is the intended DNS behaviour from the config: "global"
	// (replaces system DNS), "split" (only DNSDomains), "search" (search
	// domains only) or "none". Intent, not read back from the OS.
	DNSMode    string   `json:"dns_mode,omitempty"`
	DNSDomains []string `json:"dns_domains,omitempty"`
	// FolderManaged marks a tunnel imported from (or adopted by) the
	// current watch folder: a change to its file overwrites in-app edits.
	FolderManaged bool `json:"folder_managed,omitempty"`
	// Warnings carries non-blocking lint findings from ImportConfig
	// (currently the cross-tunnel shared-Address note, severity info) so the
	// UI can surface them after a successful import.
	Warnings []config.Diagnostic `json:"warnings,omitempty"`
}

// ConnectionStatus is re-exported from the domain package so Wails bindings
// expose the same type that the helper broadcasts — preventing field drift
// between wire format and frontend expectations.
type ConnectionStatus = domain.ConnectionStatus

func earlierCounterEpoch(candidate, current string) bool {
	left, leftSequence, leftOK := domain.ParseCounterEpoch(candidate)
	right, rightSequence, rightOK := domain.ParseCounterEpoch(current)
	return leftOK && rightOK && left == right && leftSequence < rightSequence
}

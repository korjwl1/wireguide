// Package tunnel orchestrates WireGuard tunnel lifecycle.
//
// The package is split so each file has a single reason to change:
//   - manager.go         (this file)   — Manager struct, state machine, Connect/Disconnect/Status facade
//   - connect_phases.go                — the step-by-step Connect / Disconnect phases and rollback
//   - status.go                        — status type alias + GetStatus query (wgctrl)
//   - engine.go                        — wireguard-go + wgctrl TUN wiring
//   - conflict.go                      — existing-interface conflict detection
//   - recovery.go                      — crash recovery state file
package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/network"
)

// tunnelEntry holds the state for a single tunnel within the multi-tunnel
// manager. Each entry has its own state machine, engine, config, connected
// timestamp, and per-tunnel NetworkManager instance.
type tunnelEntry struct {
	endpointMu        sync.Mutex // keep a watchdog sample and its route check together
	state             domain.State
	engine            *Engine
	cfg               *domain.WireGuardConfig
	counterEpoch      string
	connectedAt       time.Time
	netMgr            network.NetworkManager // per-tunnel network state (routes, DNS, monitor)
	connectCancel     context.CancelFunc
	connectDone       <-chan struct{}
	endpointDone      chan struct{} // serializes a live endpoint change with teardown
	protectionPending bool          // loop guard still covers the old endpoint; retried on the firewall tick

	// watchdogCancel stops the endpoint-route watchdog, when the platform
	// supplies a forwarding-decision checker (macOS).
	watchdogCancel context.CancelFunc

	// socketBindCancel stops the IP_UNICAST_IF re-pin monitor goroutine.
	// Lives next to watchdogCancel because both have the same lifetime
	// (start at end-of-connect, stop at disconnect-begin). nil on
	// non-Windows where the monitor is a no-op.
	socketBindCancel context.CancelFunc

	// socketBindInitialV4/V6 are the ifIndex values pin succeeded against
	// at connect time. The monitor uses them as its "previous" baseline
	// so the first poll only triggers a re-pin if the route table has
	// actually moved since connect.
	socketBindInitialV4 uint32
	socketBindInitialV6 uint32
}

// Manager orchestrates the tunnel lifecycle using a small state machine
// per tunnel.
//
//	disconnected ──Connect──▶ connecting ──phases ok──▶ connected
//	                                    ──phases err─▶ disconnected
//	connected    ──Disconnect──▶ disconnecting ──▶ disconnected
//
// Manager.mu is held ONLY for state reads/writes, NEVER during the slow
// phase operations (ifconfig, route, networksetup).
// That keeps Status() / IsConnected() / ActiveTunnel() non-blocking even
// while a long-running Connect or Disconnect is in flight.
type Manager struct {
	mu              sync.Mutex
	dnsCheckpointMu sync.Mutex

	tunnels               map[string]*tunnelEntry // keyed by tunnel name
	pendingDNSCleanup     map[string]pendingDNSCleanup
	pendingNetworkCleanup map[string]pendingNetworkCleanup
	onRecoveryWarning     func(string, error)

	dataDir string

	// pinInterface is the current route pinning setting. Stored on Manager so
	// it can be propagated to each newly-created per-tunnel NetworkManager.
	pinInterface bool

	// backend selects the WireGuard data plane for new connections. It is
	// read once per Connect, so an in-flight connection keeps the backend it
	// started with even if the setting changes. Guarded by m.mu.
	backend BackendKind

	// netMgrFactory creates a fresh NetworkManager for each tunnel.
	// Defaults to network.NewPlatformManager. Overridable in tests.
	netMgrFactory func() network.NetworkManager

	// engineFactory creates the WireGuard engine. Defaults to NewEngine.
	// Overridable in tests to avoid requiring root / TUN device access.
	engineFactory func(cfg *domain.WireGuardConfig) (*Engine, error)

	// globalPreModDNS is the system DNS state captured BEFORE any tunnel
	// modified it. Used by the last tunnel to disconnect so we restore
	// the original DHCP defaults rather than the per-netMgr savedDNS,
	// which for a non-first tunnel would have been the previous tunnel's
	// already-applied DNS. Guarded by m.mu.
	globalPreModDNS *network.DNSSnapshot

	// endpointProtector is the optional always-on loop protection hook
	// (Windows full-tunnel only). Set by the helper after construction
	// via SetEndpointProtector. nil → connectPhases skips the
	// enable/disable calls, mirroring the historical behaviour on
	// platforms that don't have this protection layer.
	endpointProtector EndpointProtector

	// onForcedDisconnect receives teardowns the Manager decides on by
	// itself (the endpoint-route watchdog). Set by the helper via
	// SetOnForcedDisconnect so the teardown runs through its disconnect
	// path; nil → the Manager disconnects the tunnel directly. Guarded by
	// m.mu.
	onForcedDisconnect func(ForcedDisconnect)
}

// ForcedDisconnect is a teardown the Manager decided on without a caller
// asking for it: a peer endpoint routes back through its own tunnel (#49).
type ForcedDisconnect struct {
	TunnelName string
	Interface  string
	Reason     string
	// current reports whether the session the event was raised for is
	// still the tunnel's live session.
	current func() bool
}

// NewForcedDisconnect builds a ForcedDisconnect outside the Manager, for
// tests of the code that handles one. current may be nil (always current).
func NewForcedDisconnect(name, iface, reason string, current func() bool) ForcedDisconnect {
	return ForcedDisconnect{TunnelName: name, Interface: iface, Reason: reason, current: current}
}

// Current reports whether the tunnel is still on the session the event was
// raised for. False means that session is already gone: the user turned the
// tunnel off, or a reconnect replaced it (its own watchdog watches the new
// session), so there is nothing left to tear down.
func (f ForcedDisconnect) Current() bool {
	return f.current == nil || f.current()
}

// EndpointProtector is the minimal slice of the firewall manager that
// connect/disconnect needs for installing always-on endpoint loop
// protection. Defined here so the tunnel (domain) package doesn't have
// to import the firewall (infra) package — same pattern as
// FirewallCleaner. The helper passes its live firewall instance, which
// satisfies this interface trivially on every platform.
//
// Implementations are expected to be safe across the disconnect ordering
// already used by disconnectPhases (DisableEndpointProtection runs
// AFTER RemoveRoutes but BEFORE engine.Close, matching the
// kill-switch's RemoveKillSwitchTunnel semantics).
type EndpointProtector interface {
	EnableEndpointProtection(tunnelInterfaceName string, endpoints []string) error
	DisableEndpointProtection(tunnelInterfaceName string) error
}

// Additional transient states used internally. Exposed on the wire as the
// closest public state (connecting/disconnecting both surface as
// "connecting" since the GUI treats them the same way).
const (
	stateDisconnecting = domain.StateDisconnecting
)

// NewManager creates a tunnel manager. Each tunnel gets its own
// NetworkManager instance created via netMgrFactory, so one tunnel's
// route/DNS cleanup cannot affect another.
func NewManager(dataDir string) *Manager {
	return &Manager{
		dataDir:       dataDir,
		tunnels:       make(map[string]*tunnelEntry),
		netMgrFactory: func() network.NetworkManager { return network.NewPlatformManager() },
	}
}

// SetBackend selects the data plane used by subsequent Connect calls.
// Connected tunnels keep their current engine until they are disconnected;
// changing this never tears down live traffic.
func (m *Manager) SetBackend(kind BackendKind) {
	if !kind.Supported() {
		kind = BackendUserspace
	}
	m.mu.Lock()
	m.backend = kind
	m.mu.Unlock()
}

// backendKind returns the selected data plane, defaulting to userspace for
// zero-value Managers and tests.
func (m *Manager) backendKind() BackendKind {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == "" {
		return BackendUserspace
	}
	return m.backend
}

// SetEndpointProtector wires the optional always-on loop protection
// callback. Safe to call once at construction time; not safe to call
// concurrently with Connect. Pass nil to disable (the connect path
// then skips the hook entirely).
func (m *Manager) SetEndpointProtector(p EndpointProtector) {
	m.endpointProtector = p
}

// SetOnForcedDisconnect hands watchdog teardowns to fn instead of
// disconnecting the tunnel inside the Manager. A direct DisconnectTunnel
// skips everything the caller keeps per tunnel (the helper's cached config,
// desired state, kill-switch permits, DNS rules), and the helper's wake
// reconnect would bring the looping tunnel straight back (issue #49).
// fn runs on its own goroutine, without m.mu held.
func (m *Manager) SetOnForcedDisconnect(fn func(ForcedDisconnect)) {
	m.mu.Lock()
	m.onForcedDisconnect = fn
	m.mu.Unlock()
}

// loopWatchdogTripped handles a verified endpoint routing loop for the session
// running engine. It never blocks the watchdog goroutine.
func (m *Manager) loopWatchdogTripped(name, iface string, engine *Engine, reason string) {
	slog.Error("loop watchdog tripped — initiating forced disconnect",
		"tunnel", name, "interface", iface, "reason", reason)
	m.mu.Lock()
	hook := m.onForcedDisconnect
	m.mu.Unlock()
	ev := ForcedDisconnect{
		TunnelName: name,
		Interface:  iface,
		Reason:     reason,
		current:    func() bool { return m.isSession(name, engine) },
	}
	go func() {
		if hook != nil {
			hook(ev)
			return
		}
		if !ev.Current() {
			return
		}
		if err := m.DisconnectTunnel(name); err != nil {
			slog.Error("loop watchdog: forced disconnect failed", "tunnel", name, "error", err)
		}
	}()
}

// isSession reports whether name is connected on engine.
func (m *Manager) isSession(name string, engine *Engine) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.tunnels[name]
	return ok && e.engine == engine && e.state == domain.StateConnected
}

// getOrCreateEntry returns the entry for a tunnel, creating a disconnected
// one if it doesn't exist. Caller MUST hold m.mu.
func (m *Manager) getOrCreateEntry(name string) *tunnelEntry {
	e, ok := m.tunnels[name]
	if !ok {
		e = &tunnelEntry{state: domain.StateDisconnected}
		m.tunnels[name] = e
	}
	return e
}

// removeEntry deletes a tunnel entry from the map. Caller MUST hold m.mu.
// Also cancels per-entry monitors so they cannot act on a stale session.
func (m *Manager) removeEntry(name string) {
	if e := m.tunnels[name]; e != nil {
		if e.watchdogCancel != nil {
			e.watchdogCancel()
			e.watchdogCancel = nil
		}
		if e.socketBindCancel != nil {
			e.socketBindCancel()
			e.socketBindCancel = nil
		}
	}
	delete(m.tunnels, name)
}

// Connect establishes a WireGuard tunnel. Runs the expensive phase work
// WITHOUT holding m.mu, so Status / IsConnected / ActiveTunnel stay
// responsive for the duration.
//
// Multiple tunnels can be connected simultaneously. Only rejected if THIS
// specific tunnel name is already connected or a transition is in progress.
func (m *Manager) Connect(cfg *domain.WireGuardConfig) error {
	return m.ConnectWithContext(context.Background(), cfg)
}

// PreflightConnect checks platform capabilities without creating an interface
// or changing network state. Call before temporarily relaxing a kill switch.
func (m *Manager) PreflightConnect(cfg *domain.WireGuardConfig) error {
	if validator, ok := m.netMgrFactory().(interface{ ValidateDNSConfig([]string) error }); ok {
		if err := validator.ValidateDNSConfig(cfg.Interface.DNS); err != nil {
			return newTunnelError(ErrNetwork, "validating DNS support", err)
		}
	}
	return nil
}

// ConnectWithContext is Connect with cancellation. The ctx is checked at every
// phase boundary; in-flight kernel/exec operations inside connectPhases honour
// their own cmdTimeout, so the worst-case latency for a cancellation landing
// mid-phase is bounded by that timeout rather than ctx.
func (m *Manager) ConnectWithContext(ctx context.Context, cfg *domain.WireGuardConfig) error {
	if err := ctx.Err(); err != nil {
		return newTunnelError(ErrCancelled, "connect cancelled before start", err)
	}
	if err := m.preparePendingJournal(cfg.Name); err != nil {
		return newTunnelError(ErrNetwork, "recovering previous connection", err)
	}
	ctx, cancelConnect := context.WithCancel(ctx)
	defer cancelConnect()
	name := cfg.Name

	// --- Phase 1: claim the connecting slot under the lock ---
	m.mu.Lock()
	entry, entryExists := m.tunnels[name]
	if entryExists {
		switch entry.state {
		case domain.StateConnected:
			m.mu.Unlock()
			return newTunnelError(ErrAlreadyConnected, fmt.Sprintf("tunnel %q is already connected", name), nil)
		case domain.StateConnecting, stateDisconnecting:
			m.mu.Unlock()
			return newTunnelError(ErrTransitionInProgress, fmt.Sprintf("tunnel %q: another transition is in progress", name), nil)
		}
	}
	// Reject if the new config is full-tunnel and any existing connected tunnel
	// is also full-tunnel — two 0.0.0.0/0 routes conflict on the route table.
	if cfg.IsFullTunnel() {
		for otherName, other := range m.tunnels {
			if otherName != name && other.state == domain.StateConnected && other.cfg != nil && other.cfg.IsFullTunnel() {
				m.mu.Unlock()
				return newTunnelError(ErrFullTunnelConflict,
					fmt.Sprintf("cannot connect full-tunnel %q: tunnel %q already routes all traffic (0.0.0.0/0)", name, otherName), nil)
			}
		}
	}
	// Do not create the slot until every preflight check has passed. Creating
	// it before the full-tunnel conflict check left a disconnected ghost in
	// AllStatuses()/`ctl status` whenever a second full tunnel was rejected.
	if !entryExists {
		entry = m.getOrCreateEntry(name)
	}

	// Stash the tunnel config early so Status() can show "connecting <name>"
	// while the phases are running.
	entry.cfg = cfg
	entry.state = domain.StateConnecting
	done := make(chan struct{})
	entry.connectCancel, entry.connectDone = cancelConnect, done
	defer close(done)

	// Create a per-tunnel NetworkManager so this tunnel's routes, DNS
	// snapshot, and route monitor are independent of other tunnels.
	netMgr := m.netMgrFactory()
	if setter, ok := netMgr.(network.PersistentStateDirSetter); ok {
		setter.SetPersistentStateDir(m.dataDir)
	}
	if m.pinInterface {
		if dm, ok := netMgr.(interface{ SetPinInterface(bool) }); ok {
			dm.SetPinInterface(true)
		}
	}
	entry.netMgr = netMgr
	m.mu.Unlock()

	// Re-check ctx before entering the slow phases. A cancel landing here
	// avoids spawning a TUN device that we'd immediately need to tear down.
	if err := ctx.Err(); err != nil {
		m.mu.Lock()
		m.removeEntry(name)
		m.mu.Unlock()
		return newTunnelError(ErrCancelled, "connect cancelled before phases", err)
	}

	// --- Phase 2: run the slow operations WITHOUT holding the lock ---
	engine, err := m.connectPhases(ctx, cfg, netMgr)

	// --- Phase 3: commit final state under the lock ---
	//
	// NOTE: this phase manages the lock EXPLICITLY (no `defer Unlock`) so
	// the connect/Disconnect-race cleanup below can release it during the
	// slow network teardown. Per the Manager.mu contract (see the struct
	// doc) the lock must never be held across RemoveRoutes/RestoreDNS/
	// Cleanup/engine.Close — those shell out (networksetup is seconds on
	// macOS) and would stall Status/AllStatuses, freezing the 1 Hz event
	// loop and the GUI. Every return path below unlocks exactly once.
	m.mu.Lock()
	entry = m.getOrCreateEntry(name) // re-fetch under lock
	if err != nil {
		// Phases failed — roll back to disconnected. connectPhases has
		// already cleaned up its partial network state via its internal
		// rollback helper.
		m.removeEntry(name)
		m.mu.Unlock()
		return err
	}
	// Re-validate state: a Disconnect may have landed while we were outside
	// the lock. If so, discard the engine we just created.
	if entry.state != domain.StateConnecting || ctx.Err() != nil {
		// A Disconnect landed while we were outside the lock. Snapshot
		// what teardown needs, then RELEASE the lock before the slow
		// network operations so concurrent Status calls don't block.
		ifaceName := engine.InterfaceName()
		fullTunnel := cfg.IsFullTunnel()
		m.mu.Unlock()

		if err := netMgr.RemoveRoutes(ifaceName, nil, fullTunnel); err != nil {
			slog.Warn("connect race: RemoveRoutes failed", "iface", ifaceName, "error", err)
		}
		var splitCleanupErr error
		if cfg.Interface.IsSplitDNS() {
			splitCleanupErr = m.removeSplitDNS(cfg.Name, netMgr, ifaceName)
		}
		if err := netMgr.RestoreDNS(ifaceName); err != nil {
			slog.Warn("connect race: RestoreDNS failed", "iface", ifaceName, "error", err)
		}
		if err := netMgr.Cleanup(ifaceName); err != nil {
			slog.Warn("connect race: network Cleanup failed", "iface", ifaceName, "error", err)
		}
		engine.Close()
		// connectPhases saved the crash-recovery state file before this
		// raced Disconnect. Without ClearActiveState here, the file
		// remains on disk and triggers spurious recovery on next launch.
		if splitCleanupErr == nil {
			if err := ClearActiveState(m.dataDir, name); err != nil {
				slog.Warn("connect race: ClearActiveState failed", "tunnel", name, "error", err)
			}
		}

		// Re-acquire only to mutate the entry map.
		m.mu.Lock()
		m.removeEntry(name)
		m.mu.Unlock()
		if ctx.Err() != nil {
			return newTunnelError(ErrCancelled, "connect cancelled before commit", ctx.Err())
		}
		return newTunnelError(ErrStateCorrupt, "connect aborted: state changed during setup", nil)
	}
	entry.connectCancel, entry.connectDone = nil, nil
	entry.engine = engine
	entry.counterEpoch = domain.NewCounterEpoch()
	entry.connectedAt = time.Now()
	entry.state = domain.StateConnected

	ifaceName := engine.InterfaceName()
	if checker, ok := netMgr.(network.EndpointLoopChecker); ok {
		watchdogCtx, cancel := context.WithCancel(context.Background())
		entry.watchdogCancel = cancel
		tunnelName := name
		go loopWatchdogPoll(watchdogCtx, 5*time.Second, func() (string, error) {
			entry.endpointMu.Lock()
			defer entry.endpointMu.Unlock()
			endpoints, err := engine.CurrentEndpointIPs()
			if err != nil {
				return "", err
			}
			return checker.EndpointRoutingLoop(endpoints)
		}, func(reason string) {
			m.loopWatchdogTripped(tunnelName, ifaceName, engine, reason)
		})
	}
	// Windows protects split and full tunnels at the outer socket, with
	// notification-driven rebinding plus a periodic recovery fallback.
	sbCtx, sbCancel := context.WithCancel(context.Background())
	entry.socketBindCancel = sbCancel
	entry.socketBindInitialV4 = engine.SocketPinV4
	entry.socketBindInitialV6 = engine.SocketPinV6
	startSocketBindMonitor(sbCtx, engine.bind, ifaceName, engine.SocketPinV4, engine.SocketPinV6)
	m.mu.Unlock()
	return nil
}

// Disconnect tears down the first connected tunnel. Kept for backward
// compatibility with callers that only support a single tunnel (reconnect
// monitor, tray, etc.). Use DisconnectTunnel for named disconnects.
func (m *Manager) Disconnect() error {
	m.mu.Lock()
	var name string
	for n, e := range m.tunnels {
		if e.state == domain.StateConnected || e.state == domain.StateConnecting || e.state == stateDisconnecting {
			name = n
			break
		}
	}
	m.mu.Unlock()
	if name == "" {
		return newTunnelError(ErrNotConnected, "no tunnel is connected", nil)
	}
	return m.DisconnectTunnel(name)
}

// DisconnectTunnel tears down a specific tunnel by name. Like Connect, runs
// the slow teardown work outside the lock.
//
// Concurrent-disconnect contract: if the tunnel goes from
// stateDisconnecting → gone while we're waiting (because the watchdog
// or another caller ran disconnectPhases first), we return nil rather
// than ErrNotConnected. The user's intent was "be disconnected", which
// IS the state at return. We only return ErrNotConnected when the
// tunnel was never observed connected during this call.
func (m *Manager) DisconnectTunnel(name string) error {
	return m.disconnectTunnel(name, nil)
}

// DisconnectTunnelIfCurrent claims the observed session under the same lock
// as the transition to disconnecting. A stale health check must never cancel
// a new Connect with the same name or follow it through a transition.
func (m *Manager) DisconnectTunnelIfCurrent(name, epoch string) error {
	return m.disconnectTunnel(name, &epoch)
}

func (m *Manager) disconnectTunnel(name string, epoch *string) error {
	// --- Phase 1: wait for any in-flight transition on THIS tunnel to settle ---
	deadline := time.Now().Add(10 * time.Second)
	observedTransitioning := false
	for {
		m.mu.Lock()
		entry, ok := m.tunnels[name]
		if !ok {
			m.mu.Unlock()
			// If we previously observed this tunnel mid-transition,
			// its disappearance means a concurrent disconnect (likely
			// the watchdog) reached completion. The user got what
			// they asked for; return success, not ErrNotConnected.
			if observedTransitioning {
				return nil
			}
			return newTunnelError(ErrNotConnected, fmt.Sprintf("tunnel %q is not connected", name), nil)
		}
		if epoch != nil && (entry.state != domain.StateConnected || entry.counterEpoch != *epoch) {
			m.mu.Unlock()
			return newTunnelError(ErrNotConnected, "observed session is no longer connected", nil)
		}
		if entry.endpointDone == nil && entry.state != domain.StateConnecting && entry.state != stateDisconnecting {
			break // lock still held, state is stable
		}
		observedTransitioning = true
		// Cancellation survives this caller's bounded wait. A slow OS phase
		// must never commit Connected after the user's Off has timed out.
		if entry.connectCancel != nil {
			entry.connectCancel()
		}
		done := entry.connectDone
		if entry.endpointDone != nil {
			done = entry.endpointDone
		}
		m.mu.Unlock()
		if time.Now().After(deadline) {
			return newTunnelError(ErrTimeout, fmt.Sprintf("disconnect timeout for tunnel %q: transition in progress", name), nil)
		}
		if done != nil {
			timer := time.NewTimer(time.Until(deadline))
			select {
			case <-done:
			case <-timer.C:
			}
			timer.Stop()
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	// m.mu held here, state is Connected / Disconnected / Error.
	entry := m.tunnels[name]
	if entry.state != domain.StateConnected {
		m.mu.Unlock()
		return newTunnelError(ErrNotConnected, fmt.Sprintf("tunnel %q is not connected", name), nil)
	}
	// Snapshot the handles we need outside the lock.
	engine := entry.engine
	cfg := entry.cfg
	netMgr := entry.netMgr
	watchdogCancel := entry.watchdogCancel
	socketBindCancel := entry.socketBindCancel
	if engine == nil {
		m.removeEntry(name)
		m.mu.Unlock()
		return newTunnelError(ErrStateCorrupt, fmt.Sprintf("engine is nil for tunnel %q despite connected state", name), nil)
	}
	entry.state = stateDisconnecting
	entry.watchdogCancel = nil
	entry.socketBindCancel = nil
	m.mu.Unlock()

	// Cancel the watchdog before teardown changes the routes it checks.
	if watchdogCancel != nil {
		watchdogCancel()
	}
	// Cancel the socket-bind monitor too — its next poll would call
	// BindSocketToInterface on a wgDevice we're about to Close, which
	// is benign (the bind layer's sockets are still alive until
	// wgDev.Close) but logging the resulting "interface gone" errors
	// would be confusing noise in the disconnect path.
	if socketBindCancel != nil {
		socketBindCancel()
	}

	// --- Phase 2: slow teardown outside the lock ---
	m.disconnectPhases(cfg, engine, netMgr)

	// --- Phase 3: commit final state ---
	m.mu.Lock()
	m.removeEntry(name)
	m.mu.Unlock()
	return nil
}

// DisconnectAll tears down all active tunnels, including those still in the
// connecting state. DisconnectTunnel internally waits for connecting tunnels
// to settle before tearing them down. Every connecting slot is cancelled
// before waiting for any one teardown. Used during shutdown.
func (m *Manager) DisconnectAll() {
	m.mu.Lock()
	var names []string
	for n, e := range m.tunnels {
		if e.connectCancel != nil {
			e.connectCancel()
		}
		if e.state == domain.StateConnected || e.state == domain.StateConnecting || e.state == stateDisconnecting {
			names = append(names, n)
		}
	}
	m.mu.Unlock()

	for _, name := range names {
		if err := m.DisconnectTunnel(name); err != nil {
			slog.Warn("DisconnectAll: failed to disconnect tunnel", "tunnel", name, "error", err)
		}
	}
}

// The Status/DNS/Pin facade lives alongside this file:
//   manager_status.go — Status/StatusFor/AllStatuses, IsConnected,
//                       Resolved*, ActiveTunnel(s), activeTunnelNamesLocked
//   manager_dns.go    — AllDNSServers, CapturePreModDNS, etc.
//   manager_pin.go    — SetPinInterface
// All those methods share Manager.mu defined here.

package tunnel

import (
	"log/slog"
	"sort"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
)

// Status returns the status of the first connected (or connecting) tunnel.
// For backward compatibility with single-tunnel callers. The returned
// ConnectionStatus includes ActiveTunnels listing all active tunnel names.
func (m *Manager) Status() *ConnectionStatus {
	m.mu.Lock()
	// Find the "primary" tunnel (first connected, or first connecting).
	var primary *tunnelEntry
	var primaryName string
	activeTunnels := m.activeTunnelNamesLocked()
	for _, name := range activeTunnels {
		e := m.tunnels[name]
		if e.state == domain.StateConnected {
			primary = e
			primaryName = name
			break
		}
	}
	if primary == nil {
		for _, name := range activeTunnels {
			e := m.tunnels[name]
			if e.state == domain.StateConnecting || e.state == stateDisconnecting {
				primary = e
				primaryName = name
				break
			}
		}
	}
	// Check for error state tunnels if nothing else found.
	if primary == nil {
		for name, e := range m.tunnels {
			if e.state == domain.StateError {
				primary = e
				primaryName = name
				break
			}
		}
	}

	if primary == nil {
		m.mu.Unlock()
		return &ConnectionStatus{
			State:         domain.StateDisconnected,
			ActiveTunnels: activeTunnels,
		}
	}

	state := primary.state
	engine := primary.engine
	connectedAt := primary.connectedAt
	epoch := primary.counterEpoch
	_ = primaryName // used for logging only
	cfgName := ""
	if primary.cfg != nil {
		cfgName = primary.cfg.Name
	}
	m.mu.Unlock()

	switch state {
	case domain.StateConnecting, stateDisconnecting:
		return &ConnectionStatus{
			State:         state,
			TunnelName:    cfgName,
			ActiveTunnels: activeTunnels,
		}
	case domain.StateDisconnected:
		return &ConnectionStatus{
			State:         domain.StateDisconnected,
			ActiveTunnels: activeTunnels,
		}
	case domain.StateError:
		return &ConnectionStatus{
			State:         domain.StateError,
			TunnelName:    cfgName,
			ActiveTunnels: activeTunnels,
		}
	}

	// StateConnected — talk to wgctrl without holding m.mu.
	if engine == nil {
		return &ConnectionStatus{
			State:         domain.StateDisconnected,
			ActiveTunnels: activeTunnels,
		}
	}
	status, err := engine.sessionStatus(cfgName, connectedAt)
	if err != nil {
		slog.Warn("failed to get status", "error", err)
		return &ConnectionStatus{
			State:         domain.StateError,
			TunnelName:    cfgName,
			ActiveTunnels: activeTunnels,
		}
	}
	status.CounterEpoch = epoch
	status.ActiveTunnels = activeTunnels
	return status
}

// StatusFor returns the status of a specific tunnel by name.
func (m *Manager) StatusFor(name string) *ConnectionStatus {
	m.mu.Lock()
	entry, ok := m.tunnels[name]
	if !ok {
		m.mu.Unlock()
		return &ConnectionStatus{State: domain.StateDisconnected, TunnelName: name}
	}
	state := entry.state
	engine := entry.engine
	connectedAt := entry.connectedAt
	epoch := entry.counterEpoch
	cfgName := ""
	if entry.cfg != nil {
		cfgName = entry.cfg.Name
	}
	m.mu.Unlock()

	switch state {
	case domain.StateConnecting, stateDisconnecting:
		return &ConnectionStatus{State: state, TunnelName: cfgName}
	case domain.StateDisconnected:
		return &ConnectionStatus{State: domain.StateDisconnected, TunnelName: cfgName}
	case domain.StateError:
		return &ConnectionStatus{State: domain.StateError, TunnelName: cfgName}
	}

	if engine == nil {
		return &ConnectionStatus{State: domain.StateDisconnected, TunnelName: cfgName}
	}
	status, err := engine.sessionStatus(cfgName, connectedAt)
	if err != nil {
		return &ConnectionStatus{State: domain.StateError, TunnelName: cfgName}
	}
	status.CounterEpoch = epoch
	return status
}

// AllStatuses returns the status of every tunnel that has an entry.
func (m *Manager) AllStatuses() []*ConnectionStatus {
	m.mu.Lock()
	type snap struct {
		name        string
		state       domain.State
		engine      *Engine
		connectedAt time.Time
		cfgName     string
		epoch       string
	}
	var snaps []snap
	for name, e := range m.tunnels {
		cfgName := ""
		if e.cfg != nil {
			cfgName = e.cfg.Name
		}
		snaps = append(snaps, snap{name, e.state, e.engine, e.connectedAt, cfgName, e.counterEpoch})
	}
	m.mu.Unlock()

	var out []*ConnectionStatus
	for _, s := range snaps {
		switch s.state {
		case domain.StateConnecting, stateDisconnecting:
			out = append(out, &ConnectionStatus{State: s.state, TunnelName: s.cfgName})
		case domain.StateDisconnected:
			out = append(out, &ConnectionStatus{State: domain.StateDisconnected, TunnelName: s.cfgName})
		case domain.StateError:
			out = append(out, &ConnectionStatus{State: domain.StateError, TunnelName: s.cfgName})
		case domain.StateConnected:
			if s.engine == nil {
				out = append(out, &ConnectionStatus{State: domain.StateDisconnected, TunnelName: s.cfgName})
				continue
			}
			st, err := s.engine.sessionStatus(s.cfgName, s.connectedAt)
			if err != nil {
				out = append(out, &ConnectionStatus{State: domain.StateError, TunnelName: s.cfgName})
			} else {
				st.CounterEpoch = s.epoch
				out = append(out, st)
			}
		}
	}
	return out
}

// IsConnected returns true if ANY tunnel is fully established.
func (m *Manager) IsConnected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.tunnels {
		if e.state == domain.StateConnected {
			return true
		}
	}
	return false
}

// IsTunnelConnected returns true if the named tunnel is fully established.
func (m *Manager) IsTunnelConnected(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.tunnels[name]
	return ok && e.state == domain.StateConnected
}

// ResolvedEndpointIPs returns the union of committed endpoint IP addresses
// from all active engines. Returns nil if no tunnel is connected.
func (m *Manager) ResolvedEndpointIPs() []string {
	m.mu.Lock()
	var engines []*Engine
	for _, e := range m.tunnels {
		if e.engine != nil {
			engines = append(engines, e.engine)
		}
	}
	m.mu.Unlock()

	if len(engines) == 0 {
		return nil
	}
	var all []string
	for _, eng := range engines {
		all = append(all, eng.ResolvedEndpointIPs()...)
	}
	return all
}

// ResolvedEndpoints returns the union of committed endpoint ip:port pairs
// from all active engines. Returns nil if no tunnel is connected.
func (m *Manager) ResolvedEndpoints() []string {
	m.mu.Lock()
	var engines []*Engine
	for _, e := range m.tunnels {
		if e.engine != nil {
			engines = append(engines, e.engine)
		}
	}
	m.mu.Unlock()

	if len(engines) == 0 {
		return nil
	}
	var all []string
	for _, eng := range engines {
		all = append(all, eng.ResolvedEndpoints()...)
	}
	return all
}

// ActiveTunnel returns the name of the first connected (or connecting)
// tunnel, or "" if none. Kept for backward compatibility — callers that
// only support a single tunnel can use this.
func (m *Manager) ActiveTunnel() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := m.activeTunnelNamesLocked()
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// ActiveTunnels returns the names of all connected or connecting tunnels,
// sorted alphabetically for deterministic ordering.
func (m *Manager) ActiveTunnels() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeTunnelNamesLocked()
}

// activeTunnelNamesLocked returns sorted names of all active tunnels.
// Caller MUST hold m.mu.
func (m *Manager) activeTunnelNamesLocked() []string {
	var names []string
	for name, e := range m.tunnels {
		if e.state == domain.StateConnected || e.state == domain.StateConnecting || e.state == stateDisconnecting {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// ConnectedInterfaces returns lifecycle-owned state for firewall decisions.
// UAPI telemetry failures do not change whether the engine/interface exists.
func (m *Manager) ConnectedInterfaces() []*ConnectionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*ConnectionStatus
	for name, e := range m.tunnels {
		if e.state != domain.StateConnected || e.engine == nil {
			continue
		}
		out = append(out, &ConnectionStatus{State: domain.StateConnected, TunnelName: name, InterfaceName: e.engine.InterfaceName()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TunnelName < out[j].TunnelName })
	return out
}

// ResolvedEndpointsFor returns the committed permits owned by one interface.
// Sharing a union between interfaces would keep obsolete DDNS addresses
// permitted on the others after an update or disconnect.
func (m *Manager) ResolvedEndpointsFor(name string) []string {
	m.mu.Lock()
	entry := m.tunnels[name]
	if entry == nil || entry.state != domain.StateConnected || entry.engine == nil {
		m.mu.Unlock()
		return nil
	}
	engine := entry.engine
	m.mu.Unlock()
	return engine.ResolvedEndpoints()
}

// DDNS does not start a new accounting session. Only health probes need
// the commit timestamp, which never appears on the wire.
func (e *Engine) sessionStatus(name string, connectedAt time.Time) (*ConnectionStatus, error) {
	status, err := getStatusForEngine(e, name, connectedAt)
	if status != nil {
		e.endpointsMu.RLock()
		status.EndpointChangedAt = e.endpointChangedAt
		e.endpointsMu.RUnlock()
	}
	return status, err
}

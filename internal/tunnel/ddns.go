package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/network"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// DynamicPeer is a snapshot of one hostname endpoint. The epoch and the
// expected address make a delayed DNS answer useless after reconnection
// or a newer update. This value never goes over IPC.
type DynamicPeer struct {
	Hostname string
	// Endpoint is the address this manager last set, which owns the route
	// and the firewall permit.
	Endpoint netip.AddrPort
	// Roamed is where the device sends instead after the peer answered from
	// another address. DynamicPeers leaves it zero; see RoamedEndpoint. An
	// update applies only while the device still uses it.
	Roamed         netip.AddrPort
	name, epoch    string
	slot           int
	key            wgtypes.Key
	sameFamilyOnly bool
}

// SupportsAddress reports whether this data plane can move to the given
// address without disturbing its current sockets.
func (p DynamicPeer) SupportsAddress(ip netip.Addr) bool {
	return !p.sameFamilyOnly || p.Endpoint.Addr().Is4() == ip.Unmap().Is4()
}

var ErrEndpointChanged = errors.New("peer or tunnel session changed")

// HasConnectedSession checks a queued resolver job without polling device stats.
func (m *Manager) HasConnectedSession(name, epoch string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := m.tunnels[name]
	return entry != nil && entry.state == StateConnected && epoch != "" && entry.counterEpoch == epoch
}

func cachedEndpoint(value string) (netip.AddrPort, bool) {
	ep, err := netip.ParseAddrPort(value)
	if err != nil || ep.Port() == 0 {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port()), true
}

// DynamicPeers returns the hostname endpoints of this connected session.
func (m *Manager) DynamicPeers(name, epoch string) []DynamicPeer {
	m.mu.Lock()
	entry := m.tunnels[name]
	if entry == nil || entry.state != StateConnected || entry.engine == nil || entry.cfg == nil || epoch == "" || entry.counterEpoch != epoch {
		m.mu.Unlock()
		return nil
	}
	cfg, engine := entry.cfg, entry.engine
	m.mu.Unlock()
	// Engine caches contain exactly the configured peers with an endpoint,
	// in profile order. Listener-only peers consume no slot.
	endpoints := engine.ResolvedEndpoints()
	var result []DynamicPeer
	slot := 0
	for _, p := range cfg.Peers {
		if p.Endpoint == "" {
			continue
		}
		if slot >= len(endpoints) {
			return nil
		}
		i := slot
		slot++
		host, _, err := net.SplitHostPort(p.Endpoint)
		if err != nil || host == "" {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		ep, ok := cachedEndpoint(endpoints[i])
		if !ok {
			continue
		}
		key, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			continue
		}
		result = append(result, DynamicPeer{
			Hostname: host, Endpoint: ep, name: name, epoch: epoch, slot: i,
			key: key, sameFamilyOnly: engine.usesStandardUDP(),
		})
	}
	return result
}

// RoamedEndpoint returns the address the device uses for p if the peer moved
// away from p.Endpoint on its own, with the time of its last handshake.
func (m *Manager) RoamedEndpoint(p DynamicPeer) (netip.AddrPort, time.Time) {
	m.mu.Lock()
	entry := m.tunnels[p.name]
	if entry == nil || entry.engine == nil || entry.state != StateConnected || entry.counterEpoch != p.epoch {
		m.mu.Unlock()
		return netip.AddrPort{}, time.Time{}
	}
	engine := entry.engine
	m.mu.Unlock()
	peers, err := engine.livePeers()
	peer, ok := peers[p.key]
	if err != nil || !ok || peer.endpoint == p.Endpoint {
		return netip.AddrPort{}, time.Time{}
	}
	return peer.endpoint, peer.handshake
}

// endpointConflictLocked reports whether a host route to next would bypass a
// tunnel's own subnet, AllowedIPs or DNS server, or whether another active
// tunnel uses old or next as an endpoint.
func (m *Manager) endpointConflictLocked(owner *tunnelEntry, old, next netip.Addr) bool {
	for _, other := range m.tunnels {
		if other.state != StateConnected || other.engine == nil {
			continue
		}
		if other != owner {
			for _, s := range other.engine.ResolvedEndpointIPs() {
				ip, err := netip.ParseAddr(s)
				if err == nil && (ip.Unmap() == old || ip.Unmap() == next) {
					return true
				}
			}
		}
		if other.cfg == nil {
			continue
		}
		for _, s := range other.cfg.Interface.Address {
			if ip, ok := domain.AddressIP(s); ok && ip == next {
				return true
			}
			if subnet, err := netip.ParsePrefix(s); err == nil && subnet.Bits() > 0 && subnet.Contains(next) {
				return true
			}
		}
		for _, s := range other.cfg.Interface.ParseDNS().Servers {
			if ip, ok := domain.AddressIP(s); ok && ip == next {
				return true
			}
		}
		if other.cfg.Interface.RoutesDisabled() {
			continue
		}
		for _, p := range other.cfg.Peers {
			for _, s := range p.AllowedIPs {
				prefix, err := netip.ParsePrefix(s)
				if err == nil && prefix.Bits() > 0 && prefix.Contains(next) {
					return true
				}
			}
		}
	}
	return false
}

// beginEndpointChange reserves only this session. Disconnect waits for
// endpointDone, while status and other sessions remain available.
func (m *Manager) beginEndpointChange(p DynamicPeer, next netip.Addr) (*tunnelEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry := m.tunnels[p.name]
	if entry == nil || entry.engine == nil || entry.cfg == nil || entry.state != StateConnected || entry.counterEpoch != p.epoch || entry.endpointDone != nil {
		return nil, ErrEndpointChanged
	}
	if next != p.Endpoint.Addr() && m.endpointConflictLocked(entry, p.Endpoint.Addr(), next) {
		return nil, errors.New("new endpoint conflicts with active tunnel routes")
	}
	entry.endpointDone = make(chan struct{})
	return entry, nil
}

func (m *Manager) endEndpointChange(entry *tunnelEntry) {
	m.mu.Lock()
	close(entry.endpointDone)
	entry.endpointDone = nil
	m.mu.Unlock()
}

// EndpointPolicy is owned by the helper under its connection lock. Both
// callbacks are optional when the manager runs without a helper.
type EndpointPolicy struct {
	Current    func() bool
	SetPermits func(iface string, addresses, endpoints []string) error
}

// UpdatePeerEndpoint leaves the profile, interface, session counters and DNS
// configuration alone. The helper serializes firewall changes with connectMu.
// A permit replaces one interface's endpoint list without lifting the blockade.
func (m *Manager) UpdatePeerEndpoint(ctx context.Context, p DynamicPeer, next netip.Addr, policy EndpointPolicy) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	next = next.Unmap()
	// A roamed peer can be sent back to the address that already owns the
	// route and the permit. Only the device changes then.
	moved := next != p.Endpoint.Addr()
	expected := p.Endpoint
	if p.Roamed.IsValid() {
		expected = p.Roamed
	}
	if !next.IsGlobalUnicast() || next.Zone() != "" || !p.Endpoint.IsValid() || !moved && expected == p.Endpoint || !p.SupportsAddress(next) {
		return errors.New("invalid replacement endpoint")
	}
	e, err := m.beginEndpointChange(p, next)
	if err != nil {
		return err
	}
	defer m.endEndpointChange(e)
	routes, ok := e.netMgr.(network.EndpointSwitcher)
	if !ok {
		return errors.New("live endpoint routes unavailable")
	}
	engine := e.engine
	endpoints := engine.ResolvedEndpoints()
	if p.slot < 0 || p.slot >= len(endpoints) {
		return ErrEndpointChanged
	}
	if current, ok := cachedEndpoint(endpoints[p.slot]); !ok || current != p.Endpoint {
		return ErrEndpointChanged
	}
	target := netip.AddrPortFrom(next, p.Endpoint.Port())
	iface := engine.InterfaceName()
	full := e.cfg.IsFullTunnel()
	change := network.EndpointChange{
		Interface:  iface,
		Previous:   p.Endpoint.Addr(),
		Next:       next,
		FullTunnel: full && !e.cfg.Interface.RoutesDisabled(),
		Checkpoint: func(routes []string) error { return m.checkpointEndpoints(p.name, iface, routes) },
	}
	var sharedEndpoint bool
	for i, s := range endpoints {
		if i == p.slot {
			continue
		}
		if addr, ok := cachedEndpoint(s); ok {
			sharedEndpoint = sharedEndpoint || addr == p.Endpoint
			change.KeepPrevious = change.KeepPrevious || addr.Addr() == change.Previous
			change.AlreadyRouted = change.AlreadyRouted || addr.Addr() == next
		}
	}
	e.endpointMu.Lock()
	defer e.endpointMu.Unlock()
	live, err := engine.livePeerEndpoints()
	if err != nil {
		return err
	}
	if live[p.key] != expected {
		return ErrEndpointChanged
	}
	commit := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if policy.Current != nil && !policy.Current() {
			return ErrEndpointChanged
		}
		return m.switchPeer(ctx, e, p, target, endpoints, live, policy)
	}
	if !moved {
		return commit()
	}
	// Another roaming peer can depend on the host route or UDP permit that
	// would be retired. Only configured peers can keep these in place.
	for key, ep := range live {
		if key != p.key && ep.Addr() == change.Previous && (!change.KeepPrevious || ep == p.Endpoint && !sharedEndpoint) {
			return ErrEndpointChanged
		}
	}
	return routes.SwitchEndpoint(change, commit)
}

func (m *Manager) switchPeer(ctx context.Context, e *tunnelEntry, p DynamicPeer, target netip.AddrPort, old []string, observed map[wgtypes.Key]netip.AddrPort, policy EndpointPolicy) (err error) {
	engine := e.engine
	iface := engine.InterfaceName()
	updated := slices.Clone(old)
	updated[p.slot] = target.String()
	moved := !slices.Equal(updated, old)
	// Windows blocks recursive UDP on the tunnel adapter. Protect both
	// destinations during the change, then narrow the block after it commits.
	if moved && m.endpointProtector != nil && e.cfg.IsFullTunnel() {
		if err = m.endpointProtector.EnableEndpointProtection(iface, append(slices.Clone(old), target.String())); err != nil {
			return err
		}
		defer m.restoreEndpointProtection(e)
	}
	if permit := policy.SetPermits; moved && permit != nil {
		if err = permit(iface, e.cfg.Interface.Address, updated); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, permit(iface, e.cfg.Interface.Address, old))
			}
		}()
	}
	// The device can roam independently while a route or filter is installed.
	live, err := engine.livePeerEndpoints()
	if err != nil {
		return err
	}
	if !maps.Equal(live, observed) {
		return ErrEndpointChanged
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if policy.Current != nil && !policy.Current() {
		return ErrEndpointChanged
	}
	if err = engine.setPeerEndpoint(p.key, target); err != nil {
		return fmt.Errorf("updating peer endpoint: %w", err)
	}
	// An update-only request may silently skip a removed peer. A failed
	// read after a successful write is inconclusive, so keep the new route
	// rather than tearing it out from under a possibly committed device.
	if after, readErr := engine.livePeerEndpoints(); readErr == nil && after[p.key] != target {
		return ErrEndpointChanged
	}
	engine.endpointsMu.Lock()
	engine.resolvedEndpoints[p.slot] = target.String()
	engine.endpointChangedAt = time.Now()
	engine.endpointsMu.Unlock()
	return nil
}

// A failed narrowing transaction leaves both loop guards in place. Retry
// only while the same entry is alive, using the last committed addresses.
func (m *Manager) restoreEndpointProtection(e *tunnelEntry) {
	iface := e.engine.InterfaceName()
	err := m.endpointProtector.EnableEndpointProtection(iface, e.engine.ResolvedEndpoints())
	m.mu.Lock()
	e.protectionPending = err != nil
	m.mu.Unlock()
	if err != nil {
		slog.Warn("DDNS: retaining both endpoint loop guards until retry", "interface", iface, "error", err)
	}
}

// RetryEndpointProtection runs on the helper's firewall reconciliation tick.
// There is at most one full tunnel. Reserve it against concurrent teardown.
func (m *Manager) RetryEndpointProtection() {
	m.mu.Lock()
	for _, e := range m.tunnels {
		if e.protectionPending && e.state == StateConnected && e.endpointDone == nil {
			e.endpointDone = make(chan struct{})
			m.mu.Unlock()
			defer m.endEndpointChange(e)
			m.restoreEndpointProtection(e)
			return
		}
	}
	m.mu.Unlock()
}

func (m *Manager) checkpointEndpoints(name, iface string, routes []string) error {
	m.dnsCheckpointMu.Lock()
	defer m.dnsCheckpointMu.Unlock()
	data, err := os.ReadFile(filepath.Join(m.dataDir, tunnelStatesDir, stateFileName(name)))
	if err != nil {
		return err
	}
	var state ActiveTunnelState
	if err := json.Unmarshal(data, &state); err != nil {
		return err
	}
	if state.TunnelName != name || state.InterfaceName != iface {
		return ErrEndpointChanged
	}
	state.EndpointRoutes = routes
	return SaveActiveState(m.dataDir, &state)
}

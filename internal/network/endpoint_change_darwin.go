package network

import (
	"errors"
	"net"
	"net/netip"
	"slices"
)

// SwitchEndpoint holds routeMu, as route repair does, until WireGuard and
// lastEndpoints agree. The old host route stays in place during the switch.
func (m *DarwinManager) SwitchEndpoint(c EndpointChange, apply func() error) error {
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	m.mu.Lock()
	owned := slices.Clone(m.bypassEndpoints)
	pinned := m.lastUpstreamIface
	previousGateway := m.lastGatewayV4
	if c.Next.Is6() {
		previousGateway = m.lastGatewayV6
	}
	needsBypass := c.FullTunnel && ((c.Next.Is4() && m.lastHasV4Default) || (c.Next.Is6() && m.lastHasV6Default))
	m.mu.Unlock()

	op := endpointRoutes{
		owned: owned, key: netip.Addr.String,
		remove: func(ip netip.Addr) error {
			return m.removeBypasses(func(address string) bool { return address == ip.String() })
		},
		verify: func(ip netip.Addr) error {
			iface, err := net.InterfaceByName(c.Interface)
			if err != nil {
				return err
			}
			route, err := lookupEndpointRoute(ip.String())
			if err != nil {
				return err
			}
			if route.index == 0 || route.blocksTraffic() || route.loopsThrough(iface.Index) {
				return errors.New("new endpoint has no usable route outside the tunnel")
			}
			return nil
		},
	}
	if needsBypass {
		op.add = func(ip netip.Addr) error {
			gw, err := getDefaultGatewayFor(ip.Is6())
			if err != nil || gw == "" {
				return errors.New("no current gateway for new endpoint")
			}
			if previousGateway != "" && previousGateway != gw {
				return errors.New("physical gateway changed during endpoint update")
			}
			args := append([]string{"-q", "-n", "add"}, pinnedHostRoute(ip.String(), ip.Is6(), gw, pinned)...)
			// Never replace a pre-existing host route owned by another application.
			if err := run("route", args...); err != nil {
				return err
			}
			m.recordBypass(ip.String())
			return nil
		}
	}
	err := op.switchPeer(c, apply)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		if !c.KeepPrevious {
			m.lastEndpoints = slices.DeleteFunc(m.lastEndpoints, func(s string) bool { return s == c.Previous.String() })
		}
		if !slices.Contains(m.lastEndpoints, c.Next.String()) {
			m.lastEndpoints = append(m.lastEndpoints, c.Next.String())
		}
	}
	return err
}

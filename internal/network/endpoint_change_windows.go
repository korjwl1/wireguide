package network

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"

	"golang.org/x/sys/windows"
)

// Verify the forwarding decision, since an existing host route alone
// does not establish which adapter Windows will use for the new address.
func bestEndpointInterface(ip netip.Addr) (uint32, error) {
	var sa windows.Sockaddr = &windows.SockaddrInet6{Addr: ip.As16()}
	if ip.Is4() {
		sa = &windows.SockaddrInet4{Addr: ip.As4()}
	}
	var index uint32
	if err := windows.GetBestInterfaceEx(sa, &index); err != nil || index == 0 {
		return 0, errors.New("no usable route to the new endpoint")
	}
	return index, nil
}

// SwitchEndpoint keeps the physical adapter and next hop used at connect. A
// changed underlay is left to network-change recovery.
func (m *WindowsManager) SwitchEndpoint(c EndpointChange, apply func() error) error {
	if !c.FullTunnel {
		index, err := bestEndpointInterface(c.Next)
		if err != nil {
			return err
		}
		adapter, err := net.InterfaceByName(c.Interface)
		if err != nil || adapter.Index == int(index) {
			return errors.New("new endpoint has no usable route outside the tunnel")
		}
		return apply()
	}
	route := func(addr netip.Addr) (routeKey, net.IP) {
		key := routeKey{ifaceLuid: m.bypassPhysLuidV4, dest: net.IP(addr.AsSlice()), prefixLen: 32}
		gw := m.origGateway
		if addr.Is6() {
			key.ifaceLuid = m.bypassPhysLuidV6
			key.prefixLen = 128
			gw = m.origGatewayV6
		}
		return key, net.ParseIP(gw)
	}
	key, gw := route(c.Next)
	lookup := DefaultRouteV4LuidAndIndex
	if c.Next.Is6() {
		lookup = DefaultRouteV6LuidAndIndex
	}
	luid, index, current := lookup([]string{c.Interface})
	if luid == 0 || index == 0 || luid != key.ifaceLuid || gw == nil || !gw.Equal(current) {
		return errors.New("physical gateway changed during endpoint update")
	}
	ops := endpointRoutes{
		owned: m.bypassEndpoints, key: netip.Addr.String,
		// A failed save costs a leftover route after a crash at worst, so it
		// does not stop the endpoint change.
		save: func(owned []string) error {
			if c.Checkpoint == nil {
				return nil
			}
			if err := c.Checkpoint(m.bypassRecords(owned)); err != nil {
				slog.Warn("DDNS: endpoint routes not saved for crash recovery", "error", err)
			}
			return nil
		},
		add: func(netip.Addr) error { return AddIpForwardRoute(key.ifaceLuid, index, key.dest, key.prefixLen, gw, 1) },
		verify: func(netip.Addr) error {
			if len(VerifyIpForwardRoutes([]routeKey{key})) > 0 {
				return errors.New("new endpoint route not present")
			}
			best, err := bestEndpointInterface(c.Next)
			if err != nil || best != index {
				return errors.New("new endpoint route does not use the expected adapter")
			}
			return nil
		},
		remove: func(ip netip.Addr) error {
			old, gateway := route(ip)
			err := DeleteIpForwardRoute(old.ifaceLuid, 0, old.dest, old.prefixLen, gateway)
			if errors.Is(err, ErrRouteNotFound) {
				return nil
			}
			return err
		},
	}
	err := ops.switchPeer(c, apply)
	m.bypassEndpoints = ops.owned
	return err
}

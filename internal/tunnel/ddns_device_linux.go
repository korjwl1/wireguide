package tunnel

import (
	"errors"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// wgctrl updates by name. Check the original kernel link identity first,
// including the profile alias, so a reused name cannot target another link.
func (e *kernelEngine) endpointClient() (*wgctrl.Client, error) {
	if e.closed || e.link == nil {
		return nil, errors.New("kernel WireGuard interface is closed")
	}
	link, ok, err := e.link.backend.LinkByIndex(e.link.index)
	if err != nil {
		return nil, err
	}
	if !ok || link.Name != e.iface || link.Kind != "wireguard" || link.Alias != kernelOwnershipAlias(e.link.tunnel) {
		return nil, errors.New("kernel WireGuard interface changed")
	}
	return wgctrl.New()
}

func (e *kernelEngine) livePeers() (map[wgtypes.Key]livePeer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	client, err := e.endpointClient()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	dev, err := client.Device(e.iface)
	if err != nil {
		return nil, err
	}
	out := make(map[wgtypes.Key]livePeer, len(dev.Peers))
	for _, peer := range dev.Peers {
		if peer.Endpoint != nil {
			ap := peer.Endpoint.AddrPort()
			out[peer.PublicKey] = livePeer{netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), peer.LastHandshakeTime}
		}
	}
	return out, nil
}

func (e *kernelEngine) setPeerEndpoint(key wgtypes.Key, endpoint netip.AddrPort) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	client, err := e.endpointClient()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.ConfigureDevice(e.iface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: key, UpdateOnly: true, Endpoint: net.UDPAddrFromAddrPort(endpoint),
	}}})
}

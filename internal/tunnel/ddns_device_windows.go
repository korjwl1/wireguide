package tunnel

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func (e *kernelEngine) livePeers() (map[wgtypes.Key]livePeer, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.adapter == nil {
		return nil, errors.New("kernel WireGuard adapter is closed")
	}
	state, err := e.adapter.Snapshot()
	if err != nil {
		return nil, err
	}
	out := make(map[wgtypes.Key]livePeer, len(state.Peers))
	for _, peer := range state.Peers {
		if peer.Endpoint.IsValid() {
			out[peer.PublicKey] = livePeer{peer.Endpoint, peer.LastHandshake}
		}
	}
	return out, nil
}

func (e *kernelEngine) setPeerEndpoint(key wgtypes.Key, endpoint netip.AddrPort) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.adapter == nil {
		return errors.New("kernel WireGuard adapter is closed")
	}
	return e.adapter.SetPeerEndpoint(key, endpoint)
}

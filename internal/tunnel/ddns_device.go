package tunnel

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// livePeer is what the device reports for one peer with an endpoint. The
// handshake is zero if none completed.
type livePeer struct {
	endpoint  netip.AddrPort
	handshake time.Time
}

// In wireguard-go b3bc704ef0ee, StdNetBind.Send copies a new IPv6
// destination into a pooled IP before restoring its length from 4 to 16.
// Changing families can therefore break this or another peer. Keep this
// bind on its current families until the upstream send path is fixed.
// Kernel devices and the native Windows ring bind do not share that pool.
func (e *Engine) usesStandardUDP() bool {
	if e.kernel != nil {
		return false
	}
	bind := e.bind
	switch b := bind.(type) {
	case *routeGuardBind:
		bind = b.Bind
	case *guardedBind:
		bind = b.Bind
	}
	_, standard := bind.(*conn.StdNetBind)
	return standard
}

func (e *Engine) livePeerEndpoints() (map[wgtypes.Key]netip.AddrPort, error) {
	peers, err := e.livePeers()
	if err != nil {
		return nil, err
	}
	endpoints := make(map[wgtypes.Key]netip.AddrPort, len(peers))
	for key, peer := range peers {
		endpoints[key] = peer.endpoint
	}
	return endpoints, nil
}

func (e *Engine) livePeers() (map[wgtypes.Key]livePeer, error) {
	if e.kernel != nil {
		return e.kernel.livePeers()
	}
	if e.wgDevice == nil {
		return nil, errors.New("WireGuard device unavailable")
	}
	state, err := queryUAPIInProcess(e)
	if err != nil {
		return nil, err
	}
	// Unlike display stats, never act on a truncated response.
	if !strings.HasSuffix(state, "errno=0\n\n") {
		return nil, errors.New("incomplete peer snapshot")
	}
	peers := make(map[wgtypes.Key]livePeer)
	var key wgtypes.Key
	var inPeer bool
	var seconds int64
	for line := range strings.SplitSeq(state, "\n") {
		field, value, _ := strings.Cut(line, "=")
		switch field {
		case "public_key":
			if len(value) != hex.EncodedLen(len(key)) {
				return nil, errors.New("invalid peer identifier")
			}
			if _, err := hex.Decode(key[:], []byte(value)); err != nil {
				return nil, errors.New("invalid peer identifier")
			}
			inPeer = true
		case "endpoint":
			if !inPeer {
				continue
			}
			addr, err := netip.ParseAddrPort(value)
			if err != nil {
				return nil, errors.New("invalid peer endpoint")
			}
			peers[key] = livePeer{endpoint: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
		case "last_handshake_time_sec":
			if seconds, err = strconv.ParseInt(value, 10, 64); err != nil {
				return nil, errors.New("invalid peer handshake time")
			}
		case "last_handshake_time_nsec":
			nanos, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return nil, errors.New("invalid peer handshake time")
			}
			if peer, ok := peers[key]; ok && (seconds != 0 || nanos != 0) {
				peer.handshake = time.Unix(seconds, nanos)
				peers[key] = peer
			}
		}
	}
	return peers, nil
}

// A partial set cannot create a peer, alter AllowedIPs, or reset the device.
func (e *Engine) setPeerEndpoint(key wgtypes.Key, endpoint netip.AddrPort) error {
	if e.kernel != nil {
		return e.kernel.setPeerEndpoint(key, endpoint)
	}
	if e.wgDevice == nil {
		return errors.New("WireGuard device unavailable")
	}
	return e.wgDevice.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", hex.EncodeToString(key[:]), endpoint))
}

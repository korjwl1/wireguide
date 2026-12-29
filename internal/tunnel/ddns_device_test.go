package tunnel

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Real wireguard-go configuration over a memory TUN. No system interface,
// route, DNS setting or external peer is needed.
func ddnsDevice(t *testing.T) (*Engine, wgtypes.Key, wgtypes.Key) {
	t.Helper()
	bind := conn.NewStdNetBind()
	e := &Engine{ifaceName: "wg-demo", bind: bind, wgDevice: device.NewDevice(tuntest.NewChannelTUN().TUN(), bind, device.NewLogger(device.LogLevelSilent, ""))}
	t.Cleanup(e.Close)
	a, b := wgtypes.Key{1}, wgtypes.Key{2}
	cfg := fmt.Sprintf("public_key=%s\nendpoint=192.0.2.1:51820\nallowed_ip=10.0.0.1/32\npublic_key=%s\nendpoint=192.0.2.2:51821\nallowed_ip=10.0.0.2/32\n", hex.EncodeToString(a[:]), hex.EncodeToString(b[:]))
	if err := e.wgDevice.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	e.resolvedEndpoints = []string{"192.0.2.1:51820", "192.0.2.2:51821"}
	e.resolvedEndpointIPs = []string{"192.0.2.1", "192.0.2.2"}
	return e, a, b
}

func TestDDNSDeviceUpdatesJustOneExistingPeer(t *testing.T) {
	e, a, b := ddnsDevice(t)
	next := netip.MustParseAddrPort("[2001:db8::9]:51820")
	if err := e.setPeerEndpoint(a, next); err != nil {
		t.Fatal(err)
	}
	peers, err := e.livePeerEndpoints()
	if err != nil || len(peers) != 2 || peers[a] != next || peers[b].String() != "192.0.2.2:51821" {
		t.Fatalf("unexpected endpoints after update: count=%d err=%v", len(peers), err)
	}
	state, err := e.IpcGet()
	if err != nil || !strings.Contains(state, "allowed_ip=10.0.0.1/32") || !strings.Contains(state, "allowed_ip=10.0.0.2/32") {
		t.Fatal("peer routes changed", err)
	}
	if err := e.setPeerEndpoint(wgtypes.Key{3}, next); err != nil {
		t.Fatal(err)
	}
	peers, err = e.livePeerEndpoints()
	if err != nil || len(peers) != 2 {
		t.Fatal("endpoint update created a peer", err)
	}
}

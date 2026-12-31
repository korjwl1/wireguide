package tunnel

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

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

// Two wireguard-go devices over loopback: the handshake time belongs to the
// peer that completed it.
func TestLivePeersReportsHandshakePerPeer(t *testing.T) {
	keys := func() (wgtypes.Key, wgtypes.Key) {
		private, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		return private, private.PublicKey()
	}
	clientKey, clientPublic := keys()
	serverKey, serverPublic := keys()
	silent := wgtypes.Key{9}
	start := func(cfg string) (*device.Device, *tuntest.ChannelTUN) {
		memory := tuntest.NewChannelTUN()
		dev := device.NewDevice(memory.TUN(), conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		if err := dev.IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		return dev, memory
	}
	server, received := start(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.0.0.1/32\n", hex.EncodeToString(serverKey[:]), hex.EncodeToString(clientPublic[:])))
	state, err := server.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := strings.Cut(state, "listen_port=")
	port, _, _ = strings.Cut(port, "\n")
	client, sent := start(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:%s\nallowed_ip=10.0.0.2/32\npublic_key=%s\nendpoint=127.0.0.1:9\nallowed_ip=10.0.0.3/32\n",
		hex.EncodeToString(clientKey[:]), hex.EncodeToString(serverPublic[:]), port, hex.EncodeToString(silent[:])))
	before := time.Now().Add(-time.Second)
	sent.Outbound <- tuntest.Ping(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"))
	select {
	case <-received.Inbound:
	case <-time.After(10 * time.Second):
		t.Fatal("no traffic between the devices")
	}
	peers, err := (&Engine{wgDevice: client}).livePeers()
	if err != nil || len(peers) != 2 {
		t.Fatal(peers, err)
	}
	if at := peers[serverPublic].handshake; at.Before(before) || at.After(time.Now()) {
		t.Fatal("wrong handshake time", at)
	}
	if !peers[silent].handshake.IsZero() {
		t.Fatal("handshake reported for a silent peer")
	}
}

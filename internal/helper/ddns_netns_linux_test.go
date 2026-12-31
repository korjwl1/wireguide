package helper

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/firewall"
	"github.com/korjwl1/wireguide/internal/reconnect"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/tunnel"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Run explicitly in a disposable VM, as root, with ip, wg and nft:
//
//	unshare -n -m sh -c 'mount -t sysfs sysfs /sys && WIREGUIDE_TEST_DDNS_NETNS=1 ./helper.test -test.run DDNSInLinuxNetns'
//
// Both backends exercise real interface, policy route and firewall changes.
func TestDDNSInLinuxNetns(t *testing.T) {
	if os.Getenv("WIREGUIDE_TEST_DDNS_NETNS") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	answer := setupDDNSNetns(t)
	for _, backend := range []tunnel.BackendKind{tunnel.BackendKernel, tunnel.BackendUserspace} {
		t.Run(string(backend), func(t *testing.T) {
			answer.Store(1)
			run(t, "ip", "addr", "replace", "192.0.2.1/32", "dev", "lo")
			var transfer func(string)
			data := t.TempDir()
			h := &Helper{
				manager: tunnel.NewManager(data), firewall: firewall.NewPlatformFirewall(),
				activeCfgs: map[string]*domain.WireGuardConfig{}, userTunnelStore: storage.NewTunnelStore(t.TempDir()),
				killSwitchWanted: true, done: make(chan struct{}),
			}
			h.manager.SetBackend(backend)
			h.manager.SetEndpointProtector(h.firewall)
			h.monitor = reconnect.NewMonitor(h.manager, nil, nil, reconnect.DefaultConfig())
			t.Cleanup(func() { _ = h.firewall.Cleanup() })
			// Reports a change of the machine's own upstream. Nothing the
			// tunnels do here may count as one: it would reconnect them all.
			upstream := reconnect.NewNetworkChangeDetector()
			upstream.Start()
			t.Cleanup(upstream.Stop)
			for _, p := range []struct{ name, addr, endpoint, allowed string }{
				{"home", "10.8.0.1/32", "home.example.test:51820", "0.0.0.0/0"},
				{"work", "10.9.0.1/32", "192.0.2.7:51821", "10.9.0.2/32"},
			} {
				local, err := wgtypes.GeneratePrivateKey()
				if err != nil {
					t.Fatal(err)
				}
				remote, err := wgtypes.GeneratePrivateKey()
				if err != nil {
					t.Fatal(err)
				}
				if p.name == "home" {
					transfer = localDDNSPeer(t, remote, local.PublicKey())
				}
				cfg := &domain.WireGuardConfig{Name: p.name}
				cfg.Interface.PrivateKey = local.String()
				cfg.Interface.Address = []string{p.addr}
				cfg.Interface.MTU = 1400
				cfg.Peers = []domain.PeerConfig{{PublicKey: remote.PublicKey().String(), Endpoint: p.endpoint, AllowedIPs: []string{p.allowed}}}
				if err := h.userTunnelStore.Save(cfg); err != nil {
					t.Fatal(err)
				}
				if err := h.manager.Connect(cfg); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := h.manager.DisconnectTunnel(p.name); err != nil {
						t.Error(err)
					}
				})
				h.activeCfgs[p.name] = cfg
			}
			if err := h.reconcileKillSwitch(true, time.Now()); err != nil {
				t.Fatal(err)
			}
			h.monitor.Start()
			t.Cleanup(h.monitor.Stop)
			transfer("before DDNS")
			home, work := h.manager.StatusFor("home"), h.manager.StatusFor("work")
			if home.CounterEpoch == "" || work.CounterEpoch == "" {
				t.Fatal("missing live sessions")
			}
			sessions := []ddnsSession{{"home", home.CounterEpoch}}
			now := time.Now()
			watch := h.newDDNSWatch()
			watch.clock = func() time.Time { return now }
			run(t, "ip", "addr", "del", "192.0.2.1/32", "dev", "lo")
			run(t, "ip", "addr", "replace", "192.0.2.42/32", "dev", "lo")
			answer.Store(42)
			watch.poll(t.Context(), sessions)
			if len(watch.checks) != 0 {
				t.Fatal("job survived opt-out")
			}
			if err := h.userTunnelStore.UpdateMeta("home", func(meta *storage.TunnelMeta) { meta.DynamicDNS = true }); err != nil {
				t.Fatal(err)
			}
			watch.poll(t.Context(), sessions)
			verify := func(current, absent string) {
				t.Helper()
				rules := run(t, "nft", "list", "table", "inet", "wireguide")
				addr := netip.MustParseAddr(current)
				prefix := netip.PrefixFrom(addr, addr.BitLen()).String()
				routes := run(t, "ip", "-4", "route", "show", "table", "51820") +
					run(t, "ip", "-6", "route", "show", "table", "51820")
				live := run(t, "wg", "show", home.InterfaceName, "endpoints")
				if !strings.Contains(rules, "policy drop") || !strings.Contains(rules, "192.0.2.7") ||
					!strings.Contains(rules, current) || strings.Contains(rules, absent) ||
					!strings.Contains(routes, "throw "+current) || strings.Contains(routes, absent) ||
					!strings.Contains(live, net.JoinHostPort(current, "51820")) {
					t.Fatalf("inconsistent endpoint, nftables or route state for %s\n%s\n%s", current, rules, routes)
				}
				var found bool
				for _, state := range tunnel.LoadActiveState(data) {
					if state.TunnelName == "home" && state.InterfaceName == home.InterfaceName && slices.Equal(state.EndpointRoutes, []string{prefix}) {
						found = true
					}
				}
				if !found {
					t.Fatal("stale recovery journal")
				}
			}
			verify("192.0.2.1", "192.0.2.42")
			now = now.Add(ddnsConfirm)
			watch.poll(t.Context(), sessions)
			verify("192.0.2.42", "192.0.2.1")
			if err := h.reconcileKillSwitch(true, now); err != nil {
				t.Fatal(err)
			}
			verify("192.0.2.42", "192.0.2.1")
			transfer("after DDNS")
			updated := h.manager.StatusFor("home")
			if home.LastHandshakeTime.IsZero() || !home.LastHandshakeTime.Equal(updated.LastHandshakeTime) || updated.TxBytes <= home.TxBytes {
				t.Fatal("missing handshake, new handshake or reset traffic counters")
			}
			// The test underlay has no IPv6 gateway. Even if a DNS lookup
			// returns only AAAA, a throw route alone cannot transport UDP.
			peer := h.manager.DynamicPeers("home", home.CounterEpoch)[0]
			if err := h.applyDDNS(t.Context(), sessions[0], peer, netip.MustParseAddr("2001:db8::42")); err == nil {
				t.Fatal("switched to an unreachable address family")
			}
			verify("192.0.2.42", "2001:db8::42")
			transfer("after rollback")
			run(t, "ip", "addr", "replace", "2001:db8::42/128", "dev", "lo", "nodad")
			err := h.applyDDNS(t.Context(), sessions[0], peer, netip.MustParseAddr("2001:db8::42"))
			if backend == tunnel.BackendKernel {
				if err != nil {
					t.Fatal(err)
				}
				verify("2001:db8::42", "192.0.2.42")
			} else {
				if err == nil {
					t.Fatal("standard UDP bind switched address family")
				}
				verify("192.0.2.42", "2001:db8::42")
			}
			transfer("after alternate address family")
			// The peer moves on its own, then DNS catches up: the throw route
			// and the permit follow it. Later the hostname points back while
			// the peer is silent at the address it had moved to.
			roam := func(address string) {
				run(t, "wg", "set", home.InterfaceName, "peer", h.activeCfgs["home"].Peers[0].PublicKey, "endpoint", net.JoinHostPort(address, "51820"))
			}
			answered := h.manager.DynamicPeers("home", home.CounterEpoch)[0].Endpoint.Addr()
			run(t, "ip", "addr", "replace", "192.0.2.90/32", "dev", "lo")
			roam("192.0.2.90")
			transfer("while roamed")
			answer.Store(90)
			// Leave the settle time of the previous change behind.
			watch = h.newDDNSWatch()
			watch.clock = func() time.Time { return now }
			watch.poll(t.Context(), sessions)
			now = now.Add(ddnsConfirm)
			watch.poll(t.Context(), sessions)
			verify("192.0.2.90", answered.String())
			transfer("after DNS followed the peer")
			roam("192.0.2.91")
			peer = h.manager.DynamicPeers("home", home.CounterEpoch)[0]
			live, handshake := h.manager.RoamedEndpoint(peer)
			if live.String() != "192.0.2.91:51820" || handshake.IsZero() {
				t.Fatal("moved peer not reported", live, handshake)
			}
			if got := chooseDDNSTarget(tunnel.DynamicPeer{Endpoint: peer.Endpoint, Roamed: live}, handshake, time.Now(), []netip.Addr{peer.Endpoint.Addr()}); got.IsValid() {
				t.Fatal("overrode a peer that just answered")
			}
			peer.Roamed = live
			if err := h.applyDDNS(t.Context(), sessions[0], peer, peer.Endpoint.Addr()); err != nil {
				t.Fatal(err)
			}
			verify("192.0.2.90", "192.0.2.91")
			transfer("after leaving the silent address")
			run(t, "ip", "addr", "del", "192.0.2.90/32", "dev", "lo")
			run(t, "ip", "addr", "del", "192.0.2.42/32", "dev", "lo")
			run(t, "ip", "addr", "del", "2001:db8::42/128", "dev", "lo")
			if !h.manager.HasConnectedSession("home", home.CounterEpoch) || !h.manager.HasConnectedSession("work", work.CounterEpoch) ||
				!h.manager.StatusFor("home").ConnectedAt.Equal(home.ConnectedAt) || h.manager.StatusFor("home").EndpointChangedAt.IsZero() ||
				!strings.Contains(run(t, "wg", "show", work.InterfaceName, "endpoints"), "192.0.2.7:51821") {
				t.Fatal("session or other tunnel changed")
			}
			select {
			case <-upstream.ChangeChan():
				t.Fatal("a tunnel was taken for an upstream change")
			default:
			}
		})
	}
}

func run(t *testing.T, command string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), command, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v (%s)", command, args, err, out)
	}
	return string(out)
}

// setupDDNSNetns gives an empty network namespace an upstream interface and
// a resolver. Hostnames resolve to 192.0.2.N, where N is the value stored in
// the result.
func setupDDNSNetns(t *testing.T) *atomic.Uint32 {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
		t.Fatal("refusing to run outside an empty network namespace")
	}
	run(t, "ip", "link", "set", "lo", "up")
	run(t, "ip", "link", "add", "uplink0", "type", "dummy")
	// Interface types are read from /sys, which unshare -n alone leaves
	// showing the host's interfaces.
	if _, err := os.Stat("/sys/class/net/uplink0"); err != nil {
		t.Fatal("mount a sysfs of this network namespace on /sys first: ", err)
	}
	run(t, "ip", "addr", "add", "198.51.100.1/24", "dev", "uplink0")
	run(t, "ip", "link", "set", "uplink0", "up")
	run(t, "ip", "route", "add", "default", "dev", "uplink0")
	return localDDNSResolver(t)
}

// The remote peer only receives traffic in this network namespace. Its
// virtual IP input proves that authenticated packets still arrive after
// removing the old outer address from the host.
func localDDNSPeer(t *testing.T, privateKey, client wgtypes.Key) func(string) {
	t.Helper()
	memory := tuntest.NewChannelTUN()
	server := device.NewDevice(memory.TUN(), conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(server.Close)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=51820\npublic_key=%s\nallowed_ip=10.8.0.1/32\n", hex.EncodeToString(privateKey[:]), hex.EncodeToString(client[:]))
	if err := server.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	return func(payload string) {
		t.Helper()
		socket, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 8, 0, 1)}, &net.UDPAddr{IP: net.IPv4(10, 8, 0, 2), Port: 9527})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		if _, err := socket.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		// Earlier traffic, such as DNS queries into the tunnel, may be queued.
		timeout := time.After(4 * time.Second)
		for {
			select {
			case packet := <-memory.Inbound:
				if bytes.HasSuffix(packet, []byte(payload)) {
					return
				}
				t.Logf("skipped a packet starting with %x", packet[:min(len(packet), 28)])
			case <-timeout:
				t.Fatalf("did not receive test packet %q", payload)
			}
		}
	}
}

// The system resolver path is exercised through an in-namespace A record.
// No external DNS, resolver file or system network is needed.
func localDDNSResolver(t *testing.T) *atomic.Uint32 {
	t.Helper()
	var last atomic.Uint32
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", server.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = original })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true, RecursionDesired: q.RecursionDesired}, Questions: q.Questions}
			for _, question := range q.Questions {
				if question.Type == dnsmessage.TypeA {
					reply.Answers = append(reply.Answers, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1},
						Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(last.Load())}},
					})
				}
			}
			if data, err := reply.Pack(); err == nil {
				_, _ = server.WriteTo(data, from)
			}
		}
	}()
	return &last
}

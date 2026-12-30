package helper

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/firewall"
	"github.com/korjwl1/wireguide/internal/reconnect"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/tunnel"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The real loops with real timers, so each scenario takes up to five minutes.
// Run each in its own namespace, as in TestDDNSInLinuxNetns, by naming it in
// WIREGUIDE_TEST_DDNS_RECOVERY. They can run side by side:
//
//	moved      the peer has a new address and DNS is behind the dead tunnel
//	protected  the same with the kill switch on
//	idle       the peer is fine, only DNS behind the tunnel is gone
//
// The suffix -kernel uses the kernel engine instead of wireguard-go.
func TestDDNSRecoveryInLinuxNetns(t *testing.T) {
	scenario := os.Getenv("WIREGUIDE_TEST_DDNS_RECOVERY")
	if scenario == "" {
		t.Skip("requires an isolated Linux network namespace")
	}
	answer := setupDDNSNetns(t)
	run(t, "ip", "addr", "add", "192.0.2.1/32", "dev", "lo")
	answer.Store(1)

	// The interface and its control socket are named after the tunnel, and
	// network namespaces share the socket directory.
	name := "home-" + scenario
	scenario, kernel := strings.CutSuffix(scenario, "-kernel")
	h := &Helper{
		manager: tunnel.NewManager(t.TempDir()), firewall: firewall.NewPlatformFirewall(),
		activeCfgs: map[string]*domain.WireGuardConfig{}, userTunnelStore: storage.NewTunnelStore(t.TempDir()),
		killSwitchWanted: scenario == "protected", ksIntentKnown: true,
		done: make(chan struct{}), ddnsJobs: make(chan []ddnsSession, 1),
	}
	if kernel {
		h.manager.SetBackend(tunnel.BackendKernel)
	}
	h.manager.SetEndpointProtector(h.firewall)
	t.Cleanup(func() { _ = h.firewall.Cleanup() })

	// A connected tunnel captures DNS: queries go to a server behind it.
	outside := net.DefaultResolver.Dial
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if h.manager.StatusFor(name).State == domain.StateConnected {
			return (&net.Dialer{}).DialContext(ctx, "udp4", "10.8.0.2:53")
		}
		return outside(ctx, network, address)
	}

	local, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	transfer := localDDNSPeer(t, remote, local.PublicKey())
	cfg := &domain.WireGuardConfig{Name: name}
	cfg.Interface.PrivateKey = local.String()
	cfg.Interface.Address = []string{"10.8.0.1/32"}
	cfg.Interface.MTU = 1400
	cfg.Peers = []domain.PeerConfig{{PublicKey: remote.PublicKey().String(), Endpoint: "home.example.test:51820", AllowedIPs: []string{"0.0.0.0/0"}}}
	if err := h.userTunnelStore.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if err := h.userTunnelStore.UpdateMeta(name, func(meta *storage.TunnelMeta) { meta.DynamicDNS = true }); err != nil {
		t.Fatal(err)
	}
	if err := h.manager.Connect(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.manager.DisconnectTunnel(name) })
	h.activeCfgs[name] = cfg
	if err := h.reconcileKillSwitch(true, time.Now()); err != nil {
		t.Fatal(err)
	}
	transfer("before")
	first := h.manager.StatusFor(name)
	if scenario != "idle" {
		run(t, "ip", "addr", "del", "192.0.2.1/32", "dev", "lo")
		run(t, "ip", "addr", "add", "192.0.2.42/32", "dev", "lo")
		answer.Store(42)
	}

	h.monitor = reconnect.NewMonitor(h.manager, h.reconnectFn, nil, reconnect.DefaultConfig())
	h.monitor.SetFirewallCallbacks(h.suspendFirewall, h.resumeFirewall)
	h.monitor.SetHealthCheckFilter(h.handshakeHealthCheckFor)
	h.monitor.Start()
	t.Cleanup(h.monitor.Stop)
	t.Cleanup(func() { close(h.done) })
	go h.pingHealthLoop()
	go h.ddnsLoop()

	start := time.Now()
	for time.Since(start) < 5*time.Minute {
		time.Sleep(500 * time.Millisecond)
		if scenario == "protected" && !strings.Contains(run(t, "nft", "list", "table", "inet", "wireguide"), "policy drop") {
			t.Fatal("kill switch lifted after", time.Since(start))
		}
		st := h.manager.StatusFor(name)
		if st.CounterEpoch == first.CounterEpoch {
			continue
		}
		if scenario != "moved" {
			t.Fatal("reconnected after", time.Since(start), st.State)
		}
		if st.State != domain.StateConnected {
			continue
		}
		transfer("after")
		if got := h.manager.StatusFor(name).Endpoint; got != "192.0.2.42:51820" {
			t.Fatal("wrong address after recovery", got)
		}
		t.Log("recovered after", time.Since(start).Round(time.Second))
		time.Sleep(10 * time.Second)
		if !h.manager.HasConnectedSession(name, st.CounterEpoch) {
			t.Fatal("the recovered tunnel did not stay up")
		}
		return
	}
	h.ddnsMu.Lock()
	_, failing := h.ddnsOutages[name]
	h.ddnsMu.Unlock()
	last := h.manager.StatusFor(name)
	t.Logf("no reconnect in %s: handshake age %s, sent %d bytes, outage recorded %v",
		time.Since(start).Round(time.Second), time.Since(last.LastHandshakeTime).Round(time.Second), last.TxBytes-first.TxBytes, failing)
	if scenario == "moved" {
		t.Fatal("not recovered")
	}
	if scenario == "protected" && !failing {
		t.Fatal("scenario did not reach the point where the kill switch matters")
	}
	if scenario == "idle" {
		transfer("still connected")
	}
}

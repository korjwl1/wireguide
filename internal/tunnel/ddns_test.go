package tunnel

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/network"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type ddnsNetwork struct {
	mockNetworkManager
	change                       network.EndpointChange
	fail                         error
	staged, switched, rolledBack bool
}

func (n *ddnsNetwork) SwitchEndpoint(c network.EndpointChange, apply func() error) error {
	n.change = c
	if n.fail != nil {
		return n.fail
	}
	n.staged = true
	err := apply()
	n.switched = err == nil
	n.rolledBack = err != nil
	return err
}

func ddnsManager(t *testing.T) (*Manager, *tunnelEntry, *ddnsNetwork) {
	t.Helper()
	m := NewManager(t.TempDir())
	eng, a, b := ddnsDevice(t)
	netMgr := &ddnsNetwork{}
	cfg := &domain.WireGuardConfig{Name: "home", Peers: []domain.PeerConfig{
		{}, {PublicKey: a.String(), Endpoint: "home.example:51820", AllowedIPs: []string{"0.0.0.0/0"}},
		{PublicKey: b.String(), Endpoint: "192.0.2.2:51821", AllowedIPs: []string{"10.0.0.0/24"}},
	}}
	e := &tunnelEntry{engine: eng, netMgr: netMgr, state: StateConnected, counterEpoch: "epoch", cfg: cfg}
	m.tunnels["home"] = e
	return m, e, netMgr
}

func TestDDNSUpdateIsLiveAndSessionBound(t *testing.T) {
	m, e, n := ddnsManager(t)
	if len(m.DynamicPeers("home", "old")) != 0 {
		t.Fatal("old session was exposed")
	}
	peers := m.DynamicPeers("home", "epoch")
	if len(peers) != 1 || peers[0].Hostname != "home.example" || peers[0].Endpoint.String() != "192.0.2.1:51820" {
		t.Fatalf("unexpected hostname peer count %d", len(peers))
	}
	next := netip.MustParseAddr("192.0.2.42")
	var permitted []string
	permit := func(iface string, addresses, ep []string) error {
		if !n.staged || iface != "wg-demo" {
			t.Fatal("permit before routes")
		}
		permitted = slices.Clone(ep)
		return nil
	}
	if err := m.UpdatePeerEndpoint(context.Background(), peers[0], next, EndpointPolicy{SetPermits: permit}); err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.42:51820", "192.0.2.2:51821"}
	if !slices.Equal(m.ResolvedEndpointsFor("home"), want) || !slices.Equal(permitted, want) || !n.switched || !n.change.FullTunnel {
		t.Fatal("route/firewall/cache mismatch")
	}
	if e.cfg.Peers[1].Endpoint != "home.example:51820" || e.counterEpoch != "epoch" || e.state != StateConnected {
		t.Fatal("changed profile or replaced session")
	}
	if err := m.UpdatePeerEndpoint(context.Background(), peers[0], netip.MustParseAddr("192.0.2.43"), EndpointPolicy{SetPermits: permit}); err == nil {
		t.Fatal("accepted a stale answer")
	}
}

func TestDDNSFailureLeavesOldEndpoint(t *testing.T) {
	for _, tc := range []string{"session", "route", "firewall", "cancel", "roam", "overlap", "loopback", "multicast", "shared tunnel", "other endpoint", "interface subnet", "DNS server"} {
		t.Run(tc, func(t *testing.T) {
			m, e, n := ddnsManager(t)
			p := m.DynamicPeers("home", "epoch")[0]
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			next := netip.MustParseAddr("192.0.2.42")
			permit := func(string, []string, []string) error { return nil }
			switch tc {
			case "session":
				e.counterEpoch = "replacement"
			case "route":
				n.fail = errors.New("route unavailable")
			case "firewall":
				permit = func(string, []string, []string) error { return errors.New("filter rejected") }
			case "cancel":
				cancel()
			case "roam":
				if err := e.engine.setPeerEndpoint(p.key, netip.MustParseAddrPort("192.0.2.66:51820")); err != nil {
					t.Fatal(err)
				}
			case "overlap":
				next = netip.MustParseAddr("10.0.0.4")
			case "loopback":
				next = netip.MustParseAddr("127.0.0.1")
			case "multicast":
				next = netip.MustParseAddr("ff02::1")
			case "interface subnet":
				e.cfg.Interface.Address = []string{"192.0.2.8/24"}
			case "DNS server":
				e.cfg.Interface.DNS = []string{next.String(), "~vpn.test"}
			case "other endpoint":
				m.tunnels["other"] = &tunnelEntry{state: StateConnected, engine: &Engine{resolvedEndpoints: []string{netip.AddrPortFrom(next, 51820).String()}}}
			case "shared tunnel":
				m.tunnels["other"] = &tunnelEntry{state: StateConnected, engine: &Engine{resolvedEndpoints: []string{p.Endpoint.String()}}}
			}
			if err := m.UpdatePeerEndpoint(ctx, p, next, EndpointPolicy{SetPermits: permit}); err == nil {
				t.Fatal("expected refusal")
			}
			if n.switched || e.engine.ResolvedEndpoints()[0] != p.Endpoint.String() {
				t.Fatal("cached endpoint changed")
			}
			if tc == "firewall" && !n.rolledBack {
				t.Fatal("did not unwind new route")
			}
			live, err := e.engine.livePeerEndpoints()
			if err != nil || live[p.key].Addr() == next {
				t.Fatal("device changed despite failed precondition", err)
			}
		})
	}
}

type testLoopGuard struct {
	sets   [][]string
	failAt int
}

func (g *testLoopGuard) EnableEndpointProtection(_ string, ep []string) error {
	g.sets = append(g.sets, slices.Clone(ep))
	if len(g.sets) == g.failAt {
		return errors.New("guard transaction failed")
	}
	return nil
}
func (*testLoopGuard) DisableEndpointProtection(string) error { return nil }

type ddnsDriver struct {
	*fakeKernelBackend
	peers        map[wgtypes.Key]netip.AddrPort
	handshake    time.Time
	fail, ignore bool
}

func (d *ddnsDriver) livePeers() (map[wgtypes.Key]livePeer, error) {
	out := make(map[wgtypes.Key]livePeer)
	for key, endpoint := range d.peers {
		out[key] = livePeer{endpoint, d.handshake}
	}
	return out, nil
}

func (d *ddnsDriver) setPeerEndpoint(key wgtypes.Key, ep netip.AddrPort) error {
	if d.fail {
		return errors.New("write failed")
	}
	if !d.ignore {
		d.peers[key] = ep
	}
	return nil
}

func TestDDNSDriverRollbackAndGuardRetry(t *testing.T) {
	for _, tc := range []string{"write", "ignored", "opt out", "roaming", "another peer roams", "guard stage", "guard cleanup", "guard rollback"} {
		t.Run(tc, func(t *testing.T) {
			m, e, n := ddnsManager(t)
			p := m.DynamicPeers("home", "epoch")[0]
			peerSet, err := e.engine.livePeerEndpoints()
			if err != nil {
				t.Fatal(err)
			}
			driver := &ddnsDriver{fakeKernelBackend: &fakeKernelBackend{}, peers: peerSet, fail: tc == "write" || tc == "guard rollback", ignore: tc == "ignored"}
			e.engine.kernel = driver
			t.Cleanup(func() { e.engine.kernel = nil })
			old := e.engine.ResolvedEndpoints()
			next := netip.MustParseAddr("192.0.2.42")
			guard := &testLoopGuard{}
			if tc == "guard stage" {
				guard.failAt = 1
			}
			if tc == "guard cleanup" || tc == "guard rollback" {
				guard.failAt = 2
			}
			m.SetEndpointProtector(guard)
			var permits [][]string
			policy := EndpointPolicy{
				Current: func() bool { return tc != "opt out" || !n.staged },
				SetPermits: func(_ string, _ []string, endpoints []string) error {
					permits = append(permits, slices.Clone(endpoints))
					if tc == "roaming" {
						driver.peers[p.key] = netip.MustParseAddrPort("192.0.2.90:51820")
					}
					if tc == "another peer roams" {
						for key := range driver.peers {
							if key != p.key {
								driver.peers[key] = p.Endpoint
							}
						}
					}
					return nil
				},
			}
			err = m.UpdatePeerEndpoint(t.Context(), p, next, policy)
			success := tc == "guard cleanup"
			if success != (err == nil) || n.switched != success || n.rolledBack == success {
				t.Fatalf("err=%v switched=%v rolledBack=%v", err, n.switched, n.rolledBack)
			}
			expected := old
			if success {
				expected = []string{"192.0.2.42:51820", old[1]}
			}
			if !slices.Equal(e.engine.ResolvedEndpoints(), expected) {
				t.Fatal("incorrect cached endpoint")
			}
			if tc == "guard stage" || tc == "opt out" {
				if len(permits) != 0 {
					t.Fatal("unexpected permit update")
				}
				return
			}
			if len(permits) == 0 || !slices.Equal(permits[len(permits)-1], expected) || !slices.Contains(guard.sets[0], old[0]) || !slices.Contains(guard.sets[0], "192.0.2.42:51820") {
				t.Fatal("lost prior firewall state")
			}
			m.RetryEndpointProtection()
			m.RetryEndpointProtection()
			wantCalls := 2
			if guard.failAt == 2 {
				wantCalls++
			}
			if len(guard.sets) != wantCalls || !slices.Equal(guard.sets[len(guard.sets)-1], expected) {
				t.Fatal("cleanup did not converge to committed guard set", guard.sets)
			}
		})
	}
}

func TestDDNSRecoveryCheckpointPreservesUnrelatedState(t *testing.T) {
	m := NewManager(t.TempDir())
	s := ActiveTunnelState{TunnelName: "home", InterfaceName: "wg1", Table: "51000", FwMark: "51001", FullTunnel: true, KernelIfindex: 554,
		DNSServers: []string{"10.0.0.1"}, DNSMode: DNSModeGlobal, PreModDNS: map[string][]string{"LAN": {"10.0.0.2"}}, PreModSearch: map[string][]string{"LAN": {"home.test"}}}
	if err := SaveActiveState(m.dataDir, &s); err != nil {
		t.Fatal(err)
	}
	if err := m.checkpointEndpoints("home", "replaced", nil); !errors.Is(err, ErrEndpointChanged) {
		t.Fatal(err)
	}
	s.EndpointRoutes = []string{"192.0.2.3/32", "2001:db8::1/128"}
	if err := m.checkpointEndpoints("home", "wg1", s.EndpointRoutes); err != nil {
		t.Fatal(err)
	}
	got := LoadActiveState(m.dataDir)
	if len(got) != 1 || !reflect.DeepEqual(*got[0], s) {
		t.Fatalf("restore state changed: %+v", got)
	}
}

func TestDDNSUpdateSerializesTeardownAndKeepsStatusReadable(t *testing.T) {
	m, _, _ := ddnsManager(t)
	p := m.DynamicPeers("home", "epoch")[0]
	ready, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	commit := make(chan error, 1)
	go func() {
		commit <- m.UpdatePeerEndpoint(t.Context(), p, netip.MustParseAddr("192.0.2.42"), EndpointPolicy{SetPermits: func(string, []string, []string) error {
			close(ready)
			<-release
			return nil
		}})
	}()
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("permit not reached")
	}
	for range 20 {
		if !m.HasConnectedSession("home", "epoch") || !slices.Equal(m.ResolvedEndpointsFor("home"), []string{"192.0.2.1:51820", "192.0.2.2:51821"}) {
			t.Fatal("read half committed state")
		}
	}
	if err := m.UpdatePeerEndpoint(t.Context(), p, netip.MustParseAddr("192.0.2.43"), EndpointPolicy{}); !errors.Is(err, ErrEndpointChanged) {
		t.Fatal("second writer was not excluded", err)
	}
	disconnected := make(chan error, 1)
	go func() { disconnected <- m.DisconnectTunnel("home") }()
	select {
	case err := <-disconnected:
		t.Fatal("teardown overtook update", err)
	case <-time.After(20 * time.Millisecond):
	}
	resume()
	if err := <-commit; err != nil {
		t.Fatal(err)
	}
	if err := <-disconnected; err != nil {
		t.Fatal(err)
	}
	if m.HasConnectedSession("home", "epoch") {
		t.Fatal("disconnect lost")
	}
}

func TestDDNSRoamedPeerStillUsesOldRouteOrPermit(t *testing.T) {
	for _, sharedRoute := range []bool{false, true} {
		m, e, n := ddnsManager(t)
		p := m.DynamicPeers("home", "epoch")[0]
		key, err := wgtypes.ParseKey(e.cfg.Peers[2].PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if sharedRoute {
			e.engine.resolvedEndpoints[1] = "192.0.2.1:51821"
		}
		if err := e.engine.setPeerEndpoint(key, p.Endpoint); err != nil {
			t.Fatal(err)
		}
		err = m.UpdatePeerEndpoint(t.Context(), p, netip.MustParseAddr("192.0.2.42"), EndpointPolicy{})
		if !errors.Is(err, ErrEndpointChanged) || n.staged {
			t.Fatalf("retired a roaming peer's route or permit (shared route %v): %v", sharedRoute, err)
		}
	}
}

func TestDDNSRoamedPeerUpdates(t *testing.T) {
	set, roamed := netip.MustParseAddrPort("192.0.2.1:51820"), netip.MustParseAddrPort("192.0.2.66:51820")
	for _, tc := range []struct {
		label      string
		next       string
		routeMoves bool
	}{
		{"back to the configured address", "192.0.2.1", false},
		{"DNS caught up with the peer", "192.0.2.66", true},
		{"third address", "192.0.2.42", true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			m, e, n := ddnsManager(t)
			p := m.DynamicPeers("home", "epoch")[0]
			if live, _ := m.RoamedEndpoint(p); live.IsValid() {
				t.Fatal("peer has not moved")
			}
			handshake := time.Unix(1_800_000_000, 0)
			driver := &ddnsDriver{fakeKernelBackend: &fakeKernelBackend{}, handshake: handshake, peers: map[wgtypes.Key]netip.AddrPort{p.key: roamed}}
			e.engine.kernel = driver
			t.Cleanup(func() { e.engine.kernel = nil })
			live, at := m.RoamedEndpoint(p)
			if live != roamed || !at.Equal(handshake) {
				t.Fatal("roaming not reported", live, at)
			}
			guard := &testLoopGuard{}
			m.SetEndpointProtector(guard)
			permits := 0
			policy := EndpointPolicy{SetPermits: func(string, []string, []string) error { permits++; return nil }}
			next := netip.MustParseAddr(tc.next)
			if err := m.UpdatePeerEndpoint(t.Context(), p, next, policy); err == nil {
				t.Fatal("moved a roamed peer without knowing where it is")
			}
			p.Roamed = netip.MustParseAddrPort("192.0.2.67:51820")
			if err := m.UpdatePeerEndpoint(t.Context(), p, next, policy); !errors.Is(err, ErrEndpointChanged) {
				t.Fatal("applied an answer for an earlier address", err)
			}
			if driver.peers[p.key] != roamed || permits != 0 || n.staged {
				t.Fatal("refused update changed something")
			}
			p.Roamed = roamed
			if err := m.UpdatePeerEndpoint(t.Context(), p, next, policy); err != nil {
				t.Fatal(err)
			}
			want := netip.AddrPortFrom(next, set.Port())
			if driver.peers[p.key] != want || e.engine.ResolvedEndpoints()[0] != want.String() || e.engine.endpointChangedAt.IsZero() {
				t.Fatal("peer not updated", driver.peers, e.engine.ResolvedEndpoints())
			}
			if n.switched != tc.routeMoves || (permits == 1) != tc.routeMoves || (len(guard.sets) == 2) != tc.routeMoves {
				t.Fatalf("route=%v permits=%d guards=%d", n.switched, permits, len(guard.sets))
			}
			if tc.routeMoves && n.change.Previous != set.Addr() {
				t.Fatal("must retire the route of the configured address", n.change.Previous)
			}
			if live, _ := m.RoamedEndpoint(m.DynamicPeers("home", "epoch")[0]); live.IsValid() {
				t.Fatal("still counted as roamed")
			}
		})
	}
}

func TestDDNSPeersSharingOneHostnameKeepPortsAndRoutes(t *testing.T) {
	m, e, n := ddnsManager(t)
	e.cfg.Peers[2].Endpoint = "home.example:51821"
	key, err := wgtypes.ParseKey(e.cfg.Peers[2].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	second := netip.MustParseAddrPort("192.0.2.1:51821")
	if err := e.engine.setPeerEndpoint(key, second); err != nil {
		t.Fatal(err)
	}
	e.engine.resolvedEndpoints[1] = second.String()
	peers := m.DynamicPeers("home", "epoch")
	if len(peers) != 2 {
		t.Fatal(len(peers))
	}
	next := netip.MustParseAddr("192.0.2.42")
	for i, p := range peers {
		if err := m.UpdatePeerEndpoint(t.Context(), p, next, EndpointPolicy{}); err != nil {
			t.Fatal(err)
		}
		if n.change.KeepPrevious != (i == 0) || n.change.AlreadyRouted != (i == 1) {
			t.Fatal("incorrect lifetime for shared host route", i)
		}
	}
	if !slices.Equal(m.ResolvedEndpointsFor("home"), []string{"192.0.2.42:51820", "192.0.2.42:51821"}) {
		t.Fatal("lost a peer port")
	}
}

func TestDDNSCanonicalIPv6Snapshot(t *testing.T) {
	m, e, _ := ddnsManager(t)
	p := m.DynamicPeers("home", "epoch")[0]
	addr := netip.MustParseAddrPort("[2001:db8::1]:51820")
	if err := e.engine.setPeerEndpoint(p.key, addr); err != nil {
		t.Fatal(err)
	}
	e.engine.resolvedEndpoints[0] = "[2001:0db8::1]:51820"
	p = m.DynamicPeers("home", "epoch")[0]
	if err := m.UpdatePeerEndpoint(t.Context(), p, netip.MustParseAddr("2001:db8::42"), EndpointPolicy{}); err != nil {
		t.Fatal(err)
	}
}

func TestDDNSStandardUDPRejectsFamilyChangeBeforeRouting(t *testing.T) {
	m, e, n := ddnsManager(t)
	for _, b := range []string{"standard", "macOS", "Windows fallback"} {
		t.Run(b, func(t *testing.T) {
			base := e.engine.bind
			t.Cleanup(func() { e.engine.bind = base })
			switch b {
			case "macOS":
				e.engine.bind = &routeGuardBind{Bind: base}
			case "Windows fallback":
				e.engine.bind = &guardedBind{Bind: base}
			}
			peer := m.DynamicPeers("home", "epoch")[0]
			if err := m.UpdatePeerEndpoint(t.Context(), peer, netip.MustParseAddr("2001:db8::9"), EndpointPolicy{}); err == nil || n.staged {
				t.Fatal("accepted unsafe family switch")
			}
		})
	}
}

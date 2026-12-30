package helper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/healthcheck"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/tunnel"
)

func notRoamed(tunnel.DynamicPeer) (netip.AddrPort, time.Time) { return netip.AddrPort{}, time.Time{} }
func ignoreDNS(ddnsSession) func(bool)                         { return func(bool) {} }

func TestDDNSChoose(t *testing.T) {
	current := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		label     string
		addresses []string
		want      string
	}{
		{"empty", nil, ""},
		{"order only", []string{"192.0.2.2", "192.0.2.1"}, ""},
		{"mapped", []string{"192.0.2.2", "::ffff:192.0.2.1"}, ""},
		{"family", []string{"2001:db8::1", "192.0.2.3", "192.0.2.2"}, "192.0.2.2"},
		{"other family", []string{"2001:db8::12"}, "2001:db8::12"},
		{"unusable", []string{"0.0.0.0", "127.0.0.1", "::", "::1", "fe80::1%en0", "224.0.0.1", "255.255.255.255"}, ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var answers []netip.Addr
			for _, s := range tc.addresses {
				answers = append(answers, netip.MustParseAddr(s))
			}
			got := chooseDDNSAddress(current, answers)
			if tc.want == "" && got.IsValid() || tc.want != "" && got.String() != tc.want {
				t.Fatalf("got %s want %q", got, tc.want)
			}
		})
	}
}

func TestDDNSRoamedPeerTarget(t *testing.T) {
	now := time.Unix(2100000, 0)
	const set, roamed, other = "192.0.2.1", "192.0.2.9", "192.0.2.30"
	for _, tc := range []struct {
		label     string
		live      string // empty: not roamed
		handshake time.Duration
		answers   []string
		want      string
	}{
		{"not roamed", "", time.Hour, []string{other}, other},
		{"alive elsewhere, DNS unchanged", roamed + ":51820", time.Minute, []string{set}, ""},
		{"alive elsewhere, DNS says third address", roamed + ":51820", time.Minute, []string{other}, ""},
		{"DNS follows the peer", roamed + ":51820", time.Minute, []string{"::ffff:" + roamed}, roamed},
		{"DNS follows, peer silent", roamed + ":51820", time.Hour, []string{roamed}, roamed},
		{"new address went silent, DNS unchanged", roamed + ":51820", time.Hour, []string{other, set}, set},
		{"new address went silent, DNS moved", roamed + ":51820", time.Hour, []string{other}, other},
		{"NAT port alive", set + ":40000", time.Minute, []string{set}, ""},
		{"NAT port went silent", set + ":40000", time.Hour, []string{set}, set},
		{"other port, DNS follows, alive", roamed + ":40000", time.Minute, []string{roamed}, ""},
		{"other port, DNS follows, silent", roamed + ":40000", time.Hour, []string{roamed}, roamed},
	} {
		t.Run(tc.label, func(t *testing.T) {
			peer := tunnel.DynamicPeer{Endpoint: netip.MustParseAddrPort(set + ":51820")}
			if tc.live != "" {
				peer.Roamed = netip.MustParseAddrPort(tc.live)
			}
			var answers []netip.Addr
			for _, s := range tc.answers {
				answers = append(answers, netip.MustParseAddr(s))
			}
			got := chooseDDNSTarget(peer, now.Add(-tc.handshake), now, answers)
			if tc.want == "" && got.IsValid() || tc.want != "" && got.String() != tc.want {
				t.Fatalf("got %s want %q", got, tc.want)
			}
		})
	}
}

// The update names the address the peer roamed to, so a later move of the
// peer cancels it.
func TestDDNSWatchReplacesSilentRoamedAddress(t *testing.T) {
	now := time.Unix(2100000, 0)
	peer := tunnel.DynamicPeer{Hostname: "vpn.example", Endpoint: netip.MustParseAddrPort("192.0.2.1:51820")}
	roamed, updates := netip.MustParseAddrPort("192.0.2.9:51820"), 0
	w := ddnsWatch{
		clock:   func() time.Time { return now },
		peers:   func(ddnsSession) []tunnel.DynamicPeer { return []tunnel.DynamicPeer{peer} },
		allowed: func(ddnsSession) bool { return true },
		observe: ignoreDNS,
		roamed: func(p tunnel.DynamicPeer) (netip.AddrPort, time.Time) {
			if p != peer {
				t.Fatal("wrong peer")
			}
			return roamed, now.Add(-time.Hour)
		},
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{peer.Endpoint.Addr()}, nil
		},
		apply: func(_ context.Context, _ ddnsSession, p tunnel.DynamicPeer, ip netip.Addr) error {
			if p.Roamed != roamed || p.Endpoint != peer.Endpoint || ip != peer.Endpoint.Addr() {
				t.Fatal("incorrect update", p, ip)
			}
			updates++
			return nil
		},
	}
	w.poll(t.Context(), []ddnsSession{{"home", "epoch"}})
	now = now.Add(ddnsConfirm)
	w.poll(t.Context(), []ddnsSession{{"home", "epoch"}})
	if updates != 1 {
		t.Fatal("silent address kept", updates)
	}
}

// Only a tunnel cut off from both its peer and DNS may be reconnected, and
// never at the price of a protection the user turned on.
func TestDDNSStrandedTunnelNeedsProofAndNoProtection(t *testing.T) {
	old := time.Now().Add(-time.Hour)
	type scene struct {
		h        *Helper
		status   *tunnel.ConnectionStatus
		answered bool
		meta     storage.TunnelMeta
	}
	for _, tc := range []struct {
		label         string
		before, after func(*scene)
		want          bool
	}{
		{"unanswered", nil, nil, true},
		{"never connected to the peer", func(s *scene) { s.status.LastHandshakeTime = time.Time{} }, nil, true},
		{"DNS answered", func(s *scene) { s.answered = true }, nil, false},
		{"session was still valid", func(s *scene) { s.status.LastHandshakeTime = time.Now().Add(-time.Minute) }, nil, false},
		{"idle", nil, func(s *scene) { s.status.TxBytes = 1000 }, false},
		{"one packet lost", nil, func(s *scene) { s.status.TxBytes = 1000 + 2*148 }, false},
		{"peer answered", nil, func(s *scene) { s.status.LastHandshakeTime = time.Now() }, false},
		{"reconnected meanwhile", nil, func(s *scene) { s.status.CounterEpoch = "next" }, false},
		{"kill switch wanted", nil, func(s *scene) { s.h.killSwitchWanted = true }, false},
		{"kill switch active", nil, func(s *scene) { dnsFW(s.h).killSwitch = true }, false},
		{"DNS protection", nil, func(s *scene) { s.h.dnsProtectionWanted = true }, false},
		{"DDNS off", nil, func(s *scene) { s.meta.DynamicDNS = false }, false},
		{"health check off for this tunnel", nil, func(s *scene) { s.meta.HealthCheck = healthcheck.OverrideOff }, false},
		{"health check on, kill switch wanted", nil, func(s *scene) {
			s.meta.HealthCheck, s.h.killSwitchWanted = healthcheck.OverrideOn, true
		}, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			h := newPendingTestHelper(t, "home")
			s := scene{h: h, meta: storage.TunnelMeta{DynamicDNS: true},
				status: &tunnel.ConnectionStatus{TunnelName: "home", CounterEpoch: "epoch", LastHandshakeTime: old, TxBytes: 1000}}
			previous := ddnsStatus
			ddnsStatus = func(*Helper, string) *tunnel.ConnectionStatus { copied := *s.status; return &copied }
			t.Cleanup(func() { ddnsStatus = previous })
			if tc.before != nil {
				tc.before(&s)
			}
			done := h.observeDDNS(ddnsSession{"home", "epoch"})
			done(s.answered)
			s.status.TxBytes = 1000 + ddnsUnanswered
			if tc.after != nil {
				tc.after(&s)
			}
			if err := h.userTunnelStore.UpdateMeta("home", func(m *storage.TunnelMeta) { *m = s.meta }); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got := h.handshakeHealthCheckFor("home", false); got != tc.want {
					t.Fatalf("reconnect allowed = %v, want %v", got, tc.want)
				}
			}
			// The next successful lookup withdraws the permission.
			h.observeDDNS(ddnsSession{"home", "epoch"})(true)
			if h.ddnsStranded("home") {
				t.Fatal("still stranded after DNS answered")
			}
		})
	}
}

func TestDDNSWatchRequiresConfirmationAndFreshSession(t *testing.T) {
	for _, scenario := range []string{"success", "reordered", "current returns", "changed again", "DNS error", "disabled", "removed", "reconnected", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Unix(2100000, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sessions := []ddnsSession{{"home", "epoch"}}
			a, b, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
			answers := []netip.Addr{c, b}
			var fail error
			var lookups, updates int
			enabled := true
			w := ddnsWatch{
				clock: func() time.Time { return now },
				peers: func(ddnsSession) []tunnel.DynamicPeer {
					return []tunnel.DynamicPeer{{Hostname: "vpn.example", Endpoint: netip.AddrPortFrom(a, 51820)}}
				},
				roamed:  notRoamed,
				observe: ignoreDNS,
				allowed: func(ddnsSession) bool { return enabled },
				lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
					if host != "vpn.example" {
						t.Fatal(host)
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Fatal("missing DNS deadline")
					}
					lookups++
					if lookups == 2 {
						switch scenario {
						case "disabled":
							enabled = false
						case "cancelled":
							cancel()
						}
					}
					return answers, fail
				},
				apply: func(_ context.Context, s ddnsSession, p tunnel.DynamicPeer, ip netip.Addr) error {
					if s.epoch != "epoch" || p.Endpoint.Addr() != a || ip != b {
						t.Fatal("stale/incorrect update")
					}
					updates++
					return nil
				},
			}
			w.poll(ctx, sessions)
			now = now.Add(time.Second)
			w.poll(ctx, sessions)
			if updates != 0 || lookups != 1 {
				t.Fatalf("did not wait for confirmation: %d %d", updates, lookups)
			}
			switch scenario {
			case "reordered":
				answers = []netip.Addr{b, c}
			case "current returns":
				answers = []netip.Addr{b, a}
			case "changed again":
				answers = []netip.Addr{c}
			case "DNS error":
				fail = errors.New("temporary DNS error")
			case "removed":
				sessions = nil
			case "reconnected":
				sessions = []ddnsSession{{"home", "new"}}
			}
			now = now.Add(ddnsConfirm - time.Second)
			w.poll(ctx, sessions)
			want := 0
			if scenario == "success" || scenario == "reordered" {
				want = 1
			}
			if updates != want {
				t.Fatalf("updates=%d want=%d", updates, want)
			}
			if scenario == "removed" && len(w.checks) != 0 {
				t.Fatal("kept disconnected profile")
			}
		})
	}
}

func TestDDNSDebounceAndAfterSwitch(t *testing.T) {
	ctx := context.Background()
	sessions := []ddnsSession{{"home", "first"}}
	now := time.Unix(10000, 0)
	ep := netip.MustParseAddrPort("192.0.2.1:123")
	next := netip.MustParseAddr("192.0.2.2")
	var queries, changes int
	w := ddnsWatch{
		clock: func() time.Time { return now },
		peers: func(ddnsSession) []tunnel.DynamicPeer {
			return []tunnel.DynamicPeer{{Hostname: "home.example", Endpoint: ep}}
		},
		roamed:  notRoamed,
		observe: ignoreDNS,
		allowed: func(ddnsSession) bool { return true },
		lookup: func(context.Context, string) ([]netip.Addr, error) {
			now = now.Add(3 * time.Second)
			queries++
			return []netip.Addr{next}, nil
		},
		apply: func(_ context.Context, _ ddnsSession, p tunnel.DynamicPeer, ip netip.Addr) error {
			changes++
			ep, next = netip.AddrPortFrom(ip, p.Endpoint.Port()), p.Endpoint.Addr()
			return nil
		},
	}
	w.poll(ctx, sessions)
	now = now.Add(ddnsConfirm - time.Second)
	w.poll(ctx, sessions)
	if queries != 1 || changes != 0 {
		t.Fatal("confirmed too soon after a slow response")
	}
	now = now.Add(time.Second)
	w.poll(ctx, sessions)
	if changes != 1 || queries != 2 {
		t.Fatal("missing confirmed change")
	}
	now = now.Add(5 * time.Second)
	w.poll(ctx, sessions)
	if queries != 2 {
		t.Fatal("new endpoint lost its refresh deadline")
	}
	// A rotating DNS answer cannot continually postpone handshake recovery.
	for range 36 {
		now = now.Add(5 * time.Second)
		w.poll(ctx, sessions)
	}
	if changes != 1 {
		t.Fatal("repeated endpoint changes within the handshake recovery window")
	}
	now = now.Add(5 * time.Minute)
	w.poll(ctx, sessions)
	now = now.Add(ddnsConfirm)
	w.poll(ctx, sessions)
	if changes != 2 {
		t.Fatal("cooldown permanently suppressed later DDNS updates")
	}
}

func TestDDNSCoalescingBudgetBackoffAndCancellation(t *testing.T) {
	now := time.Unix(10000, 0)
	ctx := context.Background()
	sessions := []ddnsSession{{"a", "1"}, {"b", "2"}}
	hosts := []string{"a", "b", "c", "d", "e", "f"}
	queries := map[string]int{}
	w := ddnsWatch{
		clock: func() time.Time { return now },
		peers: func(ddnsSession) []tunnel.DynamicPeer {
			var result []tunnel.DynamicPeer
			for _, host := range hosts {
				result = append(result, tunnel.DynamicPeer{Hostname: host, Endpoint: netip.MustParseAddrPort("192.0.2.1:123")})
			}
			return result
		},
		roamed:  notRoamed,
		observe: ignoreDNS,
		allowed: func(ddnsSession) bool { return true },
		lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			queries[host]++
			return nil, errors.New("resolver unavailable")
		},
		apply: func(context.Context, ddnsSession, tunnel.DynamicPeer, netip.Addr) error {
			t.Fatal("attempted to apply a failed lookup")
			return nil
		},
	}
	w.poll(ctx, sessions)
	if len(queries) != ddnsHostsPerPoll {
		t.Fatal("lookup budget exceeded or underused", queries)
	}
	now = now.Add(5 * time.Second)
	w.poll(ctx, sessions)
	for _, host := range hosts {
		if queries[host] != 1 {
			t.Fatal("duplicate or starved hostname", queries)
		}
	}
	for i := range 6 {
		d := ddnsInterval << min(i, 3)
		now = now.Add(d - 6*time.Second)
		w.poll(ctx, sessions)
		if queries["a"] != 1+i {
			t.Fatal("premature retry", i, queries)
		}
		now = now.Add(1 * time.Second)
		w.poll(ctx, sessions)
		now = now.Add(5 * time.Second)
		w.poll(ctx, sessions)
		if queries["f"] != 2+i {
			t.Fatal("late retry", i, queries)
		}
	}
	w.poll(ctx, nil)
	if w.checks != nil {
		t.Fatal("retained disabled sessions")
	}
}

func TestDDNSManyHostnamesCanFinishConfirmation(t *testing.T) {
	now := time.Unix(10000, 0)
	var peers []tunnel.DynamicPeer
	for i := range 96 {
		peers = append(peers, tunnel.DynamicPeer{Hostname: fmt.Sprintf("peer-%03d.example", i), Endpoint: netip.MustParseAddrPort("192.0.2.1:51820")})
	}
	next := netip.MustParseAddr("192.0.2.42")
	changes := 0
	w := ddnsWatch{
		clock:   func() time.Time { return now },
		peers:   func(ddnsSession) []tunnel.DynamicPeer { return peers },
		roamed:  notRoamed,
		observe: ignoreDNS,
		allowed: func(ddnsSession) bool { return true },
		lookup:  func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{next}, nil },
		apply: func(_ context.Context, _ ddnsSession, p tunnel.DynamicPeer, ip netip.Addr) error {
			i := slices.Index(peers, p)
			if i < 0 || ip != next {
				t.Fatal("stale update")
			}
			peers[i].Endpoint = netip.AddrPortFrom(next, p.Endpoint.Port())
			changes++
			return nil
		},
	}
	for range 60 {
		w.poll(t.Context(), []ddnsSession{{"home", "1"}})
		now = now.Add(5 * time.Second)
	}
	if changes != len(peers) {
		t.Fatalf("confirmed %d of %d peers", changes, len(peers))
	}
}

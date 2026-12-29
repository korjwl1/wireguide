package network

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDDNSDarwinStagesAndVerifiesRoutesBeforeSwitch(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	oldRun, oldLookup, oldGateway := run, lookupEndpointRoute, getDefaultGatewayFor
	t.Cleanup(func() { run, lookupEndpointRoute, getDefaultGatewayFor = oldRun, oldLookup, oldGateway })
	for _, tc := range []struct {
		name    string
		want    []string
		success bool
	}{
		{"success", []string{"add next", "verify", "apply", "delete old"}, true},
		{"shared", []string{"add next", "verify", "apply"}, true},
		{"foreign", []string{"add next"}, false},
		{"existing shared route", []string{"verify", "apply", "delete old"}, true},
		{"loop", []string{"add next", "verify", "delete next"}, false},
		{"blackhole", []string{"add next", "verify", "delete next"}, false},
		{"unavailable", []string{"add next", "verify", "delete next"}, false},
		{"no gateway", nil, false},
		{"gateway changed", nil, false},
		{"device", []string{"add next", "verify", "apply", "delete next"}, false},
		{"split", []string{"verify", "apply"}, true},
		{"IPv6 full", []string{"add next", "verify", "apply", "delete old"}, true},
		{"IPv6 outside IPv4 default", []string{"verify", "apply", "delete old"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			old, next := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
			if strings.HasPrefix(tc.name, "IPv6") {
				next = netip.MustParseAddr("2001:db8::2")
			}
			c := EndpointChange{Interface: iface.Name, FullTunnel: tc.name != "split", Previous: old, Next: next,
				KeepPrevious: tc.name == "shared", AlreadyRouted: tc.name == "existing shared route"}
			m := &DarwinManager{lastIface: iface.Name, lastEndpoints: []string{old.String()}, lastHasV4Default: c.FullTunnel,
				lastHasV6Default: tc.name == "IPv6 full", lastUpstreamIface: "en9"}
			if tc.name == "gateway changed" {
				m.lastGatewayV4 = "192.0.2.250"
			}
			if c.FullTunnel {
				m.recordBypass(old.String(), "en9")
			}
			if c.AlreadyRouted {
				m.lastEndpoints = append(m.lastEndpoints, next.String())
				m.recordBypass(next.String(), "en9")
			}
			before := slices.Clone(m.bypassEndpoints)
			getDefaultGatewayFor = func(v6 bool) (string, error) {
				if tc.name == "no gateway" {
					return "", errors.New("missing gateway")
				}
				if v6 {
					return "2001:db8::1", nil
				}
				return "192.0.2.254", nil
			}
			run = func(name string, args ...string) error {
				if name != "route" || len(args) < 7 || !slices.Equal(args[len(args)-2:], []string{"-ifscope", "en9"}) {
					t.Fatal("unexpected command", name, args)
				}
				dest := "next"
				if args[4] == old.String() {
					dest = "old"
				} else if args[4] != next.String() || (args[3] == "-inet6") != next.Is6() {
					t.Fatal("wrong host route", args)
				}
				events = append(events, args[2]+" "+dest)
				if tc.name == "foreign" {
					return errors.New("route exists")
				}
				return nil
			}
			lookupEndpointRoute = func(ip string) (endpointRoute, error) {
				if ip != next.String() {
					t.Fatal(ip)
				}
				events = append(events, "verify")
				switch tc.name {
				case "loop":
					return endpointRoute{index: iface.Index}, nil
				case "blackhole":
					return endpointRoute{index: iface.Index + 1, flags: unix.RTF_BLACKHOLE}, nil
				case "unavailable":
					return endpointRoute{}, errors.New("unavailable")
				}
				return endpointRoute{index: iface.Index + 1}, nil
			}
			err := m.SwitchEndpoint(c, func() error {
				events = append(events, "apply")
				if tc.name == "device" {
					return errors.New("failed")
				}
				return nil
			})
			if (err == nil) != tc.success || !slices.Equal(events, tc.want) {
				t.Fatalf("err=%v events=%v, want %v", err, events, tc.want)
			}
			if !tc.success && (!slices.Equal(m.bypassEndpoints, before) || !slices.Equal(m.lastEndpoints, []string{old.String()})) {
				t.Fatal("lost original repair state")
			}
			if tc.success && (!slices.Contains(m.lastEndpoints, next.String()) || slices.Contains(m.lastEndpoints, old.String()) != c.KeepPrevious) {
				t.Fatal("stale repair state", m.lastEndpoints)
			}
		})
	}
}

func TestDDNSDarwinRemovesOriginalScopeAfterNetworkChange(t *testing.T) {
	oldRun, oldLookup := run, lookupEndpointRoute
	t.Cleanup(func() { run, lookupEndpointRoute = oldRun, oldLookup })
	lookupEndpointRoute = func(string) (endpointRoute, error) { return endpointRoute{}, unix.ESRCH }
	var deleted []string
	run = func(_ string, args ...string) error {
		if args[2] == "delete" {
			deleted = append(deleted, strings.Join(args[3:], " "))
		} else if args[4] == "192.0.2.2" && slices.Contains(args, "-ifscope") {
			return errors.New("scoped routes not supported")
		}
		return nil
	}
	m := &DarwinManager{lastUpstreamIface: "en3"}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if err := m.addBypassForIP(ip, "192.0.2.254", "", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	// One route was pinned at creation, the other fell back to unscoped.
	m.lastUpstreamIface = "en8"
	if err := m.RemoveRoutes("wg-ddns-test", nil, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deleted, []string{"-inet 192.0.2.1 -ifscope en3", "-inet 192.0.2.2"}) {
		t.Fatal("wrong route cleanup scope", deleted)
	}
}

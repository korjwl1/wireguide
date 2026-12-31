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
				m.recordBypass(old.String())
			}
			if c.AlreadyRouted {
				m.lastEndpoints = append(m.lastEndpoints, next.String())
				m.recordBypass(next.String())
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
				if name != "route" || len(args) < 5 {
					t.Fatal("unexpected command", name, args)
				}
				if pinned := slices.Contains(args, "-ifp"); pinned != (args[2] == "add" && next.Is4()) || slices.Contains(args, "-ifscope") {
					t.Fatal("wrong adapter pinning", args)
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

// A pinned route must stay visible to wireguard-go's unbound socket, which
// ignores -ifscope routes, and must be removable after the adapter changed.
func TestPinnedBypassIsUnscopedAndRemovable(t *testing.T) {
	oldRun, oldLookup := run, lookupEndpointRoute
	t.Cleanup(func() { run, lookupEndpointRoute = oldRun, oldLookup })
	lookupEndpointRoute = func(string) (endpointRoute, error) { return endpointRoute{}, unix.ESRCH }
	var commands []string
	run = func(_ string, args ...string) error {
		command := strings.Join(args[2:], " ")
		commands = append(commands, command)
		if strings.Contains(command, " 192.0.2.2 ") && strings.Contains(command, "-ifp") {
			return errors.New("no such interface")
		}
		return nil
	}
	m := &DarwinManager{lastUpstreamIface: "en3"}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::2"} {
		if err := m.addBypassForIP(ip, "192.0.2.254", "fe80::1%en3", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	m.lastUpstreamIface = "en8"
	if err := m.RemoveRoutes("wg-pin-test", nil, true); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"add -inet 192.0.2.1 -gateway 192.0.2.254 -ifp en3",
		"add -inet 192.0.2.2 -gateway 192.0.2.254 -ifp en3",
		"change -inet 192.0.2.2 -gateway 192.0.2.254 -ifp en3",
		"add -inet 192.0.2.2 -gateway 192.0.2.254", // falls back to an unpinned route
		"add -inet6 2001:db8::2 -gateway fe80::1%en3",
		"delete -inet 192.0.2.1", "delete -inet 192.0.2.2", "delete -inet6 2001:db8::2",
	}
	if !slices.Equal(commands, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(commands, "\n"), strings.Join(want, "\n"))
	}
}

//go:build darwin

package network

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLookupEndpointRouteLoopback(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"127.0.0.1", "::1"} {
		r, err := lookupEndpointRoute(address)
		if err != nil {
			t.Fatalf("lookup %s: %v", address, err)
		}
		if r.index != iface.Index {
			t.Fatalf("lookup %s interface = %d, want lo0 (%d)", address, r.index, iface.Index)
		}
	}
}

func TestEndpointRoutingLoopRequiresPositiveRouteEvidence(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	original := lookupEndpointRoute
	t.Cleanup(func() { lookupEndpointRoute = original })
	for _, tc := range []struct {
		name          string
		route         endpointRoute
		err           error
		loop, unknown bool
	}{
		{"through own tunnel", endpointRoute{index: iface.Index}, nil, true, false},
		{"physical route even under heavy upload", endpointRoute{index: iface.Index + 1}, nil, false, false},
		{"blackhole is a safe outage", endpointRoute{index: iface.Index, flags: unix.RTF_BLACKHOLE}, nil, false, false},
		{"reject is a safe outage", endpointRoute{index: iface.Index, flags: unix.RTF_REJECT}, nil, false, false},
		{"no route cannot loop", endpointRoute{}, unix.ESRCH, false, false},
		{"unreachable cannot loop", endpointRoute{}, unix.ENETUNREACH, false, false},
		{"query failure is unknown", endpointRoute{}, errors.New("query failed"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookupEndpointRoute = func(string) (endpointRoute, error) { return tc.route, tc.err }
			allowed := true
			m := &DarwinManager{lastIface: "lo0", endpointTrafficGuard: func(value bool) { allowed = value }}
			reason, err := m.EndpointRoutingLoop([]string{"203.0.113.7"})
			if (reason != "") != tc.loop || (err != nil) != tc.unknown {
				t.Fatalf("reason=%q err=%v", reason, err)
			}
			if allowed != (!tc.loop && !tc.unknown) {
				t.Fatalf("unsafe/unknown route send gate allowed=%t", allowed)
			}
		})
	}
}

func TestFailedEndpointRepairKeepsOuterTrafficBlockedUntilVerified(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	oldRun, oldLookup, oldGateway := run, lookupEndpointRoute, getDefaultGatewayFor
	t.Cleanup(func() { run = oldRun; lookupEndpointRoute = oldLookup; getDefaultGatewayFor = oldGateway })
	run = func(string, ...string) error { return errors.New("route mutation failed") }
	getDefaultGatewayFor = func(ipv6 bool) (string, error) {
		if ipv6 {
			return "", nil
		}
		return "192.0.2.1", nil
	}
	current := endpointRoute{index: iface.Index}
	lookupEndpointRoute = func(string) (endpointRoute, error) { return current, nil }
	allowed := true
	m := &DarwinManager{lastIface: "lo0", lastEndpoints: []string{"203.0.113.7"}, lastHasV4Default: true,
		lastGatewayV4: "192.0.2.1", endpointTrafficGuard: func(value bool) { allowed = value }}
	m.reapply()
	if allowed {
		t.Fatal("failed bypass and blackhole install resumed unsafe outer sends")
	}
	current.index = iface.Index + 1
	reason, err := m.EndpointRoutingLoop([]string{"203.0.113.7"})
	if reason != "" || err != nil || !allowed {
		t.Fatalf("safe route did not recover sends: %q %v allowed=%t", reason, err, allowed)
	}
}

func TestReapplyKeepsExistingBlackholeWithoutUnderlay(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	oldRun, oldLookup, oldGateway := run, lookupEndpointRoute, getDefaultGatewayFor
	t.Cleanup(func() { run = oldRun; lookupEndpointRoute = oldLookup; getDefaultGatewayFor = oldGateway })
	run = func(string, ...string) error { t.Fatal("unchanged blackhole generated more route events"); return nil }
	getDefaultGatewayFor = func(bool) (string, error) { return "", nil }
	lookupEndpointRoute = func(string) (endpointRoute, error) {
		return endpointRoute{index: iface.Index, flags: unix.RTF_BLACKHOLE}, nil
	}
	m := &DarwinManager{lastIface: "lo0", lastEndpoints: []string{"203.0.113.7"}, lastHasV4Default: true}
	m.reapply()
}

func TestReapplyRepairsEndpointRouteWithUnchangedGateway(t *testing.T) {
	iface, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	oldRun, oldLookup, oldGateway := run, lookupEndpointRoute, getDefaultGatewayFor
	t.Cleanup(func() { run = oldRun; lookupEndpointRoute = oldLookup; getDefaultGatewayFor = oldGateway })
	getDefaultGatewayFor = func(ipv6 bool) (string, error) {
		if ipv6 {
			return "", nil
		}
		return "192.0.2.1", nil
	}
	for _, flags := range []int{0, unix.RTF_BLACKHOLE} {
		current := endpointRoute{index: iface.Index, flags: flags}
		lookupEndpointRoute = func(string) (endpointRoute, error) { return current, nil }
		var calls []string
		allowed, deleted := true, false
		run = func(name string, args ...string) error {
			if allowed {
				t.Fatal("route mutation ran while outer UDP sends were allowed")
			}
			call := name + " " + strings.Join(args, " ")
			calls = append(calls, call)
			if strings.Contains(call, " delete ") {
				deleted = true
				current = endpointRoute{index: iface.Index}
				return nil
			}
			if strings.Contains(call, " add ") {
				if !deleted {
					return errors.New("route exists")
				}
				current = endpointRoute{index: iface.Index + 1}
				return nil
			}
			// Darwin's RTM_CHANGE preserves existing BLACKHOLE flags.
			current.index = iface.Index + 1
			return nil
		}
		m := &DarwinManager{lastIface: "lo0", lastEndpoints: []string{"203.0.113.7"},
			bypassEndpoints: []string{"203.0.113.7"}, lastHasV4Default: true, lastGatewayV4: "192.0.2.1",
			endpointTrafficGuard: func(value bool) { allowed = value }}
		m.reapply()
		if len(calls) != 2 || current.blocksTraffic() || !allowed {
			t.Fatalf("repair did not restore a safe usable route: %v, route=%+v allowed=%t", calls, current, allowed)
		}
		for _, call := range calls {
			if flags == 0 && strings.Contains(call, " delete ") {
				t.Fatalf("repair opened a delete/add gap: %v", calls)
			}
		}
		if len(m.bypassEndpoints) != 1 {
			t.Fatalf("bypass tracking duplicated: %v", m.bypassEndpoints)
		}
		m.reapply()
		if len(calls) != 2 {
			t.Fatalf("healthy unchanged route was rewritten: %v", calls)
		}
	}
}

// Output captured from route(8) on macOS 26.3.1. Every one of these exits 0.
func TestRouteRejection(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want error
	}{
		{"add host 203.0.113.7\n", nil},
		{"delete host 203.0.113.7\n", nil},
		{"route: writing to routing socket: File exists\nadd host 203.0.113.7: File exists\n", unix.EEXIST},
		{"route: writing to routing socket: not in table\ndelete host 203.0.113.7: not in table\n", unix.ESRCH},
		{"route: writing to routing socket: Network is unreachable\nadd host 203.0.113.7: Network is unreachable\n", errRouteRejected},
	} {
		err := routeRejection(tc.out)
		if !errors.Is(err, tc.want) || errors.Is(err, errRouteRejected) != (tc.want != nil) {
			t.Errorf("%q: got %v, want %v", tc.out, err, tc.want)
		}
	}
}

// A route owned by the LAN or another VPN must not fail the connect, but a
// command that could not run at all must.
func TestTunnelRouteKeepsForeignRoute(t *testing.T) {
	oldRun := run
	t.Cleanup(func() { run = oldRun })
	run = func(string, ...string) error { return fmt.Errorf("%w: %w", errRouteRejected, unix.EEXIST) }
	if err := addTunnelRoute("-inet", "192.0.2.0/24", "utun9"); err != nil {
		t.Fatal(err)
	}
	run = func(string, ...string) error { return errors.New("timed out") }
	if err := addTunnelRoute("-inet", "192.0.2.0/24", "utun9"); err == nil {
		t.Fatal("lost a failed command")
	}
}

// Deleting a bypass that is already gone is done; other failures stay
// recorded for the teardown retry.
func TestRemoveBypassesForgetsMissingRoutes(t *testing.T) {
	oldRun := run
	t.Cleanup(func() { run = oldRun })
	m := &DarwinManager{bypassEndpoints: []string{"192.0.2.1", "192.0.2.2"}}
	run = func(_ string, args ...string) error {
		if args[4] == "192.0.2.1" {
			return fmt.Errorf("%w: %w", errRouteRejected, unix.ESRCH)
		}
		return errRouteRejected
	}
	if err := m.removeBypasses(nil); err == nil || len(m.bypassEndpoints) != 1 || m.bypassEndpoints[0] != "192.0.2.2" {
		t.Fatalf("err=%v kept=%v", err, m.bypassEndpoints)
	}
}

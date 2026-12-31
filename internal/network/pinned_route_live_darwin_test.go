//go:build darwin

package network

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Opt-in: asks the real kernel where an unbound socket's packets go. It uses
// two feth pairs and documentation addresses, so no default route changes.
//
//	sudo WIREGUIDE_TEST_MACOS_LIVE=1 network.test -test.run TestPinnedBypassLive
func TestPinnedBypassLive(t *testing.T) {
	if os.Getenv("WIREGUIDE_TEST_MACOS_LIVE") != "1" {
		t.Skip("opt-in privileged macOS integration")
	}
	if os.Geteuid() != 0 {
		t.Fatal("changing routes requires root")
	}
	must := func(command string) {
		t.Helper()
		args := strings.Fields(command)
		if err := run(args[0], args[1:]...); err != nil {
			t.Fatal(command, err)
		}
	}
	const wan, lan = "feth771", "feth772"
	for _, name := range []string{wan, lan} {
		if _, err := net.InterfaceByName(name); err == nil {
			t.Fatal(name, "already exists")
		}
	}
	for _, pair := range [][2]string{{wan, "feth773"}, {lan, "feth774"}} {
		for _, name := range pair {
			must("ifconfig " + name + " create")
			t.Cleanup(func() { _ = run("ifconfig", name, "destroy") })
		}
		must("ifconfig " + pair[0] + " peer " + pair[1])
		must("ifconfig " + pair[1] + " up")
	}
	// Two adapters on one network behind the same router, plus a wider route
	// that stands in for the tunnel's /1 routes.
	must("ifconfig " + wan + " inet 198.51.100.2/24 up")
	must("ifconfig " + lan + " inet 198.51.100.3/24 up")
	must("ifconfig " + lan + " inet6 fe80::3%" + lan + " prefixlen 64")
	must("route -q -n add -inet 203.0.113.0/24 -interface lo0")
	t.Cleanup(func() { _ = run("route", "-q", "-n", "delete", "-inet", "203.0.113.0/24") })
	must("route -q -n add -inet6 2001:db8:77::/48 -interface lo0")
	t.Cleanup(func() { _ = run("route", "-q", "-n", "delete", "-inet6", "2001:db8:77::/48") })
	time.Sleep(time.Second)

	via := func(address string) string {
		t.Helper()
		r, err := lookupEndpointRoute(address)
		if err != nil {
			t.Fatal(address, err)
		}
		iface, err := net.InterfaceByIndex(r.index)
		if err != nil {
			t.Fatal(address, err)
		}
		return iface.Name
	}
	const v4, v6 = "203.0.113.7", "2001:db8:77::7"
	for _, adapter := range []string{wan, lan} { // the second pass is `route change`
		m := &DarwinManager{lastUpstreamIface: adapter}
		if err := m.addBypassForIP(v4, "198.51.100.1", "", nil, nil); err != nil {
			t.Fatal(err)
		}
		if got := via(v4); got != adapter {
			t.Fatalf("pinned to %s, but packets leave through %s", adapter, got)
		}
	}
	m := &DarwinManager{lastUpstreamIface: lan, bypassEndpoints: []string{v4}}
	// The loop firewall must replace a working route, and lift again.
	m.installBlackholeBypass(v4, false)
	if r, err := lookupEndpointRoute(v4); err != nil || !r.blocksTraffic() {
		t.Fatalf("blackhole did not replace the bypass route: %+v %v", r, err)
	}
	if err := m.addBypassForIP(v4, "198.51.100.1", "", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := via(v4); got != lan {
		t.Fatalf("after the outage packets leave through %s, want %s", got, lan)
	}
	if err := m.addBypassForIP(v6, "", "fe80::1%"+lan, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := via(v6); got != lan {
		t.Fatalf("IPv6 packets leave through %s, want %s", got, lan)
	}
	if err := m.removeBypasses(nil); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{v4, v6} {
		if got := via(address); got != "lo0" {
			t.Fatalf("%s still leaves through %s after cleanup", address, got)
		}
	}
}

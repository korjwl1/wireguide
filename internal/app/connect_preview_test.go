package app

import (
	"net"
	"reflect"
	"testing"

	"github.com/korjwl1/wireguide/internal/network"
)

func TestGetLANOverlapsUsesDisplayedRanges(t *testing.T) {
	orig := network.LocalPhysicalAddrs
	t.Cleanup(func() { network.LocalPhysicalAddrs = orig })
	network.LocalPhysicalAddrs = func() []*net.IPNet {
		ip, n, _ := net.ParseCIDR("192.168.50.65/24")
		return []*net.IPNet{{IP: ip, Mask: n.Mask}}
	}
	// There is deliberately no store to re-read. An edit after loading
	// the detail must not change the set of routes being checked.
	s := &TunnelService{}
	got := s.GetLANOverlaps([]string{"10.66.66.0/24", "192.168.50.0/24", "0.0.0.0/0"})
	want := []LANOverlap{{Range: "192.168.50.0/24", Network: "192.168.50.0/24"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("overlaps = %+v, want %+v", got, want)
	}
	if got := s.GetLANOverlaps(nil); got == nil || len(got) != 0 {
		t.Fatalf("no routes, got %#v, want empty non-nil", got)
	}
}

func TestSplitDNSSupportedMatchesNetwork(t *testing.T) {
	s := &TunnelService{}
	if s.SplitDNSSupported() != network.SplitDNSSupported() {
		t.Fatal("SplitDNSSupported must delegate to network.SplitDNSSupported")
	}
}

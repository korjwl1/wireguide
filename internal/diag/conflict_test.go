package diag

import (
	"net/netip"
	"testing"
)

func TestFindOverlapsFullTunnel(t *testing.T) {
	overlaps := findOverlaps(
		[]string{"0.0.0.0/0"},
		[]string{"0.0.0.0/0"},
	)
	if len(overlaps) == 0 {
		t.Error("expected overlap for two full tunnels")
	}
}

func TestFindOverlapsSubnetContained(t *testing.T) {
	overlaps := findOverlaps(
		[]string{"10.0.0.0/16"},
		[]string{"10.0.5.0/24"},
	)
	if len(overlaps) == 0 {
		t.Error("expected overlap: /24 is inside /16")
	}
}

func TestFindOverlapsNoConflict(t *testing.T) {
	overlaps := findOverlaps(
		[]string{"10.0.0.0/24"},
		[]string{"192.168.0.0/24"},
	)
	if len(overlaps) != 0 {
		t.Errorf("expected no overlap, got %v", overlaps)
	}
}

func TestFindOverlapsFullVsSubnet(t *testing.T) {
	overlaps := findOverlaps(
		[]string{"0.0.0.0/0"},
		[]string{"10.0.0.0/24"},
	)
	if len(overlaps) == 0 {
		t.Error("full tunnel should overlap with any subnet")
	}
}

func TestNormalizeCIDR(t *testing.T) {
	if normalizeCIDR("10.0.0.1") != "10.0.0.1/32" {
		t.Error("should add /32 to bare IP")
	}
	if normalizeCIDR("10.0.0.0/24") != "10.0.0.0/24" {
		t.Error("should keep existing CIDR")
	}
}

func TestActiveAddresses(t *testing.T) {
	saved := map[string][]string{"home": {"10.0.0.2/32"}, "office": {"10.0.0.2/32"}, "idle": {"10.0.0.2/32"}}
	got := ActiveAddresses(saved, []string{"home", "office", "gone"}, "office")
	if len(got) != 1 || got["home"] == nil {
		t.Fatalf("got %v", got)
	}
}

func TestWindowsTunnelAdapters(t *testing.T) {
	for _, tc := range []struct {
		name, description string
		ifType            uint32
		owner             string // empty: not a tunnel
	}{
		{"WireGuide-0a1b2c3d4e5f", "WireGuard Tunnel", 53, "WireGuide"},
		{"office", "WireGuard Tunnel #2", 53, "WireGuard"},
		{"Tailscale", "Tailscale Tunnel", 53, "Tailscale"},
		{"NordLynx", "NordLynx Tunnel", 53, "Unknown"},
		{"이더넷 2", "TAP-Windows Adapter V9", 6, "Unknown"},
		{"Ethernet", "Intel(R) Ethernet Connection", 6, ""},
		{"vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", 6, ""},
		{"Wi-Fi", "Intel(R) Wi-Fi 6 AX201", 71, ""},
		{"Loopback Pseudo-Interface 1", "Software Loopback Interface 1", 24, ""},
	} {
		if got := isTunnelAdapter(tc.description, tc.ifType); got != (tc.owner != "") {
			t.Errorf("%s: tunnel = %v", tc.name, got)
		} else if owner := tunnelAdapterOwner(tc.name, tc.description); got && owner != tc.owner {
			t.Errorf("%s: owner = %s, want %s", tc.name, owner, tc.owner)
		}
	}
	for prefix, want := range map[string]bool{
		"0.0.0.0/0": true, "::/0": true, "10.7.0.0/24": true, "10.7.0.2/32": true, "fd00::/8": true,
		"224.0.0.0/4": false, "255.255.255.255/32": false, "169.254.0.0/16": false, "ff00::/8": false, "fe80::/64": false,
	} {
		if isRoutedPrefix(netip.MustParsePrefix(prefix)) != want {
			t.Errorf("%s: want %v", prefix, want)
		}
	}
	if isRoutedPrefix(netip.Prefix{}) {
		t.Error("accepted an undecoded route")
	}
}

package diag

import (
	"net/netip"
	"strings"
)

const ifTypePropVirtual = 53 // IF_TYPE_PROP_VIRTUAL in ipifcons.h

// isTunnelAdapter recognises a tunnel by type and driver description, since
// adapter names are user-chosen. Wintun and WireGuardNT adapters ("WireGuard
// Tunnel", "Tailscale Tunnel", ...) have the type "proprietary virtual"; TAP
// drivers look like Ethernet.
func isTunnelAdapter(description string, ifType uint32) bool {
	if ifType == ifTypePropVirtual {
		return true
	}
	d := strings.ToLower(description)
	for _, driver := range []string{"wireguard", "wintun", "tap-windows", "openvpn"} {
		if strings.Contains(d, driver) {
			return true
		}
	}
	return false
}

// tunnelAdapterOwner names the application behind an adapter. WireGuide's
// adapters use the WireGuard drivers and differ only by name.
func tunnelAdapterOwner(name, description string) string {
	d := strings.ToLower(description)
	switch {
	case strings.HasPrefix(name, "WireGuide-"):
		return "WireGuide"
	case strings.Contains(d, "tailscale"):
		return "Tailscale"
	case strings.Contains(d, "wireguard"):
		return "WireGuard"
	}
	return "Unknown"
}

// isRoutedPrefix leaves out what Windows adds to every adapter: multicast,
// broadcast and link-local routes. They say nothing about a VPN's networks.
func isRoutedPrefix(p netip.Prefix) bool {
	ip := p.Addr()
	return p.IsValid() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() &&
		ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

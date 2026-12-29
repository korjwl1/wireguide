package app

import (
	"net"
	"strings"

	"github.com/korjwl1/wireguide/internal/network"
)

// LANOverlap is one AllowedIPs range that overlaps the machine's current
// physical network.
type LANOverlap struct {
	// Range is the AllowedIPs entry as written in the config.
	Range string `json:"range"`
	// Network is the local on-link network it overlaps (e.g. 192.168.50.0/24).
	Network string `json:"network"`
}

// GetLANOverlaps checks exactly the AllowedIPs shown in the preview. Taking
// just the ranges avoids opening a second, possibly newer profile and keeps
// the remaining configuration out of the request.
func (s *TunnelService) GetLANOverlaps(ranges []string) []LANOverlap {
	out := []LANOverlap{}
	if len(ranges) == 0 {
		return out
	}
	locals := network.LocalPhysicalAddrs()
	for _, cidr := range ranges {
		if ip, hit := network.LocalNetworkOverlapIn(cidr, locals); hit {
			out = append(out, LANOverlap{Range: strings.TrimSpace(cidr), Network: localNetworkOf(ip, locals)})
		}
	}
	return out
}

// localNetworkOf renders the on-link network of the local address ip, or the
// bare address when it is not in locals.
func localNetworkOf(ip net.IP, locals []*net.IPNet) string {
	for _, l := range locals {
		if l != nil && l.IP.Equal(ip) {
			return (&net.IPNet{IP: l.IP.Mask(l.Mask), Mask: l.Mask}).String()
		}
	}
	return ip.String()
}

// SplitDNSSupported reports whether this platform can apply a config with
// "~domain" DNS entries. When false, connecting such a config fails.
func (s *TunnelService) SplitDNSSupported() bool {
	return network.SplitDNSSupported()
}

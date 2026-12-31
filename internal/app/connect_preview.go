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
		if local, hit := network.LocalNetworkOverlapIn(cidr, locals); hit {
			onLink := net.IPNet{IP: local.IP.Mask(local.Mask), Mask: local.Mask}
			out = append(out, LANOverlap{Range: strings.TrimSpace(cidr), Network: onLink.String()})
		}
	}
	return out
}

// SplitDNSSupported reports whether this platform can apply a config with
// "~domain" DNS entries. When false, connecting such a config fails.
func (s *TunnelService) SplitDNSSupported() bool {
	return network.SplitDNSSupported()
}

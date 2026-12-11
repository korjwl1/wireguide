package domain

import (
	"net/netip"
	"strings"
)

// AddressIP returns the IP of an [Interface] Address entry, written either
// as a prefix ("10.0.0.2/24") or a bare IP; the prefix length is ignored.
// IPv4-mapped IPv6 forms compare equal to their IPv4 address. ok is false
// for anything else, including entries with an IPv6 zone. Pure and
// allocation-free.
func AddressIP(s string) (ip netip.Addr, ok bool) {
	s = strings.TrimSpace(s)
	if strings.IndexByte(s, '/') >= 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, false
		}
		ip = p.Addr()
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Addr{}, false
		}
		ip = a
	}
	return ip.Unmap(), true
}

// SharedAddresses returns the entries of a (as written) whose IP also
// appears in b, ignoring the prefix length. It allocates only when there is
// a match.
func SharedAddresses(a, b []string) []string {
	var shared []string
	for _, s := range a {
		ip, ok := AddressIP(s)
		if !ok {
			continue
		}
		for _, t := range b {
			if other, ok := AddressIP(t); ok && other == ip {
				shared = append(shared, s)
				break
			}
		}
	}
	return shared
}

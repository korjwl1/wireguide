package diag

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// Read-only: every address of an adapter that is up has an on-link host
// route through it, which must come back under the adapter's own name.
func TestScanAdaptersFindsRoutesOfRealAdapters(t *testing.T) {
	found, err := scanAdapters(func(string, uint32) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, adapter := range found {
		iface, err := net.InterfaceByName(adapter.Name)
		if err != nil {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range addrs {
			prefix, err := netip.ParsePrefix(addr.String())
			if err != nil {
				continue
			}
			host := netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())
			if !isRoutedPrefix(host) {
				continue
			}
			if !slices.Contains(adapter.Routes, host.String()) {
				t.Errorf("%s: no route for %s in %v", adapter.Name, host, adapter.Routes)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no adapter address to compare")
	}
}

func TestDestinationPrefix(t *testing.T) {
	v4 := windows.IpAddressPrefix{Prefix: windows.RawSockaddrInet{Family: windows.AF_INET, Data: [6]uint32{0x0000630A}}, PrefixLength: 16}
	if got := destinationPrefix(&v4).String(); got != "10.99.0.0/16" {
		t.Error(got)
	}
	v6 := windows.IpAddressPrefix{Prefix: windows.RawSockaddrInet{Family: windows.AF_INET6, Data: [6]uint32{7, 0x000000FD, 0, 0, 0x01000000, 9}}, PrefixLength: 128}
	if got := destinationPrefix(&v6).String(); got != "fd00::1/128" {
		t.Error(got)
	}
}

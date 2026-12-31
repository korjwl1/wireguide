package diag

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func scanTunnelAdapters() ([]ExistingInterface, error) { return scanAdapters(isTunnelAdapter) }

// scanAdapters returns the matching adapters that are up, with the IPv4 and
// IPv6 routes through each. It reads both tables once and starts no process.
func scanAdapters(match func(description string, ifType uint32) bool) ([]ExistingInterface, error) {
	first, err := adapterAddresses()
	if err != nil {
		return nil, err
	}
	byLuid := make(map[uint64]int)
	var result []ExistingInterface
	for a := first; a != nil; a = a.Next {
		name, description := windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description)
		if a.OperStatus != windows.IfOperStatusUp || !match(description, a.IfType) {
			continue
		}
		byLuid[a.Luid] = len(result)
		result = append(result, ExistingInterface{Name: name, Owner: tunnelAdapterOwner(name, description)})
	}
	if len(result) == 0 {
		return nil, nil
	}
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &table); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := table.Rows()
	for i := range rows {
		index, ok := byLuid[rows[i].InterfaceLuid]
		if !ok {
			continue
		}
		if prefix := destinationPrefix(&rows[i].DestinationPrefix); isRoutedPrefix(prefix) {
			result[index].Routes = append(result[index].Routes, prefix.String())
		}
	}
	return result, nil
}

func adapterAddresses() (*windows.IpAdapterAddresses, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	for attempt := 0; ; attempt++ {
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_NO_DATA {
			return nil, nil
		}
		// The set of adapters can grow between two calls.
		if err == windows.ERROR_BUFFER_OVERFLOW && attempt < 3 {
			continue
		}
		if err != nil {
			return nil, err
		}
		return first, nil
	}
}

func destinationPrefix(p *windows.IpAddressPrefix) netip.Prefix {
	switch p.Prefix.Family {
	case windows.AF_INET:
		sa := (*windows.RawSockaddrInet4)(unsafe.Pointer(&p.Prefix))
		return netip.PrefixFrom(netip.AddrFrom4(sa.Addr), int(p.PrefixLength))
	case windows.AF_INET6:
		sa := (*windows.RawSockaddrInet6)(unsafe.Pointer(&p.Prefix))
		return netip.PrefixFrom(netip.AddrFrom16(sa.Addr), int(p.PrefixLength))
	}
	return netip.Prefix{}
}

package diag

import (
	"fmt"
	"testing"
)

func TestAddressConflicts(t *testing.T) {
	active := map[string][]string{
		"Branch": {"10.66.66.2/32"},
		"Site":   {"10.66.66.2/32", "fd00::2/128"},
		"Other":  {"10.9.9.9/32"},
	}
	got := AddressConflicts([]string{"10.66.66.2/32", "fd00::2/128"}, active)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].InterfaceName != "Branch" || got[0].Owner != OwnerAddress || len(got[0].OverlappingIPs) != 1 {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].InterfaceName != "Site" || len(got[1].OverlappingIPs) != 2 {
		t.Errorf("second: %+v", got[1])
	}
	if c := AddressConflicts([]string{"10.0.0.2/24"}, active); len(c) != 0 {
		t.Errorf("unexpected: %+v", c)
	}
	if c := AddressConflicts([]string{"10.66.66.2/24"}, active); len(c) != 2 {
		t.Errorf("prefix must be ignored: %+v", c)
	}
	if c := AddressConflicts(nil, active); c != nil {
		t.Errorf("no Address must yield nil: %+v", c)
	}
}

// bundleActive is a provider bundle: n active tunnels, none sharing the
// connecting tunnel's Address (the common case on every connect).
func bundleActive(n int) map[string][]string {
	active := make(map[string][]string, n)
	for i := 0; i < n; i++ {
		active[fmt.Sprintf("wg-%03d", i)] = []string{fmt.Sprintf("10.%d.%d.2/32", i/250, i%250), "fd00::2/128"}
	}
	return active
}

func TestAddressConflictsAllocs(t *testing.T) {
	active := bundleActive(250)
	newAddrs := []string{"10.200.0.2/32"}
	// Nothing matches, so nothing may be allocated (the map-based version
	// allocated per Address of every active tunnel).
	if n := testing.AllocsPerRun(20, func() { AddressConflicts(newAddrs, active) }); n != 0 {
		t.Errorf("AddressConflicts allocs = %v, want 0", n)
	}
}

func BenchmarkAddressConflicts250(b *testing.B) {
	active := bundleActive(250)
	newAddrs := []string{"10.200.0.2/32"}
	b.ReportAllocs()
	for b.Loop() {
		AddressConflicts(newAddrs, active)
	}
}

package app

import (
	"testing"

	"github.com/korjwl1/wireguide/internal/diag"
)

func TestSharedAddressConflicts(t *testing.T) {
	active := map[string][]string{
		"Branch": {"10.66.66.2/32"},
		"Site":   {"10.66.66.2/32", "fd00::2/128"},
		"Other":  {"10.9.9.9/32"},
	}
	got := sharedAddressConflicts([]string{"10.66.66.2/32", "fd00::2/128"}, active)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].InterfaceName != "Branch" || got[0].Owner != diag.OwnerAddress || len(got[0].OverlappingIPs) != 1 {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].InterfaceName != "Site" || len(got[1].OverlappingIPs) != 2 {
		t.Errorf("second: %+v", got[1])
	}
	if c := sharedAddressConflicts([]string{"10.0.0.2/24"}, active); len(c) != 0 {
		t.Errorf("unexpected: %+v", c)
	}
	if c := sharedAddressConflicts([]string{"10.66.66.2/24"}, active); len(c) != 2 {
		t.Errorf("prefix must be ignored: %+v", c)
	}
}

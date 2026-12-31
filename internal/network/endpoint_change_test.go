package network

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestEndpointRouteTransaction(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for _, tc := range []struct {
		name, fail       string
		shared, existing bool
		events, owned    []string
		commit           bool
	}{
		{"success", "", false, false, []string{"add", "save", "verify", "apply", "retire", "save"}, []string{b.String()}, true},
		{"existing route failure", "add", false, false, []string{"add"}, []string{a.String()}, false},
		{"journal failed", "save", false, false, []string{"add", "save", "rollback", "save"}, []string{a.String()}, false},
		{"verification failed", "verify", false, false, []string{"add", "save", "verify", "rollback", "save"}, []string{a.String()}, false},
		{"device refused", "apply", false, false, []string{"add", "save", "verify", "apply", "rollback", "save"}, []string{a.String()}, false},
		{"shared old", "", true, false, []string{"add", "save", "verify", "apply"}, []string{a.String(), b.String()}, true},
		{"shared new", "", false, true, []string{"verify", "apply", "retire", "save"}, []string{b.String()}, true},
		{"retain on cleanup failure", "retire", false, false, []string{"add", "save", "verify", "apply", "retire"}, []string{a.String(), b.String()}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seq []string
			event := func(s string) error {
				seq = append(seq, s)
				if s == tc.fail {
					return errors.New(s)
				}
				return nil
			}
			change := EndpointChange{Previous: a, Next: b, KeepPrevious: tc.shared, AlreadyRouted: tc.existing}
			ops := endpointRoutes{
				owned: []string{a.String()}, key: netip.Addr.String,
				add:    func(netip.Addr) error { return event("add") },
				verify: func(netip.Addr) error { return event("verify") },
				remove: func(ip netip.Addr) error {
					if ip == a {
						return event("retire")
					}
					return event("rollback")
				},
				save: func([]string) error { return event("save") },
			}
			if tc.existing {
				ops.owned = append(ops.owned, b.String())
			}
			err := ops.switchPeer(change, func() error { return event("apply") })
			if (err == nil) != tc.commit || !slices.Equal(seq, tc.events) || !slices.Equal(ops.owned, tc.owned) {
				t.Fatalf("err=%v seq=%v owned=%v", err, seq, ops.owned)
			}
		})
	}
}

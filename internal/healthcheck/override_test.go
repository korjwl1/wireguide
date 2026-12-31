package healthcheck

import "testing"

func TestResolveOverridePrecedence(t *testing.T) {
	for _, tc := range []struct {
		override string
		global   bool
		want     bool
	}{
		{OverrideOn, true, true}, {OverrideOn, false, true},
		{OverrideOff, true, false}, {OverrideOff, false, false},
		{OverrideInherit, true, true}, {OverrideInherit, false, false},
		{"", true, true}, {"", false, false},
		{"bogus", true, true}, {"bogus", false, false},
	} {
		if got := ResolveOverride(tc.override, tc.global); got != tc.want {
			t.Errorf("ResolveOverride(%q, %v) = %v, want %v", tc.override, tc.global, got, tc.want)
		}
	}
}

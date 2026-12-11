package domain

import (
	"strings"
	"testing"
)

func TestAddressIP(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"10.0.0.2/24", "10.0.0.2"},
		{" 10.0.0.2 ", "10.0.0.2"},
		{"fd00::2/64", "fd00::2"},
		{"::ffff:10.0.0.2", "10.0.0.2"},
		{"fe80::1%eth0", ""},
		{"bogus", ""},
		{"", ""},
	} {
		ip, ok := AddressIP(tc.in)
		got := ""
		if ok {
			got = ip.String()
		}
		if got != tc.want {
			t.Errorf("AddressIP(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSharedAddresses(t *testing.T) {
	got := SharedAddresses([]string{"10.0.0.2/24", "fd00::2/128", "10.0.0.9/32"}, []string{"10.0.0.2/32", "fd00::2/64", "bogus"})
	if strings.Join(got, ",") != "10.0.0.2/24,fd00::2/128" {
		t.Errorf("got %v", got)
	}
	if got := SharedAddresses([]string{"10.0.0.2/24"}, []string{"10.0.0.3/24"}); len(got) != 0 {
		t.Errorf("unexpected %v", got)
	}
	if got := SharedAddresses(nil, []string{"10.0.0.2/24"}); len(got) != 0 {
		t.Errorf("unexpected %v", got)
	}
}

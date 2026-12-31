package network

import (
	"slices"
	"testing"
)

func TestBypassRecordsRoundTrip(t *testing.T) {
	connected := &WindowsManager{
		bypassEndpoints:  []string{"203.0.113.7", "2001:db8::7", "198.51.100.9"},
		origGateway:      "192.168.1.1",
		bypassPhysLuidV4: 1689399632855040,
		bypassPhysLuidV6: 1689399632855041,
	}
	records := connected.InstalledEndpointRoutes()
	want := []string{
		"203.0.113.7 1689399632855040 192.168.1.1",
		"2001:db8::7 1689399632855041 -",
		"198.51.100.9 1689399632855040 192.168.1.1",
	}
	if !slices.Equal(records, want) {
		t.Fatalf("records = %q, want %q", records, want)
	}

	recovered := &WindowsManager{}
	recovered.RestoreEndpointRoutes(records)
	if !slices.Equal(recovered.bypassEndpoints, connected.bypassEndpoints) {
		t.Errorf("endpoints = %q, want %q", recovered.bypassEndpoints, connected.bypassEndpoints)
	}
	if recovered.bypassPhysLuidV4 != connected.bypassPhysLuidV4 || recovered.origGateway != connected.origGateway {
		t.Errorf("IPv4 adapter and gateway = %d %q", recovered.bypassPhysLuidV4, recovered.origGateway)
	}
	if recovered.bypassPhysLuidV6 != connected.bypassPhysLuidV6 || recovered.origGatewayV6 != "" {
		t.Errorf("IPv6 adapter and gateway = %d %q", recovered.bypassPhysLuidV6, recovered.origGatewayV6)
	}
}

func TestRestoreEndpointRoutesSkipsBadRecords(t *testing.T) {
	m := &WindowsManager{}
	m.RestoreEndpointRoutes([]string{
		"",
		"203.0.113.7",                     // a 0.7.1 style entry without adapter
		"not-an-ip 5 192.168.1.1",         // bad endpoint
		"203.0.113.7 0 192.168.1.1",       // no adapter
		"203.0.113.7 five 192.168.1.1",    // bad adapter
		"203.0.113.7 5 gateway",           // bad gateway
		"203.0.113.7 5 192.168.1.1 extra", // too many fields
		"203.0.113.8 5 192.168.1.1",       // good
	})
	if want := []string{"203.0.113.8"}; !slices.Equal(m.bypassEndpoints, want) {
		t.Errorf("endpoints = %q, want %q", m.bypassEndpoints, want)
	}
}

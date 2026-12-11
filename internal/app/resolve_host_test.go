package app

import (
	"context"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestResolveHostRejectsInvalidName(t *testing.T) {
	r := (&TunnelService{}).ResolveHost("bad name")
	if r.ErrorCode != "invalid_name" || r.Error == "" {
		t.Fatalf("%+v", r)
	}
}

// ResolveHost runs under the service-lifetime context, so a lookup started
// after shutdown is cancelled rather than left running.
func TestResolveHostUsesServiceLifetime(t *testing.T) {
	s := &TunnelService{}
	if s.lifetimeContext() == nil {
		t.Fatal("nil context before startup")
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.ServiceStartup(ctx, application.ServiceOptions{}); err != nil {
		t.Fatal(err)
	}
	cancel()
	r := s.ResolveHost("wireguide-test.invalid")
	if r.ErrorCode != "lookup_failed" || r.TimedOut || r.DurationMs > 1000 {
		t.Fatalf("lookup not cancelled with the service context: %+v", r)
	}
}

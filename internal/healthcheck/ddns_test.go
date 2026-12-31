package healthcheck

import (
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
)

func TestDDNSPingGraceNeedsAReplyToRenew(t *testing.T) {
	var state State
	now := time.Unix(1000, 0)
	status := &domain.ConnectionStatus{CounterEpoch: "a", ConnectedAt: now.Add(-time.Hour)}
	cfg := Config{Enabled: true, Targets: []string{"10.0.0.1"}, IntervalSeconds: 10, FailureThreshold: 2}
	for i, round := range []struct {
		change, due, reachable bool
	}{
		{}, // startup
		{due: true},
		{change: true}, // forget the previous failure once
		{change: true, due: true},
		{due: true, reachable: true},
		{change: true}, // a reply earned another grace period
		{change: true, due: true},
		{change: true, due: true}, // further changes cannot suppress a retry
	} {
		if round.change {
			status.EndpointChangedAt = now
		}
		if due := state.DueForSession(now, status, cfg); due != round.due {
			t.Fatalf("round %d due=%v", i, due)
		}
		if round.due && state.Observe(now, round.reachable) != (i == 7) {
			t.Fatalf("wrong reconnect decision in round %d", i)
		}
		now = now.Add(10 * time.Second)
	}
}

func TestDDNSGraceBelongsToTheSession(t *testing.T) {
	var grace EndpointGrace
	start := time.Unix(1000, 0)
	status := &domain.ConnectionStatus{CounterEpoch: "a", ConnectedAt: start, EndpointChangedAt: start.Add(time.Minute)}
	grace.Start(status, time.Time{})
	status.CounterEpoch = "b"
	status.EndpointChangedAt = start.Add(2 * time.Minute)
	if !grace.Start(status, time.Time{}).Equal(status.EndpointChangedAt) {
		t.Fatal("new session inherited a spent grace period")
	}
}

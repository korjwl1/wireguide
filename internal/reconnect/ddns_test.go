package reconnect

import (
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
)

func TestDDNSGraceAndRetryIsolation(t *testing.T) {
	now := time.Unix(100000000, 0)
	rec := &reconnectRecorder{}
	nd := newOnlineDetector(true)
	m, mgr := healthMonitor(t, rec, &fakeClock{t: now}, now.Add(-time.Hour), nd)
	s := domain.ConnectionStatus{State: domain.StateConnected, TunnelName: "t1", CounterEpoch: "session", ConnectedAt: now.Add(-time.Hour), LastHandshakeTime: now.Add(-time.Hour), EndpointChangedAt: now}
	mgr.setStatus(&s)
	if !m.CanRefreshEndpoint("t1") {
		t.Fatal("idle session should allow refresh")
	}
	m.checkHandshakes(now.Add(handshakeStaleThreshold - time.Second))
	waitIdle(t, m)
	if rec.count() != 0 {
		t.Fatal("reconnected before the new endpoint had a chance to handshake")
	}
	m.checkHandshakes(now.Add(handshakeStaleThreshold + time.Second))
	waitIdle(t, m)
	if rec.count() != 1 {
		t.Fatal("ordinary health recovery was suppressed permanently")
	}
	m.mu.Lock()
	m.retries["t1"] = &retryState{}
	m.mu.Unlock()
	if m.CanRefreshEndpoint("t1") || !m.CanRefreshEndpoint("unrelated") {
		t.Fatal("wrong per-session retry exclusion")
	}
	m.CancelRetry()
	nd.online.Store(false)
	if m.CanRefreshEndpoint("t1") {
		t.Fatal("queried while offline")
	}
	nd.online.Store(true)
	m.noteWake()
	if m.CanRefreshEndpoint("t1") {
		t.Fatal("queried during wake recovery")
	}
}

func TestDDNSRotatingPeersCannotPostponeRecovery(t *testing.T) {
	start := time.Unix(100000000, 0)
	for _, never := range []bool{false, true} {
		rec := &reconnectRecorder{}
		m, mgr := healthMonitor(t, rec, &fakeClock{t: start}, start.Add(-time.Hour), newOnlineDetector(true))
		s := domain.ConnectionStatus{State: domain.StateConnected, TunnelName: "t1", CounterEpoch: "session", ConnectedAt: start.Add(-time.Hour), TxBytes: 148}
		if !never {
			s.LastHandshakeTime = s.ConnectedAt
		} else {
			m.mu.Lock()
			m.noHandshakeStreak = map[string]int{"t1": 1}
			m.mu.Unlock()
		}
		// Different peers in one tunnel can change between health ticks.
		// A failed tunnel must still recover at the usual 3 or 6 minute mark.
		delay := m.staleThresholdFor(s.TunnelName, never)
		for elapsed := time.Duration(0); elapsed <= delay+healthCheckInterval; elapsed += healthCheckInterval {
			s.EndpointChangedAt = start.Add(elapsed)
			mgr.setStatus(&s)
			m.checkHandshakes(start.Add(elapsed))
			waitIdle(t, m)
			if (rec.count() == 1) != (elapsed > delay) {
				t.Fatalf("never=%v elapsed=%v retry count=%d", never, elapsed, rec.count())
			}
		}
	}
}

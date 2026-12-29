package reconnect

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
)

// Change the reason for a queued retry while the helper is in preflight or
// waiting for its suspension lock. No sleeps or live interfaces are needed.
func TestHandshakeRetryChecksBeforeTeardown(t *testing.T) {
	for _, change := range []string{"first handshake", "new handshake", "override off", "global off", "replaced", "missing", "offline", "wake", "endpoint updated"} {
		t.Run(change, func(t *testing.T) {
			now := time.Unix(20_000_000, 0)
			start := now.Add(-time.Hour)
			rec := &reconnectRecorder{}
			nd := newOnlineDetector(true)
			m, mgr := healthMonitor(t, rec, &fakeClock{t: now}, start, nd)
			s := domain.ConnectionStatus{TunnelName: "t1", State: domain.StateConnected, ConnectedAt: start, CounterEpoch: "old", TxBytes: 148, LastHandshakeTime: start}
			if change == "first handshake" {
				s.LastHandshakeTime = time.Time{}
			}
			mgr.setStatus(&s)
			var on atomic.Bool
			if change == "override off" {
				m.SetHealthCheck(false)
				on.Store(true)
				m.SetHealthCheckFilter(func(string, bool) bool { return on.Load() })
			}
			var drops, suspended, resumed atomic.Int32
			mgr.disconnectFn = func() error { drops.Add(1); return nil }
			m.SetFirewallCallbacks(func() error {
				suspended.Add(1)
				next := s
				switch change {
				case "first handshake", "new handshake":
					next.LastHandshakeTime = now
				case "override off":
					on.Store(false)
				case "global off":
					m.SetHealthCheck(false)
				case "replaced":
					next.CounterEpoch = "new"
				case "missing":
					next.State = domain.StateDisconnected
				case "offline":
					nd.online.Store(false)
				case "endpoint updated":
					next.EndpointChangedAt = now
				case "wake":
					m.noteWake()
				}
				mgr.setStatus(&next)
				return nil
			}, func() error { resumed.Add(1); return nil })
			m.checkHandshakes(start)
			m.checkHandshakes(now)
			waitIdle(t, m)
			m.wg.Wait()
			if suspended.Load() != 1 || resumed.Load() != 1 || drops.Load() != 0 || rec.count() != 0 || streak(m, "t1") != 0 {
				t.Fatalf("suspended=%d resumed=%d disconnects=%d reconnects=%d streak=%d", suspended.Load(), resumed.Load(), drops.Load(), rec.count(), streak(m, "t1"))
			}
		})
	}
}

func TestHandshakeRetryCancelledBeforeSuspend(t *testing.T) {
	now := time.Unix(20_000_000, 0)
	rec := &reconnectRecorder{}
	m, _ := healthMonitor(t, rec, &fakeClock{t: now}, now.Add(-time.Hour), newOnlineDetector(true))
	var suspended atomic.Bool
	m.SetReconnectPreflight(func(context.Context, string) error {
		m.SetHealthCheck(false)
		return nil
	})
	m.SetFirewallCallbacks(func() error { suspended.Store(true); return nil }, nil)
	m.checkHandshakes(now)
	waitIdle(t, m)
	if rec.count() != 0 || suspended.Load() {
		t.Fatal("obsolete check reached firewall suspension or reconnect")
	}
}

func TestHandshakeRetryCompletesAfterTeardown(t *testing.T) {
	now := time.Unix(20_000_000, 0)
	rec := &reconnectRecorder{}
	m, mgr := healthMonitor(t, rec, &fakeClock{t: now}, now.Add(-time.Hour), newOnlineDetector(true))
	var drops, attempts atomic.Int32
	mgr.disconnectFn = func() error {
		drops.Add(1)
		mgr.setStatus(nil)
		m.SetHealthCheck(false)
		return nil
	}
	m.reconnectFn = func(ctx context.Context, name string) error {
		if attempts.Add(1) == 1 {
			return errors.New("temporary failure")
		}
		return rec.fn(ctx, name)
	}
	m.checkHandshakes(now)
	waitIdle(t, m)
	if drops.Load() != 1 || attempts.Load() != 2 || rec.count() != 1 {
		t.Fatalf("disconnects=%d attempts=%d successes=%d", drops.Load(), attempts.Load(), rec.count())
	}
}

func TestHandshakeFreshSkipsOverrideRead(t *testing.T) {
	now := time.Unix(20_000_000, 0)
	m, _ := healthMonitor(t, &reconnectRecorder{}, &fakeClock{t: now}, now.Add(-time.Minute), newOnlineDetector(true))
	m.SetHealthCheck(false)
	m.SetHealthCheckFilter(func(string, bool) bool { t.Error("read override for a healthy tunnel"); return false })
	m.checkHandshakes(now)
}

func TestFirstTransmissionAfterIdleGetsFullGrace(t *testing.T) {
	start := time.Unix(20_000_000, 0)
	rec := &reconnectRecorder{}
	first := start.Add(time.Hour)
	m, mgr := neverHandshakedMonitor(t, rec, &fakeClock{t: first}, start, 0)
	m.checkHandshakes(first.Add(-healthCheckInterval))
	mgr.setStatus(&domain.ConnectionStatus{TunnelName: "t1", State: domain.StateConnected, ConnectedAt: start, TxBytes: 148})
	m.checkHandshakes(first)
	m.checkHandshakes(first.Add(handshakeStaleThreshold - time.Second))
	waitIdle(t, m)
	if rec.count() != 0 {
		t.Fatal("idle time counted as an unanswered handshake")
	}
	m.checkHandshakes(first.Add(handshakeStaleThreshold + time.Second))
	waitIdle(t, m)
	if rec.count() != 1 {
		t.Fatal("unanswered handshake did not trigger a retry")
	}
}

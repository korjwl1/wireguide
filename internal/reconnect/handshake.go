package reconnect

import (
	"log/slog"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/healthcheck"
)

type transmission struct {
	epoch                  string
	connectedAt, firstSeen time.Time
}

// A cumulative byte count has no timestamp. Start the grace period at the
// first positive sample, even if the tunnel was idle for hours before it.
func (m *Monitor) transmissionStart(s *domain.ConnectionStatus, now time.Time) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.TxBytes <= 0 || s.ConnectedAt.IsZero() {
		delete(m.firstTx, s.TunnelName)
		return time.Time{}
	}
	if m.firstTx == nil {
		m.firstTx = make(map[string]transmission)
	}
	tx, ok := m.firstTx[s.TunnelName]
	if !ok || tx.epoch != s.CounterEpoch || !tx.connectedAt.Equal(s.ConnectedAt) {
		tx = transmission{s.CounterEpoch, s.ConnectedAt, now}
		m.firstTx[s.TunnelName] = tx
	}
	return tx.firstSeen
}

type handshakeRetry struct {
	epoch                                             string
	connectedAt, lastHandshake, wake, endpointChanged time.Time
}

// Re-read only this tunnel after the delay. A later handshake, a new
// session, a wake or a settings change invalidates the original decision.
func (m *Monitor) handshakeStillStale(name string, retry *handshakeRetry) bool {
	if !m.online() || !m.checkEnabledFor(name) {
		return false
	}
	s := m.manager.StatusFor(name)
	if s == nil || s.State != domain.StateConnected || s.TunnelName != name ||
		s.CounterEpoch != retry.epoch || !s.ConnectedAt.Equal(retry.connectedAt) ||
		!s.LastHandshakeTime.Equal(retry.lastHandshake) || !s.EndpointChangedAt.Equal(retry.endpointChanged) ||
		(s.LastHandshakeTime.IsZero() && s.TxBytes <= 0) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastWake.Equal(retry.wake)
}

func (m *Monitor) checkEnabledFor(name string) bool {
	m.mu.Lock()
	global, filter := m.healthCheckEnabled, m.healthCheckFilter
	m.mu.Unlock()
	if filter != nil {
		return filter(name, global)
	}
	return global
}

func (m *Monitor) endpointGraceStart(s *domain.ConnectionStatus) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.endpointGrace == nil {
		m.endpointGrace = make(map[string]healthcheck.EndpointGrace)
	}
	grace := m.endpointGrace[s.TunnelName]
	start := grace.Start(s, s.LastHandshakeTime)
	m.endpointGrace[s.TunnelName] = grace
	return start
}

// checkHandshakes runs on the existing health tick. Delay reading a tunnel's
// settings file until it is actually a reconnect candidate.
func (m *Monitor) checkHandshakes(now time.Time) {
	m.mu.Lock()
	enabled := m.healthCheckEnabled || m.healthCheckFilter != nil
	lastWake := m.lastWake
	m.mu.Unlock()
	if !enabled || !m.manager.IsConnected() || (!lastWake.IsZero() && now.Sub(lastWake) < wakeGrace) || !m.online() {
		return
	}
	for _, s := range m.manager.AllStatuses() {
		if s == nil || s.State != domain.StateConnected || s.TunnelName == "" {
			continue
		}
		ref := s.LastHandshakeTime
		never := ref.IsZero()
		if never {
			ref = m.transmissionStart(s, now)
			if ref.IsZero() {
				continue
			}
		}
		if lastWake.After(ref) {
			ref = lastWake
		}
		age := now.Sub(ref)
		threshold := m.staleThresholdFor(s.TunnelName, never)
		// A move needs the normal handshake window, even during a longer
		// no-handshake backoff. Keep the original retry deadline running.
		if !s.EndpointChangedAt.IsZero() && now.Sub(m.endpointGraceStart(s)) <= handshakeStaleThreshold {
			continue
		}
		if age <= threshold || !m.checkEnabledFor(s.TunnelName) {
			continue
		}
		trigger := &handshakeRetry{
			epoch: s.CounterEpoch, connectedAt: s.ConnectedAt,
			lastHandshake: s.LastHandshakeTime, wake: lastWake, endpointChanged: s.EndpointChangedAt,
		}
		if m.startRetry(s.TunnelName, true, &retryState{handshake: trigger}) {
			slog.Warn("handshake stale, triggering per-tunnel reconnect",
				"tunnel", s.TunnelName, "last_handshake_age", age.Round(time.Second),
				"threshold", threshold, "never_handshaked", never)
		}
	}
}

// maxNoHandshakeBackoff caps the threshold doubling for tunnels whose peer
// never answers (180 s << 4 = 48 min between attempts).
const maxNoHandshakeBackoff = 4

// staleThresholdFor returns the staleness threshold for a tunnel. A tunnel
// that has never completed a handshake since its last health-check reconnect
// (peer down, endpoint changed) is retried with exponential backoff: each
// such reconnect "succeeds" (resetting ConnectedAt) without proving the peer
// is reachable. Any completed handshake resets the streak.
func (m *Monitor) staleThresholdFor(name string, neverHandshaked bool) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !neverHandshaked {
		delete(m.noHandshakeStreak, name)
		delete(m.firstTx, name)
		return handshakeStaleThreshold
	}
	n := min(m.noHandshakeStreak[name], maxNoHandshakeBackoff)
	return handshakeStaleThreshold << n
}

// Caller holds mu and has checked that the retry still owns its slot.
func (m *Monitor) noteNoHandshakeReconnect(name string) {
	if m.noHandshakeStreak == nil {
		m.noHandshakeStreak = make(map[string]int)
	}
	m.noHandshakeStreak[name]++
}

// CanRefreshEndpoint leaves wake, network, ping and handshake recovery in
// charge when they already own this session.
func (m *Monitor) CanRefreshEndpoint(name string) bool {
	if !m.online() {
		return false
	}
	now := m.clock()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running && !m.stopping && m.retries[name] == nil && m.retries[""] == nil && (m.lastWake.IsZero() || now.Sub(m.lastWake) >= wakeGrace)
}

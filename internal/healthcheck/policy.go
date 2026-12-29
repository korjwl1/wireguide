package healthcheck

import (
	"reflect"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
)

// EndpointGrace grants one fresh start after a peer moves. Several peers
// can change in succession, so only a successful health check or a new
// session earns another grace period. Ping and handshake track this separately.
type EndpointGrace struct {
	epoch              string
	connectedAt, start time.Time
}

func (g *EndpointGrace) Start(s *domain.ConnectionStatus, lastSuccess time.Time) time.Time {
	if g.epoch != s.CounterEpoch || !g.connectedAt.Equal(s.ConnectedAt) {
		*g = EndpointGrace{epoch: s.CounterEpoch, connectedAt: s.ConnectedAt, start: s.ConnectedAt}
	}
	if s.EndpointChangedAt.After(g.start) && (g.start.Equal(s.ConnectedAt) || lastSuccess.After(g.start)) {
		g.start = s.EndpointChangedAt
	}
	return g.start
}

// State belongs to one tunnel and is accessed only by the health loop.
// Cooldown survives reconnection so a persistently unreachable target cannot
// continuously churn the tunnel. Any successful target resets the failure run.
type State struct {
	config      Config
	session     time.Time
	next        time.Time
	failures    int
	cooldown    time.Time
	grace       EndpointGrace
	lastSuccess time.Time
}

func (s *State) DueForSession(now time.Time, status *domain.ConnectionStatus, config Config) bool {
	return s.Due(now, s.grace.Start(status, s.lastSuccess), config)
}

func (s *State) Due(now, connectedAt time.Time, config Config) bool {
	if !reflect.DeepEqual(s.config, config) || !s.session.Equal(connectedAt) {
		s.config = config
		s.session = connectedAt
		s.failures = 0
		s.next = now.Add(time.Duration(config.IntervalSeconds) * time.Second)
	}
	return config.Enabled && !now.Before(s.next) && !now.Before(s.cooldown)
}

// Observe consumes a complete round. Canceled or invalidated rounds must not
// be passed here. The caller rechecks the tunnel session before reconnecting.
func (s *State) Observe(now time.Time, anyReachable bool) bool {
	s.next = now.Add(time.Duration(s.config.IntervalSeconds) * time.Second)
	if anyReachable {
		s.lastSuccess = now
		s.failures = 0
		return false
	}
	s.failures++
	if s.failures < s.config.FailureThreshold {
		return false
	}
	s.failures = 0
	s.cooldown = now.Add(60 * time.Second)
	return true
}

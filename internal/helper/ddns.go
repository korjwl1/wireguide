package helper

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/korjwl1/wireguide/internal/tunnel"
)

const (
	ddnsInterval = time.Minute
	ddnsConfirm  = 15 * time.Second
	// Allow at least one normal stale-handshake check before a rotating
	// record can send this peer to a different address again.
	ddnsSettle       = 4 * time.Minute
	ddnsTimeout      = 4 * time.Second
	ddnsHostsPerPoll = 4
)

// One worker shares the existing metadata scan with ping health. DNS waits
// never hold connectMu or delay ping probes. Every result is scoped to a
// session, a peer and its last committed address.
type ddnsSession struct{ name, epoch string }
type ddnsSubject struct {
	session ddnsSession
	peer    tunnel.DynamicPeer
}
type ddnsCheck struct {
	next     time.Time
	pending  netip.Addr
	failures int
}

type ddnsWatch struct {
	clock   func() time.Time
	checks  map[ddnsSubject]ddnsCheck
	peers   func(ddnsSession) []tunnel.DynamicPeer
	allowed func(ddnsSession) bool
	lookup  func(context.Context, string) ([]netip.Addr, error)
	apply   func(context.Context, ddnsSession, tunnel.DynamicPeer, netip.Addr) error
}

// DNS record order is not a failover signal. Keep the current address as
// long as it appears anywhere. Otherwise choose a stable same-family result.
func chooseDDNSAddress(current netip.Addr, answers []netip.Addr) netip.Addr {
	var best netip.Addr
	for _, addr := range answers {
		addr = addr.Unmap()
		if addr == current.Unmap() {
			return netip.Addr{}
		}
		if !addr.IsGlobalUnicast() || addr.Zone() != "" {
			continue
		}
		if !best.IsValid() || addr.Is4() == current.Is4() && best.Is4() != current.Is4() || addr.Is4() == best.Is4() && addr.Less(best) {
			best = addr
		}
	}
	return best
}

func (w *ddnsWatch) poll(ctx context.Context, sessions []ddnsSession) {
	if len(sessions) == 0 {
		w.checks = nil
		return
	}
	now := w.clock()
	live := make(map[ddnsSubject]ddnsCheck)
	var due []ddnsSubject
	for _, s := range sessions {
		for _, peer := range w.peers(s) {
			k := ddnsSubject{s, peer}
			check := w.checks[k]
			live[k] = check
			if !now.Before(check.next) {
				due = append(due, k)
			}
		}
	}
	w.checks = live
	// Finish pending confirmations before scanning another batch. Otherwise
	// a large profile can take longer to scan than a candidate stays fresh.
	slices.SortFunc(due, func(a, b ddnsSubject) int {
		x, y := live[a], live[b]
		if x.pending.IsValid() != y.pending.IsValid() {
			if x.pending.IsValid() {
				return -1
			}
			return 1
		}
		return cmp.Or(x.next.Compare(y.next), cmp.Compare(a.peer.Hostname, b.peer.Hostname))
	})
	results := make(map[string][]netip.Addr)
	for _, k := range due {
		if ctx.Err() != nil {
			return
		}
		host := k.peer.Hostname
		answers, lookedUp := results[host]
		if !lookedUp && len(results) >= ddnsHostsPerPoll {
			continue
		}
		if !w.allowed(k.session) {
			delete(live, k)
			continue
		}
		if !lookedUp {
			lookupCtx, cancel := context.WithTimeout(ctx, ddnsTimeout)
			var err error
			answers, err = w.lookup(lookupCtx, host)
			cancel()
			if err != nil {
				answers = nil
			}
			results[host] = answers
		}
		if ctx.Err() != nil {
			return
		}
		// Measure confirmation spacing from the response, including slow DNS
		// and time spent on other names in this sweep.
		observed := w.clock()
		check := live[k]
		candidate := chooseDDNSAddress(k.peer.Endpoint.Addr(), answers)
		switch {
		case len(answers) == 0:
			check.pending = netip.Addr{}
			check.next = observed.Add(ddnsInterval << min(check.failures, 3))
			check.failures++
		case !candidate.IsValid() || !k.peer.SupportsAddress(candidate):
			check = ddnsCheck{next: observed.Add(ddnsInterval)}
		case !check.pending.IsValid():
			check = ddnsCheck{pending: candidate, next: observed.Add(ddnsConfirm)}
		case candidate != check.pending || observed.Sub(check.next) > ddnsInterval:
			// A constantly rotating name must yield its priority to other peers.
			check = ddnsCheck{next: observed.Add(ddnsInterval)}
		default:
			if !w.allowed(k.session) {
				delete(live, k)
				continue
			}
			err := w.apply(ctx, k.session, k.peer, candidate)
			check = ddnsCheck{next: w.clock().Add(ddnsInterval)}
			if err == nil {
				// The next snapshot contains the new address. Transfer the
				// deadline without transferring it across a reconnect.
				delete(live, k)
				k.peer.Endpoint = netip.AddrPortFrom(candidate, k.peer.Endpoint.Port())
				check.next = w.clock().Add(ddnsSettle)
				slog.Info("DDNS: updated peer address", "tunnel", k.session.name)
			} else if !errors.Is(err, tunnel.ErrEndpointChanged) && !errors.Is(err, context.Canceled) {
				slog.Warn("DDNS: keeping current peer address", "tunnel", k.session.name, "error", err)
			}
		}
		live[k] = check
	}
}

func (h *Helper) newDDNSWatch() ddnsWatch {
	return ddnsWatch{
		clock:   time.Now,
		peers:   func(s ddnsSession) []tunnel.DynamicPeer { return h.manager.DynamicPeers(s.name, s.epoch) },
		allowed: h.ddnsAllowed,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			// Respect the current OS resolver, split DNS and firewall policy. Never
			// try a public fallback or suspend a protection to force a lookup.
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		apply: h.applyDDNS,
	}
}

func (h *Helper) ddnsLoop() {
	ctx, cancel := h.operationContext()
	defer cancel()
	watch := h.newDDNSWatch()
	for {
		select {
		case <-ctx.Done():
			return
		case sessions := <-h.ddnsJobs:
			watch.poll(ctx, sessions)
		}
	}
}

func (h *Helper) ddnsAllowed(s ddnsSession) bool {
	// The firewall reconciler shares our five-second tick. Wait for its
	// snapshot instead of skipping every poll on a busy helper. Release
	// the lock before doing any network I/O.
	h.connectMu.Lock()
	defer h.connectMu.Unlock()
	return h.ddnsAllowedLocked(s)
}

func (h *Helper) ddnsAllowedLocked(s ddnsSession) bool {
	if h.userTunnelStore == nil || h.fwSuspendDepth > 0 || !h.monitor.CanRefreshEndpoint(s.name) ||
		!h.manager.HasConnectedSession(s.name, s.epoch) {
		return false
	}
	meta, err := h.userTunnelStore.LoadMeta(s.name)
	return err == nil && meta != nil && meta.DynamicDNS
}

func (h *Helper) applyDDNS(ctx context.Context, s ddnsSession, peer tunnel.DynamicPeer, ip netip.Addr) error {
	h.connectMu.Lock()
	defer h.connectMu.Unlock()
	if ctx.Err() != nil || !h.ddnsAllowedLocked(s) {
		return tunnel.ErrEndpointChanged
	}
	h.rememberEnabledKillSwitch()
	h.mu.Lock()
	wanted := h.killSwitchWanted
	h.mu.Unlock()
	if wanted != h.firewall.IsKillSwitchEnabled() {
		return errors.New("firewall update pending")
	}
	policy := tunnel.EndpointPolicy{Current: func() bool { return h.ddnsAllowedLocked(s) }}
	if wanted {
		// Reconciliation retries the last committed device state if restoring
		// the old permit after a driver failure also fails.
		policy.SetPermits = func(iface string, addresses, endpoints []string) error {
			if err := h.firewall.AddKillSwitchTunnel(iface, addresses, endpoints); err != nil {
				h.ksApplied = ""
				return err
			}
			return nil
		}
	}
	return h.manager.UpdatePeerEndpoint(ctx, peer, ip, policy)
}

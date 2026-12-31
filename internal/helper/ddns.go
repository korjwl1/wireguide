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
	// WireGuard's REJECT_AFTER_TIME. Past this age a session carries nothing,
	// so sending to a live peer always completes a new handshake.
	ddnsSessionLife = 180 * time.Second
	// Three handshake initiations of 148 bytes. WireGuard repeats an
	// unanswered one every five seconds, so one lost packet is not enough.
	ddnsUnanswered = 3 * 148
)

type ddnsSession struct{ name, epoch string }

// ddnsSubject scopes a lookup result to a session, a peer and the address
// last set for it.
type ddnsSubject struct {
	session ddnsSession
	peer    tunnel.DynamicPeer
}

type ddnsCheck struct {
	next     time.Time
	pending  netip.Addr
	failures int
}

// ddnsWatch runs in its own goroutine, fed by the ping health scan, so a slow
// lookup never holds connectMu or delays a ping probe.
type ddnsWatch struct {
	clock   func() time.Time
	checks  map[ddnsSubject]ddnsCheck
	peers   func(ddnsSession) []tunnel.DynamicPeer
	allowed func(ddnsSession) bool
	lookup  func(context.Context, string) ([]netip.Addr, error)
	// roamed reports a peer that moved on its own, with its last handshake.
	roamed func(tunnel.DynamicPeer) (netip.AddrPort, time.Time)
	// observe runs before a lookup; the result says whether DNS answered.
	observe func(ddnsSession) func(answered bool)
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

// chooseDDNSTarget returns the address to confirm for peer, if any. Every
// handshake proves a roamed address, so DNS overrides it only after it has
// stopped answering. If DNS names the same address, the route and firewall
// permit still have to follow the peer there.
func chooseDDNSTarget(peer tunnel.DynamicPeer, handshake, now time.Time, answers []netip.Addr) netip.Addr {
	current := peer.Endpoint.Addr()
	if !peer.Roamed.IsValid() {
		return chooseDDNSAddress(current, answers)
	}
	named := func(ip netip.Addr) bool {
		return slices.ContainsFunc(answers, func(answer netip.Addr) bool { return answer.Unmap() == ip })
	}
	if ip := peer.Roamed.Addr(); ip != current && peer.Roamed.Port() == peer.Endpoint.Port() && named(ip) {
		return ip
	}
	if now.Sub(handshake) <= ddnsSessionLife {
		return netip.Addr{}
	}
	if named(current) {
		return current
	}
	return chooseDDNSAddress(current, answers)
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
		answered := w.observe(k.session)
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
		answered(len(answers) > 0)
		check := live[k]
		peer := k.peer
		var candidate netip.Addr
		if len(answers) > 0 {
			var handshake time.Time
			peer.Roamed, handshake = w.roamed(peer)
			candidate = chooseDDNSTarget(peer, handshake, observed, answers)
		}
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
			err := w.apply(ctx, k.session, peer, candidate)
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
		roamed:  h.manager.RoamedEndpoint,
		observe: h.observeDDNS,
		apply:   h.applyDDNS,
	}
}

// ddnsStatus is a package var so tests can present a session without a device.
var ddnsStatus = func(h *Helper, name string) *tunnel.ConnectionStatus { return h.manager.StatusFor(name) }

// ddnsOutage is the state of an expired session just before a lookup failed.
type ddnsOutage struct {
	epoch     string
	handshake time.Time
	tx        int64
	held      bool // already logged that a firewall protection is in the way
}

// observeDDNS remembers a failed lookup if the session was already expired.
// DNS that depends on the tunnel fails together with it, and then only a new
// connection can look the hostname up again.
func (h *Helper) observeDDNS(s ddnsSession) func(bool) {
	before, now := ddnsStatus(h, s.name), time.Now()
	return func(answered bool) {
		h.ddnsMu.Lock()
		defer h.ddnsMu.Unlock()
		previous := h.ddnsOutages[s.name]
		delete(h.ddnsOutages, s.name)
		if answered || before == nil || before.CounterEpoch != s.epoch || now.Sub(before.LastHandshakeTime) <= ddnsSessionLife {
			return
		}
		if h.ddnsOutages == nil {
			h.ddnsOutages = make(map[string]ddnsOutage)
		}
		h.ddnsOutages[s.name] = ddnsOutage{s.epoch, before.LastHandshakeTime, before.TxBytes, previous.held && previous.epoch == s.epoch}
	}
}

// ddnsStranded reports a tunnel that needs a new connection to reach its
// peer: DNS failed, and the peer has not answered what was sent since. An
// idle tunnel or a DNS outage next to a working tunnel does not qualify.
//
// A reconnect lifts the kill switch and DNS protection until it finishes or
// fails, over and over while the peer is away. Blocking traffic in exactly
// that situation is what they are for, so with either one on the tunnel is
// left alone and reconnecting stays the user's decision.
func (h *Helper) ddnsStranded(name string) bool {
	h.ddnsMu.Lock()
	outage, failed := h.ddnsOutages[name]
	h.ddnsMu.Unlock()
	if !failed {
		return false
	}
	st := ddnsStatus(h, name)
	if st == nil || st.CounterEpoch != outage.epoch || !st.LastHandshakeTime.Equal(outage.handshake) || st.TxBytes-outage.tx < ddnsUnanswered {
		return false
	}
	h.mu.Lock()
	protected := h.killSwitchWanted || h.dnsProtectionWanted
	h.mu.Unlock()
	if !protected && !h.firewall.IsKillSwitchEnabled() {
		return true
	}
	if !outage.held {
		slog.Warn("DDNS: peer and DNS are unreachable; not reconnecting because the kill switch or DNS protection is on", "tunnel", name)
		outage.held = true
		h.ddnsMu.Lock()
		if h.ddnsOutages[name].epoch == outage.epoch {
			h.ddnsOutages[name] = outage
		}
		h.ddnsMu.Unlock()
	}
	return false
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

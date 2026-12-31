package network

import (
	"errors"
	"log/slog"
	"net/netip"
	"slices"
)

// EndpointChange describes one existing peer. Peer addresses may be shared
// by multiple keys, so the host route's lifetime is independent of its port.
type EndpointChange struct {
	Interface                   string
	Previous, Next              netip.Addr
	FullTunnel                  bool
	KeepPrevious, AlreadyRouted bool
	// Checkpoint persists the owned endpoint routes for crash recovery
	// (Linux and Windows).
	Checkpoint func([]string) error
}

// EndpointSwitcher stages the new route before invoking apply, keeps the
// old route on error and retires it only after the device has switched.
// Once apply succeeds the change has committed, even if cleanup must wait.
type EndpointSwitcher interface {
	SwitchEndpoint(EndpointChange, func() error) error
}

// endpointRoutes contains the owned host routes of ONE adapter. The host
// route may be unnecessary (for example a split tunnel), but forwarding
// still needs to be checked before a peer starts sending to that address.
type endpointRoutes struct {
	owned               []string
	key                 func(netip.Addr) string
	add, remove, verify func(netip.Addr) error
	save                func([]string) error
}

func (r *endpointRoutes) checkpoint() error {
	if r.save == nil {
		return nil
	}
	return r.save(r.owned)
}

func (r *endpointRoutes) retire(addr netip.Addr) error {
	key := r.key(addr)
	if !slices.Contains(r.owned, key) {
		return nil
	}
	if err := r.remove(addr); err != nil {
		return err
	}
	r.owned = slices.DeleteFunc(r.owned, func(v string) bool { return v == key })
	return r.checkpoint()
}

func (r *endpointRoutes) switchPeer(c EndpointChange, apply func() error) (err error) {
	if r.add != nil && !c.AlreadyRouted && !slices.Contains(r.owned, r.key(c.Next)) {
		if err = r.add(c.Next); err != nil {
			return err
		}
		r.owned = append(r.owned, r.key(c.Next))
		defer func() {
			if err != nil {
				err = errors.Join(err, r.retire(c.Next))
			}
		}()
		if err = r.checkpoint(); err != nil {
			return err
		}
	}
	if r.verify != nil {
		if err = r.verify(c.Next); err != nil {
			return err
		}
	}
	if err = apply(); err != nil {
		return err
	}
	if !c.KeepPrevious {
		if cleanup := r.retire(c.Previous); cleanup != nil {
			// The peer is already using the new route. Never roll that route
			// back on a cleanup error. Failed deletes stay owned for teardown.
			slog.Warn("DDNS: previous endpoint route cleanup pending", "error", cleanup)
		}
	}
	return nil
}

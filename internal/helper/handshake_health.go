package helper

import "github.com/korjwl1/wireguide/internal/healthcheck"

// handshakeHealthCheckFor applies a tunnel's handshake health-check override
// (the "health_check" field of its .meta.json sidecar) to the global setting.
// The sidecar is read for stale candidates and before teardown. A change
// applies without reconnecting. Read failures follow the global setting.
// A DDNS tunnel is also checked while it is cut off from its peer and DNS,
// unless its own override is "off".
func (h *Helper) handshakeHealthCheckFor(name string, global bool) bool {
	if h.userTunnelStore == nil {
		return global
	}
	meta, err := h.userTunnelStore.LoadMeta(name)
	if err != nil || meta == nil {
		return global
	}
	if healthcheck.ResolveOverride(meta.HealthCheck, global) {
		return true
	}
	return meta.DynamicDNS && meta.HealthCheck != healthcheck.OverrideOff && h.ddnsStranded(name)
}

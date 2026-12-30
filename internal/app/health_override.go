package app

import (
	"github.com/korjwl1/wireguide/internal/healthcheck"
	"github.com/korjwl1/wireguide/internal/storage"
)

// GetTunnelHealthCheck returns the tunnel's connection-check override: "on",
// "off" or "inherit" (follow the global setting).
func (s *TunnelService) GetTunnelHealthCheck(name string) (string, error) {
	meta, err := s.tunnelStore.LoadMeta(name)
	if err != nil {
		return "", err
	}
	return healthcheck.DisplayOverride(meta.HealthCheck), nil
}

// SetTunnelHealthCheck persists the tunnel's connection-check override. The
// helper reads it before each handshake-based reconnect, so a change applies
// to the current connection.
func (s *TunnelService) SetTunnelHealthCheck(name, value string) error {
	stored, err := healthcheck.ParseOverride(value)
	if err != nil {
		return err
	}
	return s.tunnelStore.UpdateMeta(name, func(meta *storage.TunnelMeta) { meta.HealthCheck = stored })
}

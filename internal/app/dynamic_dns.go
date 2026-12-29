package app

import "github.com/korjwl1/wireguide/internal/storage"

// GetTunnelDynamicDNS reports whether the helper may refresh this profile's
// hostname endpoints while connected. Existing profiles default to off.
func (s *TunnelService) GetTunnelDynamicDNS(name string) (bool, error) {
	meta, err := s.tunnelStore.LoadMeta(name)
	if err != nil {
		return false, err
	}
	return meta.DynamicDNS, nil
}

// SetTunnelDynamicDNS changes only local metadata. The helper reads it while
// connected, so toggling this setting never requires a reconnect.
func (s *TunnelService) SetTunnelDynamicDNS(name string, enabled bool) error {
	return s.tunnelStore.UpdateMeta(name, func(meta *storage.TunnelMeta) {
		meta.DynamicDNS = enabled
	})
}

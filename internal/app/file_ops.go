package app

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/korjwl1/wireguide/internal/atomicfile"
	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/domain"
)

// ImportConfig parses, validates, and saves a tunnel config under the given
// name. Returns a TunnelInfo for optimistic UI display.
func (s *TunnelService) ImportConfig(name, content string) (*TunnelInfo, error) {
	return s.importConfig(name, content, nil)
}

// importConfig is ImportConfig with an optional snapshot of the saved
// tunnels' Addresses for the duplicate-Address check. A non-nil saved is
// owned by the caller and is updated with the imported tunnel, so a batch
// import reads the store once and later entries are checked against earlier
// ones. A nil saved is read on demand.
func (s *TunnelService) importConfig(name, content string, saved map[string][]string) (*TunnelInfo, error) {
	cfg, err := s.tunnelStore.ImportFromContent(name, content)
	if err != nil {
		return nil, err
	}
	endpoint := ""
	if len(cfg.Peers) > 0 {
		endpoint = cfg.Peers[0].Endpoint
	}
	info := &TunnelInfo{
		Name:     cfg.Name,
		Endpoint: endpoint,
	}
	// Non-blocking: report other saved tunnels that share this tunnel's
	// interface Address. The import has already succeeded, so a failure here
	// must not fail it.
	others := saved
	if others == nil {
		others = s.otherTunnelAddresses(cfg.Name)
	}
	info.Warnings = safeLint(config.DuplicateAddressDiagnostics, cfg, others)
	if saved != nil {
		saved[cfg.Name] = cfg.Interface.Address
	}
	return info, nil
}

// BaseName extracts the filename without extension from a path.
func (s *TunnelService) BaseName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
}

// ValidateConfig parses and validates a raw config string. Returns a list of
// human-readable error messages, or nil if the config is valid.
func (s *TunnelService) ValidateConfig(content string) ([]string, error) {
	cfg, err := config.Parse(content)
	if err != nil {
		return []string{err.Error()}, nil
	}
	result := config.Validate(cfg)
	if result.IsValid() {
		return nil, nil
	}
	return result.ErrorMessages(), nil
}

// LintConfig returns advisory (non-blocking) editor diagnostics for a raw
// config string: DNS errors mirroring ValidateConfig, plus warnings and hints.
// editing is the saved tunnel name being edited ("" for a new tunnel); it is
// excluded from the cross-tunnel duplicate-Address check so an edit never
// "conflicts" with its own saved copy. It never affects whether a config is
// valid. Content that does not parse yields no diagnostics (ValidateConfig
// reports the parse error).
func (s *TunnelService) LintConfig(editing, content string) ([]config.Diagnostic, error) {
	cfg, err := config.Parse(content)
	if err != nil {
		return []config.Diagnostic{}, nil
	}
	ds := safeLint(config.Lint, cfg, s.otherTunnelAddresses(editing))
	if ds == nil {
		ds = []config.Diagnostic{}
	}
	return ds, nil
}

// otherTunnelAddresses returns the interface Address list of every saved
// tunnel except `exclude`, keyed by name. Unreadable tunnels are skipped.
// The store caches the lists per file, so this is cheap enough for the
// editor's per-keystroke lint.
func (s *TunnelService) otherTunnelAddresses(exclude string) map[string][]string {
	if s.tunnelStore == nil {
		return nil
	}
	all, err := s.tunnelStore.Addresses()
	if err != nil {
		return nil
	}
	delete(all, exclude)
	return all
}

// safeLint runs lint on cfg but never lets a panic escape: linting is advisory
// and must not be able to kill the GUI or fail an already-saved import.
func safeLint(lint func(*config.WireGuardConfig, map[string][]string) []config.Diagnostic,
	cfg *config.WireGuardConfig, others map[string][]string) (ds []config.Diagnostic) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("configuration lint failed")
			ds = nil
		}
	}()
	return lint(cfg, others)
}

// GetConfigText returns the serialized form of a stored tunnel's config.
func (s *TunnelService) GetConfigText(name string) (string, error) {
	cfg, err := s.tunnelStore.Load(name)
	if err != nil {
		return "", err
	}
	return config.Serialize(cfg), nil
}

// UpdateConfig parses, validates, and overwrites an existing tunnel's config.
// Rejects edits of the connected tunnel. Like ImportConfig it returns the
// duplicate-Address diagnostics for the saved config, but only when the
// edit changed the set of interface Address IPs: re-saving a tunnel whose
// Address other tunnels already share (a provider bundle) after editing,
// say, its DNS must not repeat the note on every save. The editor's lint
// and the connect-time conflict check keep reporting it.
func (s *TunnelService) UpdateConfig(name, content string) ([]config.Diagnostic, error) {
	// Pending reconnects count as active intent too; editing their config
	// would leave the helper's cached version out of sync with disk.
	active, err := s.isActiveTunnel(name)
	if err != nil {
		return nil, fmt.Errorf("cannot verify tunnel state: %w", err)
	}
	if active {
		return nil, fmt.Errorf("cannot edit connected tunnel %q — disconnect first", name)
	}
	cfg, err := config.Parse(content)
	if err != nil {
		return nil, err
	}
	result := config.Validate(cfg)
	if !result.IsValid() {
		return nil, fmt.Errorf("validation failed: %s", strings.Join(result.ErrorMessages(), "; "))
	}
	cfg.Name = name
	saved, loadErr := s.tunnelStore.Load(name)
	if err := s.commitEdit(cfg, "", ""); err != nil {
		return nil, err
	}
	if loadErr == nil && sameAddressIPs(saved.Interface.Address, cfg.Interface.Address) {
		return nil, nil
	}
	// Non-blocking, as for imports: the save has already succeeded.
	return safeLint(config.DuplicateAddressDiagnostics, cfg, s.otherTunnelAddresses(name)), nil
}

// sameAddressIPs reports whether a and b name the same set of interface
// Address IPs (prefix length, order and repeats ignored), i.e. whether the
// duplicate-Address check would see the same input.
func sameAddressIPs(a, b []string) bool {
	return addressIPsIn(a, b) && addressIPsIn(b, a)
}

// addressIPsIn reports whether every valid IP of a also appears in b.
func addressIPsIn(a, b []string) bool {
	for _, s := range a {
		if _, ok := domain.AddressIP(s); ok && len(domain.SharedAddresses([]string{s}, b)) == 0 {
			return false
		}
	}
	return true
}

// ExportConfig returns the serialized text for display in the export dialog.
func (s *TunnelService) ExportConfig(name string) (string, error) {
	return s.GetConfigText(name)
}

// ExportTunnel shows a native save dialog and writes the .conf file.
// Returns the saved path, or empty string if the user cancelled.
func (s *TunnelService) ExportTunnel(name string) (string, error) {
	content, err := s.GetConfigText(name)
	if err != nil {
		return "", err
	}
	if s.app == nil {
		return "", fmt.Errorf("app not initialized")
	}

	path, err := s.app.Dialog.SaveFile().
		SetFilename(name+".conf").
		AddFilter("WireGuard Config", "*.conf").
		PromptForSingleSelection()
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", nil // user cancelled
	}

	// Exported files contain private keys — write with 0600.
	if err := atomicfile.WriteFile(path, []byte(content), 0600); err != nil {
		return "", err
	}
	return path, nil
}

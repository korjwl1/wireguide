package storage

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/korjwl1/wireguide/internal/atomicfile"
	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/healthcheck"
)

// TunnelMeta holds per-tunnel metadata stored alongside the .conf file in a
// .meta.json sidecar. Kept separate from the .conf because WireGuard's config
// format is shared with other clients (wg-quick, official apps) and embedding
// app-specific fields as comments would be lost on round-trip through them.
type TunnelMeta struct {
	DynamicDNS         bool                `json:"dynamic_dns,omitempty"`
	PingHealth         *healthcheck.Config `json:"ping_health,omitempty"`
	Notes              string              `json:"notes,omitempty"`
	LatencyProbeTarget string              `json:"latency_probe_target,omitempty"`
	// CreatedUnix is when the tunnel was first added, stamped once on
	// creation and preserved across edits/rename. The .conf mtime is NOT a
	// reliable "date added": editing a tunnel rewrites the file and would
	// make it look freshly added, corrupting the list's date-added sort
	// (issue #17). 0 means "unknown" (tunnel predates this field) — callers
	// fall back to the mtime.
	CreatedUnix int64 `json:"created_unix,omitempty"`
	// WatchFile is the absolute path of the watch-folder file this tunnel
	// was imported from (issue #60). Only tunnels that carry it are updated
	// from the folder; a tunnel created any other way is never overwritten.
	// It follows the tunnel through Rename and disappears with Delete.
	WatchFile string `json:"watch_file,omitempty"`
	// WatchSHA256 is the hex SHA-256 of the WatchFile content last applied
	// to this tunnel, so an unchanged file is not applied again.
	WatchSHA256 string `json:"watch_sha256,omitempty"`
	// HealthCheck overrides the global handshake health check for this
	// tunnel: HealthCheckOn, HealthCheckOff, or HealthCheckInherit / ""
	// (follow the global setting). Unknown values read as inherit.
	HealthCheck string `json:"health_check,omitempty"`
}

// Per-tunnel handshake health-check override values (TunnelMeta.HealthCheck).
const (
	HealthCheckInherit = "inherit"
	HealthCheckOn      = "on"
	HealthCheckOff     = "off"
)

// ResolveHealthCheck combines a tunnel's override with the global handshake
// health-check setting: "on" and "off" win, anything else follows global.
func ResolveHealthCheck(override string, global bool) bool {
	switch override {
	case HealthCheckOn:
		return true
	case HealthCheckOff:
		return false
	}
	return global
}

func (s *TunnelStore) metaPath(name string) string {
	return filepath.Join(s.dir, name+".meta.json")
}

// LoadMeta reads the .meta.json sidecar. A missing file or a parse error
// returns empty meta with nil error — the sidecar is purely additive and
// must never break tunnel listing. RLock matches Load() so a concurrent
// SaveMeta / Rename / Delete can't race against the read.
func (s *TunnelStore) LoadMeta(name string) (*TunnelMeta, error) {
	if err := ValidateTunnelName(name); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadMetaLocked(name)
}

// loadMetaLocked reads the .meta.json sidecar without acquiring the lock.
// Caller MUST hold s.mu (R or W).
func (s *TunnelStore) loadMetaLocked(name string) (*TunnelMeta, error) {
	root, release, err := s.borrowRoot()
	if err != nil {
		return nil, err
	}
	defer release()
	f, err := s.openProfileFile(root, name+".meta.json")
	if os.IsNotExist(err) {
		return &TunnelMeta{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(data) > 1<<20 {
		return nil, fmt.Errorf("metadata too large")
	}
	if err != nil {
		if os.IsNotExist(err) {
			return &TunnelMeta{}, nil
		}
		return nil, err
	}
	var m TunnelMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return &TunnelMeta{}, nil
	}
	return &m, nil
}

// LoadWithMeta reads the config and metadata under the same cross-process
// lock as Rename, so it cannot observe half of a rename. The meta
// load is best-effort — meta-only failures fall back to an empty meta and
// never propagate as an error from this call.
func (s *TunnelStore) LoadWithMeta(name string) (*config.WireGuardConfig, *TunnelMeta, error) {
	if err := ValidateTunnelName(name); err != nil {
		return nil, nil, err
	}
	unlock, err := s.lockRead()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()

	cfg, err := s.loadConfigLocked(name)
	if err != nil {
		return nil, nil, err
	}

	meta, _ := s.loadMetaLocked(name)
	if meta == nil {
		meta = &TunnelMeta{}
	}
	return cfg, meta, nil
}

// SaveMeta writes the .meta.json sidecar atomically. Empty meta still writes
// the file (the caller may want to record an explicit "no notes" state).
func (s *TunnelStore) SaveMeta(name string, meta *TunnelMeta) error {
	if err := ValidateTunnelName(name); err != nil {
		return err
	}
	unlock, err := s.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.root.Stat(name + ".conf"); err != nil {
		return err
	}
	return s.saveMetaLocked(name, meta)
}

// UpdateMeta applies fn to the current meta and persists the result under a
// single write lock, so two concurrent single-field updates (e.g. notes and
// latency target flushed back-to-back by the frontend) can't interleave a
// load-then-save and silently drop each other's field.
func (s *TunnelStore) UpdateMeta(name string, fn func(*TunnelMeta)) error {
	if err := ValidateTunnelName(name); err != nil {
		return err
	}
	unlock, err := s.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := s.root.Stat(name + ".conf"); err != nil {
		return err
	}
	meta, err := s.loadMetaLocked(name)
	if err != nil {
		return err
	}
	fn(meta)
	return s.saveMetaLocked(name, meta)
}

// saveMetaLocked writes the .meta.json sidecar atomically. Caller MUST hold
// s.mu (write).
func (s *TunnelStore) saveMetaLocked(name string, meta *TunnelMeta) error {
	if meta == nil {
		meta = &TunnelMeta{}
	}

	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}

	return atomicfile.WriteInRoot(s.root, name+".meta.json", data, 0600)
}

package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/korjwl1/wireguide/internal/atomicfile"
	"github.com/korjwl1/wireguide/internal/config"
)

// ErrNotWatched is returned by UpdateWatched when the tunnel was not imported
// from the given watch-folder file (created by hand, imported from another
// file, or deleted and replaced since the caller looked).
var ErrNotWatched = errors.New("tunnel was not imported from this watch folder file")

// WatchedTunnel is a tunnel imported from a watch-folder file.
type WatchedTunnel struct {
	Name   string
	SHA256 string // hash of the file content last applied
}

// ImportWatched creates a tunnel from a watch-folder file. Like
// ImportFromContent it never replaces an existing tunnel. The metadata
// recording the source file is published under the same lock as the config.
func (s *TunnelStore) ImportWatched(name, content, file, sha256 string) (*config.WireGuardConfig, error) {
	return s.importContent(name, content, &TunnelMeta{WatchFile: file, WatchSHA256: sha256})
}

// UpdateWatched replaces the config of a tunnel imported from file. The
// ownership check and the write happen under one store lock, so a tunnel the
// user created by hand can never be overwritten from the folder. Other
// metadata (notes, health check, creation time) is kept.
func (s *TunnelStore) UpdateWatched(name, content, file, sha256 string) error {
	if err := ValidateTunnelName(name); err != nil {
		return err
	}
	cfg, err := ParseValidConfig(content)
	if err != nil {
		return err
	}
	cfg.Name = name

	unlock, err := s.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	if !s.exists(name) {
		return ErrNotWatched
	}
	meta, err := s.loadMetaLocked(name)
	if err != nil {
		return err
	}
	if meta.WatchFile == "" || meta.WatchFile != file {
		return ErrNotWatched
	}
	if err := s.saveLocked(cfg); err != nil {
		return err
	}
	meta.WatchSHA256 = sha256
	return s.saveMetaLocked(name, meta)
}

// ErrNameInUse is returned by AdoptWatched when the existing tunnel cannot be
// adopted: its config differs from the file, or another file of the current
// watch folder already manages it.
var ErrNameInUse = errors.New("a tunnel with this name already exists")

// AdoptWatched makes an existing tunnel folder-managed when its config equals
// content. Both sides are compared in the app's canonical serialization
// (parsed and written back by config.Serialize), so comments, blank lines,
// key case and spacing do not matter, while every value does. A tunnel
// already managed by a file inside folder is never taken over; one left over
// from a previous watch folder may be. The check and the metadata write
// happen under one store lock; the config itself is not rewritten.
func (s *TunnelStore) AdoptWatched(name, content, file, sha256, folder string) error {
	if err := ValidateTunnelName(name); err != nil {
		return err
	}
	incoming, err := ParseValidConfig(content)
	if err != nil {
		return err
	}
	unlock, err := s.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	stored, err := s.loadConfigLocked(name)
	if err != nil {
		return err
	}
	meta, err := s.loadMetaLocked(name)
	if err != nil {
		return err
	}
	if meta.WatchFile != "" && filepath.Dir(meta.WatchFile) == folder {
		return ErrNameInUse
	}
	if config.Serialize(incoming) != config.Serialize(stored) {
		return ErrNameInUse
	}
	meta.WatchFile = file
	meta.WatchSHA256 = sha256
	return s.saveMetaLocked(name, meta)
}

// WatchedTunnels maps each watch-folder file to the tunnel imported from it.
// Tunnels whose metadata cannot be read are skipped.
func (s *TunnelStore) WatchedTunnels() (map[string]WatchedTunnel, error) {
	unlock, err := s.lockRead()
	if err != nil {
		return nil, err
	}
	defer unlock()
	names, err := s.listLocked()
	if err != nil {
		return nil, err
	}
	out := make(map[string]WatchedTunnel)
	for _, name := range names {
		if ValidateTunnelName(name) != nil {
			continue
		}
		meta, err := s.loadMetaLocked(name)
		if err != nil || meta.WatchFile == "" {
			continue
		}
		// Two tunnels claiming one file can only come from a manual copy of
		// the sidecar; keep the first by name so the choice is stable.
		if _, dup := out[meta.WatchFile]; !dup {
			out[meta.WatchFile] = WatchedTunnel{Name: name, SHA256: meta.WatchSHA256}
		}
	}
	return out, nil
}

// maxWatchFolderStateSize bounds the watch-folder state read from disk.
const maxWatchFolderStateSize = 4 << 20

// WatchFolderState persists, per watch-folder file, the hash of the content
// last imported from it. It tells a tunnel the user deleted (the hash is
// recorded but no tunnel claims the file) from a file that was never
// imported, so deleting an imported tunnel is not undone on the next scan.
// Only the single GUI instance writes it.
type WatchFolderState struct {
	mu   sync.Mutex
	path string
}

// NewWatchFolderState returns the state store in configDir.
func NewWatchFolderState(configDir string) *WatchFolderState {
	return &WatchFolderState{path: filepath.Join(configDir, "watch_folder.json")}
}

type watchFolderStateFile struct {
	Imported map[string]string `json:"imported"`
}

// Load returns file → SHA-256. A missing or corrupt file yields an empty map:
// the worst outcome is that a deleted tunnel is imported once more.
func (w *WatchFolderState) Load() (map[string]string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, err := os.Open(w.path)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxWatchFolderStateSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxWatchFolderStateSize {
		return nil, fmt.Errorf("watch folder state exceeds %d bytes", maxWatchFolderStateSize)
	}
	var st watchFolderStateFile
	if json.Unmarshal(data, &st) != nil || st.Imported == nil {
		return map[string]string{}, nil
	}
	return st.Imported, nil
}

// Save replaces the state with imported.
func (w *WatchFolderState) Save(imported map[string]string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	data, err := json.MarshalIndent(watchFolderStateFile{Imported: imported}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(w.path), 0700); err != nil {
		return err
	}
	return atomicfile.WriteFile(w.path, data, 0600)
}

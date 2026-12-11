package storage

import (
	"os"
	"strings"
)

// addressEntry is the cached [Interface] Address list of one tunnel file,
// valid while it is the same file (os.SameFile: inode or file index) with
// the modification time, size and mode it had when it was parsed. Writes go
// through atomicfile's rename, so a rewrite by another process replaces the
// file even when the timestamp granularity hides the change.
type addressEntry struct {
	info  os.FileInfo
	addrs []string
}

func (e addressEntry) matches(info os.FileInfo) bool {
	return e.info.Size() == info.Size() && e.info.ModTime().Equal(info.ModTime()) &&
		e.info.Mode() == info.Mode() && os.SameFile(e.info, info)
}

// Addresses returns the [Interface] Address list of every saved tunnel,
// keyed by name. Unreadable tunnels are skipped. It backs the editor's
// cross-tunnel duplicate-Address lint, which runs on every keystroke
// debounce: a tunnel is parsed again only when its file's modification
// time or size has changed since the last call, so edits made by this
// process, the CLI or anything else are picked up while unchanged files
// cost one directory read. Safe for concurrent use. The returned slices
// are shared with the cache and must not be modified.
func (s *TunnelStore) Addresses() (map[string][]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	root, release, err := s.borrowRoot()
	if os.IsNotExist(err) {
		return map[string][]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer release()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := dir.ReadDir(-1)
	dir.Close()
	if err != nil {
		if os.IsNotExist(err) {
			return map[string][]string{}, nil
		}
		return nil, err
	}

	s.addrMu.Lock()
	cache := s.addrCache
	s.addrMu.Unlock()

	out := make(map[string][]string, len(entries))
	fresh := make(map[string]addressEntry, len(entries))
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".conf")
		if !ok || e.IsDir() || ValidateTunnelName(name) != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if c, ok := cache[name]; ok && c.matches(info) {
			out[name] = c.addrs
			fresh[name] = c
			continue
		}
		cfg, err := s.loadConfigLocked(name)
		if err != nil {
			continue
		}
		out[name] = cfg.Interface.Address
		fresh[name] = addressEntry{info: info, addrs: cfg.Interface.Address}
	}

	// Replacing the map drops deleted tunnels. A concurrent call may
	// replace it too; either result is a valid snapshot.
	s.addrMu.Lock()
	s.addrCache = fresh
	s.addrMu.Unlock()
	return out, nil
}

// forgetAddresses drops name from the Address cache. Writes by this process
// call it so a rewrite within the filesystem's timestamp granularity that
// keeps the size is not served stale.
func (s *TunnelStore) forgetAddresses(name string) {
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	if _, ok := s.addrCache[name]; ok {
		next := make(map[string]addressEntry, len(s.addrCache))
		for k, v := range s.addrCache {
			if k != name {
				next[k] = v
			}
		}
		s.addrCache = next
	}
}

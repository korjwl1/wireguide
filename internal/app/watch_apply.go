package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/storage"
)

func (w *FolderWatcher) applyName(name string, batch *watchScan) {
	if w.stopped() {
		return
	}
	path := filepath.Join(w.folder, name)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		if _, rootErr := os.Stat(w.folder); errors.Is(rootErr, fs.ErrNotExist) {
			w.reload(w.folder)
			return
		}
		// Deleting a file keeps its tunnel. Forget the import so the same
		// file added again is imported again.
		delete(w.files, name)
		delete(w.issues, name)
		if observed := w.observedState(); observed[path] != "" && !w.evicted(name) {
			delete(observed, path)
			w.saveObserved()
		}
		return
	}
	issue, sum := w.applyFile(path, batch)
	issue.File = name
	switch issue.State {
	case watchStateApplied:
		delete(w.issues, name)
	case watchStateRetry:
		w.scheduleFile(name)
	default:
		if prev, ok := w.issues[name]; !ok || prev != issue {
			slog.Warn("watch folder: file not applied", "file", name, "state", issue.State, "tunnel", issue.Tunnel, "error", issue.Error)
		}
		w.issues[name] = issue
	}
	if observed := w.observedState(); sum != "" && observed[path] != sum {
		observed[path] = sum
		w.saveObserved()
	}
}

// evicted reports whether iCloud Drive replaced name with a placeholder
// (".name.icloud") to free space. The file still exists for the user, so
// what was imported from it is remembered.
func (w *FolderWatcher) evicted(name string) bool {
	_, err := os.Lstat(filepath.Join(w.folder, "."+name+".icloud"))
	return err == nil
}

// applyFile imports, updates or adopts the tunnel for one settled file. It
// returns the last valid version observed for this path. The sidecar
// separately records the version actually applied to a managed tunnel.
func (w *FolderWatcher) applyFile(path string, batch *watchScan) (WatchFileStatus, string) {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(filepath.Base(path), ext)
	if isSyncConflictCopy(base, func(original string) bool {
		_, err := os.Lstat(filepath.Join(w.folder, original+ext))
		return err == nil
	}) {
		return WatchFileStatus{State: WatchStateConflict}, ""
	}
	data, err := readWatchFile(path)
	if err != nil {
		return WatchFileStatus{State: WatchStateReadError, Error: err.Error()}, ""
	}
	// A read on remote storage can finish after the GUI has shut down.
	if w.stopped() {
		return WatchFileStatus{State: watchStateApplied}, ""
	}
	digest := sha256.Sum256(data)
	sum := hex.EncodeToString(digest[:])
	content := string(data)

	if batch.owners == nil {
		batch.owners, err = w.store.WatchedTunnels()
		if err != nil {
			return WatchFileStatus{State: WatchStateReadError, Error: err.Error()}, ""
		}
	}
	owners := batch.owners
	if owner, ok := owners[path]; ok {
		if owner.SHA256 == sum {
			return WatchFileStatus{State: watchStateApplied}, sum
		}
		return w.updateOwned(owner.Name, path, content, sum)
	}

	if w.observedState()[path] == sum {
		return WatchFileStatus{State: WatchStateRemoved}, sum
	}
	cfg, err := config.ParseValid(content)
	if err != nil {
		return WatchFileStatus{State: WatchStateInvalid, Error: err.Error()}, ""
	}
	name, existing, err := w.importName(base, cfg, owners)
	if err != nil {
		return WatchFileStatus{State: WatchStateReadError, Error: err.Error()}, ""
	}
	if existing != "" {
		// Never overwrite a tunnel the folder does not manage: take it
		// over only when it already holds the same config.
		err := w.store.AdoptWatched(existing, content, path, sum)
		if errors.Is(err, storage.ErrNameInUse) {
			return WatchFileStatus{State: WatchStateNameInUse, Tunnel: existing}, ""
		}
		if err != nil {
			return WatchFileStatus{State: WatchStateReadError, Tunnel: existing, Error: err.Error()}, ""
		}
		owners[path] = storage.WatchedTunnel{Name: existing, SHA256: sum}
		slog.Info("watch folder: tunnel with identical config is now managed by the folder", "tunnel", existing, "file", filepath.Base(path))
		return WatchFileStatus{State: watchStateApplied}, sum
	}
	if _, err := w.store.ImportWatched(name, content, path, sum); err != nil {
		return WatchFileStatus{State: WatchStateReadError, Tunnel: name, Error: err.Error()}, ""
	}
	owners[path] = storage.WatchedTunnel{Name: name, SHA256: sum}
	slog.Info("watch folder: imported tunnel", "tunnel", name, "file", filepath.Base(path))
	return WatchFileStatus{State: watchStateApplied}, sum
}

// updateOwned applies new content to the tunnel this file manages, or defers
// it while that tunnel is in use.
func (w *FolderWatcher) updateOwned(name, path, content, sum string) (WatchFileStatus, string) {
	cfg, err := config.ParseValid(content)
	if err != nil {
		return WatchFileStatus{State: WatchStateInvalid, Tunnel: name, Error: err.Error()}, ""
	}
	// Register before querying. If a disconnect arrives while the
	// reply is in flight, the coalesced retry runs after publication.
	w.statusMu.Lock()
	if !slices.Contains(w.waiting, name) {
		w.waiting = append(w.waiting, name)
	}
	w.statusMu.Unlock()
	inUse, err := w.profiles.inUse(name)
	if err != nil || inUse {
		issue := WatchFileStatus{State: WatchStatePending, Tunnel: name}
		if err != nil {
			issue.Error = err.Error()
		}
		// A subsequent deletion must also suppress this deferred
		// version, even after an app restart.
		return issue, sum
	}
	if w.stopped() {
		return WatchFileStatus{State: watchStateApplied}, ""
	}
	cfg.Name = name
	if err := w.profiles.commitEdit(cfg, path, sum); err != nil {
		switch {
		case errors.Is(err, errProfileInUse):
			return WatchFileStatus{State: WatchStatePending, Tunnel: name}, sum
		case errors.Is(err, storage.ErrNotWatched), errors.Is(err, storage.ErrEditChanged):
			return WatchFileStatus{State: watchStateRetry}, sum
		default:
			return WatchFileStatus{State: WatchStateReadError, Tunnel: name, Error: err.Error()}, sum
		}
	}
	slog.Info("watch folder: updated tunnel", "tunnel", name, "file", filepath.Base(path))
	return WatchFileStatus{State: watchStateApplied}, sum
}

// importName returns the tunnel name for a new file and the stored tunnel
// already using it, or "" when the name is free.
//
// Tunnel names are ASCII. A file name in another script loses exactly the
// part that tells it apart (회사.conf and 집.conf both become "tunnel"), so a
// taken name says nothing about the file and the next free number is used.
// For an ASCII file name the existing tunnel is most likely the same
// profile, so it is reported instead of duplicated.
func (w *FolderWatcher) importName(base string, cfg *config.WireGuardConfig, owners map[string]storage.WatchedTunnel) (name, existing string, err error) {
	names, err := w.store.List()
	if err != nil {
		return "", "", err
	}
	name = storage.SanitizeTunnelName(base)
	existing = storedName(names, name)
	if existing == "" || !strings.ContainsFunc(base, func(r rune) bool { return r > unicode.MaxASCII }) {
		return name, existing, nil
	}
	content := config.Serialize(cfg)
	managed := make(map[string]bool, len(owners))
	for file, owner := range owners {
		managed[owner.Name] = filepath.Dir(file) == w.folder
	}
	for i := range maxNumberedNames {
		candidate := numberedName(name, i)
		taken := storedName(names, candidate)
		if taken == "" {
			return candidate, "", nil
		}
		if managed[taken] {
			continue
		}
		// The same profile, for example from a previous watch folder.
		if stored, err := w.store.Load(taken); err == nil && config.Serialize(stored) == content {
			return candidate, taken, nil
		}
	}
	return name, existing, nil
}

func (w *FolderWatcher) observedState() map[string]string {
	if w.observed == nil {
		observed, err := w.state.Load()
		if err != nil {
			slog.Warn("watch folder: cannot read state", "error", err)
			observed = map[string]string{}
		}
		w.observed = observed
	}
	return w.observed
}

func (w *FolderWatcher) saveObserved() {
	if err := w.state.Save(w.observed); err != nil {
		slog.Warn("watch folder: cannot save state", "error", err)
	}
}

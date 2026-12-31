package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// maxWatchFolderFiles: a folder with thousands of entries is a wrong choice
// of folder rather than a tunnel collection.
const maxWatchFolderFiles = 256

var errTooManyWatchFiles = fmt.Errorf("watch folder has more than %d .conf files; only the first %d are imported", maxWatchFolderFiles, maxWatchFolderFiles)

// isWatchCandidate filters names: ".conf" in any case, not hidden. iCloud's
// placeholders for files not downloaded yet (".name.conf.icloud") are hidden
// and do not end in ".conf"; the real file produces its own event.
func isWatchCandidate(name string) bool {
	return !strings.HasPrefix(name, ".") && strings.EqualFold(filepath.Ext(name), ".conf")
}

// listWatchFolder returns the candidate regular files, sorted. Symlinks are
// skipped so the folder cannot point the import at files elsewhere.
func listWatchFolder(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, entry := range entries {
		name := entry.Name()
		if !isWatchCandidate(name) || !importableMode(entry.Type(), func() bool { return isCloudPath(filepath.Join(folder, name)) }) {
			continue
		}
		if len(out) == maxWatchFolderFiles {
			return out, errTooManyWatchFiles
		}
		out = append(out, name)
	}
	return out, nil
}

// readWatchFile reads a bounded regular file, like the manual file import.
// Lstat first: a symlink is not followed.
func readWatchFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !importableMode(info.Mode(), func() bool { return isCloudPath(path) }) {
		return nil, fmt.Errorf("config must be a regular file")
	}
	return readImportFile(path, maxReadFileSize)
}

// validateWatchFolder checks a folder chosen in Settings. A missing folder
// returns an error matching fs.ErrNotExist.
func validateWatchFolder(folder, tunnelsDir string) error {
	if !filepath.IsAbs(folder) || filepath.Clean(folder) != folder {
		return fmt.Errorf("watch folder must be a clean absolute path")
	}
	info, err := os.Stat(folder)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("watch folder %q is not a folder", folder)
	}
	if rel, err := filepath.Rel(tunnelsDir, folder); err == nil && filepath.IsLocal(rel) {
		return fmt.Errorf("the app's own tunnel folder cannot be the watch folder")
	}
	return nil
}

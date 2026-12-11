// Package logrotate provides a small size-based rotating file writer. It
// exists so the root helper can own its log file instead of leaving launchd to
// append to it forever.
package logrotate

import (
	"fmt"
	"os"
	"runtime"
	"sync"
)

// fileMode is the mode of the live log and its rotated siblings: owner
// read/write, group read, nothing for others, like the helper's other
// data. On macOS /var/log files get group wheel, so only root reads them.
const fileMode os.FileMode = 0o640

// Restrict tightens an existing log file that this package does not write,
// such as launchd's capture of the helper's stderr or the opt-in raw stderr
// file, to the same 0640 mode. Those files can hold panic stacks. A missing
// file is left alone; Windows is skipped, where the mode means little.
func Restrict(path string) {
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, fileMode)
	}
}

// Writer is an io.WriteCloser that appends to Path and rotates by size:
// Path -> Path.1 -> ... -> Path.<MaxFiles>; the oldest is dropped. Rotation
// happens in-process so no external signal is needed.
//
// maxBytes is a nominal per-file threshold checked before each write: a write
// that would push a non-empty file past it rotates first. A single Write
// larger than maxBytes is written whole, so a file can exceed the threshold.
// Steady-state usage is about maxBytes x (maxFiles+1); this is not a hard
// disk cap.
type Writer struct {
	path     string
	maxBytes int64
	maxFiles int

	mu   sync.Mutex
	f    *os.File
	size int64
}

// Open opens (creating if needed, mode 0640, O_APPEND) the log at path. If an
// existing file is already larger than maxBytes it is rotated immediately:
// it is kept, whole, as the .1 sibling (not truncated) and ages out as later
// rotations shift it up. Existing files from older builds, which used 0644,
// are tightened to 0640 (not on Windows, where the mode means little).
func Open(path string, maxBytes int64, maxFiles int) (*Writer, error) {
	if maxBytes <= 0 || maxFiles < 1 {
		return nil, fmt.Errorf("logrotate: invalid limits (%d bytes, %d files)", maxBytes, maxFiles)
	}
	w := &Writer{path: path, maxBytes: maxBytes, maxFiles: maxFiles}
	if runtime.GOOS != "windows" {
		for i := 1; i <= maxFiles; i++ {
			_ = os.Chmod(fmt.Sprintf("%s.%d", path, i), fileMode)
		}
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() > maxBytes {
		if err := w.rotateFiles(); err != nil {
			return nil, err
		}
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Writer) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, fileMode)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = f.Chmod(fileMode)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f, w.size = f, fi.Size()
	return nil
}

// rotateFiles shifts the numbered files up and moves the live file to .1.
// The live file handle must already be closed.
func (w *Writer) rotateFiles() error {
	_ = os.Remove(fmt.Sprintf("%s.%d", w.path, w.maxFiles))
	for i := w.maxFiles - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", w.path, i)
		if _, err := os.Stat(src); err == nil {
			if err := os.Rename(src, fmt.Sprintf("%s.%d", w.path, i+1)); err != nil {
				return err
			}
		}
	}
	if _, err := os.Stat(w.path); err == nil {
		return os.Rename(w.path, w.path+".1")
	}
	return nil
}

// Write implements io.Writer.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		_ = w.f.Close()
		w.f = nil
		if err := w.rotateFiles(); err != nil {
			// Keep logging rather than losing lines; try to reopen.
			_ = w.openLocked()
		} else if err := w.openLocked(); err != nil {
			return 0, err
		}
		if w.f == nil {
			return 0, fmt.Errorf("logrotate: cannot reopen %s", w.path)
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// Close closes the live file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

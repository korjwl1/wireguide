//go:build darwin

package app

/*
#cgo LDFLAGS: -framework CoreServices
#include <CoreServices/CoreServices.h>
#include <stdint.h>
#include <stdlib.h>

struct wg_fsevents;
struct wg_fsevents *wg_fsevents_start(const char *path, uintptr_t handle, double latency, uint32_t flags);
void wg_fsevents_stop(struct wg_fsevents *w);
*/
import "C"

import (
	"fmt"
	"path/filepath"
	"runtime/cgo"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/text/unicode/norm"
)

// fseventsLatency is how long FSEvents may hold events to coalesce them.
// Kept short: the watcher debounces each file itself.
const fseventsLatency = 0.2

// fseventsStream is the macOS watch-folder event source. FSEvents watches
// the directory as a whole, unlike kqueue, which needs an open descriptor
// for every file in it. With contents set it reports file-level events
// (kFSEventStreamCreateFlagFileEvents); otherwise only which directories
// changed, which is enough while waiting for a missing folder to appear in
// its parent. Streams are recursive; the watcher ignores paths outside the
// folder's own entries.
//
// Lost or coalesced history (MustScanSubDirs, user/kernel dropped events)
// and a full event buffer are reported as errWatchOverflow, so the watcher
// rescans. kFSEventStreamCreateFlagWatchRoot reports the folder itself
// being moved or deleted as a removal of the folder.
type fseventsStream struct {
	root   string // folder as configured
	real   string // the same folder with symlinks resolved, as FSEvents reports it
	events chan watchEvent
	errs   chan error
	stream *C.struct_wg_fsevents
	handle cgo.Handle
	closed atomic.Bool
}

func newFolderEvents(path string, contents bool) (folderEvents, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	s := &fseventsStream{
		root:   path,
		real:   real,
		events: make(chan watchEvent, 1024),
		errs:   make(chan error, 1),
	}
	s.handle = cgo.NewHandle(s)
	flags := C.uint32_t(C.kFSEventStreamCreateFlagNoDefer | C.kFSEventStreamCreateFlagWatchRoot)
	if contents {
		flags |= C.kFSEventStreamCreateFlagFileEvents
	}
	cpath := C.CString(real)
	defer C.free(unsafe.Pointer(cpath))
	s.stream = C.wg_fsevents_start(cpath, C.uintptr_t(s.handle), C.double(fseventsLatency), flags)
	if s.stream == nil {
		s.handle.Delete()
		return nil, fmt.Errorf("cannot start an FSEvents stream for %s", path)
	}
	return s, nil
}

func (s *fseventsStream) Events() <-chan watchEvent { return s.events }
func (s *fseventsStream) Errors() <-chan error      { return s.errs }

// Close stops the stream. When it returns, no callback runs any more, so the
// handle can be released. Safe to call twice.
func (s *fseventsStream) Close() {
	if s.closed.Swap(true) {
		return
	}
	C.wg_fsevents_stop(s.stream)
	s.stream = nil
	s.handle.Delete()
}

// FSEvents event flags as Go constants, so tests (which cannot use cgo) can
// build events.
const (
	fsevMustScanSubDirs  = uint32(C.kFSEventStreamEventFlagMustScanSubDirs)
	fsevUserDropped      = uint32(C.kFSEventStreamEventFlagUserDropped)
	fsevKernelDropped    = uint32(C.kFSEventStreamEventFlagKernelDropped)
	fsevRootChanged      = uint32(C.kFSEventStreamEventFlagRootChanged)
	fsevItemCreated      = uint32(C.kFSEventStreamEventFlagItemCreated)
	fsevItemRemoved      = uint32(C.kFSEventStreamEventFlagItemRemoved)
	fsevItemRenamed      = uint32(C.kFSEventStreamEventFlagItemRenamed)
	fsevItemModified     = uint32(C.kFSEventStreamEventFlagItemModified)
	fsevItemCloned       = uint32(C.kFSEventStreamEventFlagItemCloned)
	fsevItemInodeMetaMod = uint32(C.kFSEventStreamEventFlagItemInodeMetaMod)
	fsevItemXattrMod     = uint32(C.kFSEventStreamEventFlagItemXattrMod)
	fsevItemIsFile       = uint32(C.kFSEventStreamEventFlagItemIsFile)
	fsevItemIsDir        = uint32(C.kFSEventStreamEventFlagItemIsDir)
	fsevItemIsSymlink    = uint32(C.kFSEventStreamEventFlagItemIsSymlink)

	fseventsRescanFlags  = fsevMustScanSubDirs | fsevUserDropped | fsevKernelDropped
	fseventsContentFlags = fsevItemCreated | fsevItemRemoved | fsevItemRenamed | fsevItemModified | fsevItemCloned
	fseventsItemFlags    = fsevItemIsFile | fsevItemIsDir | fsevItemIsSymlink
	fseventsGoneFlags    = fsevItemRemoved | fsevItemRenamed
)

//export wgFSEventsCallback
func wgFSEventsCallback(handle C.uintptr_t, path *C.char, flags C.uint32_t) {
	s, ok := cgo.Handle(handle).Value().(*fseventsStream)
	if !ok || s.closed.Load() {
		return
	}
	s.deliver(C.GoString(path), uint32(flags))
}

// deliver runs on the stream's dispatch queue. It never blocks: Close waits
// for a running callback, and the loop that consumes events is the one that
// calls Close.
func (s *fseventsStream) deliver(path string, flags uint32) {
	switch {
	case flags&fseventsRescanFlags != 0:
		s.overflow()
		return
	case flags&fsevRootChanged != 0:
		s.send(watchEvent{Path: s.root, Kind: watchRemoved})
		return
	case flags&fseventsItemFlags != 0 && flags&fseventsContentFlags == 0:
		return // attributes, owner or extended attributes only
	}
	kind := watchChanged
	if flags&fseventsGoneFlags != 0 {
		kind = watchRemoved
	}
	s.send(watchEvent{Path: s.mapPath(path), Kind: kind})
}

// mapPath turns a reported path back into one under the configured folder,
// so a folder reached through a symlink (/var → /private/var) still matches.
// APFS is usually case-insensitive, so the prefix is compared that way.
func (s *fseventsStream) mapPath(path string) string {
	// Compare whole components: the same name can be stored composed (NFC)
	// or decomposed (NFD), which differ in length.
	rest := path
	for range strings.Count(s.real, "/") {
		i := strings.IndexByte(rest[1:], '/')
		if i < 0 {
			rest = ""
			break
		}
		rest = rest[1+i:]
	}
	prefix := path[:len(path)-len(rest)]
	if strings.EqualFold(norm.NFC.String(prefix), norm.NFC.String(s.real)) {
		return s.root + rest
	}
	return path
}

func (s *fseventsStream) send(ev watchEvent) {
	select {
	case s.events <- ev:
	default:
		s.overflow()
	}
}

func (s *fseventsStream) overflow() {
	select {
	case s.errs <- errWatchOverflow:
	default: // a rescan is already pending
	}
}

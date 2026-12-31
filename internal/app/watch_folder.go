package app

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/storage"
)

// watchQuietPeriod is how long a file must see no further events before it
// is read, so a burst (write in chunks, write-then-rename, a sync client
// replacing the file) is read once, after it settles.
const watchQuietPeriod = time.Second

// Watch-folder file states reported to the Settings view.
const (
	WatchStateInvalid   = "invalid"   // not a valid WireGuard config; retried when the file changes
	WatchStatePending   = "pending"   // update waits until the tunnel is disconnected
	WatchStateRemoved   = "removed"   // tunnel deleted in the app; imported again when the file changes
	WatchStateReadError = "error"     // could not be read or saved; retried on the next event or rescan
	WatchStateNameInUse = "name_used" // a different tunnel with this name exists; skipped
	WatchStateConflict  = "conflict"  // a sync client's conflict copy; skipped
	watchStateApplied   = "applied"   // internal: nothing to report
	watchStateRetry     = "retry"     // internal: ownership changed meanwhile, look again
)

// WatchFileStatus describes a watch-folder file that was not applied.
type WatchFileStatus struct {
	File   string `json:"file"` // base name inside the folder
	Tunnel string `json:"tunnel,omitempty"`
	State  string `json:"state"`
	Error  string `json:"error,omitempty"`
}

// WatchFolderStatus is the watch folder's current state. Files lists only
// files that need the user's attention.
type WatchFolderStatus struct {
	Folder string            `json:"folder"`
	Error  string            `json:"error,omitempty"`
	Files  []WatchFileStatus `json:"files"`
}

// FolderWatcher imports WireGuard configs from the watch folder and applies
// later changes to the tunnels it imported (issue #60).
//
// It is event-driven: an OS watch on the folder (FSEvents on macOS, which
// watches the directory without a descriptor per file; inotify on Linux and
// ReadDirectoryChangesW on Windows through fsnotify) reports changes to
// ".conf" files, and each file is read once it has been quiet for
// watchQuietPeriod. The platform part is the small folderEvents interface;
// debounce, rescans and import decisions are shared. Parse and Validate
// still reject a file caught half-written. There is no periodic poll. A
// full rescan runs when the watcher starts, when the folder setting changes,
// on system wake, on a network change, and after a watcher error or lost
// events.
//
// Remote edits on network mounts (SMB, NFS) usually produce no local file
// events; they are picked up at the next rescan. A local sync client
// (iCloud Drive, Dropbox, OneDrive) writes the files on this machine, so
// its changes do produce events.
//
// When the folder is removed or its volume unmounted, the watcher moves to
// the parent folder and waits for the folder to reappear, without retrying
// on a timer. If the parent is gone too, the next rescan trigger re-arms it.
type FolderWatcher struct {
	store    *storage.TunnelStore
	profiles profileEditor
	state    *storage.WatchFolderState
	quiet    time.Duration
	after    func(time.Duration, func()) func() bool
	// newEvents opens the OS event source (newFolderEvents).
	newEvents func(path string, contents bool) (folderEvents, error)

	rescanCh chan struct{}
	retryCh  chan struct{}

	statusMu sync.Mutex
	status   WatchFolderStatus
	waiting  []string        // tunnels whose update waits for a disconnect
	idle     map[string]bool // observed idle while waiting, coalesced until retry

	// Owned by the Run goroutine.
	done      <-chan struct{}
	folder    string
	watcher   folderEvents
	folderErr string
	present   bool // folder validated and listed by the last reload
	timers    map[string]*watchTimer
	queued    *watchScan // shared only until the first timer in the batch settles
	settled   chan *watchTimer
	files     map[string]bool // candidates selected by the same limit as a full scan
	truncated bool
	issues    map[string]WatchFileStatus
	observed  map[string]string // last valid version seen, including deferred changes
	errorRun  int               // consecutive watcher errors without a good event
}

// profileEditor is what the watcher needs from the helper to change a tunnel
// it manages: only the helper knows whether that tunnel is in use.
type profileEditor interface {
	inUse(name string) (bool, error)
	commitEdit(cfg *config.WireGuardConfig, file, sum string) error
}

// NewFolderWatcher creates a watcher that imports through service.
func NewFolderWatcher(service *TunnelService, state *storage.WatchFolderState) *FolderWatcher {
	return &FolderWatcher{
		store:     service.tunnelStore,
		profiles:  service,
		state:     state,
		quiet:     watchQuietPeriod,
		after:     func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop },
		newEvents: newFolderEvents,
		rescanCh:  make(chan struct{}, 1),
		retryCh:   make(chan struct{}, 1),
		status:    WatchFolderStatus{Files: []WatchFileStatus{}},
		timers:    map[string]*watchTimer{},
		files:     map[string]bool{},
		settled:   make(chan *watchTimer, maxWatchFolderFiles),
		issues:    map[string]WatchFileStatus{},
	}
}

// Status returns a copy of the current state.
func (w *FolderWatcher) Status() WatchFolderStatus {
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	out := w.status
	out.Files = append([]WatchFileStatus{}, w.status.Files...)
	return out
}

// Rescan asks Run to re-read the folder setting, re-arm the watch and look
// at every file again. Safe from any goroutine; requests coalesce.
func (w *FolderWatcher) Rescan() {
	select {
	case w.rescanCh <- struct{}{}:
	default:
	}
}

// ObserveActive receives live and wanted names. Only retry profiles that
// became idle, so unrelated active profiles do not request extra samples.
func (w *FolderWatcher) ObserveActive(active []string) {
	w.statusMu.Lock()
	retry := false
	for _, name := range w.waiting {
		if !slices.Contains(active, name) {
			if w.idle == nil {
				w.idle = make(map[string]bool)
			}
			w.idle[name] = true
			retry = true
		}
	}
	w.statusMu.Unlock()
	if retry {
		select {
		case w.retryCh <- struct{}{}:
		default:
		}
	}
}

// Run watches the folder that setting returns until done is closed. setting is
// read again on every rescan; while it cannot be read, the current folder
// stays watched. onChange runs when the status changes.
func (w *FolderWatcher) Run(setting func() (string, error), onChange func(WatchFolderStatus), done <-chan struct{}) {
	w.done = done
	defer func() {
		w.disarm()
		w.stopTimers()
	}()
	rescan := func() {
		folder, err := setting()
		if err != nil {
			slog.Warn("watch folder: cannot read the setting", "error", err)
			folder = w.folder
		}
		w.reload(folder)
	}
	rescan()
	w.publish(onChange)
	for {
		var events <-chan watchEvent
		var errs <-chan error
		if w.watcher != nil {
			events, errs = w.watcher.Events(), w.watcher.Errors()
		}
		select {
		case <-done:
			return
		case <-w.rescanCh:
			rescan()
		case <-w.retryCh:
			w.retryWaiting()
		case ev, ok := <-events:
			if ok {
				w.errorRun = 0
				w.handleEvent(ev)
			} else {
				w.disarm()
			}
		case err, ok := <-errs:
			if ok {
				w.handleWatchError(err)
			} else {
				w.disarm()
			}
		case item := <-w.settled:
			w.settle(item)
		}
		w.publish(onChange)
	}
}

// handleWatchError rescans after lost events, and re-arms after a backend
// error. A watcher that keeps failing is closed until the next rescan
// trigger instead of being re-armed in a tight loop.
func (w *FolderWatcher) handleWatchError(err error) {
	if errors.Is(err, errWatchOverflow) {
		// A missing root or its replacement can be one of the lost events.
		w.reload(w.folder)
		return
	}
	w.errorRun++
	slog.Warn("watch folder: watcher error", "error", err)
	if w.errorRun > 3 {
		w.disarm()
		w.folderErr = fmt.Sprintf("watching stopped after repeated errors: %v", err)
		return
	}
	w.reload(w.folder)
}

// reload re-arms the watch for folder and rescans it.
func (w *FolderWatcher) reload(folder string) {
	w.stopTimers()
	clear(w.files)
	w.truncated = false
	if folder != w.folder {
		w.folder = folder
		w.issues = map[string]WatchFileStatus{}
		w.observed = nil
		w.errorRun = 0
	}
	w.folderErr = ""
	w.present = false
	w.disarm()
	if folder == "" {
		return
	}
	// Settings normally hold a validated folder; re-check because
	// config.json can be edited by hand, and importing from the tunnel
	// folder itself would duplicate every tunnel.
	if err := validateWatchFolder(folder, w.store.Dir()); err != nil {
		w.folderErr = err.Error()
		if errors.Is(err, fs.ErrNotExist) {
			// Removed or unmounted: wait for it to reappear in its parent.
			if armErr := w.arm(filepath.Dir(folder), false); armErr != nil {
				slog.Debug("watch folder: parent not watchable", "error", armErr)
			}
		}
		return
	}
	w.present = true
	if err := w.arm(folder, true); err != nil {
		w.folderErr = fmt.Sprintf("cannot watch the folder for changes: %v", err)
	}
	w.refreshFiles("")
}

// arm watches path: the folder's entries when contents is set, otherwise
// only enough to notice the folder appearing inside path (its parent).
func (w *FolderWatcher) arm(path string, contents bool) error {
	watcher, err := w.newEvents(path, contents)
	if err != nil {
		return err
	}
	w.watcher = watcher
	return nil
}

func (w *FolderWatcher) disarm() {
	if w.watcher != nil {
		w.watcher.Close()
	}
	w.watcher = nil
}

// refreshFiles lists the folder, forgets files that are gone and schedules
// the listed ones. With changedName set it schedules only the files that
// change affects, so a steady stream of writes to one file cannot postpone
// the others indefinitely.
func (w *FolderWatcher) refreshFiles(changedName string) {
	names, err := listWatchFolder(w.folder)
	complete := err == nil
	w.truncated = errors.Is(err, errTooManyWatchFiles)
	if complete && w.folderErr == errTooManyWatchFiles.Error() {
		w.folderErr = ""
	}
	if err != nil {
		w.folderErr = err.Error()
		if !errors.Is(err, errTooManyWatchFiles) {
			return
		}
	}
	listed := make(map[string]bool, len(names))
	for _, name := range names {
		listed[name] = true
	}
	previous := w.files
	w.files = listed
	for name, timer := range w.timers {
		if !listed[name] {
			timer.stop()
			delete(w.timers, name)
		}
	}
	for name := range w.issues {
		if !listed[name] {
			delete(w.issues, name)
		}
	}
	if complete {
		observed := w.observedState()
		changed := false
		for path := range observed {
			name := filepath.Base(path)
			if filepath.Dir(path) != w.folder || (!listed[name] && !w.evicted(name)) {
				delete(observed, path)
				changed = true
			}
		}
		if changed {
			w.saveObserved()
		}
	}
	for _, name := range names {
		if changedName == "" || !previous[name] || name == changedName || numberedSibling(name, changedName) {
			w.scheduleFile(name)
		}
	}
}

// handleEvent turns one OS event into a debounced file check, or a reload
// when the folder itself disappears or reappears.
func (w *FolderWatcher) handleEvent(ev watchEvent) {
	path := filepath.Clean(ev.Path)
	if !w.present {
		// Waiting in the parent: the folder itself or (FSEvents reports
		// directories) the parent changed. Re-arm only once it exists, so
		// unrelated activity in the parent costs a stat, not a new stream.
		if path == w.folder || path == filepath.Dir(w.folder) {
			if info, err := os.Stat(w.folder); err == nil && info.IsDir() {
				w.reload(w.folder)
			}
		}
		return
	}
	if path == w.folder {
		if ev.Kind == watchRemoved {
			w.reload(w.folder)
		}
		return
	}
	if filepath.Dir(path) != w.folder {
		return
	}
	name := filepath.Base(path)
	if !isWatchCandidate(name) {
		return
	}
	// Recompute the sorted admission set at the limit. Deleting one file
	// can admit a previously skipped file without a new event for it.
	if (w.truncated && ev.Kind == watchRemoved) || (!w.files[name] && len(w.files) >= maxWatchFolderFiles) {
		w.refreshFiles(name)
		return
	}
	if !w.files[name] {
		// FSEvents flags both ends of a rename the same way, so a file moved
		// into the folder also arrives as a removal. Only the disk can tell.
		if ev.Kind == watchRemoved {
			if _, err := os.Lstat(path); err != nil {
				return
			}
		}
		w.files[name] = true
	}
	w.scheduleFile(name)
	// A numbered copy depends on whether its unnumbered original exists.
	// Only revisit siblings of this file, without scanning the directory.
	for other := range w.files {
		if numberedSibling(other, name) {
			w.scheduleFile(other)
		}
	}
}

// An expired callback can already be queued when Stop runs. Pointer identity
// distinguishes it from a later edit or a file in a newly selected folder.
type watchTimer struct {
	name  string
	stop  func() bool
	batch *watchScan
}

type watchScan struct {
	owners map[string]storage.WatchedTunnel
}

func (w *FolderWatcher) scheduleFile(name string) {
	// A burst of events and a full scan both need just one owner lookup.
	// Start a new batch as soon as the old index could have been read.
	if w.queued == nil {
		w.queued = &watchScan{}
	}
	if previous := w.timers[name]; previous != nil {
		previous.stop()
	}
	item := &watchTimer{name: name, batch: w.queued}
	done := w.done
	item.stop = w.after(w.quiet, func() {
		select {
		case w.settled <- item:
		case <-done:
		}
	})
	w.timers[name] = item
}

func (w *FolderWatcher) stopTimers() {
	w.queued = nil
	for name, timer := range w.timers {
		timer.stop()
		delete(w.timers, name)
	}
}

func (w *FolderWatcher) settle(item *watchTimer) {
	if item == nil || w.timers[item.name] != item {
		return
	}
	delete(w.timers, item.name)
	if w.queued == item.batch {
		w.queued = nil
	}
	if w.present {
		w.applyName(item.name, item.batch)
	}
}

func (w *FolderWatcher) retryWaiting() {
	w.statusMu.Lock()
	idle := w.idle
	w.idle = nil
	w.statusMu.Unlock()
	if !w.present {
		return
	}
	batch := &watchScan{}
	for name, issue := range w.issues {
		if issue.State == WatchStatePending && idle[issue.Tunnel] && w.timers[name] == nil {
			w.applyName(name, batch)
		}
	}
}

func (w *FolderWatcher) stopped() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// publish copies the loop's view into the shared status and reports a change.
func (w *FolderWatcher) publish(onChange func(WatchFolderStatus)) {
	next := WatchFolderStatus{Folder: w.folder, Error: w.folderErr, Files: []WatchFileStatus{}}
	var waiting []string
	for _, issue := range w.issues {
		next.Files = append(next.Files, issue)
		if issue.State == WatchStatePending {
			waiting = append(waiting, issue.Tunnel)
		}
	}
	sort.Slice(next.Files, func(i, j int) bool { return next.Files[i].File < next.Files[j].File })
	w.statusMu.Lock()
	changed := !reflect.DeepEqual(w.status, next)
	w.status, w.waiting = next, waiting
	w.statusMu.Unlock()
	if changed && onChange != nil {
		onChange(next)
	}
}

// folderEvents is the platform file-event source for one directory
// (watch_fsevents_darwin.go, watch_fsnotify_other.go). Close must stop all
// delivery before it returns and may be called twice.
type folderEvents interface {
	Events() <-chan watchEvent
	Errors() <-chan error
	Close()
}

type watchEventKind int

const (
	watchChanged watchEventKind = iota // created, written or renamed into place
	watchRemoved                       // removed or renamed away
)

// watchEvent is one change below the watched directory.
type watchEvent struct {
	Path string
	Kind watchEventKind
}

// errWatchOverflow reports lost or coalesced events: the watcher rescans.
var errWatchOverflow = errors.New("watch folder: events were lost")

// SetFolderWatcher wires the GUI's watcher so the Settings view can read its
// status and setting changes can trigger a rescan. Called once from gui.Run.
//
//wails:ignore
func (s *TunnelService) SetFolderWatcher(w *FolderWatcher) { s.folderWatcher = w }

// GetWatchFolderStatus returns the watch folder's current state.
func (s *TunnelService) GetWatchFolderStatus() WatchFolderStatus {
	if s.folderWatcher == nil {
		return WatchFolderStatus{Files: []WatchFileStatus{}}
	}
	return s.folderWatcher.Status()
}

// ChooseWatchFolder shows a native folder picker and returns the chosen
// folder, or "" when the user cancelled. It does not save the setting.
func (s *TunnelService) ChooseWatchFolder() (string, error) {
	if s.app == nil {
		return "", fmt.Errorf("app not initialized")
	}
	return s.app.Dialog.OpenFile().
		CanChooseDirectories(true).
		CanChooseFiles(false).
		CanCreateDirectories(true).
		PromptForSingleSelection()
}

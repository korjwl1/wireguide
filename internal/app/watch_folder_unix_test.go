//go:build !windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

// watchFixture is a TunnelService backed by a fake helper whose active
// tunnel set the test controls, plus a watch folder and its watcher. The
// unit tests drive the watcher's loop methods directly: events are fed with
// event(), and flush() ends every pending quiet period at once, so nothing
// waits on real time.
type watchFixture struct {
	t       *testing.T
	svc     *TunnelService
	state   *storage.WatchFolderState
	watcher *FolderWatcher
	folder  string
	stopped int // timers stopped by a newer event for the same file

	mu           sync.Mutex
	active       []string
	idleRequests []string
	beforeReply  func()
}

func newWatchFixture(t *testing.T) *watchFixture {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "wgw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &watchFixture{t: t, folder: filepath.Join(t.TempDir(), "sync")}
	if err := os.Mkdir(f.folder, 0700); err != nil {
		t.Fatal(err)
	}
	addr := filepath.Join(dir, "s")
	l, err := ipc.Listen(addr, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	server := ipc.NewServer(l)
	server.Handle(ipc.MethodPing, func(json.RawMessage) (interface{}, error) {
		return ipc.PingResponse{Version: ipc.ProtocolVersion}, nil
	})
	server.Handle(ipc.MethodActiveTunnels, func(raw json.RawMessage) (interface{}, error) {
		var req ipc.ActiveTunnelsRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		f.mu.Lock()
		f.idleRequests = append(f.idleRequests, req.AwaitIdle)
		names := slices.Clone(f.active)
		fn := f.beforeReply
		f.beforeReply = nil
		f.mu.Unlock()
		if fn != nil {
			fn()
		}
		return ipc.ActiveTunnelsResponse{Names: names}, nil
	})
	store := storage.NewTunnelStore(t.TempDir())
	serveTestEdits(server, store)
	go server.Serve()
	t.Cleanup(server.Shutdown)
	client, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })

	f.svc = &TunnelService{tunnelStore: store, clients: ipc.NewClientHolder(client)}
	f.state = storage.NewWatchFolderState(t.TempDir())
	f.restart()
	return f
}

// restart replaces the watcher, as an app restart would; the stored state
// and tunnels stay.
func (f *watchFixture) restart() {
	if f.watcher != nil {
		f.watcher.disarm()
	}
	w := NewFolderWatcher(f.svc, f.state)
	w.after = func(time.Duration, func()) func() bool {
		return func() bool { f.stopped++; return true }
	}
	f.t.Cleanup(w.disarm)
	f.watcher = w
}

func (f *watchFixture) setActive(names ...string) {
	f.mu.Lock()
	f.active = names
	f.mu.Unlock()
}

// start is the watcher's first reload: arm the watch and schedule every file.
func (f *watchFixture) start() { f.watcher.reload(f.folder) }

// flush ends every running quiet period and returns the published status.
func (f *watchFixture) flush() WatchFolderStatus {
	names := make([]string, 0, len(f.watcher.timers))
	for name := range f.watcher.timers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		f.watcher.settle(f.watcher.timers[name])
	}
	f.watcher.publish(nil)
	return f.watcher.Status()
}

func (f *watchFixture) event(name string, kind watchEventKind) {
	f.watcher.handleEvent(watchEvent{Path: filepath.Join(f.folder, name), Kind: kind})
}

// write stores a file and delivers the event its write would produce.
func (f *watchFixture) write(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.folder, name), []byte(content), 0600); err != nil {
		f.t.Fatal(err)
	}
	f.event(name, watchChanged)
}

func (f *watchFixture) dns(name string) string {
	f.t.Helper()
	cfg, err := f.svc.tunnelStore.Load(name)
	if err != nil {
		f.t.Fatalf("load %s: %v", name, err)
	}
	return strings.Join(cfg.Interface.DNS, ",")
}

func (f *watchFixture) tunnels() []string {
	names, _ := f.svc.tunnelStore.List()
	return names
}

func watchConf(dns string) string {
	return strings.Replace(lintTestConf("10.7.0.2/32"), "[Peer]", "DNS = "+dns+"\n[Peer]", 1)
}

func TestWatchFolderImportsSettledFilesAndAppliesChanges(t *testing.T) {
	f := newWatchFixture(t)
	if err := os.WriteFile(filepath.Join(f.folder, "office.conf"), []byte(watchConf("1.1.1.1")), 0600); err != nil {
		t.Fatal(err)
	}
	// The start rescan schedules existing files; nothing is read before the
	// quiet period ends.
	f.start()
	if f.svc.tunnelStore.Exists("office") {
		t.Fatal("imported before the quiet period ended")
	}
	f.flush()
	if got := f.dns("office"); got != "1.1.1.1" {
		t.Fatalf("imported DNS = %q", got)
	}

	// Names that are not configs and hidden files
	// start nothing.
	f.write("notes.txt", "not a config")
	f.write(".hidden.conf", watchConf("1.1.1.1"))
	if len(f.watcher.timers) != 0 {
		t.Fatalf("unexpected pending files: %v", f.watcher.timers)
	}

	// A change is applied to the same tunnel, even after a rename in the app.
	if err := f.svc.tunnelStore.Rename("office", "work"); err != nil {
		t.Fatal(err)
	}
	f.write("office.conf", watchConf("9.9.9.9"))
	if st := f.flush(); len(st.Files) != 0 || st.Error != "" {
		t.Fatalf("status = %+v", st)
	}
	if got := f.dns("work"); got != "9.9.9.9" {
		t.Fatalf("updated DNS = %q", got)
	}
	if got := f.tunnels(); !slices.Equal(got, []string{"work"}) {
		t.Fatalf("tunnels = %v", got)
	}

	// A sync client rewriting the same bytes changes nothing.
	stored := filepath.Join(f.svc.tunnelStore.Dir(), "work.conf")
	before, err := os.Stat(stored)
	if err != nil {
		t.Fatal(err)
	}
	f.write("office.conf", watchConf("9.9.9.9"))
	f.flush()
	if after, err := os.Stat(stored); err != nil || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("unchanged content was written again: %v", err)
	}
}

func TestWatchFolderDebouncesBurstsIntoOneRead(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	full := watchConf("1.1.1.1")
	// A sync client writing in chunks: the half-written file never counts.
	f.write("lab.conf", full[:len(full)/2])
	f.write("lab.conf", full)
	f.event("lab.conf", watchChanged)
	if f.stopped != 2 || len(f.watcher.timers) != 1 {
		t.Fatalf("burst not coalesced: stopped=%d pending=%d", f.stopped, len(f.watcher.timers))
	}
	if st := f.flush(); len(st.Files) != 0 {
		t.Fatalf("status = %+v", st)
	}
	if got := f.dns("lab"); got != "1.1.1.1" {
		t.Fatalf("DNS = %q", got)
	}
}

func TestWatchFolderAdoptsIdenticalTunnelAndSkipsDifferentOne(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	if _, err := f.svc.ImportConfig("home", watchConf("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ImportConfig("Office", watchConf("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	// Same config with a comment and different spacing: adopted.
	f.write("home.conf", "# shared\n"+strings.ReplaceAll(watchConf("1.1.1.1"), " = ", "="))
	// Different config under an existing name (any case): skipped.
	f.write("office.conf", watchConf("9.9.9.9"))
	st := f.flush()
	if len(st.Files) != 1 || st.Files[0] != (WatchFileStatus{File: "office.conf", Tunnel: "Office", State: WatchStateNameInUse}) {
		t.Fatalf("status = %+v", st)
	}
	if got := f.tunnels(); !slices.Equal(got, []string{"Office", "home"}) {
		t.Fatalf("tunnels = %v, want no new tunnel", got)
	}
	if got := f.dns("Office"); got != "1.1.1.1" {
		t.Fatalf("manual tunnel overwritten: DNS = %q", got)
	}
	if meta, _ := f.svc.tunnelStore.LoadMeta("Office"); meta.WatchFile != "" {
		t.Fatalf("different tunnel claimed by the folder: %+v", meta)
	}
	// The adopted tunnel now follows its file.
	f.write("home.conf", watchConf("9.9.9.9"))
	f.flush()
	if got := f.dns("home"); got != "9.9.9.9" {
		t.Fatalf("adopted tunnel not updated: DNS = %q", got)
	}
}

func TestWatchFolderDefersUpdateOfConnectedTunnel(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("lab.conf", watchConf("1.1.1.1"))
	f.flush()
	f.setActive("lab")
	f.write("lab.conf", watchConf("9.9.9.9"))
	st := f.flush()
	if len(st.Files) != 1 || st.Files[0].State != WatchStatePending || st.Files[0].Tunnel != "lab" {
		t.Fatalf("status = %+v, want pending for lab", st)
	}
	if got := f.dns("lab"); got != "1.1.1.1" {
		t.Fatalf("connected tunnel rewritten: DNS = %q", got)
	}
	// Status events that still list the tunnel do not trigger a retry.
	f.watcher.ObserveActive([]string{"lab"})
	if len(f.watcher.retryCh) != 0 {
		t.Fatal("retry requested while still connected")
	}
	// The first status event without it does; the retry applies the change.
	f.setActive()
	f.watcher.ObserveActive(nil)
	if len(f.watcher.retryCh) != 1 {
		t.Fatal("no retry after disconnect")
	}
	<-f.watcher.retryCh
	f.watcher.retryWaiting()
	f.watcher.publish(nil)
	if got := f.dns("lab"); got != "9.9.9.9" {
		t.Fatalf("DNS after disconnect = %q", got)
	}
	if st := f.watcher.Status(); len(st.Files) != 0 {
		t.Fatalf("status after apply = %+v", st)
	}
}

func TestWatchFolderReportsInvalidConfig(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("broken.conf", "[Interface]\nPrivateKey = not-a-key\n")
	st := f.flush()
	if len(st.Files) != 1 || st.Files[0].State != WatchStateInvalid || st.Files[0].Error == "" {
		t.Fatalf("status = %+v, want invalid", st)
	}
	if got := f.tunnels(); len(got) != 0 {
		t.Fatalf("invalid config imported: %v", got)
	}
	f.write("broken.conf", watchConf("1.1.1.1"))
	if st := f.flush(); len(st.Files) != 0 {
		t.Fatalf("status after fix = %+v", st)
	}
	if !f.svc.tunnelStore.Exists("broken") {
		t.Fatal("fixed config not imported")
	}
}

func TestWatchFolderKeepsDeletionsAndDeletedFiles(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("a.conf", watchConf("1.1.1.1"))
	f.write("b.conf", watchConf("1.1.1.1"))
	f.flush()

	// Deleting the file keeps its tunnel.
	if err := os.Remove(filepath.Join(f.folder, "b.conf")); err != nil {
		t.Fatal(err)
	}
	f.event("b.conf", watchRemoved)
	f.flush()
	if !f.svc.tunnelStore.Exists("b") {
		t.Fatal("tunnel removed with its file")
	}

	// Deleting the tunnel in the app is not undone, even after a restart,
	// until the file changes.
	if err := f.svc.tunnelStore.Delete("a"); err != nil {
		t.Fatal(err)
	}
	f.restart()
	f.start()
	st := f.flush()
	if f.svc.tunnelStore.Exists("a") {
		t.Fatal("deleted tunnel imported again")
	}
	if len(st.Files) != 1 || st.Files[0].State != WatchStateRemoved {
		t.Fatalf("status = %+v, want removed", st)
	}
	f.write("a.conf", watchConf("9.9.9.9"))
	f.flush()
	if got := f.dns("a"); got != "9.9.9.9" {
		t.Fatalf("changed file not imported again: DNS = %q", got)
	}
}

func TestWatchFolderSurvivesFolderRemovalAndReturn(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("a.conf", watchConf("1.1.1.1"))
	f.flush()
	if err := f.svc.tunnelStore.Delete("a"); err != nil {
		t.Fatal(err)
	}
	f.flush()

	// Unmounted: the watch moves to the parent and nothing is forgotten.
	if err := os.RemoveAll(f.folder); err != nil {
		t.Fatal(err)
	}
	f.watcher.handleEvent(watchEvent{Path: f.folder, Kind: watchRemoved})
	f.event("a.conf", watchRemoved)
	st := f.flush()
	if st.Error == "" || f.watcher.watching != filepath.Dir(f.folder) {
		t.Fatalf("missing folder: status=%+v watching=%q", st, f.watcher.watching)
	}

	// Mounted again: the parent reports it and the folder is rescanned.
	if err := os.Mkdir(f.folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.folder, "a.conf"), []byte(watchConf("1.1.1.1")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.folder, "c.conf"), []byte(watchConf("1.1.1.1")), 0600); err != nil {
		t.Fatal(err)
	}
	f.watcher.handleEvent(watchEvent{Path: f.folder, Kind: watchChanged})
	if f.watcher.watching != f.folder {
		t.Fatalf("watching %q after the folder returned", f.watcher.watching)
	}
	st = f.flush()
	if st.Error != "" || !f.svc.tunnelStore.Exists("c") {
		t.Fatalf("folder not rescanned: %+v", st)
	}
	if f.svc.tunnelStore.Exists("a") {
		t.Fatal("tunnel deleted in the app came back after a remount")
	}
}

func TestWatchFolderReloadFollowsSetting(t *testing.T) {
	f := newWatchFixture(t)
	missing := filepath.Join(f.folder, "gone")
	f.watcher.reload(missing)
	f.watcher.publish(nil)
	if st := f.watcher.Status(); st.Error == "" || st.Folder != missing {
		t.Fatalf("status = %+v", st)
	}
	f.watcher.reload("")
	f.watcher.publish(nil)
	if st := f.watcher.Status(); st.Error != "" || st.Folder != "" || f.watcher.watcher != nil {
		t.Fatalf("disabled status = %+v", st)
	}
	f.watcher.reload(f.svc.tunnelStore.Dir())
	f.watcher.publish(nil)
	if st := f.watcher.Status(); st.Error == "" || f.watcher.watcher != nil {
		t.Fatalf("tunnel folder accepted: %+v", st)
	}
}

// TestWatchFolderRunWithRealEvents runs the real loop against the OS
// watcher. It waits on the watcher's own signal, not on a sleep.
func TestWatchFolderRunWithRealEvents(t *testing.T) {
	f := newWatchFixture(t)
	w := f.watcher
	w.after = func(d time.Duration, fn func()) func() bool { return time.AfterFunc(d, fn).Stop }
	w.quiet = 20 * time.Millisecond
	settled := make(chan string, 64)
	w.onSettled = func(name string) { settled <- name }
	statuses := make(chan WatchFolderStatus, 64)
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		w.Run(func() string { return f.folder }, func(st WatchFolderStatus) {
			select {
			case statuses <- st:
			default:
			}
		}, done)
	}()
	defer func() { close(done); <-finished }()
	// No need to wait for Run to arm: it arms before its start rescan lists
	// the folder, so the file below is seen either by the listing or as an
	// event.

	waitFor := func(name string, ok func() bool) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case got := <-settled:
				if got == name && ok() {
					return
				}
			case <-deadline:
				t.Fatalf("%s was not handled", name)
			}
		}
	}

	if err := os.WriteFile(filepath.Join(f.folder, "live.conf"), []byte(watchConf("1.1.1.1")), 0600); err != nil {
		t.Fatal(err)
	}
	waitFor("live.conf", func() bool { return f.svc.tunnelStore.Exists("live") })

	// Write elsewhere and rename into place, as sync clients do.
	tmp := filepath.Join(filepath.Dir(f.folder), "staged")
	if err := os.WriteFile(tmp, []byte(watchConf("9.9.9.9")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(f.folder, "live.conf")); err != nil {
		t.Fatal(err)
	}
	waitFor("live.conf", func() bool { return f.dns("live") == "9.9.9.9" })

	// The folder goes away (status reports it) and comes back: the parent
	// watch notices and the new file is imported without any trigger.
	if err := os.RemoveAll(f.folder); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case st := <-statuses:
			if st.Error == "" {
				continue
			}
		case <-deadline:
			t.Fatal("folder removal not reported")
		}
		break
	}
	if err := os.Mkdir(f.folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.folder, "back.conf"), []byte(watchConf("1.1.1.1")), 0600); err != nil {
		t.Fatal(err)
	}
	waitFor("back.conf", func() bool { return f.svc.tunnelStore.Exists("back") })
}

func TestValidateWatchFolder(t *testing.T) {
	tunnels := t.TempDir()
	other := t.TempDir()
	if got, err := validateWatchFolder(other, tunnels); err != nil || got != other {
		t.Fatalf("valid folder = %q, %v", got, err)
	}
	if got, err := validateWatchFolder("", tunnels); err != nil || got != "" {
		t.Fatalf("disable = %q, %v", got, err)
	}
	sub := filepath.Join(tunnels, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(other, "x.conf")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{tunnels, sub, "relative/dir", file, filepath.Join(other, "missing")} {
		if _, err := validateWatchFolder(bad, tunnels); err == nil {
			t.Errorf("validateWatchFolder(%q) accepted", bad)
		}
	}
}

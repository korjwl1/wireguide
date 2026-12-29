//go:build !windows

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Queue a real fired callback, then let the next change win the select.
// The first event must not commit a file that is still being rewritten.
func TestWatchFolderStaleTimer(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	var callbacks []func()
	w := f.watcher
	w.after = func(_ time.Duration, cb func()) func() bool {
		callbacks = append(callbacks, cb)
		return func() bool { return false }
	}
	f.write("lab.conf", watchConf("1.1.1.1"))
	callbacks[0]()
	f.write("lab.conf", watchConf("9.9.9.9"))
	w.settle(<-w.settled)
	if f.svc.tunnelStore.Exists("lab") || len(w.timers) != 1 {
		t.Fatalf("expired callback from edit A applied edit B before its quiet period, pending timers=%d", len(w.timers))
	}
}

func TestWatchFolderPendingDuringEdit(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("lab.conf", watchConf("1.1.1.1"))
	f.flush()
	f.setActive("lab")
	f.write("lab.conf", watchConf("9.9.9.9"))
	st := f.flush()
	if len(st.Files) != 1 || st.Files[0].State != WatchStatePending {
		t.Fatal("setup", st)
	}
	f.write("lab.conf", watchConf("8.8.8.8"))
	f.setActive()
	f.watcher.ObserveActive(nil)
	select {
	case <-f.watcher.retryCh:
		f.watcher.retryWaiting()
	default:
		t.Fatal("missing retry")
	}
	if got := f.dns("lab"); got != "1.1.1.1" {
		t.Fatalf("disconnected during a write: committed %s with an active quiet timer", got)
	}
}

func TestWatchFolderEventLimit(t *testing.T) {
	f := newWatchFixture(t)
	for i := 0; i < maxWatchFolderFiles; i++ {
		if err := os.WriteFile(filepath.Join(f.folder, fmt.Sprintf("a%03d.conf", i)), []byte(watchConf("1.1.1.1")), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.start()
	first := f.watcher.timers["a000.conf"]
	f.write("z.conf", watchConf("9.9.9.9"))
	if f.watcher.timers["a000.conf"] != first {
		t.Fatal("an excluded file restarted another file's quiet period")
	}
	_, err := listWatchFolder(f.folder)
	if err != errTooManyWatchFiles {
		t.Fatalf("setup: %v", err)
	}
	if _, ok := f.watcher.timers["z.conf"]; ok {
		f.watcher.settle(f.watcher.timers["z.conf"])
	}
	if f.svc.tunnelStore.Exists("z") {
		t.Fatalf("event accepted file #257 even though a rescan would reject it (limit=%d)", maxWatchFolderFiles)
	}
	if f.watcher.folderErr == "" {
		t.Fatal("missing limit warning")
	}
	if err := os.Remove(filepath.Join(f.folder, "a000.conf")); err != nil {
		t.Fatal(err)
	}
	f.event("a000.conf", watchRemoved)
	if f.watcher.folderErr != "" || f.watcher.timers["z.conf"] == nil || len(f.watcher.timers) != maxWatchFolderFiles {
		t.Fatal("free slot did not admit the next eligible file")
	}
	f.watcher.settle(f.watcher.timers["z.conf"])
	if !f.svc.tunnelStore.Exists("z") {
		t.Fatal("admitted file not imported")
	}
}

func TestWatchFolderNumberedAfterRemoval(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("office.conf", watchConf("1.1.1.1"))
	f.write("office 2.conf", watchConf("9.9.9.9"))
	st := f.flush()
	if len(st.Files) != 1 || st.Files[0].State != WatchStateConflict {
		t.Fatal("setup", st)
	}
	if err := os.Remove(filepath.Join(f.folder, "office.conf")); err != nil {
		t.Fatal(err)
	}
	f.event("office.conf", watchRemoved)
	st = f.flush()
	if !f.svc.tunnelStore.Exists("office 2") || len(st.Files) != 0 {
		t.Fatalf("numbered file was not re-evaluated after removal: %+v", st.Files)
	}
	f.write("office.conf", watchConf("1.1.1.1"))
	if st = f.flush(); len(st.Files) != 1 || st.Files[0].State != WatchStateConflict {
		t.Fatalf("original reappeared: %+v", st.Files)
	}
}

func TestWatchFolderOverflowLostRoot(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	if err := os.Rename(f.folder, f.folder+"-old"); err != nil {
		t.Fatal(err)
	}
	f.watcher.handleWatchError(errWatchOverflow)
	if f.watcher.present || f.watcher.watching != filepath.Dir(f.folder) {
		t.Fatalf("lost root event + overflow: still present=%v, parent armed=%v", f.watcher.present, f.watcher.watching == filepath.Dir(f.folder))
	}
}

func TestWatchFolderRecreatePending(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("lab.conf", watchConf("1.1.1.1"))
	f.flush()
	f.setActive("lab")
	f.write("lab.conf", watchConf("9.9.9.9"))
	f.flush()
	if err := f.svc.tunnelStore.Delete("lab"); err != nil {
		t.Fatal(err)
	}
	f.setActive()
	f.watcher.ObserveActive(nil)
	select {
	case <-f.watcher.retryCh:
		f.watcher.retryWaiting()
	default:
		t.Fatal("no retry for pending deletion")
	}
	if f.svc.tunnelStore.Exists("lab") {
		t.Fatal("a change that predates the app deletion resurrected the deleted tunnel without any later file event")
	}
	f.restart()
	f.start()
	if st := f.flush(); len(st.Files) != 1 || st.Files[0].State != WatchStateRemoved {
		t.Fatalf("deletion lost across restart: %+v", st)
	}
	f.write("lab.conf", watchConf("8.8.8.8"))
	f.flush()
	if got := f.dns("lab"); got != "8.8.8.8" {
		t.Fatalf("new file version not imported, got %s", got)
	}
}

func TestWatchFolderDisconnectBeforeActiveReply(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("lab.conf", watchConf("1.1.1.1"))
	f.flush()
	f.setActive("lab")
	f.mu.Lock()
	f.beforeReply = func() { f.setActive(); f.watcher.ObserveActive(nil) }
	f.mu.Unlock()
	f.write("lab.conf", watchConf("9.9.9.9"))
	f.flush()
	select {
	case <-f.watcher.retryCh:
		f.watcher.retryWaiting()
		f.watcher.publish(nil)
	default:
		t.Fatal("lost disconnect while the helper reply was in flight")
	}
	if f.dns("lab") != "9.9.9.9" || len(f.watcher.Status().Files) != 0 {
		t.Fatal("deferred edit was not applied")
	}
}

func TestWatchFolderIgnoresOldFolderTimer(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("a.conf", watchConf("1.1.1.1"))
	old := f.watcher.timers["a.conf"]
	f.folder = t.TempDir()
	f.start()
	f.write("a.conf", watchConf("9.9.9.9"))
	f.watcher.settle(old)
	if f.svc.tunnelStore.Exists("a") || len(f.watcher.timers) != 1 {
		t.Fatal("old timer applied a different folder's file")
	}
	f.flush()
	if f.dns("a") != "9.9.9.9" {
		t.Fatal("new folder's timer lost")
	}
}

func TestWatchEventBurstSharesOnlyAnUnreadIndex(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("one.conf", watchConf("1.1.1.1"))
	f.write("two.conf", watchConf("2.2.2.2"))
	first := f.watcher.timers["one.conf"]
	if first.batch == nil || first.batch != f.watcher.timers["two.conf"].batch {
		t.Fatal("each settled event would scan all sidecars independently")
	}
	f.watcher.settle(first)
	f.write("one.conf", watchConf("3.3.3.3"))
	if f.watcher.timers["one.conf"].batch == first.batch {
		t.Fatal("a later event reused the index from before its import")
	}
	f.flush()
	if f.dns("one") != "3.3.3.3" || f.dns("two") != "2.2.2.2" {
		t.Fatal("a queued profile kept stale data")
	}
}

func TestWatchFolderRetriesOnlyNewlyIdleProfiles(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("a.conf", watchConf("1.1.1.1"))
	f.write("b.conf", watchConf("2.2.2.2"))
	f.flush()
	f.setActive("a", "b")
	f.write("a.conf", watchConf("9.9.9.9"))
	f.write("b.conf", watchConf("8.8.8.8"))
	f.flush()
	f.setActive("b")
	f.watcher.ObserveActive([]string{"b"})
	select {
	case <-f.watcher.retryCh:
		f.watcher.retryWaiting()
	default:
		t.Fatal("missed transition to idle")
	}
	if f.dns("a") != "9.9.9.9" || f.dns("b") != "2.2.2.2" {
		t.Fatal("incorrect profile update")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.idleRequests, []string{"a", "b", "a"}) {
		t.Fatalf("unnecessary idle requests: %v", f.idleRequests)
	}
}

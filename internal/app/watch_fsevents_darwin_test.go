//go:build darwin

package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The point of FSEvents over kqueue: watching a folder of many files must
// not open a descriptor per file.
func TestFSEventsDoesNotOpenDescriptorPerFile(t *testing.T) {
	folder := t.TempDir()
	for i := range 200 {
		if err := os.WriteFile(filepath.Join(folder, fmt.Sprintf("t%03d.conf", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	openFDs := func() int {
		n := 0
		for fd := range 4096 {
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
				n++
			}
		}
		return n
	}
	before := openFDs()
	events, err := newFolderEvents(folder, true)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	// FSEvents itself uses a fixed handful (about a dozen); kqueue would need 200+.
	if grew := openFDs() - before; grew > 50 {
		t.Fatalf("watching 200 files opened %d descriptors", grew)
	}
}

func newTestStream(root, real string, buffer int) *fseventsStream {
	return &fseventsStream{root: root, real: real, events: make(chan watchEvent, buffer), errs: make(chan error, 1)}
}

func TestFSEventsDeliverMapsFlags(t *testing.T) {
	s := newTestStream("/var/sync", "/private/var/sync", 8)
	file := fsevItemIsFile

	// Attribute-only changes are dropped.
	s.deliver("/private/var/sync/a.conf", file|fsevItemXattrMod|fsevItemInodeMetaMod)
	if len(s.events) != 0 {
		t.Fatal("attribute-only change delivered")
	}
	// Content changes are mapped back under the configured path.
	s.deliver("/private/var/sync/a.conf", file|fsevItemCreated|fsevItemModified)
	if ev := <-s.events; ev != (watchEvent{Path: "/var/sync/a.conf", Kind: watchChanged}) {
		t.Fatalf("created = %+v", ev)
	}
	s.deliver("/private/var/sync/a.conf", file|fsevItemRenamed)
	if ev := <-s.events; ev.Kind != watchRemoved {
		t.Fatalf("renamed = %+v", ev)
	}
	// Directory-level events (no item flags) pass through.
	s.deliver("/private/var/sync/", 0)
	if ev := <-s.events; ev.Path != "/var/sync/" {
		t.Fatalf("directory event = %+v", ev)
	}
	// The folder itself moved or deleted.
	s.deliver("/private/var/sync", fsevRootChanged)
	if ev := <-s.events; ev != (watchEvent{Path: "/var/sync", Kind: watchRemoved}) {
		t.Fatalf("root changed = %+v", ev)
	}
	// Lost history asks for a rescan, once.
	for _, flag := range []uint32{fsevMustScanSubDirs, fsevUserDropped, fsevKernelDropped} {
		s.deliver("/private/var/sync", flag)
		if err := <-s.errs; !errors.Is(err, errWatchOverflow) {
			t.Fatalf("flag %#x: %v", flag, err)
		}
	}
}

func TestFSEventsFullBufferBecomesRescanWithoutBlocking(t *testing.T) {
	s := newTestStream("/sync", "/sync", 1)
	created := fsevItemIsFile | fsevItemCreated
	s.deliver("/sync/a.conf", created)
	s.deliver("/sync/b.conf", created) // buffer full
	s.deliver("/sync/c.conf", created) // rescan already pending
	if len(s.errs) != 1 {
		t.Fatal("full buffer did not request a rescan")
	}
}

// A real stream: events arrive for a write, the folder's deletion is
// reported, and Close stops delivery and can be called twice.
func TestFSEventsStreamLifecycle(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "sync")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	events, err := newFolderEvents(folder, true)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	wait := func(want watchEvent) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case ev := <-events.Events():
				if filepath.Clean(ev.Path) == want.Path && ev.Kind == want.Kind {
					return
				}
			case <-events.Errors():
			case <-deadline:
				t.Fatalf("no %+v", want)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(folder, "a.conf"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	wait(watchEvent{Path: filepath.Join(folder, "a.conf"), Kind: watchChanged})
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	wait(watchEvent{Path: folder, Kind: watchRemoved})
	events.Close()
	events.Close()
}

// Opening and closing many streams leaves no callback behind: a callback
// after Close would hit a deleted cgo.Handle and panic.
func TestFSEventsCloseUnderLoad(t *testing.T) {
	folder := t.TempDir()
	stop := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.WriteFile(filepath.Join(folder, "load.conf"), []byte{byte(i)}, 0600)
		}
	}()
	for range 100 {
		events, err := newFolderEvents(folder, true)
		if err != nil {
			t.Fatal(err)
		}
		events.Close()
	}
	close(stop)
	<-writerDone
}

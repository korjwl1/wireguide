//go:build !darwin

package app

import (
	"errors"
	"sync"

	"github.com/fsnotify/fsnotify"
)

// fsnotifyEvents is the watch-folder event source on Linux (inotify) and
// Windows (ReadDirectoryChangesW): the folder itself, not recursive. The
// contents flag does not matter here: a directory watch reports both its
// entries and entries being created in it.
type fsnotifyEvents struct {
	watcher *fsnotify.Watcher
	events  chan watchEvent
	errs    chan error
	done    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
}

func newFolderEvents(path string, _ bool) (folderEvents, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err := watcher.Add(path); err != nil {
		watcher.Close()
		return nil, err
	}
	e := &fsnotifyEvents{
		watcher: watcher,
		events:  make(chan watchEvent),
		errs:    make(chan error),
		done:    make(chan struct{}),
	}
	e.wg.Add(1)
	go e.forward()
	return e, nil
}

func (e *fsnotifyEvents) Events() <-chan watchEvent { return e.events }
func (e *fsnotifyEvents) Errors() <-chan error      { return e.errs }

// Close stops forwarding and releases the OS watch. Safe to call twice.
func (e *fsnotifyEvents) Close() {
	e.once.Do(func() {
		close(e.done)
		e.watcher.Close()
		e.wg.Wait()
	})
}

// forward converts fsnotify events. Attribute-only changes are dropped; an
// event-queue overflow becomes errWatchOverflow so the watcher rescans.
func (e *fsnotifyEvents) forward() {
	defer e.wg.Done()
	for {
		select {
		case <-e.done:
			return
		case ev, ok := <-e.watcher.Events:
			if !ok {
				return
			}
			if ev.Op == fsnotify.Chmod {
				continue
			}
			out := watchEvent{Path: ev.Name, Kind: watchChanged}
			if ev.Has(fsnotify.Remove) || ev.Has(fsnotify.Rename) {
				out.Kind = watchRemoved
			}
			select {
			case e.events <- out:
			case <-e.done:
				return
			}
		case err, ok := <-e.watcher.Errors:
			if !ok {
				return
			}
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				err = errWatchOverflow
			}
			select {
			case e.errs <- err:
			case <-e.done:
				return
			}
		}
	}
}

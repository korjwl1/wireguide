package gui

import (
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
)

func TestNetworkChangedEventReachesWatchFolder(t *testing.T) {
	calls := 0
	b := &eventBridge{onNetworkChange: func() { calls++ }}
	b.handleEvent(ipc.EventNetworkChanged, []byte("{}"))
	if calls != 1 {
		t.Fatalf("network change hook ran %d times, want 1", calls)
	}
	// Without a hook (no watch folder wired) the event is ignored.
	(&eventBridge{}).handleEvent(ipc.EventNetworkChanged, []byte("{}"))
}

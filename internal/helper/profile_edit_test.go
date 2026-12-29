package helper

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

func TestProfileEditWaitsForConnectionAndRecovery(t *testing.T) {
	h := newPendingTestHelper(t, "alpha")
	other := storage.NewTunnelStore(h.userTunnelStore.Dir())
	cfg, err := other.Load("alpha")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Interface.DNS = []string{"192.0.2.7"}
	edit, cleanup, err := other.StageEdit(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	raw, err := json.Marshal(edit)
	if err != nil {
		t.Fatal(err)
	}
	// A connect takes the lifecycle lock after the GUI's initial check.
	h.connectMu.Lock()
	done := make(chan error, 1)
	go func() {
		result, err := h.handleCommitEdit(raw)
		if err == nil && result != (ipc.CommitEditResponse{Busy: true}) {
			t.Errorf("commit allowed in backoff: %+v", result)
		}
		done <- err
	}()
	select {
	case err := <-done:
		h.connectMu.Unlock()
		t.Fatalf("commit did not wait for connect: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	h.activeCfgs["alpha"] = cfg
	h.connectMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("commit did not complete")
	}
	delete(h.activeCfgs, "alpha")
	h.pendingDesired["alpha"] = struct{}{}
	if result, err := h.handleCommitEdit(raw); err != nil || result != (ipc.CommitEditResponse{Busy: true}) {
		t.Fatalf("commit during restore: %+v, %v", result, err)
	}
	if got := h.statusDTO(); len(got.ActiveTunnels) != 0 || !slices.Equal(got.WantedTunnels, []string{"alpha"}) {
		t.Fatalf("pending recovery lost: %+v", got)
	}
	original, err := other.Load("alpha")
	if err != nil || len(original.Interface.DNS) != 0 {
		t.Fatalf("pending profile changed: %v", err)
	}
	delete(h.pendingDesired, "alpha")
	if result, err := h.handleCommitEdit(raw); err != nil || result != (ipc.CommitEditResponse{Applied: true}) {
		t.Fatalf("idle update: %+v, %v", result, err)
	}
	stored, err := other.Load("alpha")
	if err != nil || !slices.Equal(stored.Interface.DNS, cfg.Interface.DNS) {
		t.Fatalf("missing update: %v", err)
	}
	request, _ := json.Marshal(ipc.ConnectRequest{Config: original, CheckStored: true})
	if _, err := h.handleConnect(request); err == nil || !strings.Contains(err.Error(), "profile changed") {
		t.Fatalf("stale connect result: %v", err)
	}
}

// Both transitions can fit between two event-loop ticks. The helper's
// idle status is then byte-identical to the last one the GUI received.
func TestDeferredProfileGetsIdleStatusAfterShortConnection(t *testing.T) {
	for _, operation := range []string{"precheck", "commit", "list"} {
		t.Run(operation, func(t *testing.T) {
			h := newPendingTestHelper(t, "alpha")
			last := h.nextStatusJSON(nil)
			if last == nil || h.nextStatusJSON(last) != nil {
				t.Fatal("unchanged status should be suppressed")
			}
			h.pendingDesired["alpha"] = struct{}{}
			switch operation {
			case "precheck":
				_, err := h.handleActiveTunnels(json.RawMessage(`{"await_idle":"alpha"}`))
				if err != nil {
					t.Fatal(err)
				}
			case "commit":
				result, err := h.handleCommitEdit(json.RawMessage(`{"name":"alpha","watch_file":"alpha.conf"}`))
				if err != nil || result != (ipc.CommitEditResponse{Busy: true}) {
					t.Fatalf("deferred edit: %v, %v", result, err)
				}
			case "list":
				if _, err := h.handleActiveTunnels(nil); err != nil {
					t.Fatal(err)
				}
			}
			delete(h.pendingDesired, "alpha")
			got := h.nextStatusJSON(last)
			if operation == "list" {
				if got != nil {
					t.Fatal("ordinary list query forced an event")
				}
			} else if !bytes.Equal(got, last) {
				t.Fatal("missing idle status for a deferred profile")
			}
			if h.nextStatusJSON(last) != nil {
				t.Fatal("idle notification repeated without another request")
			}
		})
	}
}

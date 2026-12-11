//go:build !windows

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/diag"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

// TestCLIAddressConflicts: `ctl connect` warned only about route overlaps;
// an active tunnel with the same Address went unreported.
func TestCLIAddressConflicts(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "wgc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	addr := filepath.Join(dir, "s")
	l, err := ipc.Listen(addr, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	server := ipc.NewServer(l)
	server.Handle(ipc.MethodPing, func(json.RawMessage) (interface{}, error) {
		return ipc.PingResponse{Version: ipc.ProtocolVersion}, nil
	})
	server.Handle(ipc.MethodActiveTunnels, func(json.RawMessage) (interface{}, error) {
		return ipc.ActiveTunnelsResponse{Names: []string{"home", "lab", "office"}}, nil
	})
	go server.Serve()
	defer server.Shutdown()
	c, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	store := storage.NewTunnelStore(t.TempDir())
	for name, a := range map[string]string{"home": "10.66.66.2/32", "lab": "10.9.9.9/32", "office": "10.66.66.2/24", "idle": "10.66.66.2/32"} {
		cfg := &config.WireGuardConfig{Name: name}
		cfg.Interface.PrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		cfg.Interface.Address = []string{a}
		if err := store.Save(cfg); err != nil {
			t.Fatal(err)
		}
	}
	// office itself is active (a reconnect) and idle is not active: only
	// home is reported.
	got := cliAddressConflicts(c, store, "office", []string{"10.66.66.2/24"})
	if len(got) != 1 || got[0].InterfaceName != "home" || got[0].Owner != diag.OwnerAddress {
		t.Fatalf("got %+v", got)
	}
	if line := conflictWarning(got[0]); !strings.Contains(line, "home") || !strings.Contains(line, "same Address") {
		t.Errorf("warning line = %q", line)
	}
	if line := conflictWarning(diag.ConflictInfo{InterfaceName: "utun4", Owner: "Tailscale", OverlappingIPs: []string{"0.0.0.0/0"}}); line != "warning: routes overlap with Tailscale (utun4): 0.0.0.0/0" {
		t.Errorf("route warning line = %q", line)
	}
}

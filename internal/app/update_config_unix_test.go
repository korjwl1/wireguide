//go:build !windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

// TestUpdateConfigReportsSharedAddressOnlyWhenChanged: saving an edit
// returns the duplicate-Address diagnostics, but only when the Address IPs
// changed, so a DNS-only edit of a bundle tunnel stays quiet.
func TestUpdateConfigReportsSharedAddressOnlyWhenChanged(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "wgu-")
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
		return ipc.ActiveTunnelsResponse{}, nil
	})
	go server.Serve()
	defer server.Shutdown()
	client, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir()), clients: ipc.NewClientHolder(client)}
	for name, a := range map[string]string{"home": "10.66.66.2/32", "office": "10.66.66.2/32", "lab": "10.9.9.9/32"} {
		if _, err := s.ImportConfig(name, lintTestConf(a)); err != nil {
			t.Fatal(err)
		}
	}

	// Address unchanged (DNS added, prefix length changed): no note.
	dnsEdit := strings.Replace(lintTestConf("10.66.66.2/24"), "[Peer]", "DNS = 1.1.1.1\n[Peer]", 1)
	if ds, err := s.UpdateConfig("office", dnsEdit); err != nil || len(ds) != 0 {
		t.Fatalf("unchanged Address: ds=%+v err=%v", ds, err)
	}
	// Address changed to one another tunnel uses: the note is returned.
	ds, err := s.UpdateConfig("lab", lintTestConf("10.66.66.2/32"))
	if err != nil || len(ds) != 1 || ds[0].Code != "address_shared" || ds[0].Args["tunnel"] != "home, office" {
		t.Fatalf("changed Address: ds=%+v err=%v", ds, err)
	}
	// Address changed to a unique one: nothing to report.
	if ds, err := s.UpdateConfig("lab", lintTestConf("10.1.1.1/32")); err != nil || len(ds) != 0 {
		t.Fatalf("unique Address: ds=%+v err=%v", ds, err)
	}
}

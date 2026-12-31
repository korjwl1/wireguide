//go:build !windows

package app

import (
	"encoding/json"
	"testing"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

func TestListTunnelsMarksEveryActiveTunnel(t *testing.T) {
	client := testHelperClient(t, func(server *ipc.Server) {
		server.Handle(ipc.MethodActiveTunnels, func(json.RawMessage) (interface{}, error) {
			return ipc.ActiveTunnelsResponse{Names: []string{"a", "b"}}, nil
		})
	})
	store := storage.NewTunnelStore(t.TempDir())
	for _, name := range []string{"a", "b", "offline"} {
		cfg := &config.WireGuardConfig{Name: name}
		cfg.Interface.PrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		if err := store.Save(cfg); err != nil {
			t.Fatal(err)
		}
	}
	s := &TunnelService{tunnelStore: store, clients: ipc.NewClientHolder(client)}
	rows, err := s.ListTunnels()
	if err != nil || len(rows) != 3 {
		t.Fatalf("list = %+v, %v", rows, err)
	}
	for _, row := range rows {
		if row.IsConnected != (row.Name != "offline") {
			t.Fatalf("active marker = %+v", row)
		}
	}
}

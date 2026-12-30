//go:build !windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
)

// testHelperClient connects to a fake helper over a real socket. register
// adds the methods the test needs; Ping is answered unless it replaces it.
func testHelperClient(t *testing.T, register func(*ipc.Server)) *ipc.Client {
	t.Helper()
	// t.TempDir is too long for a macOS socket path.
	dir, err := os.MkdirTemp("/tmp", "wg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	addr := filepath.Join(dir, "s")
	l, err := ipc.Listen(addr, -1, "")
	if err != nil {
		t.Fatal(err)
	}
	server := ipc.NewServer(l)
	server.Handle(ipc.MethodPing, func(json.RawMessage) (interface{}, error) {
		return ipc.PingResponse{Version: ipc.ProtocolVersion}, nil
	})
	register(server)
	go server.Serve()
	t.Cleanup(server.Shutdown)
	client, err := ipc.NewClient(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

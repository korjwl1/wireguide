package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/storage"
)

func TestDynamicDNSFollowsProfileWithoutRewritingIt(t *testing.T) {
	dir := t.TempDir()
	store := storage.NewTunnelStore(dir)
	s := &TunnelService{tunnelStore: store}
	cfg := &config.WireGuardConfig{Name: "home"}
	cfg.Interface.PrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.Interface.Address = []string{"10.0.0.2/24"}
	cfg.Peers = []config.PeerConfig{{PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", Endpoint: "home.example:51820", AllowedIPs: []string{"10.0.0.0/24"}}}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, "home.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if enabled, err := s.GetTunnelDynamicDNS("home"); err != nil || enabled {
		t.Fatalf("default = %v, %v", enabled, err)
	}
	if err := s.SetTunnelHealthCheck("home", "off"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTunnelDynamicDNS("home", true); err != nil {
		t.Fatal(err)
	}
	if err := store.Rename("home", "office"); err != nil {
		t.Fatal(err)
	}
	if enabled, err := s.GetTunnelDynamicDNS("office"); err != nil || !enabled {
		t.Fatalf("renamed = %v, %v", enabled, err)
	}
	if err := s.SetTunnelDynamicDNS("office", false); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Join(dir, "office.conf"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("unexpected .conf change: %v", err)
	}
	meta, err := os.ReadFile(filepath.Join(dir, "office.meta.json"))
	if err != nil || bytes.Contains(meta, []byte("dynamic_dns")) || !bytes.Contains(meta, []byte("health_check")) {
		t.Fatalf("unexpected metadata after disable: %s, %v", meta, err)
	}
	if err := store.Delete("office"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTunnelDynamicDNS("office", true); err == nil {
		t.Fatal("accepted missing profile")
	}
}

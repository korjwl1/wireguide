package storage

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/korjwl1/wireguide/internal/config"
)

func saveWithAddress(t *testing.T, s *TunnelStore, name, addr string) {
	t.Helper()
	cfg := testConfig()
	cfg.Name = name
	cfg.Interface.Address = []string{addr}
	if err := s.Save(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelStoreAddresses(t *testing.T) {
	dir := t.TempDir()
	s := NewTunnelStore(dir)
	saveWithAddress(t, s, "alpha", "10.0.0.2/32")
	saveWithAddress(t, s, "beta", "10.0.0.3/32")

	got, err := s.Addresses()
	if err != nil || len(got) != 2 || got["alpha"][0] != "10.0.0.2/32" || got["beta"][0] != "10.0.0.3/32" {
		t.Fatalf("got %v err=%v", got, err)
	}

	// Another process (the CLI) rewrites the file: a new modification time
	// must be picked up.
	path := filepath.Join(dir, "beta.conf")
	cfg := testConfig()
	cfg.Interface.Address = []string{"10.0.0.4/32"}
	if err := os.WriteFile(path, []byte(config.Serialize(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Addresses(); got["beta"][0] != "10.0.0.4/32" {
		t.Fatalf("external rewrite not picked up: %v", got)
	}

	// Same size and modification time: served from the cache without
	// parsing (proves the cache is used; real writes move the mtime).
	cfg.Interface.Address = []string{"10.0.0.5/32"}
	if err := os.WriteFile(path, []byte(config.Serialize(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Addresses(); got["beta"][0] != "10.0.0.4/32" {
		t.Fatalf("unchanged mtime/size must hit the cache: %v", got)
	}

	// Another process writes the way atomicfile does (temp file + rename),
	// with the same size and modification time: a different file, so it is
	// parsed again even where timestamps are too coarse to show the change.
	cfg.Interface.Address = []string{"10.0.0.7/32"}
	tmp := filepath.Join(dir, "beta.conf.tmp")
	if err := os.WriteFile(tmp, []byte(config.Serialize(cfg)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, future, future); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Addresses(); got["beta"][0] != "10.0.0.7/32" {
		t.Fatalf("replaced file served stale: %v", got)
	}

	// A save by this process is never served stale, even within the
	// filesystem's timestamp granularity.
	saveWithAddress(t, s, "beta", "10.0.0.6/32")
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Addresses(); got["beta"][0] != "10.0.0.6/32" {
		t.Fatalf("own save served stale: %v", got)
	}

	if err := s.Delete("alpha"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Addresses(); len(got) != 1 || got["alpha"] != nil {
		t.Fatalf("deleted tunnel still listed: %v", got)
	}
}

func TestTunnelStoreAddressesMissingDir(t *testing.T) {
	s := NewTunnelStore(filepath.Join(t.TempDir(), "missing"))
	if got, err := s.Addresses(); err != nil || len(got) != 0 {
		t.Fatalf("got %v err=%v", got, err)
	}
}

// TestTunnelStoreAddressesConcurrent runs Addresses against saves; run with
// -race.
func TestTunnelStoreAddressesConcurrent(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	saveWithAddress(t, s, "alpha", "10.0.0.2/32")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				got, err := s.Addresses()
				if err != nil || !strings.HasPrefix(got["alpha"][0], "10.0.0.") {
					t.Errorf("got %v err=%v", got, err)
					return
				}
			}
		}()
	}
	for j := 0; j < 50; j++ {
		saveWithAddress(t, s, "alpha", "10.0.0.2/32")
	}
	wg.Wait()
}

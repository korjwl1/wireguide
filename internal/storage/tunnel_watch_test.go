package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/config"
)

func watchTestContent(dns string) string {
	cfg := testConfig()
	cfg.Interface.DNS = []string{dns}
	return config.Serialize(cfg)
}

func updateWatched(s *TunnelStore, name, content, file, sum string) error {
	cfg, err := ParseValidConfig(content)
	if err != nil {
		return err
	}
	cfg.Name = name
	edit, cleanup, err := s.StageEdit(cfg, file, sum)
	if err != nil {
		return err
	}
	defer cleanup()
	return s.CommitEdit(edit)
}

func TestImportWatchedRecordsSourceAndUpdatesOnlyOwnTunnel(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	const file = "/sync/work.conf"
	if _, err := s.ImportWatched("work", watchTestContent("1.1.1.1"), file, "h1"); err != nil {
		t.Fatal(err)
	}
	meta, err := s.LoadMeta("work")
	if err != nil || meta.WatchFile != file || meta.WatchSHA256 != "h1" || meta.CreatedUnix == 0 {
		t.Fatalf("meta = %+v, %v", meta, err)
	}
	if err := s.UpdateMeta("work", func(m *TunnelMeta) { m.Notes = "keep" }); err != nil {
		t.Fatal(err)
	}

	if err := updateWatched(s, "work", watchTestContent("9.9.9.9"), file, "h2"); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Load("work")
	if err != nil || cfg.Interface.DNS[0] != "9.9.9.9" {
		t.Fatalf("updated config = %+v, %v", cfg, err)
	}
	meta, _ = s.LoadMeta("work")
	if meta.WatchSHA256 != "h2" || meta.Notes != "keep" {
		t.Fatalf("meta after update = %+v", meta)
	}

	// A file other than the recorded source must not update the tunnel.
	if err := updateWatched(s, "work", watchTestContent("8.8.8.8"), "/sync/other.conf", "h3"); !errors.Is(err, ErrNotWatched) {
		t.Fatalf("update from another file = %v, want ErrNotWatched", err)
	}
	// A tunnel created by hand is never overwritten from the folder.
	manual := testConfig()
	manual.Name = "manual"
	if err := s.Save(manual); err != nil {
		t.Fatal(err)
	}
	if err := updateWatched(s, "manual", watchTestContent("8.8.8.8"), file, "h3"); !errors.Is(err, ErrNotWatched) {
		t.Fatalf("update of a manual tunnel = %v, want ErrNotWatched", err)
	}
	if cfg, _ := s.Load("manual"); cfg.Interface.DNS[0] != "1.1.1.1" {
		t.Fatalf("manual tunnel changed: %+v", cfg.Interface.DNS)
	}
	if err := updateWatched(s, "gone", watchTestContent("8.8.8.8"), file, "h3"); !errors.Is(err, ErrNotWatched) {
		t.Fatalf("update of a missing tunnel = %v, want ErrNotWatched", err)
	}
	// Invalid content is rejected before anything is written.
	if err := updateWatched(s, "work", "[Interface]\nPrivateKey = nope\n", file, "h4"); err == nil {
		t.Fatal("invalid content accepted")
	}
	if meta, _ := s.LoadMeta("work"); meta.WatchSHA256 != "h2" {
		t.Fatalf("hash changed by a rejected update: %+v", meta)
	}
}

func TestImportWatchedNeverReplacesExistingTunnel(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	cfg := testConfig()
	if err := s.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportWatched(cfg.Name, watchTestContent("9.9.9.9"), "/sync/a.conf", "h"); err == nil {
		t.Fatal("watched import replaced an existing tunnel")
	}
	if meta, _ := s.LoadMeta(cfg.Name); meta.WatchFile != "" {
		t.Fatalf("existing tunnel claimed by the watch folder: %+v", meta)
	}
}

func TestWatchedTunnelsFollowsRenameAndDelete(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	if _, err := s.ImportWatched("a", watchTestContent("1.1.1.1"), "/sync/a.conf", "ha"); err != nil {
		t.Fatal(err)
	}
	manual := testConfig()
	manual.Name = "manual"
	if err := s.Save(manual); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename("a", "renamed"); err != nil {
		t.Fatal(err)
	}
	got, err := s.WatchedTunnels()
	if err != nil || len(got) != 1 || got["/sync/a.conf"] != (WatchedTunnel{Name: "renamed", SHA256: "ha"}) {
		t.Fatalf("WatchedTunnels = %+v, %v", got, err)
	}
	if err := s.Delete("renamed"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.WatchedTunnels(); err != nil || len(got) != 0 {
		t.Fatalf("after delete = %+v, %v", got, err)
	}
}

func TestAdoptWatchedComparesCanonicalConfig(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	manual := testConfig()
	if err := s.Save(manual); err != nil {
		t.Fatal(err)
	}
	// Same values, different layout: comments, spacing, key case, blank lines.
	same := "# synced copy\n[interface]\nprivatekey=" + manual.Interface.PrivateKey +
		"\n\naddress = 10.0.0.2/24\ndns = 1.1.1.1\n\n[Peer]\nPublicKey = " + manual.Peers[0].PublicKey +
		"\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\n"
	if err := s.AdoptWatched(manual.Name, watchTestContent("9.9.9.9"), "/sync/test-vpn.conf", "h", "/sync"); !errors.Is(err, ErrNameInUse) {
		t.Fatalf("adopting different content = %v, want ErrNameInUse", err)
	}
	if meta, _ := s.LoadMeta(manual.Name); meta.WatchFile != "" {
		t.Fatalf("rejected adoption changed metadata: %+v", meta)
	}
	if err := s.AdoptWatched(manual.Name, same, "/sync/test-vpn.conf", "h", "/sync"); err != nil {
		t.Fatalf("adopting identical config: %v", err)
	}
	if meta, _ := s.LoadMeta(manual.Name); meta.WatchFile != "/sync/test-vpn.conf" || meta.WatchSHA256 != "h" || meta.CreatedUnix == 0 {
		t.Fatalf("adopted metadata = %+v", meta)
	}
	// Another file of the same folder cannot take it over…
	if err := s.AdoptWatched(manual.Name, same, "/sync/Test-VPN.conf", "h", "/sync"); !errors.Is(err, ErrNameInUse) {
		t.Fatalf("second file adopted a managed tunnel: %v", err)
	}
	// …but a file of a new watch folder may adopt one left from the old folder.
	if err := s.AdoptWatched(manual.Name, same, "/new/test-vpn.conf", "h", "/new"); err != nil {
		t.Fatalf("adopting from a new folder: %v", err)
	}
}

func TestSanitizeTunnelName(t *testing.T) {
	for raw, want := range map[string]string{
		"work":                         "work",
		"my.vpn (home)":                "my-vpn -home",
		"  --a--b  ":                   "a-b",
		"Büro":                         "B-ro",
		"":                             "tunnel",
		"...":                          "tunnel",
		"con":                          "tunnel-con",
		"a - b":                        "a - b",
		strings.Repeat("x", 63) + ".y": strings.Repeat("x", 63),
	} {
		got := SanitizeTunnelName(raw)
		if got != want {
			t.Errorf("SanitizeTunnelName(%q) = %q, want %q", raw, got, want)
		}
		if err := ValidateTunnelName(got); err != nil {
			t.Errorf("SanitizeTunnelName(%q) = %q is not valid: %v", raw, got, err)
		}
	}
}

func TestWatchFolderStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewWatchFolderState(dir)
	if got, err := st.Load(); err != nil || len(got) != 0 {
		t.Fatalf("missing state = %v, %v", got, err)
	}
	if err := st.Save(map[string]string{"/sync/a.conf": "h"}); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Load(); err != nil || got["/sync/a.conf"] != "h" {
		t.Fatalf("state = %v, %v", got, err)
	}
	info, err := os.Stat(filepath.Join(dir, "watch_folder.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("state permissions = %v", info.Mode().Perm())
	}
	if err := os.WriteFile(filepath.Join(dir, "watch_folder.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := st.Load(); err != nil || len(got) != 0 {
		t.Fatalf("corrupt state = %v, %v", got, err)
	}
}

package app

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/storage"
)

const lintTestKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestLintConfig(t *testing.T) {
	s := &TunnelService{}
	content := "[Interface]\nPrivateKey = " + lintTestKey + "\nAddress = 10.0.0.2/32\nDNS = ~intranet.example\n" +
		"[Peer]\nPublicKey = " + lintTestKey + "\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 10.0.0.0/24\n"
	ds, err := s.LintConfig("", content)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range ds {
		if d.Code == "dns_error" && d.Severity == config.SeverityError {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected dns_error, got %+v", ds)
	}

	ds, err = s.LintConfig("", "not a config")
	if err != nil || ds == nil || len(ds) != 0 {
		t.Fatalf("unparseable content: ds=%v err=%v", ds, err)
	}
}

func TestSafeLintRecovers(t *testing.T) {
	panics := func(*config.WireGuardConfig, map[string][]string) []config.Diagnostic {
		panic("lint failure")
	}
	if ds := safeLint(panics, &config.WireGuardConfig{}, nil); ds != nil {
		t.Fatalf("recovered panic must yield nil, got %v", ds)
	}
}

func lintTestConf(addr string) string {
	return "[Interface]\nPrivateKey = " + lintTestKey + "\nAddress = " + addr + "\n" +
		"[Peer]\nPublicKey = " + lintTestKey + "\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 10.9.0.0/24\n"
}

func hasCode(ds []config.Diagnostic, code string) bool {
	for _, d := range ds {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestLintConfigCrossTunnel(t *testing.T) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir())}
	if _, err := s.ImportConfig("home-vpn", lintTestConf("10.66.66.2/32")); err != nil {
		t.Fatal(err)
	}
	// A new tunnel sharing the address is flagged.
	ds, err := s.LintConfig("", lintTestConf("10.66.66.2/24"))
	if err != nil || !hasCode(ds, "address_shared") {
		t.Fatalf("expected address_shared, got %+v err=%v", ds, err)
	}
	// Editing home-vpn itself must not conflict with its own saved copy.
	ds, err = s.LintConfig("home-vpn", lintTestConf("10.66.66.2/32"))
	if err != nil || hasCode(ds, "address_shared") {
		t.Fatalf("self-conflict: %+v err=%v", ds, err)
	}
}

func TestImportConfigWarnsOnSharedAddress(t *testing.T) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir())}
	first, err := s.ImportConfig("home-vpn", lintTestConf("10.66.66.2/32"))
	if err != nil || len(first.Warnings) != 0 {
		t.Fatalf("first import: %+v err=%v", first, err)
	}
	second, err := s.ImportConfig("office-vpn", lintTestConf("10.66.66.2/32"))
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Warnings) != 1 || second.Warnings[0].Code != "address_shared" ||
		second.Warnings[0].Args["tunnel"] != "home-vpn" {
		t.Fatalf("expected one address_shared warning, got %+v", second.Warnings)
	}
}

func TestImportZipWarnsOnSharedAddress(t *testing.T) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir())}
	if _, err := s.ImportConfig("home-vpn", lintTestConf("10.66.66.2/32")); err != nil {
		t.Fatal(err)
	}
	data := buildZip(t, map[string]string{
		"office-vpn.conf": lintTestConf("10.66.66.2/32"),
		"cafe-vpn.conf":   lintTestConf("10.77.77.2/32"),
	})
	results, err := s.ImportZipData(data)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ZipImportResult{}
	for _, r := range results {
		byName[r.Name] = r
	}
	if r := byName["office-vpn"]; r.Error != "" || len(r.Warnings) == 0 || r.Warnings[0].Code != "address_shared" {
		t.Errorf("office-vpn: %+v", r)
	}
	if r := byName["cafe-vpn"]; r.Error != "" || len(r.Warnings) != 0 {
		t.Errorf("cafe-vpn: %+v", r)
	}
}

func TestImportZipWarnsOnAddressSharedWithEarlierEntry(t *testing.T) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir())}
	data := buildZip(t, map[string]string{
		"a-vpn.conf": lintTestConf("10.66.66.2/32"),
		"b-vpn.conf": lintTestConf("10.66.66.2/32"),
	})
	results, err := s.ImportZipData(data)
	if err != nil {
		t.Fatal(err)
	}
	warned := 0
	for _, r := range results {
		if r.Error != "" {
			t.Fatalf("%s: %s", r.Name, r.Error)
		}
		warned += len(r.Warnings)
	}
	// Whichever entry is imported second is flagged against the first.
	if warned != 1 {
		t.Fatalf("expected exactly one warning across the zip, got %d: %+v", warned, results)
	}
}

// TestImportZipBundleBoundedWarnings: a provider bundle gives every config the
// same Address; each entry must carry one diagnostic naming a bounded number
// of tunnels, not one per earlier entry.
func TestImportZipBundleBoundedWarnings(t *testing.T) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(t.TempDir())}
	files := make(map[string]string, 250)
	for i := 0; i < 250; i++ {
		files[fmt.Sprintf("wg-%03d.conf", i)] = lintTestConf("10.66.66.2/32")
	}
	results, err := s.ImportZipData(buildZip(t, files))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 250 {
		t.Fatalf("got %d results", len(results))
	}
	total, more := 0, 0
	for _, r := range results {
		if r.Error != "" {
			t.Fatalf("%s: %s", r.Name, r.Error)
		}
		if len(r.Warnings) > 1 {
			t.Fatalf("%s: %d warnings", r.Name, len(r.Warnings))
		}
		total += len(r.Warnings)
		for _, w := range r.Warnings {
			if w.Severity != config.SeverityInfo || len(strings.Split(w.Args["tunnel"], ", ")) > 2 {
				t.Fatalf("%s: %+v", r.Name, w)
			}
			if w.Code == "address_shared_more" {
				more++
			}
		}
	}
	// The first entry has nothing to share with; every later one has one note.
	if total != 249 || more != 247 {
		t.Fatalf("total=%d more=%d", total, more)
	}
}

func buildZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// BenchmarkLintConfig250 is one editor lint debounce with 250 saved tunnels
// (a provider bundle). The store's Address cache keeps it to a directory
// read once the tunnels have been parsed.
func BenchmarkLintConfig250(b *testing.B) {
	s := &TunnelService{tunnelStore: storage.NewTunnelStore(b.TempDir())}
	for i := 0; i < 250; i++ {
		if _, err := s.ImportConfig(fmt.Sprintf("wg-%03d", i), lintTestConf("10.66.66.2/32")); err != nil {
			b.Fatal(err)
		}
	}
	content := lintTestConf("10.66.66.2/32")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.LintConfig("wg-000", content); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSameAddressIPs(t *testing.T) {
	for _, tc := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"10.0.0.2/32"}, []string{"10.0.0.2/24"}, true},
		{[]string{"10.0.0.2/32", "fd00::2/128"}, []string{"fd00::2/64", "10.0.0.2/32", "10.0.0.2/32"}, true},
		{[]string{"10.0.0.2/32"}, []string{"10.0.0.3/32"}, false},
		{[]string{"10.0.0.2/32"}, []string{"10.0.0.2/32", "fd00::2/128"}, false},
		{nil, nil, true},
	} {
		if got := sameAddressIPs(tc.a, tc.b); got != tc.want {
			t.Errorf("sameAddressIPs(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestActiveAddresses(t *testing.T) {
	saved := map[string][]string{"home": {"10.0.0.2/32"}, "office": {"10.0.0.2/32"}, "idle": {"10.0.0.2/32"}}
	got := activeAddresses(saved, []string{"home", "office", "gone"}, "office")
	if len(got) != 1 || got["home"] == nil {
		t.Fatalf("got %v", got)
	}
}

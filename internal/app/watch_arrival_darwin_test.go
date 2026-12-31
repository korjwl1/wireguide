package app

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"
)

// FSEvents reports both ends of a rename as "renamed". Finder moves and the
// write-then-rename of sync clients must import without a manual rescan.
func TestWatchFolderImportsFilesRenamedIntoPlace(t *testing.T) {
	for _, tc := range []struct {
		name, from string
		settle     bool
	}{
		{"moved from another folder", "../other/home.conf", true},
		{"renamed inside the folder", "home.txt", true},
		{"sync client temp file", ".syncthing.home.conf.tmp", true},
		{"written and renamed at once", ".home.tmp", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newWatchFixture(t)
			if err := os.Mkdir(filepath.Join(filepath.Dir(f.folder), "other"), 0700); err != nil {
				t.Fatal(err)
			}
			runWatch(t, f, f.folder)
			from := filepath.Join(f.folder, tc.from)
			writeTestFile(t, from, watchConf("1.1.1.1"))
			if tc.settle {
				time.Sleep(500 * time.Millisecond) // deliver the write on its own
			}
			if err := os.Rename(from, filepath.Join(f.folder, "home.conf")); err != nil {
				t.Fatal(err)
			}
			waitFor(t, "import", func() bool { return slices.Equal(f.tunnels(), []string{"home"}) })
		})
	}
}

// The folder chooser returns decomposed (NFD) names while FSEvents reports
// the form stored on disk.
func TestWatchFolderMatchesUnicodeForms(t *testing.T) {
	const name = "감시폴더 é"
	for _, tc := range []struct{ name, disk, setting string }{
		{"composed on disk", norm.NFC.String(name), norm.NFD.String(name)},
		{"decomposed on disk", norm.NFD.String(name), norm.NFC.String(name)},
		{"same form", norm.NFD.String(name), norm.NFD.String(name)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newWatchFixture(t)
			base := t.TempDir()
			disk := filepath.Join(base, tc.disk)
			if err := os.Mkdir(disk, 0700); err != nil {
				t.Fatal(err)
			}
			runWatch(t, f, filepath.Join(base, tc.setting))
			writeTestFile(t, filepath.Join(disk, "home.conf"), watchConf("1.1.1.1"))
			waitFor(t, "import", func() bool { return slices.Equal(f.tunnels(), []string{"home"}) })
		})
	}
}

func TestFSEventsMapPath(t *testing.T) {
	const name = "/Volumes/공유"
	s := newTestStream("/configured", norm.NFC.String(name), 0)
	for path, want := range map[string]string{
		norm.NFC.String(name) + "/회사.conf":              "/configured/회사.conf",
		norm.NFD.String(name) + "/회사.conf":              "/configured/회사.conf",
		norm.NFD.String(name):                           "/configured",
		norm.NFD.String(name) + "2/a.conf":              norm.NFD.String(name) + "2/a.conf",
		"/volumes/" + norm.NFC.String("공유") + "/a.conf": "/configured/a.conf",
		"/Volumes": "/Volumes",
		"/":        "/",
	} {
		if got := s.mapPath(path); got != want {
			t.Errorf("mapPath(%q) = %q, want %q", path, got, want)
		}
	}
}

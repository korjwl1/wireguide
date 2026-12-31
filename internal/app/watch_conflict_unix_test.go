//go:build !windows

package app

import (
	"slices"
	"testing"
)

func TestWatchFolderSkipsSyncConflictCopies(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	for _, name := range []string{
		"work.conf",
		"work (conflicted copy).conf",
		"work (Alice's conflicted copy 2024-05-01).conf",
		"work.sync-conflict-20240501-101112-ABCDEFG.conf",
		"work 2.conf",
		"work (1).conf",
		"office 2.conf", // no "office.conf": a normal name
	} {
		f.write(name, watchConf("1.1.1.1"))
	}
	st := f.flush()
	var skipped []string
	for _, file := range st.Files {
		if file.State != WatchStateConflict {
			t.Fatalf("unexpected status %+v", file)
		}
		skipped = append(skipped, file.File)
	}
	if len(skipped) != 5 {
		t.Fatalf("skipped = %v", skipped)
	}
	if got := f.tunnels(); !slices.Equal(got, []string{"office 2", "work"}) {
		t.Fatalf("tunnels = %v", got)
	}
}

func TestIsSyncConflictCopy(t *testing.T) {
	originals := map[string]bool{"work": true, "my vpn": true}
	has := func(name string) bool { return originals[name] }
	for base, want := range map[string]bool{
		"work (conflicted copy)":                   true,
		"work (Bob's Conflicted Copy 2023-01-02)":  true,
		"work (conflicted copy 2024-05-01 101112)": true,
		"work.sync-conflict-20240501-101112-XYZ":   true,
		"work 2":                                   true,
		"work 12":                                  true,
		"work (1)":                                 true,
		"my vpn 3":                                 true,
		"work":                                     false,
		"work-2":                                   false, // hyphenated, not a copy pattern
		"work2":                                    false,
		"work 1":                                   false, // iCloud starts at 2
		"work (home)":                              false,
		"office 2":                                 false, // no original
		"conflict":                                 false,
		"copy of work":                             false,
		"sync-conflict":                            false,
	} {
		if got := isSyncConflictCopy(base, has); got != want {
			t.Errorf("isSyncConflictCopy(%q) = %v, want %v", base, got, want)
		}
	}
}

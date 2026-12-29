package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommitEditRechecksOwnershipAndConcurrentMetadata(t *testing.T) {
	for _, change := range []string{"notes", "delete", "replace", "rename", "other source", "invalid id", "invalid data"} {
		t.Run(change, func(t *testing.T) {
			dir := t.TempDir()
			gui, helper := NewTunnelStore(dir), NewTunnelStore(dir)
			const file = "/sync/a.conf"
			cfg, err := gui.ImportWatched("a", watchTestContent("1.1.1.1"), file, "first")
			if err != nil {
				t.Fatal(err)
			}
			cfg.Interface.DNS = []string{"9.9.9.9"}
			edit, cleanup, err := gui.StageEdit(cfg, file, "next")
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			switch change {
			case "notes":
				err = gui.UpdateMeta("a", func(m *TunnelMeta) { m.Notes = "saved" })
			case "delete":
				err = gui.Delete("a")
			case "replace":
				if err = gui.Delete("a"); err == nil {
					_, err = gui.ImportFromContent("a", watchTestContent("8.8.8.8"))
				}
			case "rename":
				err = gui.Rename("a", "b")
			case "other source":
				err = gui.UpdateMeta("a", func(m *TunnelMeta) { m.WatchFile = "/sync/b.conf" })
			case "invalid id":
				edit.ID = "bad"
			case "invalid data":
				name, _ := editPaths(edit.ID)
				err = os.WriteFile(filepath.Join(dir, name), []byte("incomplete"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			err = helper.CommitEdit(edit)
			if err == nil {
				t.Fatal("invalid or stale edit was committed")
			}
			if change == "notes" && !errors.Is(err, ErrEditChanged) {
				t.Fatalf("expected edit conflict, got %v", err)
			}
			if change == "delete" || change == "rename" {
				if gui.Exists("a") {
					t.Fatal("restored deleted profile")
				}
				return
			}
			actual, meta, err := gui.LoadWithMeta("a")
			if err != nil || actual.Interface.DNS[0] == "9.9.9.9" || meta.WatchSHA256 == "next" {
				t.Fatalf("unexpected publication: %v", err)
			}
			if change == "notes" && meta.Notes != "saved" {
				t.Fatal("lost concurrent notes")
			}
		})
	}
}

func TestStagedEditCleanup(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	cfg, err := s.ImportWatched("a", watchTestContent("1.1.1.1"), "/sync/a.conf", "first")
	if err != nil {
		t.Fatal(err)
	}
	_, cleanup, err := s.StageEdit(cfg, "/sync/a.conf", "second")
	if err != nil {
		t.Fatal(err)
	}
	cleanup()
	entries, err := os.ReadDir(s.Dir())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("left temporary file %q", entry.Name())
		}
	}
}

func TestCommitEditDoesNotReplaceANewerManualSave(t *testing.T) {
	s := NewTunnelStore(t.TempDir())
	cfg := testConfig()
	if err := s.Save(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Interface.DNS = []string{"9.9.9.9"}
	edit, cleanup, err := s.StageEdit(cfg, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	cfg.Interface.DNS = []string{"8.8.8.8"}
	if err := s.Save(cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitEdit(edit); err == nil {
		t.Fatal("stale snapshot replaced a newer save")
	}
	current, err := s.Load(cfg.Name)
	if err != nil || current.Interface.DNS[0] != "8.8.8.8" {
		t.Fatal("newer snapshot lost")
	}
}

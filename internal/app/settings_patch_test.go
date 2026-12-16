package app

import (
	"path/filepath"
	"testing"

	"github.com/korjwl1/wireguide/internal/automation"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/tunnel"
)

func TestSettingsPatchPreservesConcurrentChangesAndDeletedRules(t *testing.T) {
	store := storage.NewSettingsStore(t.TempDir())
	settings := storage.DefaultSettings()
	settings.Automation = &automation.Automation{PerTunnel: map[string][]automation.Rule{"removed": {{When: automation.Condition{Type: automation.CondNoneMatch}, Do: automation.ActionConnect}}}}
	if err := store.Save(settings); err != nil {
		t.Fatal(err)
	}
	s := &TunnelService{settingsStore: store}
	if err := store.Update(func(current *storage.Settings) error {
		current.DeleteTunnelRules("removed")
		current.KillSwitch = true // a concurrent CLI edit
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	theme := "dark"
	if err := s.UpdateSettings(SettingsPatch{Theme: &theme}); err != nil {
		t.Fatal(err)
	}
	current, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if current.Theme != "dark" || !current.KillSwitch || len(current.Automation.PerTunnel) != 0 {
		t.Fatalf("view patch overwrote external settings: %+v", current)
	}
}

func TestSettingsPatchReportsUnconfirmedLiveApplyAndKeepsIntent(t *testing.T) {
	store := storage.NewSettingsStore(t.TempDir())
	s := &TunnelService{settingsStore: store}
	wanted := true
	if err := s.UpdateSettings(SettingsPatch{KillSwitch: &wanted}); err == nil {
		t.Fatal("unavailable helper was reported as applied protection")
	}
	settings, err := store.Load()
	if err != nil || !settings.KillSwitch {
		t.Fatalf("failed apply lost wanted intent: %+v, %v", settings, err)
	}
}

func TestSettingsPatchRejectsUnsupportedTunnelBackend(t *testing.T) {
	if tunnel.BackendKernel.Supported() {
		t.Skip("kernel backend is available on this platform")
	}
	store := storage.NewSettingsStore(t.TempDir())
	s := &TunnelService{settingsStore: store}
	backend := "kernel"
	if err := s.UpdateSettings(SettingsPatch{TunnelBackend: &backend}); err == nil {
		t.Fatal("unsupported kernel backend was accepted")
	}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.TunnelBackend == "kernel" {
		t.Fatal("unsupported backend was persisted")
	}
}

func TestSettingsPatchNotifyAutoChanges(t *testing.T) {
	store := storage.NewSettingsStore(t.TempDir())
	s := &TunnelService{settingsStore: store}
	if current, err := store.Load(); err != nil || current.NotifyAutoChanges {
		t.Fatalf("notifications must default to off: %+v, %v", current, err)
	}
	// An unrelated patch leaves the default alone.
	theme := "dark"
	if err := s.UpdateSettings(SettingsPatch{Theme: &theme}); err != nil {
		t.Fatal(err)
	}
	if current, _ := store.Load(); current.NotifyAutoChanges {
		t.Fatal("unrelated patch enabled notifications")
	}
	on := true
	if err := s.UpdateSettings(SettingsPatch{NotifyAutoChanges: &on}); err != nil {
		t.Fatal(err)
	}
	current, err := store.Load()
	if err != nil || !current.NotifyAutoChanges {
		t.Fatalf("patch did not turn notifications on: %+v, %v", current, err)
	}
	// An unrelated patch leaves the stored choice alone.
	if err := s.UpdateSettings(SettingsPatch{Theme: &theme}); err != nil {
		t.Fatal(err)
	}
	if current, _ = store.Load(); !current.NotifyAutoChanges {
		t.Fatal("unrelated patch disabled notifications")
	}
	off := false
	if err := s.UpdateSettings(SettingsPatch{NotifyAutoChanges: &off}); err != nil {
		t.Fatal(err)
	}
	if current, _ = store.Load(); current.NotifyAutoChanges {
		t.Fatal("patch did not turn notifications back off")
	}
}

func TestSettingsPatchValidatesWatchFolder(t *testing.T) {
	store := storage.NewSettingsStore(t.TempDir())
	tunnels := storage.NewTunnelStore(t.TempDir())
	s := &TunnelService{settingsStore: store, tunnelStore: tunnels}
	for _, bad := range []string{tunnels.Dir(), "relative", filepath.Join(t.TempDir(), "missing")} {
		if err := s.UpdateSettings(SettingsPatch{WatchFolder: &bad}); err == nil {
			t.Errorf("watch folder %q accepted", bad)
		}
	}
	folder := t.TempDir()
	unclean := folder + string(filepath.Separator) + "."
	if err := s.UpdateSettings(SettingsPatch{WatchFolder: &unclean}); err != nil {
		t.Fatal(err)
	}
	if settings, err := store.Load(); err != nil || settings.WatchFolder != folder {
		t.Fatalf("stored watch folder = %q, %v", settings.WatchFolder, err)
	}
	off := ""
	if err := s.UpdateSettings(SettingsPatch{WatchFolder: &off}); err != nil {
		t.Fatal(err)
	}
	if settings, err := store.Load(); err != nil || settings.WatchFolder != "" {
		t.Fatalf("disabled watch folder = %q, %v", settings.WatchFolder, err)
	}
}

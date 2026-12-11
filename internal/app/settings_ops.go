package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/korjwl1/wireguide/internal/automation"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
	"github.com/korjwl1/wireguide/internal/update"
	"github.com/korjwl1/wireguide/internal/wifi"
)

// KnownSSIDs is the response shape for GetKnownSSIDs. The frontend uses
// it to render a picker so users can tap saved networks instead of
// retyping SSIDs they've already joined.
type KnownSSIDs struct {
	Current string   `json:"current"` // currently-connected SSID (empty if not on Wi-Fi)
	Known   []string `json:"known"`   // saved/preferred networks reported by the OS
}

// GetKnownSSIDs returns the currently-connected SSID (if any) plus the
// system's saved wireless networks. Both are best-effort — empty values
// are normal on a Mac that's only ever been on Ethernet.
func (s *TunnelService) GetKnownSSIDs() KnownSSIDs {
	return KnownSSIDs{
		Current: wifi.CurrentSSID(),
		Known:   wifi.KnownSSIDs(),
	}
}

// GetCurrentSubnets returns the network CIDRs of the physical interfaces
// the machine is currently on (Wi-Fi or Ethernet). The Automation editor
// offers these as suggestions for subnet conditions so the user can
// target the network they're on without knowing its CIDR.
func (s *TunnelService) GetCurrentSubnets() []string {
	return wifi.PhysicalSubnets()
}

// CurrentNetwork is the fingerprint of the network the machine is on now,
// for the Automation editor's "use current network" button.
type CurrentNetwork struct {
	GatewayMAC string `json:"gateway_mac"` // "" when unavailable (e.g. Windows, no gateway)
	Label      string `json:"label"`       // human hint, e.g. "192.168.0.0/24"
}

// GetCurrentNetwork returns the current default-gateway MAC fingerprint
// plus a readable label (the current subnet) so the editor can capture
// "this network" precisely without the user typing a MAC. GatewayMAC is
// empty when it can't be determined.
func (s *TunnelService) GetCurrentNetwork() CurrentNetwork {
	label := ""
	if subs := wifi.PhysicalSubnets(); len(subs) > 0 {
		label = subs[0]
	}
	return CurrentNetwork{
		GatewayMAC: wifi.GatewayMAC(),
		Label:      label,
	}
}

// CheckSSIDPermission reports whether the process can read the current SSID.
// Used by the frontend to prompt the user for Location Services access before
// Wi-Fi auto-connect rules can fire.
func (s *TunnelService) CheckSSIDPermission() wifi.SSIDPermissionStatus {
	return wifi.CheckSSIDPermission()
}

// GetLocationAuthorization reports the GUI process's own macOS Location
// Services state (authorized / denied / restricted / not_determined /
// disabled / unknown). Read-only: it returns the last state CoreLocation
// reported and never prompts. Only the GUI process asks — the root helper
// must never request or report an authorization.
func (s *TunnelService) GetLocationAuthorization() string {
	return wifi.LocationAuthorization()
}

// OpenLocationSettings opens System Settings to the Location Services page so
// the user can grant SSID access without navigating there manually.
func (s *TunnelService) OpenLocationSettings() {
	if runtime.GOOS == "darwin" {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := exec.CommandContext(ctx, "open", "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices").Run(); err != nil {
				slog.Debug("open Location Services settings failed", "error", err)
			}
		}()
	}
}

// guiLogLevelSetter is set by internal/gui at startup so the app package
// (which is Wails-bound) can update the GUI process's own log level at
// runtime without importing internal/gui (which would create an import
// cycle). SetLogLevel below calls this in addition to forwarding the
// level to the helper. Uses atomic.Value for safe concurrent access.
var guiLogLevelSetter atomic.Value // stores func(string)

// SetGUILogLevelSetter is called once from internal/gui.Run to register
// the GUI-side log level mutator. Safe to call before NewTunnelService.
func SetGUILogLevelSetter(f func(string)) {
	guiLogLevelSetter.Store(f)
}

func getGUILogLevelSetter() func(string) {
	if v := guiLogLevelSetter.Load(); v != nil {
		return v.(func(string))
	}
	return nil
}

// --- Settings (all local, no IPC) ---

func (s *TunnelService) GetAutomationBackupStatus() storage.AutomationBackupStatus {
	return s.settingsStore.AutomationBackupStatus()
}

func (s *TunnelService) GetSettings() (*storage.Settings, error) {
	settings, err := s.settingsStore.Load()
	if err != nil {
		return nil, err
	}
	// Always hand the frontend a populated Automation model so the rule
	// editor can read/edit it directly — EnsureAutomation lazily migrates
	// the legacy WifiRules the first time (in memory; persisted only when
	// the user saves). Without this the UI would see a null automation for
	// legacy users and couldn't show their migrated rules.
	if settings != nil {
		settings.EnsureAutomation()
	}
	return settings, nil
}

// SaveAutomationRules atomically replaces one tunnel's Automation rules.
// It goes through SettingsStore.Update — the cross-process locked
// read-modify-write — instead of a whole-object SaveSettings, so a
// concurrent `wireguide ctl` edit to any other tunnel or field can never
// be clobbered by a stale GUI snapshot (issue #27 review follow-up).
// An empty rules slice removes the tunnel's entry entirely. The helper
// re-reads settings from disk on every evaluation, so no push is needed.
func (s *TunnelService) SaveAutomationRules(tunnel string, rules []automation.Rule) error {
	if tunnel == "" {
		return fmt.Errorf("automation: empty tunnel name")
	}
	// Reject malformed rules up front — the helper's evaluator silently
	// no-ops on rules it can't interpret, so a bad save would otherwise
	// look accepted while doing nothing.
	for i, r := range rules {
		if err := automation.ValidateRule(r); err != nil {
			return fmt.Errorf("automation: rule %d: %w", i+1, err)
		}
	}
	return s.settingsStore.Update(func(st *storage.Settings) error {
		st.EnsureAutomation()
		if len(rules) == 0 {
			delete(st.Automation.PerTunnel, tunnel)
			return nil
		}
		if st.Automation.PerTunnel == nil {
			st.Automation.PerTunnel = map[string][]automation.Rule{}
		}
		st.Automation.PerTunnel[tunnel] = rules
		return nil
	})
}

// SetLogLevel updates both the GUI's and the helper's slog level
// immediately. Exposed as a Wails method so the Settings view can call
// it without waiting for a full SaveSettings round trip.
func (s *TunnelService) SetLogLevel(level string) error {
	if fn := getGUILogLevelSetter(); fn != nil {
		fn(level)
	}
	return s.call(ipc.MethodSetLogLevel, ipc.SetLogLevelRequest{Level: level}, nil)
}

// --- Firewall toggles (go through helper) ---

// SetKillSwitch asks the helper to enable or disable the firewall kill switch.
func (s *TunnelService) SetKillSwitch(enabled bool) error {
	return s.call(ipc.MethodSetKillSwitch, ipc.KillSwitchRequest{Enabled: enabled}, nil)
}

// SetDNSProtection asks the helper to lock DNS to the connected tunnels'
// servers. The helper works out the servers for every connected tunnel
// itself (issue #48).
func (s *TunnelService) SetDNSProtection(enabled bool) error {
	return s.call(ipc.MethodSetDNSProtection, ipc.DNSProtectionRequest{Enabled: enabled}, nil)
}

// --- Auto-update ---

// SetPinInterface enables or disables -ifscope bypass route pinning.
func (s *TunnelService) SetPinInterface(enabled bool) error {
	return s.call(ipc.MethodSetPinInterface, ipc.SetPinInterfaceRequest{Enabled: enabled}, nil)
}

// SetTunnelBackend selects the data plane for tunnels connected afterwards.
func (s *TunnelService) SetTunnelBackend(backend string) error {
	return s.call(ipc.MethodSetTunnelBackend, ipc.SetTunnelBackendRequest{Backend: backend}, nil)
}

// SetHealthCheck enables or disables the tunnel health check monitor.
func (s *TunnelService) SetHealthCheck(enabled bool) error {
	return s.call(ipc.MethodSetHealthCheck, ipc.SetHealthCheckRequest{Enabled: enabled}, nil)
}

// OpenURL opens a URL in the default browser. Only HTTPS URLs on
// github.com are allowed to prevent misuse from a compromised frontend.
func (s *TunnelService) OpenURL(url string) error {
	if !strings.HasPrefix(url, "https://github.com/") {
		return fmt.Errorf("URL not allowed: %s", url)
	}
	if s.app != nil {
		return s.app.Browser.OpenURL(url)
	}
	return fmt.Errorf("app not initialized")
}

// GetVersion returns the current app version string.
func (s *TunnelService) GetVersion() string {
	return update.CurrentVersion()
}

// CheckForUpdate is the legacy synchronous check kept for backward
// compatibility with the (now-removed) onMount call. New code should call
// ManualCheckForUpdate, which routes through the scheduler so the result
// is also persisted (ETag, last-checked timestamp) and the in-app banner
// can update without a separate round-trip.
func (s *TunnelService) CheckForUpdate() (*update.UpdateInfo, error) {
	if s.updateScheduler != nil {
		res, err := s.updateScheduler.CheckNow()
		if err != nil {
			return nil, err
		}
		if res == nil || res.Info == nil {
			return &update.UpdateInfo{Available: false, CurrentVer: update.CurrentVersion()}, nil
		}
		return res.Info, nil
	}
	return update.CheckForUpdate()
}

// UpdateState is the frontend-facing snapshot of persisted check state.
// Exposed so Settings → About can render the "Last checked …" line and
// the first-check placeholder correctly.
//
// IsDevBuild + AutoEnabled together let the UI distinguish three
// "not-yet-checked" cases that look identical to a naive `last_check==0`
// gate:
//
//	dev build  → scheduler is intentionally inert, show "Never checked"
//	auto off   → user disabled the scheduler, show "Never checked"
//	auto on    → first tick is 30–120 s away, show "scheduled" hint
//
// CurrentVersion is duplicated here (also in GetVersion()) so the About
// tab doesn't need two round-trips to render.
type UpdateState struct {
	CurrentVersion    string   `json:"current_version"`
	LastCheckUnix     int64    `json:"last_check_unix"`
	LastSeenVersion   string   `json:"last_seen_version"`
	DismissedVersions []string `json:"dismissed_versions"`
	IsDevBuild        bool     `json:"is_dev_build"`
	AutoEnabled       bool     `json:"auto_enabled"`
}

// GetUpdateState returns persisted state for the About tab UI.
func (s *TunnelService) GetUpdateState() UpdateState {
	out := UpdateState{
		CurrentVersion: update.CurrentVersion(),
		IsDevBuild:     update.IsDevBuild(),
		AutoEnabled:    true,
	}
	if s.settingsStore != nil {
		if cfg, _ := s.settingsStore.Load(); cfg != nil {
			out.AutoEnabled = cfg.AutoUpdateCheckEnabled()
		}
	}
	if s.updateStore != nil {
		st := s.updateStore.Get()
		out.LastCheckUnix = st.LastCheckUnix
		out.LastSeenVersion = st.LastSeenVersion
		out.DismissedVersions = st.DismissedVersions
	}
	return out
}

// DismissUpdate persists a version dismissal so the in-app banner stays
// hidden across restarts until a newer version arrives.
func (s *TunnelService) DismissUpdate(version string) error {
	if s.updateStore == nil {
		return nil
	}
	return s.updateStore.Dismiss(version)
}

// applyUpdate is the direct-download update chain; a package var so tests
// can drive RunUpdate's routing without network access or installing.
var applyUpdate = update.Apply

const releasesPageURL = "https://github.com/korjwl1/wireguide/releases/latest"

// RunUpdate performs the update end-to-end:
//
//   - Homebrew installs → `brew update && brew upgrade --cask wireguide`,
//     then verifying the installed version and restarting the app.
//   - Direct-download installs (Windows NSIS install, macOS .app in a
//     user-writable folder) → update.Apply: re-fetch the release in the
//     backend, download, verify SHA256SUMS + its Ed25519 signature, then
//     run the silent installer (Windows) or swap the bundle (macOS) and
//     relaunch. Verification failures are returned as errors — never
//     "fixed" by falling back to anything else.
//   - Installs that can't replace themselves (Linux packages, portable or
//     dev binaries, translocated / read-only bundles) → open the GitHub
//     Releases page in the browser.
//
// Only info.Version is taken from the caller: info arrives as JSON from
// the frontend, so the download URLs and hashes are re-derived by Apply.
func (s *TunnelService) RunUpdate(info *update.UpdateInfo) error {
	if info == nil || !info.Available {
		return fmt.Errorf("no update available")
	}
	// The banner and Settings → About can both start an update; two runs
	// would download twice and race on the installer / bundle swap.
	if !s.updateRunning.CompareAndSwap(false, true) {
		return fmt.Errorf("an update is already in progress")
	}
	defer s.updateRunning.Store(false)

	if runtime.GOOS == "darwin" && update.IsBrewInstall() {
		brewBin := update.BrewPath()

		// `brew update` is pure-network (git fetch on tap repos); 90 s is
		// generous even on a slow link. If it hangs past that, the GitHub
		// API or the user's DNS is wedged — we'd rather surface that to
		// the user via a clear timeout than spin forever with "Updating…".
		// The progress event keeps the UI honest during that window — the
		// tap refresh alone was observed taking 75 s with the button stuck
		// on a static "Updating…" label the whole time.
		s.emitUpdateProgress("refresh")
		updCtx, updCancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer updCancel()
		slog.Info("update: running brew update", "brew", brewBin)
		if out, err := exec.CommandContext(updCtx, brewBin, "update").CombinedOutput(); err != nil {
			slog.Warn("brew update failed, continuing with upgrade", "error", err, "output", string(out))
		}

		// Allow five minutes for download and installation. Restart only after
		// Homebrew exits successfully and the installed version is verified.
		upCtx, upCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer upCancel()
		// --greedy: older Homebrew skips auto_updates casks even when named
		// explicitly, and the skip exits 0 — so this call reported success
		// while doing nothing, stranding installs on old versions (observed
		// live: 0.3.1 pinned for three months of "Update Now" clicks). The
		// flag forces the upgrade regardless of brew version or cask flags.
		s.emitUpdateProgress("install")
		runUpgrade := func() ([]byte, error) {
			slog.Info("update: running brew upgrade --cask --greedy wireguide")
			cmd := exec.CommandContext(upCtx, brewBin, "upgrade", "--cask", "--greedy", "wireguide")
			// We already ran `brew update` above — suppress the implicit
			// re-update brew would otherwise bolt onto upgrade.
			cmd.Env = append(os.Environ(), "HOMEBREW_NO_AUTO_UPDATE=1")
			return cmd.CombinedOutput()
		}
		out, err := runUpgrade()
		if err != nil && strings.Contains(string(out), "untrusted tap") {
			// Homebrew 6 gates third-party taps behind an explicit trust
			// grant and refuses to LOAD the cask otherwise ("Refusing to
			// load cask … from untrusted tap"). Interactive brew asks the
			// user; our TTY-less subprocess just gets the error. Trusting
			// our own tap here is legitimate self-service: the user
			// installed this app from that tap and clicked "Update Now" —
			// that is the consent the prompt exists to collect. Scoped to
			// exactly our tap, never a blanket trust.
			slog.Info("update: tap untrusted on this machine — trusting korjwl1/tap and retrying")
			tCtx, tCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer tCancel()
			if tOut, tErr := exec.CommandContext(tCtx, brewBin, "trust", "korjwl1/tap").CombinedOutput(); tErr != nil {
				return fmt.Errorf("brew trust korjwl1/tap failed: %w (%s)", tErr, string(tOut))
			}
			out, err = runUpgrade()
		}
		if err != nil {
			return fmt.Errorf("brew upgrade failed: %w (%s)", err, string(out))
		}

		// Homebrew also exits zero when it skips an upgrade. Verify disk state
		// before quitting the currently running app.
		if installed := installedBundleVersion(); installed != info.Version {
			return fmt.Errorf(
				"brew exited 0 but /Applications/WireGuide.app is still %s (expected %s) — brew output: %s",
				installed, info.Version, strings.TrimSpace(string(out)))
		}
		return s.restartAfterUpdate("/Applications/WireGuide.app")
	}

	// Generous ceiling: the download has its own 5-minute client timeout,
	// and on Windows this also covers the user sitting on the UAC prompt
	// and the silent installer run.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	slog.Info("update: starting direct-download update", "version", info.Version)
	res, err := applyUpdate(ctx, info.Version, s.emitUpdateProgress)
	if errors.Is(err, update.ErrSelfUpdateUnsupported) {
		// Nothing was executed or swapped in; the only safe fallback is
		// letting the user download the release themselves.
		slog.Info("update: self-update unavailable, opening GitHub Releases page", "reason", err)
		return s.OpenURL(releasesPageURL)
	}
	if err != nil {
		slog.Error("update: direct-download update failed", "version", info.Version, "error", err)
		return err
	}
	if res != nil && res.RelaunchPath != "" {
		return s.restartAfterUpdate(res.RelaunchPath)
	}
	return nil
}

// emitUpdateProgress tells the frontend which phase RunUpdate is in
// ("refresh" = brew update, "install" = brew upgrade / installer run,
// "download" = direct-download fetch + verification). Best-effort — a
// nil app (tests) just skips the emit.
func (s *TunnelService) emitUpdateProgress(phase string) {
	if s.app != nil {
		s.app.Event.Emit("update_progress", map[string]any{"phase": phase})
	}
}

// installedBundleVersion reads CFBundleShortVersionString from the
// installed app bundle. "" when unreadable (bundle missing, non-darwin);
// callers must treat "" as "cannot verify", not as a mismatch.
func installedBundleVersion() string {
	out, err := exec.Command("defaults", "read",
		"/Applications/WireGuide.app/Contents/Info", "CFBundleShortVersionString").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// GUI preferences can change from a Wails RPC; the composition root owns
// native UI refresh, while this package owns persistence.
var guiPreferencesChanged atomic.Value // func()

func SetGUIPreferencesChanged(refresh func()) { guiPreferencesChanged.Store(refresh) }
func notifyGUIPreferencesChanged() {
	if callback := guiPreferencesChanged.Load(); callback != nil {
		callback.(func())()
	}
}

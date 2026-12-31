# Changelog

All notable changes to WireGuide will be documented in this file.

## [Unreleased]

## [0.8.0] - 2026-12-31

### Added
- **Watch folder (#60)** - import and update profiles from a sync folder. Updates wait for disconnect, including pending reconnects. After you delete a tunnel, its file is imported again only once it changes.
- **Refresh peer addresses (DDNS) (#78)** - turn it on in the tunnel details to follow a peer hostname's IP without reconnecting the tunnel or editing the saved profile. If the peer and DNS are lost together, the tunnel reconnects to look the address up again, except while the kill switch or DNS protection is on.
- **Per-tunnel health checks (#102)** - follow the global handshake check or turn it on or off for an individual tunnel.
- **Connection preview (#103)** - check DNS settings, address ranges and potential LAN overlaps before connecting.

### Changed
- **Handshake recovery (#101, #102)** - with the health check on, a tunnel that never completes a handshake is also reconnected: 180 seconds after its first outgoing traffic, then at growing intervals of up to 48 minutes. A handshake or settings change that arrives before the disconnect cancels it.
- **Profile edits (#60)** - the helper now applies saved edits, so an edit can no longer land on a tunnel that is just connecting. If WireGuide says the helper is too old, quit WireGuide and open it again.
- **macOS tunnel buffers (#83)** - request larger utun socket buffers and retry packet writes that fail with `ENOBUFS` instead of dropping the packets right away. The effect on throughput has not been measured yet.
- **Linux full tunnels (#6)** - set the firewall mark directly instead of running `wg`, so `wireguard-tools` no longer has to be installed.

### Fixed
- **Pin VPN server route on macOS (#104)** - full tunnels connect again with this setting on. The pinned route did not apply to WireGuard's own packets, so they went back into the tunnel. Since 0.6.0 the connection was refused with "routes back through utun".
- **VPN server route on macOS (#105)** - WireGuide now notices when macOS refuses a route change. `route` reports success even then, so after a router change the old route stayed until the tunnel reconnected, and the loop protection did not block it.
- **Linux kernel engine (#106)** - a full tunnel on the kernel engine no longer counts its own IPv6 default route as a network change, which reconnected every tunnel over and over.
- **Windows route conflicts (#6)** - warn before connecting when another VPN adapter already routes the same networks, as on macOS and Linux.
- **Import names (#107)** - a file whose name differs from an existing tunnel only in case gets a number instead of an error, and names inside a ZIP are cleaned up like those of single files.
- **Cloud files on Windows (#60)** - import `.conf`, zip and QR files that OneDrive and other sync clients keep as cloud files.
- **Profiles on Windows (#110)** - Wi-Fi rules, restoring tunnels and per-tunnel ping checks now also work in two cases where the helper could not read the profiles: when the profile folder was created by an elevated WireGuide (UAC turned off, or "Run as administrator"), and when a standard user approves the helper with another account's administrator password.
- **VPN server route on Windows (#111)** - upgrading or uninstalling while a full tunnel is connected no longer leaves the route to the VPN server in the routing table. The installer now asks WireGuide to quit before it replaces the files, and a helper that was killed has its route removed at the next start.

### Verification
- CI on Windows, macOS and Linux amd64/arm64 for every merged change and for the release commit.
- Linux VM (Ubuntu 24.04 arm64), userspace and kernel engines: DDNS recovery with the server moved, with the kill switch and DNS protection on, and while idle; the network-namespace DDNS tests and the nftables tests.
- Windows VM (Windows 11 26200 ARM64, UAC on, real WireGuard peer): split and full tunnels with traffic, routes compared with 0.7.1, saving an edit, kill switch, route conflict warning, handshake recovery, both #110 setups, and upgrading 0.7.1 to 0.8.0 with the installer while a full tunnel was connected.
- macOS VM, on the build before the last cleanup commits: address change with the kill switch and DNS protection on, pinned route, server and DNS lost and recovered, router change, watch folder, upgrade from 0.7.1.
- Not tested: the Windows amd64 build at runtime (CI unit tests only), DDNS and the watch folder on Windows, the in-app update on Windows, Wi-Fi name automation, real sleep and wake, iCloud Drive and OneDrive, and throughput for #83.

### Upgrade notes
- The helper is replaced together with the app. macOS may ask for administrator authorization once. If WireGuide says the helper is too old, quit WireGuide and open it again.
- On Windows, a tunnel that is connected when the installer runs is disconnected. Connect it again after the upgrade.
- macOS applications remain ad-hoc signed. Windows Authenticode signing depends on SignPath availability. Every release publishes SHA256SUMS and an Ed25519 signature for verified in-app updates.

## [0.7.1] - 2026-12-12

### Added
- **Shared Address warning (#79, #86)** - connecting a tunnel whose interface `Address` an active tunnel already uses asks first. The window offers to disconnect the other tunnel, a tray connect hands the request to that dialog, and `wireguide ctl connect` prints a warning. The editor notes a shared `Address` when you save a change to it.
- **Split-DNS leak test rows (#80, #87)** - split-DNS tunnels get a per-domain check: registered with the tunnel's resolver, answered by another resolver, handled by mDNS, or not registered. "Try a name" shows which resolver a name is routed to and what it answered.
- **Precise Location Services state on macOS (#81, #88)** - the Wi-Fi permission banner and the automation status line tell denied, restricted, not yet asked and Location Services off apart. Granting permission while the app runs sends the Wi-Fi name to the helper without a restart.
- **Spanish (#77)** - full UI translation.

### Changed
- **wireguard-go warnings are rate-limited (#82, #89)** - an identical warning is written once per 60 seconds per tunnel, and the next line reports how many were held back (`suppressed_repeats=N`).
- **macOS helper logs are root-only (#89)** - `/var/log/wireguide-helper.log` and `/var/log/wireguide-helper.stderr.log` are mode 0640; read them with `sudo`.
- **Dependencies (#85)** - Go 1.26.12 (fixes reachable standard-library advisories), `golang.org/x/*`, Svelte, Vite and CodeMirror; Node.js 26.15.0 for builds.
- **Windows installer** - ships the Wintun license (`wintun-LICENSE.txt`) next to `wintun.dll`, as it already did for WireGuardNT (#98).

### Fixed
- **Wi-Fi name after a helper restart (#88)** - the GUI re-sends the current Wi-Fi name when the helper comes back, retries failed sends, and never lets an older read overwrite a newer one.
- **CLI Wi-Fi status (#97)** - `ctl automation` reports `wifi=false` while offline and `wifi=unknown` when the primary interface cannot be identified, instead of displaying the automation engine's conservative placeholder as a detected Wi-Fi connection.
- **Missing translations (#90)** - fall back to English instead of showing the raw key.
- **Log noise** - the GUI log no longer records `ipc client: Close() called` every 5 seconds (#95), and the helper now logs `automation: rule disconnect` when a rule turns a tunnel off (#98).

### Verification
- So far: CI on Windows, macOS and Linux amd64/arm64 for every merged change. On macOS 26.3.1, the real app was tested with unroutable test tunnels: shared-Address warning (CLI, editor, tray hand-off), split-DNS resolver registration and leak-test rows, "Try a name", wireguard-go warning suppression, and helper restart recovery.
- On macOS 26.4.1 with active Wi-Fi (#97): verified SSID forwarding, denied-to-authorized Location Services changes without restarting the GUI, paused permission polling while hidden, helper restart recovery, Wi-Fi power-off/on and a same-router SSID round trip. Short memory observations showed no sustained growth. Ten subsequent app launches rendered successfully. No automation rules were configured, so rule-driven tunnel actions were not exercised in this follow-up. See `docs/macos-wifi-validation.md`.

### Upgrade notes
- macOS helper upgrades may request administrator authorization once. Helper logs now require `sudo` to read.
- macOS applications remain ad-hoc signed. Windows Authenticode signing depends on SignPath availability. Every release publishes SHA256SUMS and an Ed25519 signature for verified in-app updates.

## [0.7.0] - 2026-11-13

### Added
- **Optional Linux kernel engine (#62)** - select the in-kernel WireGuard module in Settings, mirroring the Windows WireGuardNT option. wireguard-go remains the default. Interrupted kernel links are recovered by verified interface index, so a same-named non-WireGuard interface is never removed.
- **Notifications for automatic tunnel changes (#69)** - native, localized notifications when automation, wake or health-check recovery, the CLI or the loop watchdog connects or disconnects a tunnel. Changes made from the window or tray never notify. Off by default.
- **Automation status strip (#68)** - the Automation editor, tunnel detail card and list rows explain what automation decided and why: connect, on hold, paused by a manual action, blocked by the routing-loop watchdog, or held back by AllowedIPs overlapping the LAN.
- **DNS editor help (#66)** - inline DNS diagnostics with one-click fixes, hover help for `DNS` and `~domain` entries, and `DNS =` value completion. Diagnostics are advisory and never block saving.
- **DNS mode display (#67)** - each tunnel shows whether its config requests global, split or search-only DNS, including the platform caveats; `wireguide ctl status` reports the mode.
- **macOS administrator prompt explanation (#72)** - a short dialog explains why the password is needed before installing or repairing the helper.

### Changed
- **Wails v3.1.0** - move from beta.34 to the first stable Wails v3 line, which includes Windows fixes for crashes while painting the menu bar and applying dark mode. Also update `golang.org/x/{sys,net,image,crypto}`, Svelte and Vite, and require the patched Go 1.26.11 toolchain.
- **macOS helper packaging** - ship the helper as a separately signed executable and validate it before replacing the running service. The helper and login item are attributed to WireGuide in System Settings (#71).
- **Helper logs (#70)** - the macOS helper log rotates by size instead of growing without bound. On Windows, `WIREGUIDE_HELPER_STDERR=1` writes a rotated helper log.

### Fixed
- **Connection history (#64)** - session byte totals survive zeroed readings during teardown and counter restarts across reconnects; late samples from an earlier engine can no longer reopen or distort a closed session.
- **Health check after sleep (#65)** - sleep and offline time no longer count as a dead handshake, and a stale-tunnel check never cancels a reconnect already in progress.
- **Tunnel list sort bar (#74)** - the sort control and "connected first" checkbox wrap instead of overlapping in narrow panes.

### Upgrade notes
- Notifications for automatic changes are opt-in; enable them in Settings.
- The Linux kernel engine requires the `wireguard` kernel module. Existing installations keep using wireguard-go unless the engine is changed in Settings.
- macOS applications remain ad-hoc signed. Windows Authenticode signing depends on SignPath availability. Every release publishes SHA256SUMS and an Ed25519 signature for verified in-app updates.

### Verification
- CI covered Windows, macOS and Linux amd64/arm64 tests on the release commit, including production Windows installer, macOS bundle and Linux package builds.
- Native Windows 11 checks on the release build covered connect, disconnect and reconnect with HTTPS and DNS through a full tunnel, kill-switch blocking, DNS protection, ping health-check reconnection, the WireGuardNT engine, automation connecting on startup with an automatic-change notification, single-instance enforcement and clean shutdown. Original user settings and tunnel configurations were restored.
- The Linux kernel engine was covered by hermetic creation, ownership and recovery tests; a live Linux kernel-engine session was not exercised. macOS runtime behavior, Windows ARM64, reboot, sleep/wake and an installed-upgrade cycle were not exercised in this release's local runtime checks.

## [0.6.1] - 2026-10-26

### Added
- **Optional Windows kernel engine (#59)** - select the official WireGuardNT backend in Settings. The existing userspace engine remains the default. Switching engines while connected requires confirmation and a reconnect.
- **Linux RPM packages (#47)** - native amd64 and arm64 packages, distribution-appropriate dependencies, and package-format selection in the update checker.
- **Simplified Chinese (#58)** - translated application settings and Windows native interface text.

### Changed
- **Desktop dependencies (#61)** - update Wails and its JavaScript runtime to beta.34, Go to 1.26.10, Node.js to the current 24 LTS patch, and frontend/build dependencies. The Go update fixes a reachable certificate-verification vulnerability; wireguard-go includes the latest handshake and IPv6 length fixes.
- **Linux desktop** - move to GTK4 and WebKitGTK 6.0, adapt connection icons, and restore the main window when the StatusNotifier tray icon is activated.

### Fixed
- **WireGuardNT configuration** - preserve IPv4-mapped IPv6 AllowedIPs and scoped IPv6 endpoint addresses; keep adapter-handle access synchronized and retry configuration snapshots safely.
- **Windows packaging** - bundle the official WireGuardNT runtime and license, and refresh the vendored runtime when its architecture or pinned version changes.

### Upgrade notes
- **Linux now requires GTK4 and WebKitGTK 6.0**, available on Ubuntu 24.04+ and Debian 13+. Older GTK3-only installations must upgrade their distribution before installing this release. The tray uses the session D-Bus StatusNotifierItem interface.
- Existing Windows installations continue to use wireguard-go unless the kernel engine is selected. macOS 12 remains supported; the Go toolchain stays on the 1.26 patch line to retain that baseline.
- macOS applications remain ad-hoc signed. Windows Authenticode signing depends on SignPath availability. Every release publishes SHA256SUMS and an Ed25519 signature for verified in-app updates.

### Verification
- CI covered Windows and macOS tests, production Windows installer and macOS bundle builds, and Linux amd64/arm64 race tests, isolated nftables recovery, native GTK4/Xvfb icon and webview event checks, D-Bus tray activation, DEB/RPM inspection, and Fedora RPM installation.
- Native Windows 11 checks covered both VPN engines with HTTPS, DNS protection and kill-switch blocking/recovery, plus the actual application window, settings persistence through restart, UI-driven connection, and close-to-tray/window restoration without interrupting the VPN. Original user settings and tunnel configurations were restored unchanged.
- Windows ARM64 was cross-built; physical ARM64 Windows, Linux Wayland desktop behavior and a new end-to-end installed-upgrade cycle were not exercised in this release's runtime checks.

## [0.6.0] - 2026-10-21

### Added
- **Verified in-app updates (#36)** — direct-download macOS apps and installer-managed Windows apps can download, verify the Ed25519-signed checksums and artifact version, install, and relaunch. Homebrew installations continue to update through Homebrew; unsupported layouts retain the releases-page fallback.
- **Split DNS** — `~domain` entries route matching names to macOS supplemental resolvers or Linux systemd-resolved. Unsupported configurations fail before network changes instead of silently ignoring the requested DNS behavior.
- **Automation rules** — negated SSID/subnet/gateway-MAC conditions, a network-settle window, and explicit manual On/Off overrides. Extended rules are backed up for downgrade recovery.
- **Connection indicators** — connected VPNs display a green indicator on the macOS Dock and Windows taskbar icons.

### Fixed
- **macOS sleep and helper recovery (#41, #44)** — restore wanted tunnels and protection after an unexpected helper restart, handle wake/network changes, and avoid repeated background elevation. Current helper installations use launchd socket activation without an administrator prompt on ordinary relaunch; installation, upgrades and repairs can still require authorization. Disabled background items direct users to System Settings.
- **GUI shutdown** — remove a native event-delivery deadlock that could prevent macOS updates from quitting and relaunching. Keep the helper control connection alive while idle, restore hidden/minimized windows through a second launch, and respect canceled Windows session-end requests.
- **DNS and firewall protection (#48)** — rebuild per-resolver rules for all active tunnels, preserve sibling traffic and original DNS/search settings, replace Linux nftables rules atomically, and retain independent PF ownership across repair and cleanup. On macOS, evaluate DNS restrictions before kill-switch tunnel-wide permits so enabling both protections cannot bypass the configured resolver list.
- **Endpoint-loop safety (#49)** — forced disconnects now perform helper teardown, remove stale permits and wanted state, and prevent automatic restoration until a successful manual reconnect. Repair endpoint bypass routes safely and preserve Windows interface binding when its socket is recreated.
- **macOS menu and Dock icons (#45, #46)** — use native menu ownership and template rendering, remove the faint menu-bar frame, and preserve the Dock icon's original size and padding when adding its green badge.
- **Profiles and interface** — harden concurrent file operations and imports, preserve per-field edits and errors, clarify protection/update status in English, Korean and Japanese, and fix Windows tunnel recognition in route diagnostics.

### Upgrade notes
- Back up your tunnel configurations before downgrading. Older versions do not understand the extended automation rules; see the README's downgrade recovery instructions.
- Closing the window keeps the app in the tray. Explicit Quit or `wireguide ctl stop` shuts down the helper and tunnels. A clean quit or reboot does not restore an old connection; an unexpected same-boot helper restart can.
- macOS builds remain ad-hoc signed and Windows signing remains subject to SignPath availability. SHA256SUMS and its Ed25519 signature are published for every release.

### Verification
- Windows 11 runtime checks covered VPN lifecycle, protection, automation, pinned-socket port changes and signed in-app updates. macOS 26.4.1 arm64 checks additionally covered actual sleep/wake, Wi-Fi recovery, native PF/DNS packets, helper crashes and direct/Homebrew updates. Detailed scope is recorded in `docs/analysis/macos-native-verification-20261015.md`.
- Other macOS versions, multi-display rendering, overnight standby and every physical-network combination are not established by these runs. The historical macOS 27 hang remains under investigation.

Thanks to the contributors and reporters behind #41, #44–#46 and #50–#53.

## [0.5.2] - 2026-09-15

### Added
- **Reconnect on ping failure (#42)** — optional per-tunnel health checks with up to five IPv4/IPv6 targets, configurable check intervals and consecutive-failure thresholds. Reconnection starts only when every target fails, with a cooldown to avoid repeated reconnect loops. Monitoring is disabled by default.

### Fixed
- **macOS helper recovery (#41)** — hardened helper installation, startup and crash recovery; avoid repeated authorization attempts during recovery, detect unresponsive helpers, and show actionable errors. These changes address concrete recovery defects; the original reporter's exact failure has not been reproduced locally.
- **Reconnect cancellation** — disabling monitoring, changing targets, renaming/deleting a profile or manually disconnecting prevents stale ping retries from reconnecting the tunnel.
- **Monitor lifecycle** — serialize concurrent start/stop operations so a new monitor cannot reuse channels or worker state before the previous shutdown finishes.
- **macOS updates** — Homebrew-compatible macOS/architecture requirements and install steps. In-app updates verify the installed version, then wait for normal app shutdown before relaunching the updated app.
- **Packaging** — Linux desktop/DEB metadata and AppImage build fixes, including rejecting stale output; corrected Windows MSIX architecture metadata and IPv6 interface selection.
- **Error messages** — native validation errors display readable text instead of serialized JSON.

### Upgrade notes
- **Homebrew users upgrading from 0.5.1 or earlier:** quit and reopen WireGuide once after the upgrade to run the new version. Those older clients rely on the cask's removed restart hook; automatic in-app restart is handled by WireGuide starting with 0.5.2.
- Terminal `brew install` / `brew upgrade` no longer force-close or automatically launch WireGuide. Restart a running app after upgrading it.

## [0.5.1] - 2026-08-11

Patch release: the in-app "Update Now" button is now trustworthy on macOS. If you are on 0.5.0 via Homebrew, this is also the first update the button itself should complete cleanly end-to-end.

### Fixed
- **macOS "Update Now" (issue #38)** — the in-app update can no longer report success without actually installing: after `brew upgrade` exits, the installed bundle's version is verified against the release it claimed to install, progress phases ("refreshing" / "installing") are shown in the banner and About panel, and failures surface inline instead of vanishing behind a relaunch. Also survives Homebrew 6's tap-trust gate (`untrusted tap` errors trigger a `brew trust` + one retry) and skips the redundant `brew update` (`HOMEBREW_NO_AUTO_UPDATE=1` — the checker already knows the target version).
- The Homebrew cask itself dropped `auto_updates` (korjwl1/homebrew-tap), so bulk `brew upgrade` no longer skips WireGuide — the root cause of months of silent non-updates.

## [0.5.0] - 2026-08-10

Linux graduates to a supported platform, the CLI learns to start and stop the app, and the Windows helper's IPC surface is locked down to the launching user. Verified on all three OSes before release: a full runtime pass on Windows 11 against a real tunnel (helper IPC, multi-tunnel, kill-switch cycles, CLI lifecycle, tray), the Linux plan in `docs/linux-test-plan.md` on Debian 13 / Raspberry Pi OS ARM64, and the macOS DNS/lifecycle fixes below.

### Added
- **Linux support** — tested and hardened end-to-end on Debian 13 / Raspberry Pi OS ARM64 (Wayland and X11): window decorations restored after tray-restore, gateway/physical-interface detection fingerprints the right network (issue #22), routine RTNETLINK traffic no longer registers as a primary-network change (reconnect decisions compare real default-route snapshots), nftables kill-switch fixes, DEB packaging via nfpm.
- **`wireguide ctl start` / `ctl stop`** — explicit app lifecycle from the CLI. `start` launches the app detached and waits for the helper (long deadline: the macOS admin prompt has no timeout of its own; on macOS it launches its *own* bundle rather than whatever LaunchServices resolves); `stop` quits GUI and helper together and confirms they actually went away. Deliberately the only commands that start anything — `connect`/`status` still refuse rather than boot a VPN stack behind your back.
- **`--json`** on `ctl status` and `ctl list` for scripts and coding agents.
- **CI: 3-OS test matrix** (Linux/macOS/Windows) on every PR; release workflow untouched.

### Security
- **Windows helper pipe scoped to the spawning user (issue #20)** — the named pipe's ACL now grants access to the launching user's SID instead of every interactive user, and each connection's peer SID is verified against it (SYSTEM and a helper spawned without the SID keep working). Verified live on Windows 11 by reading back the pipe's security descriptor.

### Fixed
- **Windows multi-tunnel** — connecting a second tunnel no longer fails on the Wintun adapter name collision; each tunnel gets its own `WireGuide-<id>` adapter, and multi-tunnel status reports per-tunnel interface/duration/traffic instead of zeroed copies.
- **Helper lifetime** — the helper never runs at boot and its lifetime is tied to the GUI: a 60 s startup grace covers a helper whose GUI never attaches (login-autostart with an unanswered UAC prompt no longer leaves an invisible elevated process), and a teardown that leaves no tunnels and no GUI re-arms the shutdown grace window — closing the orphan-helper hole that transient CLI connections opened (a GUI-less `ctl disconnect` of the last tunnel previously left the elevated helper alive until reboot). CLI clients are excluded from connection-lifecycle tracking by design.
- **Kill switch** — rebuilt atomically around every connect/disconnect from actual manager state; a failed connect restores the blockade instead of leaving it half-applied.
- **macOS DNS teardown (issue #34)** — search domains, services added mid-session, and the failed-verify / ForceShutdown paths now all restore DNS.
- **macOS updates (issue #38)** — "Update Now" runs `brew upgrade --greedy` so cask-held updates can't silently no-op.
- **Diagnostics (issue #32)** — ping parsing is locale-agnostic (Korean Windows included), and unreachable hosts report as unreachable instead of a fabricated wall-clock-derived latency.
- **Automation** — rules are validated on save: a malformed CIDR or MAC is rejected with a clear error instead of being written and silently never matching.
- **Idle efficiency** — Wi-Fi polling backs off to 60 s while native change notifications are attached; config-file watching drops from 1 s to 3 s; endpoint-latency logging demoted to debug.

### Removed
- Key generator, CIDR calculator, speed test, mini mode, and the split-tunnel UI stub — dead or abandoned surfaces found in the audit sweep (#35); their bindings and i18n strings went with them.

## [0.4.2] - 2026-07-27

**Urgent fix release for Windows users.** 0.4.1 and earlier shipped with a tray that could permanently lose the main window and an installer that cannot upgrade in place while the app is running. Windows users should update; to get past the installer bug one last time, run `taskkill /F /IM wireguide.exe` from an elevated terminal before launching the 0.4.2 installer. macOS and Linux are unaffected by the tray-window bug (Linux picks up the same Show Window fix), and nothing else changed.

### Fixed
- **Windows tray, issue #30** — left-clicking the tray icon now shows the main window (the platform convention; previously a no-op), and the "Show Window" menu item actually works: it was wired to a macOS-only implementation, so on Windows **a window closed to the tray could never be reopened** — the only recovery was killing the process. The tray menu also showed stale connection state (○ while connected) because menu refills never reached the Win32 popup; the menu now rebuilds through `SetMenu` on every change. macOS behavior is unchanged; Linux gains the same Show Window fix.
- **Windows installer, issue #29** — upgrading by running the installer while WireGuide was running failed with "Error opening file for writing: wireguide.exe" (the GUI and the elevated helper are the same executable, and Windows locks running images; the helper deliberately outlives the GUI, so quitting the tray app wasn't enough). The installer and uninstaller now terminate running instances before touching files. **This fix takes effect when the 0.4.2 installer runs — upgrading *to* 0.4.2 still hits the old installer's bug**, hence the elevated `taskkill` workaround above.

## [0.4.1] - 2026-07-27

### Fixed
- **Automation (GUI), issue #27** — creating or editing rules in the Automation editor was effectively impossible in 0.4.0: the editor's own autosave re-fired the config watcher, and the resulting reload wiped the just-added row before it could be filled in (and could transiently delete a rule being edited). The editor now ignores its own writes (reloading only when the file genuinely changed externally), a blank draft row is no longer autosaved, and a rule that is momentarily incomplete mid-edit keeps its last saved value on disk instead of being deleted. External edits (`wireguide ctl`, another window) still appear live.
- **Automation (GUI)** — per-tunnel rule saves now go through the cross-process-locked settings update instead of a whole-settings overwrite, so a GUI rule edit can no longer clobber a concurrent `wireguide ctl` change to any other setting (and vice versa); condition labels survive the GUI round-trip; a dash- or bare-hex-formatted gateway MAC written by the CLI is no longer treated as a foreign change.
- **Windows (dev):** `go test ./internal/ipc` no longer fails/panics when run unelevated — the tests accept the test binary's own pipe (test builds only; the production SY/BA pipe-owner check is unchanged) (#24).

## [0.4.0] - 2026-07-15

### Added
- **Automation** (issue #12) — per-tunnel `condition → action` rules that connect or disconnect a tunnel based on the network you're on. Conditions: Wi-Fi SSID, subnet (CIDR), or the default-gateway MAC (a precise, medium-agnostic network fingerprint that tells apart networks sharing a subnet); action: connect/disconnect. Rules are ordered by priority (drag-to-reorder, first match wins) and evaluated entirely in the helper via a hybrid trigger (macOS route-monitor subscription; 30 s poll on Windows/Linux). Replaces the legacy per-tunnel Wi-Fi auto-connect / trusted-SSID UI (migrated automatically). Editable in the GUI or via the CLI.
- **Command-line interface** `wireguide ctl` (issue #10) — a third IPC client alongside the GUI (Tailscale-style): `status`, `list`, `connect`, `disconnect`, `import`, `rename`, `delete`, and `automation add/rm/rules` + a read-only decision preview. No per-command sudo, cross-platform, shares the GUI's tunnel store.
- Tunnel-list **sorting** (name / last used / date added, active-on-top) and **compact mode** (issue #16, #17); **drag-resizable** tunnel-list column.

### Fixed
- **update:** the Ed25519 signature is now bound to the hash actually installed (a repo-write attacker could previously pass both checks by swapping SHA256SUMS between check and download); `Install` also enforces `SignatureVerified` in signed-update builds.
- **Windows:** `findInterfaceMTU` buffer overflow + wrong `NlMtu` offset (undefined behaviour on every no-MTU connect; auto-MTU always fell back).
- **Linux:** split-tunnel routes were deleted from the wrong table on the default `Table=auto` path (route leak); DNS search-domain injection; nft kill-switch endpoint-port validation and `oifname` consistency.
- **macOS:** `route -n monitor` subprocess is now supervised (was a silent zombie + stuck monitor on unexpected exit); the tray menu-bar icon uses native click-to-open (fixed the "does nothing on macOS 26" report, issue #18) and follows the menu bar's actual appearance; the connect/Disconnect-race no longer holds `Manager.mu` across slow teardown.
- **storage:** reject case-collisions and Windows reserved names; fsync the parent directory after atomic writes; latency-probe target validation; meta-sidecar lost-update race.
- **Automation (code review, issue #12):** `else`/none_match now matches at its own position so drag-to-reorder priority is uniform (was always held to the end); malformed conditions and unknown actions now fail closed (rule skipped) instead of an unknown action defaulting to connect; a rule-driven connect now runs the same DNS-protection + kill-switch folding as a manual connect (headless automation could previously connect with no protection, or fail entirely under an already-on kill switch), and a rule-driven disconnect strips the tunnel from the kill-switch filter set; macOS no longer overwrites the GUI-reported SSID with an empty root-helper poll (which silently broke SSID rules); Windows gateway-MAC resolves the physical underlay gateway (excluding the WireGuard adapter) so a full tunnel no longer blanks the fingerprint and flaps `mac:` rules; tunnel rename/delete now carry/drop the tunnel's automation rules instead of orphaning them; the rule editor no longer races a debounced save against a tunnel switch. *(Windows gateway change compiles but is unverified on a Windows build.)*
- **config.json:** cross-process read-modify-write is now atomic (file lock) so a `wireguide ctl` edit and a GUI edit can't clobber each other.
- **CLI (issue #10):** `import`/automation edits work on a fresh install (dirs created); `set` exits nonzero when the helper is running but the live apply fails; `delete` refuses to remove a still-connected tunnel whose disconnect failed; `install-skills` writes agent files atomically. The NSIS installer PATH edit no longer interpolates the install path into a PowerShell command (injection), and the macOS cask + Windows installer put `wireguide` on `PATH`.
- **list:** date-added sort now uses a stamped creation time (survives edits) instead of the `.conf` mtime (issue #17).

### Changed
- Latency probe no longer fabricates a `x.x.x.1` gateway target (issue #15); per-tunnel latency target added.

## [0.3.1] - 2026-05-26

### Added
- **Full-tunnel routing-loop protection (Windows + macOS)** — multi-layer defense against the encrypted-UDP-loops-through-tunnel-adapter class of bug (issue #14).
  - Windows: WFP block at `ALE_AUTH_CONNECT_V{4,6}` + `OUTBOUND_TRANSPORT_V{4,6}` layers, iphlpapi-based `/32` bypass host route with `InitializeIpForwardEntry`, `IP_UNICAST_IF` UDP socket binding with `NotifyRouteChange2`-pushed re-pin monitor, runaway-TX watchdog with sustained-asymmetry trip.
  - macOS: `/32` bypass installed before `/1` split routes with fail-fast preflight on missing default gateway, 5 s underlay-detection retry, blackhole fallback on gateway loss inside `reapply` to keep the loop class contained when the upstream gateway briefly disappears, runaway-TX watchdog via `netstat -ibnI`.
- **SignPath Foundation code signing** — CI hooks for SignPath OSS signing of the Windows installer; gated on the foundation's onboarding approval. Releases ship unsigned until then.

### Fixed
- Helper now exits within ~20 s of the GUI dying (was ~70 s) — IPC read deadline trimmed to 10 s now that the GUI's 5 s health-monitor ping cadence is the canonical liveness signal.
- macOS: `RestoreDNS` no longer fires a noisy `netsh`-equivalent against an adapter that's already been detached from the IP stack during disconnect.
- macOS: `getDefaultInterface()` now parses the `netstat -nr` header dynamically; previously the "first lowercase field" heuristic could misidentify `awdl0` (AirDrop) as the default interface on some machines.
- Windows: UAPI listener "may not work" warning downgraded to DEBUG on Windows — the named-pipe bind is expected to fail because the helper runs as an elevated user rather than as `LocalSystem`; status queries route through the in-process `Engine.IpcGet` regardless.

### Changed
- CI release notes generated by `git-cliff` (fuller diffs than the previous auto-generated body).
- CI: explicit NSIS install on Windows runners (the default Windows-latest image no longer carries `makensis` on PATH).
- CI: `Get-FileHash` / `Expand-Archive` in the wintun vendoring step replaced with direct .NET APIs to avoid PowerShell version skew on the runner.
- README: `Install` section moved above `Features`, code-signing dev-process notes trimmed to user-facing status only.

## [0.3.0] - 2026-05-25

### Added
- **Windows kill switch via WFP** — Windows Filtering Platform-based kill switch that survives helper restarts; complements the existing macOS `pf` and Linux `nftables` implementations.
- **Periodic auto-update scheduler** — background check for new releases on a configurable cadence (default 24 h with focus-opportunistic refresh), separate from the existing manual "Check for updates" path.
- **CI release pipeline** — automated darwin (arm64) + Windows (amd64/arm64) builds on tag push, with SHA256SUMS, Ed25519 signature, and `homebrew-tap` cask auto-bump.

### Fixed
- macOS kill switch: `pf` anchor renamed from `com.apple.wireguide` (dot) to `com.apple/wireguide` (slash) so it actually matches the `anchor "com.apple/*"` wildcard in the system `/etc/pf.conf` — previously the rules loaded without ever being evaluated.
- macOS kill switch can now be toggled on without an active tunnel (base block-all set installs cleanly; per-tunnel permits are folded in on subsequent connects).
- Windows disconnect: lingering wintun adapter "defanged" (DNS cleared, metric bumped) before `engine.Close`, so the brief window where Windows still treats the dying adapter as a viable metric-1 path doesn't dump every DNS query onto its dead `8.8.8.8` binding.
- Windows disconnect: dead 12 s DNS-restore call removed; `netsh` output now decoded as the OEM code page so Korean / non-English Windows installs no longer mis-parse error messages.
- Windows: UAPI bypass (status queries served by in-process `Engine.IpcGet` rather than the named pipe that the elevated helper can't bind under the kernel's owner-SID requirement).
- Windows: suicide-reconnect / orphaned `conhost` / dangling route fixes from the WFP kill-switch rework.
- DNS protection regression introduced during the periodic-update-scheduler refactor.
- Numerous race conditions, leak fixes, and audit findings from the cross-platform hardening pass.

### Changed
- Tray and taskbar icons: rounded silhouette via custom genicon (matches the macOS dock icon's visual weight).
- Sidebar dividers, tool pages, and drop affordance polished.
- Settings: maintainer credit added in footer; helper SIGTRAP fix.
- Rebrand: WireGuide red accent + Material-style flat buttons.

## [0.2.0] - 2026-05-05

### Added
- **Wi-Fi auto-connect rules** — per-tunnel SSID-based auto-connect/disconnect; rules fire in the helper so they work even when the GUI is quit
- **Trusted SSID support** — designated SSIDs auto-disconnect all VPN tunnels (home/office network detection)
- **macOS 14+ Location Services integration** — CoreWLAN CGo replaces `networksetup` for SSID detection; app now appears in System Settings → Location Services
- **GUI→Helper SSID forwarding** — on macOS 14+ the helper (root LaunchDaemon) cannot read SSID itself; the GUI polls via CoreWLAN and forwards changes over IPC so auto-connect rules fire correctly
- **Ed25519 signature verification** — auto-update downloads verified against a Ed25519 signature over SHA256SUMS; embedded public key prevents tampered binaries from being installed

### Fixed
- Wi-Fi auto-connect status not updating in GUI/tray after rule fires (`ActiveTunnels` now populated in all status broadcasts)
- `autoConnectedBy` accessed under wrong mutex in `handleRename` (race condition; changed to `wifiMu`)
- Lock ordering violation between `handleRename` and `handleSSIDChange` that could cause deadlock
- Kill switch and DNS protection handlers using `Status().State` instead of `IsConnected()` (broke in multi-tunnel setups where the primary was not the connected tunnel)
- `handleReportSSID` panic on nil `wifiMon` (non-darwin builds and pre-init race)
- `sleep_darwin.go` unsafe.Pointer misuse flagged by `go vet`; replaced with `runtime/cgo.Handle`
- Duplicate SSID appearing in Wi-Fi rules dropdown when current SSID matched a saved rule

### Changed
- Auto-connect logic moved to helper process (was frontend-side) so rules fire independently of GUI lifecycle
- `postConnectRefresh` refactored: `refreshTunnels`+`refreshStatus` kept for manual connect UX; auto-connect path calls only `applyFirewallSettings` (event stream handles status update)
- Dead backward-compat fallback in `subscribeToEvents` removed (active_tunnels now always populated)

## [0.1.9] - 2026-05-05

### Changed
- Removed Wi-Fi rules master toggle; trusted SSIDs are always active when configured

### Fixed
- Various regressions, lifecycle, and performance issues from audit rounds (Round 2, Round 3)
- 30+ fixes from full-codebase review (null guards, lock safety, error propagation)

## [0.1.8] - 2026-04-13

### Changed
- Sidebar navigation: removed Tools tab bar, DNS Leak Test and Route Table are now direct sidebar sub-items
- Settings modal: fixed size regardless of active tab (no more resize when switching to Advanced)
- Settings sidebar active state: tint highlight instead of solid blue (macOS HIG)
- Dropdown controls: custom styled per macOS HIG (28px height, 6px radius, theme-aware chevron)

### Improved
- Route table: sticky column header, legend pinned to bottom, table fills remaining space with scroll
- DNS Leak Test and Route Table now call real backend (previously stub implementations)
- macOS HIG design tokens: added `--border-strong` for input control borders

### Removed
- Network Diagnostics (Ping) tool — not meaningfully useful as a standalone feature
- Unused i18n keys for removed Diagnostics feature

## [0.1.7] - 2026-04-09

### Added
- Multiple simultaneous tunnel support
- Per-tunnel NetworkManager (independent routes, DNS, route monitor per tunnel)
- Per-tunnel health check and reconnection
- Full-tunnel conflict detection (reject two 0.0.0.0/0 configs)
- DNS union across all active tunnels
- No-handshake warning: orange dot in tunnel list, ◐ in tray menu
- Tray menu shows per-tunnel connection + handshake status
- Architecture & design documentation (docs/DESIGN.md)

### Fixed
- Disconnect one tunnel no longer breaks other active tunnels
- Conflict detection: macOS netstat abbreviated CIDRs now parsed correctly
- GUI not reflecting connection state when tunnel connected via system tray
- Bypass route race conditions (lock safety, error propagation)
- Tray icon padding: trimmed transparent pixels for tighter menu bar fit
- Tunnel list unnecessary re-renders on every status tick
- README streamlined: removed defensive tone, screenshots moved to top

### Changed
- Pin Interface toggle added (Settings > Advanced) for dual-network stability
- Bypass routes pinned to upstream interface with -ifscope when enabled

## [0.1.6] - 2026-04-08

### Added
- Settings redesign: split layout with sidebar (General / Advanced / About)
- About tab: app icon, version, GitHub/Issues/License links, update status
- Update popup: modal with release notes ("What's New") and "Skip This Version"
- Helper auto-upgrade: detects version mismatch and reinstalls on app update
- Helper install retry dialog with Quit/Retry options on cancel
- OpenURL Wails binding (restricted to github.com)
- Tests for IsBrewInstall and OpenURL validation (7 new tests)

### Fixed
- Brew install detection: check Caskroom receipt instead of binary path
- Non-brew update: opens GitHub Releases page instead of broken auto-download
- Brew update: runs `brew update` before `brew upgrade` for third-party taps
- Helper Ping response: separate AppVersion field (fixes IPC protocol validation)
- Update popup double-click guard
- localStorage exception handling for skip version
- Detailed admin prompt explaining why password is needed

### Changed
- README/About description: "native macOS" → "cross-platform"

## [0.1.5] - 2026-04-07

### Added
- Health Check toggle in Settings (default: off, recommended with PersistentKeepalive)

### Changed
- Health Check default changed from on to off (consistent with other WG clients)
- README rewritten: removed aggressive tone, verified claims, acknowledged official app works for many users

## [0.1.4] - 2026-04-07

### Security
- Remove script execution (PreUp/PostUp/PreDown/PostDown) — eliminates local privilege escalation via ApproveScripts RPC
- Fix Windows IPC ACL: allow non-admin GUI to connect to helper pipe
- Harden update integrity: asset size validation + Content-Length check

### Fixed
- Kill switch pf rules: use anchor-only approach instead of modifying main ruleset (fixes Tahoe compatibility)
- Kill switch + DNS protection now toggleable while VPN is connected
- Kill switch reconnect deadlock: suspend/resume firewall rules during reconnect
- Log viewer scroll not working
- Tunnel list scroll overflow

### Added
- Handshake-based health check: detects dead tunnels and triggers reconnect after 180s
- Instant sleep/wake detection via NSWorkspace notification (polling fallback kept)
- Typed tunnel error enums (ErrAlreadyConnected, ErrNetwork, etc.)
- DNS post-write verification
- Crash recovery journal with pre-modification DNS snapshot
- Comprehensive unit tests (102 tests, race-clean)
- CHANGELOG.md
- Info-level logs for kill switch and DNS protection events

## [0.1.3] - 2026-04-07

### Fixed
- "Show Window" not working after closing the window (RegisterHook instead of OnWindowEvent)
- Dock icon hide/show when window is closed/reopened
- App icon showing Wails default (white W) instead of WireGuide red icon
- About/Settings dialog showing wrong version — now fetched dynamically from Go

### Added
- GitHub issue templates (bug report, feature request)
- CONTRIBUTING.md and PR template

## [0.1.2] - 2026-04-07

### Fixed
- Dock icon not hiding when window is closed
- Tunnel list not updating after rename

## [0.1.1] - 2026-04-06

### Fixed
- Daemon socket directory permissions (0700 → 0755)
- LaunchDaemon install flow rewrite (app first-launch, not cask postflight)

### Added
- Version display in Settings

## [0.1.0] - 2026-04-05

### Added
- Initial release
- WireGuard tunnel management (import, create, edit, export .conf files)
- Config editor with CodeMirror 6 syntax highlighting and autocompletion
- System tray with connection status badge
- Kill switch via macOS pf
- DNS protection (force DNS through VPN tunnel only)
- Auto-reconnect with exponential backoff
- Sleep/wake recovery
- Route monitor for gateway changes
- Conflict detection (Tailscale, other WG interfaces)
- Network diagnostics (ping, DNS leak test, route table)
- Auto-update (GitHub Releases + Homebrew)
- Real-time RX/TX speed graph
- i18n (English, Korean, Japanese)
- Dark / Light / System theme

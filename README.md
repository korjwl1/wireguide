<p align="center">
  <img src="docs/appicon.png" width="128" alt="WireGuide" />
</p>

<h1 align="center">WireGuide</h1>

<p align="center">
  <b>A WireGuard VPN client for people who don't want to think about WireGuard.</b>
</p>

<p align="center">
  <a href="https://github.com/korjwl1/wireguide/releases/latest"><img src="https://img.shields.io/github/v/release/korjwl1/wireguide?style=flat-square" alt="Release" /></a>
  <a href="https://github.com/korjwl1/wireguide/stargazers"><img src="https://img.shields.io/github/stars/korjwl1/wireguide?style=flat-square" alt="Stars" /></a>
  <a href="#install"><img src="https://img.shields.io/badge/homebrew-tap-blue?style=flat-square" alt="Homebrew" /></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey?style=flat-square" alt="Platform" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/korjwl1/wireguide?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="README.ko.md">한국어</a>
</p>

---

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/06-connected.png" width="400" /><br><sub>VPN Connected</sub></td>
    <td align="center"><img src="docs/screenshots/02-editor.png" width="400" /><br><sub>Config Editor</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/03-autocomplete.png" width="400" /><br><sub>Autocomplete</sub></td>
    <td align="center"><img src="docs/screenshots/05-settings.png" width="400" /><br><sub>Settings</sub></td>
  </tr>
</table>

---

## Why WireGuide

Most WireGuard clients are built for the person who set up the server. WireGuide is built for the rest of the team.

Hand a `.conf` file to a non-technical coworker. They should be online in three steps:

1. Drag the file into WireGuide
2. Click **On**
3. (There is no step 3.)

That's the whole product from the user's side. Everything else is plumbing that quietly keeps the tunnel up, so the IT person doesn't have to keep fielding *"the VPN is broken again"* messages.

---

## Design

**Small surface, careful insides.**

The UI deliberately exposes a tiny number of things to click. Features that ship in WireGuide have to satisfy two rules:

1. They must not break the system when something goes wrong.
2. The everyday user must not need to know they exist.

That means most of WireGuide runs silently in the background.

### What the user sees

- Drag-and-drop `.conf` import (also QR and ZIP)
- In **Settings → General**, choose a **watch folder** to sync profiles across computers. WireGuide processes the first 256 regular `.conf` files in name order. It skips sync conflict copies. Tunnel names are ASCII, so files whose names differ only in other characters are numbered (`tunnel`, `tunnel-1`). A file with the same name as a manual profile takes over only if the settings match.
  - Changes wait until the tunnel is disconnected and no longer waiting to reconnect. Deleting a source file keeps the tunnel. Deleting the tunnel in WireGuide stops that version of the file from bringing it back. A new edit to the file can import it again.
  - Files changed on this computer are picked up right away. Edits made on another computer to an SMB or NFS share may only be found at the next check: at startup, on wake or after a network change.
- A list of tunnels, each with one big toggle (sortable, resizable, optional compact mode)
- Expand **What will change when you connect** on a disconnected tunnel to check its DNS settings, IPv4 and IPv6 ranges and potential overlaps with your local network.
- A tray icon that shows whether you're connected
- Per-tunnel **Automation** — connect or disconnect a tunnel automatically based on which network you're on (by Wi-Fi SSID, subnet, or the router's MAC address, with "is" / "is not" matching; rules are ordered by priority and drag-reorderable). On macOS 14+, Wi-Fi (SSID) rules need Location Services permission for WireGuide; without it the Wi-Fi name is unknown and "is not" SSID rules hold (see [below](#command-line))
- A **command-line interface** (`wireguide ctl …`) for scripting — see below

### What runs silently underneath

- **Sleep/wake recovery** — the tunnel comes back after the lid closes
- **Route monitor** — keeps working when you move between Wi-Fi and Ethernet
- **Kill switch** (opt-in, Settings) — uses the OS-native firewall (`pf` on macOS, WFP on Windows, `nftables` on Linux). The current reconnect path temporarily suspends firewall protection while rebuilding the tunnel; ordinary traffic can leave through the physical network during that interval. See [the reconnect policy](docs/DESIGN.md#firewall-suspension-during-reconnect).
- **Health check + auto-reconnect** (opt-in, Settings or per tunnel) — reconnects when no new handshake arrives for 180 seconds. A tunnel that has never completed a handshake gets 180 seconds from its first outgoing traffic. Each tunnel can also enable a ping check that reconnects when IP addresses inside the tunnel stop answering
- **Refresh peer addresses (DDNS)** (opt-in, tunnel details) — for peers with a hostname endpoint. While connected, WireGuide looks the name up about once a minute and, once two lookups agree on a new IP, updates that peer in place; the saved profile does not change. If the peer and DNS are lost together, for example because DNS runs through that tunnel, it reconnects the tunnel to look the address up again, even with health checks off globally. With the kill switch or DNS protection on, or health checks off for that tunnel, reconnect it yourself. On macOS, and on Linux with the default engine, a change between IPv4 and IPv6 waits for the next connect
- **DNS protection** (opt-in, Settings) — DNS queries are pinned to the tunnel. Applied automatically for full-tunnel connections on Windows
- **Conflict detection** — warns when another VPN (Tailscale, another WG interface) would step on routes, or when an active WireGuide tunnel already uses the same interface Address. The GUI offers to disconnect it first, the editor shows a note, and `wireguide ctl connect` prints a warning and proceeds
- **Log flood control** — repeated wireguard-go error lines are written once per 60 seconds, with a `suppressed_repeats` count of the lines held back
- **Kernel-mode option (Windows, Linux)** — switch the data plane to the official WireGuardNT driver on Windows or the in-kernel WireGuard module on Linux in Settings

### For the person who set up the server

- Config editor with WireGuard syntax highlighting and autocomplete (CodeMirror 6)
- DNS leak test and route table view. Split-DNS tunnels get a per-domain resolver check (registered / not registered / other resolver / mDNS), and **Try a name** shows which resolver answers a given name
- Real-time RX/TX dashboard
- Multi-tunnel — keep dev / staging / prod connected at once
- Per-tunnel notes and connection history

### Not included on purpose

- No account, no telemetry, no "Pro" tier
- No protocols other than WireGuard
- No bundled extras you didn't ask for

---

## Stability over features

WireGuide ships fewer knobs than most desktop VPN clients on purpose. The trade is that the few it does ship are meant to be boring and reliable.

- **Privilege separation.** A single binary runs in two modes. The GUI runs unprivileged. A small helper runs as root / Administrator. They talk over a local Unix socket (macOS/Linux) or named pipe (Windows). Nothing is exposed over HTTP or the network. Closing the window keeps WireGuide running in the tray; Quit disconnects every tunnel and stops the helper.
- **macOS helper activation.** After installation, launchd starts the helper on socket contact. Administrator authorization is reserved for installation, upgrades or repair. A CLI probe cannot activate automation.
- **OS-native firewall.** The kill switch uses `pf` (macOS), WFP (Windows), or `nftables` (Linux). The [reconnect policy](docs/DESIGN.md#firewall-suspension-during-reconnect) describes when protection is suspended.
- **WireGuard engine.** Uses [wireguard-go](https://git.zx2c4.com/wireguard-go) by default (with Wintun on Windows); Windows can switch to the official WireGuardNT kernel driver, and Linux can switch to the in-kernel WireGuard module, in Settings. Standard WireGuard configurations.
- **Recorded verification.** Pull requests run a Windows/macOS/Linux test matrix. Runtime checks record the actual hardware and scenarios exercised; see [tested coverage](#tested-coverage) and the [0.6.0 verification report](docs/analysis/macos-native-verification-20261015.md#full-application-verification--2026-10-21).

If something breaks, logs are plain text — not behind a paywall. Open an issue and attach them:

- **All platforms:** the in-app **Logs** tab shows the live log; **Copy** puts it on the clipboard.
- **macOS:** the helper writes `/var/log/wireguide-helper.log` (rotated) and `/var/log/wireguide-helper.stderr.log` (panics and runtime output). Both are readable only by root (mode 0640): `sudo tail -n 200 /var/log/wireguide-helper.log /var/log/wireguide-helper.stderr.log`.
- **Windows:** the helper writes a log file only when `WIREGUIDE_HELPER_STDERR=1` is set: `%ProgramData%\wireguide\helper-stderr.log` (rotated) and `helper-stderr.panic.log` beside it.
- **Linux:** there is no helper log file; use the Logs tab.

---

## Install

Release builds run on **macOS 12+ (Apple Silicon only)**, **Windows 11 (amd64/arm64)**, and **Linux (DEB/RPM, amd64/arm64)**. For the hardware and versions actually tested, see [tested coverage](#tested-coverage) below.

### macOS (Homebrew) — recommended

```bash
brew tap korjwl1/tap
brew install --cask wireguide
```

### macOS (Manual)

Download from [Releases](https://github.com/korjwl1/wireguide/releases), unzip, move to `/Applications`.

> If macOS shows "app is damaged", run: `xattr -cr /Applications/WireGuide.app`

### Windows (Installer)

Download the latest `WireGuide-windows-amd64.exe` (or `-arm64.exe`) installer from
[Releases](https://github.com/korjwl1/wireguide/releases) and run it. The NSIS
installer creates the app shortcut and uninstall entry. The app starts its
privileged helper on demand with administrator authorization.

> Windows SmartScreen may warn that the publisher is unknown — the binary is
> currently unsigned. Click "More info" → "Run anyway".

### Linux (DEB / RPM)

Download the package for your distribution from
[Releases](https://github.com/korjwl1/wireguide/releases) and install it.

Debian 13+ / Ubuntu 24.04+ — `WireGuide-linux-amd64.deb` (or `-arm64.deb`):

```bash
sudo apt install ./WireGuide-linux-amd64.deb
```

Fedora / compatible RPM distributions — `WireGuide-linux-amd64.rpm` (or `-arm64.rpm`):

```bash
sudo dnf install ./WireGuide-linux-amd64.rpm
```

RPM installations require GTK 4 and WebKitGTK 6.0.
On RHEL-family systems, availability depends on the release and enabled repositories.
Use the package manager to update; the app opens the Releases page for Linux updates.

The package registers the app menu entry and tray integration; the privileged
helper is started on demand through PolicyKit (no always-on service).

### Updating

Use the update notice or **Settings → About → Check for updates**. Homebrew
installations update through Homebrew. Direct-download macOS apps and
installer-managed Windows apps download the release, verify its signed
checksums and artifact version, then install and relaunch. Unsupported
installation layouts and Linux use the releases-page fallback.

If a profile edit asks for an updated helper, quit WireGuide completely and
reopen the updated app. Your saved profile stays unchanged until the helper
can confirm that it is safe to apply the edit.

A terminal `brew upgrade` does not restart an already-running app; quit and
reopen WireGuide afterward. Installation or helper upgrades can require
administrator approval. On macOS, if its background service is disabled,
allow WireGuide in **System Settings → General → Login Items & Extensions**
and choose Retry; reinstalling does not override that choice.

### Build from Source

Requires Go 1.26.x (Go 1.27 drops macOS 12; `brew install go` installs the latest Go, so install a 1.26 release instead) and the Node.js version in `.nvmrc`. Linux builds also need the GTK 4 and WebKitGTK 6.0 development packages. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full setup.

```bash
go install github.com/go-task/task/v3/cmd/task@v3.55.0
go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0

task build
./bin/wireguide
```

### macOS removal and helper cleanup

Deleting `WireGuide.app` alone leaves the privileged launchd helper installed.
The app does not automatically delete its recovery executable when its bundle
is temporarily missing. There is no in-app helper uninstaller.

Before removing the app, disconnect all tunnels and run `wireguide ctl stop`.
Complete shutdown before deleting the helper so its DNS/firewall cleanup can
finish. If the app was already removed while connected, reinstall the same
version temporarily and finish this shutdown first.

For Homebrew installations, `brew uninstall --zap wireguide` also removes the
helper registration and executable. **Back up your profiles and settings
first: `--zap` removes user application data.** For manual installations,
after successful shutdown, remove only the helper's registration and files:

```sh
sudo launchctl bootout system/com.wireguide.helper
sudo rm -f /Library/LaunchDaemons/com.wireguide.helper.plist /Library/PrivilegedHelperTools/com.wireguide.helper
sudo rm -f /var/run/com.wireguide.helper.sock /var/run/wireguide/wireguide.sock
```

Continue with file removal only after the job stopped (or launchctl confirmed
it was already absent). Keep recovery journals if cleanup failed; deleting
those files does not restore DNS or firewall state.

### Tested coverage

Manual QA runs on real hardware, but the hardware doesn't cover every
combination. What has actually been exercised:

| Platform | Tested on | Ethernet | Wi-Fi |
|----------|-----------|:--------:|:-----:|
| macOS | macOS 26.4 (Tahoe), Apple Silicon | ✅ | ✅ |
| Windows | Windows 11 (amd64), desktop PC | ✅ | ⚠️ not properly tested |
| Linux | Raspberry Pi OS Lite (arm64) | ⚠️ not tested | ✅ |

The table includes historical hardware coverage. For 0.6.0, Windows 11 runtime
checks and macOS 26.4.1 arm64 Wi-Fi/sleep/wake checks were performed; Linux
coverage comes from CI tests, an isolated nftables kernel check and native
build/DEB packaging. The macOS sleep tests use short software-triggered cycles,
not overnight standby or physical lid closure. The detailed
[execution report](docs/analysis/macos-native-verification-20261015.md#completed-sleepwake-results)
keeps those distinctions and the remaining hardware limits explicit.

The untested cells matter most for Wi-Fi-dependent features — SSID-based
Automation rules and Wi-Fi↔Ethernet handover on Windows, and wired
gateway/subnet detection on Linux. **If you hit an error in one of those
gaps, please [open an issue](https://github.com/korjwl1/wireguide/issues/new/choose)**
— reports from hardware we don't have are the only way those cells get fixed.

---

## DNS

`DNS =` in `[Interface]` takes IP servers, search domains and split-DNS domains:

```ini
DNS = 10.0.0.1                          # all queries go to the tunnel (default)
DNS = 10.0.0.1, corp.example            # plus a search domain
DNS = 192.168.1.1, ~corp.lan, ~1.168.192.in-addr.arpa
```

- **No `~` token**: global mode. The tunnel's servers replace system DNS while connected and it is restored on disconnect.
- **Any `~name` token**: split mode. The servers are added as a supplemental resolver for the `~` domains only. System DNS (and your own search domains) are never touched, and DNS protection is never applied to the tunnel. Plain hostnames in the list become match and search domains, so bare names expand. At least one server IP is required, and the server must be reachable through `AllowedIPs`.
- Reverse zones (`~1.168.192.in-addr.arpa`) are not derived automatically; add them yourself.
- Split DNS uses macOS supplemental resolvers or Linux systemd-resolved (`resolvectl`). An explicit split-DNS config fails to connect when that backend is unavailable, including on Windows; requested DNS handling is never silently skipped.

On macOS a resolver for a matched domain does **not** fall back to your local DNS when it answers NXDOMAIN, so a name that only exists locally under a `~` domain will fail. `dig`, `nslookup` and `host` read `/etc/resolv.conf` and bypass supplemental resolvers; test with `dscacheutil -q host -a name <host>` (or `ping`/`curl`). Match domains ending in `.local` may be answered by mDNS instead of the tunnel.

---

## Command line

WireGuide ships a small CLI, `wireguide ctl`, for scripting and automation. Like
`tailscale`/`tailscaled`, it talks to the already-running (already-elevated)
helper over the local socket — so unlike `wg-quick` it needs no per-command
`sudo`, works the same on macOS/Windows/Linux, and shares the GUI's tunnel store.

`wireguide` is on your `PATH` after a Homebrew install, the Windows installer, or
the DEB/RPM package. For a manual macOS install, call the binary inside the app
bundle: `/Applications/WireGuide.app/Contents/MacOS/wireguide ctl …`.

```
wireguide ctl start                     # launch WireGuide (app + helper) and wait
wireguide ctl stop                      # quit WireGuide (app + helper)

wireguide ctl status [--json]           # connection status (dns=global|split(...)|search|none = intended DNS mode)
wireguide ctl list [--json]             # list tunnels (● = connected)
wireguide ctl connect <name>            # connect a tunnel
wireguide ctl disconnect [name]         # disconnect one (or all)
wireguide ctl import <file> [name]      # import a .conf
wireguide ctl rename <old> <new>
wireguide ctl delete <name>

# Automation — per-tunnel connect/disconnect rules (top rule wins on conflict):
wireguide ctl automation                # what the engine decides right now
wireguide ctl automation rules <name>   # list a tunnel's rules
wireguide ctl automation add <name> <connect|disconnect> <cond>
    #   cond = ssid:<wifi>  subnet:<CIDR>  mac:<gateway-MAC>  else
    #   negated: not-ssid:<wifi>  not-subnet:<CIDR>  not-mac:<MAC>
wireguide ctl automation rm <name> <n>

# Settings & diagnostics:
wireguide ctl set killswitch <on|off>       # block non-VPN traffic if the tunnel drops
wireguide ctl set dns-protection <on|off>   # pin DNS to the tunnel
wireguide ctl set healthcheck <on|off>
wireguide ctl set pin-interface <on|off>
wireguide ctl set loglevel <debug|info|warn|error>
wireguide ctl dnsleak                        # DNS leak check (split DNS: per-domain resolver check)
wireguide ctl routes                         # OS routing table

# Teach coding agents (Claude Code, Codex, ...) how to drive the CLI:
wireguide ctl install-skills [--target claude,codex,opencode,hermes]

# e.g. turn the work VPN off on the office network, on everywhere else:
wireguide ctl automation add work disconnect mac:b0:38:6c:54:8b:ab
wireguide ctl automation add work connect else

# e.g. a tunnel for a remote site: off at home, on anywhere else:
wireguide ctl automation add remote disconnect ssid:HomeWiFi
wireguide ctl automation add remote connect not-ssid:HomeWiFi
```

**"is not" rules.** A negated rule matches only when the value is known and
different. While it is unknown the tunnel is left alone and later rules are
*not* tried: a blank Wi-Fi name during a roam, a network that changed less
than ~15 seconds ago, or no default route. On macOS 14+ the Wi-Fi name is also
unknown until WireGuide has Location Services permission, so "is not" SSID
rules hold until you allow it in **System Settings → Privacy & Security →
Location Services**. A blank Wi-Fi name on an Ethernet
or USB-tethered connection counts as "no Wi-Fi" and matches. Positive rules
are unchanged (no delay; unknown input just doesn't match). If you connect or
disconnect a tunnel by hand, automation leaves that tunnel alone until the
network settles on a different identity (SSID, interface, gateway and subnets).
Manual On still permits sleep/wake transport repair; manual Off prevents restoration.
Rule lists containing negation are stored separately so older versions cannot
interpret them as positive rules; those lists are inactive after a downgrade.
Automatic connects skip LAN-overlapping routes; explicit manual connects retain
the configured routes.

Connect/disconnect/status need the app (or its helper) running — start it with
`wireguide ctl start` (or by opening the app); nothing else starts a VPN stack
behind your back. list, import, rename, delete and automation edits work
directly against the local files.

---

## Architecture

```mermaid
graph LR
    subgraph GUI["GUI Process (unprivileged)"]
        A1[Wails + Svelte]
        A2[Config editor]
        A3[System tray]
        A4[Diagnostics]
    end

    subgraph Helper["Helper Process (root)"]
        B1[wireguard-go + wgctrl]
        B2[TUN / routing / DNS]
        B3[Kill switch / firewall]
        B4[Reconnect monitor]
        B5[Route monitor]
    end

    GUI <-->|"JSON-RPC over UDS"| Helper
```

- **Single binary** — `wireguide` runs as GUI or helper (`--helper` flag)
- **Privilege separation** — GUI is unprivileged; helper runs as root
- **IPC** — JSON-RPC over Unix socket (macOS/Linux) or named pipe (Windows)

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Go 1.26.12+ |
| GUI | [Wails v3](https://wails.io) |
| Frontend | Svelte + Vite |
| WireGuard | [wireguard-go](https://git.zx2c4.com/wireguard-go) + [wgctrl-go](https://github.com/WireGuard/wgctrl-go) |
| Editor | [CodeMirror 6](https://codemirror.net/) |
| Firewall | macOS `pf` / Linux `nftables` / Windows WFP (Filtering Platform) |
| i18n | English, Korean, Japanese, Simplified Chinese, Spanish |

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines.

Found a bug? [Open an issue](https://github.com/korjwl1/wireguide/issues/new/choose).

---

### Automation rules when downgrading

An older version cannot execute the separate negated-rule lists, but it can
drop their unknown fields when it rewrites `config.json`. Current versions save
an inert `config.json.automation-v2-backup` beside that file before saving
negated rules. This backup survives an older version's rewrite and unrelated
settings saves after re-upgrading. It is never automatically executed.
Saving new rules after re-upgrading preserves an older, different backup as
`config.json.automation-v2-backup.recovery-<sha256>` before replacing the current
backup. Settings shows recovery copies and backup errors. An unrelated setting
change can still be saved if the backup is unavailable; changing extended rules
requires a successful backup transition.

Before downgrading, also copy `config.json` yourself. To recover after an older
version erased negated rules, quit the app, inspect the backup, and explicitly
restore its automation object into `config.json` before reopening the current
version. Do not use an older binary to edit negated rules.

## Code signing

Once the SignPath Foundation OSS approval completes, Windows installers will be
code-signed via SignPath. The signing policy is documented in
[SIGNING-POLICY.md](SIGNING-POLICY.md).

> Free code signing provided by [SignPath.io](https://signpath.io),
> certificate by [SignPath Foundation](https://signpath.org).

Until then, releases ship unsigned and SmartScreen shows the "unknown
publisher" warning on first run.

---

## Sponsor

<a href="https://github.com/sponsors/korjwl1">
  <img src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-pink?style=for-the-badge&logo=github" alt="Sponsor" />
</a>

If WireGuide is useful to you, consider sponsoring to support development.

---

## License

[MIT](LICENSE)

---

## Contributors

Thank you to the people who have contributed code and improvements across releases.
Some contributions were adapted and integrated into larger changes rather than merged as standalone PRs.

| Contributor | Contributions |
|-------------|---------------|
| [@ajshovon](https://github.com/ajshovon) | Linux RPM packaging for amd64/arm64, package CI and documentation, and selecting the host's package format for updates ([#47](https://github.com/korjwl1/wireguide/pull/47)). |
| [@axelrindle](https://github.com/axelrindle) | Machine-readable `--json` output for `wireguide ctl status` and `list` ([#33](https://github.com/korjwl1/wireguide/pull/33)). |
| [@bitworks-io](https://github.com/bitworks-io) | DNS protection and split DNS, negated automation conditions and helper socket activation ([integration #54](https://github.com/korjwl1/wireguide/pull/54)); connection history, sleep-aware health checks, DNS editor help and mode display, automation status, notifications and helper logging ([v0.7.0 integration](https://github.com/korjwl1/wireguide/commit/b49faaa)); shared-Address warnings, per-domain DNS diagnostics, precise macOS Location Services reporting and warning rate limiting ([#79](https://github.com/korjwl1/wireguide/pull/79), [#80](https://github.com/korjwl1/wireguide/pull/80), [#81](https://github.com/korjwl1/wireguide/pull/81), [#82](https://github.com/korjwl1/wireguide/pull/82)). |
| [@PedroFlores199](https://github.com/PedroFlores199) | Spanish UI translation ([#77](https://github.com/korjwl1/wireguide/pull/77)). |
| [@yunsmall](https://github.com/yunsmall) | Simplified Chinese UI and Windows native translations ([#58](https://github.com/korjwl1/wireguide/pull/58)); the optional Windows WireGuardNT backend and engine settings ([#59](https://github.com/korjwl1/wireguide/pull/59)); the optional Linux kernel WireGuard backend ([#62](https://github.com/korjwl1/wireguide/pull/62), [v0.7.0 integration](https://github.com/korjwl1/wireguide/commit/b49faaa)). |

Thanks also to everyone who reports bugs, tests releases, reviews changes and shares suggestions in the [issue tracker](https://github.com/korjwl1/wireguide/issues).

# Contributing to WireGuide

Thanks for your interest in contributing!

## Development Setup

### Prerequisites

- Go 1.26.12+
- Node.js 26.15.0+ (`nvm use` selects the version pinned in `.nvmrc`)
- [Task](https://taskfile.dev/) (`go install github.com/go-task/task/v3/cmd/task@v3.55.0`)
- [Wails v3](https://v3.wails.io/) (`go install github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0`)
- macOS 12+ (Apple Silicon), Windows 11, or Linux — all three are supported build/dev hosts

Linux desktop builds use GTK4 and WebKitGTK 6.0. On Ubuntu 24.04+ install
`libgtk-4-dev libwebkitgtk-6.0-dev`; the tray uses the session D-Bus
StatusNotifierItem interface. Go stays on the supported 1.26 patch line to
preserve macOS 12 support (Go 1.27 requires macOS 13).

### Build & Run

```bash
# Install frontend dependencies
cd frontend && npm ci && cd ..

# Development mode (hot reload)
task dev

# Production-tagged build. Without SIGN_PUBKEY it logs
# "PRODUCTION BUILD WITHOUT SIGNING KEY" and refuses auto-updates;
# use `task dev` for day-to-day work.
task build
```

`main.go` embeds `frontend/dist`, so run `npm run build` in `frontend/` before
`go vet ./...`, `go build` or `go test` on the root package. To vet the Linux
code from macOS without cgo, add `-tags purego`:
`GOOS=linux go vet -tags purego ./...`.

When an exported Go service method or type used by the frontend changes,
regenerate the bindings with the pinned Wails version; other `wails3` versions
produce different output and CI rejects the drift:

```bash
go run github.com/wailsapp/wails/v3/cmd/wails3@v3.1.0 generate bindings -clean=true
```

`task dev` and `task build` also regenerate the bindings, using whatever
`wails3` is on your `PATH`, so that binary must be v3.1.0 (`wails3 version`).

### Project Structure

- `internal/helper/` — Privileged daemon (runs as root), Automation evaluation
- `internal/automation/` — Automation rule model, evaluation and settle window
- `internal/domain/` — Shared configuration/status types; no GUI or OS implementation dependencies
- `internal/tunnel/` — WireGuard engine and connection phases
- `internal/gui/` — Wails app, tray, event bridge
- `internal/app/` — GUI-side services bound to the frontend
- `internal/network/` — Platform-specific network config
- `internal/firewall/` — Kill switch (macOS `pf` / Linux `nftables` / Windows WFP)
- `internal/wifi/` — Wi-Fi SSID, gateway and route detection; macOS Location Services state
- `internal/config/` — WireGuard `.conf` parser, validator and editor lint
- `internal/diag/` — Route/Address conflict checks, DNS leak test, name resolution, ping
- `internal/ipc/` — JSON-RPC 2.0 transport (Unix socket / named pipe)
- `internal/cli/` — `wireguide ctl` command-line interface
- `internal/update/` — Update checker and Ed25519 release verification
- `internal/storage/` — User settings, tunnel configs/metadata, connection history
- `internal/atomicfile/` — Shared file snapshot replacement; callers own directories and locks
- `internal/reconnect/`, `internal/healthcheck/` — Reconnect coordination and bounded tunnel probes
- `internal/guiinstance/` — Single GUI instance and activation transport
- `internal/elevate/`, `internal/launchd/` — Helper installation, elevation and launchd socket activation
- `internal/logrotate/`, `internal/logfmt/` — Helper log files and log-line formatting
- `internal/wireguardnt/` — Windows WireGuardNT kernel backend
- `internal/autostart/`, `internal/sysexec/`, `internal/version/` — Launch at login, platform process spawning, build identity
- `tools/updatesign/` — Release signing key and `SHA256SUMS` signature tool
- `tools/update-cask.sh` — Points the Homebrew cask at a published release
- `frontend/` — Svelte UI

### Package boundaries

`gui` assembles the Wails application; `app` is its frontend-facing adapter.
`cli` and `app` request privileged work over `ipc`. `helper` coordinates
`tunnel`, `network`, `firewall` and automation. It also reads the owning user's
storage for automation and crash recovery, under the lifecycle locks.
`tunnel` is a runtime engine, not the domain model; shared data belongs in
`domain`. Neither `domain` nor the OS adapters should import `gui` or `app`.

Keep cohesive responsibilities in one package and split files when their reasons
to change differ. For example, helper lifetime/reconnect/firewall suspension,
macOS routes/DNS/recovery, CLI command families and update download/signature
verification have separate files. Platform files retain their `_darwin.go`,
`_linux.go` or `_windows.go` suffix and build constraints. Avoid a new package or
interface just to wrap an existing function; introduce a narrow interface at a
consumer when it actually separates a dependency or enables a meaningful test.
See the Go team's [module layout guide](https://go.dev/doc/modules/layout) and
[code review comments](https://go.dev/wiki/CodeReviewComments).

Svelte components keep their scoped styles together. Shared import conversion
and event subscription ownership live in `frontend/src/lib`; persistent shared
state lives in `frontend/src/stores`. Register listeners before awaiting startup
RPCs and release listeners, timers and observers on component teardown.

### Translations

UI strings live in `frontend/src/i18n/{en,ko,ja,zh,es}.json`. Add every new key
to all five files with the same `{placeholders}`; `npm test`
(`locales.test.js`) fails otherwise. A key missing at runtime falls back to
English.

### Opt-in tests

Live and privileged tests are skipped unless an environment variable opts in:

- `WIREGUIDE_TEST_MACOS_READONLY=1` — read-only macOS checks against the live
  system (`scutil --dns` parsing, DNS checkpoint ordering)
- `WIREGUIDE_TEST_MACOS_LIVE=1` — native macOS integration; needs root
- `WIREGUIDE_TEST_NFT=1` — Linux nftables kill switch; run it inside a separate
  network namespace (`sudo unshare --net`), as CI does
- `WIREGUIDE_TEST_DDNS_NETNS=1` — run `TestDDNSInLinuxNetns` in
  `internal/helper` inside an empty network namespace in a disposable Linux
  VM. It needs `ip`, `wg`, `nft`, a kernel WireGuard driver and `/dev/net/tun`.
  It changes local routes and firewall rules and sends packets through both
  backends before and after an address change.
- `WIREGUIDE_TEST_DDNS_RECOVERY=moved` (or `protected`, `idle`, each also with
  `-kernel`) — run `TestDDNSRecoveryInLinuxNetns` in the same setup; a scenario
  takes up to five minutes.
- `WIREGUIDE_TEST_APP_ICON=1` — native connection icon and webview checks
- `WIREGUIDE_TEST_TRAY=1`, `WIREGUIDE_TEST_LAUNCHD=1`, `WIREGUIDE_TEST_BTM=1` —
  macOS tray, per-user launchd socket activation and ServiceManagement probes,
  in a logged-in session
- `WIREGUIDE_TEST_ICMP=1` — real ICMP socket for the health check
- `WIREGUIDE_TEST_WINDOWS_CONFIG=<file.conf>` — live Windows tunnel, elevated

Grep for `WIREGUIDE_TEST_` to see the exact preconditions of each test.

## Pull Requests

1. Fork the repo and create a branch from `main`
2. Make your changes
3. In `frontend/` run `npm ci`, `npm audit --audit-level=high`, `npm test` and
   `npm run build`. Then run `gofmt -l .` (must print nothing), `go vet ./...`,
   `go test -race ./...` (Windows CI runs without `-race`) and
   `go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...`. If a bound Go API
   changed, regenerate the bindings as above and commit them
4. Open a PR with a clear description of what and why

Keep PRs focused — one fix or feature per PR.

## Issues

Found a bug? Have a feature idea? Open an issue using the templates provided.

## Code Style

- Follow existing patterns in the codebase
- `gofmt`, `go vet` and `go build` must pass with no errors
- Frontend: follow existing Svelte conventions
- Keep comments about contracts, lock ownership and platform constraints; remove obsolete implementation histories
- Bound external input before allocating it; use `atomicfile.WriteFile` for complete private file snapshots
- For security reviews, run `govulncheck ./...` with the project's actual Go toolchain on each platform (it only follows code built for the current `GOOS`) and `npm audit --audit-level=high`, which is what CI gates on

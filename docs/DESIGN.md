# WireGuide Architecture & Design

## Overview

WireGuide is a **two-process** WireGuard VPN client:

- **GUI process** (unprivileged) — Wails v3 + Svelte webview, system tray, config editor
- **Helper process** (root) — WireGuard data plane (wireguard-go TUN by default; optional kernel backend on Windows/Linux, see [Tunnel Backends](#tunnel-backends)), routing, DNS, firewall, reconnect, automation

They communicate over **JSON-RPC 2.0**. On macOS, launchd owns
`/var/run/com.wireguide.helper.sock` (0600, installing user as owner), and
starts the root helper on contact. `RunAtLoad=false` prevents boot execution;
`KeepAlive={AfterInitialDemand:true, SuccessfulExit:false}` restarts crashes
after demand. The helper adopts the listener without unlinking it, verifies
peer credentials, and gates automation until the first GUI control connection.
A transient CLI probe does not grant that control lease. Same-boot desired recovery is separate from new automation and may run
without a GUI. With no GUI or desired tunnels it exits after 15 seconds when activated (60 seconds for a direct
start); after GUI detachment the grace is 10 seconds. Same-boot crash recovery
retains existing desired tunnel intent. Clean quit cancels GUI probes before
shutting down the helper, so they cannot activate it again.

Installation, upgrades and repair can require administrator authorization;
a healthy installed job starts through its socket. Legacy socket migration
asks the old helper to shut down before replacing it. Temporary disappearance
of the app bundle never deletes the helper or its recovery state. Uninstall
requires a manual removal or Homebrew zap; no native app/CLI helper uninstaller
is provided. Removing only the app leaves a dormant launchd registration. See
[README removal instructions](../README.md#macos-removal-and-helper-cleanup).

```
┌──────────────────────────────┐     ┌──────────────────────────────┐
│   GUI (user)                 │     │   Helper (root)              │
│                              │     │                              │
│  Wails v3 + Svelte           │     │  wireguard-go / kernel WG    │
│  Config editor (CodeMirror)  │────▶│  TUN device (utunN)          │
│  System tray                 │◀────│  DNS (networksetup)          │
│  Diagnostics                 │     │  Routes (route cmd)          │
│  Settings                    │ UDS │  Kill switch (pf)            │
│  Update checker              │     │  Reconnect monitor           │
│                              │     │  Route monitor               │
└──────────────────────────────┘     └──────────────────────────────┘
```

The diagram shows macOS tools; Linux uses `ip`, nftables and
systemd-resolved (falling back to `resolvconf`/`resolv.conf`), and Windows
uses iphlpapi, `netsh` DNS and WFP. A third IPC client, the
`wireguide ctl` CLI, is described under [CLI](#cli-wireguide-ctl).

## Why Two Processes?

WireGuard requires root to create TUN devices and modify routing tables. Rather than running the entire GUI as root:

- **GUI stays unprivileged** — it cannot modify the network stack directly. The helper authenticates the configured local user, who is authorized to request VPN operations over IPC; this is not binary attestation or a sandbox against a compromised GUI
- **Helper does only privileged work** — smaller attack surface
- **Helper survives GUI restarts** — closing the window doesn't kill the VPN
- **LaunchDaemon KeepAlive (crash-only)** — helper auto-restarts on crash, but never runs at boot and exits on its own once no GUI and no tunnels remain

This mirrors the architecture of `wg-quick` (which also runs as root) but wraps it in a persistent daemon with IPC.

## Multi-Tunnel Architecture

WireGuide supports **multiple simultaneous WireGuard tunnels**. The `tunnel.Manager` maintains a `map[string]*tunnelEntry` keyed by tunnel name, where each entry holds its own independent state:

```go
type tunnelEntry struct {
    state       domain.State
    engine      *Engine
    cfg         *domain.WireGuardConfig
    connectedAt time.Time
    netMgr      network.NetworkManager  // per-tunnel network state
    // ... plus counter epoch, connect cancellation, watchdog and
    // socket-bind monitor handles
}
```

### Per-Tunnel NetworkManager

Each tunnel gets its **own `NetworkManager` instance** created via `netMgrFactory` during `Connect()`. This ensures one tunnel's route/DNS cleanup cannot affect another. The manager propagates global settings (like pin interface) to each tunnel's `NetworkManager`.

### DNS Union

When multiple tunnels are active, DNS servers are merged into a **union set**. On connect, the new tunnel's DNS is merged with all existing tunnels' DNS via `AllDNSServers()`. On disconnect, if other tunnels remain, their combined DNS is re-applied through one of the remaining tunnels' `NetworkManager` instances.

On macOS, each global-DNS adapter checkpoints the exact service DNS/search
snapshot before changing preferences. The manager shares one original baseline
across those journals: a later tunnel must not record an earlier tunnel's VPN
DNS as the user's original settings. Newly discovered services extend the
baseline; failed checkpoints prevent writes and remain pending for retry.

DNS protection derives per-resolver permits from the longest matching
AllowedIPs prefix across all connected tunnels. A resolver outside every
managed tunnel is permitted by address through normal system routing, so a
split tunnel with a public resolver is usable. Table=off does not imply a
managed route. Equal-prefix tunnel paths permit both interfaces; OS metrics
choose between them. The kill switch remains an independent outer restriction.

This adapts the per-resolver approach proposed in
[PR #50](https://github.com/korjwl1/wireguide/pull/50), while retaining the
existing helper, Windows address-based DNS permits and wg-quick routing model.
A resolver's route is checked against all connected tunnel configs. Both
the original PR source and this implementation retain /0-specific firewall
auto-enable semantics ([WireGuard's documented distinction](https://git.zx2c4.com/wireguard-windows/tree/docs/netquirk.md)).

A periodic helper reconciliation retries failed DNS and kill-switch changes
with bounded backoff and skips healthy, unchanged sets. Kill-switch intent is
separate from actual backend state: failed On/Off requests, connect rollback
and resume retain the requested setting. Each successful reconnect suspension
owns one level; only the last resume applies current rules. Explicit reapply
cannot bypass suspension. Failed suspension rolls back without an owner and
keeps the transport up for retry. Deferred resume also runs on reconnect panic;
the dead retry slot is removed. Shutdown prevents later rule installation. Linux deletion errors retain the active state and
propagate to the caller; startup removes stale kernel DNS tables even without
a tunnel crash journal. Linux kernel integration tests run in an isolated
container namespace with CAP_NET_ADMIN and WIREGUIDE_TEST_NFT=1.

On macOS, WireGuide holds its own PF enable reference (`pfctl -E`) and
releases only that token (`-X`). The atomically written recovery journal
includes the boot-session UUID; tokens from an earlier boot are never used.
Legacy enabled/disabled snapshots do not authorize globally disabling PF.
Failed flush/release operations retain state for retry. Existing main rules
with the required anchor are preserved, and DNS remains installed when the
kill switch is replaced or disabled. Token lifecycle and operation failures
are tested through a PF execution seam; live PF coexistence still requires
target-machine verification.

#### Coverage of the detailed #48 contributor report

The [bitworks-io comment](https://github.com/korjwl1/wireguide/issues/48#issuecomment-6102386212)
and [PR #50](https://github.com/korjwl1/wireguide/pull/50) were checked against
this branch again on 2026-10-13. Reading the report did not mean every item
had been implemented: the second audit found missing signal handling,
journal-independent PF startup cleanup, PF activation rollback, and immediate
firewall reconciliation on disconnect errors. These are now implemented.

| Report item | Implementation / verification |
|---|---|
| Helper-owned wanted DNS state; ignore legacy GUI server list | `dns_protection.go`; handler and multi-tunnel tests |
| Reconcile connect, disconnect, automation, watchdog, restore and resume | Serialized helper transitions plus periodic DNS retry; error returns now also rebuild rules immediately |
| Retry failures without removing a surviving tunnel's permits | DNS and kill-switch wanted/applied journals retry failures with backoff; failed permit removals remain tracked; interface reuse cancels obsolete removals |
| Per-resolver tunnel/physical permits; DNS-less/no protected tunnel | Longest prefix across connected configs; physical address permits; empty sets remove rules |
| PF ordered anchor updates and rollback | DNS sub-anchor prepared before main replacement; failed activation restores the committed main rules; rollback failure is returned |
| PF reference ownership and existing main rules | Same-boot `-E`/`-X` token; existing required wildcard preserved |
| Flush both PF anchors at every helper start | `RecoverSavedRules` sweeps owned anchors even without a journal; no global PF disable |
| Linux table replacement, `oifname`, stale-table cleanup and deletion errors | Implemented; replacement also verified against real nftables in an isolated kernel namespace |
| Bounded SIGTERM/SIGINT graceful cleanup | Registered before initialization; normal helper cleanup, three-second deadline even during an already-running cleanup; real macOS and isolated Linux subprocess signal tests |

The implementation retains the current separate kill-switch and DNS models
under serialized firewall operations, rather than importing PR #50's entire
unified reconciler. `/1` route pairs participate in resolver routing but do
not change `/0`-specific automatic firewall policy, preserving the documented
WireGuard distinction linked above.

The comment also links separate feature PRs. [#51](https://github.com/korjwl1/wireguide/pull/51)
(`~domain` split DNS), [#52](https://github.com/korjwl1/wireguide/pull/52)
(negated automation, settle/manual-override and LAN-overlap policy), and
[#53](https://github.com/korjwl1/wireguide/pull/53) (launchd socket activation)
are integrated on this branch with the compatibility corrections documented
in the review below. Split DNS keeps ordinary system resolvers available for
unmatched names and preserves per-domain ownership in diagnostics. Negated
rules wait for known, settled input; session manual overrides use the underlying
network identity as well as the SSID. Transport recovery continues for manual
On. Socket activation preserves the current shutdown, watchdog and crash
recovery paths; automatic orphan self-uninstall is excluded. Native macOS
resolver/PF coexistence, Linux systemd-resolved and Windows full/split
coexistence still require target-machine execution.

The [review of PRs #51, #52 and #53](analysis/pr-51-52-53-review.md) records
merge conflicts, product fit, behavioral counterexamples and an integration
sequence against the current branch.

### Full-Tunnel Conflict Detection

Only one full-tunnel (`0.0.0.0/0`) can be active at a time. `Connect()` rejects a new full-tunnel config if any existing connected tunnel is already routing all traffic, returning `ErrFullTunnelConflict`.

### Key Methods

| Method | Description |
|--------|-------------|
| `Connect(cfg)` | Creates per-tunnel `NetworkManager`, runs connect phases, adds to `tunnels` map |
| `DisconnectTunnel(name)` | Tears down a specific tunnel by name |
| `DisconnectAll()` | Tears down all active tunnels (used during shutdown) |
| `Disconnect()` | Legacy single-tunnel compat: disconnects the first active tunnel |
| `ActiveTunnels()` | Returns sorted names of all connected/connecting tunnels |
| `AllStatuses()` | Returns `ConnectionStatus` for every tunnel entry |
| `StatusFor(name)` | Returns status of a specific tunnel |
| `AllDNSServers()` | Returns union of DNS servers from all connected tunnels |
| `SetBackend(kind)` | Selects the data plane for later connects; live tunnels keep their engine |

## Tunnel Backends

`Settings.TunnelBackend` selects the data plane (`internal/tunnel/backend*.go`):

- `userspace` (default, all platforms) — wireguard-go on a platform TUN
  (utun on macOS, Wintun on Windows).
- `kernel` — Windows: the WireGuardNT driver through the official
  `wireguard.dll` API (`internal/wireguardnt`); Linux: the in-kernel
  WireGuard module, configured through rtnetlink/wgctrl. macOS has none.

Unknown or unsupported values fall back to userspace. `Network.SetTunnelBackend`
changes the selection under `connectMu`; the helper also rereads the saved
value before each connect. Connected tunnels keep their engine until they
are disconnected. Route, DNS and firewall code is backend-agnostic: the
`Engine` hides the kernel backend behind a small interface.

A Linux kernel link outlives the helper. It is created with a random
requested ifindex under `NLM_F_CREATE|NLM_F_EXCL`, and that index is written
to `{dataDir}/kernel-link-intents/<name>.json` before the create request is
sent (`kernel_link.go`). Crash recovery deletes a recorded link only when its
index, name, kind and ownership alias still match, so a foreign device with the same name is
never removed.

## Connection Lifecycle

### Connect (Multi-Tunnel)

```
GUI                          Helper                      OS
 │                            │                           │
 │── Connect(config) ────────▶│                           │
 │                            │── claim connecting slot   │
 │                            │   (reject if full-tunnel  │
 │                            │    conflict detected)     │
 │                            │── create per-tunnel       │
 │                            │   NetworkManager          │
 │                            │── NewEngine(config)       │
 │                            │   ├─ resolve endpoints    │
 │                            │   ├─ create TUN ─────────▶│ utunN
 │                            │   ├─ apply WG config      │
 │                            │   └─ bring device up      │
 │                            │── journal: interface      │ (before 1st OS write)
 │                            │── SetMTU ────────────────▶│
 │                            │── AssignAddress ─────────▶│
 │                            │── BringUp ───────────────▶│
 │                            │── AddRoutes ─────────────▶│ 0.0.0.0/1, 128.0.0.0/1
 │                            │   └─ bypass routes ──────▶│ endpoint → gateway
 │                            │── journal: pre-DNS        │ (routes, DNS mode)
 │                            │── SetDNS (union) ────────▶│ networksetup
 │                            │── journal: final          │ (pre-mod DNS snapshot)
 │◀── status: connected ──────│                           │
```

The crash journal (`SaveActiveState`, see [Crash Recovery](#crash-recovery))
is written three times: once the engine has an interface name, again before
DNS changes, and finally with the captured original DNS snapshot.

The manager lock (`mu`) is held only for state reads/writes, never during the slow phase operations (ifconfig, route, networksetup). This keeps `Status()` / `IsConnected()` / `ActiveTunnel()` non-blocking even while a long `Connect` or `Disconnect` is in flight.

A disconnected tunnel's detail page has a collapsed "What will change when you
connect" panel. It is informational only and adds no step to connecting.
An explicit list refresh, including a folder edit, invalidates the selected
profile even when its name and summary are unchanged. Status ticks do not.
The expanded panel checks the same AllowedIPs it displays via
`GetLANOverlaps` and queries `SplitDNSSupported` for split DNS profiles.
The checks can fail independently. Linux checks for the resolvectl binary
and still needs a running systemd-resolved service.

The preview distinguishes peer coverage in each address family. With a
single-family default, Linux and Windows attempt routes for both families,
while macOS installs the configured default for each family independently.
A pair of /1 routes covers the corresponding family without enabling the
platform's /0 handling. Table=off skips both routing and the LAN check.

### Disconnect

On disconnect, each tunnel cleans up via its own `NetworkManager`. If other tunnels remain active, their DNS union is re-applied. Crash-recovery state is cleared per-tunnel.

### Security Hardening: No Script Execution

Pre/PostUp/Down script execution has been **removed** as a security hardening measure. The config parser still accepts these fields so existing configs import without error, but the scripts are silently ignored.

### Endpoint DNS Resolution -- Chicken-and-Egg

Peer endpoints are resolved **before** installing split routes. If we resolved after, the DNS query itself would route through the tunnel (which isn't established yet), creating a loop.

```go
// engine.go: resolve FIRST, then routes
ips, _ := net.DefaultResolver.LookupHost(ctx, host)  // uses ISP DNS
// ... later in connect_phases.go ...
netMgr.AddRoutes(ifaceName, allowedIPs, ...)          // installs 0.0.0.0/1
// After this point, DNS queries go through tunnel — but endpoints are already resolved
```

This is the same approach wg-quick uses (`wg show <iface> endpoints` before `route add`).

### Refreshing peer addresses while connected (#78)

A profile with hostname endpoints can opt in through `dynamic_dns` in its
local metadata. The helper picks up changes during the existing health
settings scan. An independent worker checks those names roughly once a
minute, even when handshake and ping checks are off. It uses the system
resolver and the current DNS policy. It never changes a DNS record or
switches to an external resolver. Failed lookups back off up to eight
minutes.

DNS often runs through the tunnel, so a peer that changes its address takes
DNS down with it. Only a new connection can resolve the hostname then. The
helper samples the session before each lookup. The handshake check covers
the tunnel, even when it is off globally, if all of these hold: the session
had expired (180 s) when a lookup failed, no lookup has succeeded since, and
at least three handshake initiations have gone out without an answer. An idle
tunnel or a DNS outage next to a working tunnel does not meet them. Recovery
usually takes three to five minutes. A per-tunnel "off" still wins.

A reconnect suspends the kill switch and DNS protection, and repeats that on
every attempt while the peer is away. The user turned them on for exactly
this situation, so WireGuide keeps the blockade and does not start this
reconnect while either is on. Reconnecting is then up to the user. The check
is repeated right before teardown. Once the old session is gone, the retry
follows the general [suspension policy](#firewall-suspension-during-reconnect).

A change needs two matching answers at least 15 seconds apart. WireGuide
keeps the current IP if it appears anywhere in the answers and prefers the
current address family otherwise. Each platform checks the forwarding path
before committing. The standard UDP bind in [wireguard-go b3bc704ef0ee](https://github.com/WireGuard/wireguard-go/blob/b3bc704ef0ee21a36298601a9e1e5ff90377ac52/conn/bind_std.go#L366-L375)
can truncate an IPv6 destination when reusing an IPv4 buffer. On this bind
(including the Windows fallback), in-place updates stay in the same address
family. A new connection resolves the hostname again. The kernel backends
and Windows registered I/O can switch families with a usable route.

After a successful change WireGuide waits four minutes before checking
that peer again. A burst of changes across peers grants one grace period
per health check. A successful ping or handshake renews the corresponding
grace period for the next change. The helper checks the session, opt-in
and live endpoints again before writing. A reconnect invalidates outstanding
work.

A peer can also roam: WireGuard follows it to the source address of its last
authenticated packet. Handshakes prove that address, so DNS replaces it only
once the peer's own handshake is older than 180 s. If DNS names the address
the peer moved to, the route and firewall permit follow after the usual two
answers, without the 180 s wait. A return to the address WireGuide set
before only writes the device, because that address still owns the route and
the permit.

For full tunnels, the network manager stages the new endpoint route first.
The helper updates the affected interface's firewall rules with protection
active and sends an endpoint-only update for the existing peer. A failed
write restores the previous permit and retires only newly staged routes.
After success, shared routes remain until their last user moves. The
original hostname, port, other peers, interface and transfer counters are
preserved. Handshake and ping checks give the new address time to respond.

## Network Management (macOS)

### DNS

Global DNS is applied to network services (`networksetup -listallnetworkservices`), not just the primary one. macOS can switch primary between Wi-Fi and Ethernet mid-session. Split DNS instead uses supplemental resolvers for the configured match domains.

The original DNS/search preferences are checkpointed before the first OS
write and persisted for crash recovery. Global-DNS tunnels share the original
baseline, so later tunnels do not capture another tunnel's settings as the
user's preferences. Normal disconnect and crash cleanup restore that exact
baseline; failed cleanup keeps its journal for retry.

**Post-write verification**: after applying DNS, we read back to confirm at least one service accepted the change. macOS can silently drop DNS changes (MDM profiles, permission issues).

### Routes

**IPv4 full tunnel**: `0.0.0.0/1` + `128.0.0.0/1` via utunN (wg-quick approach). Split tunnels install their configured narrower AllowedIPs routes.

**Endpoint bypass**: host routes for each peer endpoint via the upstream gateway. This prevents encrypted WG packets from looping through the tunnel.

**Rejected changes (macOS)**: `route(8)` exits 0 even when the kernel refuses a change, so `run` reads the reason from its output (`routeRejection`). Bypass routes treat a refusal as an error. Tunnel routes log it and continue, as wg-quick does, so a route the LAN or another VPN already owns stays in place.

### Pin Interface (`-ifp`)

When WiFi and Ethernet are both active, macOS can flap between interfaces for bypass routes. `-ifp <iface>` keeps an IPv4 bypass route on a specific physical interface. An IPv6 gateway already names its interface (`fe80::1%en0`). The upstream interface is cached **before** split routes are installed (afterwards, `route get` would return utun).

Do not use `-ifscope` here. The kernel skips scoped routes for sockets that are not bound to an interface, and wireguard-go does not bind its socket on macOS. The encrypted packets would follow the `/1` routes back into the tunnel.

Pin interface is a **Manager-level setting** (`SetPinInterface(bool)`). When toggled:
1. The setting is stored on the `Manager` struct
2. Propagated to every active tunnel's `NetworkManager` via the `SetPinInterface` interface
3. Applied to any future tunnels created via `Connect()`

Controlled via the `Network.SetPinInterface` IPC method from the GUI Settings panel.

### Route Monitor

Equivalent to wg-quick's `monitor_daemon`. On macOS one shared
`route -n monitor` subprocess (`monitor_darwin.go`) is multiplexed to every
tunnel's `DarwinManager.reapply` (`reapply_darwin.go`) and to automation
(`SubscribeNetworkChange`). Events are debounced; a dying subprocess is
restarted a bounded number of times. The reapply path:

1. Compares current gateway against cached value
2. If changed: deletes old bypass routes, re-adds with new gateway
3. Re-applies DNS (macOS can reassign on network switch)
4. Re-reads live endpoints from wgctrl (roaming support)

**Anti-loop protection**: caches `lastGatewayV4/V6` to skip spurious RTM events. Without this, our own `route add` commands trigger reapply in a tight loop.

Linux and Windows have no in-place reapply path. Upstream changes there go
to the reconnect monitor (`internal/reconnect/network_*.go`), which rebuilds
all tunnels: Linux wakes on RTNETLINK but fires only when the non-tunnel
default route actually changes (tun/tap and kernel WireGuard links count as
tunnels, whoever owns them); Windows polls the best non-tunnel default
route LUID at 1 Hz. macOS also feeds the reconnect monitor, by polling the
SCDynamicStore primary interface once per second. Windows
`NotifyRouteChange2`/`NotifyIpInterfaceChange` callbacks
(`socketbind_windows.go`) only re-pin the outer socket binding (see
[Loop watchdog](#loop-watchdog-and-forced-disconnect)).

## Kill Switch

Per-platform backends, all driven by the same `Firewall.SetKillSwitch` IPC method:

- **macOS** — `pf` rules in the `com.apple/wireguide` anchor (details below)
- **Linux** — `nftables` table `inet wireguide` (`internal/firewall/linux.go`) with `output`, `input` and `forward` chains at `policy drop`; output allows loopback, DHCP/DHCPv6, WireGuard endpoints, the tunnel interfaces and established flows, input allows loopback, the tunnel interfaces, DHCP replies and established flows; forward allows only tunnel traffic. A raw prerouting chain drops packets for tunnel addresses arriving on other interfaces, and mangle chains carry the fwmark. Replacement is one atomic `nft` batch. DNS protection uses a separate table, `inet wireguide_dns`, which startup removes if stale
- **Windows** — WFP (Filtering Platform) provider + sublayer at weight `0xFFFF`, `ALE_AUTH_CONNECT_V4/V6` block filters plus allow exceptions for the tunnel LUID, loopback, DHCP/NDP, and the resolved peer endpoint. No `netsh advfirewall` is touched, matching the official wireguard-windows behavior

### macOS pf

Rules are loaded into the `com.apple/wireguide` anchor (slash, not dot — pf's `*` wildcard doesn't cross the `/` path separator, so a dot-named anchor would never match the system wildcard). macOS ships with `anchor "com.apple/*" all` in pf.conf. Existing master rules with that filter anchor are preserved; if it is missing, the backend loads `/etc/pf.conf` instead of synthesizing a master ruleset from `pfctl -sr` output.

```
# WireGuide kill switch rules (loaded into anchor)
pass quick on lo0 all                           # loopback
pass out quick proto udp to 1.2.3.4 port 443   # WG endpoint
pass out quick proto udp from any port 68 to any port 67  # DHCP
pass out quick proto udp from any port 546 to any port 547 # DHCPv6
anchor "dns"                                    # DNS policy before tunnel-wide permits
pass quick on utun6 all                         # tunnel interface
block drop out all                              # block everything else
block drop in all
```

The DNS sub-anchor's quick rules permit configured resolvers and block other
port-53 traffic before a tunnel-wide permit can accept it. Moving that anchor
below the interface permit would bypass resolver restrictions when both
protections are enabled.

**Why anchor-only**: previous approach saved main pf rules via `pfctl -sr` and re-loaded with anchor reference. This broke on macOS Tahoe because `pfctl -sr` outputs `scrub-anchor` directives that cause syntax errors when fed back to `pfctl -f`.

### Lifecycle: applied at connect time, not at boot

An idle helper start or reboot does not enable the kill switch from a saved
setting alone. A subsequent manual or automation connect applies the setting.
This preserves the user's normal connectivity when no VPN session is wanted.

Same-boot crash recovery is different: eligible desired tunnel intent restores
the previous kill-switch blockade **before** reconnecting. An explicit saved or
live Off vetoes stale journal intent. Health check, pin-interface, log-level
and tunnel-backend settings load at helper startup; they affect behavior
while tunnels are up (the backend only for later connects).

On Windows, base and per-tunnel kill-switch filter IDs are tracked independently
from DNS and endpoint-loop protection. Disabling the kill switch deletes only
its filters and widens DNS permits in the same WFP transaction. It leaves
endpoint protection installed in the existing dynamic session. DNS permits
with an interface match that interface's LUID; normal-routing exceptions have
no LUID condition and are excluded while the kill switch is on. A failed
transaction preserves the previous filters and their tracked IDs for retry.

## Automation (per-tunnel connect/disconnect rules, issue #12)

### Model

Each tunnel owns an ordered list of `condition → action` rules
(`internal/automation/automation.go`). A condition is one of:

- `ssid` — the current Wi-Fi SSID equals a value
- `subnet` — a physical-interface IP is inside a CIDR
- `network` — the default gateway's MAC equals a value (a precise,
  medium-agnostic network fingerprint that disambiguates two networks
  sharing a subnet like `192.168.0.0/24`; MACs compare by bare hex, so
  separator/case don't matter)
- `none_match` — the fallback ("otherwise")

The action is `connect` or `disconnect`. `Evaluate` walks the rules top to
bottom: the **first** matching concrete condition wins; if none match, the
first `none_match` rule applies; else the tunnel is left untouched. **Order
is priority** (drag-reorderable in the GUI). A rule disconnects a tunnel
**regardless of how it was brought up** — but a tunnel with *no* rules is
never auto-touched. Legacy `Settings.WifiRules` (SSID-only auto-connect +
global trusted list) is migrated once into this model by
`Settings.EnsureAutomation`.

Two exceptions keep rules from fighting the user or acting on bad input:

- **Manual latch** — an explicit user connect or disconnect latches the
  tunnel (`recordManualOverride`, `internal/helper/automation_state.go`).
  Rules skip it until the network settles on a known identity different
  from the one the latch was made on (SSID, else interface + gateway MAC +
  subnets). Roam blips and unknown networks never clear a latch.
- **Negated rules** (`is not`, `Condition.Negate`) — evaluation holds
  (`EvalInfo.Held`, state unmanaged) while the rule's input is unknown or
  the network fingerprint has not settled (`internal/automation/settle.go`).
  A settle timer re-evaluates once the window passes.

### Evaluation triggers (helper-side)

Rules are evaluated **entirely inside the helper** (`reevaluateAutomation`
in `internal/helper/wifi_rules.go`), so they fire whether or not a GUI is
alive. `reevalMu` serialises evaluations. Triggers:

```
current network context = { SSID, physical IPs, gateway MAC, primary iface,
                            online, settled }
  ├─ startup          → once, 3 s after start (skipped while SSID unknown
  │                     unless a negated rule exists)
  ├─ ssid-change      → wifiMon (GUI-reported on macOS) — instant
  ├─ network-change   → macOS: the shared `route -n monitor` subscription
  │                     (SubscribeNetworkChange) — instant, ~zero added cost
  ├─ poll (30s)       → Windows/Linux fallback (no process-wide monitor yet)
  ├─ rules-changed    → config.json stat polled every 2 s (rulesWatchLoop);
  │                     fires only when the automation block's hash changes
  ├─ settled          → settle timer for held negated rules / latches
  └─ preview-drift    → Automation.Preview finds an unsettled tracker with
                        no timer armed (rate-limited to once per 5 s)

for each tunnel with rules (skipped while manually latched):
  Evaluate(rules, ctx) → StateConnect  → automationConnect (unless watchdog-blocked)
                         StateDisconnect → disconnectAutoManaged
                         StateUnmanaged  → leave as-is (also when Held)
```

A socket-activated helper evaluates nothing until a GUI control connection
has been seen (`activated && !guiSeen`); a CLI probe does not count.
Same-boot desired-tunnel restore is separate and may run without a GUI.
Every evaluation ends with `event.automation_changed` so the GUI refreshes
its preview. The helper logs `automation: rule connect` before a rule
connects a tunnel and `automation: rule disconnect` when a rule tears down
a tunnel that was actually active. A rule connect whose AllowedIPs overlap
the local network is skipped with `event.automation_skipped`
(`reason: lan_overlap`).

The gateway MAC is read unprivileged and locale-independently:
`route -n get default` + `arp` on macOS, `/proc/net/{route,arp}` on Linux,
`GetBestRoute`+`SendARP` on Windows.

### macOS 14+ Location Services Workaround

On macOS 14+, `CoreWLAN` requires the app to appear in **System Settings →
Privacy → Location Services** before it can read the current SSID. The
helper runs as a root `LaunchDaemon` (outside the app bundle) so it can't
obtain that permission; the GUI reads the SSID and forwards it over the
`Wifi.ReportSSID` IPC method (`Monitor.LastSSID` is the helper's
authoritative current SSID).

GUI side (`internal/gui/ssid_reporter.go`):

- Source: CoreWLAN `CWEventDelegate` events; a 5 s poll if the event
  subscription fails or its channel closes.
- One sender goroutine (`ssidReportState.run`) sends the latest recorded
  name, so names reach the helper in order. A sequence number drops a slow
  read that a newer report (for example "left Wi-Fi") overtook.
- A failed send is retried with backoff from 1 s doubling to 30 s, unless a
  newer name replaces it.
- Resends: if the startup read is empty, it is retried at 2/7/22 s; after a
  Location Services grant and after a helper restart (see
  [GUI Helper Health Monitor](#gui-helper-health-monitor)) the name is read
  again at 0/2/5/15 s and sent even if unchanged.

`internal/wifi/location_auth.go` exposes the last reported Location
Services state (`authorized`, `denied`, `restricted`, `not_determined`,
`disabled`, `unknown`) without a system call or prompt; only the GUI
process reports it.

Helper side (`internal/wifi/monitor.go`): the helper cannot use
CWEventDelegate (no main run loop), so `wifi.Monitor` polls every 5 s as a
fallback; on Linux/Windows it slows to 60 s once a D-Bus or WLAN event
watcher is attached. On macOS a GUI report wins. If the gateway MAC has
changed since the report, the SSID is treated as unknown.

### Authoring

Rules are edited in the GUI (tunnel detail → **Automation**: condition/
action rows, self-entry with current-value autocomplete, drag-to-reorder,
inline MAC/CIDR validation) or from the CLI (`wireguide ctl automation
add/rm/rules`, and `wireguide ctl automation` for a read-only preview of
the current decision). Both edit `Settings.Automation` in `config.json`,
which the helper rereads on every evaluation; the 2 s rules watch also
re-evaluates as soon as the saved rules change — no restart needed.

### Post-Connect Refresh

After any automation rule (SSID, subnet, gateway MAC or fallback) or a
pending desired-tunnel restore connects a tunnel, the helper applies the
post-connect firewall itself, so a headless connect is protected too. It
then broadcasts `event.auto_connect`. The GUI refreshes the automation
preview and runs `applyFirewallSettings()` (same as a manual connect); the
`event.status` change drives the UI state update.

### Lock Ordering

The helper's locks:

- `reevalMu` — serialises whole Automation re-evaluations so the
  triggers (SSID change, network change, poll, rules watch, ...) can't drive connect/
  disconnect concurrently. Held around an evaluation, which internally
  takes the locks below.
- `connectMu` — serializes connect/disconnect operations
- `mu` — protects `activeCfgs` and other manager state
- `wifiMu` — protects `autoConnectedBy`

Within an evaluation, acquire `reevalMu → connectMu → mu → wifiMu`.
Desired-state persistence acquires `desiredMu` before its `mu → wifiMu`
snapshot and disk write; callers must release `mu`/`wifiMu` before persistence.
The tunnel DNS checkpoint mutex serializes journals and baseline replacement;
its slow fsync runs outside `Manager.mu`, keeping status queries responsive.

## Reconnect

### Sleep/Wake Detection

Native suspend/wake detection per OS (`internal/reconnect/sleep_*.go`):

1. **macOS** — IOKit `IORegisterForSystemPower` on a dedicated run-loop thread (the only wake API that reaches a root LaunchDaemon; NSWorkspace notifications do not)
2. **Linux** — `systemd-logind` `PrepareForSleep` signal over DBus (instant)
3. **Windows** — `PowerRegisterSuspendResumeNotification` with a `DEVICE_NOTIFY_CALLBACK` recipient (instant)
4. **Wall-clock polling** — 10s interval, 30s threshold. Always runs on macOS alongside IOKit; on Linux/Windows only when the native registration fails (no logind, DBus down, restricted token)

The reconnect monitor's network-change detector (see
[Route Monitor](#route-monitor)) shares the same trigger loop: a wake or an
upstream change reconnects all cached tunnels.

### Health Check (optional, off by default)

Polls handshake age via wgctrl every 30 seconds. If no handshake for 180 seconds (`RejectAfterTime`), triggers **per-tunnel reconnect**. The monitor calls `AllStatuses()` to check each tunnel individually -- if a specific tunnel's handshake is stale, only that tunnel is disconnected and reconnected.

The check is skipped for 90 s after a wake and while the network detector
reports no primary interface. Age is measured from the later of the last
handshake and the last wake, so time asleep never counts as a dead peer.

For a connected tunnel with no handshake, the grace period starts when
the monitor first observes traffic (`TxBytes > 0`) in the current session,
or at the last wake if later. An idle tunnel gets the full grace period when
it first sends a packet. Unanswered handshake initiations count as traffic.
Because each such reconnect "succeeds" without proving the peer is reachable,
the threshold doubles per attempt from 3 to at most 48 minutes. A completed
handshake or a disconnect resets it.

Recommended only with `PersistentKeepalive` — without it, idle tunnels exceed the threshold naturally.

Each tunnel can override the global setting: `health_check` in
`<name>.meta.json` is `on` or `off`, and absent means follow the setting. The
helper reads the override only for stale candidates and rechecks it before
teardown. A change applies without reconnecting and needs no IPC. Because an override can turn the
check on for one tunnel, the pass also runs while the global setting is off.
The wake and offline pauses apply to overridden tunnels too.

Before disconnecting, the monitor confirms that the same session is still
stale, online, and eligible, including after waiting for firewall suspension.
The manager checks the session epoch while claiming the disconnect. Once
that teardown succeeds the retry finishes recovery even if the user turns
off future health checks. An explicit disconnect still cancels recovery.

### Ping Health (per tunnel, optional)

Independent of the global handshake check, each tunnel's metadata can
carry `PingHealth` (`healthcheck.Config` in `<name>.meta.json`): up to five
literal unicast targets, an interval of 10–300 s (default 30) and a failure
threshold of 1–10 (default 3). Targets must lie inside the tunnel's
AllowedIPs. The helper's `pingHealthLoop` (`internal/helper/ping_health.go`)
ticks every 5 s, runs due rounds through `internal/healthcheck` (ICMP bound to
the tunnel interface, one reply from any target suffices), and keeps running
without a GUI. After the threshold of failed rounds, it rechecks under
`connectMu` that the same session and settings are current, then asks the
monitor to reconnect that tunnel if no retry is already running. A cooldown
survives the reconnect.

### Reconnect Callback

`ReconnectFunc` accepts a cancellation context and a tunnel name:

```go
type ReconnectFunc func(ctx context.Context, name string) error
```

In the helper, `reconnectFn(ctx, name)` looks up the cached config from `activeCfgs map[string]*WireGuardConfig`:
- **name non-empty**: reconnects only that specific tunnel
- **name empty** (sleep/wake and network-change path): reconnects all cached and pending tunnels

### Reconnect Flow

```
Health check detects stale handshake on tunnel "work"
  → startReconnectTunnel("work", onlyIfIdle)
    → suspendFirewall()            # disable kill switch (old utun rules)
    → manager.DisconnectTunnel("work")
    → reconnectFn(ctx, "work")    # manager.Connect(cachedCfgs["work"])
    → resumeFirewall()            # re-enable with NEW utun + endpoints

Wake or upstream network change detected (all tunnels)
  → triggerReconnect()
    → triggerReconnectTunnel("")   # reconnects all cached tunnels
```

**Exponential backoff**: 5s initial, 60s max, unlimited attempts.

**Firewall suspend/resume**: on reconnect, utun name changes (utun4->utun5).
Old rules can block the new interface. Successful suspensions are counted;
only the last matching resume rebuilds rules from current tunnels and wanted
settings. Failed suspension preserves the old transport and retries later.
Resume runs on success, failure, cancellation and panic. An OS apply failure
keeps wanted state and remains pending for periodic retry. See the
[PR adoption checklist](analysis/pr-adoption-checklist.md) for verified paths
and deliberate differences from the contributor proposals.

### Loop watchdog and forced disconnect

Loop protection never uses a traffic-rate cutoff: a fast one-way upload
is valid traffic.

On Windows, every tunnel's outer UDP sender is guarded. The native
`BindSocketToInterface` API constrains packets to a non-tunnel default-route
interface, following the [official userspace client](https://github.com/WireGuard/wireguard-windows/blob/v0.1.1/tunnel/defaultroutemonitor.go).
No underlay or a failed bind drops sends until protection succeeds. The
binding is applied before the first handshake and reapplied when sockets
reopen. Route/interface notifications and a 5 s fallback poll retry failed bindings;
callbacks use a fixed pair of native trampolines across reconnects. Endpoint
bypass routes and WFP filters remain additional protection.
The bind serializes socket reopen with close, but close interrupts the native
socket before waiting for guarded sends to finish. Windows RIO sends can wait
for completion; waiting for them before closing the socket would deadlock.

On macOS, endpoint host routes are maintained along the lines of
[wg-quick](https://git.zx2c4.com/wireguard-tools/tree/src/wg-quick/darwin.bash).
The route monitor checks for removed bypasses even if the gateway has not
changed. Outer sends are paused during route replacement and resume only
after kernel forwarding decisions are verified. This also covers transitions
to and from blackhole routes: Darwin's RTM_CHANGE does not change those flags,
so a blackhole must be replaced while sends are paused.
The network manager owns reopening the send gate under its route lock,
including initial verification. Connection completion must not reopen it
independently: a subsequent route repair may already have paused traffic.

A separate macOS watchdog queries RTM_GET every five seconds using live
peer endpoints from the engine, including roaming. This uses the same
[native route-query approach as Tailscale](https://github.com/tailscale/tailscale/blob/main/net/netns/netns_darwin.go).
A route through the same tunnel immediately blocks outer sends and triggers
forced disconnect. Missing routes and blackholes are safe outages, not loop
evidence. Unknown query results pause sends and retry; they do not claim a
loop. Initial route verification also rolls back unsafe connects.

On a trip, `tunnel.Manager` sends the session identity to the helper. The
helper checks that the same session is still connected, records a durable
automation block, and tears the tunnel down through its normal state path:
reconnect cache, desired-tunnel list, retry, kill-switch permit, and DNS rules.
The block survives a helper restart. A successful manual Connect clears it;
automatic rules and crash restore cannot bring the tunnel back first.

Regression tests cover deleted endpoint routes with an unchanged gateway,
blackhole promotion while sends are paused, failed repair remaining blocked,
socket reopen, failed binding and recovery, and concurrent send/rebind. The
macOS RTM_GET reader is also checked against live IPv4/IPv6 loopback routes.
Integration tests run two wireguard-go devices over real loopback UDP sockets
to verify handshakes, bidirectional encrypted traffic, gate pause/recovery,
and socket recreation. They simulate interface-binding syscalls. Additional
tests cover connect/repair gate ownership, close interrupting a stalled send,
verification failure rolling back before DNS, and independent tunnel gates
with DNS union, endpoint firewall cleanup and reconnect.
Before release, verify a real peer on both OSes: sustained high-rate uploads,
Wi-Fi/Ethernet handoff, endpoint bypass deletion, missing underlay recovery,
and helper restart after a forced disconnect. Cross-builds do not validate
Windows kernel behavior.

## macOS Menu Bar (issues #45, #46)

The macOS tray uses a small Cocoa bridge with its own NSStatusItem and a
permanently attached NSMenu. AppKit owns click/keyboard menu tracking and
dismissal; no event monitor, synthesized mouse-down or private Wails handle
is required. Menu mutations are dispatched to the main queue. Selected
actions return to a Go goroutine before any helper RPC or shutdown work.
Windows/Linux continue to use Wails' platform tray. A standalone Cocoa
integration fixture validates menu persistence, action dispatch and cleanup
with WIREGUIDE_TEST_TRAY=1; macOS 27 still requires reproduction testing.

The macOS glyph is an NSImage template (issue #46), allowing AppKit to apply
the correct per-display appearance and inactive emphasis. A separate
transparent, non-interactive view draws the green connection badge and
follows the button's appearsDisabled state. Accessibility exposes the
connection state as text, and menu glyphs retain the existing connected /
handshake distinction. No private status-window search or guessed icon
color is required. The Cocoa fixture checks template mode, badge visibility,
inactive emphasis and click passthrough; physical multi-monitor testing
remains necessary.

The glyph comes from Wails' `SystrayMacTemplate`, which carries a faint
rounded-square outline (alpha 7–26) around the W. `trayGlyph` crops the canvas
first, then clears everything outside the W's opaque body plus a 2px margin
and scales the W to full alpha. Keeping that outline in a template image is
what drew the low-opacity box around the icon in #45.

## Helper Version Sync

GUI and helper share the same binary (`wireguide` / `wireguide --helper`). On startup, `ensureHelper` (`internal/gui/helper_lifecycle.go`) pings the helper and reuses it only when all of these hold:

- `PingResponse.AppVersion` equals the GUI's version (an empty value counts as a mismatch)
- the helper's IPC minor is not older than `ipc.ProtocolMinor`
- the installed LaunchDaemon plist matches what this build would write (`elevate.PlistNeedsReinstall`; always false on Linux/Windows)

Otherwise the stale helper is stopped: `Helper.Shutdown`, then
`Helper.ForceShutdown` (EOF counts as success), then a process kill that
only works for a same-UID dev helper. The GUI then respawns with
`ForceReinstall` (macOS: bootout old, copy new binary, bootstrap). If
nothing answers on the current socket, a helper on the pre-socket-activation
legacy path is asked to shut down first, so the installer's bootout does not
kill a live tunnel.

Only this interactive setup path may reinstall or ask for administrator
rights. Background recovery (below) only reconnects and rejects an
incompatible helper. launchd `KeepAlive` restarts the helper only after a
crash, not after a clean exit or at boot. This handles `brew upgrade`,
which replaces the app bundle while the old helper keeps running.

### Helper launch on Linux and Windows

`internal/elevate` spawns the helper with elevation when no compatible
helper answers. Linux runs `pkexec` (PolicyKit dialog; polkit is required).
Windows runs `Start-Process -Verb RunAs` through a hidden PowerShell
(UAC), passing the socket/pipe path, data directory, the owner SID for the
pipe ACL and, for mid-session recovery, `--restore-desired`. Neither
platform has a socket-activated service: the GUI starts the helper, which
exits after its idle grace period.

On Windows the helper reads the user's profiles and settings from
`%APPDATA%\wireguide`. When the user approves the UAC prompt as themselves,
the helper runs under the same account and uses its own `APPDATA`. A standard
user enters another account's administrator password instead; the helper then
runs as that administrator, so it takes the folder from the profile Windows
recorded for the owner SID (`ProfileList` in `HKLM`). Every folder and file
it reads must be owned by the owner SID. The Administrators group is accepted
as owner only when the helper runs as the owner itself, because Windows gives
that group the files an elevated process creates (UAC off, or "Run as
administrator").

### GUI Helper Health Monitor

`startHelperHealthMonitor` runs every 5 s:

1. `ipc.ProbeHelper` dials a separate transient connection, so the probe
   never takes or re-arms the GUI control lease. On success, a Ping on the
   control client keeps it alive.
2. On failure, it clears the connection indicators, emits `helper`
   (alive=false) and calls `recoverHelper` immediately, then on every
   later tick until it succeeds.
3. `recoverHelper` only reconnects (`reconnectHelper`, 10 s budget; on
   macOS the dial itself lets launchd restart the helper). It never
   installs, replaces or elevates, and refuses a helper with a different app
   version or an older IPC minor. On success it swaps the client, resubscribes
   events and resends the SSID.
4. If the helper becomes reachable again without recovery (a new helper
   behind the same socket), it also resubscribes and resends the SSID.
5. After 10 s of continuous outage it emits one `critical_error` asking the
   user to reopen WireGuide.

### Watch folder and saved profile edits

The GUI reads a selected folder after a quiet period. Only the current timer
for each name can apply a file. Initial scans and live events select the first
256 regular configuration files in sorted order. Each scan or burst of
events shares one index of managed profiles. The sidecar records the applied
file hash. The `watch_folder.json` file remembers the last valid version seen,
including a deferred edit. A missing owner with the same observed version means the
user deleted the tunnel. A later content change can import it again.

FSEvents flags both ends of a rename as "renamed", so an unknown name is
looked up on disk before it counts as removed. It also reports paths in the
form stored on disk; the watcher compares the folder part in NFC because the
folder chooser returns NFD. On Windows, files of a sync client (OneDrive,
iCloud, Dropbox) are reparse points that Go reports as irregular. They are
accepted by their cloud tag, and reading one downloads it first.

The GUI stages private files in the profile directory as the user. The
helper checks active and wanted tunnels under `connectMu`, validates the
original profile and sidecar under the cross-process store lock and promotes
the staged files by rename. The helper never opens the external watch path.
When a watched update has to wait, the helper sends the next status sample
even if unchanged. This covers a connection that starts and ends between two
broadcasts. An ordinary list request does not trigger a repeat. The GUI
retries only the profiles reported idle.

A concurrent notes edit causes a fresh sidecar to be prepared. An older
helper cannot commit a guarded edit, so the GUI keeps the original and asks
for a restart. A connect from the GUI or CLI checks the saved config again
under the same lock. The automation path also loads it there.

## IPC Protocol

JSON-RPC 2.0 over a Unix domain socket (macOS/Linux; permissions `0600`, peer UID verified via `SO_PEERCRED`/`LOCAL_PEERCRED`) or a named pipe (Windows; the pipe's ACL is scoped to the launching user's SID and each connection's peer SID is verified — issue #20).

**Versioning** (`internal/ipc/protocol.go`): `PingResponse.Version` is
`"major.minor"`, currently `1.10`. A different major aborts the handshake;
minors are additive. Minor history: 1 `Request.Transient`, RequestQuit/quit;
2 `GUIAttached`; 3 `WantedTunnels`; 4 `Tunnel.Delete`; 5 tunnel backend
selection; 6 `AutomationTunnelDecision.Blocked`; 7
`ConnectionStatus.CounterEpoch`; 8 `ErrCodeNotConnected` (-32001) for
disconnecting a tunnel that is not connected; 9 `event.network_changed`.
Minor 10 adds `Tunnel.CommitEdit`, `ConnectRequest.CheckStored` and
`wanted_tunnels` in status and active tunnel responses. An active tunnel
query can optionally pass `await_idle` to request the next status sample
when that profile is still in use.

`PingResponse` carries `version`, `app_version`, `pid`, `gui_attached` and
`wanted_tunnels` (pending restore/backoff, visible to the CLI even with no
GUI or transport up).

**Transient clients**: a request with `Request.Transient` comes from a
short-lived client and is not counted as a GUI control connection, so it
neither cancels nor re-arms the helper's shutdown grace window and does not
open the automation gate. `ipc.NewTransientClient` (the CLI) and
`ipc.ProbeHelper` (the GUI health probe) set it. The server logs the close
of such a connection at Debug.

| Method | Direction | Description |
|--------|-----------|-------------|
| `Helper.Ping` | GUI->Helper | Version check, liveness |
| `Helper.Shutdown` | GUI->Helper | Graceful helper shutdown |
| `Helper.ForceShutdown` | GUI->Helper | Bypass graceful teardown; `os.Exit` after best-effort firewall cleanup. Used by the upgrade path when `Shutdown` is wedged. |
| `Helper.Subscribe` | GUI->Helper | Subscribe to event notifications |
| `Helper.SetLogLevel` | GUI->Helper | Change runtime log level |
| `Helper.RequestQuit` | CLI->Helper | Ask the helper to shut the app down (`wireguide ctl stop`) |
| `Tunnel.Connect` | GUI->Helper | Start VPN tunnel (`ConnectRequest`) |
| `Tunnel.Disconnect` | GUI->Helper | Stop tunnel (`DisconnectRequest`, optional `TunnelName`) |
| `Tunnel.CommitEdit` | GUI->Helper | Publish a staged profile edit under `connectMu` when no transport or recovery intent owns it |
| `Tunnel.Rename` | GUI->Helper | Rename tunnel (`RenameRequest`) — atomic update under `connectMu` |
| `Tunnel.Delete` | GUI/CLI->Helper | Delete a saved tunnel under `connectMu` (`DeleteRequest`); see [profile and event ownership](#review-follow-up-profile-and-event-ownership-2026-10-15) |
| `Tunnel.Status` | GUI->Helper | Connection state + stats |
| `Tunnel.IsConnected` | GUI->Helper | Boolean connected check |
| `Tunnel.ActiveName` | GUI->Helper | Name of first active tunnel |
| `Tunnel.ActiveTunnels` | GUI->Helper | List all active tunnel names (`ActiveTunnelsResponse`) |
| `Firewall.SetKillSwitch` | GUI->Helper | Enable/disable the kill switch (pf/nftables/WFP) |
| `Firewall.SetDNSProtection` | GUI->Helper | Enable/disable DNS-only firewall rules |
| `Monitor.SetHealthCheck` | GUI->Helper | Toggle the global handshake health check |
| `Network.SetPinInterface` | GUI->Helper | Toggle bypass route pinning (macOS) |
| `Network.SetTunnelBackend` | GUI->Helper | Select `userspace`/`kernel` for later connects (`SetTunnelBackendRequest`) |
| `Wifi.ReportSSID` | GUI->Helper | Forward current SSID from GUI (macOS 14+ Location Services workaround) |
| `Automation.Preview` | CLI->Helper | Read-only dump of the current network context + per-tunnel rule decision (`wireguide ctl automation`) |
| `event.status` | Helper->GUI | Status (includes `active_tunnels` list), checked at 1 Hz and sent only when it changed; skipped while nobody is subscribed |
| `event.reconnect` | Helper->GUI | Reconnect state changes |
| `event.log` | Helper->GUI | Structured log entries |
| `event.wifi_ssid` | Helper->GUI | SSID changed (`WifiSSIDPayload{OldSSID, NewSSID}`) |
| `event.auto_connect` | Helper->GUI | An automation rule (any condition type) or pending restore connected a tunnel (`AutoConnectPayload{TunnelName}`) |
| `event.automation_changed` | Helper->GUI | An automation evaluation finished; the GUI refreshes its preview (empty payload) |
| `event.automation_skipped` | Helper->GUI | A rule's connect was deferred (`AutomationSkippedPayload{TunnelName, Reason}`, e.g. `lan_overlap`) |
| `event.forced_disconnect` | Helper->GUI | The helper tore a tunnel down on its own, e.g. loop watchdog (`ForcedDisconnectPayload{TunnelName, Reason}`) |
| `event.recovery_warning` | Helper->GUI | OS cleanup was retained for retry; new connections stay allowed (`RecoveryWarningPayload{TunnelName, Detail}`) |
| `event.critical_error` | Helper->GUI | A background goroutine exceeded the `goSafe` restart budget; tunnel state may not match reality. The GUI surfaces this via a banner/toast. |
| `event.settings_changed` | Helper->GUI | Broadcast whenever a setting changes over IPC (`SettingsChangedPayload`), keeping other clients — e.g. the GUI after a `wireguide ctl set` — in sync |
| `event.network_changed` | Helper->GUI | The primary (non-VPN) interface changed; the GUI rescans the watch folder (empty payload). Older helpers never send it |
| `event.quit` | Helper->GUI | Helper asks the GUI to quit (relays `Helper.RequestQuit` from `wireguide ctl stop`) |

### Key Request/Response Types

| Type | Used By | Notes |
|------|---------|-------|
| `ConnectRequest` | `Tunnel.Connect` | `Config`, `CheckStored` (reject a config that no longer matches the saved profile) |
| `DisconnectRequest` | `Tunnel.Disconnect` | Optional `TunnelName`; empty = disconnect every active and cached tunnel and withdraw pending restores (all are latched as manual Off) |
| `RenameRequest` | `Tunnel.Rename` | `OldName`, `NewName` |
| `DeleteRequest` | `Tunnel.Delete` | `TunnelName`, `Disconnect` (CLI: tear down first instead of rejecting an active tunnel) |
| `PingResponse` | `Helper.Ping` | `Version`, `AppVersion`, `PID`, `GUIAttached`, `WantedTunnels` |
| `SetTunnelBackendRequest` | `Network.SetTunnelBackend` | `Backend string` |
| `ActiveTunnelsRequest` | `Tunnel.ActiveTunnels` | Optional `AwaitIdle string` for a watched edit |
| `ActiveTunnelsResponse` | `Tunnel.ActiveTunnels` | `Names []string`, `WantedTunnels []string` |
| `SetPinInterfaceRequest` | `Network.SetPinInterface` | `Enabled bool` |
| `SetHealthCheckRequest` | `Monitor.SetHealthCheck` | `Enabled bool` |
| `SetLogLevelRequest` | `Helper.SetLogLevel` | `Level string` |
| `MultiStatusResponse` | `Tunnel.Status` | Aggregate state + per-tunnel `[]ConnectionStatus` |
| `ReportSSIDRequest` | `Wifi.ReportSSID` | `SSID string` |
| `WifiSSIDPayload` | `event.wifi_ssid` | `OldSSID`, `NewSSID` |
| `AutoConnectPayload` | `event.auto_connect` | `TunnelName string` |
| `AutomationSkippedPayload` | `event.automation_skipped` | `TunnelName`, `Reason` |
| `ForcedDisconnectPayload` | `event.forced_disconnect` | `TunnelName`, `Reason` |
| `RecoveryWarningPayload` | `event.recovery_warning` | `TunnelName`, `Detail` |
| `AutomationPreviewResponse` | `Automation.Preview` | Network context, `Settled`/`SettleRemainingSec`, per-tunnel `AutomationTunnelDecision` (`Held`, `Latched`, `Blocked`, evaluated rule) |

## Error Handling

### Typed Errors

```go
type TunnelError struct {
    Kind    ErrorKind  // ErrAlreadyConnected, ErrNetwork, ErrTimeout, etc.
    Message string
    Cause   error
}
```

Frontend can type-assert `ErrorKind` to show different UI for "already connected" vs "DNS failed" vs "timeout". Multi-tunnel adds `ErrFullTunnelConflict` (two full-tunnels conflict) and `ErrTransitionInProgress` (another connect/disconnect in flight for the same tunnel name).

### Crash Recovery

Two separate files survive a helper crash:

- **Per-tunnel crash journals** — `{dataDir}/tunnel-states/<name>.json`
  (`ActiveTunnelState`, `internal/tunnel/recovery.go`), written atomically
  with mode 0600. `connectPhases` writes the journal before the first
  network change (interface, table/fwmark, kernel ifindex), again before DNS
  changes (DNS mode, endpoint routes), and once more after DNS with the
  original per-service DNS/search snapshot. A legacy
  `{dataDir}/active-tunnel.json` is still read when no per-tunnel journal
  exists, and is deleted after recovery.
- **Desired intent** — `{dataDir}/desired-tunnels.json`
  (`internal/helper/desired_store.go`): wanted tunnels, kill-switch/DNS
  protection intent and watchdog blocks. It is restored only when it was
  written during the current boot (see
  [Lifecycle](#lifecycle-applied-at-connect-time-not-at-boot)).

On helper start, `RecoverFromCrash`:

1. Resolves Linux kernel-link intents (`kernel-link-intents/`), deleting only links that are still provably ours
2. Sweeps stale split-DNS resolver keys, whether or not a journal exists
3. For each journal, with a fresh platform manager: removes split DNS, restores routing state (table/fwmark) and endpoint routes, restores DNS from the pre-modification snapshot (falling back to a DHCP reset only for global-DNS tunnels), removes stale routes and the stale UAPI socket. The endpoint routes are the throw routes on Linux and the bypass host routes on Windows, where each entry holds the endpoint, the adapter LUID and the gateway that `DeleteIpForwardEntry2` needs
4. Cleans firewall rules through the helper's own firewall instance
5. Clears only the journals whose recovery fully succeeded; failed ones stay for the next start

### Panic Recovery

All background goroutines wrapped in `goSafe()` (`internal/helper/background.go`) — recovers panics, logs stack trace, restarts up to 5 times after a 0.5–1.5 s jittered delay, then broadcasts `event.critical_error`. IPC connection handlers individually wrapped to prevent one bad RPC from crashing the helper.

## Update Flow

| Install method | Update mechanism |
|---------------|-----------------|
| Homebrew | `brew upgrade --cask --greedy wireguide` (GUI triggers; `HOMEBREW_NO_AUTO_UPDATE=1` since the checker already knows the target version) |
| macOS zip (bundle in a user-writable folder) | Download → verify → extract with `ditto` next to the running bundle → check bundle id / version / `codesign --verify` → rename-swap (rollback on failure) → relaunch |
| Windows NSIS install (`uninstall.exe` beside `wireguide.exe`) | Download → verify → run the installer elevated and silent (`/S /D=<install dir>`) via a hidden PowerShell waiter that relaunches the app non-elevated |
| Linux `.deb`/`.rpm` (package manager owns the files), portable / dev binaries, translocated or read-only bundles | Opens GitHub Releases page in browser |

The Windows installer and uninstaller first run `wireguide ctl stop` when
WireGuide is running, so the app disconnects its tunnels and removes their
routes itself. `taskkill /F` follows for whatever is still running, because
Windows locks the image of a running exe. A helper that is only killed leaves
its bypass route behind until the next helper start runs crash recovery.

Direct-download updates go through `update.Apply`: the release is re-fetched in
the backend (the frontend only supplies the version the user approved), the
asset is checked against `SHA256SUMS`, and `SHA256SUMS.sig` must verify against
the Ed25519 key baked into production builds (`-tags production`); dev builds
without a key fall back to checksum-only per `require_signed_dev.go`. Any
verification failure aborts with an error — it never degrades to the Releases
page or to an unverified install. `Install` re-hashes the file right before use
(on Windows under a share-deny-write handle held across the UAC launch) and
checks the artifact's own version (Windows PE version resource, macOS
`CFBundleShortVersionString`) against the release tag, because the signed
`SHA256SUMS` uses version-less asset names.

The Homebrew path is verified, not trusted: after `brew` exits 0, the installed
bundle's `CFBundleShortVersionString` is compared against the release version and
a mismatch is surfaced as an error (a cask marked `auto_updates`, or an upgrade
that silently no-ops, can otherwise "succeed" without installing anything —
issue #38). Progress phases are emitted to the GUI as `update_progress` events,
and a Homebrew 6 `untrusted tap` failure triggers `brew trust` + one retry.

Homebrew cask `uninstall` block only quits the app (no sudo). Helper cleanup is in `zap` (full removal only). This allows `brew upgrade` without sudo.

## Storage Layout

`storage.GetPaths` (`internal/storage/paths.go`) picks per-OS directories:

| | User config (`ConfigDir`) | Logs (`LogsDir`) | Helper data (`DataDir`) |
|---|---|---|---|
| macOS | `~/Library/Application Support/wireguide` | `~/Library/Logs/wireguide` | `/Library/Application Support/wireguide` |
| Linux | `$XDG_CONFIG_HOME/wireguide` (default `~/.config`) | `$XDG_DATA_HOME/wireguide/logs` | `/var/lib/wireguide` |
| Windows | `%APPDATA%\wireguide` | `%APPDATA%\wireguide\logs` | `%PROGRAMDATA%\wireguide` |

User directories are created 0700. `ConfigDir` holds `config.json`
(settings and automation rules), `history.json` and `update.json`;
`ConfigDir/tunnels/` holds `<name>.conf` (0600) with a `<name>.meta.json`
sidecar (for example `PingHealth`), guarded across processes by
`.imports.lock`. The root helper reads the invoking user's `config.json` and
tunnels directly. `DataDir` holds the helper's crash journals, kernel-link
intents and `desired-tunnels.json`.

`TunnelStore.Addresses` (`storage/tunnel_addresses.go`) caches each saved
tunnel's `[Interface] Address` list and reparses a file only when its
identity, modification time, size or mode changes. It backs the editor's
duplicate-Address lint and the address-conflict check.

## Logging

The helper's broadcast handler and the GUI's log handler share
`logfmt.AppendAttr`, which renders slog attributes (groups flattened to
dotted keys) into the flat lines of the log viewer. Helper records arrive as
`event.log`; GUI records are emitted to the viewer directly (buffered until
Wails is bound) and also written to stderr.

wireguard-go lines from userspace engines go through a per-engine limiter
(`internal/tunnel/wglog.go`). Each line carries `component=wireguard-go` and
`iface=<name>`. Identical lines (same format key; UAPI errors by text,
per-peer lines by peer) within 60 s of the last written one are counted, not
formatted. The count rides on the next written line, or a flush writes it as
`suppressed_repeats=N`. One timer serves all keys, and close flushes
everything.

Helper log files (`internal/logrotate`):

- **macOS** — `/var/log/wireguide-helper.log`, rotated in-process at 10 MiB
  with 5 numbered siblings, mode 0640. launchd's raw stdout/stderr capture
  (`/var/log/wireguide-helper.stderr.log`) is not rotated but is tightened to 0640.
- **Windows** — `<DataDir>\helper-stderr.log` (rotated the same way) plus a
  raw panic log, only when `WIREGUIDE_HELPER_STDERR=1`.
- **Linux** — stderr only.

## Diagnostics

`internal/diag` runs in the unprivileged process (GUI or CLI) unless noted:

- **Conflicts** — `CheckConflicts` scans existing WireGuard-like interfaces
  (WireGuide, Tailscale, WireGuard, unknown) for overlapping AllowedIPs and
  merges IPv4/IPv6 duplicates. macOS and Linux recognise them by name,
  Windows by adapter type and driver. `AddressConflicts` and
  `ActiveAddresses` report active WireGuide tunnels sharing an interface Address
  (`Owner: "address"`). `TunnelService.CheckConflicts` combines both; a
  failed scan never blocks a connect.
- **DNS leak test** — resolves a random `.invalid` name through every
  configured system resolver in parallel and flags non-tunnel resolvers that
  answer. Split-DNS tunnels add per-domain `DomainCheck` results: `registered`
  (a tunnel resolver owns the domain), `other`, `mdns` or `absent`.
- **Resolve** — resolves one name with the system resolver. On macOS it also
  reports which resolver and `MatchDomain` the system routes the name to.
  Failures carry an `ErrorCode`: `invalid_name`, `not_found`, `timeout` or
  `lookup_failed`.
- **Routes** — `GetRoutingTable` for the OS routing table.
- **Ping** — `PingEndpoint` with a 15 s bound. The helper also uses it for
  the latency shown in status.

**Tray connect hand-off**: the tray runs the same conflict check as the
window (`internal/gui/tray.go`). It cannot show the warning dialog, so with
conflicts it shows the window and emits `connect_request`. `App.svelte` then
runs its normal connect flow, which re-checks and opens the conflict dialog
unless one is already open for another request. Without conflicts the tray
connects directly.

## CLI (`wireguide ctl`)

`wireguide ctl …` (`internal/cli`) is a third IPC client, like `tailscale`
alongside `tailscaled`. It talks to the already-elevated helper with a
transient client, so it needs no per-command sudo and never acts as the
GUI's control connection. Commands cover app start/stop (`stop` relays
`Helper.RequestQuit` → `event.quit`), status/list, connect/disconnect,
import/rename/delete, automation rules and preview, settings (`set
killswitch|dns-protection|healthcheck|pin-interface|loglevel`, broadcast as
`event.settings_changed`), `dnsleak`, `routes` and `install-skills` for
coding agents.

## Design Decisions

### Why wireguard-go instead of NetworkExtension?

| | wireguard-go | NetworkExtension |
|---|---|---|
| Platforms | macOS, Windows, Linux | Apple only |
| Kill switch | Full control (pf/nftables/WFP) | Limited (on-demand rules) |
| Sleep/wake | Custom handler | Commented out in Passepartout |
| App Store | Not possible | Required |
| Root required | Yes (TUN device) | No (sandboxed) |

WireGuide chose wireguard-go for cross-platform support and full control over networking. The tradeoff is requiring root and not being distributable via App Store. The optional kernel backends (WireGuardNT, the Linux module) keep the same helper, firewall and routing model; only the data plane changes.

### Why Go + Wails instead of Swift/Electron?

- **Go**: same language as wireguard-go, no FFI overhead, single binary
- **Wails v3**: native webview (not Chromium), ~15MB binary vs ~150MB Electron
- **Svelte**: smallest bundle size among major frameworks, no virtual DOM

### Why pf anchors instead of modifying main ruleset?

macOS Tahoe's `pfctl -sr` outputs `scrub-anchor` directives that cause syntax errors when re-loaded. Using anchors avoids touching the main ruleset entirely — the `com.apple/*` wildcard evaluates our rules automatically.


### Independent review follow-up (2026-10-15)

The [Claude review of 68fdca0](analysis/claude-integration-review-20261015.md)
found additional omissions; the [disposition](analysis/claude-review-disposition.md)
records the fixes. Firewall snapshots now use manager lifecycle state rather
than wgctrl telemetry; a failed stats query cannot erase a live permit. DNS
intent is loaded before background workers start. Cached wanted transports
keep the helper alive during retry gaps and are exposed through IPC 1.3 so
headless recovery can be stopped from the CLI. Legacy connect locks unwind
on panic. Signal shutdown reserves part of its deadline for parallel best-
effort firewall/DNS fallback; stalled OS commands can still outlast that cap,
so recovery journals remain necessary.

PF enforcement is checked by the safety net and restored after an external
PF disable. Invalid same-boot tokens do not wedge release. DNS permits cannot
open off-tunnel exceptions through the kill switch on macOS/Windows; Windows
KS activation and DNS narrowing commit in one transaction. WFP IDs and flags
are updated only after commit. Mixed DNS diagnostics evaluate default and
supplemental resolvers separately and retain both leak and incomplete-check
results. Manual overrides use positive evidence of a network change; missing
ARP and IPv6 prefix churn do not clear an explicit Off.

## Review follow-up: profile and event ownership (2026-10-15)

IPC 1.4 adds `Tunnel.Delete`. Like rename, deletion executes under the
helper's `connectMu`: checking the active set and removing the config cannot
be interleaved by automation or recovery. GUI deletion rejects an active
transport. CLI deletion explicitly disconnects first and withdraws pending
recovery intent. It uses a reachable headless helper too. Offline local
removal is permitted only when the socket/pipe is absent or refuses a
connection; timeout, permission and protocol failures do not authorize it.
The GUI setup path upgrades helpers with older protocol minors even when
the app version string is unchanged. Background recovery requests reopening
for setup instead of authorizing an upgrade itself.

Config and metadata mutations share the existing `.imports.lock` across
processes. A metadata update verifies the config inside that lock. Paired
config/metadata reads use it too; individual atomic snapshots remain cheap
reads. A lock first created by a Unix root helper belongs to the user profile
directory's owner. New profiles start with fresh metadata rather than
inheriting an orphan from an earlier deletion.

IPC event setup has a separate bounded context and an immutable
connection/handler pair per subscription. Replacement and client shutdown
close the previous stream. The existing GUI health tick repairs an event-only
failure while retaining the working control connection. GUI history changes
are serialized and stop accepting status events once shutdown closes history.
Shared status and operation error types live in `domain`; `reconnect` depends
on those types and its consumer-owned manager interface, not the engine package.


### Firewall suspension during reconnect

The current helper policy suspends kill switch and DNS protection during tunnel
reconstruction so endpoint resolution and interface replacement can proceed.
This creates an unprotected interval, including for other connected tunnels.
Atomic replacement of an individual backend ruleset does not remove this
higher-level policy gap. Preserving a default blockade while permitting only
bootstrap DNS and endpoint UDP requires a separate cross-platform policy change;
it must preserve multi-tunnel ownership and failure recovery.


### Model and adapter boundaries

`internal/automation` owns condition evaluation, legacy rule migration and
settling. It uses only the standard library. `internal/wifi` owns OS detection
and monitor lifetime; storage and CLI rule consumers do not import that adapter.
`internal/version` supplies build identity without the update downloader.

Helper intent persistence, pending restore and startup orchestration live in
`desired_store.go`, `pending_restore.go` and `restore.go`. Linux and Windows
network adapters separate DNS and routing in the same platform package.

GUI preferences use optional-field `SettingsPatch` writes under the settings
file lock. Saving a preference never replaces another writer's automation
rules. A failed live apply retains saved intent and exposes a retryable error.
Profile rename/delete return a structured warning if the committed file change
succeeds but automation migration fails.

The helper retries failed DNS cleanup while retaining its original baseline and
crash journal under a separate retired-record identity. Failed cleanup does
not block new connections or let a same-named profile overwrite its predecessor's
journal. Retired work runs only when no transport is active; failed startup
recovery also preserves its original baseline. All active macOS global-DNS
monitors track the same resolver union.
Linux interface DNS contributions are withdrawn even when siblings remain.

The macOS GUI reservation uses the OS private per-user temporary directory,
independent of TMPDIR. A new binary first contacts an old reservation when a
pre-migration binary is still running, including after an in-place bundle update.

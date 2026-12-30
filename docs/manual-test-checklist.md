# Manual Test Checklist

Things that can't be reasonably automated and must be verified by hand
before considering the related feature done. Items here are added when
shipped without end-to-end verification — clear them out as you walk
through each one.

The [2026-10-21 execution report](analysis/macos-native-verification-20261015.md#full-application-verification--2026-10-21)
records current macOS results and remaining hardware limits. Older combined
platform checkboxes below are not a claim that those completed macOS cases
still lack evidence; they also include Windows and unavailable hardware.

## Phase 4 — Automation rules (helper-side, issue #12)

Rule evaluation lives in `internal/helper/wifi_rules.go`
(`reevaluateAutomation`); the rule model + engine live in
`internal/automation/automation.go` (`Evaluate`/`EvaluateDetailed`); rule data lives in
`Settings.Automation` (`internal/storage/settings.go`). Legacy
`Settings.WifiRules` is migrated once on first read. The helper evaluates
rules itself. Verify with the window open and after closing it to the tray.
Explicit Quit (Cmd+Q) now shuts down the helper and its tunnels; it is not a
background-automation mode. Manual Connect/Disconnect overrides rule actions
until the override is cleared; check `ctl automation` for that latch.

Rules can be authored in the GUI (tunnel detail → **Automation**) or from
the CLI (`wireguide ctl automation add/rm/rules`). The read-only preview
`wireguide ctl automation` prints the current network context (SSID,
gateway MAC, physical IPs) and each tunnel's decision — use it to check
expectations without reading logs.

Helper logs: macOS `sudo tail -f /var/log/wireguide-helper.log
/var/log/wireguide-helper.stderr.log` (root-only, mode 0640); Windows only
with `WIREGUIDE_HELPER_STDERR=1`, under the helper data directory; Linux has
no helper log file. The in-app **Logs** view streams helper logs on every
platform.

Semantics reminder: rules are evaluated top to bottom, first matching
concrete condition wins (a `none_match`/`else` rule is the fallback);
order = priority, and a rule can connect OR disconnect regardless of how
the tunnel was brought up — except while a manual override is latched for
the current network. Negated (`is not`) rules hold until the input is known
and the network has settled.

### Connect on a network (SSID)
- [ ] Add `connect` when `ssid:<current-wifi>` for a tunnel with no manual
      Off override; rejoin/stay on that SSID. **Expected**: helper log
      `automation: rule connect ... reason=ssid-change`, tunnel up within
      ~6s. Confirm with `ctl automation` (decision=connect).
- [ ] Repeat after closing the window to the tray, with the app still
      running. The rule must still fire; `ctl status` confirms.

### Disconnect on a specific network (gateway MAC)
- [ ] On the target network, capture its gateway MAC (`ctl automation`
      shows `gateway-mac=`), add `disconnect` when `mac:<that-MAC>`.
- [ ] Clear any manual On override; **Expected**: helper log
      `automation: rule disconnect ... reason=network-change` (macOS, within
      a few seconds) or `reason=poll` (Windows/Linux, within 30s), and the
      tunnel goes down. Verify the MAC match is separator/case-insensitive
      (dash/upper-case forms match).

### Subnet condition + Ethernet
- [ ] Add `disconnect` when `subnet:<your-current-CIDR>` for a connected
      tunnel without a manual On override (Ethernet needs no SSID).
      **Expected**: it disconnects. On macOS this fires via the route
      monitor instantly; on Windows/Linux within the 30s poll.

### Priority / conflict
- [ ] Add two rules that both match now with opposite actions (e.g.
      `disconnect ssid:X` and `connect else`, or two matching concrete
      conditions). **Expected**: the top rule wins. Reorder (GUI drag, or
      `rm` + `add`) and confirm the result flips.

### Rule edits without restart
- [ ] Edit rules (GUI or `ctl automation add`) while connected to a
      network. **Expected**: within ~2s the helper logs `automation rules
      changed; re-evaluating` and applies the edit, no restart. Changing an
      unrelated setting (theme) must not trigger it.

### Negative cases
- [ ] A tunnel with NO rules is never auto-touched (connect it manually;
      it stays up across network changes).
- [ ] A malformed MAC/CIDR rule never matches (and the GUI flags it red);
      it doesn't crash or affect other rules.
- [ ] Wi-Fi off / on Ethernet with only SSID rules — those rules simply
      don't match (SSID is empty); nothing happens.

## Shared interface Address (issues #79, #86)

Checked on macOS 26.3.1 (2026-12-11) with test tunnels whose peers do not
exist. Windows and Linux share the same Go and frontend code.

- [x] With tunnel A active, connect tunnel B with the same `Address` from the
      CLI. **Expected**: `warning: active tunnel A uses the same Address: …`,
      and B connects.
- [x] Edit B: saving without changing `Address` shows no notice; changing it
      shows "… shares Address … with A".
- [x] Connect B from the tray. **Expected**: the tray does not connect; the
      window shows the "Shared interface Address" dialog (GUI log `tray
      connect has conflicts; asking in the window`). "Disconnect A and
      Connect" stops A, then connects B. A second tray request while the
      dialog is open is ignored. A tunnel without conflicts still connects
      directly from the tray.
- [ ] Route overlap only (no shared Address): the "Overlapping network
      routes" dialog appears and Connect Anyway works.

## DNS tools (issues #80, #87)

- [x] Split-DNS tunnel (`DNS = <resolver>, ~domain`): `scutil --dns` shows a
      resolver for the domain while connected and none after disconnecting.
      The leak test (GUI and `ctl dnsleak`) reports the domain as registered.
      A missing domain shows as not registered and `~local` as mDNS.
- [x] Try a name in a split domain with an unreachable resolver: "No answer
      within 3 s · routed to <resolver> (~domain)".
- [ ] Try a name that resolves: addresses are listed with the resolver. An
      unknown name shows "No addresses found"; an invalid one shows "Invalid
      host name".
- [ ] Point another resolver at the split domain: the test reports "other
      resolver".
- [ ] Full-DNS tunnel: "No DNS leak detected"; with a foreign resolver
      answering, the leak is reported.

## wireguard-go log rate limiting (issues #82, #89)

- [x] Connect a tunnel whose endpoint is unreachable. **Expected**: the
      first `[wg:<iface>] … Failed to send handshake initiation` warning is
      logged with `component=wireguard-go iface=<iface>`. Identical lines
      within 60 s are held back, and the next one carries
      `suppressed_repeats=N`. A reconnect starts unlimited.

## Helper restart recovery

- [x] Stop the helper while the app runs (`Helper.Shutdown` over IPC, or
      kill it). **Expected**: the GUI brings it back without an
      administrator prompt, and the Logs view keeps streaming.
- [ ] Repeat while a tunnel is connected: the tunnel list and statistics
      resume, and wanted tunnels are restored (issue #44).
- [ ] During the outage, Connect shows that the VPN service is
      reconnecting.

## Wi-Fi name and Location Services (macOS, issues #81, #88)

The issue #97 active-Wi-Fi validation was completed on 2026-12-12; see
[the validation record](macos-wifi-validation.md). The broader permission
states and rule-action checks below retain their actual verification status.

- [ ] For each state (not determined, denied, Location Services off,
      restricted): the banner shows the matching text, and "Open Settings"
      is absent for restricted. Granting permission hides the banner and
      the SSID reaches the helper without a restart.
- [x] Hiding the window pauses the banner's polling; showing it re-checks.
- [x] After a helper restart, `ctl automation` shows the SSID again without
      changing networks.
- [ ] While permission is missing, `ctl automation` shows the SSID as
      unknown and `is not` SSID rules hold.

## Endpoint loop protection (issue #49, macOS and Windows)

These checks remain pending. Loopback integration tests exercise the real
WireGuard engine and UDP transport, but do not exercise a remote VPN peer,
native Windows interface binding, or physical network changes.

- [ ] With a real peer, verify split tunnel, IPv4 full tunnel and dual-stack
      full tunnel. Sustain a fast one-way upload; the watchdog must not
      disconnect merely because receive traffic is low.
- [ ] Switch Wi-Fi/Ethernet and disable/re-enable the physical connection.
      Verify recovery, the endpoint's physical forwarding path, and absence
      of recursive outer traffic. Include an IPv4-only underlay.
- [ ] On macOS, remove an owned endpoint bypass while keeping the same
      gateway. Verify safe route repair; if repair fails, outer sends must
      remain blocked until forwarding is verified or the tunnel is stopped.
- [ ] On Windows, change the listen port while connected. Verify native
      socket interface binding survives socket recreation. Disconnect under
      sustained upload and confirm shutdown completes.
- [ ] With two tunnels and DNS protection/kill switch enabled, stop one via
      the watchdog. Verify the other tunnel's traffic and DNS still work,
      while the stopped tunnel's permits and DNS rules are removed.
- [ ] After a forced disconnect, exercise network rules, sleep/wake and a
      helper restart. The stopped tunnel must stay blocked from automatic
      reconnect; a successful manual connect must clear the block.
- [ ] Disconnect the last tunnel and exit the helper. Verify system DNS,
      endpoint routes and firewall rules are restored to their prior state.

## macOS menu bar (issues #45 and #46)

The standalone Cocoa fixture passes on macOS 26.3.1: persistent menu,
action dispatch, template image, badge click passthrough, disabled emphasis
and cleanup. These target scenarios still need hardware verification:

- [ ] On macOS 27, open the menu with left/right click and keyboard; repeat
      after selecting a tunnel and after dismissing the menu.
- [ ] On two displays with different light/dark wallpapers, change the
      focused display. Compare glyph contrast and inactive emphasis with
      Apple's menu-bar icons in both connected and disconnected states.
- [ ] Verify the green connected badge, absence of a persistent background
      box, and VoiceOver's connection-state announcement.

## macOS native networking follow-up (2026-10-15)

[Execution report](analysis/macos-native-verification-20261015.md) records
passed native split-route IPv4/IPv6 traffic, macOS resolver dispatch, DNS/KS
packet enforcement, PF repair/coexistence, system launchd crash restoration
and product cleanup. Forced-disconnect tests inject the event and validate
real teardown/block persistence; genuine recursive-route detection and remote
full-tunnel tests above remain unchecked. Actual sleep/wake was deferred by
the user. The test runner is `scripts/macos_native_live_test.py`.

`TestPinnedBypassLive` checks against the real kernel that the VPN server
route stays on the chosen adapter, moves to another one, and blocks during an
outage. It uses virtual adapters and documentation addresses, so it does not
touch the default route:

```sh
go test -c -o /tmp/wireguide-network.test ./internal/network
sudo WIREGUIDE_TEST_MACOS_LIVE=1 /tmp/wireguide-network.test -test.run TestPinnedBypassLive -test.v
```

- [ ] With Wi-Fi and Ethernet on the same router, turn on "Pin VPN server
      route" and connect a full tunnel. Unplug Ethernet, then plug it back in.
      The tunnel must recover each time.

## macOS sleep/wake follow-up (2026-10-21)

[Completed execution report](analysis/macos-native-verification-20261015.md#completed-sleepwake-results):
actual Sleep/FullWake with an ordinary connected VPN, with DNS protection
and kill switch enabled, and with a manually disconnected VPN while the
kill switch stays enabled. Automatic recovery, post-wake resolver filtering,
continued manual-Off/physical blockade and interactive GUI response passed.
An exposed combined-protection PF ordering defect was fixed and retested
with live packets and the protected sleep cycle. Earlier sleep deferrals
above describe the earlier runs; overnight standby and lid-close remain
outside these short, software-triggered cycles.

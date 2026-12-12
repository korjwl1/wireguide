# macOS Wi-Fi SSID validation — issue #97

## Environment

- Date: 2026-12-12 (Asia/Seoul).
- Host: macOS 26.4.1, Apple Silicon, active Wi-Fi on `en0`.
- Source: `b15c5c864b148e9a75b7ae16d7ff94836535120c` (`main`).
- App: production-tagged, ad-hoc signed 0.7.0 bundle, Go 1.26.12.
- The bundled and installed helper hashes matched before validation.
- No tunnels were connected and no automation rules were configured.
- The follow-up roam used two saved SSIDs on the same router and gateway.
  SSIDs and network addresses are omitted from this record.

## Results

| Check | Result | Evidence / scope |
| --- | --- | --- |
| Current SSID reaches the helper | Passed | `ctl automation` reported the connected SSID, `primary=en0`, `wifi=true`, `online=true`. |
| Permission banner before grant; SSID arrives without relaunch | Passed for denied → authorized | With WireGuide's own Location Services permission disabled, the automation editor showed the denied-state banner and the helper received an empty SSID. Re-enabling permission triggered the GUI's resend, restored the SSID and dismissed the banner in the same GUI process. |
| Hidden window pauses permission polling; showing resumes it | Passed | Debug binding logs contained 14 checks before hiding, zero during the measured 35.772-second hidden interval, and 65 after showing before the grant phase. The first resumed check completed 0.456 seconds after the show request. |
| Switch to a different SSID | Passed state checks | A same-router SSID round trip was observed by the helper without restarting the GUI or helper. The outbound change emitted both `event.wifi_ssid` and `event.automation_changed`. No automation rules were configured, so actual rule-driven tunnel actions were not tested. See the roam observations below. |
| Helper restart preserves SSID reporting | Passed | After `Helper.Shutdown`, the helper PID changed, the GUI attached again, and the same SSID was reported within 3.32 seconds. The GUI was not relaunched and the network did not change. Preview probes can activate the launchd-owned socket. |
| Turn Wi-Fi off, then restore it | Passed with CLI fix | The GUI reported an empty SSID and the helper reported offline. The corrected CLI displayed `ssid=(none)`, `wifi=false`, `online=false`. Re-enabling Wi-Fi restored the same SSID within about 10 seconds; the GUI and helper remained running. |
| Memory during repeated CoreWLAN polling | Passed bounded observation | The denied-permission run recorded 85 `CheckSSIDPermission` completions. Across a 3-minute sample window, GUI RSS ranged from 49.61 to 56.31 MiB (first 52.86, last 53.69 MiB); the final minute ranged from 53.69 to 55.06 MiB without sustained growth. A separate 6-minute authorized/event-driven run ranged from 33.05 to 48.77 MiB (first 41.52, last 33.73 MiB). These are short RSS observations, not a long-duration allocation/leak analysis. |

## Permission and visibility procedure

Only WireGuide's per-app Location Services switch was changed; the
system-wide switch and other apps' permissions were left alone. After
disabling that switch, the original `main` test bundle was launched and
its automation editor opened. Both its banner and status line reported
`denied`; the helper preview contained an empty SSID while still online
on the Wi-Fi primary interface.

The native close button hid the editor without destroying it. The app
remained alive as an accessory with no visible window. Its existing
single-instance activation transport then showed the same editor again.
The binding logs establish that permission polling paused and resumed.

When permission was re-enabled, the GUI logged
`re-sent SSID after Location Services was allowed` at 23:08:51.713, and
the helper logged the SSID update at 23:08:51.747. The next permission
check completed with `authorized` and `has_permission=true` at
23:08:53.096. The banner disappeared and the editor displayed the
current network. The GUI PID remained unchanged across the grant.

Fresh `not_determined`, managed `restricted`, and system-wide disabled
states were not exercised live. Their mapping tests passed, but the
broader multi-state manual checklist remains open. No actual negated
automation rule was configured during this run.

## Same-router SSID roam follow-up

The two saved SSIDs share a gateway MAC. Selecting the second SSID in
System Settings successfully changed the helper's SSID while it remained
online on `en0`. A subscriber recorded `event.wifi_ssid` at 23:13:48.744,
followed by `event.automation_changed` at 23:13:48.746. This verifies that
SSID changes reach the helper and trigger re-evaluation even when the
router identity stays the same.

The initial `networksetup -setairportnetwork` attempt failed to join; its
exit code was zero despite an error in stdout. The successful switch used
the saved network's Connect action in System Settings. The return attempt
first lost association and rejoined the second SSID; the original SSID
was subsequently confirmed in both System Settings and the helper's live
preview. The event observer expired before that final return, so no
return latency is claimed. Final state snapshots confirmed that the GUI
and helper PIDs were unchanged across the roam and user settings were
unchanged. The original SSID was restored.

When attempting to collect GUI logs after the round trip, the window
was blank and exposed no HTML accessibility content. The GUI still
reported SSIDs successfully. A stable-network relaunch restored the UI.
There was no UI snapshot immediately before roaming, so this observation
does not establish whether the blank window was caused by startup or by
the network change. A screenshot and process-specific macOS logs were
saved locally. Ten subsequent launches each waited for the application UI
to render and all passed (1.60–2.28 seconds for the observation steps).
The blank-window observation was not reproduced and is not treated as a
confirmed defect; no UI recovery fix is claimed here.

## CLI defect found during validation

The unmodified CLI printed `wifi=true` after Wi-Fi was powered off, even
though the SSID and primary interface were empty and `online=false`.
The helper deliberately uses `PrimaryIsWiFi=true` as a conservative
placeholder when it cannot identify the primary interface, so negated
SSID rules remain held. It does not prove that Wi-Fi is connected.

`internal/cli/automation.go` now displays `wifi=false` while offline and
`wifi=unknown` when online without an identified primary interface. A known
online interface keeps its detected Wi-Fi value. Automation evaluation and
the IPC payload are unchanged. The Wi-Fi power cycle was repeated using
the corrected CLI against the original `main` GUI and helper.

## Automated checks

- Frontend: `npm ci`, `npm test` (106 passed), `npm run build`, using Node 26.15.0.
- `go test -race ./internal/wifi ./internal/gui ./internal/ipc` passed.
- `go test -race ./internal/cli` passed after the CLI fix.
- `go vet ./...` passed.
- Production-tagged build and bundle signature verification passed.

Local raw observations and the test app are under the ignored
`bin/issue97/` directory. These include private host/network data and are
not part of the repository record.

Wi-Fi and WireGuide's Location Services permission were restored to on.
The log level was restored to `info` after exporting the evidence. The
original `main` test GUI was relaunched after validation to apply that
log level; this cleanup restart occurred after the grant test completed.

The applicable issue #97 Wi-Fi checks are complete. Actual rule-driven
tunnel actions were not exercised because there were no configured rules.
The broader permission-state checklist retains the live checks not
performed on this host, as described above.

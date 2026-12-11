# Code Signing Policy

This document describes how Windows binaries published by the
`korjwl1/wireguide` project are signed, who can request a signature,
and what the integrity guarantees are. Required by SignPath Foundation
for projects using their free OSS code-signing service.

## Scope

The signing policy applies to the Windows NSIS installer artifacts:

- `WireGuide-windows-amd64.exe`
- `WireGuide-windows-arm64.exe`

macOS and Linux artifacts are not in scope (macOS uses ad-hoc signing
via `codesign`; Linux ships unsigned).

## Roles

WireGuide is currently maintained by a single person. The same
individual fulfills the three SignPath-required roles:

| Role | Filled by |
|------|-----------|
| Committer (writes code, tags releases) | korjwl1 |
| Reviewer (audits the change before release) | korjwl1 |
| Approver (authorizes the signing request) | korjwl1 |

If additional maintainers join the project, the table will be updated
and signing approval will become a two-person process (the committer
of a release cannot also approve its signing).

## Signing approval workflow

Every signing request requires explicit human approval from an
Approver before SignPath issues the signature. This is enforced at
the SignPath policy level (`release-signing` policy, `Manual approval
required: yes`); the workflow that uploads the unsigned artifact
cannot trigger a signature without a separate, interactive approval
step in the SignPath portal.

While the project has a single maintainer, that maintainer reviews
the diff between the previous release tag and the current one before
issuing approval, and signing is deferred until that review is
complete. The single-maintainer exemption is acknowledged with
SignPath Foundation; if the project gains additional maintainers,
the policy moves to two-person approval (the release Committer
cannot also be the Approver for that release's signing request).

## Account security

All maintainers with signing-approval access have multi-factor
authentication enabled on:

- Their GitHub account (used for repository write + release tagging)
- Their SignPath account (used for signing approval)

GitHub MFA enforcement is also configured at the organization /
repository level so that the requirement cannot be silently relaxed.
Loss of an MFA device for the sole maintainer triggers the SignPath
emergency-access procedure (key revocation + new project enrollment),
not a recovery workaround.

## Privacy &amp; data handling

WireGuide does not transmit telemetry, analytics, crash reports, or
configuration content to the maintainer, SignPath, or any third party.
WireGuard tunnels carry only the peer traffic the user has explicitly
configured; nothing about the user's machine, session, or usage is
exfiltrated as a side effect.

The application initiates two classes of outbound HTTP requests that
are NOT triggered by a tunnel:

1. **Update check.** A background scheduler queries the GitHub
   Releases API for this repository's latest tag — once at startup
   (after a 30-120 s jittered delay) and approximately every 24
   hours thereafter, plus an opportunistic recheck when the window
   regains focus after 4+ hours of idle. The request carries no
   identifying payload beyond the standard HTTP user-agent and
   what GitHub's public API logs by default (caller IP). Users can
   disable this entirely in Settings ("Check for updates
   automatically"); when disabled, no scheduled HTTP request fires.
   A failed check retries after 5-7 minutes, then every 25-30
   minutes.
2. **Manual update**. When the user clicks "Check for updates" or "Update"
   in the Updates UI, the application fetches the release feed and,
   for "Update", downloads the new installer / .app bundle directly
   from `github.com/korjwl1/wireguide/releases/...`. Both are
   user-initiated.

No third-party domains beyond `api.github.com`,
`github.com/korjwl1/wireguide` and the GitHub hosts that release
downloads redirect to (`objects.githubusercontent.com`,
`release-assets.githubusercontent.com`, `codeload.github.com`) are
contacted by the application itself. Redirects to any other host are
refused.

## Signing requests are accepted only from

- The `release.yml` workflow in this repository, running on GitHub
  Actions on Windows runners
- Triggered exclusively by a pushed tag matching `v*` (e.g. `v0.3.1`,
  `v0.4.0-rc1`)
- From the `main` branch's tagged history

These origin constraints are enforced by SignPath's "Trusted Build
System" verification, which cross-checks the artifact upload against
GitHub's API for the workflow run, repository, ref, and commit SHA.
Token theft alone cannot produce a signed binary — the token submitter
must additionally be a GitHub Actions workflow on this repository at
the expected ref.

## Reproducibility

Every signed binary is produced from a public commit on the `main`
branch. To reproduce locally:

```sh
git checkout v<version>
wails3 task windows:package ARCH=amd64 SIGN_PUBKEY=<UPDATE_SIGNING_PUBKEY>   # or arm64
```

Use the `UPDATE_SIGNING_PUBKEY` value from `.github/workflows/release.yml`
and the toolchain the release used: Go from `go.mod`, Node from
`.nvmrc`, wails3 v3.1.0 and task v3.55.0. The public key is linked into
the binary, so a build without it differs from the published one (and
refuses auto-updates). The published binary also carries the
Authenticode signature appended at the end; strip it
(`signtool remove`) before comparing against the local build.

## Vulnerability reports

Security issues that should not be disclosed publicly may be sent to
the maintainer via GitHub's private vulnerability reporting:
<https://github.com/korjwl1/wireguide/security/advisories/new>.

The maintainer commits to acknowledging reports within 7 days and
issuing a fix or mitigation within 30 days for confirmed
vulnerabilities.

## License compatibility

WireGuide is MIT-licensed. No commercial dual-licensing or proprietary
components. Besides its own source and third-party Go/npm dependencies
under their own licenses, the Windows installer ships two vendored
binaries from WireGuard LLC, each fetched and SHA-256 verified at
build time and distributed under WireGuard LLC's Prebuilt Binaries
License: `wintun.dll` (license shipped as `wintun-LICENSE.txt`) and
the WireGuardNT `wireguard.dll` (`wireguard-nt-LICENSE.txt`).

## Attribution

Per SignPath Foundation requirements, the project README displays the
line below. Release notes will carry it once SignPath signing is
active; until then they state that Windows signing depends on SignPath
availability.

> Free code signing provided by SignPath.io, certificate by SignPath
> Foundation.

with hyperlinks to `https://signpath.io` and `https://signpath.org`
respectively.

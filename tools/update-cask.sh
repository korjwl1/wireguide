#!/bin/bash
# Points the Homebrew cask at a published release. Without --push it only
# shows the change. See docs/release.md.
set -euo pipefail

version=${1:-}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ( $# -gt 1 && $2 != --push ) || $# -gt 2 ]]; then
  echo "usage: tools/update-cask.sh X.Y.Z [--push]" >&2
  exit 2
fi
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

archive=WireGuide-darwin-arm64.zip
gh release download "v$version" --repo korjwl1/wireguide --dir "$work" \
  --pattern "$archive" --pattern SHA256SUMS --pattern SHA256SUMS.sig

key=$(sed -n 's/^  UPDATE_SIGNING_PUBKEY: *//p' .github/workflows/release.yml)
go run ./tools/updatesign verify -pub "$key" -in "$work/SHA256SUMS" -sig "$work/SHA256SUMS.sig"
sha256=$(shasum -a 256 "$work/$archive" | cut -d' ' -f1)
if ! grep -qxF "$sha256  $archive" "$work/SHA256SUMS"; then
  echo "$archive does not match SHA256SUMS" >&2
  exit 1
fi

gh repo clone korjwl1/homebrew-tap "$work/tap" -- --quiet --depth 1
cask=Casks/wireguide.rb
cd "$work/tap"
sed -i.bak -E \
  -e "s/^  version \"[^\"]*\"$/  version \"$version\"/" \
  -e "s/^  sha256 \"[^\"]*\"$/  sha256 \"$sha256\"/" "$cask"
rm "$cask.bak"
if ! grep -qxF "  version \"$version\"" "$cask" || ! grep -qxF "  sha256 \"$sha256\"" "$cask"; then
  echo "version or sha256 line not found in $cask" >&2
  exit 1
fi
if git diff --quiet; then
  echo "The cask already points at $version."
  exit 0
fi
git --no-pager diff
if [[ ${2:-} == --push ]]; then
  git commit --quiet --message "wireguide $version: update cask version and archive checksum" "$cask"
  git push --quiet
  echo "Pushed. Check it with: brew update && brew info --cask wireguide"
else
  echo "Nothing pushed. Run again with --push to publish this."
fi

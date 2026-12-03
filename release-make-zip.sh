#!/usr/bin/env bash
# Bundle a published release for offline use.
set -euo pipefail

repo=Eabusham2/AI-Board-VPN
root=$(cd "$(dirname "$0")" && pwd)
sha=$(git -C "$root" rev-parse HEAD)
tag="router-vpn-sha-$sha"
output=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "${1:-/tmp/router-vpn.zip}")
mkdir -p "$(dirname "$output")"
work=$(mktemp -d "$(dirname "$output")/.router-vpn-archive.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
tree="$work/router-vpn"

# Export only committed source. Untracked node bundles and local signing keys
# must never enter a redistributable archive.
git -C "$root" archive --format=tar --prefix=router-vpn/ "$sha" | tar -xf - -C "$work"
mkdir -p "$tree/dist/packages"
test "$(gh release view "$tag" --repo "$repo" --json targetCommitish --jq .targetCommitish)" = "$sha"
gh release download "$tag" --repo "$repo" --dir "$tree/dist/packages"
(
  cd "$tree/dist/packages"
  test "$(jq -r .source_sha RouterVPN-RELEASE.json)" = "$sha"
  shasum -a 256 -c SHA256SUMS
)
(
  cd "$work"
  zip -q -0 -r bundle.zip router-vpn
  unzip -tq bundle.zip >/dev/null
)
mv -f "$work/bundle.zip" "$output"
shasum -a 256 "$output" > "$output.sha256"
printf '%s\n' "$output"

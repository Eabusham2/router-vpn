#!/bin/sh
set -eu
[ "$#" -eq 2 ] || { echo 'usage: install-release.sh amd64|arm64 OUTPUT_DIRECTORY' >&2; exit 2; }
arch=$1
out=$2
version=1.14.7
case "$arch" in
  amd64) checksum=f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a ;;
  arm64) checksum=281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a ;;
  *) echo "Unsupported sing-box architecture: $arch" >&2; exit 2 ;;
esac
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT HUP INT TERM
archive="sing-box-$version-linux-$arch.tar.gz"
curl --proto '=https' --tlsv1.2 --fail --location --silent --show-error --retry 3 --retry-delay 1 \
  "https://github.com/SagerNet/sing-box/releases/download/v$version/$archive" -o "$stage/$archive"
printf '%s  %s\n' "$checksum" "$stage/$archive" > "$stage/checksums"
sha256sum -c "$stage/checksums" >/dev/null
folder="sing-box-$version-linux-$arch"
tar --no-same-owner --no-same-permissions -xzf "$stage/$archive" -C "$stage" \
  "$folder/sing-box" "$folder/libcronet.so" "$folder/LICENSE"
mkdir -p "$out"
install -m 0755 "$stage/$folder/sing-box" "$out/sing-box"
install -m 0644 "$stage/$folder/libcronet.so" "$out/libcronet.so"
install -m 0644 "$stage/$folder/LICENSE" "$out/LICENSE"

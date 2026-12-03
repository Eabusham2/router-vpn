#!/usr/bin/env bash
set -euo pipefail
BUNDLE=${1:-$(pwd)}
if [[ -x "$BUNDLE/router-vpn-client" && -d "$BUNDLE/RouterVPN.app" && -f "$BUNDLE/client/install-macos-native.sh" ]]; then
  exec /bin/bash "$BUNDLE/client/install-macos-native.sh" "$BUNDLE"
fi
[[ -f "$BUNDLE/client.json" && -f "$BUNDLE/routers.json" && -d "$BUNDLE/generated" ]] || { echo 'Run from the extracted AI-Board-VPN platform bundle folder.'; exit 1; }
command -v brew >/dev/null || { echo 'Install Homebrew first from brew.sh, then rerun.'; exit 1; }

# Keep the normal install small. Heavy Rust/LLVM build dependencies are only
# installed when this Mac actually needs a local Rosenpass build.
brew install wireguard-tools go make git python sing-box shadowsocks-rust tor || true
"$BUNDLE/client/install-xray.sh"

ROOT=/opt/router-vpn-client
sudo mkdir -p "$ROOT" "$ROOT/client" "$ROOT/bin" /usr/local/bin
sudo install -m 644 "$BUNDLE/client/verify-bundled-xray.py" "$ROOT/client/verify-bundled-xray.py"
[[ -f "$BUNDLE/modes/native-multihop-darwin.sh" ]] || { echo 'This bundle is missing the canonical native macOS multihop helper.' >&2; exit 1; }
sudo cp -a "$BUNDLE/client.json" "$BUNDLE/routers.json" "$BUNDLE/modes.json" "$BUNDLE/modes" "$BUNDLE/generated" "$ROOT/"
ARCH=$(uname -m)
case "$ARCH" in
  arm64)
    BIN="$BUNDLE/dist/router-vpn-client-darwin-arm64"
    DNS_BIN="$BUNDLE/dist/router-vpn-dns-darwin-arm64"
    ;;
  x86_64)
    BIN="$BUNDLE/dist/router-vpn-client-darwin-amd64"
    DNS_BIN="$BUNDLE/dist/router-vpn-dns-darwin-amd64"
    ;;
  *) echo "Unsupported Mac architecture: $ARCH"; exit 1;;
esac
[[ -x "$BIN" && -x "$DNS_BIN" ]] || { echo 'This platform bundle is missing the matching macOS binaries.' >&2; exit 1; }
sudo install -m 755 "$BIN" /usr/local/bin/router-vpn-client
sudo install -m 755 "$DNS_BIN" /usr/local/bin/router-vpn-dns

# Tor Browser's reproducible build currently pins Lyrebird 0.8.1. AI-Board-VPN
# owns its PT helper under ROOT/bin rather than trusting an arbitrary PATH copy.
# A root-owned source marker lets repeat installs reuse only the exact source
# identity we already verified; an identity/build failure removes the private
# helper so modern PTs fail closed.
LYREBIRD_COMMIT_PREFIX=0b10edbb61e0
LYREBIRD_TARGET="$ROOT/bin/lyrebird"
LYREBIRD_SOURCE="$ROOT/bin/lyrebird.source"
LYREBIRD_ID="lyrebird-0.8.1 $LYREBIRD_COMMIT_PREFIX"
LYREBIRD_READY=0
if sudo test -x "$LYREBIRD_TARGET" && [[ "$(sudo cat "$LYREBIRD_SOURCE" 2>/dev/null || true)" == "$LYREBIRD_ID" ]]; then
  LYREBIRD_READY=1
fi
if [[ $LYREBIRD_READY -ne 1 ]]; then
  echo 'Building AI-Board-VPN-owned Lyrebird 0.8.1 for Tor obfs4/meek/Snowflake/WebTunnel...'
  sudo rm -f "$LYREBIRD_TARGET" "$LYREBIRD_SOURCE"
  TMP_LYREBIRD=$(mktemp -d)
  if git init "$TMP_LYREBIRD/lyrebird" \
    && git -C "$TMP_LYREBIRD/lyrebird" remote add origin https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird.git \
    && git -C "$TMP_LYREBIRD/lyrebird" fetch --depth=1 origin refs/tags/lyrebird-0.8.1 \
    && git -C "$TMP_LYREBIRD/lyrebird" checkout --detach FETCH_HEAD \
    && test "$(git -C "$TMP_LYREBIRD/lyrebird" rev-parse HEAD | cut -c1-12)" = "$LYREBIRD_COMMIT_PREFIX" \
    && (cd "$TMP_LYREBIRD/lyrebird" && GOTOOLCHAIN=auto go mod download && GOTOOLCHAIN=auto go mod verify && GOTOOLCHAIN=auto go build -trimpath -ldflags='-s -w' -o lyrebird ./cmd/lyrebird) \
    && [[ -x "$TMP_LYREBIRD/lyrebird/lyrebird" ]]; then
    sudo install -m 755 "$TMP_LYREBIRD/lyrebird/lyrebird" "$LYREBIRD_TARGET"
    printf '%s\n' "$LYREBIRD_ID" | sudo tee "$LYREBIRD_SOURCE" >/dev/null
    sudo chmod 644 "$LYREBIRD_SOURCE"
  else
    sudo rm -f "$LYREBIRD_TARGET" "$LYREBIRD_SOURCE"
    echo 'Warning: pinned Lyrebird build/source-identity check failed. Tor obfs4 may still use obfs4proxy if installed; Snowflake/WebTunnel remain unavailable rather than using an unpinned helper.' >&2
  fi
  rm -rf "$TMP_LYREBIRD"
fi

if ! command -v rosenpass >/dev/null; then
  echo 'Installing build dependencies for Rosenpass PQ support...'
  brew install rust cmake llvm pkg-config libsodium || true
  echo 'Building Rosenpass for PQ-WireGuard/PQ-AmneziaWG...'
  TMP_RP=$(mktemp -d)
  if git clone --filter=blob:none https://github.com/rosenpass/rosenpass "$TMP_RP/rosenpass" \
    && (cd "$TMP_RP/rosenpass" && git checkout 00569eb273016a10d2e75e5142236f06f7c3d4b3 && cargo build --release --bin rosenpass) \
    && [[ -x "$TMP_RP/rosenpass/target/release/rosenpass" ]]; then
    sudo install -m 755 "$TMP_RP/rosenpass/target/release/rosenpass" /usr/local/bin/rosenpass
  else
    echo 'Warning: Rosenpass build failed. Normal modes still work; PQ-WG/PQ-AWG remain disabled.' >&2
  fi
  rm -rf "$TMP_RP"
fi

if ! command -v v2ray-plugin >/dev/null; then
  echo 'Building V2Ray SIP003 plugin for SS+V2Ray TLS...'
  TMP_V2=$(mktemp -d)
  if git clone --filter=blob:none https://github.com/shadowsocks/v2ray-plugin "$TMP_V2/v2ray-plugin" \
    && (cd "$TMP_V2/v2ray-plugin" && git checkout e9af1cdd2549d528deb20a4ab8d61c5fbe51f306 && GOTOOLCHAIN=auto go build -trimpath -ldflags='-s -w' -o v2ray-plugin .); then
    sudo install -m 755 "$TMP_V2/v2ray-plugin/v2ray-plugin" /usr/local/bin/v2ray-plugin
  else
    echo 'Warning: V2Ray-plugin build failed; SS+V2Ray TLS remains disabled.' >&2
  fi
  rm -rf "$TMP_V2"
fi

if ! command -v amneziawg-go >/dev/null || ! command -v awg >/dev/null || ! command -v awg-quick >/dev/null; then
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  echo 'Building AmneziaWG userspace engine...'
  git clone https://github.com/amnezia-vpn/amneziawg-go "$TMP/amneziawg-go"
  (cd "$TMP/amneziawg-go" && git checkout 0527dfa47639714dd8f5c9ffbd9d40d19083f0ba && GOTOOLCHAIN=auto go mod download && GOTOOLCHAIN=auto go mod verify && GOTOOLCHAIN=auto go build -trimpath -o amneziawg-go .)
  sudo install -m 755 "$TMP/amneziawg-go/amneziawg-go" /usr/local/bin/amneziawg-go

  git init "$TMP/amneziawg-tools"
  git -C "$TMP/amneziawg-tools" remote add origin https://github.com/amnezia-vpn/amneziawg-tools.git
  git -C "$TMP/amneziawg-tools" fetch --depth=1 origin 05434cab7d91bbbc607d18ec5fade91f4b83774c
  git -C "$TMP/amneziawg-tools" checkout --detach FETCH_HEAD
  make -C "$TMP/amneziawg-tools/src" WITH_WGQUICK=yes
  sudo make -C "$TMP/amneziawg-tools/src" install WITH_WGQUICK=yes PREFIX=/usr/local
  rm -rf "$TMP"; trap - EXIT
fi

sudo chmod +x "$ROOT/modes/"*.sh 2>/dev/null || true
cat <<TXT
Installed AI-Board-VPN client engines.
The service installer starts the local controller automatically at http://127.0.0.1:8788.
Tor bridge profiles use AI-Board-VPN's private pinned Lyrebird where available; unsupported PTs stay unavailable rather than falling back to an unrelated transport.
If macOS quarantines a locally-built AI-Board-VPN binary, first verify its checksum, then use System Settings > Privacy & Security > Open Anyway. The Setup Center also includes the exact quarantine-removal command for trusted files.
TXT

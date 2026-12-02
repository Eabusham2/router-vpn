#!/usr/bin/env bash
set -euo pipefail

build_scope=${1:-all}
case "$build_scope" in
  all|--windows|--unix-helpers) ;;
  *) echo "usage: $0 [--windows|--unix-helpers]" >&2; exit 2 ;;
esac
(( $# <= 1 )) || exit 2

cd "$(dirname "${BASH_SOURCE[0]}")/.."
rm -rf dist
mkdir -p dist/client dist/dnsproxy dist/start-layer dist/router-agent dist/app-update

windows_targets=(windows/amd64 windows/arm64)
desktop_targets=(darwin/amd64 darwin/arm64 linux/amd64 linux/arm64)
helper_targets=(linux/arm freebsd/amd64 freebsd/arm64 openbsd/amd64 openbsd/arm64 netbsd/amd64 netbsd/arm64 dragonfly/amd64 illumos/amd64)
client_targets=("${windows_targets[@]}" "${desktop_targets[@]}" "${helper_targets[@]}")
updater_targets=("${windows_targets[@]}" "${desktop_targets[@]}")
router_agent_targets=(linux/amd64 linux/arm64)

case "$build_scope" in
  --windows)
    client_targets=("${windows_targets[@]}")
    updater_targets=("${windows_targets[@]}")
    router_agent_targets=()
    ;;
  --unix-helpers)
    client_targets=("${helper_targets[@]}")
    windows_targets=() updater_targets=() router_agent_targets=()
    ;;
esac

if [[ "$build_scope" != --unix-helpers ]]; then
  python3 deploy/prepare-go-windows-sockets.py --receipt dist/GO-WINDOWS-SOCKETS.json > dist/go-windows-sockets-selection.json
  GOROOT=$(python3 -c 'import json; print(json.load(open("dist/go-windows-sockets-selection.json"))["goroot"])')
  export GOROOT GOTOOLCHAIN=local
  export PATH="$GOROOT/bin:$PATH"
  rm dist/go-windows-sockets-selection.json
fi

for target in "${client_targets[@]}"; do
  GOOS=${target%/*}
  GOARCH=${target#*/}
  ext=''
  [[ $GOOS == windows ]] && ext='.exe'
  suffix="${GOOS}-${GOARCH}"
  [[ $GOARCH == arm ]] && suffix="${suffix}-v7"
  echo "building client $GOOS/$GOARCH"
  output="dist/client/router-vpn-client-${suffix}${ext}"
  env GOOS="$GOOS" GOARCH="$GOARCH" GOARM=7 CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w' -o "$output" ./cmd/client
  cp "$output" "dist/$(basename "$output")"

  echo "building DNS helper $GOOS/$GOARCH"
  dns_output="dist/dnsproxy/router-vpn-dns-${suffix}${ext}"
  python3 deploy/build-dnsproxy.py build "$target" "$dns_output"
  cp "$dns_output" "dist/$(basename "$dns_output")"
  cp dist/dnsproxy/DNS-PROXY-NOTICES.json dist/DNS-PROXY-NOTICES.json

  echo "building start-layer relay $GOOS/$GOARCH"
  relay_output="dist/start-layer/router-vpn-start-layer-relay-${suffix}${ext}"
  env GOOS="$GOOS" GOARCH="$GOARCH" GOARM=7 CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w' -o "$relay_output" ./cmd/start-layer-relay
  cp "$relay_output" "dist/$(basename "$relay_output")"
done

# The self-update helper is intentionally limited to mainstream desktop
# platforms whose exact-SHA release assets have a real install/staging path.
# Index expansion also handles an empty group under nounset on Bash 3.2.
for index in "${!updater_targets[@]}"; do
  target=${updater_targets[index]}
  GOOS=${target%/*}
  GOARCH=${target#*/}
  ext=''
  [[ $GOOS == windows ]] && ext='.exe'
  echo "building exact-SHA app updater $GOOS/$GOARCH"
  output="dist/app-update/router-vpn-update-${GOOS}-${GOARCH}${ext}"
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w' -o "$output" ./cmd/app-update
  cp "$output" "dist/$(basename "$output")"
done

for index in "${!windows_targets[@]}"; do
  target=${windows_targets[index]}
  GOOS=${target%/*}
  GOARCH=${target#*/}
  echo "building normal and portable Windows launchers $GOOS/$GOARCH"
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w -H=windowsgui' \
    -o "dist/client/RouterVPN-${GOARCH}.exe" ./cmd/windows-app-launcher
  # Preserve both Portable entry names. Each enters the same captured native
  # Session, which owns the controller, UI, updater and checked retirement.
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w -H=windowsgui' \
    -o "dist/client/RouterVPNPortableCore-${GOARCH}.exe" ./cmd/portable-launcher
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w -H=windowsgui' \
    -o "dist/client/RouterVPNPortable-${GOARCH}.exe" ./cmd/portable-bootstrap
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w -H=windowsgui' \
    -o "dist/client/RouterVPNSetupRuntime-${GOARCH}.exe" ./cmd/portable-runtime-setup
done

for index in "${!router_agent_targets[@]}"; do
  target=${router_agent_targets[index]}
  GOOS=${target%/*}
  GOARCH=${target#*/}
  echo "building router agent $GOOS/$GOARCH"
  output="dist/router-agent/router-vpn-agent-${GOOS}-${GOARCH}"
  env GOOS="$GOOS" GOARCH="$GOARCH" CGO_ENABLED=0 \
    go build -trimpath -ldflags='-s -w' -o "$output" ./cmd/router-agent
  cp "$output" "dist/$(basename "$output")"
done

(
  cd dist
  find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

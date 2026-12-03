#!/usr/bin/env bash
set -euo pipefail
windows_arches=(amd64 arm64)
case "${1:-all}" in
  all) ;;
  --unix-helpers) windows_arches=() ;;
  *) echo "usage: $0 [--unix-helpers]" >&2; exit 2 ;;
esac
(( $# <= 1 )) || { echo "usage: $0 [--unix-helpers]" >&2; exit 2; }
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DIST="$ROOT/dist"
OUT="$DIST/packages"
rm -rf "$OUT"
mkdir -p "$OUT"

write_blank_routers(){ cat >"$1" <<'JSON'
{"schema_version":4,"selected_id":"","profiles":[]}
JSON
}
copy_runtime(){ local dir=$1;mkdir -p "$dir/modes" "$dir/generated";cp "$ROOT/configs/client/client.json.example" "$dir/client.json";cp "$ROOT/configs/client/modes.json" "$dir/modes.json";cp "$ROOT/configs/client/logical-modes.json" "$dir/logical-modes.json";cp -a "$ROOT/modes/." "$dir/modes/";write_blank_routers "$dir/routers.json";cp "$ROOT/docs/MODES.md" "$dir/MODES.md";cp "$ROOT/docs/CLIENT.md" "$dir/CLIENT.md";cp "$ROOT/SECURITY.md" "$dir/SECURITY.md";cp "$ROOT/LICENSE" "$dir/LICENSE";python3 "$ROOT/deploy/build-dnsproxy.py" notices "$dir/DNS-PROXY-NOTICES.json";}
# Linux packages use the same complete map geometry and attribution as the native app.
copy_linux_map(){
  local dir=$1
  mkdir -p "$dir/client/shared/map"
  cp "$ROOT/client/shared/map/routervpn-land-110m.json" "$ROOT/client/shared/map/NATURAL-EARTH.txt" "$dir/client/shared/map/"
}
materialize_icons(){ python3 "$ROOT/deploy/materialize-desktop-icons.py" --png "$1/RouterVPN.png" --ico "$1/RouterVPN.ico"; }
# Every native package carries exact-source metadata in ROUTER-VPN-SOURCE.json.
write_provenance(){ python3 "$ROOT/server/scripts/source_provenance.py" "$1" --family "$2"; }
package_zip(){ local name=$1 dir=$2;(cd "$(dirname "$dir")"&&zip -qr "$OUT/$name.zip" "$(basename "$dir")");}
package_tgz(){ local name=$1 dir=$2;tar -C "$(dirname "$dir")" -czf "$OUT/$name.tar.gz" "$(basename "$dir")";}
write_windows_app_launcher(){ local file=$1;cat >"$file" <<'PS1'
param([switch]$SelfTest)
$ErrorActionPreference='Stop'
$Root=Split-Path -Parent $MyInvocation.MyCommand.Path
$launcher=Join-Path $Root 'RouterVPN.exe'
if(-not(Test-Path -LiteralPath $launcher -PathType Leaf)){throw'RouterVPN.exe is missing from this package.'}
# The native launcher owns the controller nonce, checked shutdown and process
# exit. Keep this recovery entry point on that same lifecycle.
$start=@{FilePath=$launcher;WorkingDirectory=$Root;Wait=$true;PassThru=$true}
if($SelfTest){$start.ArgumentList=@('--self-test')}
$process=Start-Process @start
$process.Refresh()
if($null-eq$process.ExitCode){throw'AI-Board-VPN launcher did not report its exit status.'}
exit ([int]$process.ExitCode)
PS1
}
# Package the native Windows AI-Board-VPN WPF app and its recovery launcher.
for index in "${!windows_arches[@]}"; do
  arch=${windows_arches[index]}
  dir="$OUT/work/RouterVPN-Windows-$arch";mkdir -p "$dir";copy_runtime "$dir";cp "$DIST/client/router-vpn-client-windows-$arch.exe" "$dir/router-vpn-client.exe";cp "$DIST/dnsproxy/router-vpn-dns-windows-$arch.exe" "$dir/router-vpn-dns.exe";cp "$DIST/start-layer/router-vpn-start-layer-relay-windows-$arch.exe" "$dir/router-vpn-start-layer-relay.exe";cp "$DIST/app-update/router-vpn-update-windows-$arch.exe" "$dir/router-vpn-update.exe";cp "$DIST/client/RouterVPN-$arch.exe" "$dir/RouterVPN.exe";cp -a "$ROOT/client" "$dir/client";cp "$ROOT/client/install-windows.ps1" "$dir/install-windows.ps1";cp "$ROOT/client/Setup-Windows-Runtime.ps1" "$dir/Setup-Windows-Runtime.ps1";materialize_icons "$dir";write_windows_app_launcher "$dir/Start-RouterVPN.ps1";cat >"$dir/README-WINDOWS.txt" <<'TXT'
Double-click RouterVPN.exe for the normal native Windows AI-Board-VPN app. install-windows.ps1 can
install the package and create a Start Menu entry with the AI-Board-VPN icon. Start-RouterVPN.ps1
remains a recovery launcher for the same WPF product. The app talks only to the local 127.0.0.1
controller API; it does not launch Edge/Chrome and does not embed a website/WebView.
The package includes router-vpn-start-layer-relay.exe for optional AES-256-GCM + XOR whitening.
XOR is obfuscation only; authenticated encryption remains Shadowsocks 2022 AES-256-GCM.
A short-lived router-vpn-update.exe helper checks immutable exact-SHA releases when the app starts,
verifies RouterVPN-RELEASE.json plus the package SHA-256, and stages a newer package without
replacing a running app. The staged package is installed only through the normal restart/handoff.
Run Setup-Windows-Runtime.ps1 once for native full-device layered TUN modes. It installs pinned,
hash-verified native Windows sing-box/Xray engines. Raw WireGuard uses the official WireGuard for
Windows tunnel service. Modes whose Windows engine is not implemented stay unavailable with an
exact readiness reason rather than being substituted with a compatibility-layer engine.
This generic application package contains no linked home/server node; link nodes separately.
AI-Board-VPN is MIT-licensed open-source software; see LICENSE.
TXT
"$ROOT/deploy/package-xray-runtime.sh" "windows/$arch" "$dir";"$ROOT/deploy/package-amnezia-runtime.sh" "windows/$arch" "$dir";"$ROOT/deploy/package-native-runtime.sh" "windows/$arch" "$dir";write_provenance "$dir" "windows-$arch";package_zip "RouterVPN-Windows-$arch" "$dir";python3 "$ROOT/deploy/native-runtime-bundle.py" verify-package "windows/$arch" "$OUT/RouterVPN-Windows-$arch.zip";done
for index in "${!windows_arches[@]}"; do
  arch=${windows_arches[index]}
  root="$OUT/work/RouterVPNPortable-$arch";app="$root/App/RouterVPN";data="$root/Data";mkdir -p "$app" "$data/generated";copy_runtime "$app";cp -a "$ROOT/client" "$app/client";cp "$DIST/client/router-vpn-client-windows-$arch.exe" "$app/router-vpn-client.exe";cp "$DIST/dnsproxy/router-vpn-dns-windows-$arch.exe" "$app/router-vpn-dns.exe";cp "$DIST/start-layer/router-vpn-start-layer-relay-windows-$arch.exe" "$app/router-vpn-start-layer-relay.exe";cp "$DIST/app-update/router-vpn-update-windows-$arch.exe" "$app/router-vpn-update.exe";cp "$DIST/client/RouterVPNPortable-$arch.exe" "$root/RouterVPNPortable.exe";cp "$DIST/client/RouterVPNPortableCore-$arch.exe" "$root/RouterVPNPortableCore.exe";cp "$DIST/client/RouterVPNSetupRuntime-$arch.exe" "$root/RouterVPNSetupRuntime.exe";cp "$ROOT/client/Setup-Windows-Runtime.ps1" "$root/Setup-Windows-Runtime.ps1";materialize_icons "$app";cat >"$root/README.txt" <<'TXT'
Double-click RouterVPNPortable.exe. It supervises a short-lived exact-SHA updater and the mature
Portable runtime owner in RouterVPNPortableCore.exe. Closing AI-Board-VPN always terminates an updater
that is still running, so no process can keep the Portable folder or USB mounted.
App/RouterVPN contains immutable binaries/catalogs/scripts, including the optional AES start-layer
relay. XOR whitening is obfuscation only and is never treated as encryption without AES-256-GCM.
Data contains writable settings, private linked node data, generated profiles and native Windows engines.
A verified newer Portable ZIP is staged only after immutable release identity + package SHA-256
verification and is applied by replacing the whole Portable folder while AI-Board-VPN is stopped.
No AI-Board-VPN state is written to AppData or the registry by the portable launcher/app; move the
whole folder. The ZIP is generic and contains no linked node. Add nodes separately by import/pairing.
AI-Board-VPN is MIT-licensed open-source software; see App/RouterVPN/LICENSE.
TXT
"$ROOT/deploy/package-xray-runtime.sh" "windows/$arch" "$app";"$ROOT/deploy/package-amnezia-runtime.sh" "windows/$arch" "$app";"$ROOT/deploy/package-native-runtime.sh" "windows/$arch" "$app";write_provenance "$root" "windows-portable-$arch";package_zip "RouterVPN-Portable-Windows-$arch" "$root";python3 "$ROOT/deploy/native-runtime-bundle.py" verify-package "windows/$arch" "$OUT/RouterVPN-Portable-Windows-$arch.zip";done
while IFS= read -r binary;do file=$(basename "$binary");target=${file#router-vpn-client-};os=${target%%-*};rest=${target#*-};arch=${rest%.exe};case "$os" in windows)continue;;esac;name="RouterVPN-${os}-${arch}";dir="$OUT/work/$name";mkdir -p "$dir";copy_runtime "$dir";cp "$binary" "$dir/router-vpn-client";cp "$DIST/dnsproxy/router-vpn-dns-${os}-${arch}" "$dir/router-vpn-dns";cp "$DIST/start-layer/router-vpn-start-layer-relay-${os}-${arch}" "$dir/router-vpn-start-layer-relay";updater="$DIST/app-update/router-vpn-update-${os}-${arch}";if [[ -f "$updater" ]];then cp "$updater" "$dir/router-vpn-update";chmod +x "$dir/router-vpn-update";fi;chmod +x "$dir/router-vpn-client" "$dir/router-vpn-dns" "$dir/router-vpn-start-layer-relay" "$dir/modes/"*.sh;cat >"$dir/start-router-vpn.sh" <<'SH2'
#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd);export HOMEVPN_ROOT="$ROOT";export HOMEVPN_CLIENT_CONFIG="$ROOT/client.json";cd "$ROOT"
if [ -x "$ROOT/router-vpn-update" ]; then "$ROOT/router-vpn-update" --download --json >/dev/null 2>&1 & fi
exec ./router-vpn-client
SH2
chmod +x "$dir/start-router-vpn.sh";if [[ "$os" == linux && "$arch" =~ ^(amd64|arm64)$ ]];then copy_linux_map "$dir";fi;if [[ "$os" =~ ^(linux|darwin)$ && "$arch" =~ ^(amd64|arm64)$ ]];then "$ROOT/deploy/package-xray-runtime.sh" "$os/$arch" "$dir";"$ROOT/deploy/package-amnezia-runtime.sh" "$os/$arch" "$dir";"$ROOT/deploy/package-native-runtime.sh" "$os/$arch" "$dir";fi;write_provenance "$dir" "$os-$arch";package_tgz "$name" "$dir";if [[ "$os" =~ ^(linux|darwin)$ && "$arch" =~ ^(amd64|arm64)$ ]];then python3 "$ROOT/deploy/native-runtime-bundle.py" verify-package "$os/$arch" "$OUT/$name.tar.gz";fi;done < <(find "$DIST/client" -maxdepth 1 -type f -name 'router-vpn-client-*'|sort)
python3 "$ROOT/deploy/check-generic-package-secrets.py" "$OUT";cp "$DIST/SHA256SUMS" "$OUT/BINARY-SHA256SUMS";(cd "$OUT";find . -maxdepth 1 -type f ! -name 'SHA256SUMS' -print0|sort -z|xargs -0 sha256sum>SHA256SUMS);rm -rf "$OUT/work";printf 'Packaged MIT-licensed secret-free generic artifacts in %s\n' "$OUT"
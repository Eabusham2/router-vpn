#!/usr/bin/env bash
set -euo pipefail
BASE=${BASE:-/opt/router-vpn}
export ROUTER_VPN_RUNTIME_STATE="$BASE/config/runtime-ingress.json"
WAN_INTERFACE=${WAN_INTERFACE:-eth0}
LAN_CIDR=${LAN_CIDR:-192.168.50.0/24}
ADGUARD4=${ADGUARD4:-192.168.50.133}
ENDPOINT=${ENDPOINT:-}
WG_PORT=${WG_PORT:-51820}
export ACME_HTTP_PORT=${ACME_HTTP_PORT:-18080}
AWG_PORT=${AWG_PORT:-585}
ROSENPASS_PORT=${ROSENPASS_PORT:-51822}
REALITY_PORT=${REALITY_PORT:-24443}
HY2_PORT=${HY2_PORT:-8443}
SS_PORT=${SS_PORT:-8388}
XRAY_PQ_PORT=${XRAY_PQ_PORT:-10443}
XHTTP_PORT=${XHTTP_PORT:-11443}
SS_V2RAY_PORT=${SS_V2RAY_PORT:-12443}
NAIVE_PORT=${NAIVE_PORT:-13443}
OVERTLS_PORT=${OVERTLS_PORT:-14443}
OVERTLS_INTERNAL_PORT=${OVERTLS_INTERNAL_PORT:-14444}
SSR_PORT=${SSR_PORT:-15443}
REALITY_TARGET=${REALITY_TARGET:-www.microsoft.com:443}
REALITY_CLIENT_FLOW=${REALITY_CLIENT_FLOW:-}
case "$REALITY_CLIENT_FLOW" in
  ''|xtls-rprx-vision|xtls-rprx-vision-udp443) ;;
  *) echo 'Invalid REALITY_CLIENT_FLOW; use an empty value or an exact supported Vision flow.' >&2; exit 2 ;;
esac
export REALITY_CLIENT_FLOW
if [[ -e "$BASE/config/xray/server.json" || -L "$BASE/config/xray/server.json" || -e "$BASE/config/xray/generated-secrets.json" || -L "$BASE/config/xray/generated-secrets.json" ]]; then
  python3 /src/server/scripts/preserve-generated-state.py verify-xray-client-flow "$BASE" ''
fi
PRIVATE_WRITE=/src/server/scripts/atomic-private-write.py
PRIVATE_BATCH=/src/server/scripts/atomic-private-batch.py
PRIVATE_DIR=/src/server/scripts/private-directory.py
VERIFIED_READ=/src/server/scripts/verified-regular-read.py

for dir in \
  "$BASE" "$BASE/config" "$BASE/config/xray" "$BASE/config/transports" \
  "$BASE/client-bundle" "$BASE/client-bundle/generated" "$BASE/client-bundle/router" "$BASE/downloads"; do
  python3 "$PRIVATE_DIR" "$dir"
done
for required in "$BASE/config/router-agent.json" "$BASE/config/socks5.json" "$BASE/client-bundle/routers.json"; do
  python3 "$VERIFIED_READ" --private "$required" >/dev/null || { echo "Existing installation missing/unsafe private state $required" >&2; exit 1; }
done

bash /src/server/finalize/sync-client-runtime.sh "$BASE"
# current-entrypoint may have auto-detected a fresh public IP, and an explicit
# ENDPOINT from Portainer must also win. detect-settings is only fallback state.
REQUESTED_ENDPOINT=${ENDPOINT:-}
# Existing installations keep their preserved port unless explicitly migrated.
REQUESTED_REALITY_PORT_MIGRATION=${REALITY_PORT_MIGRATE_TO:-}
if [[ -n "$REQUESTED_REALITY_PORT_MIGRATION" ]]; then
  if [[ ! "$REQUESTED_REALITY_PORT_MIGRATION" =~ ^[1-9][0-9]{3,4}$ ]] || (( 10#$REQUESTED_REALITY_PORT_MIGRATION > 65535 )); then
    echo 'REALITY_PORT_MIGRATE_TO must be a TCP port from 1000 to 65535.' >&2
    exit 2
  fi

fi
eval "$(python3 /src/server/finalize/detect-settings.py "$BASE")"
# Test collisions against *preserved* custom listener ports, not just defaults.
if [[ -n "$REQUESTED_REALITY_PORT_MIGRATION" ]]; then
  for occupied in "$XRAY_PQ_PORT" "$XHTTP_PORT" "$SS_V2RAY_PORT" "$NAIVE_PORT" "$OVERTLS_PORT" "$OVERTLS_INTERNAL_PORT" "$SSR_PORT"; do
    if [[ "$REQUESTED_REALITY_PORT_MIGRATION" == "$occupied" ]]; then
      echo "REALITY_PORT_MIGRATE_TO collides with existing TCP listener $occupied." >&2
      exit 2
    fi
  done
fi
if [[ -n "$REQUESTED_REALITY_PORT_MIGRATION" ]]; then
  REALITY_PORT=$REQUESTED_REALITY_PORT_MIGRATION
  echo "Opt-in REALITY listener migration requested: TCP $REALITY_PORT (existing credentials preserved)."
fi
if [[ -n "$REQUESTED_ENDPOINT" ]]; then
  ENDPOINT=$REQUESTED_ENDPOINT
fi
CONFIG_ENDPOINT=${ENDPOINT:-router.invalid}

# Keep only the raw WG/AWG peer endpoints in sync. Do not use the legacy broad
# endpoint rewriter here: JSON DNS, localhost SOCKS, and internal chain servers
# must remain untouched.
if [[ $CONFIG_ENDPOINT != router.invalid ]]; then
  python3 /src/server/finalize/sync-endpoint.py "$BASE" "$CONFIG_ENDPOINT"
fi

# Keep the tunnel-only SOCKS endpoint simple: IP + port, no credentials. Stage
# both metadata files first, then adopt them as one private transaction.
META_TMP=$(mktemp -d "$BASE/config/.upgrade-meta.XXXXXX")
trap 'rm -rf "${META_TMP:-}"' EXIT
python3 - "$BASE" "$ADGUARD4" "$META_TMP" "$ACME_HTTP_PORT" <<'PY'
from pathlib import Path
import json,os,stat,sys
base=Path(sys.argv[1]); dns=sys.argv[2]; out=Path(sys.argv[3])

def read_private_json(path: Path):
    info=path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"refusing non-regular/symlink private JSON input: {path}")
    if info.st_size <= 0 or info.st_size > (32 << 20):
        raise RuntimeError(f"private JSON input is empty/oversized: {path}")
    return json.loads(path.read_text(encoding='utf-8'))

def stage(name: str, value):
    path=out/name
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
    os.chmod(path,0o600)

socks_path=base/'config'/'socks5.json'
socks=read_private_json(socks_path)
for inbound in socks.get('inbounds',[]):
    if inbound.get('type')=='socks': inbound.pop('users',None)
for server in socks.get('dns',{}).get('servers',[]):
    if isinstance(server,dict) and server.get('tag')=='home-dns': server['server']=dns
stage('socks5.json',socks)

routers_path=base/'client-bundle'/'routers.json'
routers=read_private_json(routers_path)
for profile in routers.get('profiles',[]):
    profile['socks_host']=profile.get('socks_host') or dns
    profile['socks_port']=int(profile.get('socks_port') or 1080)
    profile['socks_username']=''
    profile['socks_password']=''
    profile.setdefault('base_tunnel','wg')
    profile.setdefault('dns_mode','home')
stage('routers.json',routers)

agent=read_private_json(base/'config'/'router-agent.json')
acme=int(sys.argv[4])
if not 1 <= acme <= 65535: raise ValueError('invalid ACME_HTTP_PORT')
agent['reserved_ports']=sorted(set(agent.get('reserved_ports',[])+[acme]))
stage('router-agent.json',agent)
PY
python3 "$PRIVATE_BATCH" \
  "$BASE/config/socks5.json=$META_TMP/socks5.json" \
  "$BASE/config/router-agent.json=$META_TMP/router-agent.json" \
  "$BASE/client-bundle/routers.json=$META_TMP/routers.json"
rm -rf "$META_TMP"
META_TMP=
trap - EXIT

if ! bash /src/server/scripts/ensure-rosenpass.sh "$BASE" "$CONFIG_ENDPOINT" "$ROSENPASS_PORT"; then
  echo 'Warning: Rosenpass profiles are unavailable; PQ WG/AWG and MAX modes will stay disabled rather than silently downgrade.' >&2
fi

bash /src/server/finalize/ensure-profile-engines.sh \
  "$BASE" "$CONFIG_ENDPOINT" "$ADGUARD4" "$WG_PORT" "$AWG_PORT" \
  "$REALITY_PORT" "$HY2_PORT" "$SS_PORT" "$XRAY_PQ_PORT" "$XHTTP_PORT" \
  "$SS_V2RAY_PORT" "$NAIVE_PORT" "$REALITY_TARGET"

# Keep auxiliary compatibility secrets stable across normal upgrades. These are
# outside the 20-mode AUTO ladder and never replace the modern transports.
export OVERTLS_INTERNAL_PORT
if [[ -s "$BASE/config/tls/settings.env" ]]; then
  python3 /src/server/scripts/generate-aux-proxies.py \
    "$BASE" "$CONFIG_ENDPOINT" "$OVERTLS_PORT" "$SSR_PORT"
else
  echo 'Warning: TLS settings unavailable; OverTLS/SSR compatibility methods remain disabled.' >&2
  rm -rf "$BASE/config/aux" "$BASE/client-bundle/generated/overtls" "$BASE/client-bundle/generated/shadowsocksr"
fi

if ! python3 /src/server/scripts/benchmark-dns.py "$BASE" >/dev/null; then
  echo 'Warning: DNS benchmark failed; no new measured winner. Saved DNS policies are unchanged.' >&2
fi

# The Setup Center/QRs are a required user-facing feature. Existing installations
# must receive them too, so fail rather than silently ship an incomplete UI.
python3 /src/server/scripts/generate-setup-assets.py "$BASE" "$CONFIG_ENDPOINT" "$ADGUARD4"
[[ -s "$BASE/client-bundle/setup-assets.json" ]]
[[ -s "$BASE/client-bundle/router-vpn-device-setup.html" ]]

TOKEN=$(python3 - "$BASE/config/router-agent.json" <<'PY'
import json,sys
print(json.load(open(sys.argv[1])).get('token',''))
PY
)
TLS_INFO=$(python3 - "$BASE/config/tls/generated.json" <<'PY'
import json,sys
try: print(json.load(open(sys.argv[1])).get('tls_name','unavailable'))
except Exception: print('unavailable')
PY
)
DNS_FASTEST=$(python3 - "$BASE/config/dns-fastest.json" <<'PY'
import json,sys
try:
    w=json.load(open(sys.argv[1])).get('winner') or {}
    if w.get('working') is not True or not w.get('address') or float(w.get('latency_ms') or 0) <= 0:
        raise ValueError('No measured resolver')
    print(f"{w.get('name', 'Measured public DNS')}: {w['address']} ({float(w['latency_ms']):.2f} ms DNS query)")
except Exception: print('unavailable; no successful DNS measurement')
PY
)

python3 "$PRIVATE_WRITE" "$BASE/client-bundle/CREDENTIALS.txt" <<TXT
Endpoint: ${ENDPOINT:-CHOOSE_IN_APP}
WireGuard UDP: $WG_PORT
AmneziaWG UDP: $AWG_PORT
Rosenpass PQ UDP: $ROSENPASS_PORT
REALITY/Vision TCP: $REALITY_PORT
Hysteria2/QUIC UDP: $HY2_PORT
Shadowsocks TCP/UDP: $SS_PORT
PQ REALITY TCP: $XRAY_PQ_PORT
XHTTP/FinalMask TCP: $XHTTP_PORT
SS + V2Ray TLS TCP: $SS_V2RAY_PORT
Naive HTTPS TCP/UDP: $NAIVE_PORT
SOCKS5 + TLS / OverTLS TCP: $OVERTLS_PORT
ShadowsocksR legacy TCP/UDP: $SSR_PORT
Automatic TLS hostname: $TLS_INFO
Certificate challenge external TCP: 80 -> AI Board TCP $ACME_HTTP_PORT
Fastest public DNS at home: $DNS_FASTEST
Default DNS policy: Home AdGuard (changeable to fastest public, common/custom DNS, DoT, DoH, DoH3, or rescue in client)
SOCKS5 after VPN connects: $ADGUARD4:1080
SOCKS5 authentication: none
Private Setup Center (home LAN only): http://$ADGUARD4:8786/
Router API token: $TOKEN
TXT

# Preserve existing proxy credentials while adding private engine observation.
python3 /src/server/scripts/ensure-setup-auth.py "$BASE" --proxy-inventory >/dev/null
python3 /src/server/scripts/create-bundle-json.py \
  "$BASE" "$ENDPOINT" "$TOKEN" "http://$ADGUARD4:8787" "$ADGUARD4" "" ""

# Refresh the bundled Merlin helper too, so existing users get any new listener
# rules without reconstructing them manually.
mkdir -p "$BASE/client-bundle/router"
cp /src/router/asus-merlin-router-vpn-forwards.sh "$BASE/client-bundle/router/"
chmod 0755 "$BASE/client-bundle/router/asus-merlin-router-vpn-forwards.sh"

# Publish only lightweight static Setup Center files. Large packages, including
# the private full bundle, are built by the download broker only when requested.
bash /src/server/scripts/publish-downloads.sh "$BASE"
# Remove a legacy root-level bundle left by older releases; client-bundle remains
# the canonical source used for ephemeral on-demand generation.
rm -f "$BASE/router-vpn-client-bundle.zip"

export WG_PORT AWG_PORT ROSENPASS_PORT REALITY_PORT HY2_PORT SS_PORT XRAY_PQ_PORT XHTTP_PORT SS_V2RAY_PORT NAIVE_PORT OVERTLS_PORT SSR_PORT
bash /src/server/scripts/apply-runtime.sh "$WAN_INTERFACE" "$LAN_CIDR"
printf 'finalized\n' | python3 "$PRIVATE_WRITE" "$BASE/.finalized"
echo 'Credential-preserving upgrade finalization complete with Setup Center, ephemeral downloads, and auxiliary compatibility profiles.'

#!/usr/bin/env bash
set -euo pipefail
ROOT=${HOMEVPN_ROOT:-/opt/router-vpn-client}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/profile-id.sh"
PROFILE_ID=$(homevpn_profile_id)
HEALTH_URL=${HOMEVPN_HEALTH_URL:-http://10.77.0.1:8787/health}
TEST_SECONDS=${HOMEVPN_AUTO_TEST_SECONDS:-6}
BASE=${HOMEVPN_BASE:-auto}
RESULT_FILE=${HOMEVPN_ALL_RESULT_FILE:-}

if [[ -n $RESULT_FILE ]]; then
  python3 "$SCRIPT_DIR/all-result.py" prepare "$ROOT" "$RESULT_FILE"
fi

base_order=${HOMEVPN_ALL_BASE_ORDER:-}
if [[ -z $base_order ]]; then
  base_order=$(python3 - "$ROOT/routers.json" "$PROFILE_ID" "$BASE" <<'PY'
import json,sys
try:
    with open(sys.argv[1]) as source:
        profiles = json.load(source)['profiles']
except FileNotFoundError:
    profiles = []
profile = next((p for p in profiles if p.get('id') == sys.argv[2]), {})
base = sys.argv[3] if sys.argv[3] != 'auto' else profile.get('base_tunnel') or 'auto'
first = 'awg' if base.lower() in ('awg','amnezia','amneziawg','amneziawg2') else 'wg'
second = 'wg' if first == 'awg' else 'awg'
if not profile or base.lower() == 'auto' or profile.get('base_fallback') is True:
    print(first, second)
else:
    print(first)
PY
  )
fi
case "$base_order" in
  wg|awg|'wg awg'|'awg wg') read -ra bases <<< "$base_order" ;;
  *) echo 'Invalid ALL base order.' >&2; exit 2 ;;
esac
candidates=()
for family in tls quic; do
  for base in "${bases[@]}"; do candidates+=("max-$family-$base"); done
done

health(){
  python3 - "$HEALTH_URL" "$TEST_SECONDS" <<'PY'
import ipaddress,sys,urllib.request
from urllib.parse import urlparse
url=sys.argv[1].strip(); timeout=float(sys.argv[2])
try:
    parsed=urlparse(url)
    host=(parsed.hostname or '').rstrip('.').lower()
    if parsed.scheme not in {'http','https'} or not host:
        raise SystemExit(1)
    trusted = host == 'localhost' or host.endswith('.localhost') or host.endswith('.local') or host.endswith('.home.arpa')
    if not trusted:
        try:
            ip=ipaddress.ip_address(host)
            trusted=ip.is_private or ip.is_loopback or ip.is_link_local
        except ValueError:
            trusted=False
    if not trusted:
        raise SystemExit(1)
    with urllib.request.urlopen(url,timeout=timeout) as r:
        body=r.read(4096)
        if 200 <= r.status < 300 and b'"ok"' in body and b'true' in body.lower():
            raise SystemExit(0)
except SystemExit:
    raise
except Exception:
    pass
raise SystemExit(1)
PY
}

for candidate in "${candidates[@]}"; do
  if ! HOMEVPN_PROFILE_ID="$PROFILE_ID" HOMEVPN_ROOT="$ROOT" "$SCRIPT_DIR/check-mode.sh" "$candidate" >/dev/null 2>&1; then
    continue
  fi
  echo "ALL trying $candidate" >&2
  HOMEVPN_PROFILE_ID="$PROFILE_ID" bash "$SCRIPT_DIR/run-max.sh" "$candidate" &
  pid=$!
  sleep 2
  if kill -0 "$pid" >/dev/null 2>&1 && health; then
    if [[ -n $RESULT_FILE ]]; then
      python3 "$SCRIPT_DIR/all-result.py" publish "$ROOT" "$RESULT_FILE" "$candidate"
    fi
    echo "ALL connected with $candidate" >&2
    wait "$pid"
    exit $?
  fi
  kill "$pid" >/dev/null 2>&1 || true
  wait "$pid" >/dev/null 2>&1 || true
  # Another ALL branch is about to be tried. Tear down the failed runtime while
  # retaining on-connect/always protection so there is no cleartext gap between
  # MAX TLS/QUIC or WG/AWG fallback candidates.
  HOMEVPN_KILLSWITCH_HOLD=1 HOMEVPN_ROOT="$ROOT" bash "$SCRIPT_DIR/stop-mode.sh" >/dev/null 2>&1 || true
  sleep 0.3
done

echo 'ALL could not establish any validated MAX TLS or MAX QUIC branch.' >&2
exit 1

#!/bin/sh
set -eu
SETTINGS=${ROUTER_VPN_TLS_SETTINGS:-/router-vpn/settings.env}
if [ ! -s "$SETTINGS" ]; then
  echo 'TLS alternate settings are not available; SS+V2Ray TLS is disabled.'
  exec sleep infinity
fi
# shellcheck disable=SC1090
. "$SETTINGS"
: "${TLS_NAME:?missing TLS_NAME}"
: "${SS_V2RAY_PORT:?missing SS_V2RAY_PORT}"
: "${SS_V2RAY_PASSWORD:?missing SS_V2RAY_PASSWORD}"
: "${SS_V2RAY_PATH:?missing SS_V2RAY_PATH}"
: "${MAX_V2RAY_PORT:?missing MAX_V2RAY_PORT}"
: "${MAX_SS_TARGET_PORT:?missing MAX_SS_TARGET_PORT}"
SS_V2RAY_METHOD=${SS_V2RAY_METHOD:-2022-blake3-aes-256-gcm}

CERT=''
KEY=''
tries=0
while :; do
  CERT=$(find /caddy-data/caddy/certificates -type f -path "*/${TLS_NAME}/${TLS_NAME}.crt" 2>/dev/null | head -n 1 || true)
  KEY=$(find /caddy-data/caddy/certificates -type f -path "*/${TLS_NAME}/${TLS_NAME}.key" 2>/dev/null | head -n 1 || true)
  if [ -n "$CERT" ] && [ -s "$CERT" ] && [ -n "$KEY" ] && [ -s "$KEY" ]; then
    break
  fi
  tries=$((tries+1))
  if [ $((tries % 30)) -eq 1 ]; then
    echo "Waiting for Caddy to obtain the public TLS certificate for ${TLS_NAME}..."
  fi
  sleep 2
done

ssserver --log-without-time \
  -s "[::]:${SS_V2RAY_PORT}" \
  -m "$SS_V2RAY_METHOD" \
  -k "$SS_V2RAY_PASSWORD" \
  --plugin v2ray-plugin \
  --plugin-opts "server;tls;host=${TLS_NAME};path=${SS_V2RAY_PATH};cert=${CERT};key=${KEY}" &
ss_pid=$!

# MAX reaches this listener only through its authenticated Xray/Hysteria outer.
# The existing sing-box SS service terminates UoT-v2 after TLS/WebSocket and
# SS2022 decryption, so base/PQ datagrams cannot skip the requested V2Ray layer.
# The ordinary SS+V2Ray service above retains its independent original key.
v2ray-plugin -server -localAddr 127.0.0.1 -localPort "$MAX_V2RAY_PORT" \
  -remoteAddr 127.0.0.1 -remotePort "$MAX_SS_TARGET_PORT" \
  -tls -mux=0 -host "$TLS_NAME" -path "$SS_V2RAY_PATH" -cert "$CERT" -key "$KEY" &
max_pid=$!
cleanup() {
  trap - EXIT INT TERM
  kill "$ss_pid" "$max_pid" 2>/dev/null || true
  wait "$ss_pid" 2>/dev/null || true
  wait "$max_pid" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM
while kill -0 "$ss_pid" 2>/dev/null && kill -0 "$max_pid" 2>/dev/null; do
  sleep 1
done
echo 'An owned V2Ray service stopped; restarting the complete service.' >&2
exit 1

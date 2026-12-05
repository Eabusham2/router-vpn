#!/bin/sh
set -eu
umask 077
SETTINGS=${ROUTER_VPN_TLS_SETTINGS:-/router-vpn/settings.env}
ACME_HTTP_PORT=${ACME_HTTP_PORT:-18080}
if [ ! -s "$SETTINGS" ]; then
  echo 'TLS alternate settings are not available; Naive server is disabled.'
  exec sleep infinity
fi
# shellcheck disable=SC1090
. "$SETTINGS"
: "${TLS_NAME:?missing TLS_NAME}"
: "${NAIVE_PORT:?missing NAIVE_PORT}"
: "${NAIVE_USER:?missing NAIVE_USER}"
: "${NAIVE_PASSWORD:?missing NAIVE_PASSWORD}"
PRIVATE_POLICY="$(dirname "$SETTINGS")/naive-owned-egress.caddy"
if [ ! -s "$PRIVATE_POLICY" ] || [ -L "$PRIVATE_POLICY" ]; then
  echo 'Owned Naive private-egress policy is unavailable; refresh the preserved TLS profiles.' >&2
  exit 1
fi

WRAPPED_OPTIONS="$(dirname "$SETTINGS")/naive-wrapped-options.caddy"
WRAPPED_SITE="$(dirname "$SETTINGS")/naive-wrapped-site.caddy"
for source in "$WRAPPED_OPTIONS" "$WRAPPED_SITE"; do
  if [ ! -s "$source" ] || [ -L "$source" ]; then
    echo 'Wrapped Naive packet policy is unavailable; refresh the preserved TLS profiles.' >&2
    exit 1
  fi
done

cat >/tmp/Caddyfile <<EOF
{
  order forward_proxy before file_server
  http_port ${ACME_HTTP_PORT}
  https_port ${NAIVE_PORT}
  auto_https disable_redirects
  import "$WRAPPED_OPTIONS"
  log {
    exclude http.log.access
    exclude http.log.error
  }
}

:${NAIVE_PORT}, ${TLS_NAME} {
  encode
  route {
    import "$PRIVATE_POLICY"
    root * /srv
    file_server
  }
}
EOF
printf '\nimport "%s"\n' "$WRAPPED_SITE" >>/tmp/Caddyfile
chmod 0600 /tmp/Caddyfile

# OverTLS is intentionally plaintext only on loopback behind this TLS terminator.
# The public side remains normal HTTPS with Caddy-managed ACME certificates.
if [ -n "${OVERTLS_PORT:-}" ] && [ -n "${OVERTLS_INTERNAL_PORT:-}" ] && [ -n "${OVERTLS_PATH:-}" ]; then
  cat >>/tmp/Caddyfile <<EOF

https://${TLS_NAME}:${OVERTLS_PORT} {
  @overtls path ${OVERTLS_PATH}*
  reverse_proxy @overtls 127.0.0.1:${OVERTLS_INTERNAL_PORT}
  root * /srv
  file_server
}
EOF
fi

exec caddy run --config /tmp/Caddyfile --adapter caddyfile

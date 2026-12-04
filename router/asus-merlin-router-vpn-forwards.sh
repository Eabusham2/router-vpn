#!/bin/sh
set -eu

# AI-Board-VPN's ASUS integration is intentionally narrow and fail-open for
# ordinary household traffic.  It never changes built-in policies, never
# flushes built-in chains, never installs DROP/REJECT rules, and never touches
# IPv6.  Every IPv4 rule it owns is attached directly to the parent chain with
# WAN interface + protocol + exact destination-port scope.

JFFS_DIR=${ROUTER_VPN_JFFS_DIR:-/jffs/scripts}
RUNTIME="$JFFS_DIR/router-vpn-forward.sh"
CONFIG="$JFFS_DIR/router-vpn-forward.conf"
NAT_START="$JFFS_DIR/nat-start"
FIREWALL_START="$JFFS_DIR/firewall-start"
SERVICES_START="$JFFS_DIR/services-start"
WATCH_JOB=RouterVPNForwardHealth
WATCH_SPEC="* * * * * $RUNTIME watch"
TAG=ROUTER_VPN
SELF=$0
ACTION=${1:-install}

# The saved config is shell syntax, so validate its leaf and JFFS directory
# before sourcing anything from persistent storage. A symlink here would turn a
# forwarding helper into arbitrary root-shell execution.
if [ -L "$JFFS_DIR" ]; then
  printf 'ERROR: refusing symlinked AI-Board-VPN JFFS directory: %s\n' "$JFFS_DIR" >&2
  exit 1
fi
if [ -d "$JFFS_DIR" ]; then
  JFFS_TEXT=${JFFS_DIR%/}
  [ -n "$JFFS_TEXT" ] || JFFS_TEXT=/
  JFFS_PHYSICAL=$(CDPATH= cd -- "$JFFS_DIR" 2>/dev/null && pwd -P) || {
    printf 'ERROR: cannot resolve AI-Board-VPN JFFS directory safely: %s\n' "$JFFS_DIR" >&2
    exit 1
  }
  if [ "$JFFS_PHYSICAL" != "$JFFS_TEXT" ]; then
    printf 'ERROR: refusing AI-Board-VPN JFFS path with symlinked/non-canonical ancestors: %s -> %s\n' "$JFFS_DIR" "$JFFS_PHYSICAL" >&2
    exit 1
  fi
fi
case "$ACTION" in
  status|verify) ;;
  *)
    if [ "$JFFS_DIR" = /jffs/scripts ]; then
      LOCK=/var/lock/router-vpn-forward.lock
    else
      mkdir -p "$JFFS_DIR"
      LOCK="$JFFS_DIR/.router-vpn-forward.lock"
    fi
    [ ! -L "$LOCK" ] && { [ ! -e "$LOCK" ] || [ -f "$LOCK" ]; } || exit 1
    umask 077
    exec 9>>"$LOCK"
    flock -x 9 || exit 1
    ;;
esac
if [ -L "$CONFIG" ]; then
  printf 'ERROR: refusing symlinked AI-Board-VPN forwarding config: %s\n' "$CONFIG" >&2
  exit 1
fi
if [ -e "$CONFIG" ] && [ ! -f "$CONFIG" ]; then
  printf 'ERROR: refusing non-regular AI-Board-VPN forwarding config: %s\n' "$CONFIG" >&2
  exit 1
fi
[ ! -f "$CONFIG" ] || . "$CONFIG"

DST=${ROUTER_VPN_HOST:-192.168.50.133}
WG_PORT=${WG_PORT:-51820}
AWG_PORT=${AWG_PORT:-585}
ROSENPASS_PORT=${ROSENPASS_PORT:-51822}
REALITY_PORT=${REALITY_PORT:-24443}
HY2_PORT=${HY2_PORT:-8443}
SS_PORT=${SS_PORT:-8388}
START_LAYER_XOR_PORT=${START_LAYER_XOR_PORT:-8389}
XRAY_PQ_PORT=${XRAY_PQ_PORT:-10443}
XHTTP_PORT=${XHTTP_PORT:-11443}
SS_V2RAY_PORT=${SS_V2RAY_PORT:-12443}
NAIVE_PORT=${NAIVE_PORT:-13443}
OVERTLS_PORT=${OVERTLS_PORT:-14443}
SSR_PORT=${SSR_PORT:-15443}
ACME_EXTERNAL_PORT=${ACME_EXTERNAL_PORT:-80}
ACME_INTERNAL_PORT=${ACME_INTERNAL_PORT:-18080}
ROUTER_VPN_ALLOW_PORT_OVERRIDE=${ROUTER_VPN_ALLOW_PORT_OVERRIDE:-0}
ROUTER_VPN_WAN_INTERFACE=${ROUTER_VPN_WAN_INTERFACE:-}
ROUTER_VPN_HEALTH_PORT=${ROUTER_VPN_HEALTH_PORT:-8786}
ROUTER_VPN_HEALTH_PATH=${ROUTER_VPN_HEALTH_PATH:-/forwarding-healthz}
# Earlier installers persisted the generic Setup Center liveness endpoint.
[ "$ROUTER_VPN_HEALTH_PATH" != /healthz ] || ROUTER_VPN_HEALTH_PATH=/forwarding-healthz

IPTABLES=${ROUTER_VPN_IPTABLES:-}

say(){ printf '%s\n' "$*"; }
warn(){ printf 'WARNING: %s\n' "$*" >&2; }
fail(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
invalid(){ printf 'ERROR: %s\n' "$*" >&2; return 1; }

# Some ASUS BusyBox shells omit the `command` builtin. All lookups here are
# external executables, so use PATH directly without depending on which/type.
command_path(){ (
  set -f
  IFS=:
  for COMMAND_DIR in ${PATH:-/usr/sbin:/usr/bin:/sbin:/bin}; do
    [ -n "$COMMAND_DIR" ] || COMMAND_DIR=.
    if [ -f "$COMMAND_DIR/$1" ] && [ -x "$COMMAND_DIR/$1" ]; then
      printf '%s\n' "$COMMAND_DIR/$1"
      return 0
    fi
  done
  return 1
); }

ACTIVE_TMP=''
ACTIVE_TMP_DIR=''
cleanup_tmp(){
  [ -z "$ACTIVE_TMP" ] || rm -f -- "$ACTIVE_TMP"
  ACTIVE_TMP=''
  if [ -n "$ACTIVE_TMP_DIR" ]; then
    rmdir -- "$ACTIVE_TMP_DIR" 2>/dev/null || true
    ACTIVE_TMP_DIR=''
  fi
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 1' HUP INT TERM

safe_jffs_file(){
  FILE=$1
  case "$FILE" in
    "$JFFS_DIR"/*) ;;
    *) fail "refusing AI-Board-VPN persistence path outside $JFFS_DIR: $FILE" ;;
  esac
  [ -d "$JFFS_DIR" ] && [ ! -L "$JFFS_DIR" ] || fail "AI-Board-VPN JFFS directory is missing or unsafe: $JFFS_DIR"
  [ ! -L "$FILE" ] || fail "refusing symlinked AI-Board-VPN persistent file: $FILE"
  [ ! -e "$FILE" ] || [ -f "$FILE" ] || fail "refusing non-regular AI-Board-VPN persistent file: $FILE"
}

new_jffs_tmp(){
  FILE=$1
  DIR=${FILE%/*}
  NAME=${FILE##*/}
  if command_path mktemp >/dev/null 2>&1; then
    TMP=$(mktemp "$DIR/.$NAME.router-vpn.XXXXXX") || fail "could not create private JFFS staging file for $FILE"
    ACTIVE_TMP=$TMP
    return
  fi
  # Minimal ASUS firmware also omits mktemp. Atomic mkdir refuses every existing
  # file/symlink; only a directory this invocation created can become our stage.
  ATTEMPT=0
  while [ "$ATTEMPT" -lt 10 ]; do
    TMP_DIR="$DIR/.$NAME.router-vpn.$$.$ATTEMPT"
    if (umask 077; mkdir "$TMP_DIR") 2>/dev/null; then
      ACTIVE_TMP_DIR=$TMP_DIR
      ACTIVE_TMP="$TMP_DIR/stage"
      (umask 077; set -C; : > "$ACTIVE_TMP") || fail "could not create private JFFS stage for $FILE"
      return
    fi
    ATTEMPT=$((ATTEMPT+1))
  done
  fail "could not create private JFFS staging directory for $FILE"
}

commit_jffs_tmp(){
  FILE=$1 MODE=$2
  [ -n "$ACTIVE_TMP" ] || fail "no AI-Board-VPN JFFS staging file exists for $FILE"
  chmod "$MODE" "$ACTIVE_TMP"
  [ -d "$JFFS_DIR" ] && [ ! -L "$JFFS_DIR" ] || fail "AI-Board-VPN JFFS directory changed before adoption"
  [ ! -L "$FILE" ] || fail "AI-Board-VPN persistent target became a symlink before adoption: $FILE"
  [ ! -e "$FILE" ] || [ -f "$FILE" ] || fail "AI-Board-VPN persistent target changed type before adoption: $FILE"
  mv -f "$ACTIVE_TMP" "$FILE"
  ACTIVE_TMP=''
  cleanup_tmp
}

validate_port(){
  NAME=$1; VALUE=$2
  case "$VALUE" in
    ''|0*|*[!0-9]*) invalid "$NAME must be a numeric TCP/UDP port."; return 1 ;;
  esac
  [ "${#VALUE}" -le 5 ] && [ "$VALUE" -ge 1 ] && [ "$VALUE" -le 65535 ] || { invalid "$NAME must be between 1 and 65535."; return 1; }
}

validate_settings(){
  case "$DST" in
    ''|*[!0-9.]*) invalid 'ROUTER_VPN_HOST must be a literal IPv4 address.'; return 1 ;;
  esac
  if ! printf '%s\n' "$DST" | awk -F. 'NF != 4 {exit 1} {for (i=1;i<=4;i++) if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i+0 > 255) exit 1}'; then
    invalid 'ROUTER_VPN_HOST must be a literal IPv4 address.'; return 1
  fi
  if [ -n "$ROUTER_VPN_WAN_INTERFACE" ]; then
    case "$ROUTER_VPN_WAN_INTERFACE" in
      *[!A-Za-z0-9._:-]*) invalid 'ROUTER_VPN_WAN_INTERFACE contains unsupported characters.'; return 1 ;;
    esac
  fi
  case "$ROUTER_VPN_HEALTH_PATH" in
    /*) : ;;
    *) invalid 'ROUTER_VPN_HEALTH_PATH must begin with /.'; return 1 ;;
  esac
  case "$ROUTER_VPN_HEALTH_PATH" in
    *[!A-Za-z0-9._~/?=%:-]*) invalid 'ROUTER_VPN_HEALTH_PATH contains unsupported characters.'; return 1 ;;
  esac
  case "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" in
    0|1) ;;
    *) invalid 'ROUTER_VPN_ALLOW_PORT_OVERRIDE must be 0 or 1.'; return 1 ;;
  esac
  validate_port WG_PORT "$WG_PORT" || return 1
  validate_port AWG_PORT "$AWG_PORT" || return 1
  validate_port ROSENPASS_PORT "$ROSENPASS_PORT" || return 1
  validate_port REALITY_PORT "$REALITY_PORT" || return 1
  validate_port HY2_PORT "$HY2_PORT" || return 1
  validate_port SS_PORT "$SS_PORT" || return 1
  validate_port START_LAYER_XOR_PORT "$START_LAYER_XOR_PORT" || return 1
  validate_port XRAY_PQ_PORT "$XRAY_PQ_PORT" || return 1
  validate_port XHTTP_PORT "$XHTTP_PORT" || return 1
  validate_port SS_V2RAY_PORT "$SS_V2RAY_PORT" || return 1
  validate_port NAIVE_PORT "$NAIVE_PORT" || return 1
  validate_port OVERTLS_PORT "$OVERTLS_PORT" || return 1
  validate_port SSR_PORT "$SSR_PORT" || return 1
  validate_port ACME_EXTERNAL_PORT "$ACME_EXTERNAL_PORT" || return 1
  validate_port ACME_INTERNAL_PORT "$ACME_INTERNAL_PORT" || return 1
  validate_port ROUTER_VPN_HEALTH_PORT "$ROUTER_VPN_HEALTH_PORT" || return 1
  for PORT in "$ACME_EXTERNAL_PORT" "$WG_PORT" "$AWG_PORT" "$ROSENPASS_PORT" "$REALITY_PORT" \
    "$HY2_PORT" "$SS_PORT" "$START_LAYER_XOR_PORT" "$XRAY_PQ_PORT" "$XHTTP_PORT" \
    "$SS_V2RAY_PORT" "$NAIVE_PORT" "$OVERTLS_PORT" "$SSR_PORT"; do
    if is_private_port "$PORT"; then invalid "Port $PORT is reserved for a private service."; return 1; fi
  done
  if [ "$ACME_INTERNAL_PORT" = 80 ] || { is_private_port "$ACME_INTERNAL_PORT" && [ "$ACME_INTERNAL_PORT" != 18080 ]; } ||
     [ "$ACME_INTERNAL_PORT" = "$ROUTER_VPN_HEALTH_PORT" ]; then
    invalid 'The ACME destination must be its challenge listener.'; return 1
  fi
}

is_private_port(){
  case "$1" in
    22|53|1080|3000|878[6-9]|879[0-3]|9443|14444|18080|45999|"$ROUTER_VPN_HEALTH_PORT") return 0 ;;
  esac
  [ "$1" -ge 26240 ] && [ "$1" -le 26271 ]
}

resolve_iptables(){
  [ -n "$IPTABLES" ] || {
    if [ -x /usr/sbin/iptables ]; then IPTABLES=/usr/sbin/iptables
    else IPTABLES=$(command_path iptables 2>/dev/null || true)
    fi
  }
  [ -n "$IPTABLES" ] && [ -x "$IPTABLES" ] || fail 'iptables is unavailable on this router.'
}

need_router(){
  if [ "$JFFS_DIR" = /jffs/scripts ]; then
    [ -d /jffs ] || fail 'This installer must run on the ASUS Asuswrt-Merlin router.'
    if [ "${ACTION:-}" = install ] && [ ! -e "$JFFS_DIR" ]; then mkdir -p "$JFFS_DIR"; fi
  else
    [ ! -L "$JFFS_DIR" ] || fail "refusing symlinked AI-Board-VPN JFFS directory: $JFFS_DIR"
    [ -d "$JFFS_DIR" ] || mkdir -p "$JFFS_DIR"
  fi
  [ -d "$JFFS_DIR" ] && [ ! -L "$JFFS_DIR" ] || fail "AI-Board-VPN JFFS directory is missing or unsafe: $JFFS_DIR"
  resolve_iptables
  # ASUS may ship xt_comment without working iptables module autoloading.
  # Normal vendor-module loading is needed again after reboot; reads stay inert.
  case "$ACTION" in
    status|verify) ;;
    *) command_path modprobe >/dev/null 2>&1 && modprobe xt_comment >/dev/null 2>&1 || true ;;
  esac
  "$IPTABLES" -m comment -h >/dev/null 2>&1 || fail 'iptables comment match is required so AI-Board-VPN can own/remove only its own rules.'
  "$IPTABLES" -m state -h >/dev/null 2>&1 || fail 'iptables state match is required for narrow NEW-only AI-Board-VPN forwarding.'
}

wan_if(){
  if [ -n "$ROUTER_VPN_WAN_INTERFACE" ]; then
    printf '%s\n' "$ROUTER_VPN_WAN_INTERFACE"
    return
  fi
  IF=$(ip route show default 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
  [ -n "$IF" ] || IF=$(nvram get wan0_gw_ifname 2>/dev/null || true)
  [ -n "$IF" ] || IF=$(nvram get wan0_ifname 2>/dev/null || true)
  [ -n "$IF" ] || fail 'Could not determine the WAN interface. Set ROUTER_VPN_WAN_INTERFACE and rerun.'
  printf '%s\n' "$IF"
}

health_response(){
  URL="http://$DST:$ROUTER_VPN_HEALTH_PORT$1"
  if command_path curl >/dev/null 2>&1; then
    curl -fsS --connect-timeout 1 --max-time 4 "$URL" 2>/dev/null
  else
    wget -q -T 4 -O - "$URL" 2>/dev/null
  fi
}

health_ok(){
  REPLY=$(health_response /forwarding-healthz) && [ "$REPLY" = ready ] || return 1
  [ "$ROUTER_VPN_HEALTH_PATH" = /forwarding-healthz ] || health_response "$ROUTER_VPN_HEALTH_PATH" >/dev/null
}

require_health(){
  if health_ok; then return 0; fi
  warn "AI-Board-VPN health check failed at http://$DST:$ROUTER_VPN_HEALTH_PORT$ROUTER_VPN_HEALTH_PATH; no new WAN exposure was installed."
  return 1
}

# Match complete fields without interpreting quoted comment text as options.
rule_field(){
  awk -v field="$1" -v value="$2" -v invert="${3:-0}" '
    {
      rest=$0; previous=""; found=0
      while (match(rest, /"([^"\\]|\\.)*"|[^[:space:]"]+/)) {
        token=substr(rest,RSTART,RLENGTH)
        if (previous==field && (token==value || token=="\"" value "\"")) found=1
        previous=token; rest=substr(rest,RSTART+RLENGTH)
      }
      if (found != invert) {
        if (found) sub(field "[[:space:]]+\"" value "\"", field " " value)
        print; selected=1
      }
    }
    END { exit !selected }'
}

forward_specs(){
  printf '%s\n' \
    "tcp:$ACME_EXTERNAL_PORT:$ACME_INTERNAL_PORT" "tcp:$REALITY_PORT" "udp:$AWG_PORT" \
    "tcp:$SS_PORT" "udp:$SS_PORT" "tcp:$START_LAYER_XOR_PORT" "udp:$START_LAYER_XOR_PORT" "udp:$HY2_PORT" \
    "tcp:$XRAY_PQ_PORT" "tcp:$XHTTP_PORT" "tcp:$SS_V2RAY_PORT" \
    "tcp:$NAIVE_PORT" "udp:$NAIVE_PORT" "tcp:$OVERTLS_PORT" \
    "tcp:$SSR_PORT" "udp:$SSR_PORT" "udp:$WG_PORT" "udp:$ROSENPASS_PORT"
}

# Scan every NAT chain conservatively: ASUS game forwards live behind jumps and
# commonly claim destination-port ranges rather than direct PREROUTING rules.
nat_port_conflicts(){
  awk -v wanted_proto="$1" -v wanted_port="$2" -v tag="$TAG" '
    function overlaps(spec, parts, count, k, bounds, low, high) {
      count=split(spec,parts,",")
      for (k=1;k<=count;k++) {
        if (parts[k] ~ /^[0-9]+$/) {
          if (wanted_port+0 == parts[k]+0) return 1
        } else if (parts[k] ~ /^[0-9]*:[0-9]*$/) {
          split(parts[k],bounds,":")
          low=(bounds[1]=="" ? 0 : bounds[1]+0)
          high=(bounds[2]=="" ? 65535 : bounds[2]+0)
          if (wanted_port+0 >= low && wanted_port+0 <= high) return 1
        } else return 2 # Unknown service/range syntax cannot prove no overlap.
      }
      return 0
    }
    {
      rest=$0; n=0
      while (match(rest, /"([^"\\]|\\.)*"|[^[:space:]"]+/)) {
        value=substr(rest,RSTART,RLENGTH)
        if (value ~ /^".*"$/) value=substr(value,2,length(value)-2)
        field[++n]=value; rest=substr(rest,RSTART+RLENGTH)
      }
      dnat=0; own=0; proto=""; pinvert=0; ports=""; have_ports=0; dinvert=0
      for (i=1;i<n;i++) {
        if (field[i]=="-j" && field[i+1]=="DNAT") dnat=1
        if (field[i]=="--comment" && field[i+1]==tag) own=1
        if (field[i]=="-p" || field[i]=="--protocol") {
          proto=field[i+1]; pinvert=(i>1 && field[i-1]=="!")
        }
        if (field[i]=="--dport" || field[i]=="--destination-port" ||
            field[i]=="--dports" || field[i]=="--destination-ports") {
          ports=field[i+1]; have_ports=1; dinvert=(i>1 && field[i-1]=="!")
        }
      }
      if (!dnat || own) next
      if (proto=="6") proto="tcp"
      if (proto=="17") proto="udp"
      match_proto=(proto=="" || proto=="all" || proto=="0" || proto==wanted_proto)
      if (pinvert) match_proto=!match_proto
      if (!match_proto) next
      match_port=(have_ports ? overlaps(ports) : 1)
      if (dinvert && match_port!=2) match_port=!match_port
      if (match_port) { print; found=1 }
    }
    END { exit !found }'
}

preflight_port_conflicts(){
  RULES=$("$IPTABLES" -t nat -S) || return 1
  [ "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" != 1 ] || return 0
  for SPEC in $(forward_specs); do
    PROTO=${SPEC%%:*}; PORT=${SPEC#*:}; PORT=${PORT%%:*}
    if printf '%s\n' "$RULES" | nat_port_conflicts "$PROTO" "$PORT" >/dev/null; then
      warn "Existing non-AI-Board-VPN DNAT can own $PROTO/$PORT (including nested/range forwards); explicit exact-port priority approval is required."
      return 1
    fi
  done
  return 0
}

nat_priority_ok(){
  ORDER=$("$IPTABLES" -t nat -S PREROUTING) || return 1
  FOREIGN_SEEN=0
  while IFS= read -r RULE; do
    case "$RULE" in
      "-A PREROUTING "*)
        if printf '%s\n' "$RULE" | rule_field --comment "$TAG" >/dev/null; then
          [ "$FOREIGN_SEEN" = 0 ] || return 1
        else FOREIGN_SEEN=1
        fi ;;
    esac
  done <<RULE_ORDER
$ORDER
RULE_ORDER
}

apply_specs(){
  TABLE=$1 WAN=$2 OP=${3:-apply}
  for SPEC in $(forward_specs); do
    PROTO=${SPEC%%:*}; PORTS=${SPEC#*:}; EXT=${PORTS%%:*}; INT=${PORTS##*:}
    if [ "$TABLE" = nat ]; then
      CHAIN=PREROUTING
      set -- -i "$WAN" -p "$PROTO" --dport "$EXT" -m comment --comment "$TAG" -j DNAT --to-destination "$DST:$INT"
    else
      CHAIN=FORWARD
      set -- -i "$WAN" -d "$DST" -p "$PROTO" --dport "$INT" -m state --state NEW -m comment --comment "$TAG" -j ACCEPT
    fi
    if ! "$IPTABLES" -t "$TABLE" -C "$CHAIN" "$@" >/dev/null 2>&1; then
      [ "$OP" = apply ] || return 1
      if [ "$TABLE" = nat ] && [ "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" = 1 ]; then
        "$IPTABLES" -t "$TABLE" -I "$CHAIN" 1 "$@" || return 1
      else
        "$IPTABLES" -t "$TABLE" -A "$CHAIN" "$@" || return 1
      fi
    fi
  done
}

remove_owned_from_chain(){
  TABLE=$1 CHAIN=$2
  LIST=$("$IPTABLES" -t "$TABLE" -S "$CHAIN") || return 1
  RULES=$(printf '%s\n' "$LIST" | rule_field --comment "$TAG" || true)
  FAILED=0
  while IFS= read -r RULE; do
    case "$RULE" in
      "-A $CHAIN "*) SPEC=${RULE#"-A $CHAIN "} ;;
      *) continue ;;
    esac
    "$IPTABLES" -t "$TABLE" -D "$CHAIN" $SPEC >/dev/null || FAILED=1
  done <<RULE_LIST
$RULES
RULE_LIST
  [ "$FAILED" = 0 ] || { warn "Could not withdraw every tagged $TABLE/$CHAIN rule."; return 1; }
}

withdraw_owned(){
  WITHDRAW_FAILED=0
  remove_owned_from_chain nat PREROUTING || WITHDRAW_FAILED=1
  remove_owned_from_chain filter FORWARD || WITHDRAW_FAILED=1
  return "$WITHDRAW_FAILED"
}

remove_legacy_chains(){
  "$IPTABLES" -t nat -S PREROUTING 2>/dev/null | rule_field -j ROUTER_VPN_DNAT | while IFS= read -r RULE; do
    SPEC=${RULE#-A PREROUTING }
    "$IPTABLES" -t nat -D PREROUTING $SPEC >/dev/null 2>&1 || true
  done
  "$IPTABLES" -S FORWARD 2>/dev/null | rule_field -j ROUTER_VPN_FWD | while IFS= read -r RULE; do
    SPEC=${RULE#-A FORWARD }
    "$IPTABLES" -D FORWARD $SPEC >/dev/null 2>&1 || true
  done
  "$IPTABLES" -t nat -F ROUTER_VPN_DNAT >/dev/null 2>&1 || true
  "$IPTABLES" -t nat -X ROUTER_VPN_DNAT >/dev/null 2>&1 || true
  "$IPTABLES" -F ROUTER_VPN_FWD >/dev/null 2>&1 || true
  "$IPTABLES" -X ROUTER_VPN_FWD >/dev/null 2>&1 || true
}

remove_rules(){
  need_router
  withdraw_owned
  remove_legacy_chains
}

apply_forwarding(){
  SCOPE=${1:-both}
  need_router
  if validate_settings && WAN=$(wan_if) && require_health && preflight_port_conflicts "$WAN"; then
    remove_legacy_chains
    PRIORITY_READY=1
    if [ "$SCOPE" != filter ] && [ "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" = 1 ] && ! nat_priority_ok; then
      remove_owned_from_chain nat PREROUTING || PRIORITY_READY=0
    fi
    if [ "$PRIORITY_READY" = 1 ] && { [ "$SCOPE" = filter ] || apply_specs nat "$WAN"; } &&
       { [ "$SCOPE" = nat ] || apply_specs filter "$WAN"; } && verify "$SCOPE"; then
      return 0
    fi
  fi
  withdraw_owned || return 1
  warn 'Forwarding is unavailable. AI-Board-VPN withdrew its tagged WAN rules.'
  return 1
}

write_hook(){
  FILE=$1
  LINE="$2 || true"
  safe_jffs_file "$FILE"
  if [ -f "$FILE" ] && grep -Fqx "$LINE" "$FILE"; then return 0; fi
  new_jffs_tmp "$FILE"
  if [ -s "$FILE" ]; then
    # Existing hooks may exit early. Keep their shebang and execute all their
    # original statements in order after our guarded forwarding invocation.
    {
      IFS= read -r FIRST || [ -n "$FIRST" ]
      case "$FIRST" in
        '#!'*) printf '%s\n%s\n' "$FIRST" "$LINE" ;;
        *) printf '#!/bin/sh\n%s\n%s\n' "$LINE" "$FIRST" ;;
      esac
      cat
    } < "$FILE" > "$ACTIVE_TMP"
  else
    printf '#!/bin/sh\n%s\n' "$LINE" > "$ACTIVE_TMP"
  fi
  commit_jffs_tmp "$FILE" 755
}

remove_hook_lines(){
  FILE=$1
  [ -e "$FILE" ] || return 0
  safe_jffs_file "$FILE"
  new_jffs_tmp "$FILE"
  awk -v runtime="$RUNTIME" '
    function owned(line) {
      return line == runtime " apply-nat" ||
             line == runtime " apply-nat || true" ||
             line == runtime " apply-filter" ||
             line == runtime " apply-filter || true" ||
             line == runtime " apply" ||
             line == runtime " apply || true" ||
             line == runtime " schedule || true" ||
             line == runtime " watch || true" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply-nat" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply-nat || true" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply-filter" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply-filter || true" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply" ||
             line == "/jffs/scripts/router-vpn-forward.sh apply || true" ||
             line == "/jffs/scripts/router-vpn-forward.sh nat" ||
             line == "/jffs/scripts/router-vpn-forward.sh nat || true" ||
             line == "/jffs/scripts/router-vpn-forward.sh filter \"$1\"" ||
             line == "/jffs/scripts/router-vpn-forward.sh filter \"$1\" || true"
    }
    !owned($0) { print }
  ' "$FILE" > "$ACTIVE_TMP"
  commit_jffs_tmp "$FILE" 755
}

write_saved(){
  NAME=$1 VALUE=$2 OUT=$3
  printf ': "${%s:=%s}"\n' "$NAME" "$VALUE" >> "$OUT"
}

write_config(){
  validate_settings || return 1
  safe_jffs_file "$CONFIG"
  new_jffs_tmp "$CONFIG"
  printf '%s\n' '# Generated by router-vpn. Public forwarding settings only; no VPN keys/tokens.' > "$ACTIVE_TMP"
  write_saved ROUTER_VPN_HOST "$DST" "$ACTIVE_TMP"
  write_saved ROUTER_VPN_WAN_INTERFACE "$ROUTER_VPN_WAN_INTERFACE" "$ACTIVE_TMP"
  write_saved ROUTER_VPN_HEALTH_PORT "$ROUTER_VPN_HEALTH_PORT" "$ACTIVE_TMP"
  write_saved ROUTER_VPN_HEALTH_PATH "$ROUTER_VPN_HEALTH_PATH" "$ACTIVE_TMP"
  write_saved WG_PORT "$WG_PORT" "$ACTIVE_TMP"
  write_saved AWG_PORT "$AWG_PORT" "$ACTIVE_TMP"
  write_saved ROSENPASS_PORT "$ROSENPASS_PORT" "$ACTIVE_TMP"
  write_saved REALITY_PORT "$REALITY_PORT" "$ACTIVE_TMP"
  write_saved HY2_PORT "$HY2_PORT" "$ACTIVE_TMP"
  write_saved SS_PORT "$SS_PORT" "$ACTIVE_TMP"
  write_saved START_LAYER_XOR_PORT "$START_LAYER_XOR_PORT" "$ACTIVE_TMP"
  write_saved XRAY_PQ_PORT "$XRAY_PQ_PORT" "$ACTIVE_TMP"
  write_saved XHTTP_PORT "$XHTTP_PORT" "$ACTIVE_TMP"
  write_saved SS_V2RAY_PORT "$SS_V2RAY_PORT" "$ACTIVE_TMP"
  write_saved NAIVE_PORT "$NAIVE_PORT" "$ACTIVE_TMP"
  write_saved OVERTLS_PORT "$OVERTLS_PORT" "$ACTIVE_TMP"
  write_saved SSR_PORT "$SSR_PORT" "$ACTIVE_TMP"
  write_saved ACME_EXTERNAL_PORT "$ACME_EXTERNAL_PORT" "$ACTIVE_TMP"
  write_saved ACME_INTERNAL_PORT "$ACME_INTERNAL_PORT" "$ACTIVE_TMP"
  write_saved ROUTER_VPN_ALLOW_PORT_OVERRIDE "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" "$ACTIVE_TMP"
  commit_jffs_tmp "$CONFIG" 600
}

watch_line(){
  cru l | awk -v id="#$WATCH_JOB#" '$NF == id'
}

schedule_watch(){
  command_path cru >/dev/null 2>&1 || { invalid 'Merlin cru is required for ongoing forwarding health checks.'; return 1; }
  LINE=$(watch_line)
  [ "$LINE" != "$WATCH_SPEC #$WATCH_JOB#" ] || return 0
  [ -z "$LINE" ] || { invalid "Another cron entry already uses $WATCH_JOB."; return 1; }
  cru a "$WATCH_JOB" "$WATCH_SPEC" && [ "$(watch_line)" = "$WATCH_SPEC #$WATCH_JOB#" ]
}

managed_watch(){
  # A queued cron/hook invocation may outlive uninstall. Check the persistent
  # registration again under our lock before it can recreate any public rule.
  grep -Fqx "$RUNTIME schedule || true" "$SERVICES_START" || return 1
  if ! schedule_watch; then
    need_router
    withdraw_owned
    return 1
  fi
  [ "$ACTION" = schedule ] || apply_forwarding
}

unschedule_watch(){
  if command_path cru >/dev/null 2>&1 && [ "$(watch_line)" = "$WATCH_SPEC #$WATCH_JOB#" ]; then
    cru d "$WATCH_JOB" && [ -z "$(watch_line)" ]
  fi
}

install(){
  need_router
  validate_settings || { withdraw_owned; return 1; }
  mkdir -p "$JFFS_DIR"
  remove_rules
  if [ "$SELF" != "$RUNTIME" ]; then
    safe_jffs_file "$RUNTIME"
    new_jffs_tmp "$RUNTIME"
    cat "$SELF" > "$ACTIVE_TMP"
    commit_jffs_tmp "$RUNTIME" 755
  else
    safe_jffs_file "$RUNTIME"
    chmod 755 "$RUNTIME"
  fi
  write_config
  remove_hook_lines "$NAT_START"
  remove_hook_lines "$FIREWALL_START"
  remove_hook_lines "$SERVICES_START"
  write_hook "$SERVICES_START" "$RUNTIME schedule"
  write_hook "$NAT_START" "$RUNTIME watch"
  write_hook "$FIREWALL_START" "$RUNTIME watch"
  if [ "${ROUTER_VPN_SKIP_NVRAM:-0}" != 1 ]; then
    nvram set jffs2_scripts=1
    nvram commit
  fi
  if schedule_watch && apply_forwarding; then
    say 'Persistent narrow Merlin hooks installed. Existing nat-start/firewall-start content was preserved.'
    say "Saved forwarding overrides: $CONFIG"
  else
    warn 'Helper/hooks were installed, but AI-Board-VPN WAN exposure remains unavailable until the private health check succeeds.'
    return 1
  fi
}

remove(){
  remove_rules
  remove_hook_lines "$SERVICES_START"
  unschedule_watch
  remove_hook_lines "$NAT_START"
  remove_hook_lines "$FIREWALL_START"
  say 'AI-Board-VPN-owned forwarding rules/hooks removed. Helper/config were preserved for manual apply/reinstall; every unrelated JFFS line and ASUS firewall rule was preserved.'
}

uninstall(){
  remove
  rm -f "$RUNTIME" "$CONFIG"
  say 'AI-Board-VPN forwarding helper/config uninstalled.'
}

status(){
  need_router
  validate_settings || return 1
  WAN=$(wan_if)
  say "WAN interface: $WAN"
  say "Destination:   $DST"
  say "Exact-port priority override: $ROUTER_VPN_ALLOW_PORT_OVERRIDE"
  if health_ok; then say 'Private health: OK'; else say 'Private health: UNAVAILABLE (normal household Internet is unaffected)'; fi
  say 'Expected external -> internal mapping:'
  printf 'TCP      %-7s -> %s\n' "$ACME_EXTERNAL_PORT" "$ACME_INTERNAL_PORT"
  printf 'TCP      %-7s -> %s\n' "$REALITY_PORT" "$REALITY_PORT"
  printf 'UDP      %-7s -> %s\n' "$AWG_PORT" "$AWG_PORT"
  printf 'TCP+UDP  %-7s -> %s\n' "$SS_PORT" "$SS_PORT"
  printf 'TCP+UDP  %-7s -> %s\n' "$START_LAYER_XOR_PORT" "$START_LAYER_XOR_PORT"
  printf 'UDP      %-7s -> %s\n' "$HY2_PORT" "$HY2_PORT"
  printf 'TCP      %-7s -> %s\n' "$XRAY_PQ_PORT" "$XRAY_PQ_PORT"
  printf 'TCP      %-7s -> %s\n' "$XHTTP_PORT" "$XHTTP_PORT"
  printf 'TCP      %-7s -> %s\n' "$SS_V2RAY_PORT" "$SS_V2RAY_PORT"
  printf 'TCP+UDP  %-7s -> %s\n' "$NAIVE_PORT" "$NAIVE_PORT"
  printf 'TCP      %-7s -> %s\n' "$OVERTLS_PORT" "$OVERTLS_PORT"
  printf 'TCP+UDP  %-7s -> %s\n' "$SSR_PORT" "$SSR_PORT"
  printf 'UDP      %-7s -> %s\n' "$WG_PORT" "$WG_PORT"
  printf 'UDP      %-7s -> %s\n' "$ROSENPASS_PORT" "$ROSENPASS_PORT"
  say 'OverTLS loopback backend 14444 is never WAN-forwarded.'
  say 'Never exposed by this script: 22/53, 1080, 3000, 8786-8793, 9443, 14444, 45999, SSH, Portainer, AdGuard admin.'
  [ ! -f "$CONFIG" ] || say "Persistent settings: $CONFIG"
  say '--- AI-Board-VPN-owned NAT rules ---'
  "$IPTABLES" -t nat -S PREROUTING 2>/dev/null | rule_field --comment "$TAG" || say 'No AI-Board-VPN NAT rules installed.'
  say '--- AI-Board-VPN-owned FORWARD rules ---'
  "$IPTABLES" -S FORWARD 2>/dev/null | rule_field --comment "$TAG" || say 'No AI-Board-VPN FORWARD rules installed.'
}

verify(){
  need_router
  validate_settings || return 1
  WAN=$(wan_if)
  ERR=0
  NAT_RULES=$("$IPTABLES" -t nat -S PREROUTING) || return 1
  FWD_RULES=$("$IPTABLES" -S FORWARD) || return 1
  preflight_port_conflicts "$WAN" || ERR=1
  if [ "$ROUTER_VPN_ALLOW_PORT_OVERRIDE" = 1 ] && ! nat_priority_ok; then
    warn 'Exact-port priority is enabled, but a foreign PREROUTING rule precedes the owned NAT block.'; ERR=1
  fi
  if printf '%s\n' "$NAT_RULES" | rule_field -j ROUTER_VPN_DNAT >/dev/null 2>&1; then warn 'broad legacy PREROUTING -> ROUTER_VPN_DNAT catch-all still exists'; ERR=1; fi
  if printf '%s\n' "$FWD_RULES" | rule_field -j ROUTER_VPN_FWD >/dev/null 2>&1; then warn 'broad legacy FORWARD -> ROUTER_VPN_FWD catch-all still exists'; ERR=1; fi
  NAT_OWNED=$(printf '%s\n' "$NAT_RULES" | rule_field --comment "$TAG" || true)
  FWD_OWNED=$(printf '%s\n' "$FWD_RULES" | rule_field --comment "$TAG" || true)
  EXPECTED=$(forward_specs | wc -l)
  for TABLE in nat filter; do
    if [ "$TABLE" = nat ]; then RULES=$NAT_OWNED; else RULES=$FWD_OWNED; fi
    if [ -z "$RULES" ] && [ "${1:-}" != both ] && [ "${1:-}" != "$TABLE" ]; then continue; fi
    COUNT=$(printf '%s\n' "$RULES" | awk 'NF {n++} END {print n+0}')
    if [ "$COUNT" -ne "$EXPECTED" ] || ! apply_specs "$TABLE" "$WAN" verify; then
      warn "The tagged $TABLE rules differ from the configured exact forwarding set."; ERR=1
    fi
  done
  if command_path ip6tables-save >/dev/null 2>&1 && ip6tables-save 2>/dev/null | rule_field --comment "$TAG" >/dev/null 2>&1; then warn 'AI-Board-VPN IPv6 iptables rules exist even though IPv6 WAN forwarding is not implemented/tested'; ERR=1; fi
  [ "$ERR" -eq 0 ] || return 1
  say 'VERIFY OK: only narrow AI-Board-VPN-owned IPv4 WAN rules are present; no legacy catch-all, forbidden port, duplicate, LAN->WAN mutation, or AI-Board-VPN IPv6 rule was found.'
}

case "$ACTION" in
  install) install ;;
  apply) apply_forwarding ;;
  schedule|watch) managed_watch ;;
  apply-nat) apply_forwarding nat ;;
  apply-filter) apply_forwarding filter ;;
  status) status ;;
  verify) verify ;;
  remove) remove ;;
  uninstall) uninstall ;;
  *) fail "usage: $0 [install|apply|apply-nat|apply-filter|status|verify|remove|uninstall]" ;;
esac

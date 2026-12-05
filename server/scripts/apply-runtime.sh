#!/usr/bin/env bash
set -euo pipefail
WAN=${1:?wan interface}
LAN=${2:-192.168.50.0/24}
LAN6=${LAN_CIDR6:-fd00::/8}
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
ACME_HTTP_PORT=${ACME_HTTP_PORT:-18080}
FIREWALL_BACKEND=${ROUTER_VPN_FIREWALL_BACKEND:-auto}
CREATE_ONLY=${ROUTER_VPN_RUNTIME_CREATE_ONLY:-0}
KEEP_INGRESS=${ROUTER_VPN_RUNTIME_KEEP_INGRESS:-0}
UDP_PORTS=${ROUTER_VPN_RUNTIME_UDP_PORTS:-$WG_PORT,$AWG_PORT,$ROSENPASS_PORT,$HY2_PORT,$SS_PORT,$START_LAYER_XOR_PORT,$NAIVE_PORT,$SSR_PORT}
TCP_PORTS=${ROUTER_VPN_RUNTIME_TCP_PORTS:-$ACME_HTTP_PORT,$REALITY_PORT,$SS_PORT,$START_LAYER_XOR_PORT,$XRAY_PQ_PORT,$XHTTP_PORT,$SS_V2RAY_PORT,$NAIVE_PORT,$OVERTLS_PORT,$SSR_PORT}

set_sysctl(){
  local key=$1 value=$2 current
  if sysctl -w "$key=$value" >/dev/null 2>&1; then return 0; fi
  current=$(sysctl -n "$key" 2>/dev/null || true)
  if [[ $current == "$value" ]]; then
    echo "Warning: could not write $key, but it is already $value." >&2
    return 0
  fi
  echo "ERROR: cannot enable required sysctl $key=$value (current=${current:-unknown})." >&2
  return 1
}

set_sysctl net.ipv4.ip_forward 1
set_sysctl net.ipv6.conf.all.forwarding 1
set_sysctl net.ipv6.conf.default.forwarding 1
# Keep SLAAC/router advertisements working on the real WAN interface even
# while IPv6 forwarding is enabled.  all.accept_ra alone is not sufficient
# for an already-created interface on every host/kernel.
set_sysctl net.ipv6.conf.all.accept_ra 2
set_sysctl net.ipv6.conf.default.accept_ra 2
set_sysctl "net.ipv6.conf.${WAN}.accept_ra" 2
set_sysctl "net.ipv6.conf.${WAN}.autoconf" 1
sysctl -w "net.ipv6.conf.${WAN}.accept_ra_pinfo=1" >/dev/null 2>&1 || true
sysctl -w "net.ipv6.conf.${WAN}.accept_ra_defrtr=1" >/dev/null 2>&1 || true

pick_filter(){
  local family=$1 candidate
  if [[ $family == 4 ]]; then
    for candidate in iptables-legacy iptables-nft iptables; do
      command -v "$candidate" >/dev/null 2>&1 || continue
      "$candidate" -t filter -L INPUT >/dev/null 2>&1 && { echo "$candidate"; return 0; }
    done
  else
    for candidate in ip6tables-legacy ip6tables-nft ip6tables; do
      command -v "$candidate" >/dev/null 2>&1 || continue
      "$candidate" -t filter -L INPUT >/dev/null 2>&1 && { echo "$candidate"; return 0; }
    done
  fi
  return 1
}

install_iptables_guard(){
  local ipt4 ipt6
  ipt4=$(pick_filter 4) || { echo 'ERROR: nftables failed and no usable IPv4 iptables filter backend exists.' >&2; return 1; }
  ipt6=$(pick_filter 6 || true)
  python3 - "$ipt4" "$ipt6" "$WAN" "$LAN" "$LAN6" "$UDP_PORTS" "$TCP_PORTS" "$CREATE_ONLY" <<'PY_GUARD'
import ipaddress,json,re,secrets,shlex,shutil,subprocess,sys
ipt4,ipt6,wan,lan4,lan6,udp,tcp,create_only=sys.argv[1:]
create_only=create_only=='1'
GUARD='ROUTER_VPN_GUARD'; INGRESS='RV_ENROLL_INGRESS'; MARKER='RV_ENROLL_OWN_V1'
OWNER='router-vpn enrollment ingress owner v1'; JUMP='router-vpn enrollment ingress jump v1'
marker=[['-N',MARKER],['-A',MARKER,'-j','RETURN']]
def require(ok,message):
    if not ok: raise RuntimeError(message)
require(re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',wan),'invalid WAN interface')
lan4=str(ipaddress.IPv4Network(lan4,strict=False)); lan6=str(ipaddress.IPv6Network(lan6,strict=False))
def ports(value):
    out=value.split(','); require(all(p.isdigit() and 1<=int(p)<=65535 for p in out),'invalid firewall listener port')
    return [str(int(p)) for p in out]
udp=ports(udp); tcp=ports(tcp)
def run(command,args,body=None):
    return subprocess.run([command,*args],input=body,text=True,capture_output=True,timeout=20)
def listing(command):
    result=run(command,['-t','filter','-S'])
    require(result.returncode==0,'cannot inspect existing firewall')
    rows=[shlex.split(line) for line in result.stdout.splitlines() if line.strip()]
    for row in rows:
        for i in range(len(row)-1):
            if row[i] in ('--ctstate','--state'): row[i+1]=','.join(sorted(row[i+1].split(',')))
    return rows
def chains(rows):
    out={}
    for row in rows:
        require(len(row)>=2,'invalid existing firewall listing')
        out.setdefault(row[1],[]).append(row)
    return out
def refs(rows,target):
    return [row for row in rows if any(row[i] in ('-j','-g') and row[i+1]==target for i in range(len(row)-1))]
def kernel_rule_available(command,args):
    # --test only parses on some vendor kernels. Commit one rule in a new,
    # unattached chain and prove its native readback before claiming support.
    probe='RV_CAP_'+secrets.token_hex(8)
    require(probe not in chains(listing(command)),'capability probe chain already exists')
    result=run(command,['-w','2','-t','filter','-N',probe])
    require(result.returncode==0,'cannot create isolated capability probe')
    empty=[['-N',probe]]
    expected=empty
    row=['-A',probe,*args]
    try:
        observed=listing(command)
        require(chains(observed).get(probe)==empty and not refs(observed,probe),'capability probe ownership changed')
        result=run(command,['-w','2','-t','filter',*row])
        if result.returncode==0: expected=[*empty,row]
        observed=listing(command)
        require(chains(observed).get(probe)==expected and not refs(observed,probe),'capability probe readback changed')
        return result.returncode==0
    finally:
        observed=listing(command)
        require(chains(observed).get(probe)==expected and not refs(observed,probe),'refusing cleanup of changed capability probe')
        if len(expected)>1:
            result=run(command,['-w','2','-t','filter','-D',probe,*args])
            require(result.returncode==0,'cannot remove owned capability probe rule')
        observed=listing(command)
        require(chains(observed).get(probe)==empty and not refs(observed,probe),'capability probe changed before removal')
        result=run(command,['-w','2','-t','filter','-X',probe])
        require(result.returncode==0,'cannot remove owned capability probe chain')
        require(probe not in chains(listing(command)),'capability probe cleanup readback failed')

def restore_row(row):
    # iptables-restore understands double quotes, not POSIX single-quote escaping.
    return ' '.join(a if re.fullmatch(r'[A-Za-z0-9_.:/,-]+',a) else json.dumps(a) for a in row)
def transaction(changes,extra=(),create=False):
    lines=['*filter']
    for chain,rows in changes.items():
        # -N fails if another actor created this name after the absence proof;
        # a ':' declaration would flush that actor's chain with --noflush.
        lines.append('-N '+chain if create else ':'+chain+' - [0:0]')
    for rows in changes.values():
        lines.extend(restore_row(row) for row in rows[1:])
    lines.extend(restore_row(row) for row in extra)
    return '\n'.join(lines+['COMMIT',''])
def port_rule(network,port,comments):
    row=['-A',INGRESS,'-p',network,'-m',network,'--dport',str(port)]
    if comments: row+=['-m','comment','--comment',f'router-vpn enrollment ingress {network} {port} v1']
    return row+['-j','ACCEPT']
def hook(comments):
    row=['-A',GUARD,'-i',wan]
    if comments: row+=['-m','comment','--comment',JUMP]
    return row+['-j',INGRESS]
def tail(comments):
    return ['-A',INGRESS,'-m','comment','--comment',OWNER,'-j','RETURN'] if comments else ['-A',INGRESS,'-j',MARKER]
def validate_owned(rows,comments):
    by=chains(rows); child=by.get(INGRESS,[]); proof=by.get(MARKER,[])
    if proof:
        require(proof==marker and not comments,'enrollment ownership marker changed')
    if child:
        require(comments or proof==marker,'missing enrollment ownership marker')
        require(child[0]==['-N',INGRESS] and len(child)>=2 and child[-1]==tail(comments),'enrollment child owner changed')
        seen=[]
        for row in child[1:-1]:
            require(len(row)>7 and row[3] in ('tcp','udp') and row[7].isdigit(),'invalid enrollment listener rule')
            network,port=row[3],int(row[7])
            require(1024<=port<=65535 and row==port_rule(network,port,comments),'enrollment listener meaning changed')
            seen.append((network,port))
        require(seen==sorted(set(seen)),'enrollment listener order changed')
        require(refs(rows,INGRESS)==[hook(comments)],'foreign enrollment child reference')
        guard=by.get(GUARD,[])
        require(len(guard)>=3 and guard[-2]==hook(comments) and guard[-1]==['-A',GUARD,'-j','DROP'],'enrollment hook position changed')
    else:
        require(not refs(rows,INGRESS) and not proof,'incomplete enrollment ownership graph')
    if proof:
        require(refs(rows,MARKER)==[tail(False)],'foreign enrollment marker reference')
    return by
plans=[]
for command,ipv6 in [(ipt4,False)]+([(ipt6,True)] if ipt6 else []):
    restore=command+'-restore'
    require(shutil.which(restore) is not None,'missing atomic firewall restore tool: '+restore)
    before=listing(command); by=chains(before)
    if create_only:
        require(not any(name in by or refs(before,name) for name in (GUARD,INGRESS,MARKER)),
                'boot recovery refuses an existing or partial ingress graph')
    comments=MARKER not in by and kernel_rule_available(command,['-m','comment','--comment','router-vpn capability probe','-j','RETURN'])
    by=validate_owned(before,comments)
    existing=by.get(GUARD,[]); expected_input=['-A','INPUT','-i',wan,'-j',GUARD]
    input_refs=refs(before,GUARD)
    require(input_refs in ([],[expected_input]),'foreign WAN guard reference')
    if existing:
        require(existing[0]==['-N',GUARD] and len(existing)>=2 and existing[-1]==['-A',GUARD,'-j','DROP'],'existing WAN guard owner changed')
    else:
        require(not input_refs,'WAN guard reference without its chain')
    guard=[['-N',GUARD]]
    established=['-A',GUARD,'-m','conntrack','--ctstate','ESTABLISHED,RELATED','-j','ACCEPT']
    if not kernel_rule_available(command,established[2:]):
        established=['-A',GUARD,'-m','state','--state','ESTABLISHED,RELATED','-j','ACCEPT']
        require(kernel_rule_available(command,established[2:]),'no usable stateful firewall match')
    guard.append(established)
    if ipv6: guard.append(['-A',GUARD,'-s','fe80::/10','-j','ACCEPT'])
    guard.append(['-A',GUARD,'-s',lan6 if ipv6 else lan4,'-j','ACCEPT'])
    if ipv6: guard.append(['-A',GUARD,'-p','ipv6-icmp','-j','ACCEPT'])
    for network,values in [('udp',udp),('tcp',tcp)]:
        guard.extend(['-A',GUARD,'-p',network,'-m',network,'--dport',p,'-j','ACCEPT'] for p in values)
    guard.extend([hook(comments),['-A',GUARD,'-j','DROP']])
    desired={GUARD:guard,INGRESS:[['-N',INGRESS],tail(comments)]}
    if not comments: desired[MARKER]=marker
    extra=[]
    if not input_refs:
        # Keep an existing enrollment denial hook ahead of the WAN ACCEPT rules.
        input_rules=[r for r in by.get('INPUT',[]) if r[0]=='-A']
        denial=[['-A','INPUT','-j','RV_ENROLL_DENY_IN'],['-A','INPUT','-m','comment','--comment','router-vpn enrollment denial owner v1 INPUT','-j','RV_ENROLL_DENY_IN']]
        position='2' if input_rules and input_rules[0] in denial else '1'
        extra=[['-I','INPUT',position,*expected_input[2:]]]
    body=transaction(desired,extra,create=create_only)
    tested=run(restore,['--test','--noflush'],body)
    require(tested.returncode==0,'firewall preflight failed: '+tested.stderr.strip())
    old={name:by[name] for name in desired if name in by}
    inverse=[]
    if extra: inverse.append(['-D','INPUT',*expected_input[2:]])
    created=[name for name in (GUARD,INGRESS,MARKER) if name in desired and name not in by]
    inverse.extend(['-F',name] for name in created)
    inverse.extend(['-X',name] for name in created)
    plans.append(dict(command=command,restore=restore,body=body,desired=desired,inverse=transaction(old,inverse),comments=comments))
def verify(plan):
    rows=listing(plan['command']); by=validate_owned(rows,plan['comments'])
    require(all(by.get(name)==want for name,want in plan['desired'].items()),'installed firewall readback changed')
    require(refs(rows,GUARD)==[['-A','INPUT','-i',wan,'-j',GUARD]],'installed WAN guard reference changed')
applied=[]
try:
    for plan in plans:
        result=run(plan['restore'],['--noflush'],plan['body'])
        require(result.returncode==0,'atomic firewall update failed: '+result.stderr.strip())
        applied.append(plan)
        verify(plan)
except Exception:
    for plan in reversed(applied):
        try:
            verify(plan)  # Never overwrite a concurrent foreign replacement while rolling back.
            result=run(plan['restore'],['--noflush'],plan['inverse'])
            require(result.returncode==0,'owned firewall rollback failed: '+result.stderr.strip())
        except Exception as rollback:
            print('Firewall rollback refused/failed; existing protection retained: '+str(rollback),file=sys.stderr)
    raise
print('AI-Board-VPN firewall: iptables-compatible fallback active on '+wan+'.')
if not ipt6: print('Warning: no usable IPv6 iptables filter backend; IPv6 fallback guard is unavailable.',file=sys.stderr)
PY_GUARD
}

NFT_OK=0
if [[ $KEEP_INGRESS != 1 && $FIREWALL_BACKEND != iptables ]]; then
  nft_delete=''
  nft_create=add
  if [[ $CREATE_ONLY == 1 ]]; then
    nft_create=create
  elif nft list table inet router_vpn_guard >/dev/null 2>&1; then
    nft_delete='delete table inet router_vpn_guard'
  fi
  if nft -f - <<NFT
$nft_delete
$nft_create table inet router_vpn_guard
add chain inet router_vpn_guard input { type filter hook input priority -100; policy accept; }
add chain inet router_vpn_guard router_vpn_enrollment_ingress { comment "router-vpn enrollment ingress owner v1"; }
add rule inet router_vpn_guard input iifname "$WAN" ct state established,related accept
add rule inet router_vpn_guard input iifname "$WAN" ip saddr $LAN accept
add rule inet router_vpn_guard input iifname "$WAN" ip6 saddr fe80::/10 accept
add rule inet router_vpn_guard input iifname "$WAN" ip6 saddr $LAN6 accept
add rule inet router_vpn_guard input iifname "$WAN" meta l4proto 58 accept
add rule inet router_vpn_guard input iifname "$WAN" udp dport { $UDP_PORTS } accept
add rule inet router_vpn_guard input iifname "$WAN" tcp dport { $TCP_PORTS } accept
add rule inet router_vpn_guard input iifname "$WAN" jump router_vpn_enrollment_ingress comment "router-vpn enrollment ingress jump v1"
add rule inet router_vpn_guard input iifname "$WAN" drop
NFT
  then
    NFT_OK=1
    echo "AI-Board-VPN firewall: nftables active on $WAN."
  else
    if [[ $CREATE_ONLY == 1 ]]; then
      echo 'ERROR: boot ingress creation failed; refusing another backend or existing graph replacement.' >&2
      exit 1
    fi
    echo 'Warning: nftables is unsupported on this host; trying iptables-compatible backends.' >&2
  fi
fi

if [[ $KEEP_INGRESS != 1 && $NFT_OK -eq 0 ]]; then
  install_iptables_guard
fi

IPT4=$(pick_filter 4) || { echo 'ERROR: no usable IPv4 FORWARD backend.' >&2; exit 1; }
# New base accepts follow every existing denial/admin rule. Never move a
# persisted revocation or foreign DROP out of the way to repair forwarding.
for subnet in 10.77.0.0/24 10.78.0.0/24; do
  "$IPT4" -C FORWARD -s "$subnet" -j ACCEPT >/dev/null 2>&1 || "$IPT4" -A FORWARD -s "$subnet" -j ACCEPT
  "$IPT4" -C FORWARD -d "$subnet" -j ACCEPT >/dev/null 2>&1 || "$IPT4" -A FORWARD -d "$subnet" -j ACCEPT
done

IPT6=$(pick_filter 6 || true)
if [[ -n $IPT6 ]]; then
  for subnet in fd77:77::/64 fd78:78::/64; do
    "$IPT6" -C FORWARD -s "$subnet" -j ACCEPT >/dev/null 2>&1 || "$IPT6" -A FORWARD -s "$subnet" -j ACCEPT
    "$IPT6" -C FORWARD -d "$subnet" -j ACCEPT >/dev/null 2>&1 || "$IPT6" -A FORWARD -d "$subnet" -j ACCEPT
  done
else
  echo 'Warning: IPv6 FORWARD table unavailable; IPv4 VPN forwarding remains enabled.' >&2
fi

# Capture the successful installer's exact listener policy, including preserved
# custom ports. Boot recovery consumes this read-only policy, never credentials
# or guessed Compose defaults, and never rewrites it from a runtime container.
if [[ -n ${ROUTER_VPN_RUNTIME_STATE:-} && $CREATE_ONLY != 1 && $KEEP_INGRESS != 1 ]]; then
  SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  RUNTIME_BACKEND=iptables
  if [[ $NFT_OK == 1 ]]; then RUNTIME_BACKEND=nft; fi
  python3 - "$WAN" "$LAN" "$LAN6" "$UDP_PORTS" "$TCP_PORTS" "$RUNTIME_BACKEND" <<'PY_STATE' | python3 "$SCRIPT_DIR/atomic-private-write.py" "$ROUTER_VPN_RUNTIME_STATE"
import json,sys
wan,lan4,lan6,udp,tcp,backend=sys.argv[1:]
print(json.dumps({'schema':1,'backend':backend,'wan':wan,'lan4':lan4,'lan6':lan6,
                  'udp':sorted(set(map(int,udp.split(',')))),
                  'tcp':sorted(set(map(int,tcp.split(','))))},sort_keys=True))
PY_STATE
fi

#!/usr/bin/env python3
from __future__ import annotations
import io, json, os, runpy, shlex, shutil, subprocess, tempfile, threading
from types import SimpleNamespace
from unittest.mock import Mock, patch
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
HELPER=ROOT/'router/asus-merlin-router-vpn-forwards.sh'

def exe(p:Path,body:str): p.write_text(body); p.chmod(0o755)
def run(cmd,env,ok=True):
    cp=subprocess.run(cmd,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
    if ok and cp.returncode: raise AssertionError(f'FAIL {cmd}\n{cp.stdout}\n{cp.stderr}')
    if not ok and cp.returncode==0: raise AssertionError(f'expected failure {cmd}\n{cp.stdout}')
    return cp

def lines(state,table,chain):
    p=state/f'{table}.{chain}'; return p.read_text().splitlines() if p.exists() else []
def has_field(rule, field, value):
    words=shlex.split(rule); return any(words[i:i+2]==[field,value] for i in range(len(words)-1))
def owned(state):
    return ([x for x in lines(state,'nat','PREROUTING') if has_field(x,'--comment','ROUTER_VPN')],
            [x for x in lines(state,'filter','FORWARD') if has_field(x,'--comment','ROUTER_VPN')])
def unrelated(state):
    return ([x for x in lines(state,'nat','PREROUTING') if not has_field(x,'--comment','ROUTER_VPN') and not has_field(x,'-j','ROUTER_VPN_DNAT')],
            [x for x in lines(state,'filter','FORWARD') if not has_field(x,'--comment','ROUTER_VPN') and not has_field(x,'-j','ROUTER_VPN_FWD')])
def snap(state): return {p.name:p.read_text() for p in sorted(state.iterdir()) if p.is_file()}

def simulate(reality_port):
  with tempfile.TemporaryDirectory(prefix='rv-fwd-') as td:
    b=Path(td).resolve(); bin=b/'bin'; jffs=b/'jffs/scripts'; state=b/'state'; bin.mkdir(); jffs.mkdir(parents=True); state.mkdir()
    (state/'nat.PREROUTING').write_text('-A PREROUTING -i eth0 -p tcp --dport 5555 -j DNAT --to-destination 192.168.50.99:5555\n-A PREROUTING -i eth0 -j ROUTER_VPN_DNAT\n')
    (state/'nat.ROUTER_VPN_DNAT').write_text('-A ROUTER_VPN_DNAT -p tcp --dport 443 -j DNAT --to-destination 192.168.50.133:443\n')
    (state/'filter.FORWARD').write_text('-A FORWARD -s 192.168.50.0/24 -o eth0 -j ACCEPT\n-A FORWARD -i eth0 -d 192.168.50.99 -p tcp --dport 5555 -j ACCEPT\n-A FORWARD -i eth0 -d 192.168.50.133 -j ROUTER_VPN_FWD\n')
    (state/'filter.ROUTER_VPN_FWD').write_text('-A ROUTER_VPN_FWD -p tcp --dport 443 -j ACCEPT\n')
    with (state/'nat.PREROUTING').open('a') as rules: rules.write('-A PREROUTING -i eth0 -p tcp --dport 4430 -j DNAT --to-destination 192.168.50.99:4430\n')
    # Similar names and option-like text inside another comment are foreign.
    for table,chain,jump in [('nat','PREROUTING','ROUTER_VPN_DNAT_OTHER'),('filter','FORWARD','ROUTER_VPN_FWD_OTHER')]:
        path=state/f'{table}.{chain}'
        path.write_text(path.read_text()+f'-A {chain} -i eth0 -m comment --comment ROUTER_VPN_OTHER -j ACCEPT\n-A {chain} -i eth0 -j {jump}\n-A {chain} -m comment --comment "foreign --comment ROUTER_VPN -j ROUTER_VPN_DNAT" -j ACCEPT\n')
    baseline=unrelated(state)
    exe(bin/'iptables',r'''#!/bin/sh
STATE=${ROUTER_VPN_TEST_STATE:?}; TABLE=filter
if [ "${1:-}" = -m ] && { [ "${2:-}" = comment ] || [ "${2:-}" = state ]; } && [ "${3:-}" = -h ]; then exit 0; fi
if [ "${1:-}" = -t ]; then TABLE=$2; shift 2; fi
OP=${1:-}; [ "$OP" = -S ] && { C=${2:-}; [ -n "$C" ] && { [ ! -f "$STATE/$TABLE.$C" ] || sed '/--comment "/!s/--comment ROUTER_VPN /--comment "ROUTER_VPN" /' "$STATE/$TABLE.$C"; } || cat "$STATE/$TABLE."* 2>/dev/null || true; exit 0; }
[ $# -ge 2 ] || exit 2; C=$2; shift 2; F="$STATE/$TABLE.$C"; R="-A $C"; [ $# -eq 0 ] || R="$R $*"
case "$OP" in
 -C) [ -f "$F" ] && grep -Fqx -- "$R" "$F" ;;
 -A) case " $* " in *" --dport ${ROUTER_VPN_TEST_FAIL_ADD_PORT:-__none__} "*) [ -z "${ROUTER_VPN_TEST_FAIL_ADD_PORT:-}" ] || exit 7;; esac; printf '%s\n' "$R" >>"$F" ;;
 -I) [ "${1:-}" = 1 ] || exit 2; shift; R="-A $C $*"
     case " $* " in *" --dport ${ROUTER_VPN_TEST_FAIL_ADD_PORT:-__none__} "*) [ -z "${ROUTER_VPN_TEST_FAIL_ADD_PORT:-}" ] || exit 7;; esac
     T="$F.$$"; printf '%s\n' "$R" >"$T"; [ ! -f "$F" ] || cat "$F" >>"$T"; mv "$T" "$F" ;;
 -D) [ -f "$F" ] && grep -Fqx -- "$R" "$F" || exit 1; T="$F.$$"; grep -Fvx -- "$R" "$F" >"$T" || true; mv "$T" "$F" ;;
 -F) [ -f "$F" ] || exit 1; : >"$F" ;;
 -X) [ -f "$F" ] && [ ! -s "$F" ] || exit 1; rm -f "$F" ;;
 *) exit 2;;
esac
''')
    exe(bin/'cru', """#!/bin/sh
jobs="$ROUTER_VPN_TEST_STATE/cron"
case "$1" in
 l) cat "$jobs" 2>/dev/null || true ;;
 a|d) grep -v "#$2#$" "$jobs" > "$jobs.new" 2>/dev/null || true
      [ "$1" != a ] || printf '%s #%s#\\n' "$3" "$2" >> "$jobs.new"
      mv "$jobs.new" "$jobs" ;;
 *) exit 2 ;;
esac
""")
    if not shutil.which('flock'):
        exe(bin/'flock', "#!/usr/bin/env python3\nimport fcntl, sys\nfcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX)\n")
    exe(bin/'curl',r'''#!/bin/sh
C=${ROUTER_VPN_TEST_HEALTH_COUNT:-}; if [ -n "$C" ]; then N=0; [ ! -f "$C" ] || N=$(cat "$C"); printf '%s\n' $((N+1)) >"$C"; fi
[ "${ROUTER_VPN_TEST_HEALTH:-up}" = up ] || exit 1
printf '%s\n' "${ROUTER_VPN_TEST_RESPONSE:-ready}"
''')
    exe(bin/'ip6tables-save',"#!/bin/sh\nprintf '%s\\n' '*filter' '-A FORWARD -m comment --comment ROUTER_VPN_OTHER -j ACCEPT' 'COMMIT'\n")
    exe(bin/'modprobe',"#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$ROUTER_VPN_TEST_MODULE_CALLS\"\n")
    nat=jffs/'nat-start'; fw=jffs/'firewall-start'
    (jffs/'services-start').write_text('#!/bin/sh\nexit 0\n')
    nat.write_text('#!/bin/sh\necho unrelated-nat-hook >/dev/null\n/jffs/scripts/router-vpn-forward.sh apply-nat\n')
    for name in ('cod-na-block.sh','rogue-dhcp-ra-guard.sh','att-bgw-guard.sh'):
        exe(jffs/name,'#!/bin/sh\nexit 0\n')
    fw.write_text(f'#!/bin/sh\n{jffs}/cod-na-block.sh &\n{jffs}/rogue-dhcp-ra-guard.sh\n{jffs}/att-bgw-guard.sh\n/jffs/scripts/router-vpn-forward.sh apply-filter\n')
    env=os.environ.copy(); env['REALITY_PORT']=str(reality_port); env.update(PATH=str(bin)+os.pathsep+env.get('PATH',''),ROUTER_VPN_JFFS_DIR=str(jffs),ROUTER_VPN_IPTABLES=str(bin/'iptables'),ROUTER_VPN_TEST_STATE=str(state),ROUTER_VPN_WAN_INTERFACE='eth0',ROUTER_VPN_SKIP_NVRAM='1',ROUTER_VPN_TEST_HEALTH='up',ROUTER_VPN_TEST_HEALTH_COUNT=str(b/'health-count'))

    env['ROUTER_VPN_TEST_MODULE_CALLS']=str(b/'module-calls')
    helper=HELPER
    collision=None
    if reality_port == 443:
        # Exercise the minimal ASUS shell in an existing simulation: no usable
        # command builtin or mktemp executable, including an occupied stage name.
        for name in ('awk','cat','chmod','grep','mv','rm','rmdir','sed','wc','python3','flock'):
            source=shutil.which(name)
            if source and not (bin/name).exists(): (bin/name).symlink_to(source)
        helper=b/'minimal-asus-helper.sh'
        helper.write_text(HELPER.read_text().replace('set -eu\n','set -eu\ncommand(){ return 127; }\n',1))
        real_mkdir=shlex.quote(shutil.which('mkdir'))
        exe(bin/'mkdir',f'''#!/bin/sh
case "${{1:-}}" in
 *.router-vpn.*)
   if [ $# -eq 1 ] && [ ! -f "$ROUTER_VPN_TEST_STATE/staging-collision" ]; then
     {real_mkdir} "$1" || exit 1
     printf 'foreign\\n' >"$1/foreign"
     printf '%s\\n' "$1" >"$ROUTER_VPN_TEST_STATE/staging-collision"
     exit 1
   fi ;;
esac
exec {real_mkdir} "$@"
''')
        env['PATH']=str(bin)

    run(['/bin/sh',str(helper),'install'],env); rt=jffs/'router-vpn-forward.sh'; cfg=jffs/'router-vpn-forward.conf'
    if reality_port == 443:
        collision=Path((state/'staging-collision').read_text().strip())
        assert (collision/'foreign').read_text()=='foreign\n'
    assert rt.exists() and cfg.exists(); assert f'{rt} watch || true' in nat.read_text(); assert f'{rt} watch || true' in fw.read_text(); assert unrelated(state)==baseline
    assert 'echo unrelated-nat-hook >/dev/null' in nat.read_text()
    for protected in ('cod-na-block.sh','rogue-dhcp-ra-guard.sh','att-bgw-guard.sh'): assert protected in fw.read_text()
    if os.name != 'nt':
        assert rt.stat().st_mode & 0o777 == 0o755 and cfg.stat().st_mode & 0o777 == 0o600
        assert nat.stat().st_mode & 0o777 == 0o755 and fw.stat().st_mode & 0o777 == 0o755
    assert list(jffs.glob('.*.router-vpn.*'))==([collision] if collision else []), 'owned atomic JFFS stages survived install'
    assert not (state/'nat.ROUTER_VPN_DNAT').exists() and not (state/'filter.ROUTER_VPN_FWD').exists(); assert tuple(map(len,owned(state)))==(18,18)
    module_calls=Path(env['ROUTER_VPN_TEST_MODULE_CALLS'])
    modules=module_calls.read_text()
    assert 'xt_comment' in modules
    run(['/bin/sh',str(rt),'verify'],env)
    run(['/bin/sh',str(rt),'status'],env)
    assert module_calls.read_text()==modules, 'read-only actions loaded a kernel module'

    hc=Path(env['ROUTER_VPN_TEST_HEALTH_COUNT']); hc.write_text('0\n'); run(['/bin/sh',str(rt),'apply'],env); assert hc.read_text().strip()=='1'
    cron=state/'cron'; services=jffs/'services-start'
    assert f'{rt} watch #RouterVPNForwardHealth#' in cron.read_text()
    cron.write_text('12 7 * * * other #foreign#\n')
    run(['/bin/sh',str(services)],env)
    assert 'other #foreign#' in cron.read_text() and cron.read_text().count('#RouterVPNForwardHealth#')==1
    # Invoke exactly the operation installed in Merlin's recurring job.
    watch=['/bin/sh',*shlex.split(cron.read_text().splitlines()[-1])[5:7]]
    run(watch,env|{'ROUTER_VPN_TEST_RESPONSE':'ok'},False)
    assert unrelated(state)==baseline and owned(state)==([],[])
    run(watch,env)
    assert tuple(map(len,owned(state)))==(18,18)
    s=snap(state)
    for c in ([ '/bin/sh',str(rt),'apply'],['/bin/sh',str(nat)],['/bin/sh',str(fw)]): run(c,env)
    assert snap(state)==s

    down=env|{'ROUTER_VPN_TEST_HEALTH':'down'}; run(['/bin/sh',str(rt),'apply'],down,False); run(['/bin/sh',str(nat)],down); run(['/bin/sh',str(fw)],down); assert unrelated(state)==baseline and owned(state)==([],[])
    run(['/bin/sh',str(rt),'apply'],env)

    foreign=f'-A PREROUTING -i eth0 -p tcp --dport {reality_port} -m comment --comment ROUTER_VPN_OTHER -j DNAT --to-destination 192.168.50.77:{reality_port}'; nf=state/'nat.PREROUTING'; nf.write_text(nf.read_text()+foreign+'\n'); ub=unrelated(state)
    run(['/bin/sh',str(rt),'apply'],env,False); assert unrelated(state)==ub and foreign in lines(state,'nat','PREROUTING') and owned(state)==([],[])
    nf.write_text('\n'.join(x for x in lines(state,'nat','PREROUTING') if x!=foreign)+'\n'); assert unrelated(state)==baseline; run(['/bin/sh',str(rt),'apply'],env)

    # An unrelated legacy/new REALITY port must not be mistaken for the owned
    # port. Keep both cases: existing 443 deployments and fresh 24443 installs.
    other = 443 if reality_port == 24443 else 24443
    independent = f'-A PREROUTING -i eth0 -p tcp --dport {other} -j DNAT --to-destination 192.168.50.77:{other}'
    nf.write_text(nf.read_text()+independent+'\n'); ub=unrelated(state)
    run(['/bin/sh',str(rt),'apply'],env)
    assert unrelated(state)==ub and independent in lines(state,'nat','PREROUTING') and tuple(map(len,owned(state)))==(18,18)
    nf.write_text('\n'.join(x for x in lines(state,'nat','PREROUTING') if x!=independent)+'\n')
    assert unrelated(state)==baseline

    if reality_port == 24443:
        # ASUS game forwarding hides broad DNAT ranges behind an earlier jump.
        # Default setup must refuse it; explicit opt-in owns only exact VPN ports.
        game=state/'nat.GAME_VSERVER'
        game_rules='\n'.join(f'-A GAME_VSERVER -p {proto} --dport {ports} -j DNAT --to-destination 192.168.50.96'
            for proto,ports in [('tcp','80'),('tcp','443'),('tcp','7000:9000'),('udp','7000:9000'),('udp','49152:65535')])+'\n'
        game.write_text(game_rules)
        jump='-A PREROUTING -d 99.88.243.10/32 -j GAME_VSERVER'
        nf.write_text(jump+'\n'+nf.read_text()); gaming_baseline=unrelated(state)
        run(['/bin/sh',str(rt),'verify'],env,False)
        run(['/bin/sh',str(rt),'apply'],env,False)
        assert owned(state)==([],[]) and unrelated(state)==gaming_baseline and game.read_text()==game_rules
        for restriction,port in [('tcp --dport 7000:9000','tcp/8388'),
                                 ('udp --dport 49152:65535','udp/51820'),
                                 ('udp -m multiport --dports 8443,9000','udp/8443')]:
            game.write_text(f'-A GAME_VSERVER -p {restriction} -j DNAT --to-destination 192.168.50.96\n')
            refused=run(['/bin/sh',str(rt),'apply'],env,False)
            assert f'can own {port}' in refused.stderr and owned(state)==([],[])
        game.write_text(game_rules)
        saved_config=cfg.read_text()
        priority=env|{'ROUTER_VPN_ALLOW_PORT_OVERRIDE':'1'}
        run(['/bin/sh',str(rt),'install'],priority)
        assert ': "${ROUTER_VPN_ALLOW_PORT_OVERRIDE:=1}"' in cfg.read_text()
        run(['/bin/sh',str(rt),'verify'],env) # The priority decision persists.
        assert tuple(map(len,owned(state)))==(18,18) and unrelated(state)==gaming_baseline
        assert all(has_field(row,'--comment','ROUTER_VPN') for row in lines(state,'nat','PREROUTING')[:18])
        # A later ASUS refresh may prepend the game jump. Verify catches it and
        # reconciliation moves only our rules, preserving foreign relative order.
        nf.write_text(jump+'\n'+'\n'.join(row for row in lines(state,'nat','PREROUTING') if row!=jump)+'\n')
        run(['/bin/sh',str(rt),'verify'],env,False)
        run(['/bin/sh',str(rt),'apply'],env)
        assert all(has_field(row,'--comment','ROUTER_VPN') for row in lines(state,'nat','PREROUTING')[:18])
        assert unrelated(state)==gaming_baseline and game.read_text()==game_rules
        run(['/bin/sh',str(rt),'remove'],env)
        assert owned(state)==([],[]) and unrelated(state)==gaming_baseline and game.read_text()==game_rules
        nf.write_text('\n'.join(row for row in lines(state,'nat','PREROUTING') if row!=jump)+'\n'); game.unlink()
        cfg.write_text(saved_config); cfg.chmod(0o600)
        run(['/bin/sh',str(rt),'install'],env)
        assert unrelated(state)==baseline

    # A failed readback after writes withdraws both sets. Use an extra same-tag
    # rule on a previously configured port to represent a stale installation.
    stale=f'-A PREROUTING -i eth0 -p tcp --dport 19876 -m comment --comment ROUTER_VPN -j DNAT --to-destination 192.168.50.133:19876'
    nf.write_text(nf.read_text()+stale+'\n')
    run(['/bin/sh',str(rt),'apply'],env,False)
    assert unrelated(state)==baseline and owned(state)==([],[])
    run(['/bin/sh',str(rt),'apply'],env)

    # force a fresh add, then inject failure
    run(['/bin/sh',str(rt),'remove'],env); assert rt.exists() and cfg.exists(); assert owned(state)==([],[])
    fail=env|{'ROUTER_VPN_TEST_FAIL_ADD_PORT':'8443'}; run(['/bin/sh',str(rt),'apply'],fail,False); assert unrelated(state)==baseline and owned(state)==([],[])
    run(['/bin/sh',str(rt),'apply'],env)

    for override in ({'REALITY_PORT':'8786'}, {'ACME_INTERNAL_PORT':'8787'}, {'REALITY_PORT':'0080'}):
        run(['/bin/sh',str(rt),'apply'],env|override,False)
        assert unrelated(state)==baseline and owned(state)==([],[])
        run(['/bin/sh',str(rt),'apply'],env)
    good=cfg.read_text(); cfg.write_text(good.replace(': "${WG_PORT:=51820}"','WG_PORT=not-a-port')); run(['/bin/sh',str(rt),'apply'],env,False); assert unrelated(state)==baseline and owned(state)==([],[]); cfg.write_text(good)
    run(['/bin/sh',str(rt),'apply'],env); run(['/bin/sh',str(rt),'remove'],env); assert rt.exists() and cfg.exists(); assert 'router-vpn-forward.sh' not in nat.read_text() and 'router-vpn-forward.sh' not in fw.read_text(); assert unrelated(state)==baseline
    assert '#RouterVPNForwardHealth#' not in cron.read_text() and 'other #foreign#' in cron.read_text()
    run(watch,env,False)
    assert owned(state)==([],[])
    run(['/bin/sh',str(rt),'apply'],env); run(['/bin/sh',str(rt),'verify'],env)

    bad='-A PREROUTING -i eth0 -p udp --dport 45999 -m comment --comment ROUTER_VPN -j DNAT --to-destination 192.168.50.133:45999'; nf.write_text(nf.read_text()+bad+'\n'); run(['/bin/sh',str(rt),'verify'],env,False); nf.write_text('\n'.join(x for x in lines(state,'nat','PREROUTING') if x!=bad)+'\n'); run(['/bin/sh',str(rt),'verify'],env)
    for protected in ('cod-na-block.sh','rogue-dhcp-ra-guard.sh','att-bgw-guard.sh'): assert protected in fw.read_text()

    # The persisted config is sourced as root. A symlink must be rejected before
    # any content in its target can execute.
    marker=b/'config-was-sourced'
    evil=b/'evil-forward.conf'; evil.write_text(f'touch {marker}\n')
    cfg.unlink(); cfg.symlink_to(evil)
    run(['/bin/sh',str(rt),'status'],env,False)
    assert not marker.exists(), 'symlinked AI-Board-VPN config was sourced as root'
    cfg.unlink(); cfg.write_text(good); cfg.chmod(0o600)

    # A symlink in the JFFS ancestry is also rejected before persistent files are
    # read or written.
    real_parent=b/'real-jffs'; real_scripts=real_parent/'scripts'; real_scripts.mkdir(parents=True)
    alias=b/'jffs-alias'; alias.symlink_to(real_parent, target_is_directory=True)
    redirected=env|{'ROUTER_VPN_JFFS_DIR':str(alias/'scripts')}
    run(['/bin/sh',str(HELPER),'status'],redirected,False)
    assert not list(real_scripts.iterdir()), 'redirected JFFS ancestry received AI-Board-VPN state'
    if collision: assert (collision/'foreign').read_text()=='foreign\n', 'foreign staging collision was removed'
  print(f'ASUS AI-Board-VPN fail-open forwarding simulation (REALITY {reality_port}): OK')

def forwarding_health():
    product = runpy.run_path(str(ROOT/'server/scripts/setup-center-product-server.py'))
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp).resolve()
        config = base/'config/transports/server.json'
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps({"inbounds": [
            {"tag": "hy2-in", "listen_port": 18001}, {"tag": "ss-in", "listen_port": 18002}]}))
        config.chmod(0o600)
        control = {"ok": True, "paused": False, "emergency": False}
        status = {"ok": True, "errors": [], "listeners": [
            {"protocol":"udp","port":18001}, {"protocol":"tcp","port":18002}, {"protocol":"udp","port":18002}]}
        healthy = product["Handler"].__new__(product["Handler"])
        healthy.server = SimpleNamespace(base_dir=base, forwarding_health_lock=threading.Lock())
        healthy.path = "/forwarding-healthz"
        healthy.send_response, healthy.send_header, healthy.end_headers = Mock(), Mock(), Mock()
        def observe(paused=False, listeners=None, flags="0x91", errors=None):
            healthy._loopback_admin_json = Mock(side_effect=[
                dict(control, paused=paused), dict(status, listeners=status["listeners"] if listeners is None else listeners,
                                                   errors=[] if errors is None else errors)])
            healthy.wfile = io.BytesIO()
            healthy.server.forwarding_health_expires = 0.0
            with patch.object(Path, "read_text", return_value=flags):
                healthy.do_GET()
            return healthy.send_response.call_args.args[0], healthy.wfile.getvalue()
        assert observe() == (200, b"ready\n")
        for result in (observe(paused=True), observe(listeners=[]), observe(flags="0x90"), observe(errors=["nft unavailable"])):
            assert result == (503, b"unavailable\n")
    print("Setup Center forwarding readiness: OK")

def main():
  forwarding_health()
  for port in (24443, 443):
    simulate(port)

if __name__=='__main__': main()

#!/usr/bin/env python3
"""Qualify the current Linux engine through real TUN and the shipping nft guard.

This is a new CI implementation, not a recovered historical harness. It reuses
the current smoke generator and previously compiled peer package. Evidence is
accepted only after the original processes, namespaces and descriptors retire.
The fifteen cases cover fourteen IPv4 carrier families and do not qualify desktop controllers, DNS/IPv6,
mobile hardware, Tor, Rosenpass rotation or WAN performance.
"""
import argparse
import ast
import copy
import ctypes
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

PATH = "deploy/qualify-native-tun.py"
BUILDER = "deploy/build-native-runtime.py"
PREFIX = "deploy/qualify-native-prefix.py"
OWNER = "deploy/build-independent-vpn-peers.py"
AWG_INITIALIZER = "server/init/noninteractive.sh"
AWG_MODES = ("awg2-fast", "awg2-strong")
AWG_PARAMETER_NAMES = ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4")
PROTOCOLS = (
    "socks", "http", "https", "shadowsocks", "hysteria2", "naive-h2", "naive-h3",
    "wireguard", "openvpn-tcp", "openvpn-udp", "amneziawg", "reality-vision",
    "reality-pq-vision", "reality-xhttp",
)
CASES = tuple((case_id, protocol) for protocol in PROTOCOLS
              for case_id in (AWG_MODES if protocol == "amneziawg" else (protocol,)))
CASE_IDS = tuple(case_id for case_id, _ in CASES)
PQ_PROTOCOLS = ("reality-pq-vision", "reality-xhttp")
SERVER, CLIENT, TARGET, TUN_ADDRESS = "198.19.0.1", "198.19.0.2", "198.19.255.1", "172.29.91.1"
TUN, PAYLOAD_BYTES = "router-vpn", 262144
RUN_SECONDS, UNWIND_SECONDS = 1800, 120
SCOPE = ("current Linux/amd64 IPv4 HTTPS through a real kernel TUN and the shipping generic nft guard; "
         "separate from desktop controller, DNS/IPv6, mobile hardware and WAN qualification")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


def helpers(repo):
    q = module(repo / PREFIX, "routervpn_tun_prefix_primitives")
    uid = os.geteuid()
    if uid == 0 and (repo / OWNER).stat().st_uid != 0:
        require(re.fullmatch("[1-9][0-9]*", os.environ.get("SUDO_UID", "")), "Original source caller is absent")
        uid = int(os.environ["SUDO_UID"])
    raw = q.read_file(repo / OWNER, uid=uid)[0]
    owner = module(repo / OWNER, "routervpn_tun_original_owner")
    require(q.read_file(repo / OWNER, uid=uid)[0] == raw, "Original owner source changed while loading")
    return q, owner


def generated_awg_presets(repo):
    """Read the captured initializer's literal presets without executing it."""
    raw = (repo / AWG_INITIALIZER).read_bytes()
    require(0 < len(raw) <= 1 << 20, "Captured AWG initializer exceeds its source bound")
    text = raw.decode("utf-8")
    functions = re.findall(r"(?ms)^make_awg\(\)\{\n(.*?)^\}\n", text)
    require(len(functions) == 1, "Captured AWG generator is not unique")
    prefix = ('  local mode=$1 jc=$2 jmax=$3 mtu=$4\n'
              '  mkdir -p "$BASE/client-bundle/generated/$mode"\n'
              '  python3 "$PRIVATE_WRITE" "$BASE/client-bundle/generated/$mode/awg.conf" <<CFG\n')
    body = functions[0]
    require(body.startswith(prefix) and body.endswith("CFG\n") and body.count("\nCFG\n") == 1,
            "Captured AWG writer or literal template changed")
    template = body[len(prefix):-len("CFG\n")]
    require(template.startswith("[Interface]\n") and template.count("[Peer]\n") == 1,
            "Captured AWG template sections changed")
    interface = {}
    for line in template.split("[Peer]\n", 1)[0].splitlines()[1:]:
        match = re.fullmatch(r"([A-Za-z][A-Za-z0-9]*) = (.+)", line)
        require(match is not None and match[1].lower() not in interface, "Captured AWG interface field differs")
        interface[match[1].lower()] = match[2]
    require(set(interface) == set(AWG_PARAMETER_NAMES) | {"address", "privatekey", "dns", "mtu"}
            and (interface["jc"], interface["jmax"], interface["mtu"]) == ("$jc", "$jmax", "$mtu"),
            "Captured AWG parameter substitutions changed")
    calls = {}
    for line in text.splitlines():
        if not re.match(r"^\s*make_awg(?:\s|$)", line):
            continue
        match = re.fullmatch(r"make_awg (awg2-fast|awg2-strong|awg2-pq) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,9}) ([1-9][0-9]{0,9})", line)
        require(match is not None and match[1] not in calls, "Captured AWG preset invocation changed")
        calls[match[1]] = match.group(2, 3, 4)
    require(set(calls) == set(AWG_MODES) | {"awg2-pq"}, "Captured Fast/Strong generator calls differ")
    presets = {}
    for mode in AWG_MODES:
        jc, jmax, mtu_text = calls[mode]
        parameters = {name: interface[name] for name in AWG_PARAMETER_NAMES}
        parameters.update(jc=jc, jmax=jmax)
        for name in AWG_PARAMETER_NAMES[:7]:
            value = parameters[name]
            require(re.fullmatch(r"0|[1-9][0-9]{0,9}", value) is not None and 0 <= int(value) <= 65535,
                    "Captured AWG scalar is not a bounded literal")
        require(int(parameters["jc"]) > 0 and int(parameters["jmin"]) <= int(parameters["jmax"]),
                "Captured AWG junk bounds differ")
        ranges = []
        for name in AWG_PARAMETER_NAMES[7:]:
            match = re.fullmatch(r"(0|[1-9][0-9]{0,9})(?:-(0|[1-9][0-9]{0,9}))?", parameters[name])
            require(match is not None, "Captured AWG header is not a literal scalar or range")
            low, high = int(match[1]), int(match[2] if match[2] is not None else match[1])
            require(0 <= low <= high <= (1 << 32) - 1
                    and all(high < start or low > end for start, end in ranges),
                    "Captured AWG header ranges overlap or exceed their bound")
            ranges.append((low, high))
        mtu = int(mtu_text)
        require(1280 <= mtu <= 1500, "Captured AWG MTU exceeds the original peer bound")
        presets[mode] = {"parameters": parameters, "mtu": mtu}
    return {"source": AWG_INITIALIZER, "source_sha256": digest(raw), "modes": presets}


class Adapt(ast.NodeTransformer):
    """Change qualification boundaries, preserving current carrier generation."""
    def __init__(self):
        self.counts = dict(token=0, exchange=0, refused=0, stop=0, awg=0, xray=0,
                           spawn=0, cover=0, ingress=0, configuration=0, report=0, loop=0, paths=0)

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "token":
            require(ast.unparse(node.value) == "os.urandom(32)", "Current smoke token changed")
            node.value.args[0] = ast.Constant(PAYLOAD_BYTES)
            self.counts["token"] += 1
        elif len(node.targets) == 1 and isinstance(node.targets[0], ast.Tuple) and [
                item.id if isinstance(item, ast.Name) else None for item in node.targets[0].elts] == ["config_path", "log_path"]:
            original = ast.parse("config_path, log_path = work/(protocol+'-'+role+'.json'), work/(protocol+'-'+role+'.log')").body[0]
            require(ast.dump(node, include_attributes=False) == ast.dump(original, include_attributes=False),
                    "Current generated configuration/log paths changed")
            node = ast.parse("config_path, log_path = work/(case_id+'-'+role+'.json'), work/(case_id+'-'+role+'.log')").body[0]
            self.counts["paths"] += 1
        return self.generic_visit(node)

    def visit_FunctionDef(self, node):
        arguments = [value.arg for value in node.args.args]
        if node.name == "exchange":
            require(arguments == ["proxy_port"], "Current smoke exchange changed")
            node.body = ast.parse("return QUAL.exchange(proxy_port, target_host, target_port, certificate, token, phase)").body
            self.counts["exchange"] += 1
            return node
        if node.name == "refused":
            require(arguments == ["reason"] and len(node.body) == 2
                    and isinstance(node.body[0], ast.Try) and isinstance(node.body[1], ast.Raise),
                    "Current smoke refusal changed")
            node.body = ast.parse("return QUAL.refused(reason, proxy_port, target_host, target_port, certificate, token, phase)").body
            self.counts["refused"] += 1
            return node
        if node.name == "stop":
            require(arguments == ["process"] and [value.arg for value in node.args.kwonlyargs] == ["clean"],
                    "Current smoke stop changed")
            node.body = ast.parse("return QUAL.stop(process, clean=clean)").body
            self.counts["stop"] += 1
            return node
        return self.generic_visit(node)

    def visit_Call(self, node):
        node = self.generic_visit(node)
        if isinstance(node.func, ast.Name) and node.func.id in ("build_awg_smoke_peer", "build_xray_smoke_peer"):
            kind = "awg" if node.func.id == "build_awg_smoke_peer" else "xray"
            node.func = ast.Attribute(ast.Name("QUAL", ast.Load()), "provided_" + kind, ast.Load())
            self.counts[kind] += 1
        elif ast.unparse(node.func) == "subprocess.Popen":
            if node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "command":
                role, key = ast.Name("role", ast.Load()), "spawn"
            else:
                require(node.args and isinstance(node.args[0], ast.List) and len(node.args[0].elts) == 5
                        and isinstance(node.args[0].elts[1], ast.Constant) and node.args[0].elts[1].value == "cover",
                        "Unowned current smoke process")
                role, key = ast.Constant("cover"), "cover"
            node.func = ast.Attribute(ast.Name("QUAL", ast.Load()), "spawn", ast.Load())
            node.args.insert(0, role)
            self.counts[key] += 1
        return node

    def visit_With(self, node):
        node = self.generic_visit(node)
        if len(node.items) == 1:
            call = node.items[0].context_expr
            if isinstance(call, ast.Call) and ast.unparse(call.func) == "socket.create_connection":
                require(ast.unparse(call) == "socket.create_connection(('127.0.0.1', proxy_port), timeout=3)"
                        and len(node.body) == 2 and ast.unparse(node.body[0]) == "stream.sendall(bytes((5, 1, 0)))"
                        and isinstance(node.body[1], ast.If)
                        and ast.unparse(node.body[1].test) == "exact(stream, 2) != bytes((5, 0))",
                        "Current invalid-credential readiness changed")
                self.counts["ingress"] += 1
                return ast.parse("QUAL.prove_ingress(proxy_port)").body
        return node

    def visit_Expr(self, node):
        node = self.generic_visit(node)
        value = node.value
        if isinstance(value, ast.Call) and ast.unparse(value.func) == "config_path.write_text":
            self.counts["configuration"] += 1
            return ast.parse("QUAL.configure(protocol, role, configuration)").body + [node]
        if (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "print"
                and any(isinstance(item, ast.Constant) and isinstance(item.value, str)
                        and item.value.startswith("Native protocol traffic: ") for item in ast.walk(value))):
            self.counts["report"] += 1
            return ast.parse('QUAL.finish_case(processes[1])\nprint("Current kernel TUN case passed: " + case_id, flush=True)').body
        return node

    def visit_For(self, node):
        node = self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.target.id == "protocol":
            require(ast.literal_eval(node.iter) == PROTOCOLS + ("ss-v2ray", "split", "max"),
                    "Current carrier generator matrix changed")
            node.target = ast.Tuple([ast.Name("case_id", ast.Store()), ast.Name("protocol", ast.Store())], ast.Store())
            node.iter = ast.Tuple([ast.Tuple([ast.Constant(case_id), ast.Constant(protocol)], ast.Load())
                                   for case_id, protocol in CASES], ast.Load())
            cases = [value for value in node.body if isinstance(value, ast.Try) and value.finalbody]
            require(len(cases) == 1, "Current per-carrier cleanup changed")
            cases[0].body[:0] = ast.parse("QUAL.begin(case_id, protocol, upstream_port, proxy_port, cover_port, target_host, target_port, certificate, token, work)").body
            cases[0].finalbody += ast.parse("QUAL.cleanup_case()").body
            self.counts["loop"] += 1
        return node


def adaptation(repo):
    raw = (repo / BUILDER).read_bytes()
    text = raw.decode("utf-8")
    functions = [item for item in ast.parse(text).body if isinstance(item, ast.FunctionDef) and item.name == "smoke_protocols"]
    require(len(functions) == 1, "Current smoke generator is not unique")
    original = functions[0]
    adapter = Adapt()
    node = adapter.visit(copy.deepcopy(original))
    node.name = "qualify_protocols"
    require(adapter.counts == dict.fromkeys(adapter.counts, 1), "Current source hook count differs")
    tree = ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[]))
    evidence = {"builder_sha256": digest(raw),
                "smoke_function_sha256": digest(ast.get_source_segment(text, original).encode()),
                "adapted_function_sha256": digest(ast.unparse(tree).encode()),
                "hooks": adapter.counts, "protocols": list(PROTOCOLS), "case_ids": list(CASE_IDS),
                "generated_awg": generated_awg_presets(repo)}
    return tree, evidence


class Native:
    """Keep the actual child unreaped until its original pidfd join."""
    def __init__(self, qualification, role, child):
        self.qualification, self.role, self.child = qualification, role, child
        self.stop_requested = False

    @property
    def pid(self):
        return self.child["process"].pid

    def poll(self):
        if self.child["join"] is not None:
            return self.child["join"]["exit_code"]
        q, owner = self.qualification.q, self.qualification.owner
        if not q.child_terminal(self.child, owner):
            return None
        result = os.waitid(os.P_PIDFD, self.child["pidfd"], os.WEXITED | os.WNOHANG | os.WNOWAIT)
        require(result is not None, "Original terminal native child has no wait result")
        return result.si_status if result.si_code == os.CLD_EXITED else -result.si_status


class Qualification:
    def __init__(self, plan, q, owner, tools):
        self.plan, self.q, self.owner, self.tools = plan, q, owner, tools
        self.root = Path(plan["private_root"])
        self.repo = self.root / "source"
        self.results = self.root / "results"
        self.records, self.current, self.children, self.probes = [], None, [], []
        self.holder, self.peer_fd, self.client = None, None, None
        self.peer_identity = None
        self.link = False
        self.command_count = 0
        self.cleanup_attempted = False
        self.server_namespace = q.namespace_identity("/proc/self/ns/net")

    def environment(self):
        return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
                "HOME": str(self.root), "TMPDIR": str(self.root / "tmp"),
                "PYTHONDONTWRITEBYTECODE": "1", "GOMAXPROCS": "1"}

    def call(self, argv, *, client=False, check=True, env=None):
        require(argv and (argv[0] in self.tools or str(argv[0]) == sys.executable), "Uncaptured qualification command")
        command = [self.tools.get(argv[0], str(argv[0])), *map(str, argv[1:])]
        fds = ()
        if client:
            self.client_current()
            command = [self.tools["nsenter"], "--net=/proc/self/fd/" + str(self.peer_fd), "--", *command]
            fds = (self.peer_fd,)
        result = subprocess.run(command, capture_output=True, text=True, timeout=20,
                                env=env or self.environment(), pass_fds=fds, check=False)
        self.command_count += 1
        require(len(result.stdout) <= 2 << 20 and len(result.stderr) <= 64 << 10, "Namespace command output exceeds its bound")
        if check and result.returncode != 0:
            raise ValueError("Original namespace command failed: " + str(argv[0]) + ": " + result.stderr[-2048:])
        return result

    def client_current(self):
        require(self.peer_fd is not None and self.holder is not None
                and not self.q.child_terminal(self.holder, self.owner), "Original client namespace holder is not live")
        info = os.fstat(self.peer_fd)
        require([info.st_dev, info.st_ino] == self.peer_identity
                and self.q.namespace_identity("/proc/" + str(self.holder["process"].pid) + "/ns/net") == self.peer_identity,
                "Original client namespace identity changed")

    def json_command(self, argv, *, client=False):
        return self.q.decode(self.call(argv, client=client).stdout)

    def provided(self, kind):
        row = self.plan["peers"][kind]
        path = Path(row["path"])
        raw, info = self.q.read_file(path, limit=256 << 20)
        require(digest(raw) == row["sha256"] and self.q.info_record(info) == row["identity"],
                "Original root-copied independent peer changed")
        return path

    def provided_awg(self, *_args):
        return self.provided("awg")

    def provided_xray(self, *_args):
        return self.provided("xray")

    def guard(self, action):
        require(self.current is not None and action in ("apply", "release", "force-off", "status"), "Unknown guard operation")
        env = self.environment()
        env.update(HOMEVPN_ROOT=str(self.current_root / "guard"),
                   HOMEVPN_PROFILE_ID=self.current["profile_id"],
                   HOMEVPN_ENDPOINT=SERVER, HOMEVPN_STANDARD_ENGINE="native",
                   HOMEVPN_EXTERNAL_SESSION=self.session,
                   HOMEVPN_NATIVE_ENDPOINTS_JSON=json.dumps([SERVER]),
                   HOMEVPN_NATIVE_EGRESS_JSON=json.dumps(self.current["physical_egress"]))
        return self.call([sys.executable, "-B", self.repo / "modes/kill-switch.py", action],
                         client=True, env=env)

    def guard_state(self):
        raw = self.q.read_file(self.current_root / "guard/run/kill-switch.json", limit=64 << 10)[0]
        state = self.q.decode(raw)
        require(state.get("policy") == "always" and state.get("profile_id") == self.current["profile_id"]
                and state.get("policy_profile_id") == self.current["profile_id"]
                and state.get("endpoint") == SERVER and state.get("endpoint_ips") == [SERVER]
                and state.get("native_egress") == self.current["physical_egress"]
                and state.get("home_lan_access") is False and state.get("enforced") is True
                and state.get("platform") == "linux", "Actual shipping guard state differs")
        table = self.json_command(["nft", "-j", "list", "table", "inet", "router_vpn_killswitch"], client=True)
        chains = [row["chain"] for row in table["nftables"] if "chain" in row]
        require(len(chains) == 1 and chains[0].get("hook") == "output" and chains[0].get("policy") == "drop"
                and chains[0].get("prio") == -310, "Actual shipping output guard is absent")
        return {"state_sha256": digest(raw), "nft": table}

    def route(self, *, source=None, startup=False):
        argv = ["ip", "-j", "route", "get", TARGET]
        if source is not None:
            argv += ["from", source]
        result = self.call(argv, client=True, check=False)
        if startup and result.returncode != 0:
            raise OSError("Original TUN route is not ready")
        require(result.returncode == 0, "Actual target route lookup failed")
        rows = self.q.decode(result.stdout)
        require(len(rows) == 1, "Actual target route is not unique")
        return rows[0]

    def payload_route(self):
        route = self.route(source=TUN_ADDRESS, startup=True)
        if route.get("dev") != TUN:
            raise OSError("Original payload route is not yet through TUN")
        require(route.get("dst") == TARGET and route.get("from") == TUN_ADDRESS,
                "Original payload route source changed")
        return route

    def probe(self, kind, *, client, source=None):
        args = [sys.executable, "-B", str(self.repo / PATH), "--probe", kind, TARGET, str(self.target_port)]
        if kind == "tls":
            args += [str(self.certificate), str(self.token_path), source]
        elif kind == "socks":
            args[-2:] = ["127.0.0.1", str(self.current["proxy_port"])]
        require(kind in ("tls", "tcp", "socks"), "Unknown native probe")
        fds = ()
        expected_namespace = self.server_namespace
        if client:
            self.client_current()
            expected_namespace = self.peer_identity
            args = [self.tools["nsenter"], "--net=/proc/self/fd/" + str(self.peer_fd), "--", *args]
            fds = (self.peer_fd,)
        path = self.current_root / ("probe-" + str(len(self.probes)) + ".json")
        log = path.open("xb")
        child = None
        try:
            child = self.q.spawn_original(args, self.owner, log=log, env=self.environment(), pass_fds=fds)
            self.probes.append(child)
            joined = self.q.join_child(child, self.owner, seconds=8, retire=True)
            require(joined["exit_code"] in (0, 1) and all(joined.get(key) is True for key in
                    ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "pipes_closed", "log_closed"))
                    and not joined["term_sent"] and not joined["kill_sent"], "Actual probe did not join normally")
            evidence = self.q.decode(self.q.read_file(path, limit=64 << 10)[0])
            require(evidence.get("network_namespace") == expected_namespace, "Probe used a different original namespace")
            evidence["join"] = joined
            if joined["exit_code"] == 0:
                require(evidence.get("kind") == kind, "Successful probe kind differs")
                if kind == "tls":
                    require(evidence.get("local_address") == source
                            and evidence.get("payload_bytes") == PAYLOAD_BYTES
                            and evidence.get("verified_tls_name") == "localhost"
                            and self.q.hexsha(evidence.get("payload_sha256"))
                            and self.q.hexsha(evidence.get("request_nonce"), 32), "Actual TLS response changed")
            else:
                require(evidence.get("kind") == ("connect-failure" if kind == "tcp" else "network-failure"),
                        "An integrity failure is not a network refusal")
            return evidence
        finally:
            if child is not None and child.get("join") is None:
                self.q.join_child(child, self.owner, retire=True)
            if not log.closed:
                log.close()

    def blocked(self):
        route = self.route()
        require(route.get("dev") == "rv-client" and route.get("dst") == TARGET
                and route.get("gateway") == SERVER and route.get("prefsrc") == CLIENT,
                "Physical denial lacks the original usable route")
        probe = self.probe("tcp", client=True)
        require(probe.get("connected") is False and probe["join"]["exit_code"] == 1,
                "Fresh physical TCP connection was not denied")
        control = self.probe("tls", client=False, source=TARGET)
        require(control["join"]["exit_code"] == 0, "Independent target control is not alive")
        return {"oracle": "fresh-physical-tcp-connect-denied", "physical_route": route,
                "probe": probe, "independent_direct_control": control}

    def begin(self, case_id, protocol, upstream_port, proxy_port, cover_port, target_host, target_port, certificate, token, work):
        require(self.current is None and len(self.records) < len(CASES)
                and (case_id, protocol) == CASES[len(self.records)] and target_host == TARGET,
                "Case order, carrier or original target changed")
        self.current_root = self.root / "cases" / case_id
        self.current_root.mkdir(mode=0o700)
        (self.current_root / "guard").mkdir(mode=0o700)
        self.token_path = self.current_root / "token"
        self.q.write_bytes(self.token_path, token)
        require(len(token) == PAYLOAD_BYTES, "Current target payload size differs")
        self.certificate, self.target_port = certificate, target_port
        self.session = os.urandom(16).hex()
        network = "udp" if protocol in ("hysteria2", "naive-h3", "wireguard", "openvpn-udp", "amneziawg") else "tcp"
        preset = self.plan["adaptation"]["generated_awg"]["modes"].get(case_id)
        require((preset is not None) == (protocol == "amneziawg"), "Generated AWG case identity changed")
        self.current = {"case_id": case_id, "protocol": protocol, "profile_id": "tun-" + case_id, "status": "failed",
                        "tun_mtu": preset["mtu"] if preset is not None else 1280,
                        "upstream_port": upstream_port, "proxy_port": proxy_port, "cover_port": cover_port,
                        "physical_egress": [{"host": SERVER, "port": upstream_port, "network": network}],
                        "tun_https_by_phase": {}, "refused_https_exchanges": {}, "native_children": [],
                        "cleanup_errors": []}
        if preset is not None:
            self.current["awg_preset_source_sha256"] = self.plan["adaptation"]["generated_awg"]["source_sha256"]
        self.children, self.probes, self.client = [], [], None
        self.cleanup_attempted = False
        self.records.append(self.current)
        self.q.write_json(self.current_root / "guard/routers.json", {
            "selected_id": self.current["profile_id"], "profiles": [{
                "id": self.current["profile_id"], "endpoint": SERVER,
                "kill_switch_policy": "always", "home_lan_access": False}]})
        holder_source = "import sys; sys.stdout.write('ready\\n'); sys.stdout.flush(); sys.stdin.buffer.read()"
        self.holder = self.q.spawn_original([self.tools["unshare"], "--net", "--", sys.executable, "-I", "-c", holder_source],
                                            self.owner, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.environment())
        require(select.select([self.holder["process"].stdout], [], [], 5)[0]
                and self.holder["process"].stdout.readline(16) == b"ready\n",
                "Original client namespace holder did not become ready")
        require(not self.q.child_terminal(self.holder, self.owner), "Original client holder exited at startup")
        self.peer_fd = os.open("/proc/" + str(self.holder["process"].pid) + "/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        info = os.fstat(self.peer_fd)
        self.peer_identity = [info.st_dev, info.st_ino]
        require(self.peer_identity not in (self.server_namespace, self.plan["host_net_namespace"]),
                "Client namespace is not isolated")
        self.current["client_network_namespace"] = self.peer_identity
        self.call(["ip", "link", "set", "lo", "up"], client=True)
        self.call(["ip", "link", "add", "rv-server", "type", "veth", "peer", "name", "rv-client"])
        self.link = True
        self.call(["ip", "link", "set", "rv-client", "netns", str(self.holder["process"].pid)])
        self.call(["sysctl", "-qw", "net.ipv6.conf.rv-server.disable_ipv6=1"])
        self.call(["sysctl", "-qw", "net.ipv6.conf.rv-client.disable_ipv6=1"], client=True)
        self.call(["ip", "address", "add", SERVER + "/30", "dev", "rv-server"])
        self.call(["ip", "address", "add", CLIENT + "/30", "dev", "rv-client"], client=True)
        self.call(["ip", "link", "set", "rv-server", "up"])
        self.call(["ip", "link", "set", "rv-client", "up"], client=True)
        self.call(["ip", "route", "add", "default", "via", SERVER, "dev", "rv-client"], client=True)
        require(not [row for row in self.json_command(["nft", "-j", "list", "tables"], client=True)["nftables"] if "table" in row],
                "Fresh client namespace has firewall tables")
        self.guard("apply")
        self.current["guard"] = self.guard_state()
        self.current["before_tun"] = self.blocked()

    def configure(self, protocol, role, configuration):
        require(protocol == self.current["protocol"] and role in (
            "server", "client", "client-invalid-uuid", "client-invalid-mlkem", "client-restored"),
            "Unexpected current carrier configuration")
        if protocol == "amneziawg":
            require(self.current["case_id"] in AWG_MODES and role in ("server", "client")
                    and role not in self.current.get("applied_amnezia", {}),
                    "Generated AWG preset lost its original case or configuration")
            preset = self.plan["adaptation"]["generated_awg"]["modes"][self.current["case_id"]]
            if role == "server":
                require(isinstance(configuration.get("parameters"), dict)
                        and set(configuration["parameters"]) == set(AWG_PARAMETER_NAMES)
                        and configuration.get("listen_port") == self.current["upstream_port"],
                        "Current passive AWG peer configuration changed")
                configuration["parameters"] = dict(preset["parameters"])
                configuration["mtu"] = preset["mtu"]
                applied = {"parameters": dict(configuration["parameters"]), "mtu": configuration["mtu"]}
            else:
                endpoints = configuration.get("endpoints")
                require(isinstance(endpoints, list) and len(endpoints) == 1
                        and endpoints[0].get("type") == "routervpn-amneziawg"
                        and endpoints[0].get("tag") == "selected" and endpoints[0].get("system") is False
                        and endpoints[0].get("mtu") == 1280
                        and isinstance(endpoints[0].get("amnezia"), dict)
                        and set(endpoints[0]["amnezia"]) == set(AWG_PARAMETER_NAMES),
                        "Current generated AWG client endpoint changed")
                endpoint = endpoints[0]
                endpoint["amnezia"], endpoint["mtu"] = dict(preset["parameters"]), preset["mtu"]
                applied = {"parameters": dict(endpoint["amnezia"]), "mtu": endpoint["mtu"]}
            self.current.setdefault("applied_amnezia", {})[role] = applied
        if role == "server":
            for inbound in configuration.get("inbounds", []):
                if "listen" in inbound:
                    inbound["listen"] = SERVER
            for endpoint in configuration.get("endpoints", []):
                if "listen" in endpoint:
                    endpoint["listen"] = SERVER
            if protocol == "naive-h3":
                require([item.get("network") for item in configuration.get("inbounds", [])] == ["udp"],
                        "Naive H3 acquired a TCP fallback")
                self.current["h3_peer_udp_only"] = True
        else:
            original = [{"type": "socks", "listen": "127.0.0.1", "listen_port": self.current["proxy_port"]}]
            ingress = [{"type": "tun", "tag": "tun-in", "interface_name": TUN,
                        "address": [TUN_ADDRESS + "/30", "fd29:91::1/126"], "mtu": self.current["tun_mtu"],
                        "auto_route": True, "strict_route": True, "stack": "system",
                        "route_exclude_address": [SERVER + "/32"]}]
            if protocol in PQ_PROTOCOLS:
                ingress += original
            require(configuration.get("inbounds") == original
                    or protocol in PQ_PROTOCOLS and configuration.get("inbounds") == ingress,
                    "Current generated client ingress changed")
            configuration["inbounds"] = ingress
            configuration.setdefault("route", {})["auto_detect_interface"] = True
            for outbound in configuration.get("outbounds", []):
                if "server" in outbound:
                    outbound["server"] = SERVER
                if outbound.get("type") == "routervpn-xray":
                    embedded = self.q.decode(outbound["config_json"])
                    for item in embedded["outbounds"]:
                        for peer in item.get("settings", {}).get("vnext", []):
                            peer["address"] = SERVER
                    outbound["config_json"] = json.dumps(embedded)
            for endpoint in configuration.get("endpoints", []):
                if "server" in endpoint:
                    endpoint["server"] = SERVER
                for peer in endpoint.get("peers", []):
                    if "address" in peer:
                        peer["address"] = SERVER
        self.current[role + "_configuration_sha256"] = digest(json.dumps(configuration, sort_keys=True).encode())

    def spawn(self, role, argv, *, env, stdin=None, stdout=None, stderr=None):
        require(self.current is not None and env == self.environment(), "Native child environment changed")
        require(role in ("server", "cover", "client", "client-invalid-uuid", "client-invalid-mlkem", "client-restored"),
                "Unowned generated process role")
        allowed = {self.plan["engine"]["path"], self.plan["peers"]["awg"]["path"], self.plan["peers"]["xray"]["path"]}
        require(str(argv[0]) in allowed and stdout is not None and stderr is stdout, "Generated native command changed")
        args, fds = list(map(str, argv)), ()
        if role.startswith("client"):
            self.client_current()
            args = [self.tools["nsenter"], "--net=/proc/self/fd/" + str(self.peer_fd), "--", *args]
            fds = (self.peer_fd,)
        child = self.q.spawn_original(args, self.owner, log=stdout, stdin=stdin, env=env, pass_fds=fds)
        native = Native(self, role, child)
        self.children.append(native)
        if role.startswith("client"):
            require(self.client is None or self.client.child["join"] is not None, "Prior original TUN client remains owned")
            self.client = native
        return native

    def stop(self, native, *, clean=False):
        require(isinstance(native, Native) and native in self.children, "Stop requires the actual native owner")
        child = native.child
        if child["join"] is None:
            failure = None
            try:
                pipe = child["process"].stdin
                if pipe is not None and not pipe.closed:
                    pipe.close()
                    native.stop_requested = True
                elif not self.q.child_terminal(child, self.owner):
                    signal.pidfd_send_signal(child["pidfd"], signal.SIGINT)
                    native.stop_requested = True
            except ProcessLookupError:
                pass
            except BaseException as error:
                failure = type(error).__name__ + ":" + str(error)[:256]
            finally:
                joined = self.q.join_child(child, self.owner, seconds=15, retire=True)
                joined.update(role=native.role, requested_stop=native.stop_requested, stop_failure=failure)
                self.current["native_children"].append(joined)
        require(self.q.successful_child(child["join"]) and child["join"].get("stop_failure") is None,
                "Original native child failed or required forced retirement")

    def tun(self):
        self.client_current()
        require(self.client is not None and self.client.poll() is None, "Original native client is not live")
        pid = self.client.pid
        result = self.call(["ip", "-j", "-s", "link", "show", "dev", TUN], client=True, check=False)
        self.current["last_client_tun_readback"] = {
            "original_pid": pid, "expected_mtu": self.current["tun_mtu"], "returncode": result.returncode,
            "stdout": result.stdout[:8192], "stderr": result.stderr[:1024]}
        if result.returncode != 0:
            raise OSError("Original native TUN is not ready")
        rows = self.q.decode(result.stdout)
        require(len(rows) == 1 and rows[0].get("ifname") == TUN and rows[0].get("link_type") == "none"
                and type(rows[0].get("mtu")) is int and rows[0]["mtu"] > 0
                and type(rows[0].get("ifindex")) is int, "Actual kernel TUN readback differs")
        require(self.q.namespace_identity("/proc/" + str(pid) + "/ns/net") == self.peer_identity,
                "Actual original TUN client namespace changed")
        descriptors = []
        for path in (Path("/proc") / str(pid) / "fdinfo").iterdir():
            try:
                text = path.read_text()
                if re.search(r"^iff:\s+" + re.escape(TUN) + r"\s*$", text, re.M):
                    descriptors.append(int(path.name))
            except FileNotFoundError:
                pass
        require(descriptors and self.client.poll() is None, "Original native process lost its kernel TUN descriptor")
        admitted = self.current.setdefault("admitted_client_tun", {})
        prior = admitted.get(str(pid))
        require(prior is None or prior == rows[0]["ifindex"], "Original native TUN identity changed")
        if rows[0]["mtu"] != self.current["tun_mtu"]:
            require(prior is None, "Admitted original native TUN MTU changed")
            raise OSError("Original native TUN MTU is not configured")
        if "UP" not in rows[0].get("flags", []):
            raise OSError("Original native TUN is not up")
        admitted[str(pid)] = rows[0]["ifindex"]
        return rows[0]

    def exchange(self, proxy_port, target_host, target_port, certificate, token, phase):
        require(target_host == TARGET and target_port == self.target_port and certificate == self.certificate
                and self.q.read_file(self.token_path)[0] == token, "Original target exchange changed")
        if proxy_port is None:
            control = self.probe("tls", client=False, source=TARGET)
            require(control["join"]["exit_code"] == 0, "Independent HTTPS target is not alive")
            self.current["independent_target_alive_after_upstream_stop"] = control
            return
        require(proxy_port == self.current["proxy_port"], "Original client selector changed")
        before = self.tun()
        route = self.payload_route()
        response = self.probe("tls", client=True, source=TUN_ADDRESS)
        if response["join"]["exit_code"] != 0:
            self.current["last_network_failure"] = response
            raise OSError("Original TUN HTTPS exchange failed")
        after = self.tun()
        require(before["ifindex"] == after["ifindex"], "TUN changed during payload")
        delta = {direction: after["stats64"][direction]["bytes"] - before["stats64"][direction]["bytes"]
                 for direction in ("rx", "tx")}
        require(min(delta.values()) > 0 and max(delta.values()) >= PAYLOAD_BYTES, "Actual TUN bytes did not carry the payload")
        self.current["tun_https_by_phase"][phase] = {"probe": response, "target_route": route,
                                                      "tun_link": after, "tun_byte_delta": delta}

    def refused(self, reason, proxy_port, target_host, target_port, certificate, token, phase):
        require(proxy_port == self.current["proxy_port"] and target_host == TARGET and target_port == self.target_port
                and phase in ("wrong_uuid", "wrong_mlkem", "stopped_destination", "stopped_upstream"),
                "Unknown refusal boundary")
        self.tun()
        route = self.payload_route()
        response = self.probe("tls", client=True, source=TUN_ADDRESS)
        require(response["join"]["exit_code"] == 1 and response["kind"] == "network-failure",
                "Fresh HTTPS exchange was not refused")
        self.current["refused_https_exchanges"][phase] = {
            "oracle": "fresh-end-to-end-https-exchange-failed", "reason": reason, "probe": response,
            "target_route": route}

    def prove_ingress(self, proxy_port):
        require(self.current["protocol"] in PQ_PROTOCOLS and proxy_port == self.current["proxy_port"],
                "SOCKS readiness is only for the two PQ negative controls")
        self.tun()
        self.payload_route()
        response = self.probe("socks", client=True)
        if response["join"]["exit_code"] != 0:
            raise OSError("Original namespace-local SOCKS greeting is not ready")
        self.current.setdefault("invalid_credential_ingress", {})[self.client.role] = response

    def finish_case(self, client):
        require(client is self.client and "positive" in self.current["tun_https_by_phase"]
                and "stopped_upstream" in self.current["refused_https_exchanges"],
                "Original carrier lifecycle is incomplete")
        self.stop(client)
        require(all(row.get("ifname") != TUN for row in self.json_command(["ip", "-j", "link", "show"], client=True)),
                "Original TUN did not disappear")
        require(self.guard_state() == self.current["guard"], "Always guard changed after TUN retirement")
        self.current["after_tun_disappeared"] = self.blocked()
        self.guard("release")
        require(self.guard_state() == self.current["guard"], "Ordinary release removed the Always guard")
        self.current["after_always_release"] = self.blocked()
        self.guard("force-off")
        require(not (self.current_root / "guard/run/kill-switch.json").exists()
                and not [row for row in self.json_command(["nft", "-j", "list", "tables"], client=True)["nftables"] if "table" in row],
                "Explicit owned ForceOff did not retire the guard")
        recovery = self.probe("tls", client=True, source=CLIENT)
        require(recovery["join"]["exit_code"] == 0, "ForceOff did not restore the original physical path")
        self.current["owned_force_off_recovery"] = recovery
        self.current["measurements_passed"] = True

    def cleanup_case(self):
        if self.current is None:
            return
        if self.cleanup_attempted:
            require(self.current.get("cleanup_joined") is True, "Original case cleanup already failed")
            return
        self.cleanup_attempted = True
        errors = self.current["cleanup_errors"]
        for native in reversed(self.children):
            try:
                self.stop(native)
            except BaseException as error:
                errors.append("native:" + type(error).__name__ + ":" + str(error)[:256])
        for child in self.probes:
            if child["join"] is None:
                try:
                    self.q.join_child(child, self.owner, retire=True)
                except BaseException as error:
                    errors.append("probe:" + type(error).__name__)
        native_joined = all(item.child.get("join") is not None for item in self.children) and all(item.get("join") is not None for item in self.probes)
        if native_joined:
            if self.link:
                try:
                    self.call(["ip", "link", "delete", "rv-server"])
                    self.link = False
                except BaseException as error:
                    errors.append("veth:" + type(error).__name__)
            if self.holder is not None:
                try:
                    close_failure = None
                    try:
                        self.holder["process"].stdin.close()
                    except BrokenPipeError as error:
                        close_failure = type(error).__name__
                    finally:
                        joined = self.q.join_child(self.holder, self.owner, retire=True)
                        self.current["holder_join"] = joined
                        self.holder = None
                    require(close_failure is None and self.q.successful_child(joined),
                            "Original holder close failed or needed forced retirement")
                except BaseException as error:
                    errors.append("holder:" + type(error).__name__)
            if self.peer_fd is not None:
                try:
                    os.close(self.peer_fd)
                    self.peer_fd = None
                except BaseException as error:
                    errors.append("namespace-fd:" + type(error).__name__)
            if self.peer_identity is not None:
                users = self.q.namespace_users([self.peer_identity])
                self.current["remaining_namespace_users"] = users
                if users:
                    errors.append("original-client-namespace-users")
        self.current["cleanup_joined"] = native_joined and self.holder is None and self.peer_fd is None and not self.link and not errors
        self.current["status"] = "passed" if self.current.get("measurements_passed") and self.current["cleanup_joined"] else "failed"
        self.q.write_json(self.results / (self.current["case_id"] + ".json"), self.current)
        require(self.current["cleanup_joined"], "Original carrier cleanup did not join")
        self.current, self.peer_identity = None, None


def probe_main(arguments):
    """A bounded original child; failed TCP connect is distinct from TLS failure."""
    namespace = os.stat("/proc/self/ns/net")
    evidence = {"network_namespace": [namespace.st_dev, namespace.st_ino]}
    connected = False
    try:
        require(len(arguments) in (3, 6), "Invalid probe argument count")
        kind, host, port = arguments[:3]
        require(kind in ("tls", "tcp", "socks") and host == ("127.0.0.1" if kind == "socks" else TARGET),
                "Probe escaped its fixed local fixture")
        port = int(port)
        require(0 < port < 65536, "Invalid original probe port")
        if kind == "tls":
            require(len(arguments) == 6 and arguments[5] in (TARGET, CLIENT, TUN_ADDRESS), "Invalid TLS source")
            certificate, token_file, source = Path(arguments[3]), Path(arguments[4]), arguments[5]
            require(token_file.is_file() and not token_file.is_symlink()
                    and token_file.stat().st_size == PAYLOAD_BYTES, "Original payload file changed")
            token = token_file.read_bytes()
            context = ssl.create_default_context(cafile=str(certificate))
            nonce = os.urandom(16).hex()
            path = "/" + nonce
            with socket.create_connection((host, port), timeout=3, source_address=(source, 0)) as stream:
                connected = True
                evidence["local_address"] = stream.getsockname()[0]
                with context.wrap_socket(stream, server_hostname="localhost") as secured:
                    secured.sendall(("GET " + path + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").encode("ascii"))
                    response = http.client.HTTPResponse(secured)
                    response.begin()
                    body = response.read(PAYLOAD_BYTES + 64)
                    require(response.status == 200 and body == token + path.encode("ascii"),
                            "TLS proof returned a different current payload")
                    evidence.update(kind="tls", payload_bytes=PAYLOAD_BYTES, payload_sha256=digest(body),
                                    request_nonce=nonce, verified_tls_name="localhost")
        else:
            require(len(arguments) == 3, "Invalid connect-only probe")
            with socket.create_connection((host, port), timeout=1.5 if kind == "tcp" else 3) as stream:
                connected = True
                evidence.update(kind=kind, connected=True, local_address=stream.getsockname()[0])
                if kind == "socks":
                    stream.sendall(bytes((5, 1, 0)))
                    answer = b""
                    while len(answer) < 2:
                        part = stream.recv(2 - len(answer))
                        if not part:
                            raise OSError("Original SOCKS greeting closed")
                        answer += part
                    require(answer == bytes((5, 0)), "Original SOCKS greeting differed")
                    evidence["socks_greeting"] = True
        print(json.dumps(evidence, sort_keys=True))
        return 0
    except (OSError, http.client.HTTPException) as error:
        evidence.update(kind=("post-connect-failure" if connected else "connect-failure") if arguments[:1] == ["tcp"] else "network-failure",
                        connected=connected, error=type(error).__name__ + ":" + str(error)[:512])
        print(json.dumps(evidence, sort_keys=True))
        return 1
    except BaseException as error:
        evidence.update(kind="integrity-failure", error=type(error).__name__ + ":" + str(error)[:512])
        print(json.dumps(evidence, sort_keys=True))
        return 2


def runtime_worker(plan_path, expected):
    repo = Path(__file__).resolve().parents[1]
    q, owner = helpers(repo)
    raw = q.read_file(plan_path)[0]
    plan = q.decode(raw)
    require(os.geteuid() == 0 and digest(raw) == expected and plan.get("purpose") == "native-tun-runtime-owner"
            and plan.get("driver_sha256") == digest(q.read_file(__file__)[0])
            and plan.get("protocols") == list(PROTOCOLS) and plan.get("case_ids") == list(CASE_IDS)
            and (plan.get("root_budget_seconds"), plan.get("termination_grace_seconds")) == (RUN_SECONDS, UNWIND_SECONDS),
            "Original TUN runtime plan changed")
    root = Path(plan["private_root"])
    require(repo == root / "source" and q.namespace_identity("/proc/self/ns/net") == plan["host_net_namespace"]
            and q.namespace_identity("/proc/self/ns/mnt") == plan["host_mount_namespace"],
            "Actual original runtime starting namespace differs")
    import shutil
    tools = {}
    for name in ("ip", "nft", "sysctl", "mount", "umount", "nsenter", "unshare"):
        path = Path(shutil.which(name, path="/usr/sbin:/usr/bin:/sbin:/bin") or "/absent").resolve()
        require(path.is_file() and path.stat().st_uid == 0 and path.stat().st_mode & 0o100,
                "Original fixed namespace tool is unavailable")
        tools[name] = str(path)
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.unshare(0x40000000 | 0x00020000) == 0, "Fresh private network/mount namespaces could not be created")
    net, mount = q.namespace_identity("/proc/self/ns/net"), q.namespace_identity("/proc/self/ns/mnt")
    require(net != plan["host_net_namespace"] and mount != plan["host_mount_namespace"], "Original host namespace was retained")
    qualification = Qualification(plan, q, owner, tools)
    record = {"schema": 1, "purpose": "native-tun-runtime", "scope": SCOPE,
              "source_head": plan["source_head"], "source_tree": plan["source_tree"], "ci": plan["ci"],
              "plan_sha256": expected, "driver_sha256": plan["driver_sha256"],
              "engine_sha256": plan["engine"]["sha256"], "bundle_sha256": plan["bundle_sha256"],
              "peer_index_sha256": plan["peer_index_sha256"],
              "host_network_namespace": plan["host_net_namespace"], "host_mount_namespace": plan["host_mount_namespace"],
              "server_network_namespace": net, "server_mount_namespace": mount,
              "payload_bytes": PAYLOAD_BYTES, "external_network": False, "dynamic_library_override": False,
              "case_ids": list(CASE_IDS),
              "status": "failed", "cleanup_errors": [], "cases": qualification.records}
    mounted = dummy = False
    run_before = q.info_record(Path("/run").lstat())
    def interrupted(signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise InterruptedError("Original TUN worker received signal " + str(signum))
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        qualification.call(["mount", "--make-rprivate", "/"])
        qualification.call(["mount", "-t", "tmpfs", "-o", "mode=0755", "routervpn-tun-ci", "/run"])
        mounted = True
        qualification.call(["ip", "link", "set", "lo", "up"])
        qualification.call(["ip", "link", "add", "rv-target", "type", "dummy"])
        dummy = True
        qualification.call(["ip", "address", "add", TARGET + "/32", "dev", "rv-target"])
        qualification.call(["ip", "link", "set", "rv-target", "up"])
        qualification.call(["ip", "route", "add", "default", "dev", "rv-target", "src", TARGET])
        tree, observed = adaptation(repo)
        require(observed == plan["adaptation"], "Actual copied current generator adaptation changed")
        builder = q.load_module(repo / BUILDER, observed["builder_sha256"], "routervpn_current_tun_generator")
        namespace = dict(builder.__dict__)
        namespace["QUAL"] = qualification
        exec(compile(tree, str(repo / BUILDER) + "[current-ci-tun]", "exec"), namespace)
        namespace["qualify_protocols"](Path(plan["engine"]["path"]), qualification.environment(), source=None)
        require([(row["case_id"], row["protocol"]) for row in qualification.records] == list(CASES)
                and all(row["status"] == "passed" for row in qualification.records), "Original TUN carrier matrix did not pass")
        require(adaptation(repo)[1] == observed, "Original generator source changed during native execution")
        for row in (plan["engine"], *plan["peers"].values()):
            value, info = q.read_file(row["path"], limit=384 << 20)
            require(digest(value) == row["sha256"] and q.info_record(info) == row["identity"],
                    "Original executable identity changed during native execution")
        owner.check_source(repo, plan["source_map"], plan["source_record"])
        record["measurements_passed"] = True
    except BaseException as error:
        record["failure"] = type(error).__name__ + ":" + str(error)[:2048]
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            qualification.cleanup_case()
        except BaseException as error:
            record["cleanup_errors"].append("case:" + type(error).__name__ + ":" + str(error)[:512])
        if dummy:
            try:
                qualification.call(["ip", "link", "delete", "rv-target"])
                require([row["ifname"] for row in qualification.json_command(["ip", "-j", "link", "show"])] == ["lo"],
                        "Original fixture interface remains")
                record["owned_interfaces_removed"] = True
            except BaseException as error:
                record["cleanup_errors"].append("target:" + type(error).__name__)
        if mounted:
            try:
                qualification.call(["umount", "/run"])
                after = q.info_record(Path("/run").lstat())
                require((after["st_dev"], after["st_ino"]) == (run_before["st_dev"], run_before["st_ino"]),
                        "Original private mount target changed")
                record["private_mount_restored"] = True
            except BaseException as error:
                record["cleanup_errors"].append("mount:" + type(error).__name__)
        record["all_original_case_owners_joined"] = (not record["cleanup_errors"]
            and all(row.get("cleanup_joined") is True for row in qualification.records))
        record["status"] = "passed" if record.get("measurements_passed") and record["all_original_case_owners_joined"] else "failed"
        q.write_json(root / "results/qualification.json", record)
    require(record["status"] == "passed", "Original current-source TUN qualification failed")


def root_runtime(plan_path, expected):
    q, owner = helpers(Path(__file__).resolve().parents[1])
    signal.signal(signal.SIGTERM, q.cancelled)
    signal.signal(signal.SIGINT, q.cancelled)
    require(os.geteuid() == 0 and re.fullmatch("[1-9][0-9]*", os.environ.get("SUDO_UID", "")),
            "TUN handoff requires its original sudo caller")
    uid = int(os.environ["SUDO_UID"])
    plan_path = Path(plan_path)
    raw, info = q.read_file(plan_path, uid=uid, limit=1 << 20)
    handoff = q.decode(raw)
    require(digest(raw) == expected and stat.S_IMODE(info.st_mode) == 0o600
            and handoff.get("purpose") == "native-tun-qualification"
            and handoff.get("protocols") == list(PROTOCOLS) and handoff.get("case_ids") == list(CASE_IDS),
            "Original TUN handoff changed")
    output = plan_path.parent
    require(output.resolve(strict=True) == output and output.stat().st_uid == uid
            and stat.S_IMODE(output.stat().st_mode) == 0o700
            and plan_path == output / "runtime-handoff.json"
            and not any((output / "runtime").iterdir()), "TUN evidence destination is not fresh")
    source_raw = q.read_file(output / "source-map.json", uid=uid)[0]
    tree_raw = q.read_file(output / "source-tree.json", uid=uid)[0]
    source_map, source_record = q.decode(source_raw), q.decode(tree_raw)
    q.verify_source_records(source_map, source_record, handoff["source_head"])
    require(source_record["source_tree"] == handoff["source_tree"]
            and Path(__file__).resolve() == Path(source_record["private_source_path"]) / PATH
            and digest(q.read_file(__file__, uid=uid)[0]) == source_map[PATH]
            and digest(q.read_file(Path(__file__).resolve().parents[1] / PREFIX, uid=uid)[0]) == source_map[PREFIX]
            and digest(q.read_file(Path(__file__).resolve().parents[1] / OWNER, uid=uid)[0]) == source_map[OWNER],
            "Privileged entry did not use the exact current captured source")
    peer_raw = {name: q.read_file(output / "peer" / name, uid=uid)[0] for name in q.PEER_METADATA}
    peer_index, peer_plan, _, _ = q.peer_records(owner, peer_raw, source_raw, tree_raw, handoff["source_head"], handoff["ci"])
    require(digest(peer_raw["package-index.json"]) == handoff["peer_index_sha256"], "Original peer package changed")
    root = Path(tempfile.mkdtemp(prefix="routervpn-native-tun-root-"))
    for name in ("source", "native", "peers", "results", "cases", "tmp", "owner"):
        (root / name).mkdir(mode=0o700)
    for relative, row in source_record["files"].items():
        value, _ = q.read_file(Path(source_record["private_source_path"]) / relative, uid=uid)
        require(digest(value) == row["sha256"], "Actual current source changed before root copy")
        target = root / "source" / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        q.write_bytes(target, value, mode=0o755 if row["git_mode"] == "100755" else 0o644)
    owner = q.load_module(root / "source" / OWNER, source_map[OWNER], "routervpn_tun_privileged_owner")
    owner.check_source(root / "source", source_map, source_record)
    admission_raw = q.read_file(output / "input.json", uid=uid)[0]
    admission = q.decode(admission_raw)
    require(digest(admission_raw) == handoff["input_sha256"] and admission["ci"] == handoff["ci"]
            and admission["source_head"] == handoff["source_head"] and admission["source_tree"] == handoff["source_tree"],
            "Original current input admission changed")
    copies = {}
    for label, inventory, destination in (("native", admission["native_files"], root / "native"),
                                           ("peers", admission["peer_binaries"], root / "peers")):
        for name, row in inventory.items():
            require(q.safe_relative(name) and "/" not in name, "Invalid captured input name")
            value, before = q.read_file(row["path"], uid=uid, limit=384 << 20)
            require(digest(value) == row["sha256"] and q.info_record(before) == row["identity"],
                    "Original admitted input changed before privilege transition")
            target = destination / name
            actual = q.write_bytes(target, value, mode=0o555 if row["executable"] else 0o444)
            copies[label + "/" + name] = {"path": str(target), "sha256": digest(value), "identity": actual,
                                          "original_identity": row["identity"], "original_path": row["path"]}
    for kind, filename in (("awg", "passive-native-peer"), ("xray", "reference-xray")):
        require(copies["peers/" + filename]["sha256"] == peer_index["binaries"][kind]["sha256"],
                "Root peer differs from actual original compilation")
    require(copies["native/NATIVE-RUNTIME.json"]["sha256"] == admission["bundle_sha256"]
            and copies["native/sing-box-routervpn"]["sha256"] == admission["engine_sha256"],
            "Root engine differs from original native receipt")
    copied_q = module(root / "source" / PREFIX, "routervpn_tun_root_primitives")
    plan = {"schema": 1, "purpose": "native-tun-runtime-owner",
            "inherited_owner_implementation_kind": "new-independent-peer-compilation",
            "source_head": handoff["source_head"], "source_tree": handoff["source_tree"], "ci": handoff["ci"],
            "private_root": str(root), "stage": str(root / "owner"), "master": str(root / "owner/master.json"),
            "driver_sha256": source_map[PATH], "owner_sha256": source_map[OWNER],
            "source_map": source_map, "source_record": source_record, "protocols": list(PROTOCOLS),
            "case_ids": list(CASE_IDS),
            "host_net_namespace": q.namespace_identity("/proc/self/ns/net"),
            "host_mount_namespace": q.namespace_identity("/proc/self/ns/mnt"),
            "engine": copies["native/sing-box-routervpn"],
            "peers": {"awg": copies["peers/passive-native-peer"], "xray": copies["peers/reference-xray"]},
            "bundle_sha256": admission["bundle_sha256"], "peer_index_sha256": handoff["peer_index_sha256"],
            "input_sha256": handoff["input_sha256"], "handoff_sha256": expected,
            "adaptation": admission["adaptation"],
            "root_budget_seconds": RUN_SECONDS, "termination_grace_seconds": UNWIND_SECONDS}
    copied_q.create_master(Path(plan["master"]), plan["purpose"])
    actual_plan = root / "runtime-plan.json"
    copied_q.write_json(actual_plan, plan)
    plan_raw = copied_q.read_file(actual_plan)[0]
    copied_q.write_json(root / "root-copy.json", {
        "schema": 1, "source_head": handoff["source_head"], "caller_uid": uid,
        "handoff_sha256": expected, "input_sha256": handoff["input_sha256"],
        "source_map_sha256": digest(source_raw), "source_tree_sha256": digest(tree_raw),
        "source_files": len(source_map), "source_copy_matches": True, "files": copies})
    result = {"schema": 1, "purpose": "native-tun-privileged-result", "source_head": handoff["source_head"],
              "runtime_plan_sha256": digest(plan_raw), "status": "failed", "original_owners_retired": False}
    h = None
    try:
        require(stat.S_ISFIFO(os.fstat(0).st_mode), "Original caller control is not a pipe")
        os.set_blocking(0, False)
        driver = root / "source" / PATH
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
               "HOME": str(root), "TMPDIR": str(root / "tmp"), "PYTHONDONTWRITEBYTECODE": "1"}
        h = owner.start(actual_plan, digest(plan_raw), driver,
                        [sys.executable, "-B", str(driver), str(actual_plan), digest(plan_raw)], plan["master"], env)
        cancel = b""
        while h["join"] is None:
            if select.select([0], [], [], 0)[0]:
                chunk = os.read(0, 64)
                cancel += chunk
                require(chunk and len(cancel) <= 7 and b"CANCEL\n".startswith(cancel), "Original caller pipe changed")
                if cancel == b"CANCEL\n":
                    owner.retire_original(h, "original TUN caller cancellation")
            if q.CANCELLED:
                owner.retire_original(h, q.CANCELLED)
            else:
                owner.observe(h)
            if h["join"] is None:
                time.sleep(0.2)
        owner.accepted_join(h["join"])
        require(not cancel and q.CANCELLED is None, "Original TUN owner was cancelled")
        qualified = copied_q.decode(copied_q.read_file(root / "results/qualification.json")[0])
        require(qualified["status"] == "passed", "Original TUN traffic did not pass")
        result["status"] = "passed"
    except BaseException as error:
        result["failure"] = type(error).__name__ + ":" + str(error)[:2048]
    finally:
        if h is None and owner.OWNERS:
            h = owner.OWNERS[-1]
        if h is not None and h.get("process") is not None and h.get("join") is None:
            try:
                owner.retire_original(h, "original TUN privileged supervisor failure")
            except BaseException as error:
                result["retirement_failure"] = type(error).__name__ + ":" + str(error)[:512]
        try:
            qualified_raw = copied_q.read_file(root / "results/qualification.json")[0]
            qualified = copied_q.decode(qualified_raw)
            require(h is not None and h.get("join") is not None and h["join"]["original_group_members"] == []
                    and all(h["join"].get(key) is True for key in
                            ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "log_closed"))
                    and qualified.get("plan_sha256") == digest(plan_raw)
                    and qualified.get("all_original_case_owners_joined") is True
                    and qualified.get("private_mount_restored") is True
                    and qualified.get("owned_interfaces_removed") is True and qualified.get("cleanup_errors") == [],
                    "Actual TUN original retirement is incomplete")
            identities = [qualified["server_network_namespace"], qualified["server_mount_namespace"]]
            identities += [row["client_network_namespace"] for row in qualified["cases"] if "client_network_namespace" in row]
            users = copied_q.namespace_users(identities)
            require(users == [] and q.namespace_identity("/proc/self/ns/net") == plan["host_net_namespace"]
                    and q.namespace_identity("/proc/self/ns/mnt") == plan["host_mount_namespace"],
                    "Original namespace users remain or supervisor namespace changed")
            result.update(original_owners_retired=True, namespace_users=users,
                          qualification_sha256=digest(qualified_raw), supervisor_namespace_unchanged=True)
            owner.check_source(root / "source", source_map, source_record)
            for row in copies.values():
                value, info = copied_q.read_file(row["path"], limit=384 << 20)
                require(digest(value) == row["sha256"] and copied_q.info_record(info) == row["identity"],
                        "Original root-copied input changed during qualification")
            result["all_root_inputs_unchanged"] = True
        except BaseException as error:
            result["retirement_failure"] = type(error).__name__ + ":" + str(error)[:512]
            result["status"] = "failed"
        copied_q.write_json(root / "runtime-result.json", result)
        exports = {"runtime-plan.json": actual_plan, "runtime-result.json": root / "runtime-result.json",
                   "root-copy.json": root / "root-copy.json"}
        for folder in ("owner", "results"):
            for path in sorted((root / folder).iterdir()):
                if path.is_file() and not path.is_symlink():
                    exports[folder + "/" + path.name] = path
        delivered = {}
        destination = output / "runtime"
        for name, path in exports.items():
            value, before = copied_q.read_file(path)
            target = destination / name
            if not target.parent.exists():
                target.parent.mkdir(mode=0o700)
                os.chown(target.parent, uid, -1)
            actual = copied_q.write_bytes(target, value, uid=uid)
            delivered[name] = {"sha256": digest(value), "bytes": len(value),
                               "root_identity": copied_q.info_record(before), "delivered_identity": actual}
        copied_q.write_bytes(destination / "delivery.json", (json.dumps({
            "schema": 1, "source_head": handoff["source_head"], "raw_receipts_unchanged": True,
            "files": delivered}, sort_keys=True, indent=2) + "\n").encode(), uid=uid)
    require(result["status"] == "passed" and result["original_owners_retired"], "Original privileged TUN qualification failed")


def supervise(native, peer_output, output):
    repo = Path(__file__).resolve().parents[1]
    q, owner = helpers(repo)
    signal.signal(signal.SIGTERM, q.cancelled)
    signal.signal(signal.SIGINT, q.cancelled)
    require(sys.dont_write_bytecode and os.geteuid() != 0, "Use the original CI runner with python -B")
    ci = owner.ci_identity()
    temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    native, peer_output, output = Path(native).resolve(), Path(peer_output), Path(output)
    require(repo == Path(os.environ["GITHUB_WORKSPACE"]).resolve()
            and native == repo / "dist/native-runtime/linux-amd64"
            and output.parent.resolve() == temp and output.name == "routervpn-native-tun-qualification-" + ci["source_commit"]
            and peer_output.parent.resolve() == temp
            and peer_output.name == "routervpn-independent-vpn-peers-" + ci["source_commit"]
            and not output.exists() and not output.is_symlink(), "Fresh current CI TUN inputs are required")
    output.mkdir(mode=0o700)
    (output / "peer").mkdir(mode=0o700)
    (output / "runtime").mkdir(mode=0o700)
    try:
        peer = q.peer_input(owner, peer_output, ci["source_commit"], ci)
        private = Path(peer["plan"]["repo"])
        require(q.read_file(private / PATH)[0] == q.read_file(__file__)[0], "Current TUN driver differs from captured source")
        before = owner.tracked_source(repo, ci, owner.ordinary_env(Path(peer["plan"]["go_executable"])))
        require(before == {key: value for key, value in peer["tree"].items() if key != "private_source_path"},
                "Current source differs from original independent peer source")
        builder = q.load_module(private / BUILDER, peer["source_map"][BUILDER], "routervpn_tun_bundle_admission")
        manifest = builder.reuse(native, "linux/amd64", env=owner.ordinary_env(Path(peer["plan"]["go_executable"])))
        native_files = {}
        for path in sorted(native.iterdir()):
            raw, info = q.read_file(path, limit=384 << 20)
            native_files[path.name] = {"path": str(path), "sha256": digest(raw), "bytes": len(raw),
                                      "identity": q.info_record(info), "executable": bool(info.st_mode & 0o111)}
        peers = {}
        for kind, filename in (("awg", "passive-native-peer"), ("xray", "reference-xray")):
            path = peer_output / "bin" / filename
            raw, info = q.read_file(path, limit=256 << 20)
            require(digest(raw) == peer["index"]["binaries"][kind]["sha256"], "Original delivered peer changed")
            peers[filename] = {"path": str(path), "sha256": digest(raw), "bytes": len(raw),
                               "identity": q.info_record(info), "executable": True}
        q.write_bytes(output / "source-map.json", peer["map_raw"])
        q.write_bytes(output / "source-tree.json", peer["tree_raw"])
        q.write_bytes(output / "native-receipt.json", q.read_file(native / "NATIVE-RUNTIME.json")[0])
        for name, value in peer["raw"].items():
            target = output / "peer" / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            q.write_bytes(target, value)
        admission = {"schema": 1, "source_head": ci["source_commit"], "source_tree": peer["tree"]["source_tree"],
                     "ci": ci, "engine_sha256": native_files["sing-box-routervpn"]["sha256"],
                     "bundle_sha256": native_files["NATIVE-RUNTIME.json"]["sha256"],
                     "native_policy_sha256": manifest["policy_sha256"], "adaptation": adaptation(private)[1],
                     "native_files": native_files, "peer_binaries": peers}
        q.write_json(output / "input.json", admission)
        handoff = {"schema": 1, "purpose": "native-tun-qualification", "source_head": ci["source_commit"],
                   "source_tree": peer["tree"]["source_tree"], "ci": ci, "protocols": list(PROTOCOLS),
                   "case_ids": list(CASE_IDS),
                   "input_sha256": digest(q.read_file(output / "input.json")[0]),
                   "peer_index_sha256": digest(peer["raw"]["package-index.json"])}
        q.sudo_runtime(output, handoff, owner, private / PATH)
        owner.check_source(private, peer["source_map"], peer["tree"])
        require(owner.tracked_source(repo, ci, owner.ordinary_env(Path(peer["plan"]["go_executable"]))) == before and owner.ci_identity() == ci
                and q.file_inventory(peer_output) == peer["inventory"], "Original current source or peer package changed")
        require({path.name for path in native.iterdir()} == set(native_files), "Original native package inventory changed")
        for row in (*native_files.values(), *peers.values()):
            raw, info = q.read_file(row["path"], limit=384 << 20)
            require(digest(raw) == row["sha256"] and q.info_record(info) == row["identity"],
                    "Original current package changed during qualification")
        index = verify_payload(output, ci["source_commit"], retirement_only=False)
        files = q.file_inventory(output)
        index["files"] = files
        index_raw = (json.dumps(index, sort_keys=True, indent=2) + "\n").encode()
        q.write_bytes(output / "SHA256SUMS", q.checksum_bytes(files, index_raw))
        q.write_bytes(output / "package-index.json", index_raw)
        verify_output(output, ci["source_commit"])
    except BaseException as error:
        if not (output / "failure.json").exists():
            q.write_json(output / "failure.json", {"schema": 1, "source_head": ci["source_commit"], "status": "failed",
                         "error": type(error).__name__ + ":" + str(error)[:2048]})
        raise


def verify_payload(output, commit, *, retirement_only):
    repo = Path(__file__).resolve().parents[1]
    q, owner = helpers(repo)
    require(q.hexsha(commit, 40), "Exact TUN source commit is required")
    read = lambda name: q.read_file(output / name)[0]
    source_raw, tree_raw = read("source-map.json"), read("source-tree.json")
    source_map, tree = q.decode(source_raw), q.decode(tree_raw)
    q.verify_source_records(source_map, tree, commit)
    for name in (PATH, PREFIX, OWNER, BUILDER, AWG_INITIALIZER, "modes/kill-switch.py", "modes/profile_id.py"):
        require(digest(q.read_file(repo / name)[0]) == source_map[name], "Current qualification source differs: " + name)
    peer_raw = {name: read("peer/" + name) for name in q.PEER_METADATA}
    peer_index, peer_plan, _, _ = q.peer_records(owner, peer_raw, source_raw, tree_raw, commit)
    ci = peer_plan["ci"]
    if os.environ.get("GITHUB_ACTIONS") == "true":
        require(os.environ.get("GITHUB_SHA") == commit
                and os.environ.get("GITHUB_REPOSITORY") == ci["repository"]
                and os.environ.get("GITHUB_RUN_ID") == str(ci["run_id"])
                and os.environ.get("GITHUB_RUN_ATTEMPT") == str(ci["run_attempt"]), "TUN receipt belongs to another workflow")
    inputs, handoff = q.decode(read("input.json")), q.decode(read("runtime-handoff.json"))
    plan_raw = read("runtime/runtime-plan.json")
    plan = q.decode(plan_raw)
    result = q.decode(read("runtime/runtime-result.json"))
    qualification_raw = read("runtime/results/qualification.json")
    qualification = q.decode(qualification_raw)
    copies = q.decode(read("runtime/root-copy.json"))
    join_raw, start_raw = read("runtime/owner/original-compiler-join.json"), read("runtime/owner/original-compiler-start.json")
    joined, start = q.decode(join_raw), q.decode(start_raw)
    sudo = q.decode(read("sudo-join.json"))
    delivery = q.decode(read("runtime/delivery.json"))
    require(inputs["source_head"] == commit and inputs["source_tree"] == tree["source_tree"] and inputs["ci"] == ci
            and handoff == {"schema": 1, "purpose": "native-tun-qualification", "source_head": commit,
                            "source_tree": tree["source_tree"], "ci": ci, "protocols": list(PROTOCOLS),
                            "case_ids": list(CASE_IDS),
                            "input_sha256": digest(read("input.json")), "peer_index_sha256": digest(peer_raw["package-index.json"])},
            "Original TUN input/handoff binding differs")
    require(plan["purpose"] == "native-tun-runtime-owner" and plan["source_head"] == commit
            and plan["source_tree"] == tree["source_tree"] and plan["ci"] == ci
            and plan["protocols"] == list(PROTOCOLS) and plan["case_ids"] == list(CASE_IDS)
            and plan["driver_sha256"] == source_map[PATH]
            and plan["owner_sha256"] == source_map[OWNER] and plan["source_map"] == source_map
            and plan["source_record"] == tree and plan["input_sha256"] == handoff["input_sha256"]
            and plan["handoff_sha256"] == digest(read("runtime-handoff.json"))
            and plan["peer_index_sha256"] == handoff["peer_index_sha256"]
            and plan["adaptation"] == inputs["adaptation"] == adaptation(repo)[1]
            and (plan["root_budget_seconds"], plan["termination_grace_seconds"]) == (RUN_SECONDS, UNWIND_SECONDS),
            "Original TUN owner plan or source hooks changed")
    def child(record, codes=(0,)):
        require(type(record.get("original_pid")) is int and record["original_pid"] > 0
                and type(record.get("exit_code")) is int and record["exit_code"] in codes
                and all(record.get(key) is True for key in ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "log_closed", "pipes_closed"))
                and record.get("term_sent") is False and record.get("kill_sent") is False
                and record.get("identity", {}).get("pgrp") == joined["original_pid"]
                and record["identity"].get("session") == joined["original_pid"],
                "Actual original child join differs")
    require(joined.get("original_wait_returned") is True and joined.get("pidfd_terminal") is True
            and joined.get("pidfd_closed") is True and joined.get("log_closed") is True
            and joined.get("original_group_members") == [] and type(joined.get("exit_code")) is int
            and joined.get("plan_sha256") == digest(plan_raw) and joined.get("driver_sha256") == source_map[PATH]
            and joined.get("log_sha256") == digest(read("runtime/owner/original-compiler.log"))
            and start.get("original_pid") == joined["original_pid"] and start.get("identity") == joined["identity"]
            and start.get("phase_id") == joined["phase_id"] and start.get("plan_sha256") == digest(plan_raw)
            and start.get("driver_sha256") == source_map[PATH]
            and start.get("root_budget_seconds") == RUN_SECONDS and start.get("termination_grace_seconds") == UNWIND_SECONDS,
            "Original TUN root did not actually join")
    master = q.decode(read("runtime/owner/master.json"))
    require(master.get("current_heavy_lease") is None and len(master.get("completed_original_processes", [])) == 1
            and master["completed_original_processes"][0].get("receipt_sha256") == digest(join_raw),
            "Original TUN owner lease was not released")
    require(sudo.get("purpose") == "native-prefix-privileged-handoff"
            and sudo.get("original_group_members") == [] and type(sudo.get("exit_code")) is int
            and all(sudo.get(key) is True for key in ("original_wait_returned", "pidfd_terminal", "pidfd_closed", "log_closed", "stdin_closed"))
            and sudo.get("handoff_sha256") == digest(read("runtime-handoff.json"))
            and sudo.get("log_sha256") == digest(read("sudo.log")), "Actual original privilege handoff did not join")
    require(result.get("purpose") == "native-tun-privileged-result" and result.get("source_head") == commit
            and result.get("runtime_plan_sha256") == digest(plan_raw)
            and result.get("original_owners_retired") is True and result.get("namespace_users") == []
            and result.get("supervisor_namespace_unchanged") is True
            and result.get("all_root_inputs_unchanged") is True
            and result.get("qualification_sha256") == digest(qualification_raw),
            "Original TUN namespaces or inputs did not retire unchanged")
    require(qualification.get("source_head") == commit and qualification.get("source_tree") == tree["source_tree"]
            and qualification.get("ci") == ci and qualification.get("plan_sha256") == digest(plan_raw)
            and qualification.get("driver_sha256") == source_map[PATH]
            and qualification.get("case_ids") == list(CASE_IDS)
            and qualification.get("all_original_case_owners_joined") is True
            and qualification.get("owned_interfaces_removed") is True
            and qualification.get("private_mount_restored") is True and qualification.get("cleanup_errors") == []
            and qualification.get("host_network_namespace") == plan["host_net_namespace"]
            and qualification.get("host_mount_namespace") == plan["host_mount_namespace"]
            and qualification.get("server_network_namespace") != plan["host_net_namespace"]
            and qualification.get("server_mount_namespace") != plan["host_mount_namespace"],
            "Original private topology cleanup differs")
    cases = qualification["cases"]
    require(isinstance(cases, list) and len(cases) <= len(CASES)
            and [(row["case_id"], row["protocol"]) for row in cases] == list(CASES[:len(cases)]),
            "Original case/carrier order differs")
    for row in cases:
        require(row.get("cleanup_joined") is True and row.get("cleanup_errors") == []
                and row.get("profile_id") == "tun-" + row["case_id"]
                and row.get("remaining_namespace_users") == [], "Original carrier retirement is incomplete")
        child(row["holder_join"])
        for native in row["native_children"]:
            child(native)
            require(native.get("stop_failure") is None, "Original native stop retained a failure")
        require(q.decode(read("runtime/results/" + row["case_id"] + ".json")) == row,
                "Raw carrier receipt changed after retirement")
    runtime_files = {"runtime-plan.json", "runtime-result.json", "root-copy.json",
                     "owner/master.json", "owner/original-compiler-start.json",
                     "owner/original-compiler.log", "owner/original-compiler-join.json", "results/qualification.json"}
    runtime_files |= {"results/" + row["case_id"] + ".json" for row in cases}
    require(delivery.get("raw_receipts_unchanged") is True and delivery.get("source_head") == commit
            and set(delivery.get("files", {})) == runtime_files, "Original root delivery changed")
    for name, row in delivery["files"].items():
        require(q.safe_relative(name) and digest(read("runtime/" + name)) == row["sha256"]
                and len(read("runtime/" + name)) == row["bytes"], "Delivered original root receipt changed")
    require(copies.get("source_copy_matches") is True and copies.get("source_files") == len(source_map)
            and copies.get("source_map_sha256") == digest(source_raw) and copies.get("source_tree_sha256") == digest(tree_raw)
            and copies.get("handoff_sha256") == digest(read("runtime-handoff.json"))
            and copies.get("input_sha256") == handoff["input_sha256"], "Original root source copy differs")
    for label, inventory in (("native", inputs["native_files"]), ("peers", inputs["peer_binaries"])):
        for name, original in inventory.items():
            actual = copies["files"][label + "/" + name]
            require(actual["sha256"] == original["sha256"] and actual["original_identity"] == original["identity"]
                    and actual["original_path"] == original["path"], "Original input descriptor copy changed")
    require(plan["engine"] == copies["files"]["native/sing-box-routervpn"]
            and plan["engine"]["sha256"] == inputs["engine_sha256"]
            and plan["bundle_sha256"] == inputs["bundle_sha256"] == digest(read("native-receipt.json"))
            and qualification["engine_sha256"] == inputs["engine_sha256"]
            and qualification["bundle_sha256"] == inputs["bundle_sha256"]
            and qualification["peer_index_sha256"] == handoff["peer_index_sha256"], "Current engine byte binding differs")
    for kind, name in (("awg", "passive-native-peer"), ("xray", "reference-xray")):
        require(plan["peers"][kind] == copies["files"]["peers/" + name]
                and plan["peers"][kind]["sha256"] == peer_index["binaries"][kind]["sha256"],
                "Current independent peer byte binding differs")
    summary = {"schema": 1, "kind": "routervpn-current-native-tun", "source_head": commit,
               "source_tree": tree["source_tree"], "ci": ci, "scope": SCOPE,
               "qualification_sha256": digest(qualification_raw), "engine_sha256": inputs["engine_sha256"],
               "peer_index_sha256": handoff["peer_index_sha256"], "original_owners_retired": True}
    if retirement_only:
        return summary
    q.validate_join(owner, joined, plan_raw, source_map[PATH], read("runtime/owner/original-compiler.log"))
    require(sudo.get("status") == "passed" and sudo.get("failure") is None and sudo.get("stdin_close_failure") is None
            and sudo["exit_code"] == 0 and sudo.get("caller_cancellation_sent") is False
            and result.get("status") == "passed" and "failure" not in result and "retirement_failure" not in result,
            "Original TUN owner failed or was cancelled")
    require(qualification.get("status") == "passed" and qualification.get("scope") == SCOPE
            and qualification.get("measurements_passed") is True and "failure" not in qualification
            and qualification.get("external_network") is False and qualification.get("dynamic_library_override") is False
            and qualification.get("payload_bytes") == PAYLOAD_BYTES and len(cases) == len(CASES),
            "Current TUN traffic matrix did not pass")
    native = q.decode(read("native-receipt.json"))
    builder = q.load_module(repo / BUILDER, source_map[BUILDER], "routervpn_tun_readonly_manifest")
    policy = builder.digest()
    payloads = {name: {"sha256": row["sha256"], "size": row["bytes"]}
                for name, row in inputs["native_files"].items() if name != "NATIVE-RUNTIME.json"}
    require(set(payloads) == builder.expected_names("linux/amd64")
            and native == {**builder.receipt_fields("linux/amd64", policy), **payloads["sing-box-routervpn"], "files": payloads}
            and inputs["native_policy_sha256"] == policy, "Native runtime manifest differs from this source")
    nonces = set()
    server = qualification["server_network_namespace"]
    def positive(probe, namespace, address):
        child(probe["join"])
        require(probe.get("kind") == "tls" and probe.get("network_namespace") == namespace
                and probe.get("local_address") == address and probe.get("payload_bytes") == PAYLOAD_BYTES
                and q.hexsha(probe.get("payload_sha256")) and q.hexsha(probe.get("request_nonce"), 32)
                and probe.get("verified_tls_name") == "localhost" and probe["request_nonce"] not in nonces,
                "Fresh original HTTPS payload proof differs")
        nonces.add(probe["request_nonce"])
    denials = 0
    generated_awg = generated_awg_presets(repo)
    require(generated_awg["source_sha256"] == source_map[AWG_INITIALIZER]
            and generated_awg == plan["adaptation"]["generated_awg"],
            "Actual generated AWG preset source changed")
    for row in cases:
        ns = row["client_network_namespace"]
        require(ns not in (server, plan["host_net_namespace"]) and row["status"] == "passed"
                and row.get("measurements_passed") is True, "Carrier is not an isolated successful original")
        network = "udp" if row["protocol"] in ("hysteria2", "naive-h3", "wireguard", "openvpn-udp", "amneziawg") else "tcp"
        require(type(row.get("upstream_port")) is int and 0 < row["upstream_port"] < 65536
                and row["physical_egress"] == [{"host": SERVER, "port": row["upstream_port"], "network": network}],
                "Actual selected physical tuple differs")
        tun_mtu = 1280
        if row["protocol"] == "amneziawg":
            preset = generated_awg["modes"][row["case_id"]]
            require(row.get("awg_preset_source_sha256") == generated_awg["source_sha256"]
                    and row.get("applied_amnezia") == {"server": preset, "client": preset},
                    "Actual Fast/Strong peer parameters or MTUs differ from the captured initializer")
            tun_mtu = preset["mtu"]
        else:
            require("awg_preset_source_sha256" not in row and "applied_amnezia" not in row,
                    "An unrelated carrier claimed generated AWG parameters")
        require(type(row.get("tun_mtu")) is int and row["tun_mtu"] == tun_mtu,
                "Original case TUN MTU differs from its generated transport")
        pq_case = row["protocol"] in PQ_PROTOCOLS
        expected_roles = {"server", "client"} | ({"cover", "client-invalid-uuid", "client-invalid-mlkem", "client-restored"} if pq_case else set())
        require(len(row["native_children"]) == len(expected_roles)
                and {item["role"] for item in row["native_children"]} == expected_roles,
                "Original native peer/client inventory differs")
        admitted = row["admitted_client_tun"]
        require(set(admitted) == {str(item["original_pid"]) for item in row["native_children"] if item["role"].startswith("client")},
                "Original kernel TUN owners differ")
        phases = row["tun_https_by_phase"]
        require(set(phases) == ({"positive", "restored_credential", "restored_destination"} if pq_case else {"positive"}),
                "Original TUN payload phases differ")
        for phase in phases.values():
            positive(phase["probe"], ns, TUN_ADDRESS)
            route, link, delta = phase["target_route"], phase["tun_link"], phase["tun_byte_delta"]
            require(route.get("dev") == TUN and route.get("dst") == TARGET and route.get("from") == TUN_ADDRESS
                    and link.get("ifname") == TUN and link.get("link_type") == "none" and link.get("mtu") == tun_mtu
                    and link.get("ifindex") in admitted.values()
                    and all(type(delta.get(key)) is int for key in ("rx", "tx"))
                    and min(delta.values()) > 0 and max(delta.values()) >= PAYLOAD_BYTES,
                    "Payload lacks its actual original kernel TUN route and byte growth")
        for name in ("before_tun", "after_tun_disappeared", "after_always_release"):
            stage = row[name]
            probe, route = stage["probe"], stage["physical_route"]
            child(probe["join"], (1,))
            require(stage.get("oracle") == "fresh-physical-tcp-connect-denied"
                    and probe.get("kind") == "connect-failure" and probe.get("connected") is False
                    and probe.get("network_namespace") == ns and route.get("dev") == "rv-client"
                    and route.get("dst") == TARGET and route.get("gateway") == SERVER and route.get("prefsrc") == CLIENT,
                    "Physical denial was not a fresh failed TCP connect on the usable fallback")
            positive(stage["independent_direct_control"], server, TARGET)
            denials += 1
        refusals = row["refused_https_exchanges"]
        require(set(refusals) == ({"stopped_upstream", "wrong_uuid", "wrong_mlkem", "stopped_destination"} if pq_case else {"stopped_upstream"}),
                "Original negative carrier controls differ")
        for refusal in refusals.values():
            probe = refusal["probe"]
            child(probe["join"], (1,))
            route = refusal["target_route"]
            require(refusal.get("oracle") == "fresh-end-to-end-https-exchange-failed"
                    and probe.get("kind") == "network-failure" and probe.get("network_namespace") == ns
                    and route.get("dev") == TUN and route.get("dst") == TARGET
                    and route.get("from") == TUN_ADDRESS,
                    "A fresh TLS refusal through the actual TUN route is missing")
        positive(row["independent_target_alive_after_upstream_stop"], server, TARGET)
        positive(row["owned_force_off_recovery"], ns, CLIENT)
        if pq_case:
            require(set(row["invalid_credential_ingress"]) == {"client-invalid-uuid", "client-invalid-mlkem"},
                    "Independent wrong-credential ingress controls are absent")
            for probe in row["invalid_credential_ingress"].values():
                child(probe["join"])
                require(probe.get("kind") == "socks" and probe.get("socks_greeting") is True
                        and probe.get("network_namespace") == ns, "PQ readiness crossed the original namespace")
        if row["protocol"] == "naive-h3":
            require(row.get("h3_peer_udp_only") is True, "Naive H3 gained a TCP fallback")
    require(denials == 3 * len(CASES), "Physical denial count differs")
    summary.update(status="passed", case_count=len(CASES), carrier_count=len(PROTOCOLS),
                   case_ids=list(CASE_IDS), physical_denials=denials, generated_awg=generated_awg,
                   payload_bytes_per_success=PAYLOAD_BYTES, source_policy_sha256=policy)
    return summary


def verify_output(output, commit):
    q, _ = helpers(Path(__file__).resolve().parents[1])
    index_raw = q.read_file(output / "package-index.json")[0]
    index = q.decode(index_raw)
    files = q.file_inventory(output)
    expected_files = {"source-map.json", "source-tree.json", "native-receipt.json", "input.json",
                      "runtime-handoff.json", "sudo.log", "sudo-join.json",
                      "runtime/runtime-plan.json", "runtime/runtime-result.json", "runtime/root-copy.json", "runtime/delivery.json",
                      "runtime/owner/master.json", "runtime/owner/original-compiler-start.json",
                      "runtime/owner/original-compiler.log", "runtime/owner/original-compiler-join.json",
                      "runtime/results/qualification.json"}
    expected_files |= {"peer/" + name for name in q.PEER_METADATA}
    expected_files |= {"runtime/results/" + case_id + ".json" for case_id in CASE_IDS}
    require(set(index.get("files", {})) == expected_files
            and set(files) == expected_files | {"package-index.json", "SHA256SUMS"}
            and {name: files[name] for name in expected_files} == index["files"]
            and q.read_file(output / "SHA256SUMS")[0] == q.checksum_bytes(index["files"], index_raw),
            "Current TUN evidence inventory/checksums differ")
    expected = verify_payload(output, commit, retirement_only=False)
    require({key: value for key, value in index.items() if key != "files"} == expected, "Current TUN sealed acceptance differs")
    print(json.dumps({**expected, "package_index_sha256": digest(index_raw)}, sort_keys=True))


def main():
    os.umask(0o077)
    require(sys.dont_write_bytecode, "Use python -B for the current TUN qualifier")
    if sys.argv[1:2] == ["--probe"]:
        return probe_main(sys.argv[2:])
    if len(sys.argv) == 3 and re.fullmatch("[0-9a-f]{64}", sys.argv[2]):
        runtime_worker(sys.argv[1], sys.argv[2])
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "--root-runtime" and re.fullmatch("[0-9a-f]{64}", sys.argv[3]):
        root_runtime(sys.argv[2], sys.argv[3])
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native")
    parser.add_argument("--peer-output")
    parser.add_argument("--output")
    parser.add_argument("--verify-output")
    parser.add_argument("--verify-retired")
    parser.add_argument("--source-sha")
    args = parser.parse_args()
    if args.native and args.peer_output and args.output and not (args.verify_output or args.verify_retired or args.source_sha):
        supervise(args.native, args.peer_output, args.output)
    elif args.verify_output and args.source_sha and not (args.native or args.peer_output or args.output or args.verify_retired):
        verify_output(Path(args.verify_output), args.source_sha)
    elif args.verify_retired and args.source_sha and not (args.native or args.peer_output or args.output or args.verify_output):
        result = verify_payload(Path(args.verify_retired), args.source_sha, retirement_only=True)
        print(json.dumps(result, sort_keys=True))
    else:
        parser.error("Use the fixed current CI invocation or one read-only evidence verifier")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

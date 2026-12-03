#!/usr/bin/env python3
"""Fail-closed AI-Board-VPN client kill switch for shell/native Unix runtimes.

Linux enforcement uses a dedicated nftables output chain with policy drop. Only
loopback, the physical AI-Board-VPN entry endpoint, active AI-Board-VPN tunnel
interfaces, essential link maintenance, and (optionally) private LAN ranges are
allowed. For multihop, the policy may belong to one control profile while the
physical public exception belongs to a different entry profile; both IDs are
persisted so `always` can be reasserted correctly before networking on reboot.
"""
from __future__ import annotations

import contextlib
import functools
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

# This shared policy module is also imported by portable validators on Windows.
if sys.platform.startswith("linux"):
    import fcntl

from profile_id import validate_profile_id as _shared_validate_profile_id

TABLE = "router_vpn_killswitch"
PRIVATE_V4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
PRIVATE_V6 = ("fc00::/7", "fe80::/10")


MAX_PRIVATE_JSON_BYTES = 4 << 20


def _validate_existing_ancestors(path: Path) -> None:
    current = path.parent
    while True:
        try:
            info = current.lstat()
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RuntimeError(f"refusing non-directory/symlink private path component: {current}")
        parent = current.parent
        if parent == current:
            break
        current = parent


def _require_private_dir(path: Path, *, create: bool = False) -> os.stat_result:
    _validate_existing_ancestors(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create:
            raise
        path.mkdir(mode=0o700)
        info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"refusing non-directory/symlink private directory: {path}")
    return info


def _private_regular_bytes(path: Path, limit: int = MAX_PRIVATE_JSON_BYTES) -> bytes:
    if limit <= 0 or limit > MAX_PRIVATE_JSON_BYTES:
        limit = MAX_PRIVATE_JSON_BYTES
    _validate_existing_ancestors(path)
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise RuntimeError(f"refusing non-regular/symlink private file: {path}")
    if before.st_size < 0 or before.st_size > limit:
        raise RuntimeError(f"private file exceeds safety limit: {path}")
    if before.st_mode & 0o077:
        raise RuntimeError(f"private file permissions are too broad; expected 0600: {path}")
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or opened.st_dev != current.st_dev
            or opened.st_ino != current.st_ino
        ):
            raise RuntimeError(f"private file changed during open: {path}")
        body = stream.read(limit + 1)
    if len(body) > limit:
        raise RuntimeError(f"private file exceeds safety limit: {path}")
    return body


def root_dir() -> Path:
    root = Path(os.path.abspath(os.path.expanduser(os.environ.get("HOMEVPN_ROOT", "/opt/router-vpn-client"))))
    _require_private_dir(root)
    return root


def validate_profile_id(value: str, label: str) -> str:
    raw = str(value or "").strip()
    try:
        return _shared_validate_profile_id(raw, default="")
    except ValueError as exc:
        raise RuntimeError(f"invalid {label}") from exc


def safe_profile_id() -> str:
    return validate_profile_id(os.environ.get("HOMEVPN_PROFILE_ID", "router"), "HOMEVPN_PROFILE_ID")


def policy_profile_id(runtime_id: str) -> str:
    value = os.environ.get("HOMEVPN_POLICY_PROFILE_ID", "").strip()
    return validate_profile_id(value, "HOMEVPN_POLICY_PROFILE_ID") if value else runtime_id


def read_store(root: Path) -> dict[str, Any]:
    path = root / "routers.json"
    try:
        value = json.loads(_private_regular_bytes(path).decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"cannot safely read routers.json: {exc}") from exc
    if not isinstance(value, dict):
        raise RuntimeError("routers.json is not an object")
    return value


def profile_from_store(store: dict[str, Any], profile_id: str) -> dict[str, Any] | None:
    for item in store.get("profiles", []):
        if isinstance(item, dict) and item.get("id") == profile_id:
            return item
    return None


def required_profile(store: dict[str, Any], profile_id: str, role: str) -> dict[str, Any]:
    profile = profile_from_store(store, profile_id)
    if profile is None:
        raise RuntimeError(f"{role} AI-Board-VPN profile {profile_id!r} was not found")
    return profile


def resolve_literal_endpoint(endpoint: str) -> list[ipaddress._BaseAddress]:
    value = endpoint.strip().strip("[]")
    if not value:
        raise RuntimeError("selected AI-Board-VPN endpoint is empty")
    try:
        return [ipaddress.ip_address(value)]
    except ValueError:
        # Reject without resolving, even for a diagnostic suffix. The guard has
        # not installed its firewall yet; an OS lookup here would leak DNS on
        # precisely the pre-tunnel path this strict policy refuses to use.
        raise RuntimeError(
            "strict kill switch requires the selected node endpoint to be a literal IPv4/IPv6 address; "
            f"hostname {value!r} would require pre-tunnel DNS"
        ) from None


def _captured_native_session() -> str:
    """The imported Router-final path has its own retained node/config owner."""
    external = os.environ.get("HOMEVPN_EXTERNAL_SESSION", "")
    node = os.environ.get("HOMEVPN_NODE_SESSION", "")
    required = os.environ.get("HOMEVPN_NODE_PHYSICAL_REQUIRED", "")
    valid = lambda value, size: len(value) == size and all(c in "0123456789abcdef" for c in value)
    if os.environ.get("HOMEVPN_STANDARD_ENGINE") == "native":
        if not node and not required and valid(external, 32):
            return external
        if not external and required == "1" and valid(node, 32) and valid(os.environ.get("HOMEVPN_NODE_CONFIG_SHA256", ""), 64):
            return node
    raise RuntimeError("native physical tuples require a captured external session or imported node/config owner")


def captured_endpoint_ips(endpoint: str) -> list[ipaddress._BaseAddress]:
    primary = resolve_literal_endpoint(endpoint)
    raw = os.environ.get("HOMEVPN_NATIVE_ENDPOINTS_JSON")
    if raw is None:
        if os.environ.get("HOMEVPN_NODE_PHYSICAL_REQUIRED"):
            raise RuntimeError("imported native node cannot fall back to an endpoint-wide exception")
        return primary
    _captured_native_session()
    if len(raw) > 1024:
        raise RuntimeError("native endpoint list has no captured external session")
    try:
        values = json.loads(raw)
        if not isinstance(values, list) or not 1 <= len(values) <= 16:
            raise ValueError()
        result = []
        for value in values:
            if not isinstance(value, str):
                raise ValueError()
            address = ipaddress.ip_address(value)
            if (str(address) != value or address.is_unspecified or address.is_multicast
                    or address.is_loopback or address.is_link_local or '%' in value
                    or value == '255.255.255.255'
                    or getattr(address, 'ipv4_mapped', None) is not None or address in result):
                raise ValueError()
            result.append(address)
        if result[0] != primary[0]:
            raise ValueError()
        return result
    except (ValueError, TypeError):
        raise RuntimeError("native endpoint list must retain its captured literal physical remotes") from None


def validate_native_egress(value: Any, endpoint_ips: list[ipaddress._BaseAddress]) -> list[dict[str, Any]]:
    """Accept only complete literal tuples; never coerce an invalid list to all ports."""
    failure = RuntimeError("native egress must retain exact captured physical host, port and transport tuples")
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise failure
    hosts = {str(address) for address in endpoint_ips}
    seen: set[tuple[str, int, str]] = set()
    result = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"host", "port", "network"}:
            raise failure
        host, port, network = item["host"], item["port"], item["network"]
        if (not isinstance(host, str) or host not in hosts or type(port) is not int
                or not 1 <= port <= 65535 or network not in ("tcp", "udp")):
            raise failure
        identity = (host, port, network)
        if identity in seen:
            raise failure
        seen.add(identity)
        result.append({"host": host, "port": port, "network": network})
    if {item["host"] for item in result} != hosts:
        raise failure
    return result


def _unique_json_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native egress member")
        result[key] = value
    return result


def captured_native_egress(endpoint_ips: list[ipaddress._BaseAddress]) -> list[dict[str, Any]] | None:
    raw = os.environ.get("HOMEVPN_NATIVE_EGRESS_JSON")
    if raw is None:
        if os.environ.get("HOMEVPN_NODE_PHYSICAL_REQUIRED"):
            raise RuntimeError("imported native node lost its required exact physical tuples")
        return None
    _captured_native_session()
    if len(raw) > 4096:
        raise RuntimeError("native egress has no captured external session")
    try:
        return validate_native_egress(json.loads(raw, object_pairs_hook=_unique_json_members), endpoint_ips)
    except (ValueError, TypeError):
        raise RuntimeError("native egress must retain exact captured physical host, port and transport tuples") from None


def retained_native_policy(state: dict[str, Any], endpoint: str):
    """Reassert an owned always guard without widening its saved outer ports."""
    if "native_egress" not in state:
        return None
    if state.get("endpoint") != endpoint:
        raise RuntimeError("saved native egress physical owner changed; reconnect before reasserting")
    values = state.get("endpoint_ips")
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise RuntimeError("saved native egress lost its captured physical hosts")
    addresses = []
    for value in values:
        if not isinstance(value, str):
            raise RuntimeError("saved native egress physical host is invalid")
        address = resolve_literal_endpoint(value)[0]
        if (str(address) != value or address.is_unspecified or address.is_multicast
                or address.is_loopback or address.is_link_local or '%' in value
                or value == '255.255.255.255' or getattr(address, 'ipv4_mapped', None) is not None
                or address in addresses):
            raise RuntimeError("saved native egress physical host is invalid")
        addresses.append(address)
    if addresses[0] != resolve_literal_endpoint(endpoint)[0]:
        raise RuntimeError("saved native egress lost its primary physical host")
    return addresses, validate_native_egress(state["native_egress"], addresses)


def _tor_profile(profile):
    external = profile.get("external")
    return type(external) is dict and external.get("protocol") in {"tor", "tor-bridge"}


def native_tor_protection_policy(profile: dict[str, Any], runtime_profile: dict[str, Any],
                                 *, verify_launch: bool = False) -> str:
    policy = policy_value(profile)
    if _tor_profile(profile):
        policies = ("off", "on-connect", "always")
        captured = [policy_value(member) if member.get("kill_switch_policy") or member.get("kill_switch") is not True
                    else "on-connect" for member in (profile, runtime_profile)]
        policy = max(captured, key=policies.index)
    directory = os.environ.get("HOMEVPN_TOR_RUNTIME_DIR", "") if verify_launch else ""
    if directory:
        # Direct and paired requests can deliberately override saved topology.
        # Only the previously hashed, privately opened graph describes this launch.
        witness = runpy.run_path(str(Path(__file__).with_name("tor-prelaunch-witness.py")))
        try:
            source, capture = witness["validate_launch"](directory)
            entry = capture.get("predecessor", {}).get("profile", source)
            saved_apps = witness["app_selection"](profile, runtime_profile)
            if (source["external"]["protocol"] != profile.get("external", {}).get("protocol")
                    or profile.get("node_kind") != "external" or policy != source["kill_switch_policy"]
                    or source.get("home_lan_access") is not profile.get("home_lan_access", False)
                    or saved_apps != witness["app_selection"](source, entry)):
                raise ValueError("changed policy")
        except (KeyError, AttributeError, TypeError, OSError, RuntimeError, ValueError) as exc:
            raise RuntimeError("Tor protection changed from its captured launch") from exc
    return policy


def native_socket_broker_policy(profile: dict[str, Any], runtime_id: str, control_id: str,
                               retained_state: dict[str, Any] | None,
                               runtime_profile: dict[str, Any]) -> bool:
    """Only a witnessed live session may acquire new socket grants."""
    marker = os.environ.get("HOMEVPN_TOR_PHYSICAL_BROKER", "")
    retained = retained_state is not None and "native_socket_broker" in retained_state
    boot = retained_state is not None and _tor_profile(profile)
    if not marker and not retained and not boot:
        return False
    failure = RuntimeError("native socket protection requires its captured Unix Tor policy")
    if (sys.platform not in {"linux", "darwin"} or profile.get("node_kind") != "external"
            or not _tor_profile(profile)
            or native_tor_protection_policy(profile, runtime_profile) not in {"on-connect", "always"}):
        raise failure
    if retained:
        if (retained_state.get("native_socket_broker") is not True
                or retained_state.get("endpoint") != ""
                or retained_state.get("endpoint_ips") != [] or "native_egress" in retained_state):
            raise failure
    elif boot:
        # Without a former session's exact fixed tuples, a saved selection
        # installs only an inactive DROP baseline. It grants no physical socket.
        apps = any(member.get("split_tunnel_mode") not in {None, "", "off"} for member in (profile, runtime_profile))
        if runtime_id != control_id and not apps and "native_egress" in retained_state:
            return False
    else:
        if (marker != "1" or os.environ.get("HOMEVPN_STANDARD_ENGINE") != "native"
                or not re.fullmatch(r"[0-9a-f]{32}", os.environ.get("HOMEVPN_TOR_SESSION", ""))
                or not re.fullmatch(r"[0-9a-f]{64}", os.environ.get("HOMEVPN_TOR_SOURCE_SHA256", ""))):
            raise failure
        if not os.environ.get("HOMEVPN_TOR_RUNTIME_DIR") and (
                runtime_id != control_id or profile.get("multihop_enabled", False) is not False):
            raise failure
    if (os.environ.get("HOMEVPN_NATIVE_ENDPOINTS_JSON") or os.environ.get("HOMEVPN_NATIVE_EGRESS_JSON")
            or os.environ.get("HOMEVPN_EXTERNAL_SESSION")
            or not boot and os.environ.get("HOMEVPN_ENDPOINT", "")):
        raise failure
    return True


def nft_prefix() -> list[str]:
    nft = shutil.which("nft")
    if nft is None:
        raise RuntimeError("nftables is required for strict Linux kill switch")
    if getattr(os, "geteuid", lambda: 1)() == 0:
        return [nft]
    sudo = shutil.which("sudo")
    if sudo is None:
        raise RuntimeError("root privileges are required for strict Linux kill switch")
    retained = getattr(_MUTATION_LOCAL, 'lease', None)
    if retained is not None:
        retained.current()
        # sudo closes nonstandard descriptors by default. Refuse if its
        # policy does not permit explicit preservation; never retry without it.
        return [sudo, "-n", "-C", str(retained.descriptor + 1), nft]
    return [sudo, "-n", nft]


def run_nft(args: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    with mutation_guard(root_dir()):
        retained = getattr(_MUTATION_LOCAL, 'lease', None)
        if retained is not None:
            retained.current()
        prefix = nft_prefix()
        proc = subprocess.run(prefix + args, input=input_text, text=True, capture_output=True,
                              timeout=8, check=False,
                              pass_fds=(retained.descriptor,) if retained is not None else ())
        if retained is not None:
            retained.current()
        if proc.returncode != 0 and "-C" in prefix and (proc.stderr or "").lstrip().startswith("sudo:"):
            raise RuntimeError("standalone nonroot Linux nft execution requires sudo closefrom_override to preserve the mutation lease; use the installed privileged controller or authorize descriptor preservation: " + (proc.stderr or proc.stdout or "sudo/nft failed").strip())
        if check and proc.returncode != 0:
            raise RuntimeError((proc.stderr or proc.stdout or "nftables command failed").strip())
        return proc


def table_exists() -> bool:
    try:
        return run_nft(["list", "table", "inet", TABLE], check=False).returncode == 0
    except RuntimeError:
        return False


def render_rules(endpoint_ips: list[ipaddress._BaseAddress], lan_access: bool, replace: bool, native_egress=None,
                 *, socket_broker: bool = False, socket_capture: tuple[str, str] | None = None) -> str:
    comment = ""
    if socket_broker:
        if endpoint_ips or native_egress is not None:
            raise RuntimeError("socket broker baseline cannot contain destination-wide exemptions")
        marker = "inactive"
        if socket_capture is not None:
            session, source = socket_capture
            if not re.fullmatch(r"[a-f0-9]{32}", session) or not re.fullmatch(r"[a-f0-9]{64}", source):
                raise RuntimeError("socket broker baseline has no captured source identity")
            marker = session + ":" + source
        comment = f' comment "routervpn-owned-baseline:{marker}";'
    elif socket_capture is not None:
        raise RuntimeError("socket broker identity cannot annotate an ordinary endpoint policy")
    lines: list[str] = []
    if replace:
        lines.append(f"delete table inet {TABLE}")
    lines += [
        f"add table inet {TABLE}",
        f"add chain inet {TABLE} output {{ type filter hook output priority -310; policy drop;{comment} }}",
        f"add rule inet {TABLE} output oifname \"lo\" accept",
        f"add rule inet {TABLE} output oifname {{ \"wg\", \"awg\", \"router-vpn\" }} accept",
        f"add rule inet {TABLE} output ip protocol udp udp sport 68 udp dport 67 accept",
        f"add rule inet {TABLE} output ip6 nexthdr ipv6-icmp icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert }} accept",
    ]
    v4 = [str(ip) for ip in endpoint_ips if ip.version == 4]
    v6 = [str(ip) for ip in endpoint_ips if ip.version == 6]
    if native_egress is not None:
        for item in validate_native_egress(native_egress, endpoint_ips):
            family = "ip6" if ipaddress.ip_address(item["host"]).version == 6 else "ip"
            lines.append(f"add rule inet {TABLE} output {family} daddr {item['host']} {item['network']} dport {item['port']} accept")
    else:
        if v4:
            lines.append(f"add rule inet {TABLE} output ip daddr {{ {', '.join(v4)} }} accept")
        if v6:
            lines.append(f"add rule inet {TABLE} output ip6 daddr {{ {', '.join(v6)} }} accept")
    if lan_access:
        lines.append(f"add rule inet {TABLE} output ip daddr {{ {', '.join(PRIVATE_V4)} }} accept")
        lines.append(f"add rule inet {TABLE} output ip6 daddr {{ {', '.join(PRIVATE_V6)} }} accept")
    return "\n".join(lines) + "\n"


def state_path(root: Path) -> Path:
    return root / "run" / "kill-switch.json"


def _runtime_state_dir(root: Path) -> tuple[Path, os.stat_result]:
    _require_private_dir(root)
    run = root / "run"
    info = _require_private_dir(run, create=True)
    if info.st_mode & 0o077:
        os.chmod(run, 0o700)
        info = run.lstat()
    return run, info



# One private inode serializes this installation's Linux helper writers,
# including independent CLI invocations and the platform dispatcher. This is
# transaction exclusion, not authority to retire a captured session or to
# adopt a table created by another installation. Never unlink the lock. nft
# inherits the open description, so parent failure cannot admit a second
# writer while its original kernel command remains alive.
_MUTATION_LOCAL = threading.local()
_MUTATION_ADMISSION_SECONDS = 8.0


class _MutationLease:
    def __init__(self, root: Path, parent: int, descriptor: int):
        self.root, self.parent, self.descriptor = root, parent, descriptor
        self.root_info = root.lstat()
        self.parent_info = os.fstat(parent)
        self.info = os.fstat(descriptor)
        self.pid = os.getpid()

    def current(self) -> None:
        _validate_existing_ancestors(self.root / 'run')
        root_now = self.root.lstat()
        parent_now = os.stat(self.root / 'run', follow_symlinks=False)
        lock_now = os.stat('kill-switch.lock', dir_fd=self.parent, follow_symlinks=False)
        if (self.pid != os.getpid()
                or not os.path.samestat(self.root_info, root_now)
                or not stat.S_ISDIR(root_now.st_mode) or root_now.st_uid != os.geteuid()
                or not os.path.samestat(self.parent_info, parent_now)
                or not os.path.samestat(self.parent_info, os.fstat(self.parent))
                or not stat.S_ISDIR(parent_now.st_mode)
                or parent_now.st_uid != os.geteuid() or parent_now.st_mode & 0o077
                or not os.path.samestat(self.info, lock_now)
                or not os.path.samestat(self.info, os.fstat(self.descriptor))
                or not stat.S_ISREG(lock_now.st_mode) or lock_now.st_nlink != 1
                or lock_now.st_uid != os.geteuid() or lock_now.st_mode & 0o077):
            raise RuntimeError('Linux kill-switch mutation lost its retained private lock identity')


@contextlib.contextmanager
def mutation_guard(root: Path):
    root = Path(os.path.abspath(root))
    retained = getattr(_MUTATION_LOCAL, 'lease', None)
    if retained is not None:
        if retained.root != root:
            raise RuntimeError('Linux kill-switch mutation cannot borrow another root lock')
        retained.current()
        yield retained
        retained.current()
        return
    _require_private_dir(root)
    if root.lstat().st_uid != os.geteuid():
        raise RuntimeError('Linux kill-switch root has a foreign owner')
    run = root / 'run'
    try:
        run.mkdir(mode=0o700)
    except FileExistsError:
        pass
    _require_private_dir(run)
    parent = os.open(run, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    descriptor = None
    try:
        info = os.fstat(parent)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or not os.path.samestat(info, run.lstat())):
            raise RuntimeError('Linux kill-switch run directory has a foreign identity')
        if info.st_mode & 0o077:
            os.fchmod(parent, 0o700)
        descriptor = os.open('kill-switch.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=parent)
        lease = _MutationLease(root, parent, descriptor)
        lease.current()
        deadline = time.monotonic() + _MUTATION_ADMISSION_SECONDS
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('Linux kill-switch mutation is still owned by another operation') from exc
                time.sleep(min(0.02, remaining))
        lease.current()
        _MUTATION_LOCAL.lease = lease
        try:
            yield lease
            lease.current()
        finally:
            _MUTATION_LOCAL.lease = None
    finally:
        # Do not LOCK_UN: an inherited nft description must keep the lock
        # until the original child has also closed it.
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def _serialized_mutation(function):
    @functools.wraps(function)
    def guarded(*args, **kwargs):
        # Darwin state helpers are covered by their separate native PF guard.
        if not sys.platform.startswith('linux'):
            return function(*args, **kwargs)
        if function.__name__ in {'write_state', 'remove_state'}:
            root = args[0] if args else kwargs['root']
        else:
            root = root_dir()
        with mutation_guard(root):
            recovery = (function.__name__ == 'release' and (args[0] if args else kwargs.get('force', False))) or (function.__name__ == 'remove_state' and kwargs.get('force_recovery', False))
            with _standard_mutation_guard(root, corrupt_recovery=recovery):
                return function(*args, **kwargs)
    return guarded


def _standard_boot_id() -> str:
    body = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii')
    if not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\n', body):
        raise RuntimeError('standard protection lost its actual kernel boot identity')
    return body.strip()


def _standard_owner(state: dict[str, Any]):
    marker = state.get('linux_standard_owner')
    if marker is None:
        return None
    failure = RuntimeError('standard protection state lost its original bounded creation receipt')
    if (type(marker) is not dict or set(marker) != {'schema', 'boot_id', 'creation'}
            or marker['schema'] != 1 or type(marker['schema']) is not int
            or not isinstance(marker['boot_id'], str)
            or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', marker['boot_id'])):
        raise failure
    creation = marker['creation']
    fields = {'namespace_device', 'namespace_inode', 'baseline', 'creation_generation', 'session', 'config_sha256', 'table', 'table_handle', 'chain_handle', 'baseline_sha256'}
    if type(creation) is not dict or set(creation) != fields:
        raise failure
    for key, length in [('session', 32), ('config_sha256', 64), ('baseline_sha256', 64)]:
        if not isinstance(creation[key], str) or not re.fullmatch('[a-f0-9]{'+str(length)+'}', creation[key]):
            raise failure
    if creation['table'] != 'router_vpn_standard_' + creation['session']:
        raise failure
    for key in ('namespace_device', 'namespace_inode', 'creation_generation', 'table_handle', 'chain_handle'):
        if type(creation[key]) is not int or not 0 < creation[key] < 2**53:
            raise failure
    if creation['creation_generation'] >= 2**32:
        raise failure
    baseline = creation['baseline']
    if (type(baseline) is not dict or not 5 <= len(baseline) <= 30
            or any(not re.fullmatch('[1-9][0-9]*', key) or int(key) >= 2**53 for key in baseline)
            or str(creation['chain_handle']) in baseline):
        raise failure
    canonical = json.dumps(baseline, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    if hashlib.sha256(canonical).hexdigest() != creation['baseline_sha256']:
        raise failure
    return marker


def _standard_native_tables_absent(*, allow_generic=False) -> None:
    result = run_nft(['-j', '-n', 'list', 'tables'])
    if len(result.stdout) > 2 << 20:
        raise RuntimeError('standard protection absence exceeded its native readback bound')
    value = json.loads(result.stdout, object_pairs_hook=_unique_json_members)
    if type(value) is not dict or set(value) != {'nftables'} or type(value['nftables']) is not list:
        raise RuntimeError('standard protection has no complete native table listing')
    metadata = 0
    for row in value['nftables']:
        if type(row) is not dict or len(row) != 1:
            raise RuntimeError('standard protection table listing is ambiguous')
        if 'metainfo' in row and type(row['metainfo']) is dict:
            metadata += 1
            continue
        table = row.get('table')
        if (type(table) is not dict or not isinstance(table.get('name'), str)
                or not isinstance(table.get('family'), str) or not table['family']
                or type(table.get('handle')) is not int or not 0 < table['handle'] < 2**53):
            raise RuntimeError('standard protection table listing lost its native identity')
        name = table['name']
        if (name == TABLE and not allow_generic) or name.startswith(('router_vpn_node_', 'router_vpn_standard_')):
            raise RuntimeError('Linux protection has another native table; original owner required')
    if metadata != 1:
        raise RuntimeError('standard protection table listing omitted native metadata')


@contextlib.contextmanager
def _standard_mutation_guard(root: Path, *, corrupt_recovery=False):
    # Same-boot JSON never recreates the original native capability. The live
    # controller performs its own exact mutation. A boot change only permits
    # the existing early reassert path after independent full native absence.
    lease = getattr(_MUTATION_LOCAL, 'lease', None)
    nested = getattr(_MUTATION_LOCAL, 'standard_guard', None)
    if nested is not None:
        if nested != (root, lease):
            raise RuntimeError('standard protection mutation borrowed another helper transaction')
        yield
        return
    try:
        saved = read_state(root)
    except RuntimeError:
        if not corrupt_recovery:
            raise
        saved = {}
    marker = _standard_owner(saved)
    if marker is not None and os.environ.get('HOMEVPN_LEGACY_BOOT_ONLY') == '1':
        raise RuntimeError('legacy boot dispatch cannot replace a standard policy marker selected after dispatch')
    if marker is not None:
        if marker['boot_id'] == _standard_boot_id():
            raise RuntimeError('standard protection requires its original live controller; helper mutation cannot adopt or release its table')
        _standard_native_tables_absent()
    _MUTATION_LOCAL.standard_guard = (root, lease)
    try:
        yield
    finally:
        _MUTATION_LOCAL.standard_guard = None


def _darwin_private_stream_roles(family, rows):
    if (not 4 <= len(rows) <= 96 or any(type(row) is not list or len(row) != 6 for row in rows)
            or rows[-1][1:3] != ['shadowsocks', 'router-vpn']
            or rows[0][2] != 'router-vpn'):
        return False
    if family == 'ordered-node-chain-execution-v1':
        return (rows[0][1] in ('wg', 'awg2-fast', 'awg2-strong') and rows[1][1:3] == ['shadowsocks', 'external']
                and all(row[1] == 'shadowsocks' and row[2] in ('router-vpn', 'external') for row in rows[1:-1])
                and any(row[2] == 'router-vpn' for row in rows[2:-1]))
    if family != 'ordered-node-chain-v1':
        return False
    stream = private = public = False
    for row in rows[:-1]:
        if not stream and row[1] in ('wg', 'awg2-fast', 'awg2-strong') and row[2] == 'router-vpn':
            continue
        if row[1] != 'shadowsocks' or row[2] not in ('router-vpn', 'external'):
            return False
        stream = True
        private = private or row[2] == 'router-vpn'
        public = public or row[2] == 'external'
    return rows[0][1] in ('wg', 'awg2-fast', 'awg2-strong') and private and public


def _darwin_paired_hysteria_roles(family, rows):
    # Descriptive complete-Local projection only; original native source and
    # saved member policy checks still own admission and physical permissions.
    return (family == 'ordered-node-chain-v1' and type(rows) is list and 3 <= len(rows) <= 96
            and all(type(row) is list and len(row) == 6 and row[2] == 'router-vpn' for row in rows)
            and rows[0][1] in ('wg', 'awg2-fast', 'awg2-strong')
            and rows[-1][1] in ('shadowsocks', 'hysteria2')
            and all(row[1] in ('wg', 'awg2-fast', 'awg2-strong', 'shadowsocks', 'hysteria2') for row in rows[1:-1])
            and any(row[1] == 'hysteria2' for row in rows[1:-1]))


def _darwin_paired_proxy_entry_roles(family, rows):
    # Mode shape is descriptive; every original paired source and Off policy is
    # still checked before the existing native owner grants physical tuples.
    return (family == 'ordered-node-chain-v1' and type(rows) is list and 2 <= len(rows) <= 96
            and all(type(row) is list and len(row) == 6 and row[2] == 'router-vpn' for row in rows)
            and rows[0][1] in ('shadowsocks', 'hysteria2')
            and rows[-1][1] in ('shadowsocks', 'hysteria2')
            and all(row[1] in ('wg', 'awg2-fast', 'awg2-strong', 'shadowsocks', 'hysteria2') for row in rows[1:-1]))


def _darwin_extended_member_role(family, rows, position):
    if (_darwin_paired_hysteria_roles(family, rows) or _darwin_paired_proxy_entry_roles(family, rows)
            or _darwin_private_stream_roles(family, rows)):
        return tuple(rows[position][1:3])
    if position == len(rows) - 1:
        return ('shadowsocks', 'router-vpn')
    if family != 'ordered-node-chain-v1':
        if position == 0:
            mode = rows[0][1]
            return (mode, 'router-vpn') if mode in ('wg', 'awg2-fast', 'awg2-strong') else (None, None)
        return ('shadowsocks', 'external')
    first_import = next((i for i, row in enumerate(rows[:-1]) if type(row) is list and row[1:3] == ['shadowsocks', 'external']), len(rows)-1)
    if position >= first_import:
        return ('shadowsocks', 'external') if first_import > 0 else (None, None)
    mode = rows[position][1]
    allowed = ('wg',) if first_import == len(rows)-1 else ('wg', 'awg2-fast', 'awg2-strong')
    return (mode, 'router-vpn') if mode in allowed else (None, None)


def _darwin_external_entry_layer(capture):
    layer = capture.get('entry_start_layer')
    return layer in ('aes-256-gcm', 'aes-256-gcm+xor-whitening') or capture.get('schema') == 5 and layer == 'off'


def _darwin_registered_rows(capture, rows):
    if (capture.get('family') not in ('ordered-node-chain-v1', 'ordered-node-chain-execution-v1')
            or type(rows) is not list or not 2 <= len(rows) <= 96):
        return False
    paired = ('wg', 'awg2-fast', 'awg2-strong', 'wg-pq', 'awg2-pq', 'shadowsocks', 'hysteria2',
              'reality-vision', 'reality-pq-vision', 'reality-xhttp', 'naive-h2', 'naive-h3',
              'ss-v2ray', 'split', 'max', 'max-tls-wg', 'max-tls-awg', 'max-quic-wg', 'max-quic-awg')
    imported = ('wireguard', 'amneziawg', 'shadowsocks', 'hysteria2', 'openvpn', 'socks5', 'http-connect', 'https-connect')
    seen = set()
    lan, policy = True, 'off'
    for pos, row in enumerate(rows):
        if (type(row) is not list or len(row) != 7 or type(row[0]) is not str
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', row[0]) or row[0] in seen
                or row[2] not in ('router-vpn', 'external') or (pos == 0 and row[2] != 'router-vpn')
                or row[1] not in (imported if row[2] == 'external' else paired)
                or row[3] not in ('off', 'on-connect', 'always') or row[4] not in ('off', 'on', 'auto')
                or type(row[5]) is not bool or row[6] not in ('off', 'aes-256-gcm', 'aes-256-gcm+xor-whitening')):
            return False
        seen.add(row[0])
        lan = lan and row[5]
        if row[3] == 'always' or policy == 'off' and row[3] == 'on-connect':
            policy = row[3]
    control = rows[0] if rows[-1][2] == 'external' else rows[-1]
    return (rows[-1][0] == capture['profile_id'] and control[0] == capture.get('control_profile_id')
            and policy == capture['policy'] and lan is capture['home_lan_access'])


def _darwin_external_final_roles(schema, family, rows):
    return ((schema, family) in ((4, 'ordered-node-chain-v1'), (5, 'ordered-node-chain-execution-v1'))
            and 3 <= len(rows) <= 96
            and all(type(row) is list and len(row) == 6 for row in rows)
            and rows[0][1] in ('wg', 'awg2-fast', 'awg2-strong') and rows[0][2] == 'router-vpn'
            and all(row[1:3] == ['shadowsocks', 'external'] for row in rows[1:]))


def _darwin_isolated_native_state(value: dict[str, Any]) -> bool:
    """Permit durable Off cleanup records only for the captured macOS owner.

    This is a storage boundary, not native presence/absence or mutation proof.
    The Darwin transaction still validates its exact baseline journal, original
    installation lock, captured children and actual PF reference before use.
    """
    if (sys.platform != 'darwin' or type(value) is not dict or value.get('platform') != 'darwin'
            or value.get('policy') != 'off' or value.get('native_socket_broker') is not True
            or value.get('endpoint') != '' or value.get('endpoint_ips') != [] or 'native_egress' in value):
        return False
    family = value.get('native_socket_family')
    if family == 'paired-node-v1':
        key, schemas = 'native_node_capture', (1,)
    elif family == 'external-v1':
        key, schemas = 'native_external_capture', (1, 2)
    elif family == 'node-candidate-prefix-v1':
        key, schemas = 'native_candidate_prefix_capture', (2, 3)
    elif family in ('ordered-node-chain-v1', 'ordered-node-chain-socks-v1',
                    'ordered-node-chain-connect-v1', 'ordered-node-chain-execution-v1'):
        key, schemas = 'native_node_chain_capture', (2, 3, 4, 5, 6)
    else:
        return False
    if any(other in value for other in ('native_external_capture', 'native_candidate_prefix_capture', 'native_node_chain_capture', 'native_node_capture') if other != key):
        return False
    capture = value.get(key)
    if (type(capture) is not dict or type(capture.get('schema')) is not int or capture['schema'] not in schemas
            or capture.get('policy') != 'off' or capture.get('profile_id') != value.get('profile_id')
            or value.get('policy_profile_id') != (capture.get('control_profile_id')
                if key == 'native_node_chain_capture' and capture.get('schema') in (4, 5, 6) else value.get('profile_id'))
            or type(capture.get('home_lan_access')) is not bool
            or capture['home_lan_access'] is not value.get('home_lan_access')
            or family != 'external-v1' and capture.get('family') != family
            or type(capture.get('session_id')) is not str or not re.fullmatch('[0-9a-f]{32}', capture['session_id'])
            or any(type(capture.get(field)) is not str or not re.fullmatch('[0-9a-f]{64}', capture[field])
                   for field in ('source_sha256', 'config_sha256'))):
        return False
    if family == 'paired-node-v1':
        if (set(capture) != {'schema', 'family', 'profile_id', 'node_id', 'mode', 'start_layer',
                             'session_id', 'source_sha256', 'config_sha256', 'home_lan_access', 'policy'}
                or capture.get('mode') not in ('wg', 'awg2-fast', 'awg2-strong', 'shadowsocks', 'hysteria2', 'ss-v2ray', 'naive-h2', 'reality-vision', 'reality-pq-vision', 'reality-xhttp')
                or capture.get('start_layer') not in ('off', 'aes-256-gcm', 'aes-256-gcm+xor-whitening')
                or type(capture.get('node_id')) is not str or not re.fullmatch('[0-9a-f]{64}', capture['node_id'])):
            return False
    if family == 'external-v1' and capture['schema'] == 2:
        entry = capture.get('entry_profile_id')
        if (type(entry) is not str or capture.get('final_policy') != 'off'
                or capture.get('entry_policy') != ('off' if entry else '')
                or entry == capture['profile_id']):
            return False
        if entry:
            try:
                validate_profile_id(entry, 'native external entry profile id')
            except (RuntimeError, ValueError):
                return False
    if family == 'node-candidate-prefix-v1' and capture['schema'] == 3:
        if type(capture.get('members_sha256')) is not str or not re.fullmatch('[0-9a-f]{64}', capture['members_sha256']):
            return False
    if key == 'native_node_chain_capture' and capture['schema'] in (3, 4, 5, 6):
        raw, digest = capture.get('members_json'), capture.get('members_sha256')
        if (type(raw) is not str or not 0 < len(raw) <= 512+192*96 or type(digest) is not str
                or not re.fullmatch('[0-9a-f]{64}', digest)):
            return False
        try:
            rows = json.loads(raw)
            if (type(rows) is not list or not 2 <= len(rows) <= 96
                    or len(raw) > (4096 if len(rows) <= 8 else max(4096, 512+192*len(rows)))
                    or json.dumps(rows, separators=(',', ':'), ensure_ascii=True) != raw
                    or hashlib.sha256(('routervpn-ordered-protection-members-v1\n'+raw).encode('utf-8')).hexdigest() != digest):
                return False
            if capture['schema'] == 6:
                fields = {'schema', 'family', 'profile_id', 'control_profile_id', 'session_id',
                          'source_sha256', 'config_sha256', 'home_lan_access', 'policy', 'members_json', 'members_sha256'}
                if set(capture) != fields or not _darwin_registered_rows(capture,rows):
                    return False
            else:
                external_final = capture['schema'] in (4, 5)
                if external_final:
                    fields = {'schema', 'family', 'profile_id', 'control_profile_id', 'session_id',
                              'source_sha256', 'config_sha256', 'home_lan_access', 'policy', 'members_json', 'members_sha256'}
                    if capture['schema'] == 5 or 'entry_start_layer' in capture:
                        fields.add('entry_start_layer')
                        if not _darwin_external_entry_layer(capture):
                            return False
                    if set(capture) != fields:
                        return False
                elif 'entry_start_layer' in capture or 'control_profile_id' in capture:
                    return False
                if external_final and (not _darwin_external_final_roles(capture['schema'], family, rows)
                        or capture.get('control_profile_id') != rows[0][0]
                        or capture.get('control_profile_id') == capture['profile_id']):
                    return False
                seen = set()
                lan = True
                for position, row in enumerate(rows):
                    if (type(row) is not list or len(row) != 6 or type(row[0]) is not str
                            or not re.fullmatch('[A-Za-z0-9_-]{1,64}', row[0]) or row[0] in seen
                            or type(row[1]) is not str or not re.fullmatch('[a-z0-9-]{1,64}', row[1])
                            or row[2] not in ('router-vpn', 'external') or row[3] != 'off'
                            or row[4] not in ('auto', 'on', 'off') or type(row[5]) is not bool):
                        return False
                    if len(rows) > 8 and not external_final:
                        expected = _darwin_extended_member_role(family, rows, position)
                        if family not in ('ordered-node-chain-v1', 'ordered-node-chain-execution-v1') or tuple(row[1:3]) != expected:
                            return False
                    seen.add(row[0])
                    lan = lan and row[5]
                if rows[-1][0] != capture['profile_id'] or not external_final and rows[-1][2] == 'external' or lan is not capture['home_lan_access']:
                    return False
        except (ValueError, TypeError):
            return False
    journal = value.get('darwin_native_baseline')
    if type(journal) is not dict or type(journal.get('schema')) is not int or journal['schema'] != 1 or type(journal.get('complete')) is not bool:
        return False
    request = journal.get('request')
    if type(request) is not dict or type(request.get('schema')) is not int or request['schema'] != 1:
        return False
    if request.get('action') == 'replace':
        return (request.get('isolated_only') is True and request.get('session_id') == capture['session_id']
                and request.get('source_sha256') == capture['source_sha256']
                and request.get('home_lan_access') is capture['home_lan_access'])
    return (request.get('action') == 'clear' and 'isolated_only' not in request
            and request.get('session_id') == '' and request.get('source_sha256') == ''
            and request.get('home_lan_access') is False)


def read_state(root: Path) -> dict[str, Any]:
    path = state_path(root)
    try:
        raw = _private_regular_bytes(path)
    except FileNotFoundError:
        return {}
    except Exception as exc:
        raise RuntimeError(f"cannot safely read persistent kill-switch state: {exc}") from exc
    try:
        value = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError(f"persistent kill-switch state is corrupt: {exc}") from exc
    if not isinstance(value, dict):
        raise RuntimeError("persistent kill-switch state must be a JSON object")
    if value.get("policy") not in {"on-connect", "always"} and not _darwin_isolated_native_state(value):
        raise RuntimeError("persistent kill-switch state contains an invalid policy")
    return value


@_serialized_mutation
def write_state(root: Path, value: dict[str, Any]) -> None:
    if not isinstance(value, dict) or value.get("policy") not in {"on-connect", "always"} and not _darwin_isolated_native_state(value):
        raise RuntimeError("refusing invalid persistent kill-switch state")
    path = state_path(root)
    run, parent_before = _runtime_state_dir(root)
    prior = None
    try:
        prior = path.lstat()
    except FileNotFoundError:
        pass
    if prior is not None and (stat.S_ISLNK(prior.st_mode) or not stat.S_ISREG(prior.st_mode)):
        raise RuntimeError(f"refusing non-regular/symlink kill-switch state target: {path}")

    body = (json.dumps(value, indent=2) + "\n").encode("utf-8")
    if not body or len(body) > MAX_PRIVATE_JSON_BYTES:
        raise RuntimeError("persistent kill-switch state is empty or oversized")
    fd, tmp_name = tempfile.mkstemp(prefix=".kill-switch.", dir=str(run))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())

        parent_now = _require_private_dir(run)
        if parent_now.st_dev != parent_before.st_dev or parent_now.st_ino != parent_before.st_ino:
            raise RuntimeError("kill-switch state parent changed before adoption")
        try:
            current = path.lstat()
        except FileNotFoundError:
            current = None
        if prior is None:
            if current is not None:
                raise RuntimeError("kill-switch state target appeared before adoption")
        elif (
            current is None
            or stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or current.st_dev != prior.st_dev
            or current.st_ino != prior.st_ino
        ):
            raise RuntimeError("kill-switch state target changed before adoption")
        os.replace(tmp, path)
        try:
            dir_fd = os.open(run, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        tmp.unlink(missing_ok=True)


def _require_removal_identity(
    path: Path,
    before: os.stat_result,
    run: Path,
    parent_before: os.stat_result,
) -> bool:
    parent_now = _require_private_dir(run)
    if (
        parent_now.st_dev != parent_before.st_dev
        or parent_now.st_ino != parent_before.st_ino
    ):
        raise RuntimeError("kill-switch state parent changed before removal")
    try:
        current = path.lstat()
    except FileNotFoundError:
        return False
    if not os.path.samestat(before, current):
        raise RuntimeError("kill-switch state target identity changed before removal")
    return True


@_serialized_mutation
def remove_state(root: Path, *, force_recovery: bool = False) -> None:
    path = state_path(root)
    run, parent_before = _runtime_state_dir(root)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        if not force_recovery:
            raise RuntimeError("refusing symlink persistent kill-switch state; use local force-off recovery")
    elif not stat.S_ISREG(info.st_mode):
        raise RuntimeError("refusing non-regular persistent kill-switch state")
    if not _require_removal_identity(path, info, run, parent_before):
        return
    path.unlink()
    try:
        dir_fd = os.open(run, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass

@_serialized_mutation
def remove_table() -> None:
    if os.environ.get("HOMEVPN_KILLSWITCH_DRY_RUN") == "1":
        return
    if table_exists():
        run_nft(["delete", "table", "inet", TABLE])


def policy_value(profile: dict[str, Any]) -> str:
    policy = str(profile.get("kill_switch_policy") or "off").strip().lower()
    if policy not in {"off", "on-connect", "always"}:
        raise RuntimeError(f"unsupported kill switch policy: {policy}")
    return policy


@_serialized_mutation
def apply(*, retained_state: dict[str, Any] | None = None) -> int:
    root = root_dir()
    store = read_store(root)
    runtime_id = safe_profile_id()
    control_id = policy_profile_id(runtime_id)
    runtime_profile = required_profile(store, runtime_id, "runtime/entry")
    control_profile = required_profile(store, control_id, "policy/control")
    policy = native_tor_protection_policy(control_profile, runtime_profile, verify_launch=retained_state is None)
    if os.environ.get("HOMEVPN_TOR_PHYSICAL_BROKER") and policy == "off":
        raise RuntimeError("captured Tor protection changed before baseline installation")
    # Rollback of a bundled Linux wrapper can only observe Off. A guard
    # installed since the controller's preflight belongs to its own creator.
    restore_session = os.environ.get("HOMEVPN_SMART_RESTORE_OFF", "")
    if restore_session:
        if (not re.fullmatch(r"[a-f0-9]{32}", restore_session)
                or restore_session != os.environ.get("HOMEVPN_NODE_SESSION")
                or policy != "off" or read_state(root)):
            raise RuntimeError("SMART restore lost its original unprotected session")
        _standard_native_tables_absent()
        return 0
    if policy == "off":
        state = read_state(root)
        if state or table_exists():
            remove_table()
        if state:
            remove_state(root)
        print("kill switch off", file=sys.stderr)
        return 0
    if not sys.platform.startswith("linux"):
        raise RuntimeError(f"strict kill switch is not implemented for {sys.platform}; refusing protected connect")
    socket_broker = native_socket_broker_policy(control_profile, runtime_id, control_id, retained_state, runtime_profile)
    endpoint = "" if socket_broker else os.environ.get("HOMEVPN_ENDPOINT") or str(runtime_profile.get("endpoint") or "")
    retained = retained_native_policy(retained_state, endpoint) if retained_state is not None and not socket_broker else None
    if socket_broker:
        endpoint_ips, native_egress = [], None
    elif retained is None:
        endpoint_ips = captured_endpoint_ips(endpoint)
        native_egress = captured_native_egress(endpoint_ips)
    else:
        endpoint_ips, native_egress = retained
    lan_access = bool(control_profile.get("home_lan_access", False))
    socket_capture = ((os.environ["HOMEVPN_TOR_SESSION"], os.environ["HOMEVPN_TOR_SOURCE_SHA256"])
                      if socket_broker and retained_state is None else None)
    rules = render_rules(endpoint_ips, lan_access, replace=table_exists() if os.environ.get("HOMEVPN_KILLSWITCH_DRY_RUN") != "1" else False,
                         native_egress=native_egress, socket_broker=socket_broker, socket_capture=socket_capture)
    if os.environ.get("HOMEVPN_KILLSWITCH_DRY_RUN") != "1":
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False, prefix="router-vpn-killswitch-", suffix=".nft") as f:
            f.write(rules)
            temp_name = f.name
        try:
            run_nft(["-c", "-f", temp_name])
            run_nft(["-f", temp_name])
        finally:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass
    state = {
        "policy": policy,
        "profile_id": runtime_id,
        "policy_profile_id": control_id,
        "endpoint": endpoint,
        "endpoint_ips": [str(ip) for ip in endpoint_ips],
        "home_lan_access": lan_access,
        "platform": sys.platform,
        "enforced": os.environ.get("HOMEVPN_KILLSWITCH_DRY_RUN") != "1",
    }
    if native_egress is not None:
        state["native_egress"] = native_egress
    if socket_broker:
        state["native_socket_broker"] = True
    write_state(root, state)
    print(f"strict kill switch {policy} applied for physical entry {endpoint}", file=sys.stderr)
    return 0


def _remove_release_table(force: bool) -> None:
    if force and sys.platform.startswith('linux'):
        # An empty, corrupt or legacy state file cannot prove that an original
        # scoped creator is gone. Never remove an unknown scoped table or its
        # remaining recovery state. Dry-run is not native absence authority.
        _standard_native_tables_absent(allow_generic=True)
    remove_table()
    if force and sys.platform.startswith('linux'):
        # Verify the real result before any state unlink or success report,
        # including an ordinary generic-table query that failed as "missing".
        _standard_native_tables_absent()


@_serialized_mutation
def release(force: bool = False) -> int:
    root = root_dir()
    try:
        state = read_state(root)
    except RuntimeError:
        if not force:
            raise
        # force-off is the explicit local recovery path: remove the firewall
        # first, then unlink only the poisoned leaf itself without following it.
        _remove_release_table(force)
        remove_state(root, force_recovery=True)
        print("strict kill switch force-off recovery completed", file=sys.stderr)
        return 0
    if not state:
        if force:
            _remove_release_table(force)
        return 0
    if not force and state.get("policy") == "always":
        print("strict kill switch remains active (always policy)", file=sys.stderr)
        return 0
    _remove_release_table(force)
    remove_state(root, force_recovery=force)
    print("strict kill switch released", file=sys.stderr)
    return 0

def reassert_runtime(store, control, state):
    entry = control.get("multihop_entry_id") if control.get("multihop_enabled") else None
    runtime_id = validate_profile_id(state.get("profile_id") or entry or control["id"],
                                     "persistent kill-switch runtime profile id")
    runtime_profile = profile_from_store(store, runtime_id)
    if runtime_profile is None:
        raise RuntimeError(f"persistent always kill-switch runtime/entry profile {runtime_id!r} no longer exists; use force-off recovery locally")
    return runtime_id, runtime_profile


@_serialized_mutation
def reassert() -> int:
    root = root_dir()
    state = read_state(root)
    state_always = state.get("policy") == "always"
    try:
        store = read_store(root)
    except RuntimeError:
        if state_always:
            raise
        print("no AI-Board-VPN profile store; no persistent always policy to reassert", file=sys.stderr)
        return 0

    control_id = str(state.get("policy_profile_id") or store.get("selected_id") or "").strip()
    if not control_id:
        if state_always:
            raise RuntimeError("persistent always kill-switch state has no policy profile id")
        print("no selected AI-Board-VPN profile; no persistent always policy to reassert", file=sys.stderr)
        return 0
    control_id = validate_profile_id(control_id, "persistent kill-switch policy profile id")
    control_profile = profile_from_store(store, control_id)
    if control_profile is None:
        if state_always:
            raise RuntimeError(f"persistent always kill-switch policy profile {control_id!r} no longer exists; use force-off recovery locally")
        return 0
    current_policy = policy_value(control_profile)
    if current_policy == "always" or _tor_profile(control_profile):
        runtime_id, runtime_profile = reassert_runtime(store, control_profile, state)
        current_policy = native_tor_protection_policy(control_profile, runtime_profile)
    if current_policy != "always":
        remove_table()
        remove_state(root)
        print("persistent always state cleared because the current profile policy is no longer always", file=sys.stderr)
        return 0

    os.environ["HOMEVPN_PROFILE_ID"] = runtime_id
    os.environ["HOMEVPN_POLICY_PROFILE_ID"] = control_id
    os.environ["HOMEVPN_ENDPOINT"] = str(state.get("endpoint") if _standard_owner(state) is not None else runtime_profile.get("endpoint") or state.get("endpoint") or "")
    os.environ.pop("HOMEVPN_NATIVE_ENDPOINTS_JSON", None)
    os.environ.pop("HOMEVPN_NATIVE_EGRESS_JSON", None)
    os.environ.pop("HOMEVPN_TOR_PHYSICAL_BROKER", None)
    os.environ.pop("HOMEVPN_EXTERNAL_SESSION", None)
    return apply(retained_state=state)



def _standard_set_normalized(value):
    if isinstance(value, list):
        return [_standard_set_normalized(item) for item in value]
    if isinstance(value, dict):
        result = {key: _standard_set_normalized(item) for key, item in value.items()}
        if isinstance(result.get('set'), list):
            result['set'].sort(key=lambda item: json.dumps(item, sort_keys=True))
        return result
    return value


def _standard_status_active(state: dict[str, Any]) -> bool:
    marker = _standard_owner(state)
    if marker is None or marker['boot_id'] != _standard_boot_id():
        return False
    creation = marker['creation']
    namespace = os.stat('/proc/thread-self/ns/net')
    if (namespace.st_dev, namespace.st_ino) != (creation['namespace_device'], creation['namespace_inode']):
        return False
    result = run_nft(['-j', '-n', 'list', 'table', 'inet', creation['table']], check=False)
    if result.returncode != 0 or len(result.stdout) > 2 << 20:
        return False
    root = json.loads(result.stdout, object_pairs_hook=_unique_json_members)
    if type(root) is not dict or set(root) != {'nftables'} or type(root['nftables']) is not list:
        return False
    tables = chains = metadata = 0
    rules = set()
    for row in root['nftables']:
        if type(row) is not dict or len(row) != 1:
            return False
        kind, value = next(iter(row.items()))
        if type(value) is not dict:
            return False
        if kind == 'metainfo':
            metadata += 1
        elif kind == 'table':
            tables += 1
            if (set(value) - {'family', 'name', 'handle', 'flags'} or value.get('family') != 'inet'
                    or value.get('name') != creation['table'] or value.get('handle') != creation['table_handle']
                    or value.get('flags', []) != []):
                return False
        elif kind == 'chain':
            chains += 1
            expected = {'family': 'inet', 'table': creation['table'], 'name': 'output', 'handle': creation['chain_handle'],
                        'type': 'filter', 'hook': 'output', 'prio': -310, 'policy': 'drop',
                        'comment': 'routervpn-owned-baseline:' + creation['session'] + ':' + creation['config_sha256']}
            if value != expected:
                return False
        elif kind == 'rule':
            handle = str(value.get('handle'))
            if (set(value) - {'family', 'table', 'chain', 'handle', 'expr', 'comment'}
                    or value.get('family') != 'inet' or value.get('table') != creation['table'] or value.get('chain') != 'output'
                    or value.get('comment') not in (None, '') or handle in rules or handle not in creation['baseline']
                    or _standard_set_normalized(value.get('expr')) != _standard_set_normalized(creation['baseline'][handle])):
                return False
            rules.add(handle)
        else:
            return False
    after = os.stat('/proc/thread-self/ns/net')
    return (tables == chains == 1 and metadata <= 1 and rules == set(creation['baseline'])
            and (after.st_dev, after.st_ino) == (namespace.st_dev, namespace.st_ino))

def status() -> int:
    root = root_dir()
    state = read_state(root)
    if not state:
        print(json.dumps({"active": False, "policy": "off"}))
        return 1
    active = (_standard_status_active(state) if _standard_owner(state) is not None else
              bool(os.environ.get("HOMEVPN_KILLSWITCH_DRY_RUN") == "1" or (sys.platform.startswith("linux") and table_exists())))
    print(json.dumps({**state, "active": active, "enforced": active}, sort_keys=True))
    return 0 if active else 1


def main() -> int:
    action = sys.argv[1] if len(sys.argv) == 2 else ""
    try:
        if action == "apply":
            return apply()
        if action == "release":
            return release(False)
        if action == "force-off":
            return release(True)
        if action == "reassert":
            return reassert()
        if action == "status":
            return status()
        print("usage: kill-switch.py apply|release|force-off|reassert|status", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"kill switch error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Resolve/apply AI-Board-VPN MTU policy and enforce pre-connect leak policy.

Normal connection startup owns only runtime config plus a private measurement
cache. The Go controller is the sole writer of routers.json/profile policy.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
from typing import Any

from network_context import generated_profile_fingerprint, network_fingerprint
from profile_id import validate_profile_id
from private_profile_store import private_root, read_private_json, read_profile_store

MIN_MTU = 576
MAX_PROBE_MTU = 1500
AUTO_CACHE_HOURS = 24
MAX_CACHE_ENTRIES = 64
CACHE_VERSION = 1


def root_dir() -> Path:
    return private_root(os.environ.get("HOMEVPN_ROOT", "/opt/router-vpn-client"))


def profile_id() -> str:
    try:
        return validate_profile_id(os.environ.get("HOMEVPN_PROFILE_ID", "router"), default="")
    except ValueError as exc:
        raise SystemExit("invalid HOMEVPN_PROFILE_ID") from exc


def load_store(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    store = read_profile_store(root)
    selected = profile_id()
    profile = next(
        (p for p in store.get("profiles", []) if isinstance(p, dict) and p.get("id") == selected),
        None,
    )
    if profile is None:
        raise RuntimeError(f"selected AI-Board-VPN profile {selected!r} is missing")
    return store, profile


def catalog_default(root: Path, mode: str, fallback: int) -> int:
    try:
        catalog = read_private_json(root / "modes.json")
    except RuntimeError:
        catalog = []
    if isinstance(catalog, list):
        for item in catalog:
            if isinstance(item, dict) and item.get("id") == mode:
                value = int(item.get("mtu", 0))
                if MIN_MTU <= value <= 9000:
                    return value
    return fallback if MIN_MTU <= fallback <= 9000 else 1380


def resolve_target(endpoint: str) -> tuple[str, int] | None:
    endpoint = endpoint.strip().strip("[]")
    if not endpoint:
        return None
    try:
        ip = ipaddress.ip_address(endpoint)
        return str(ip), ip.version
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(endpoint, None, type=socket.SOCK_DGRAM)
    except OSError:
        return None
    for family, *_rest, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0], 4
    for family, *_rest, sockaddr in infos:
        if family == socket.AF_INET6:
            return sockaddr[0], 6
    return None


def ping_ok(host: str, version: int, outer_mtu: int) -> bool:
    override = os.environ.get("HOMEVPN_MTU_PROBE_RESULT")
    if override:
        try:
            return outer_mtu <= int(override)
        except ValueError:
            return False
    header = 28 if version == 4 else 48
    payload = max(0, outer_mtu - header)
    if sys.platform.startswith("linux"):
        cmd = ["ping", "-n", "-c", "1", "-W", "1", "-M", "do", "-s", str(payload)]
        if version == 6:
            cmd.insert(1, "-6")
        cmd.append(host)
    elif sys.platform == "darwin":
        cmd = (
            ["ping6", "-n", "-c", "1", "-W", "1000", "-s", str(payload), host]
            if version == 6
            else ["ping", "-n", "-c", "1", "-W", "1000", "-D", "-s", str(payload), host]
        )
    else:
        return False
    try:
        return subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.5,
            check=False,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def probe_underlay(endpoint: str) -> tuple[int | None, str]:
    target = resolve_target(endpoint)
    if target is None:
        return None, "endpoint-resolution-failed"
    host, version = target
    if not ping_ok(host, version, 1200):
        return None, "probe-unavailable"
    lo, hi, best = 1200, MAX_PROBE_MTU, 1200
    while lo <= hi:
        mid = (lo + hi) // 2
        if ping_ok(host, version, mid):
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return best, "proven"


def choose_effective(
    profile: dict[str, Any] | None,
    default_mtu: int,
    endpoint: str,
) -> tuple[int, str, int | None]:
    device = captured_device_mtu()
    if device:
        return device, "device-fixed", None
    if os.environ.get("HOMEVPN_JUMBO", "false").lower() == "true":
        return 9000, "jumbo", None
    policy = str((profile or {}).get("mtu_policy") or "default").strip().lower()
    if policy == "manual":
        try:
            manual = int((profile or {}).get("manual_mtu") or 0)
        except (TypeError, ValueError):
            manual = 0
        if not MIN_MTU <= manual <= 9000:
            raise SystemExit(f"manual MTU {manual} is outside {MIN_MTU}..9000")
        return manual, "manual", None
    if policy != "auto":
        return default_mtu, "default", None
    outer, _status = probe_underlay(endpoint)
    if outer is None:
        return default_mtu, "auto-fallback", None
    # Automatic PMTU must never increase above the runtime/catalog default.
    safety = max(60, MAX_PROBE_MTU - default_mtu)
    effective = max(MIN_MTU, min(default_mtu, outer - safety))
    return effective, "auto-proven", outer


def captured_device_mtu() -> int:
    """Use the controller's immutable launch choice, never a fresh profile edit."""
    raw = os.environ.get("HOMEVPN_DEVICE_MTU", "")
    revision = os.environ.get("HOMEVPN_DEVICE_MTU_REVISION", "")
    if not raw:
        if revision:
            raise RuntimeError("device MTU revision has no captured value")
        return 0
    if not re.fullmatch(r"0|[1-9][0-9]{3}", raw):
        raise RuntimeError("captured device MTU is invalid")
    value = int(raw)
    if value == 0:
        if revision and not re.fullmatch(r"[0-9a-f]{32}", revision):
            raise RuntimeError("captured device MTU revision is invalid")
        return 0
    if not 1280 <= value <= 9000 or not re.fullmatch(r"[0-9a-f]{32}", revision):
        raise RuntimeError("captured fixed MTU requires its exact device revision")
    if os.environ.get("HOMEVPN_SOCKS", "false").lower() == "true":
        raise RuntimeError("device fixed MTU requires the client tunnel interface")
    if os.environ.get("HOMEVPN_JUMBO", "false").lower() == "true" and value != 9000:
        raise RuntimeError("device fixed MTU conflicts with the selected Jumbo policy")
    return value


def _fallback_generated_fingerprint(root: Path, mode: str) -> str:
    raw = f"unavailable|{profile_id()}|{mode}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:24]


def path_context(root: Path, endpoint: str, mode: str) -> tuple[str, str, str]:
    """Return cache key plus privacy-safe network/profile fingerprints."""
    base = os.environ.get("HOMEVPN_BASE", "").strip().lower()
    logical = os.environ.get("HOMEVPN_LOGICAL_MODE", "").strip().lower()
    family = os.environ.get("HOMEVPN_IP_FAMILY", "").strip().lower()
    if not family:
        target = resolve_target(endpoint)
        family = str(target[1]) if target else "unknown"
    network = network_fingerprint(endpoint)
    try:
        generated = generated_profile_fingerprint(root, profile_id(), mode)
    except RuntimeError:
        generated = _fallback_generated_fingerprint(root, mode)
    raw = "|".join(
        [
            endpoint.strip().lower(),
            mode.strip().lower(),
            logical,
            base,
            family,
            profile_id().lower(),
            network,
            generated,
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24], network, generated


def path_context_key(endpoint: str, mode: str) -> str:
    """Compatibility helper used by existing tests/callers."""
    return path_context(root_dir(), endpoint, mode)[0]


def _cache_path(root: Path) -> Path:
    return root / "state" / "mtu-auto-cache.json"


def _valid_cached_entry(entry: Any, key: str) -> tuple[int, str, int | None] | None:
    if not isinstance(entry, dict) or str(entry.get("path_key") or "") != key:
        return None
    try:
        mtu = int(entry.get("effective_mtu") or 0)
        outer = int(entry.get("effective_underlay_pmtu") or 0)
    except (TypeError, ValueError):
        return None
    if not MIN_MTU <= mtu <= 9000:
        return None
    raw = str(entry.get("tested_at") or "")
    try:
        tested = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        now = datetime.datetime.now(datetime.timezone.utc)
        if tested.tzinfo is None:
            tested = tested.replace(tzinfo=datetime.timezone.utc)
        if now - tested > datetime.timedelta(hours=AUTO_CACHE_HOURS) or tested - now > datetime.timedelta(minutes=5):
            return None
    except (ValueError, TypeError):
        return None
    return mtu, "auto-cache", outer or None


def _profile_cached_auto(profile: dict[str, Any] | None, key: str) -> tuple[int, str, int | None] | None:
    if not isinstance(profile, dict) or str(profile.get("mtu_policy") or "").lower() != "auto":
        return None
    entry = {
        "path_key": profile.get("effective_mtu_path_key"),
        "effective_mtu": profile.get("effective_mtu"),
        "effective_underlay_pmtu": profile.get("effective_underlay_pmtu"),
        "tested_at": profile.get("effective_mtu_tested_at"),
    }
    return _valid_cached_entry(entry, key)


def _load_measurement_cache(root: Path) -> dict[str, Any]:
    path = _cache_path(root)
    try:
        parent = path.parent.lstat()
        if stat.S_ISLNK(parent.st_mode) or not stat.S_ISDIR(parent.st_mode):
            return {}
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 256 * 1024:
            return {}
        if os.name != "nt" and info.st_mode & 0o077:
            return {}
        with path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            current = path.lstat()
            if (
                stat.S_ISLNK(current.st_mode)
                or not stat.S_ISREG(current.st_mode)
                or not os.path.samestat(opened, current)
            ):
                return {}
            raw = handle.read(256 * 1024 + 1)
        if len(raw) > 256 * 1024:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("version") != CACHE_VERSION or not isinstance(data.get("entries"), dict):
            return {}
        return data
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
        return {}


def cached_auto(
    profile: dict[str, Any] | None,
    key: str,
    root: Path | None = None,
) -> tuple[int, str, int | None] | None:
    profile_value = _profile_cached_auto(profile, key)
    if profile_value is not None:
        return profile_value
    if root is None:
        return None
    cache = _load_measurement_cache(root)
    return _valid_cached_entry((cache.get("entries") or {}).get(key), key)


def patch_json(value: Any, mtu: int) -> bool:
    changed = False
    if isinstance(value, dict):
        if value.get("type") == "tun" and value.get("mtu") != mtu:
            value["mtu"] = mtu
            changed = True
        for child in value.values():
            changed = patch_json(child, mtu) or changed
    elif isinstance(value, list):
        for child in value:
            changed = patch_json(child, mtu) or changed
    return changed


RUNTIME_PATCH_MAX_BYTES = 2 << 20


def _patched_conf_text(text: str, mtu: int) -> str:
    if "[Interface]" not in text:
        return text
    return (
        re.sub(r"(?mi)^MTU\s*=.*$", f"MTU = {mtu}", text)
        if re.search(r"(?mi)^MTU\s*=", text)
        else text.replace("[Interface]\n", f"[Interface]\nMTU = {mtu}\n", 1)
    )


def _runtime_regular_bytes(conf: Path, path: Path) -> tuple[bytes, os.stat_result]:
    root = conf.resolve()
    try:
        rel = path.relative_to(root)
    except ValueError as exc:
        raise RuntimeError(f"refusing MTU runtime path outside profile tree: {path}") from exc
    cursor = root
    for part in rel.parts[:-1]:
        cursor = cursor / part
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"refusing non-directory/symlink MTU runtime parent: {cursor}")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"refusing non-regular/symlink MTU runtime profile: {path}")
    if info.st_size < 0 or info.st_size > RUNTIME_PATCH_MAX_BYTES:
        raise RuntimeError(f"MTU runtime profile is oversized: {path}")
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or not os.path.samestat(opened, current)
        ):
            raise RuntimeError(f"MTU runtime profile changed during open: {path}")
        body = handle.read(RUNTIME_PATCH_MAX_BYTES + 1)
    if len(body) > RUNTIME_PATCH_MAX_BYTES:
        raise RuntimeError(f"MTU runtime profile is oversized: {path}")
    return body, opened


def _replace_runtime_regular(conf: Path, path: Path, expected: bytes, replacement: bytes) -> None:
    current_body, opened = _runtime_regular_bytes(conf, path)
    if current_body != expected:
        raise RuntimeError(f"MTU runtime profile changed before adoption: {path}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.mtu-", dir=str(path.parent))
    committed = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(replacement)
            handle.flush()
            os.fsync(handle.fileno())
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or not os.path.samestat(opened, current)
        ):
            raise RuntimeError(f"MTU runtime profile changed before replace: {path}")
        os.replace(tmp_name, path)
        committed = True
        try:
            dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    finally:
        if not committed:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def apply_tree(conf: Path, mtu: int) -> int:
    patches: list[tuple[Path, bytes, bytes]] = []
    for path in conf.rglob("*"):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise RuntimeError(f"refusing symlink MTU runtime profile path: {path}")
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError(f"refusing non-regular MTU runtime profile path: {path}")
        suffix = path.suffix.lower()
        if suffix not in {".json", ".conf"}:
            continue
        before, _ = _runtime_regular_bytes(conf, path)
        try:
            text = before.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuntimeError(f"MTU runtime profile is not UTF-8: {path}") from exc
        if suffix == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"invalid JSON in MTU runtime profile: {path}") from exc
            if not patch_json(data, mtu):
                continue
            after = (json.dumps(data, indent=2) + "\n").encode("utf-8")
        else:
            updated = _patched_conf_text(text, mtu)
            if updated == text:
                continue
            after = updated.encode("utf-8")
        patches.append((path, before, after))

    adopted: list[tuple[Path, bytes, bytes]] = []
    try:
        for path, before, after in patches:
            _replace_runtime_regular(conf, path, before, after)
            adopted.append((path, before, after))
    except Exception as exc:
        rollback_errors: list[str] = []
        for path, before, after in reversed(adopted):
            try:
                _replace_runtime_regular(conf, path, after, before)
            except Exception as rollback_exc:
                rollback_errors.append(f"{path}: {rollback_exc}")
        if rollback_errors:
            raise RuntimeError(
                f"MTU runtime profile adoption failed and rollback was incomplete: {exc}; "
                + "; ".join(rollback_errors)
            ) from exc
        raise RuntimeError(f"MTU runtime profile adoption failed; prior runtime profile restored: {exc}") from exc
    return len(patches)


def _ensure_cache_parent(path: Path) -> None:
    parent = path.parent
    try:
        info = parent.lstat()
    except FileNotFoundError:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = parent.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"refusing non-directory/symlink MTU cache parent: {parent}")


def _atomic_write_cache(path: Path, data: dict[str, Any]) -> None:
    _ensure_cache_parent(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise RuntimeError(f"refusing non-regular/symlink MTU cache: {path}")
    body = (json.dumps(data, indent=2) + "\n").encode("utf-8")
    if len(body) > 256 * 1024:
        raise RuntimeError("MTU cache exceeds safety limit")
    fd, tmp_name = tempfile.mkstemp(prefix=".mtu-auto-cache-", dir=str(path.parent))
    committed = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        _ensure_cache_parent(path)
        os.replace(tmp_name, path)
        committed = True
        try:
            dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    finally:
        if not committed:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def persist_effective(
    root: Path,
    store: dict[str, Any],
    profile: dict[str, Any] | None,
    mtu: int,
    source: str,
    path_key: str,
    outer: int | None,
    network: str = "",
    generated: str = "",
) -> None:
    """Persist measurement-only auto-MTU memory, never routers.json.

    `store`/`profile` stay in the signature for compatibility with older tests and
    callers, but the Go controller exclusively owns profile persistence.
    """
    del store, profile
    if source not in {"auto-proven", "auto-fallback", "auto-cache"}:
        return
    path = _cache_path(root)
    cache = _load_measurement_cache(root)
    entries = cache.get("entries") if isinstance(cache.get("entries"), dict) else {}
    now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    entries[path_key] = {
        "path_key": path_key,
        "effective_mtu": mtu,
        "effective_underlay_pmtu": int(outer or 0),
        "tested_at": now,
        "network_fingerprint": network,
        "profile_fingerprint": generated,
    }
    if len(entries) > MAX_CACHE_ENTRIES:
        ordered = sorted(
            entries.items(),
            key=lambda item: str(item[1].get("tested_at") or "") if isinstance(item[1], dict) else "",
            reverse=True,
        )[:MAX_CACHE_ENTRIES]
        entries = dict(ordered)
    _atomic_write_cache(path, {"version": CACHE_VERSION, "entries": entries})


def enforce_kill_switch() -> None:
    helper = Path(__file__).with_name("kill-switch.py")
    proc = subprocess.run(
        [sys.executable, str(helper), "apply"],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.stderr:
        print(proc.stderr.strip(), file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError("strict kill switch could not be enforced; refusing to start the VPN runtime")


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] != "apply":
        print("usage: mtu-policy.py apply <runtime-profile-dir>", file=sys.stderr)
        return 2
    conf = Path(sys.argv[2]).resolve()
    if not conf.is_dir():
        print(f"runtime profile directory does not exist: {conf}", file=sys.stderr)
        return 2
    root = root_dir()
    try:
        conf.relative_to((root / "run").resolve())
    except ValueError:
        print("refusing to patch MTU outside HOMEVPN_ROOT/run", file=sys.stderr)
        return 2
    try:
        enforce_kill_switch()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    store, profile = load_store(root)
    mode = os.environ.get("HOMEVPN_MODE", "").strip()
    endpoint = os.environ.get("HOMEVPN_ENDPOINT", "")
    key, network, generated = path_context(root, endpoint, mode)
    try:
        fallback = int(os.environ.get("HOMEVPN_MTU", "1380"))
    except ValueError:
        fallback = 1380
    default_mtu = catalog_default(root, mode, fallback)
    device = captured_device_mtu()
    reuse = cached_auto(profile, key, root) if not device and os.environ.get("HOMEVPN_JUMBO", "false").lower() != "true" else None
    if reuse is not None:
        effective, source, outer = reuse
    else:
        effective, source, outer = choose_effective(profile, default_mtu, endpoint)
    try:
        changed = apply_tree(conf, effective)
    except (OSError, RuntimeError) as exc:
        print(f"MTU runtime profile patch failed closed: {exc}", file=sys.stderr)
        return 1
    if not device:
        try:
            persist_effective(root, store, profile, effective, source, key, outer, network, generated)
        except (OSError, RuntimeError) as exc:
            # Cache persistence is measurement-only and must never break an otherwise
            # valid/leak-safe connection. Refuse unsafe writes and simply remeasure.
            print(f"warning: MTU measurement cache was not persisted: {exc}", file=sys.stderr)
    details = f"MTU {effective} ({source}"
    if outer is not None:
        details += f", underlay PMTU {outer}"
    details += f", path {key}, network {network}, profile {generated}, patched {changed} config file(s))"
    print(details, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

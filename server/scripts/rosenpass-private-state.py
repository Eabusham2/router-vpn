#!/usr/bin/env python3
"""Verify/preserve Rosenpass identity without pathname-following races."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile

MAX_PRIVATE_BYTES = 4 << 20
PRIVATE_MODE = 0o600


def server_listeners(port: int) -> list[str]:
    if not 1 <= port <= 65535:
        raise RuntimeError("invalid Rosenpass port")
    # Explicit IPv4 + IPv6 wildcards collide on Linux's dual-stack default.
    # Query an unbound socket so fixed-port listeners match this host's policy.
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            v6_only = probe.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY)
    except OSError:
        return [f"0.0.0.0:{port}"]
    return ([f"0.0.0.0:{port}"] if v6_only else []) + [f"[::]:{port}"]


def _validate_existing_ancestors(parent: Path, label: str) -> None:
    for current in (parent, *parent.parents):
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"refusing non-directory/symlink {label} path component: {current}")


def ensure_parent(path: Path, label: str) -> None:
    _validate_existing_ancestors(path.parent, label)
    info = path.parent.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"refusing non-directory/symlink {label} parent: {path.parent}")
    _validate_existing_ancestors(path.parent, label)


def read_private(path: Path, label: str) -> bytes:
    ensure_parent(path, label)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"refusing non-regular/symlink {label}: {path}")
    if info.st_mode & 0o777 != PRIVATE_MODE:
        raise RuntimeError(f"{label} must be mode 0600: {path}")
    if info.st_size <= 0 or info.st_size > MAX_PRIVATE_BYTES:
        raise RuntimeError(f"{label} is empty or oversized: {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
            raise RuntimeError(f"{label} changed during open: {path}")
        out = bytearray()
        while True:
            chunk = os.read(fd, min(64 * 1024, MAX_PRIVATE_BYTES + 1 - len(out)))
            if not chunk:
                break
            out.extend(chunk)
            if len(out) > MAX_PRIVATE_BYTES:
                raise RuntimeError(f"{label} is oversized: {path}")
        ensure_parent(path, label)
        current = path.lstat()
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
            raise RuntimeError(f"{label} changed during read: {path}")
        return bytes(out)
    finally:
        os.close(fd)


def read_text(path: Path, label: str) -> str:
    try:
        return read_private(path, label).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"{label} is not UTF-8: {path}") from exc


def paths(base: Path) -> dict[str, Path]:
    server = base / "config" / "rosenpass"
    wg = base / "client-bundle" / "generated" / "wg-pq"
    awg = base / "client-bundle" / "generated" / "awg2-pq"
    return {
        "server_public": server / "server-public",
        "server_secret": server / "server-secret",
        "wg_server_peer": server / "wg-client-public",
        "awg_server_peer": server / "awg-client-public",
        "server_toml": server / "server.toml",
        "server_env": server / "server.env",
        "wg_secret": wg / "rosenpass-client-secret",
        "wg_public": wg / "rosenpass-client-public",
        "wg_server_public": wg / "rosenpass-server-public",
        "wg_toml": wg / "rosenpass.toml",
        "wg_env": wg / "rosenpass.env",
        "awg_secret": awg / "rosenpass-client-secret",
        "awg_public": awg / "rosenpass-client-public",
        "awg_server_public": awg / "rosenpass-server-public",
        "awg_toml": awg / "rosenpass.toml",
        "awg_env": awg / "rosenpass.env",
    }


def family_presence(items: dict[str, Path]) -> tuple[bool, bool]:
    present = []
    for path in items.values():
        _validate_existing_ancestors(path.parent, "Rosenpass identity")
        try:
            path.lstat()
            present.append(True)
        except FileNotFoundError:
            present.append(False)
    return any(present), all(present)


def verify_existing(base: Path) -> dict[str, bytes] | None:
    items = paths(base)
    any_present, all_present = family_presence(items)
    if not any_present:
        return None
    if not all_present:
        missing = [str(path) for path in items.values() if not path.exists()]
        raise RuntimeError("existing Rosenpass identity is partial/unsafe; refusing silent key rotation: " + ", ".join(missing))
    values = {name: read_private(path, f"Rosenpass {name}") for name, path in items.items()}
    if values["server_public"] != values["wg_server_public"]:
        raise RuntimeError("WG-PQ Rosenpass server public key disagrees with preserved server identity")
    if values["server_public"] != values["awg_server_public"]:
        raise RuntimeError("AWG-PQ Rosenpass server public key disagrees with preserved server identity")
    if values["wg_server_peer"] != values["wg_public"]:
        raise RuntimeError("WG-PQ Rosenpass client public key disagrees with preserved server peer identity")
    if values["awg_server_peer"] != values["awg_public"]:
        raise RuntimeError("AWG-PQ Rosenpass client public key disagrees with preserved server peer identity")
    return values


def refresh_existing(base: Path, endpoint: str, port: int) -> None:
    values = verify_existing(base)
    if values is None:
        raise RuntimeError("Rosenpass identity is absent")
    if not 1 <= port <= 65535:
        raise RuntimeError("invalid Rosenpass port")
    if not endpoint or any(ch in endpoint for ch in "\r\n\x00\"'"):
        raise RuntimeError("invalid Rosenpass endpoint")
    packet_changes = refreshed_pq_packet_sources(base)
    items = paths(base)
    wg_env = values["wg_env"].decode("utf-8", errors="strict")
    awg_env = values["awg_env"].decode("utf-8", errors="strict")
    wg_toml = values["wg_toml"].decode("utf-8", errors="strict")
    awg_toml = values["awg_toml"].decode("utf-8", errors="strict")
    server_toml = values["server_toml"].decode("utf-8", errors="strict")
    server_env = values["server_env"].decode("utf-8", errors="strict")
    listen_lines = re.findall(r"(?m)^listen\s*=\s*(.+)$", server_toml)
    if len(listen_lines) != 1:
        raise RuntimeError("preserved Rosenpass server has ambiguous/missing owned listen field")
    old_listeners = json.loads(listen_lines[0])
    if (not isinstance(old_listeners, list) or not old_listeners
            or any(not isinstance(item, str) or not re.fullmatch(r"(?:0\.0\.0\.0|\[::\]):[1-9][0-9]{0,4}", item)
                   for item in old_listeners)):
        raise RuntimeError("preserved Rosenpass server has unsupported custom listen addresses")
    server_toml = re.sub(r"(?m)^listen\s*=.*$", "listen = " + json.dumps(server_listeners(port)), server_toml)
    server_env, server_count = re.subn(r"(?m)^ROSENPASS_PORT=.*$", f"ROSENPASS_PORT={port}", server_env)
    wg_env, wg_count = re.subn(r"(?m)^ROSENPASS_INTERFACE=.*$", "ROSENPASS_INTERFACE=wg", wg_env)
    awg_env, awg_count = re.subn(r"(?m)^ROSENPASS_INTERFACE=.*$", "ROSENPASS_INTERFACE=awg", awg_env)
    replacement = f'endpoint = "{endpoint}:{port}"'
    wg_toml, wg_toml_count = re.subn(r"(?m)^endpoint\s*=.*$", replacement, wg_toml)
    awg_toml, awg_toml_count = re.subn(r"(?m)^endpoint\s*=.*$", replacement, awg_toml)
    if (wg_count, awg_count, wg_toml_count, awg_toml_count, server_count) != (1, 1, 1, 1, 1):
        raise RuntimeError("preserved Rosenpass metadata has ambiguous/missing owned fields")

    helper = Path(__file__).with_name("atomic-private-batch.py")
    server_dir = base / "config" / "rosenpass"
    ensure_parent(items["server_public"], "Rosenpass server state")
    tmp_dir = Path(tempfile.mkdtemp(prefix=".repair.", dir=server_dir))
    try:
        staged = {
            "wg.env": wg_env.encode(),
            "awg.env": awg_env.encode(),
            "wg.toml": wg_toml.encode(),
            "awg.toml": awg_toml.encode(),
            "server.toml": server_toml.encode(),
            "server.env": server_env.encode(),
        }
        for index, (_, body) in enumerate(packet_changes):
            staged[f"packet-{index}.conf"] = body
        for name, body in staged.items():
            path = tmp_dir / name
            path.write_bytes(body)
            os.chmod(path, PRIVATE_MODE)
        subprocess.run(
            [
                sys.executable,
                str(helper),
                f"{items['wg_env']}={tmp_dir / 'wg.env'}",
                f"{items['awg_env']}={tmp_dir / 'awg.env'}",
                f"{items['wg_toml']}={tmp_dir / 'wg.toml'}",
                f"{items['awg_toml']}={tmp_dir / 'awg.toml'}",
                f"{items['server_toml']}={tmp_dir / 'server.toml'}",
                f"{items['server_env']}={tmp_dir / 'server.env'}",
                *[f"{path}={tmp_dir / ('packet-' + str(index) + '.conf')}" for index, (path, _) in enumerate(packet_changes)],
            ],
            check=True,
        )
    finally:
        for child in tmp_dir.iterdir():
            child.unlink(missing_ok=True)
        tmp_dir.rmdir()


def parse_config_value(text: str, section: str, key: str) -> str:
    current = ""
    found: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            continue
        if current == section and "=" in line:
            k, value = line.split("=", 1)
            if k.strip() == key:
                found.append(value.strip())
    if len(found) != 1 or not found[0] or any(ch in found[0] for ch in "\r\n\x00"):
        raise RuntimeError(f"expected exactly one {section}.{key}")
    return found[0]


def packet_public_key(private: str) -> str:
    try:
        result = subprocess.run(["wg", "pubkey"], input=(private + "\n").encode(),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("cannot validate preserved packet key ownership") from exc
    public = result.stdout.strip().decode("ascii", errors="strict")
    if result.returncode or len(base64.b64decode(public, validate=True)) != 32:
        raise RuntimeError("invalid preserved packet key ownership")
    return public


def packet_reference_sources(base: Path) -> dict[str, dict[str, str]]:
    result = {}
    for family, directory, mode, filename in (("wg", "wireguard", "wg", "wg.conf"),
                                              ("awg", "awg2", "awg2-strong", "awg.conf")):
        server = read_text(base / "config" / directory / ("wg0.conf" if family == "wg" else "awg0.conf"), "packet server identity")
        full = read_text(base / "client-bundle/generated" / mode / filename, "ordinary packet client")
        split = read_text(base / "client-bundle/generated" / mode / filename.replace(".conf", "-socks.conf"), "ordinary split packet client")
        private = parse_config_value(full, "Interface", "PrivateKey")
        public = parse_config_value(full, "Peer", "PublicKey")
        psk = parse_config_value(full, "Peer", "PresharedKey")
        if (public != packet_public_key(parse_config_value(server, "Interface", "PrivateKey"))
                or packet_public_key(private) != parse_config_value(server, "Peer", "PublicKey")
                or psk != parse_config_value(server, "Peer", "PresharedKey")):
            raise RuntimeError(f"ordinary {family} client disagrees with preserved packet server identity")
        for section, field in (("Interface", "PrivateKey"), ("Interface", "Address"), ("Peer", "PublicKey"),
                               ("Peer", "PresharedKey"), ("Peer", "Endpoint")):
            if parse_config_value(full, section, field) != parse_config_value(split, section, field):
                raise RuntimeError(f"ordinary {family} full/split identity disagrees")
        if parse_config_value(full, "Peer", "Endpoint").rsplit(":", 1)[-1] != parse_config_value(server, "Interface", "ListenPort"):
            raise RuntimeError(f"ordinary {family} client disagrees with preserved listener")
        client_addresses = [str(ipaddress.ip_interface(value.strip()).ip) for value in parse_config_value(full, "Interface", "Address").split(",")]
        server_addresses = [str(ipaddress.ip_interface(value.strip()).ip) for value in parse_config_value(server, "Peer", "AllowedIPs").split(",")]
        if client_addresses != server_addresses:
            raise RuntimeError(f"ordinary {family} client disagrees with preserved peer addresses")
        result[family] = {"full": full, "split": split, "private": private, "public": public, "psk": psk}
    return result


def replace_packet_field(text: str, section: str, field: str, value: str) -> str:
    parse_config_value(text, section, field)  # Require exactly one existing field.
    current, output = "", []
    for raw in text.splitlines(keepends=True):
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
        if current == section and "=" in line and line.split("=", 1)[0].strip() == field:
            ending = "\r\n" if raw.endswith("\r\n") else "\n" if raw.endswith("\n") else ""
            raw = raw.split("=", 1)[0] + "= " + value + ending
        output.append(raw)
    return "".join(output)


def refreshed_pq_packet_sources(base: Path) -> list[tuple[Path, bytes]]:
    # These owned PQ clients use the existing ordinary packet identity. Repair
    # only stale identity fields; keep their PQ MTU, AWG tuning and RP keys.
    references = packet_reference_sources(base)
    changes = []
    for family, mode, filename in (("wg", "wg-pq", "wg.conf"), ("awg", "awg2-pq", "awg.conf")):
        reference = references[family]
        for split in (False, True):
            name = filename.replace(".conf", "-socks.conf") if split else filename
            path = base / "client-bundle/generated" / mode / name
            original = read_text(path, "PQ packet client")
            ordinary = reference["split" if split else "full"]
            for section, field in (("Interface", "Address"), ("Peer", "Endpoint"), ("Peer", "AllowedIPs")):
                if parse_config_value(original, section, field) != parse_config_value(ordinary, section, field):
                    raise RuntimeError(f"preserved {mode} packet route disagrees with its ordinary source")
            updated = original
            for section, field, value in (("Interface", "PrivateKey", reference["private"]),
                                          ("Peer", "PublicKey", reference["public"]),
                                          ("Peer", "PresharedKey", reference["psk"])):
                updated = replace_packet_field(updated, section, field, value)
            if updated != original:
                changes.append((path, updated.encode()))
    return changes


def validate_enrollment_packet_sources(base: Path, profiles: dict) -> dict[str, dict[str, str]]:
    # Validate before minting a device: an unmatched old private key must never
    # survive a best-effort string replacement into a new enrollment.
    references = packet_reference_sources(base)
    for mode, files in profiles.items():
        for filename, payload in files.items():
            if filename not in ("wg.conf", "wg-socks.conf", "awg.conf", "awg-socks.conf"):
                continue
            family = "awg" if filename.startswith("awg") else "wg"
            reference = references[family]
            text = base64.b64decode(payload, validate=True).decode("utf-8", errors="strict")
            for section, field, value in (("Interface", "PrivateKey", reference["private"]),
                                          ("Peer", "PublicKey", reference["public"]),
                                          ("Peer", "PresharedKey", reference["psk"]),
                                          ("Interface", "Address", parse_config_value(reference["full"], "Interface", "Address"))):
                if parse_config_value(text, section, field) != value:
                    raise RuntimeError(f"canonical {mode} packet {field} disagrees with current {family} source; refresh preserved PQ sources before enrollment")
            if "rosenpass.env" in files:
                env = base64.b64decode(files["rosenpass.env"], validate=True).decode("utf-8", errors="strict")
                values = dict(line.split("=", 1) for line in env.splitlines() if "=" in line)
                if (values.get("ROSENPASS_TOOL") != family or values.get("ROSENPASS_INTERFACE") != family
                        or values.get("ROSENPASS_WG_PEER") != reference["public"] or values.get("ROSENPASS_KEY_OUT") != "rosenpass.psk"):
                    raise RuntimeError(f"canonical {mode} Rosenpass metadata disagrees with current packet peer")
    return references


def base_key_assignments(base: Path) -> dict[str, str]:
    wg = read_text(base / "config" / "wireguard" / "wg0.conf", "WireGuard server config")
    awg = read_text(base / "config" / "awg2" / "awg0.conf", "AmneziaWG server config")
    return {
        "WG_SERVER_PRIV": parse_config_value(wg, "Interface", "PrivateKey"),
        "WG_CLIENT_PUB": parse_config_value(wg, "Peer", "PublicKey"),
        "AWG_SERVER_PRIV": parse_config_value(awg, "Interface", "PrivateKey"),
        "AWG_CLIENT_PUB": parse_config_value(awg, "Peer", "PublicKey"),
    }


def emit_assignments(values: dict[str, str]) -> None:
    for key, value in values.items():
        print(f"{key}={shlex.quote(value)}")


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: rosenpass-private-state.py probe|refresh|base-keys BASE [ENDPOINT PORT] | listeners PORT", file=sys.stderr)
        return 2
    action = argv[1]
    base = Path(argv[2])
    try:
        if action == "listeners" and len(argv) == 3:
            print(json.dumps(server_listeners(int(argv[2]))))
        elif action == "probe":
            print("present" if verify_existing(base) is not None else "absent")
        elif action == "refresh" and len(argv) == 5:
            refresh_existing(base, argv[3], int(argv[4]))
        elif action == "base-keys" and len(argv) == 3:
            emit_assignments(base_key_assignments(base))
        else:
            return 2
    except (OSError, RuntimeError, subprocess.CalledProcessError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

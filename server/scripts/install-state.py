#!/usr/bin/env python3
"""Classify AI-Board-VPN host install state without following redirected private files."""
from __future__ import annotations

from pathlib import Path
import base64
import json
import os
import re
import runpy
import stat
import sys

HERE = Path(__file__).resolve().parent
reader = runpy.run_path(str(HERE / "verified-regular-read.py"))
read_verified_regular = reader["read_verified_regular"]


def lexical_exists(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def harden_legacy_bundle(base: Path) -> None:
    """Tighten only known legacy catalogs/generated data, without replacing bytes."""
    bundle = Path(base) / "client-bundle"
    if not lexical_exists(bundle):
        return
    owner = os.geteuid()

    def directory(path: Path) -> None:
        reader["parent_chain_snapshot"](path / ".legacy-bundle-check")
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise RuntimeError("unsafe legacy bundle directory")

    directory(bundle)
    paths = [bundle / name for name in ("modes.json", "logical-modes.json", "LICENSE")
             if lexical_exists(bundle / name)]
    generated = bundle / "generated"
    if lexical_exists(generated):
        directory(generated)
        for mode in generated.iterdir():
            info = mode.lstat()
            if stat.S_ISREG(info.st_mode):
                continue  # Root-level generated manifests are not mode directories.
            directory(mode)
            for path in mode.iterdir():
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise RuntimeError("legacy generated mode contains a redirected or nested entry")
                if not info.st_mode & 0o111:
                    paths.append(path)
    for path in paths:
        parents = reader["parent_chain_snapshot"](path)
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) not in (0o600, 0o644)):
            raise RuntimeError("unsafe legacy bundle data file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            opened, current = os.fstat(fd), path.lstat()
            reader["verify_parent_chain"](parents)
            if (not os.path.samestat(before, opened) or not os.path.samestat(opened, current)
                    or opened.st_uid != owner or opened.st_nlink != 1 or opened.st_mode != before.st_mode):
                raise RuntimeError("legacy bundle data changed during open")
            if stat.S_IMODE(opened.st_mode) == 0o644:
                os.fchmod(fd, 0o600)
            reader["verify_parent_chain"](parents)
            after, current = os.fstat(fd), path.lstat()
            if (not os.path.samestat(after, current) or stat.S_IMODE(after.st_mode) != 0o600
                    or after.st_uid != before.st_uid or after.st_gid != before.st_gid or after.st_nlink != 1):
                raise RuntimeError("legacy bundle hardening ownership changed")
        finally:
            os.close(fd)


def initialized_marker(base: Path, *, adopt_legacy: bool = False) -> str:
    """Recognize the original empty marker only beside intact private state."""
    base = Path(base)
    path = base / ".initialized"
    parents = reader["parent_chain_snapshot"](path)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or stat.S_ISLNK(before.st_mode)
            or (os.name != "nt" and (stat.S_IMODE(before.st_mode) != 0o600
                                    or before.st_uid != os.geteuid()))):
        raise RuntimeError("unsafe AI-Board-VPN initialization marker")
    if before.st_size:
        marker = read_verified_regular(path, 4096, private=True).decode("utf-8", "strict").strip()
        if marker != "initialized":
            raise RuntimeError("invalid AI-Board-VPN initialization marker")
        return marker

    def private(relative: str) -> str:
        source = base / relative
        info = source.lstat()
        if os.name != "nt" and info.st_uid != before.st_uid:
            raise RuntimeError("legacy installation private-state owner changed")
        return read_verified_regular(source, 4 << 20, private=True).decode("utf-8", "strict")

    # Never turn an empty marker beside a partial install into permission to
    # regenerate keys. Original initializers wrote all of these before touch.
    for relative in ("config/wireguard/wg0.conf", "config/awg2/awg0.conf"):
        text = private(relative)
        for field in ("PrivateKey", "PublicKey", "PresharedKey"):
            values = re.findall(r"(?m)^\s*" + field + r"\s*=\s*(\S+)\s*$", text)
            if not values or (field == "PrivateKey" and len(values) != 1):
                raise RuntimeError("incomplete legacy tunnel credential state")
            try:
                valid = all(len(base64.b64decode(value, validate=True)) == 32 for value in values)
            except ValueError as exc:
                raise RuntimeError("invalid legacy tunnel credential state") from exc
            if not valid:
                raise RuntimeError("invalid legacy tunnel credential state")
    agent = json.loads(private("config/router-agent.json"))
    token = agent.get("token") if isinstance(agent, dict) else None
    if not isinstance(token, str) or len(token) < 32 or any(c.isspace() for c in token):
        raise RuntimeError("incomplete legacy agent credential state")
    socks = json.loads(private("config/socks5.json"))
    inbounds = socks.get("inbounds") if isinstance(socks, dict) else None
    if not isinstance(inbounds, list) or any(not isinstance(x, dict) or not isinstance(x.get("users", []), list) for x in inbounds):
        raise RuntimeError("invalid legacy SOCKS credential state")
    users = [user for inbound in inbounds for user in inbound.get("users", []) if isinstance(user, dict)]
    if not users or any(not isinstance(u.get("username"), str) or not u["username"]
                        or not isinstance(u.get("password"), str) or len(u["password"]) < 8 for u in users):
        raise RuntimeError("incomplete legacy SOCKS credential state")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", private("config/setup-center.token").strip()):
        raise RuntimeError("incomplete legacy Setup Center credential state")
    for relative in ("config/xray/server.json", "config/xray/generated-secrets.json"):
        private(relative)
    preserved = runpy.run_path(str(HERE / "preserve-generated-state.py"))
    preserved["verify_xray_client_flow"](base, "")
    reader["verify_parent_chain"](parents)
    current = path.lstat()
    if not os.path.samestat(before, current) or current.st_size != 0 or current.st_mode != before.st_mode:
        raise RuntimeError("legacy initialization marker changed during validation")
    if adopt_legacy:
        writer = runpy.run_path(str(HERE / "atomic-private-write.py"))
        writer["atomic_private_write"](path, b"initialized\n", expected=before)
    return "initialized"


def classify(base: Path) -> str:
    base = Path(base)
    env_path = base / ".env"
    marker_path = base / ".initialized"
    env_exists = lexical_exists(env_path)
    marker_exists = lexical_exists(marker_path)
    if not env_exists and not marker_exists:
        return "absent"
    if not env_exists or not marker_exists:
        raise RuntimeError("partial AI-Board-VPN install state: .env and .initialized must exist together")

    env_body = read_verified_regular(env_path, 256 << 10, private=True)
    initialized_marker(base)

    try:
        env_text = env_body.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise RuntimeError("AI-Board-VPN .env is not UTF-8") from exc
    if "\x00" in env_text:
        raise RuntimeError("AI-Board-VPN .env contains NUL")
    required = ("WAN_INTERFACE=", "LAN_CIDR=", "ADGUARD4=")
    missing = [name for name in required if not any(line.startswith(name) for line in env_text.splitlines())]
    if missing:
        raise RuntimeError("AI-Board-VPN .env is missing required keys: " + ", ".join(missing))
    return "complete"


def main(argv: list[str]) -> int:
    adopt = len(argv) == 3 and argv[1] == "--adopt-legacy-marker"
    harden = len(argv) == 3 and argv[1] == "--harden-legacy-bundle"
    if len(argv) != 2 and not adopt and not harden:
        print("usage: install-state.py [--adopt-legacy-marker|--harden-legacy-bundle] BASE", file=sys.stderr)
        return 2
    try:
        if harden:
            harden_legacy_bundle(Path(argv[2]))
            return 0
        if adopt:
            print(initialized_marker(Path(argv[2]), adopt_legacy=True))
            return 0
        state = classify(Path(argv[1]))
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"unsafe AI-Board-VPN install state: {exc}", file=sys.stderr)
        return 4
    if state == "absent":
        return 3
    print("complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

#!/usr/bin/env python3
"""Create/preserve the Setup Center access token outside all client bundles."""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess
import sys
import tempfile

MIN_TOKEN_LEN = 32
MAX_TOKEN_BYTES = 4096
PRIVATE_MODE = 0o600


def _validate_existing_ancestors(path: Path) -> None:
    for current in (path, *path.parents):
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RuntimeError(f"refusing non-directory/symlink Setup Center path component: {current}")


def ensure_private_config_dir(config: Path) -> None:
    # Preserve the lexical path. Resolving it first would hide a symlinked base
    # component and let a privileged token write escape the intended state tree.
    _validate_existing_ancestors(config.parent)
    try:
        info = config.lstat()
    except FileNotFoundError:
        config.mkdir(parents=True, exist_ok=False, mode=0o700)
        _validate_existing_ancestors(config.parent)
        info = config.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeError(f"refusing non-directory/symlink Setup Center config parent: {config}")
    _validate_existing_ancestors(config)


def read_preserved_token(path: Path) -> str:
    ensure_private_config_dir(path.parent)
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"refusing non-regular/symlink Setup Center token: {path}")
    if info.st_size <= 0 or info.st_size > MAX_TOKEN_BYTES:
        raise RuntimeError("existing Setup Center token is empty or oversized; refusing silent rotation")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
            raise RuntimeError("existing Setup Center token changed during open; refusing silent rotation")

        # Older installs may predate the strict private-mode contract. Harden the
        # already-open verified inode, not the pathname, before consuming it.
        if opened.st_mode & 0o077:
            os.fchmod(fd, PRIVATE_MODE)
            opened = os.fstat(fd)
        if opened.st_mode & 0o777 != PRIVATE_MODE:
            raise RuntimeError("existing Setup Center token could not be hardened to mode 0600")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(1024, MAX_TOKEN_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_TOKEN_BYTES:
                raise RuntimeError("existing Setup Center token is oversized; refusing silent rotation")
        try:
            token = b"".join(chunks).decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError as exc:
            raise RuntimeError("existing Setup Center token is not UTF-8; refusing silent rotation") from exc

        # Re-prove both the lexical ancestry and the exact inode we consumed.
        ensure_private_config_dir(path.parent)
        current = path.lstat()
        if stat.S_ISLNK(current.st_mode) or not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
            raise RuntimeError("existing Setup Center token changed during read; refusing silent rotation")
        if len(token) < MIN_TOKEN_LEN or any(ch.isspace() for ch in token):
            raise RuntimeError("existing Setup Center token is corrupt; refusing silent rotation")
        return token
    finally:
        os.close(fd)


def ensure_token(base: Path) -> Path:
    # abspath makes a stable absolute lexical path without following symlinks.
    base = Path(os.path.abspath(base))
    _validate_existing_ancestors(base)
    config = base / "config"
    ensure_private_config_dir(config)
    path = config / "setup-center.token"
    helper = Path(__file__).with_name("atomic-private-write.py")

    try:
        read_preserved_token(path)
        return path
    except FileNotFoundError:
        pass

    token = secrets.token_urlsafe(32)
    subprocess.run(
        [sys.executable, str(helper), str(path)],
        input=(token + "\n").encode("utf-8"),
        check=True,
    )
    # The private publisher is the commit point, but immediately re-read the
    # newly-created token through the same strict boundary before returning.
    if read_preserved_token(path) != token:
        raise RuntimeError("new Setup Center token failed post-publication verification")
    return path


def configure_proxy_inventory(base: Path) -> None:
    """Keep engine connection APIs authenticated, local and outside node bundles."""
    helper_dir = Path(__file__).parent
    from importlib.util import module_from_spec, spec_from_file_location
    spec = spec_from_file_location("routervpn_observation_private", helper_dir / "atomic-private-batch.py")
    batch = module_from_spec(spec)
    sys.modules[spec.name] = batch
    spec.loader.exec_module(batch)
    config = base / "config"
    occupied = {22, 53, 80, 1080, 3000, *range(8786, 8794), 9443, 14444, 18080, 45999, *range(26240, 26272)}
    def capture_ports(item):
        if isinstance(item, dict):
            for key, child in item.items():
                if (key == "port" or key.endswith("_port")) and type(child) is int and 1 <= child <= 65535:
                    occupied.add(child)
                else:
                    capture_ports(child)
        elif isinstance(item, list):
            for child in item:
                capture_ports(child)
    values = {}
    for relative in ("transports/server.json", "socks5.json", "xray/server.json", "tls/generated.json", "aux/generated.json", "router-agent.json"):
        path = config / relative
        if not path.exists() and not path.is_symlink():
            continue
        body, info = batch.read_regular_snapshot(path, "proxy listener configuration")
        value = json.loads(body)
        capture_ports(value)
        values[relative] = (path, body, info, value)
    for relative in ("wireguard/wg0.conf", "awg2/awg0.conf", "rosenpass/server.toml"):
        path = config / relative
        if path.exists() or path.is_symlink():
            text = batch.read_regular(path, "private listener configuration").decode()
            for port in re.findall(r'(?mi)^ListenPort\s*=\s*(\d+)\s*$|["\'](?:0\.0\.0\.0|\[::\]):(\d+)["\']', text):
                occupied.add(int(port[0] or port[1]))
    for key, value in os.environ.items():
        if key.endswith("_PORT") and value.isdecimal() and 1 <= int(value) <= 65535:
            occupied.add(int(value))
    # Preserve configured private controllers before selecting any missing one.
    for _, _, _, value in values.values():
        if isinstance(value, dict):
            experimental = value.get("experimental", {})
            api = experimental.get("clash_api", {}) if isinstance(experimental, dict) else {}
            address = api.get("external_controller", "") if isinstance(api, dict) else ""
            if isinstance(address, str) and address.rpartition(":")[2].isdecimal():
                occupied.add(int(address.rpartition(":")[2]))
    changes = []
    with tempfile.TemporaryDirectory(prefix=".proxy-inventory-", dir=config) as directory:
        staged = Path(directory)
        for relative, port in (("transports/server.json", 8794), ("socks5.json", 8795)):
            if relative not in values:
                continue
            path, original, original_stat, value = values[relative]
            if not isinstance(value, dict):
                raise RuntimeError("proxy server configuration must be an object")
            experimental = value.setdefault("experimental", {})
            if not isinstance(experimental, dict):
                raise RuntimeError("proxy experimental configuration must be an object")
            api = experimental.setdefault("clash_api", {})
            if not isinstance(api, dict):
                raise RuntimeError("proxy connection controller configuration must be an object")
            address = api.get("external_controller", "")
            if not isinstance(address, str):
                raise RuntimeError("proxy connection controller address is invalid")
            if not address:
                port = next((candidate for candidate in range(port, 65536) if candidate not in occupied), None)
                if port is None:
                    raise RuntimeError("no unused loopback connection controller port available")
                occupied.add(port)
                address = f"127.0.0.1:{port}"
            host, separator, raw_port = address.rpartition(":") if isinstance(address, str) else ("", "", "")
            try:
                loopback = ipaddress.ip_address(host.strip("[]")).is_loopback
                valid_port = raw_port.isdecimal() and 1 <= int(raw_port) <= 65535
            except ValueError:
                loopback = valid_port = False
            if not separator or not loopback or not valid_port:
                raise RuntimeError("proxy connection controllers require a literal loopback address")
            secret = api.get("secret", "")
            if not isinstance(secret, str):
                raise RuntimeError("proxy connection controller secret is invalid")
            # Internet-facing engines receive their own management credential,
            # never the more privileged Setup Center administrator credential.
            secret = secret or secrets.token_urlsafe(32)
            if not isinstance(secret, str) or not 1 <= len(secret) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in secret):
                raise RuntimeError("proxy connection controller secret is invalid")
            api.update(external_controller=address, secret=secret)
            candidate = staged / (path.parent.name + "-" + path.name)
            candidate.write_text(json.dumps(value, indent=2) + "\n")
            os.chmod(candidate, 0o600)
            checked = copy.deepcopy(value)
            def remap_certificates(item):
                if isinstance(item, dict):
                    for key, child in item.items():
                        if key == "certificate_path" and child == "/etc/sing-box/cert.pem":
                            item[key] = str(config / "transports/cert.pem")
                        elif key == "key_path" and child == "/etc/sing-box/key.pem":
                            item[key] = str(config / "transports/key.pem")
                        else:
                            remap_certificates(child)
                elif isinstance(item, list):
                    for child in item:
                        remap_certificates(child)
            remap_certificates(checked)
            validation = candidate.with_suffix(".check.json")
            validation.write_text(json.dumps(checked))
            os.chmod(validation, 0o600)
            subprocess.run(["sing-box", "check", "-c", str(validation)], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
            if candidate.read_bytes() != original:
                changes.append(batch.Item(dest=path, source=candidate, before=original, before_stat=original_stat, after=candidate.read_bytes()))
                if relative == "transports/server.json":
                    declaration_path = config / "transports/ss-service.json"
                    if declaration_path.exists() or declaration_path.is_symlink():
                        capability = runpy.run_path(str(helper_dir / "ss_service_capability.py"))
                        declaration_body, declaration_stat = batch.read_regular_snapshot(declaration_path, "SS capability declaration")
                        previous = json.loads(declaration_body)
                        client = batch.read_regular(base / "client-bundle/generated/shadowsocks/sing-box.json", "SS configured client")
                        if not isinstance(previous, dict):
                            raise RuntimeError("SS configured capability declaration is invalid")
                        if previous != capability["declaration"](original, client, previous.get("generator_image"), previous.get("configured_image")):
                            raise RuntimeError("SS configured capability source changed before proxy inventory migration")
                        updated = capability["declaration"](candidate.read_bytes(), client, previous["generator_image"], previous["configured_image"])
                        staged_declaration = staged / "ss-service.json"
                        staged_declaration.write_bytes(capability["encoded"](updated))
                        os.chmod(staged_declaration, 0o600)
                        changes.append(batch.Item(dest=declaration_path, source=staged_declaration, before=declaration_body, before_stat=declaration_stat, after=staged_declaration.read_bytes()))
        if changes:
            batch.adopt(changes)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base", nargs="?", default="/opt/router-vpn")
    ap.add_argument("--proxy-inventory", action="store_true")
    args = ap.parse_args()
    try:
        base = Path(os.path.abspath(args.base))
        path = ensure_token(base)
        if args.proxy_inventory:
            configure_proxy_inventory(base)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from exc
    # Never print the token itself: this helper is safe to call from init/finalizer
    # without leaking credentials into Docker/Portainer logs.
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

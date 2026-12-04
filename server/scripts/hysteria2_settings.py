"""Shared Hysteria2 masking, derived exports, and a bounded owned-process reload."""
from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_verified = _load("routervpn_masking_read", "verified-regular-read.py")
_read = _verified.read_verified_regular
_batch = _load("routervpn_masking_batch", "atomic-private-batch.py")
_imports = _load("routervpn_masking_imports", "import_payloads.py")
_lock = threading.Lock()


def encoded(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def _trust_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _trust_snapshot(path):
    parents = _verified.parent_chain_snapshot(path)
    before = path.lstat()
    body = _read(path, 1 << 20, private=True)
    after = path.lstat()
    if (after.st_uid != os.geteuid() or after.st_nlink != 1
            or _trust_identity(before) != _trust_identity(after)):
        raise ValueError("The selected Hysteria2 TLS material changed or is not privately owned")
    _verified.verify_parent_chain(parents)
    return (path, body, (_trust_identity(after), tuple(parents)))


def verify_trust(selected):
    for path, expected, identity in selected["trust_snapshot"]:
        _, body, current = _trust_snapshot(path)
        if body != expected or current != identity:
            raise ValueError("The selected Hysteria2 TLS material changed; download a new profile before Apply")


def selection(base):
    base = Path(base)
    server_path = base / "config/transports/server.json"
    client_path = base / "client-bundle/generated/hysteria2/sing-box.json"
    server_bytes = _read(server_path, private=True)
    client_bytes = _read(client_path, private=True)
    trust = [_trust_snapshot(base / name) for name in (
        "client-bundle/generated/hysteria2/cert.pem", "config/transports/cert.pem", "config/transports/key.pem")]
    ca_bytes, server_cert_bytes, server_key_bytes = [v[1] for v in trust]
    _imports.hysteria2_certificate(ca_bytes.decode())
    server_der = _imports.hysteria2_certificate(server_cert_bytes.decode())[0]
    server = json.loads(server_bytes)
    clients, proxy = _imports.hysteria2_config(client_bytes.decode())
    inbounds = [v for v in server.get("inbounds", []) if isinstance(v, dict)
                and v.get("type") == "hysteria2" and v.get("tag") == "hy2-in"]
    if len(inbounds) != 1:
        raise ValueError("The shared Hysteria2 listener is missing or ambiguous")
    inbound = inbounds[0]
    mask = _imports.hysteria2_obfs(inbound)
    if (_imports.hysteria2_obfs(proxy) != mask or inbound.get("listen_port") != proxy.get("server_port")
            or not any(v.get("password") == proxy.get("password") for v in inbound.get("users", []) if isinstance(v, dict))
            or (inbound.get("tls") or {}).get("enabled") is not True):
        raise ValueError("The shared Hysteria2 server and profile disagree")
    selected = {"server_path": server_path, "client_path": client_path, "server_bytes": server_bytes,
            "client_bytes": client_bytes, "server": server, "client": clients, "proxy": proxy,
            "ca_bytes": ca_bytes, "server_cert_bytes": server_cert_bytes, "server_key_bytes": server_key_bytes,
            "server_pin": hashlib.sha256(server_der).hexdigest(), "trust_snapshot": trust,
            "masking": mask is not None,
            "revision": hashlib.sha256(b"\x00".join((server_bytes, client_bytes, ca_bytes, server_cert_bytes, server_key_bytes))).hexdigest()}
    verify_trust(selected)
    if _read(server_path, private=True) != server_bytes or _read(client_path, private=True) != client_bytes:
        raise ValueError("The Hysteria2 source changed during capture")
    return selected


def set_mask(proxy, masking, source):
    if masking:
        proxy["obfs"] = copy.deepcopy(source.get("obfs") or {"type": "salamander", "password": source["password"]})
    else:
        proxy.pop("obfs", None)


def overlay_config(config, selected, masking, certificate=None):
    for proxy in config.get("outbounds", []):
        if (isinstance(proxy, dict) and proxy.get("type") == "hysteria2"
                and all(proxy.get(k) == selected.get(k) for k in ("server", "server_port", "password"))):
            set_mask(proxy, masking, selected)
            if certificate is not None and isinstance(proxy.get("tls"), dict) and "certificate_path" not in proxy["tls"]:
                proxy["tls"]["certificate"] = [certificate.decode()]
    return config


def has_selected(config, selected):
    return any(isinstance(v, dict) and v.get("type") == "hysteria2"
               and all(v.get(k) == selected.get(k) for k in ("server", "server_port", "password"))
               for v in config.get("outbounds", []))


def overlay_modes(modes, masking):
    for mode in modes:
        if mode.get("id") != "hysteria2":
            continue
        mode["name"] = "8. Hysteria2 + QUIC" + (" + Salamander" if masking else "")
        mode["protection"] = "Encrypted QUIC transport + loss resistance" + (" + Salamander obfuscation" if masking else "; traffic masking off")
        mode["layers"] = ["hysteria2", "quic"] + (["salamander"] if masking else [])
    return modes


def overlay_setup(data, selected, masking, certificate=None, server_pin=None):
    # Import lazily: the normalizer imports its generator and URI validators.
    normalizer = _load("routervpn_masking_normalize", "normalize-setup-imports.py")
    for method in data.get("methods", []):
        if method.get("id") == "hysteria2" and method.get("config"):
            config, _ = _imports.hysteria2_config(method["config"])
            method["config"] = encoded(overlay_config(config, selected, masking, certificate)).decode()
            if server_pin is not None:
                method["hysteria2ServerPin"] = server_pin
            normalizer.normalize_method(method, data.get("endpoint", ""), data.get("homeDNS"))
    overlay_modes(data.get("modes", []), masking)
    return data


def overlay_bundle(value, selected, masking, certificate=None, server_pin=None):
    for files in value.get("profiles", {}).values():
        for name in ("sing-box.json", "middle-sing-box.json"):
            if name in files:
                config = json.loads(base64.b64decode(files[name], validate=True))
                if has_selected(config, selected):
                    files[name] = base64.b64encode(encoded(overlay_config(config, selected, masking, certificate))).decode()
                    if certificate is not None and "cert.pem" in files:
                        files["cert.pem"] = base64.b64encode(certificate).decode()
        if "stack.json" in files:
            stack = json.loads(base64.b64decode(files["stack.json"], validate=True))
            layers = stack.get("udp_stack", [])
            if "Hysteria2" in layers:
                layers[:] = [v for v in layers if v != "Salamander obfuscation"]
                if masking:
                    layers.insert(layers.index("UDP") if "UDP" in layers else len(layers), "Salamander obfuscation")
                files["stack.json"] = base64.b64encode(encoded(stack)).decode()
    overlay_modes(value.get("modes", []), masking)
    if isinstance(value.get("setupAssets"), dict):
        overlay_setup(value["setupAssets"], selected, masking, certificate, server_pin)
    return value


def overlay_html(text, base, selected=None):
    marker = "const DATA="
    start = text.find(marker)
    if start < 0:
        return text
    start += len(marker)
    data, length = json.JSONDecoder().raw_decode(text[start:])
    try:
        selected = selection(base) if selected is None else selected
        data = overlay_setup(data, selected["proxy"], selected["masking"], selected["ca_bytes"], selected["server_pin"])
    except (OSError, ValueError, RuntimeError):
        # Keep the recovery/admin UI reachable when this one protocol needs
        # repair, while withholding stale Hysteria2 credentials/instructions.
        for method in data.get("methods", []):
            if method.get("id") == "hysteria2":
                for key in ("config", "url", "qrPayload", "qrPngBase64"):
                    method[key] = ""
                for key in ("compatibleConfig", "certificateConfig"):
                    method.pop(key, None)
                method.update(available=False, note="The shared Hysteria2 server/profile pair needs repair. Check Hysteria2 on Server before importing a profile.")
    return text[:start] + json.dumps(data, separators=(",", ":")).replace("<", "\\u003c") + text[start + length:]


def refresh_private_output(root, base):
    """Project current masking into a request-owned copy, never broad writable mounts."""
    selected = selection(base)
    root = Path(root)
    path = root / "router-vpn-bundle.json"
    path.write_bytes(encoded(overlay_bundle(json.loads(path.read_bytes()), selected["proxy"], selected["masking"], selected["ca_bytes"], selected["server_pin"])))
    modes = root / "modes.json"
    modes.write_bytes(encoded(overlay_modes(json.loads(modes.read_bytes()), selected["masking"])))
    for name in ("sing-box.json", "middle-sing-box.json"):
        for path in (root / "generated").glob("*/" + name):
            config = json.loads(path.read_bytes())
            if has_selected(config, selected["proxy"]):
                path.write_bytes(encoded(overlay_config(config, selected["proxy"], selected["masking"], selected["ca_bytes"])))
                certificate = path.parent / "cert.pem"
                if certificate.exists():
                    certificate.write_bytes(selected["ca_bytes"])
    for path in (root / "generated").glob("*/stack.json"):
        wrapped = {"profiles": {"stack": {"stack.json": base64.b64encode(path.read_bytes()).decode()}}}
        overlay_bundle(wrapped, selected["proxy"], selected["masking"])
        path.write_bytes(base64.b64decode(wrapped["profiles"]["stack"]["stack.json"]))
    setup = root / "setup-assets.json"
    if setup.exists():
        setup.write_bytes(encoded(overlay_setup(json.loads(setup.read_bytes()), selected["proxy"], selected["masking"], selected["ca_bytes"], selected["server_pin"])))
    html = root / "router-vpn-device-setup.html"
    if html.exists():
        html.write_text(overlay_html(html.read_text(), base, selected))
    verify_trust(selected)


def owner(selected):
    if os.environ.get("ROUTER_VPN_TRANSPORT_RELOAD") != "1" or not sys.platform.startswith("linux"):
        raise ValueError("Install the current transport/Setup Center service configuration to enable Apply")
    proc = Path("/proc/1")
    command = (proc / "cmdline").read_bytes().split(b"\x00")[:-1]
    if (os.readlink(proc / "exe") != "/usr/local/bin/sing-box"
            or command != [b"/usr/local/bin/sing-box", b"run", b"-c", b"/etc/sing-box/server.json"]
            or proc.stat().st_uid != os.geteuid()
            or not os.path.samefile(proc / "root/etc/sing-box/server.json", selected["server_path"])):
        raise ValueError("The original shared sing-box process/configuration owner could not be verified")
    return (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]


def signal_owner(selected, expected):
    if owner(selected) != expected:
        raise ValueError("The shared sing-box owner changed before reload")
    verify_trust(selected)
    os.kill(1, signal.SIGHUP)


def _read_exact(sock, size):
    result = b""
    while len(result) < size:
        value = sock.recv(size - len(result))
        if not value:
            raise OSError("Hysteria2 reload probe ended early")
        result += value
    return result


def probe(base, selected, masking, timeout=8):
    """Prove the chosen mask, authentication and selected CA through real Hysteria2."""
    with socket.socket() as backend, socket.socket() as reserve:
        backend.bind(("127.0.0.1", 0)); backend.listen(1); backend.settimeout(timeout)
        reserve.bind(("127.0.0.1", 0)); local_port = reserve.getsockname()[1]
        proxy = copy.deepcopy(selected["proxy"])
        set_mask(proxy, masking, selected["proxy"])
        proxy["server"] = "127.0.0.1"
        proxy["tls"].pop("certificate_path", None)
        proxy["tls"]["certificate"] = [selected["ca_bytes"].decode()]
        config = {"log": {"level": "error"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": local_port}],
                  "outbounds": [proxy], "route": {"final": "proxy"}}
        with tempfile.TemporaryDirectory(prefix="router-vpn-hy2-probe-") as work:
            path = Path(work) / "client.json"; path.write_bytes(encoded(config)); path.chmod(0o600)
            reserve.close()
            with subprocess.Popen(["/usr/local/bin/sing-box", "run", "-c", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
                deadline = time.monotonic() + timeout
                try:
                    while True:
                        if process.poll() is not None:
                            raise RuntimeError("The verified Hysteria2 reload probe could not start")
                        try:
                            client = socket.create_connection(("127.0.0.1", local_port), timeout=0.3)
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise RuntimeError("The Hysteria2 reload probe timed out")
                            time.sleep(0.05)
                    with client:
                        client.settimeout(max(0.1, deadline - time.monotonic()))
                        client.sendall(b"\x05\x01\x00")
                        if _read_exact(client, 2) != b"\x05\x00":
                            raise RuntimeError("The Hysteria2 reload probe rejected SOCKS")
                        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", backend.getsockname()[1]))
                        reply = _read_exact(client, 4)
                        if reply[:3] != b"\x05\x00\x00" or reply[3] not in (1, 4):
                            raise RuntimeError("The selected Hysteria2 masking/TLS/authentication could not reconnect")
                        _read_exact(client, 6 if reply[3] == 1 else 18)
                        token = secrets.token_bytes(32); client.sendall(token)
                        backend.settimeout(max(0.1, deadline - time.monotonic()))
                        connection, _ = backend.accept()
                        with connection:
                            connection.settimeout(max(0.1, deadline - time.monotonic()))
                            if _read_exact(connection, len(token)) != token:
                                raise RuntimeError("Hysteria2 reload did not carry the selected private probe")
                            connection.sendall(token)
                        if _read_exact(client, len(token)) != token:
                            raise RuntimeError("Hysteria2 reload did not return the selected private probe")
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill(); process.wait()


def apply(base, masking, revision):
    if type(masking) is not bool:
        raise ValueError("Traffic masking must be true or false")
    if not _lock.acquire(blocking=False):
        raise ValueError("A Hysteria2 change is already being applied")
    try:
        selected = selection(base)
        if revision != selected["revision"]:
            raise ValueError("The profiles changed. Download the updated profile again before Apply")
        identity = owner(selected)
        if masking == selected["masking"]:
            verify_trust(selected)
            return selected
        server, client = copy.deepcopy(selected["server"]), copy.deepcopy(selected["client"])
        inbound = next(v for v in server["inbounds"] if v.get("tag") == "hy2-in")
        set_mask(inbound, masking, selected["proxy"])
        overlay_config(client, selected["proxy"], masking)
        after = {selected["server_path"]: encoded(server), selected["client_path"]: encoded(client)}
        before = {selected["server_path"]: selected["server_bytes"], selected["client_path"]: selected["client_bytes"]}
        # SS shares this process/configuration. Preserve its existing exact-source
        # authority while updating only the server digest affected by masking.
        declaration_path = Path(base) / "config/transports/ss-service.json"
        capability = _load("routervpn_masking_ss_capability", "ss_service_capability.py")
        declaration_bytes = _read(declaration_path, private=True)
        declaration = json.loads(declaration_bytes)
        ss = _read(Path(base) / "client-bundle/generated/shadowsocks/sing-box.json", private=True)
        original = capability.declaration(selected["server_bytes"], ss, declaration["generator_image"], declaration["configured_image"])
        if declaration != original:
            raise ValueError("The shared Shadowsocks service authority changed before Apply")
        before[declaration_path] = declaration_bytes
        after[declaration_path] = capability.encoded(capability.declaration(after[selected["server_path"]], ss,
                                                                         declaration["generator_image"], declaration["configured_image"]))
        with tempfile.TemporaryDirectory(prefix=".masking-", dir=selected["server_path"].parent) as work:
            cert = Path(work) / "cert.pem"; cert.write_bytes(selected["server_cert_bytes"]); cert.chmod(0o600)
            key = Path(work) / "key.pem"; key.write_bytes(selected["server_key_bytes"]); key.chmod(0o600)
            check = copy.deepcopy(server)
            for inbound in check["inbounds"]:
                if inbound.get("tls", {}).get("enabled"):
                    inbound["tls"]["certificate_path"] = str(cert)
                    inbound["tls"]["key_path"] = str(key)
            path = Path(work) / "server.json"; path.write_bytes(encoded(check)); path.chmod(0o600)
            subprocess.run(["/usr/local/bin/sing-box", "check", "-c", str(path)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        items = []
        for path, body in after.items():
            original, info = _batch.read_regular_snapshot(path, "Hysteria2 setting")
            if original != before[path]:
                raise ValueError("The Hysteria2 source changed before Apply")
            items.append(_batch.Item(path, None, original, info, body))
        verify_trust(selected)
        _batch.adopt(items)
        try:
            verify_trust(selected)
            signal_owner(selected, identity)
            probe(base, selected, masking)
            verify_trust(selected)
            result = selection(base)
            verify_trust(selected)
            return result
        except Exception as error:
            try:
                verify_trust(selected)
            except Exception as changed:
                raise RuntimeError("Apply failed and concurrent TLS changes prevent safe owned rollback; inspect Hysteria2 before retrying") from changed
            restore = []
            for path, body in before.items():
                current, info = _batch.read_regular_snapshot(path, "applied Hysteria2 setting")
                if current != after[path]:
                    raise RuntimeError("Apply failed and concurrent changes prevent owned rollback; inspect Hysteria2 before retrying") from error
                restore.append(_batch.Item(path, None, current, info, body))
            verify_trust(selected)
            _batch.adopt(restore)
            verify_trust(selected)
            signal_owner(selected, identity)
            try:
                probe(base, selected, selected["masking"])
                verify_trust(selected)
            except Exception as rollback:
                raise RuntimeError("Apply failed; original profiles restored but Hysteria2 recovery could not be verified") from rollback
            raise RuntimeError("Apply failed; the original Hysteria2 setting was restored and verified") from error
    finally:
        _lock.release()

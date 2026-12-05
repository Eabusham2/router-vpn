#!/usr/bin/env python3
"""Compile one private enrollment from the canonical, captured home sources.

This command never changes the legacy deployment. The authenticated manager
reserves ports and installs peer public keys before publishing these candidates.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import ssl
import time
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
read_regular = runpy.run_path(str(HERE / "verified-regular-read.py"))["read_verified_regular"]
write_private = runpy.run_path(str(HERE / "atomic-private-write.py"))["atomic_private_write"]
MAX = 32 << 20


def encoded(value):
    return (json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def read(path, private=True):
    return read_regular(path, MAX, private=private)


def load(path):
    value = json.loads(read(path))
    if not isinstance(value, dict):
        raise ValueError("enrollment source must be a JSON object")
    return value


def command(argv, *, data=None, cwd=None):
    result = subprocess.run(argv, input=data, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=40)
    if result.returncode:
        raise RuntimeError(f"native {Path(argv[0]).name} enrollment operation failed")
    return result.stdout


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--id", required=True)
    parser.add_argument("--ports", required=True)
    parser.add_argument("--addresses", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{32}", args.id):
        raise ValueError("invalid enrollment identity")
    ports = json.loads(args.ports)
    required = {"ss", "hy2", "reality", "pq", "xhttp", "ss-v2ray", "naive", "overtls", "ssr", "start-layer", "rosenpass", "max-v2ray", "overtls-backend", "socks5", "clash-transports", "clash-socks"}
    if set(ports) not in (required, required | {"naive-wrapped"}) or any(type(v) is not int or not 1024 <= v <= 65535 for v in ports.values()) or len(set(ports.values())) != len(ports):
        raise ValueError("enrollment needs distinct reserved native listener ports")
    addresses = json.loads(args.addresses)
    if set(addresses) != {"wg", "wg-pq", "awg", "awg-pq"}:
        raise ValueError("enrollment needs separate ordinary and PQ peers")
    for pair in addresses.values():
        if len(pair) != 2 or [ipaddress.ip_interface(v).version for v in pair] != [4, 6]:
            raise ValueError("invalid enrollment peer addresses")
    base, out = args.base, args.output
    for family in ("transports", "xray", "tls", "advanced"):
        command([sys.executable, str(HERE / "preserve-generated-state.py"), family, str(base)])
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    config = base / "config"
    original = load(base / "client-bundle/router-vpn-bundle.json")
    bundle = copy.deepcopy(original)
    # Browser QR images/share links can encode legacy credentials invisibly to
    # JSON string replacement. They are optional Setup Center presentation, not
    # native node sources. Named bundles carry only their rekeyed raw captures.
    bundle["setupAssets"] = {}
    masking = runpy.run_path(str(HERE / "hysteria2_settings.py"))
    selected_hysteria = masking["selection"](base)
    masking["overlay_bundle"](bundle, selected_hysteria["proxy"], selected_hysteria["masking"], selected_hysteria["ca_bytes"], selected_hysteria["server_pin"])
    masking["verify_trust"](selected_hysteria)
    profiles = bundle.get("profiles")
    if not isinstance(profiles, dict) or not profiles or not isinstance(bundle.get("routerProfiles"), list) or len(bundle["routerProfiles"]) != 1:
        raise ValueError("canonical node bundle has no unique captured home profile")
    packet_state = runpy.run_path(str(HERE / "rosenpass-private-state.py"))
    packet_references = packet_state["validate_enrollment_packet_sources"](base, profiles)
    transports = load(config / "transports/server.json")
    socks = load(config / "socks5.json")
    xray = load(config / "xray/server.json")
    aux = load(config / "aux/generated.json")
    overtls = load(config / "aux/overtls-server.json")
    ssr = load(config / "aux/ssr-server.json")
    tls_text = read(config / "tls/settings.env").decode()
    tls = dict(re.findall(r"(?m)^([A-Z_0-9]+)='([^'\r\n]*)'$", tls_text))
    for key in ("TLS_NAME", "NAIVE_PORT", "NAIVE_USER", "NAIVE_PASSWORD", "SS_V2RAY_PORT", "SS_V2RAY_PASSWORD", "SS_V2RAY_PATH", "MAX_V2RAY_PORT"):
        if not tls.get(key):
            raise ValueError("canonical TLS source is incomplete")
    wrapped = runpy.run_path(str(HERE / "naive-wrapped-quic.py"))
    if "naive-wrapped" not in ports and tls.get("NAIVE_WRAPPED_PORT"):
        transports = wrapped["without_route"](transports, int(tls["NAIVE_PORT"]), int(tls["NAIVE_WRAPPED_PORT"]))
    certs = []
    for path in (base / "caddy-data/caddy/certificates").rglob(tls["TLS_NAME"] + ".crt"):
        if path.parent.name == tls["TLS_NAME"]:
            certs.append(path)
    if len(certs) != 1:
        raise ValueError("enrollment requires the existing valid public TLS certificate")
    certificate, private_key = read(certs[0], False), read(certs[0].with_suffix(".key"), False)
    with tempfile.TemporaryDirectory(prefix=".tls-check-", dir=out) as directory:
        check = Path(directory)
        for name, body in (("cert.pem", certificate), ("key.pem", private_key)):
            (check / name).write_bytes(body)
            (check / name).chmod(0o600)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(check / "cert.pem"), str(check / "key.pem"), password=lambda: "")
    dates = dict(line.split("=", 1) for line in command(["openssl", "x509", "-noout", "-startdate", "-enddate"], data=certificate).decode().splitlines())
    if not ssl.cert_time_to_seconds(dates["notBefore"]) <= time.time() < ssl.cert_time_to_seconds(dates["notAfter"]):
        raise ValueError("canonical public TLS certificate is outside its validity period")
    if "does match certificate" not in command(["openssl", "x509", "-noout", "-checkhost", tls["TLS_NAME"]], data=certificate).decode():
        raise ValueError("canonical public TLS certificate does not cover the issued hostname")
    replace = {}
    old_ports = {}
    def credential(old, new=None):
        if not isinstance(old, str) or not old:
            raise ValueError("canonical enrollment credential is absent")
        if old not in replace:
            replace[old] = new or secrets.token_urlsafe(32)
        return replace[old]
    def port(old, label):
        old = int(old)
        if old in old_ports and old_ports[old] != ports[label]:
            raise ValueError("canonical listener port has incompatible roles")
        old_ports[old] = ports[label]
    for inbound in transports.get("inbounds", []):
        if inbound.get("type") == "shadowsocks":
            credential(inbound.get("password"), base64.b64encode(secrets.token_bytes(32)).decode())
            port(inbound["listen_port"], "ss")
        elif inbound.get("type") == "hysteria2":
            port(inbound["listen_port"], "hy2")
            for user in inbound.get("users", []):
                credential(user.get("password"))
            if inbound.get("obfs", {}).get("password"):
                credential(inbound["obfs"]["password"])
    for inbound in xray.get("inbounds", []):
        label = {"reality-in": "reality", "pq-reality-in": "pq", "max-xhttp-in": "xhttp"}.get(inbound.get("tag"))
        if label is None:
            raise ValueError("unsupported canonical Xray inbound; refusing legacy credential fallback")
        port(inbound["port"], label)
        for user in inbound.get("settings", {}).get("clients", []):
            credential(user.get("id"), str(uuid.uuid4()))
        for short in inbound.get("streamSettings", {}).get("realitySettings", {}).get("shortIds", []):
            credential(short, secrets.token_hex(8))
    for name, label in (("SS_V2RAY_PORT", "ss-v2ray"), ("NAIVE_PORT", "naive"), ("MAX_V2RAY_PORT", "max-v2ray")):
        port(tls[name], label)
    if "naive-wrapped" in ports and tls.get("NAIVE_WRAPPED_PORT"):
        port(tls["NAIVE_WRAPPED_PORT"], "naive-wrapped")
    port(aux["overtls_port"], "overtls")
    port(aux["overtls_internal_port"], "overtls-backend")
    port(aux["ssr_port"], "ssr")
    # The start-layer transport is a fixed owned relay in the canonical stack.
    port(8389, "start-layer")
    credential(tls["SS_V2RAY_PASSWORD"], base64.b64encode(secrets.token_bytes(32)).decode())
    credential(tls["NAIVE_USER"], "rvpn" + args.id[:16])
    credential(tls["NAIVE_PASSWORD"])
    credential(overtls["tunnel_path"], "/rvpn-" + secrets.token_hex(18) + "/")
    credential(ssr["password"])
    token = credential(bundle.get("apiToken"))
    socks_username, socks_password = "device-" + args.id, secrets.token_urlsafe(32)
    if bundle.get("socks5Username"):
        credential(bundle["socks5Username"], socks_username)
    if bundle.get("socks5Password"):
        credential(bundle["socks5Password"], socks_password)
    port(bundle["socks5Port"], "socks5")
    peer_sources, peers, server_psks = {}, [], {}
    for family, mode, filename in (("wg", "wg", "wg.conf"), ("awg", "awg2-strong", "awg.conf")):
        source = base64.b64decode(profiles[mode][filename], validate=True).decode()
        private = re.search(r"(?m)^PrivateKey\s*=\s*(\S+)\s*$", source)
        address = re.search(r"(?m)^Address\s*=\s*(.+)$", source)
        psk = re.search(r"(?m)^PresharedKey\s*=\s*(\S+)\s*$", source)
        if not private or not address or not psk:
            raise ValueError("canonical tunnel source is incomplete")
        old_addresses = [str(ipaddress.ip_interface(v.strip()).ip) for v in address.group(1).split(",")]
        if len(old_addresses) != 2:
            raise ValueError("canonical tunnel source lacks dual stack")
        for suffix in ("", "-pq"):
            kind = family + suffix
            key = command(["wg", "genkey"]).strip()
            public = command(["wg", "pubkey"], data=key + b"\n").strip().decode()
            new_psk = command(["wg", "genpsk"]).strip().decode()
            server_psks[public] = new_psk
            peer_sources[kind] = (private.group(1), key.decode(), old_addresses, psk.group(1), new_psk)
            peers.append({"source": "wg" if family == "wg" else "awg", "interface": "wg0" if family == "wg" else "awg0", "public_key": public,
                          "allowed_ips": [str(ipaddress.ip_interface(v).ip) + ("/32" if i == 0 else "/128") for i, v in enumerate(addresses[kind])],
                          "preshared_key_sha256": hashlib.sha256((new_psk + "\n").encode()).hexdigest(), "pq": bool(suffix)})
    with tempfile.TemporaryDirectory(prefix=".pq-", dir=out) as temporary:
        rp = Path(temporary)
        for label in ("server", "wg", "awg"):
            command(["rosenpass", "gen-keys", "--public-key=" + str(rp / (label + "-public")), "--secret-key=" + str(rp / (label + "-secret"))])
        keys = {p.name: p.read_bytes() for p in rp.iterdir()}
    rp_original = base64.b64decode(profiles["wg-pq"]["rosenpass.toml"], validate=True).decode()
    match = re.search(r'(?m)^endpoint\s*=\s*["\'].*:(\d+)["\']\s*$', rp_original)
    if not match:
        raise ValueError("canonical Rosenpass endpoint is absent")
    port(int(match.group(1)), "rosenpass")

    def rewrite(value, *, client=False):
        if isinstance(value, dict):
            result = {}
            for key, child in value.items():
                if type(child) is int and child in old_ports and (key == "port" or key.endswith("_port") or key in ("socks5Port",)) and (not client or key not in ("listen_port", "local_port")):
                    result[key] = old_ports[child]
                else:
                    result[key] = rewrite(child, client=client)
            return result
        if isinstance(value, list):
            return [rewrite(child, client=client) for child in value]
        if isinstance(value, str):
            result = value
            for old, new in sorted(replace.items(), key=lambda item: -len(item[0])):
                result = result.replace(old, new)
            result = re.sub(r":(\d+)(?=$|[;/\s\"'])", lambda m: ":" + str(old_ports.get(int(m[1]), int(m[1]))), result)
            return result
        return value

    for mode, files in profiles.items():
        if not isinstance(files, dict) or "custom.json" in files:
            raise ValueError("canonical custom sources must be regenerated from enrolled raw units")
        pq = "rosenpass-client-secret" in files
        family = "awg" if "awg" in mode else "wg"
        kind = family + ("-pq" if pq else "")
        old_private, new_private, old_addresses, old_psk, new_psk = peer_sources[kind]
        for filename, payload in list(files.items()):
            body = base64.b64decode(payload, validate=True)
            if filename.startswith("rosenpass-") and filename != "rosenpass-server-public":
                label = family + ("-secret" if filename.endswith("secret") else "-public")
                body = keys[label]
            elif filename == "rosenpass-server-public":
                body = keys["server-public"]
            elif filename == "routervpn-ss-service.json":
                continue  # Fresh source-bound authority is captured below.
            else:
                text = body.decode("utf-8")
                if filename.endswith(".json"):
                    body = encoded(rewrite(json.loads(text), client=True))
                    text = body.decode()
                else:
                    text = rewrite(text, client=True)
                    text = re.sub(r"(?m)^([A-Z_]*PORT=)(['\"]?)(\d+)(['\"]?)$", lambda m: m[1] + m[2] + str(old_ports.get(int(m[3]), int(m[3]))) + m[4], text)
                if filename in ("wg.conf", "wg-socks.conf", "awg.conf", "awg-socks.conf"):
                    text = packet_state["replace_packet_field"](text, "Interface", "PrivateKey", new_private)
                    text = packet_state["replace_packet_field"](text, "Peer", "PublicKey", packet_references[family]["public"])
                    text = packet_state["replace_packet_field"](text, "Peer", "PresharedKey", new_psk)
                else:
                    text = text.replace(old_private, new_private)
                    text = text.replace(old_psk, new_psk)
                for index, old_ip in enumerate(old_addresses):
                    text = re.sub(r"(?<![0-9a-fA-F:.])" + re.escape(old_ip) + r"(?![0-9a-fA-F:.])", str(ipaddress.ip_interface(addresses[kind][index]).ip), text)
                body = text.encode()
            files[filename] = base64.b64encode(body).decode()
    # Rewriting profile maps above consumed their base64 sources. Rewrite the
    # remaining bundle metadata separately, retaining custom_transports order.
    rewritten_profiles = bundle.pop("profiles")
    bundle = rewrite(bundle, client=True)
    bundle["profiles"] = rewritten_profiles
    bundle["enrollment"] = {"id": args.id, "scope": "this enrollment only; legacy shared credentials retain access"}
    bundle["socks5Username"], bundle["socks5Password"] = socks_username, socks_password
    for profile in bundle["routerProfiles"]:
        profile["id"] = "home-" + args.id
        profile["name"] = "Home Router · " + args.id[:8]
        profile["start_layer_port"] = ports["start-layer"]
        profile["socks_username"], profile["socks_password"] = socks_username, socks_password
    bundle["selectedRouterID"] = bundle["routerProfiles"][0]["id"]
    transports, socks, xray, overtls, ssr = [rewrite(value) for value in (transports, socks, xray, overtls, ssr)]
    tls = rewrite(tls)
    egress = runpy.run_path(str(HERE / "owned-private-egress.py"))
    previous_egress = egress["capture_context"](base, bundle=original)
    enrolled_egress = egress["capture_context"](base, bundle=bundle, reservations=ports)
    egress["apply_xray"](xray, enrolled_egress, previous_context=previous_egress)
    for inbound in transports["inbounds"]:
        if inbound.get("tls", {}).get("enabled"):
            inbound["tls"]["certificate_path"] = "cert.pem"
            inbound["tls"]["key_path"] = "key.pem"
    for value, label in ((transports, "clash-transports"), (socks, "clash-socks")):
        value.setdefault("experimental", {})["clash_api"] = {"external_controller": "127.0.0.1:" + str(ports[label]), "secret": secrets.token_urlsafe(32)}
    for inbound in socks.get("inbounds", []):
        if inbound.get("type") == "socks":
            inbound["listen"] = str(bundle["socks5Host"])
            inbound["users"] = [{"username": socks_username, "password": socks_password}]
    if "naive-wrapped" in ports:
        transports = wrapped["apply_route"](transports, ports["naive"], ports["naive-wrapped"])
    # Preserve SS's code-owned receiver tag: its exact captured source contract
    # is checked by both native packet compilers and client readiness.
    cap = runpy.run_path(str(HERE / "ss_service_capability.py"))
    ss_source = base64.b64decode(profiles["shadowsocks"]["sing-box.json"])
    paired_ss = cap["pair"](encoded(transports), ss_source)
    # Init and the versioned engine image use the same checksum-locked release
    # installer. The owner remains the managed init image; the engine source
    # identifies our distribution of those verified upstream engine bytes.
    claim = {"schema": 2, "node_id": bundle["nodeProofId"], "owner_kind": "named-device-native",
             "owner_image_repository": "ghcr.io/eabusham2/router-vpn-init", "engine_version": "1.14.7", "engine_source_image": cap["IMAGE"], "enrollment_id": args.id,
             "uot_version": 2, "endpoint": paired_ss["server"], "port": paired_ss["server_port"], "method": paired_ss["method"],
             "key_sha256": hashlib.sha256(paired_ss["password"].encode()).hexdigest(), "source_sha256": hashlib.sha256(ss_source).hexdigest()}
    owner_source = os.environ.get("ROUTER_VPN_SOURCE_SHA") or os.environ.get("ROUTER_VPN_GITHUB_SHA")
    if owner_source:
        if not re.fullmatch(r"[0-9a-f]{40}", owner_source):
            raise ValueError("managed enrollment source SHA is invalid")
        claim["owner_source_sha"] = owner_source
    profiles["shadowsocks"][cap["ASSET"]] = base64.b64encode(cap["encoded"](claim)).decode()
    tls_files = {"cert.pem": certificate, "key.pem": private_key}
    families = {name: [] for name in ("sing-box", "xray", "naive", "ss-v2ray", "aux", "rosenpass")}
    reservations = []
    def bindings(label, networks, bind="::"):
        return [{"network": network, "bind": bind, "port": ports[label]} for network in networks]
    def job(family, name, engine, value, listeners, extra=None, options=None, filename="config.json"):
        files = {filename: value if isinstance(value, bytes) else encoded(value)}
        files.update(extra or {})
        item = {"id": name, "engine": engine, "source_sha256": "", "config": filename, "files": {key: base64.b64encode(body).decode() for key, body in files.items()}, "options": options or {}, "ports": listeners}
        families[family].append(item)
        reservations.extend(listeners)
    job("sing-box", "transports", "sing-box", transports, bindings("ss", ["tcp", "udp"]) + bindings("hy2", ["udp"]) + bindings("clash-transports", ["tcp"], "127.0.0.1"), {"cert.pem": read(config / "transports/cert.pem"), "key.pem": read(config / "transports/key.pem")})
    sock_binds = []
    for inbound in socks.get("inbounds", []):
        if inbound.get("type") != "socks":
            raise ValueError("unsupported private SOCKS listener")
        sock_binds.extend(bindings("socks5", ["tcp"], inbound.get("listen", "::")))
    job("sing-box", "private-socks", "sing-box", socks, sock_binds + bindings("clash-socks", ["tcp"], "127.0.0.1"))
    job("xray", "transports", "xray", xray, bindings("reality", ["tcp"]) + bindings("pq", ["tcp"]) + bindings("xhttp", ["tcp"]))
    tls_name = tls["TLS_NAME"]
    naive_handlers = egress["caddy_handlers"](enrolled_egress, tls["NAIVE_USER"], tls["NAIVE_PASSWORD"]).rstrip()
    wrapped_options = wrapped["server_options"](ports["naive-wrapped"]).rstrip() if "naive-wrapped" in ports else ""
    wrapped_site = wrapped["site"](ports["naive-wrapped"], naive_handlers, "tls cert.pem key.pem").rstrip() if "naive-wrapped" in ports else ""
    overtls_site = json.dumps(f"https://{tls_name}:{ports['overtls']}", ensure_ascii=False)
    caddy = f'''{{
 admin off
 auto_https off
 order forward_proxy before file_server
 {wrapped_options}
}}
https://:{ports['naive']} {{
 tls cert.pem key.pem
 route {{
{naive_handlers}
  respond "Not found" 404
 }}
}}
{wrapped_site}
{overtls_site} {{
 tls cert.pem key.pem
 route {{
  @overtls path {overtls['tunnel_path']}*
  reverse_proxy @overtls 127.0.0.1:{ports['overtls-backend']}
  respond "Not found" 404
 }}
}}
'''.encode()
    job("naive", "https", "caddy", caddy, bindings("naive", ["tcp", "udp"]) + (bindings("naive-wrapped", ["tcp", "udp"], "127.0.0.1") if "naive-wrapped" in ports else []) + bindings("overtls", ["tcp", "udp"]), tls_files, filename="Caddyfile")
    ss_config = {"server": "::", "server_port": ports["ss-v2ray"], "method": "2022-blake3-aes-256-gcm", "password": tls["SS_V2RAY_PASSWORD"], "mode": "tcp_only", "plugin": "v2ray-plugin", "plugin_opts": f"server;tls;host={tls_name};path={tls['SS_V2RAY_PATH']};cert=cert.pem;key=key.pem"}
    job("ss-v2ray", "ordinary", "ssserver", ss_config, bindings("ss-v2ray", ["tcp"]), tls_files)
    job("ss-v2ray", "max", "v2ray-plugin", {}, bindings("max-v2ray", ["tcp"], "127.0.0.1"), tls_files, {"listen_port": ports["max-v2ray"], "target_port": ports["ss"], "tls_name": tls_name, "path": tls["SS_V2RAY_PATH"]})
    job("aux", "overtls", "overtls", overtls, bindings("overtls-backend", ["tcp"], "127.0.0.1"))
    job("aux", "ssr", "ssr", ssr, bindings("ssr", ["tcp", "udp"], "0.0.0.0"))
    start_key_source = {"inbounds": [item for item in transports["inbounds"] if item.get("type") == "shadowsocks"]}
    job("aux", "start-layer", "start-layer", start_key_source, bindings("start-layer", ["tcp", "udp"]), options={"listen_port": ports["start-layer"], "target_port": ports["ss"]})
    rp_toml = f'''public_key = "server-public"
secret_key = "server-secret"
listen = ["[::]:{ports['rosenpass']}"]
verbosity = "Quiet"
[[peers]]
public_key = "wg-client-public"
key_out = "wg.psk"
[[peers]]
public_key = "awg-client-public"
key_out = "awg.psk"
'''.encode()
    job("rosenpass", "pq", "rosenpass", rp_toml, bindings("rosenpass", ["udp"]), {"server-public": keys["server-public"], "server-secret": keys["server-secret"], "wg-client-public": keys["wg-public"], "awg-client-public": keys["awg-public"]}, {"wg_peer": peers[1]["public_key"], "awg_peer": peers[3]["public_key"]}, filename="config.toml")
    # Fail if any old deployment credential survives in any enrolled client
    # capture, including compound/MAX and future ordinary source families.
    for files in profiles.values():
        for payload in files.values():
            body = base64.b64decode(payload)
            if any(old.encode() in body for old in replace if len(old) >= 12):
                raise ValueError("enrolled source retains a legacy shared credential")
    bundle_body = encoded(bundle)
    compiled = {"version": 1, "id": args.id, "token": token, "peers": peers, "server_psks": server_psks, "ports": reservations, "families": families, "bundle_sha256": hashlib.sha256(bundle_body).hexdigest()}
    compiled.update(tls_name=tls_name, tls_certificate_source=str(certs[0].relative_to(base)), profile_id=bundle["selectedRouterID"], node_id=bundle["nodeProofId"], endpoint=bundle["endpoint"], router_api=bundle["routerAPI"],
                    raw_sources={mode: {name: hashlib.sha256(base64.b64decode(payload, validate=True)).hexdigest() for name, payload in files.items()} for mode, files in profiles.items()})
    write_private(out / "bundle.json", bundle_body)
    write_private(out / "compiled.json", encoded(compiled))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit(f"Enrollment compilation failed: {type(error).__name__}: {error}")

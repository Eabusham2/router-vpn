#!/usr/bin/env python3
"""Scope the AES/Naive UDP packet budget to its authenticated loopback route."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import runpy
import sys

DEFAULT_PAYLOAD = 1200
DEFAULT_PORT = 13444


def listener_parameters(private_port, payload):
    if type(private_port) is not int or not 1024 <= private_port <= 65535:
        raise ValueError("Wrapped QUIC requires a reserved loopback port")
    if type(payload) is not int or not 1200 <= payload <= 1452:
        raise ValueError("Wrapped QUIC payload must be between 1200 and 1452")


def parameters(naive_port, private_port, payload=DEFAULT_PAYLOAD):
    listener_parameters(private_port, payload)
    if type(naive_port) is not int or not 1024 <= naive_port <= 65535:
        raise ValueError("Naive requires its original reserved port")
    if naive_port == private_port:
        raise ValueError("Wrapped QUIC must have its own loopback listener")


def apply_route(server, naive_port, private_port, payload=DEFAULT_PAYLOAD):
    parameters(naive_port, private_port, payload)
    result = copy.deepcopy(server)
    receivers = [value for value in result.get("inbounds", [])
                 if value.get("type") == "shadowsocks"]
    if (len(receivers) != 1 or receivers[0].get("method") != "2022-blake3-aes-256-gcm"
            or not isinstance(receivers[0].get("tag"), str) or not receivers[0]["tag"]):
        raise ValueError("Wrapped QUIC requires the captured SS2022 receiver")
    direct = [value for value in result.get("outbounds", [])
              if value.get("type") == "direct" and value.get("tag") == "direct"]
    if len(direct) != 1:
        raise ValueError("Wrapped QUIC requires the original direct egress")
    rule = {"inbound": [receivers[0]["tag"]], "network": "udp",
            "ip_cidr": ["127.0.0.1/32"], "port": [naive_port],
            "action": "route", "outbound": "direct", "override_port": private_port}
    route = result.setdefault("route", {})
    rules = route.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("Original SS route rules are invalid")
    if rule in rules:
        if rules[0] != rule or rules.count(rule) != 1:
            raise ValueError("Wrapped QUIC route was moved or duplicated")
        return result
    for existing in rules:
        if (isinstance(existing, dict) and existing.get("inbound") == rule["inbound"]
                and existing.get("network") == "udp"
                and existing.get("ip_cidr") == rule["ip_cidr"]
                and existing.get("port") == rule["port"]):
            raise ValueError("Conflicting wrapped QUIC destination route")
    route["rules"] = [rule] + rules
    return result


def without_route(server, naive_port, private_port):
    # A legacy sixteen-port request has no authority to reserve another port.
    # Remove only the exact canonical rule before deriving that old layout.
    if apply_route(server, naive_port, private_port) != server:
        raise ValueError("Canonical wrapped-QUIC route is inconsistent")
    result = copy.deepcopy(server)
    del result["route"]["rules"][0]
    return result


def server_options(private_port, payload=DEFAULT_PAYLOAD):
    listener_parameters(private_port, payload)
    return (f"servers 127.0.0.1:{private_port} {{\n"
            f" quic_max_udp_payload {payload}\n}}\n")


def site(private_port, handlers, tls="", payload=DEFAULT_PAYLOAD):
    listener_parameters(private_port, payload)
    if not isinstance(handlers, str) or not handlers.strip():
        raise ValueError("Wrapped QUIC requires the original authenticated handlers")
    if tls not in ("", "tls cert.pem key.pem"):
        raise ValueError("Wrapped QUIC requires the original certificate source")
    return (f"https://:{private_port} {{\n bind 127.0.0.1\n"
            + (" " + tls + "\n" if tls else "")
            + " route {\n" + handlers.rstrip() + '\n  respond "Not found" 404\n }\n}\n')


def check(base):
    read = runpy.run_path(str(Path(__file__).with_name("verified-regular-read.py")))["read_verified_regular"]
    base = Path(base)
    settings = read(base / "config/tls/settings.env", private=True).decode("utf-8")
    ports = []
    for key in ("NAIVE_PORT", "NAIVE_WRAPPED_PORT"):
        values = re.findall(rf"(?m)^{key}='([0-9]+)'$", settings)
        if len(values) != 1:
            raise ValueError("Wrapped Naive port settings are incomplete")
        ports.append(int(values[0]))
    public, private = ports
    original = json.loads(read(base / "config/transports/server.json", private=True))
    if apply_route(original, public, private) != original:
        raise ValueError("Authenticated SS wrapped-QUIC route is unavailable")
    handlers = read(base / "config/tls/naive-owned-egress.caddy", private=True).decode("utf-8")
    for name, expected in (("naive-wrapped-options.caddy", server_options(private)),
                           ("naive-wrapped-site.caddy", site(private, handlers))):
        if read(base / "config/tls" / name, private=True) != expected.encode("utf-8"):
            raise ValueError("Wrapped Naive listener policy changed")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "check":
        raise SystemExit("usage: naive-wrapped-quic.py check BASE")
    check(sys.argv[2])

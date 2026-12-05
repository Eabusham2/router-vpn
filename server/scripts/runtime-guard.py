#!/usr/bin/env python3
"""Restore absent host runtime ingress after boot without resetting live owners."""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("routervpn_runtime_verified", HERE / "verified-regular-read.py")
verified = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verified)
POLICY = Path("/etc/router-vpn/runtime-ingress.json")
AGENT = "/usr/local/bin/router-vpn-enrollment-manager"
READY = Path("/run/router-vpn-runtime/ready")
NAMES = {"ROUTER_VPN_GUARD", "RV_ENROLL_INGRESS", "RV_ENROLL_OWN_V1"}


def command(args, **kwargs):
    result = subprocess.run(args, text=True, capture_output=True, timeout=30, **kwargs)
    if len(result.stdout) + len(result.stderr) > 4 << 20:
        raise ValueError("runtime ingress readback exceeds its limit")
    return result


def policy(path):
    raw = verified.read_verified_regular(path, 65536, private=True)
    value = json.loads(raw)
    if (type(value) is not dict or set(value) != {"schema", "backend", "wan", "lan4", "lan6", "udp", "tcp"}
            or type(value["schema"]) is not int or value["schema"] != 1
            or value["backend"] not in ("nft", "iptables")
            or not isinstance(value["wan"], str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", value["wan"])):
        raise ValueError("invalid preserved runtime ingress policy")
    ipaddress.IPv4Network(value["lan4"], strict=False)
    ipaddress.IPv6Network(value["lan6"], strict=False)
    for network in ("udp", "tcp"):
        ports = value[network]
        if (type(ports) is not list or not ports or len(ports) > 64
                or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
                or ports != sorted(set(ports))):
            raise ValueError("invalid preserved public runtime ports")
    agent = json.loads(verified.read_verified_regular(path.parent / "router-agent.json", private=True))
    if agent.get("wan_interface") != value["wan"]:
        raise ValueError("runtime ingress policy disagrees with the preserved WAN interface")
    return value, raw


def require_absent(backend):
    """An unreadable, partial or foreign graph is never a fresh boot."""
    nft = command(["nft", "-j", "list", "tables"])
    if nft.returncode and not any(reason in nft.stderr for reason in ("Protocol not supported", "Operation not supported")):
        raise ValueError("native runtime ingress readback is unavailable")
    if backend == "nft" and nft.returncode:
        raise ValueError("the preserved native runtime backend is unavailable")
    if nft.returncode == 0:
        entries = json.loads(nft.stdout).get("nftables")
        if not isinstance(entries, list):
            raise ValueError("invalid native runtime table listing")
        if any(entry.get("table", {}).get("name") == "router_vpn_guard" for entry in entries):
            raise ValueError("existing native ingress ownership could not be verified")
    for family in (("iptables-legacy", "iptables-nft", "iptables"),
                   ("ip6tables-legacy", "ip6tables-nft", "ip6tables")):
        readable = False
        for tool in family:
            try:
                result = command([tool, "-w", "2", "-t", "filter", "-S"])
            except FileNotFoundError:
                continue
            if result.returncode:
                continue
            readable = True
            for line in result.stdout.splitlines():
                row = shlex.split(line)
                if len(row) < 2:
                    raise ValueError("invalid native runtime chain listing")
                if row[1] in NAMES or any(row[i] in ("-j", "-g") and row[i + 1] in NAMES for i in range(len(row) - 1)):
                    raise ValueError("existing or partial ingress graph cannot be replaced at boot")
        if not readable and backend == "iptables":
            raise ValueError("both native IPv4 and IPv6 ingress backends are required")


def restore(path=POLICY):
    value, source = policy(path)
    check = [AGENT, "verify-runtime-ingress", value["wan"]]
    existing = command(check).returncode == 0
    if not existing:
        require_absent(value["backend"])
    if verified.read_verified_regular(path, 65536, private=True) != source:
        raise ValueError("runtime ingress policy changed before boot recovery")
    env = dict(os.environ, ROUTER_VPN_RUNTIME_CREATE_ONLY="1", ROUTER_VPN_FIREWALL_BACKEND=value["backend"],
               ROUTER_VPN_RUNTIME_KEEP_INGRESS="1" if existing else "0",
               LAN_CIDR6=value["lan6"], ROUTER_VPN_RUNTIME_UDP_PORTS=",".join(map(str, value["udp"])),
               ROUTER_VPN_RUNTIME_TCP_PORTS=",".join(map(str, value["tcp"])))
    # Even an intact ingress graph still needs forwarding/sysctls after a
    # partial prior startup. KEEP_INGRESS preserves every live ingress rule.
    subprocess.run(["/bin/bash", str(HERE / "apply-runtime.sh"), value["wan"], value["lan4"]],
                   env=env, check=True, timeout=180)
    if verified.read_verified_regular(path, 65536, private=True) != source or command(check).returncode:
        raise ValueError("restored runtime ingress ownership could not be verified")


def main():
    READY.unlink(missing_ok=True)
    restore()
    READY.parent.mkdir(mode=0o700, exist_ok=True)
    READY.write_text("verified\n")
    print("AI-Board-VPN runtime ingress verified; boot owner ready.", flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    while True:
        signal.pause()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Project captured node services and the configured home LAN into server proxy policy."""
from pathlib import Path
import ipaddress
import json
import os
import re
import runpy
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
READ = runpy.run_path(str(HERE / "verified-regular-read.py"))["read_verified_regular"]
PRIVATE = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


def _read(path, *, optional=False, private=True, limit=2 << 20):
    try:
        return READ(Path(path), limit, private=private)
    except FileNotFoundError:
        if optional:
            return None
        raise


def _json(path, *, optional=False, private=True, limit=2 << 20):
    raw = _read(path, optional=optional, private=private, limit=limit)
    value = json.loads(raw) if raw is not None else {}
    if not isinstance(value, dict):
        raise ValueError("owned proxy source must be an object")
    return value


def _port(value):
    if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,4}", value):
        value = int(value)
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("owned proxy service port is invalid")
    return value


def _ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("owned proxy destination requires a literal unicast address")
    address = ipaddress.ip_address(value)
    if address.is_unspecified or address.is_loopback or address.is_link_local or address.is_multicast:
        raise ValueError("owned proxy destination cannot be a special or loopback address")
    return address


def _private(address):
    return any(address.version == network.version and address in network for network in PRIVATE)


def _fields(raw, section, key):
    current, values = "", []
    for line in raw.decode().splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].lower()
        elif current == section and "=" in line:
            name, value = line.split("=", 1)
            if name.strip().lower() == key:
                values.extend(x.strip() for x in value.split(",") if x.strip())
    return values


def capture_context(base, *, dns=None, bundle=None, reservations=None, max_port=None):
    base = Path(base)
    if bundle is None:
        bundle = _json(base / "client-bundle/router-vpn-bundle.json", optional=True, limit=32 << 20)
    profiles = bundle.get("routerProfiles", [])
    if profiles and (not isinstance(profiles, list) or len(profiles) != 1 or not isinstance(profiles[0], dict)):
        raise ValueError("owned proxy policy requires one captured home node")
    profile = profiles[0] if profiles else {}
    agent = _json(base / "config/router-agent.json", optional=True)
    if not agent:
        agent = _json(HERE.parents[1] / "configs/router/router-agent.json.example", private=False)
    listen = urlsplit("//" + str(agent.get("listen", "")))
    api_port = _port(listen.port)
    dns_hosts = [_ip(str(dns or profile.get("adguard_ipv4") or bundle.get("adGuardIPv4") or ""))]
    if profile.get("adguard_ipv6"):
        dns_hosts.append(_ip(profile["adguard_ipv6"]))
    api = profile.get("router_api") or bundle.get("routerAPI")
    if api:
        parsed = urlsplit(api)
        if (parsed.scheme not in ("http", "https") or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("owned Router API URL is invalid")
        api_host, captured_port = _ip(parsed.hostname), _port(parsed.port or (443 if parsed.scheme == "https" else 80))
        if captured_port != api_port:
            raise ValueError("captured Router API port disagrees with its server listener")
    else:
        api_host = dns_hosts[0]
    sink = urlsplit("//" + str(agent.get("daita_listen", "")))
    sink_port = _port(sink.port)
    if profile.get("daita_port") and _port(profile["daita_port"]) != sink_port:
        raise ValueError("captured packet sink port disagrees with its server listener")
    sink_host = _ip(profile["daita_host"]) if profile.get("daita_host") else api_host
    gateways, virtual = [], set()
    for path in (base / "config/wireguard/wg0.conf", base / "config/awg2/awg0.conf"):
        addresses = _fields(_read(path), "interface", "address")
        if not addresses:
            raise ValueError("owned proxy policy has no captured virtual gateway")
        for value in addresses:
            interface = ipaddress.ip_interface(value)
            gateways.append(_ip(str(interface.ip)))
            virtual.add(interface.network)
    # Split peers preserve the installer's LAN_CIDR. Never substitute every
    # private range or the generic LAN_CIDR6=fd00::/8 default.
    networks = set()
    for path in (base / "client-bundle/generated/wg/wg-socks.conf",
                 base / "client-bundle/generated/awg2-strong/awg-socks.conf"):
        raw = _read(path, optional=True)
        if raw is not None:
            networks.update(ipaddress.ip_network(x, strict=True) for x in _fields(raw, "peer", "allowedips"))
    anchors = [api_host, *dns_hosts]
    lan = []
    for network in sorted(networks - virtual, key=lambda x: (x.version, int(x.network_address), x.prefixlen)):
        if (not any(network.version == owner.version and network.subnet_of(owner) for owner in PRIVATE)
                or not any(x.version == network.version and x in network and x not in gateways for x in anchors)):
            raise ValueError("configured home LAN must be a bounded private range anchored to the captured node")
        lan.append(str(network))
    if not lan or len(lan) > 8:
        raise ValueError("owned proxy policy requires its captured home LAN ranges")
    if reservations is not None:
        max_port = reservations["max-v2ray"]
    if max_port is None:
        settings = _read(base / "config/tls/settings.env", optional=True)
        matches = re.findall(rb"(?m)^MAX_V2RAY_PORT='([0-9]+)'$", settings or b"")
        if settings is not None and len(matches) != 1:
            raise ValueError("owned MAX listener is absent or ambiguous")
        if matches:
            max_port = matches[0].decode()
        else:
            source = _read(HERE / "generate-tls-alternates.sh", private=False).decode()
            defaults = re.findall(r"(?m)^MAX_V2RAY_PORT=\$\{MAX_V2RAY_PORT:-([0-9]+)\}$", source)
            if len(defaults) != 1:
                raise ValueError("canonical MAX listener default is ambiguous")
            max_port = os.environ.get("MAX_V2RAY_PORT", defaults[0])
    max_port = _port(max_port)
    if max_port < 1024:
        raise ValueError("owned MAX listener cannot use a privileged port")
    tuples = set()
    def add(hosts, port, network):
        for address in hosts:
            if _private(address):
                tuples.add((str(address), port, network))
    add(dns_hosts, 53, "tcp,udp")
    add([api_host, *gateways], api_port, "tcp")
    add([sink_host, *gateways], sink_port, "udp")
    tuples.add(("127.0.0.1", max_port, "tcp"))
    return {"services": sorted(tuples), "lan_cidrs": lan}


def xray_rules(context):
    rules = [{"action": "allow", "network": network, "ip": [str(ipaddress.ip_network(host))], "port": str(port)}
             for host, port, network in context["services"]]
    return rules + [{"action": "allow", "network": "tcp,udp", "ip": [network]} for network in context["lan_cidrs"]]


def apply_xray(server, context, *, previous_context=None):
    previous = xray_rules(previous_context or context)
    found = 0
    for outbound in server.get("outbounds", []):
        if outbound.get("protocol") != "freedom" or outbound.get("tag") != "direct":
            continue
        found += 1
        settings = outbound.get("settings")
        if settings is None:
            settings = {}
            outbound["settings"] = settings
        if not isinstance(settings, dict):
            raise ValueError("existing Xray direct settings are invalid")
        old = settings.get("finalRules", [])
        if not isinstance(old, list):
            raise ValueError("existing Xray final rules are invalid")
        settings["finalRules"] = xray_rules(context) + [rule for rule in old if rule not in previous and rule not in xray_rules(context)]
    if found != 1:
        raise ValueError("owned Xray policy requires exactly one final direct outbound")


def caddy_handlers(context, username, password):
    def quote(value):
        if (not isinstance(value, str) or not value or len(value) > 4096
                or any(ord(x) < 32 or ord(x) == 127 for x in value)):
            raise ValueError("owned Naive credential is invalid")
        return json.dumps(value, ensure_ascii=False)
    auth = "basic_auth " + quote(username) + " " + quote(password)
    authorities, controls = [], set()
    for host, port, network in context["services"]:
        if "tcp" in network.split(","):
            address = ipaddress.ip_address(host)
            authorities.append(("[" + host + "]" if address.version == 6 else host) + ":" + str(port))
            controls.add(str(ipaddress.ip_network(host)))
    expression = '{http.request.method} == "CONNECT" && {http.request.hostport} in ' + json.dumps(sorted(set(authorities)))
    def handler(matcher, ranges):
        lines = ["forward_proxy" + matcher + " {", " " + auth, " hide_ip", " hide_via", " probe_resistance"]
        lines.append(" acl {")
        if ranges:
            lines.append("  allow " + " ".join(sorted(ranges)))
        # Upstream appends its RFC1918/loopback/link-local-v6 denies and public
        # allow after custom rules. Preserve those and close its ULA/link-local-v4
        # gaps; only the earlier captured exceptions can admit these addresses.
        lines.extend(["  deny fc00::/7 169.254.0.0/16", " }"])
        return "\n".join([*lines, "}"]) + "\n"
    return ("@routervpn_owned_control expression " + chr(96) + expression + chr(96) + "\n"
            + handler(" @routervpn_owned_control", controls)
            + handler("", context["lan_cidrs"]))


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("check-xray", "check-naive"):
        raise ValueError("expected check-xray/check-naive BASE HOME_DNS_IP")
    base = Path(sys.argv[2])
    context = capture_context(base, dns=sys.argv[3])
    if sys.argv[1] == "check-xray":
        server = _json(base / "config/xray/server.json")
        original = json.dumps(server, sort_keys=True)
        apply_xray(server, context)
        if json.dumps(server, sort_keys=True) != original:
            raise ValueError("Xray owned private destinations require regeneration")
    else:
        settings = _read(base / "config/tls/settings.env").decode()
        values = {}
        for name in ("NAIVE_USER", "NAIVE_PASSWORD"):
            matches = re.findall(r"(?m)^" + name + r"='([^'\r\n]*)'$", settings)
            if len(matches) != 1:
                raise ValueError("owned Naive credential source is ambiguous")
            values[name] = matches[0]
        expected = caddy_handlers(context, values["NAIVE_USER"], values["NAIVE_PASSWORD"]).encode()
        if _read(base / "config/tls/naive-owned-egress.caddy") != expected:
            raise ValueError("Naive owned private destinations require regeneration")


if __name__ == "__main__":
    main()

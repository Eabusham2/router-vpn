#!/usr/bin/env python3
"""Install the original no-TUN ordered Server worker in the pinned relay core.

The shared compiler is supplied by prepare-relay-core's exact package closure.
This preparer owns only its named worker/Box files; it never starts a listener.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE = '1ac1a339cb1223e9c70eae14c44411c75033c02d'
OWNER = 'routervpn-server-node-chain-source.json'
PREFIXES = ('cmd/sing-box/routervpn_server_chain_', 'routervpn_server_chain_')
_connect_spec=importlib.util.spec_from_file_location("server_owned_connect",ROOT/"deploy/prepare-mobile-connect.py")
SOCKS_TEMPLATES={'socks_owner.go.tmpl': 'protocol/routervpnnodesocks/socks_owner.go', 'socks_scope.go.tmpl': 'protocol/routervpnnodesocks/socks_scope.go', 'socks_server_owner.go.tmpl': 'protocol/routervpnnodesocks/socks_server_owner.go'}
GRAPH_TEMPLATE = 'candidate_graph_box.go.tmpl'
GRAPH_TARGET = 'routervpn_candidate_graph.go'
PACKET_TEMPLATE = 'candidate_response_cipher.go.tmpl'
PACKET_TARGET = 'experimental/libbox/routervpn/mobilemultihop/routervpn_candidate_response_cipher.go'
CONNECT=importlib.util.module_from_spec(_connect_spec)
_connect_spec.loader.exec_module(CONNECT)



def inputs():
    return sorted([Path(__file__).resolve(), *sorted((ROOT / 'mobile/server_chain_component').glob('*.tmpl')), *sorted((ROOT / 'mobile/server_chain').glob('*.tmpl')), *CONNECT.server_inputs(), *(ROOT / 'mobile/chain' / name for name in SOCKS_TEMPLATES), ROOT / 'mobile/chain' / GRAPH_TEMPLATE, ROOT / 'mobile/chain' / PACKET_TEMPLATE, *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_socks_server*.go')), *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_openvpn*.go')), *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_server*.go')), *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_candidate_append*.go')), *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_append_execution*.go')), *sorted((ROOT / 'internal/mobilemultihop').glob('node_chain_connect_server*.go')), *sorted((ROOT / 'internal/multihoprelay').glob('node_chain_*.go'))])


def digest():
    result = hashlib.sha256()
    for path in inputs():
        if path.is_symlink() or not path.is_file():
            raise ValueError('Changed ordered Server source closure')
        result.update(path.relative_to(ROOT).as_posix().encode()+b'\0'+path.read_bytes())
    return result.hexdigest()


def copies():
    content = {}
    for path in sorted((ROOT/'mobile/server_chain').glob('*.tmpl')):
        if path.is_symlink() or not path.is_file():
            raise ValueError('Linked ordered Server source')
        name = path.name.removesuffix('.tmpl')
        prefix = 'routervpn_server_chain_' if name.startswith('box') else 'cmd/sing-box/routervpn_server_chain_'
        raw = path.read_bytes()
        header = b'package box\n' if name.startswith('box') else b'package main\n'
        if name in ('openvpn_endpoint.go', 'openvpn_endpoint_stub.go'):
            header = (b'//go:build with_openvpn\n\n' if name == 'openvpn_endpoint.go' else b'//go:build !with_openvpn\n\n') + header
        if not raw.startswith(header):
            raise ValueError('Changed ordered Server package boundary')
        content[prefix+name] = raw
    required = {'cmd/sing-box/routervpn_server_chain_candidates.go', 'cmd/sing-box/routervpn_server_chain_command.go', 'cmd/sing-box/routervpn_server_chain_native.go', 'cmd/sing-box/routervpn_server_chain_openvpn.go', 'cmd/sing-box/routervpn_server_chain_openvpn_endpoint.go', 'cmd/sing-box/routervpn_server_chain_openvpn_endpoint_stub.go', 'cmd/sing-box/routervpn_server_chain_front.go', 'routervpn_server_chain_box.go', 'cmd/sing-box/routervpn_server_chain_dns_owners.go', 'cmd/sing-box/routervpn_server_chain_resources.go', 'cmd/sing-box/routervpn_server_chain_prefix_native.go', 'cmd/sing-box/routervpn_server_chain_prefix_front.go', 'cmd/sing-box/routervpn_server_chain_prefix_command.go'}
    if not required.issubset(content):
        raise ValueError('Incomplete ordered Server native owner')
    content.update(CONNECT.server_copies())
    for name,target in SOCKS_TEMPLATES.items():
        path=ROOT/'mobile/chain'/name
        if path.is_symlink() or not path.is_file() or not path.read_bytes().startswith(b'package routervpnnodesocks\n'):
            raise ValueError('Changed ordered SOCKS Server package boundary')
        content[target]=path.read_bytes()
    # Reuse the same packet factory as the mobile/desktop generator. The
    # standalone relay does not run the mobile node-chain preparer.
    packet = ROOT/'mobile/chain'/PACKET_TEMPLATE
    if packet.is_symlink() or not packet.is_file() or not packet.read_bytes().startswith(b'package mobilemultihop\n'):
        raise ValueError('Changed ordered Server packet factory boundary')
    content[PACKET_TARGET] = packet.read_bytes()
    graph = ROOT/'mobile/chain'/GRAPH_TEMPLATE
    if graph.is_symlink() or not graph.is_file() or not graph.read_bytes().startswith(b'package box\n'):
        raise ValueError('Changed registered candidate graph factory boundary')
    content[GRAPH_TARGET] = graph.read_bytes()
    return content


def destination(vendor, name):
    relative = Path(name)
    if relative.is_absolute() or '..' in relative.parts or not (name.startswith(PREFIXES) or name in CONNECT.SERVER_TEMPLATES.values() or name in SOCKS_TEMPLATES.values() or name in (PACKET_TARGET, GRAPH_TARGET)):
        raise ValueError('Foreign ordered Server ownership path')
    path = vendor/relative
    current = vendor
    for part in relative.parts:
        current = current/part
        if current.is_symlink():
            raise ValueError('Linked ordered Server generated target')
    return path


def prepare(vendor):
    if vendor.is_symlink():
        raise ValueError('Ordered Server requires an unlinked pinned checkout')
    vendor = vendor.resolve()
    if subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip() != CORE:
        raise ValueError('Ordered Server requires the exact pinned native core')
    if not (vendor/'go.mod').read_bytes().startswith(b'module github.com/sagernet/sing-box\n'):
        raise ValueError('Wrong ordered Server native module')
    content = copies()
    owner = vendor/OWNER
    if owner.is_symlink():
        raise ValueError('Linked ordered Server ownership record')
    previous = {}
    if owner.exists():
        record = json.loads(owner.read_text())
        if record.get('schema') != 1 or record.get('core') != CORE or not isinstance(record.get('files'), dict):
            raise ValueError('Invalid ordered Server ownership record')
        previous = record['files']
    for name, expected in previous.items():
        path = destination(vendor, name)
        if not isinstance(expected, str) or len(expected) != 64 or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError('Changed ordered Server generated source')
    for name, raw in content.items():
        path = destination(vendor, name)
        if path.exists() and name not in previous and (not path.is_file() or path.read_bytes() != raw):
            raise ValueError('Unowned ordered Server generated source')
    source_sha = digest()  # All validation completes before any destination write.
    for name, raw in content.items():
        path = destination(vendor, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    for name in set(previous)-set(content):
        destination(vendor, name).unlink()
    owner.write_text(json.dumps(dict(schema=1, core=CORE, source_sha256=source_sha,
        files={name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(content.items())}), indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor', type=Path, nargs='?')
    parser.add_argument('--digest', action='store_true')
    args = parser.parse_args()
    if args.digest:
        print(digest())
    elif args.vendor:
        prepare(args.vendor)
    else:
        parser.error('vendor or --digest required')

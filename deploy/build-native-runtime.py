#!/usr/bin/env python3
"""Build and seal the complete pinned desktop AI-Board-VPN transport engine.

The Rust protocol has no socket owner. Its existing C ABI is linked into the
same process as WG/AWG, native Xray, Naive, authenticated Start Layers and the
TCP/UDP composite. No installed system engine is overwritten or downloaded at
connection time. A package may consume only a bundle with this exact receipt.
"""
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import argparse
import base64
import errno
import hashlib
import http.client
import http.server
import importlib.util
import json
import os
import platform
import re
import shlex
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT/'deploy'/path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


POLICY = load('desktop_native_policy', 'prepare-relay-core.py')
PQ = load('desktop_native_pq', 'build-desktop-pq.py')
BUFFERS = load('desktop_native_buffers', 'prepare-mobile-buffers.py')
PERFORMANCE = load('desktop_native_performance', 'prepare-mobile-performance.py')
OPENVPN = load('desktop_native_openvpn', 'mobile_openvpn_close_policy.py')
EXTERNAL = load('desktop_native_external', 'prepare-desktop-external.py')
TOR = load('desktop_native_tor', 'build-desktop-tor.py')
DNSSEC = load('desktop_native_dnssec', 'desktop-dnssec-bundle.py')
BUILD_OWNER = load('desktop_windows_build_owner', 'windows_build_owner.py')
DARWIN_RACE = load('desktop_darwin_race_compiler', 'darwin_race_toolchain.py')
GO_SOCKETS = load('desktop_windows_go_sockets', 'prepare-go-windows-sockets.py')
PIN, VERSION, TOOLCHAIN = POLICY.CORE, '1.14.1', 'go1.26.3'
TARGETS = tuple(PQ.TARGETS)
TAGS = ('with_wireguard', 'with_gvisor', 'with_quic', 'with_utls', 'with_openvpn',
        'with_naive_outbound', 'routervpn_native_pq')
MAX_BINARY, MAX_LIBRARY, MAX_LICENSE = 384*1024*1024, 128*1024*1024, 256*1024
PT_NOTICES, MAX_PT_NOTICES = 'TOR-PT-NOTICES.json', 2*1024*1024
CRONET_VERSION = 'v0.0.0-20260912104006-c10c03c318db'
LICENSES = ('SING-BOX-LICENSE', 'AMNEZIA-LICENSE', 'XRAY-LICENSE',
            'ROSENPASS-LICENSE-MIT', 'ROSENPASS-LICENSE-APACHE', 'CRONET-LICENSE', PT_NOTICES)
# Windows supplies these libraries and its versioned API-set contracts. Every
# other DLL must be an explicitly owned payload, never a compiler PATH entry.
WINDOWS_SYSTEM_DLLS = frozenset((
    'advapi32.dll', 'bcrypt.dll', 'bcryptprimitives.dll', 'crypt32.dll',
    'dbghelp.dll', 'iphlpapi.dll', 'kernel32.dll', 'kernelbase.dll', 'ntdll.dll',
    'ole32.dll', 'secur32.dll', 'shell32.dll', 'shlwapi.dll', 'user32.dll',
    'userenv.dll', 'winhttp.dll', 'winmm.dll', 'ws2_32.dll',
))
MAX_BUILD_DIAGNOSTIC = 64*1024


def run(command, *, cwd=None, env=None, timeout=1800):
    # Cargo/Go metadata is UTF-8 even on Windows. Keep stdout binary until the
    # child is joined; a locale reader thread must not discard its output.
    # Python gates relay those native streams through redirected stdout. Give
    # the original child and its descendants the same UTF-8 contract instead
    # of letting a Windows code page recode a valid native diagnostic.
    child_env = {key: value for key, value in (os.environ if env is None else env).items()
                 if key.upper() != 'PYTHONIOENCODING'}
    child_env['PYTHONIOENCODING'] = 'utf-8:strict'
    command, child_env = DARWIN_RACE.command(command, cwd, child_env)
    try:
        if os.name == 'nt':
            completed = BUILD_OWNER.run(command, cwd=cwd, env=child_env, timeout=timeout)
        else:
            completed = subprocess.run([str(arg) for arg in command], cwd=cwd, env=child_env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       timeout=timeout, check=True)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # A failed or timed-out native gate must expose its actual diagnostic,
        # not only the wrapper traceback. Retain both stream tails within one
        # bound; leave the original exception and captured bytes untouched.
        stdout, stderr = error.stdout or b'', error.stderr or b''
        def diagnostic_tail(raw, limit):
            # Replacement characters must not expand malformed bytes beyond
            # the logging bound, or split a retained UTF-8 character.
            encoded = raw[-limit:].decode('utf-8', errors='replace').encode('utf-8')
            return encoded[-limit:].decode('utf-8', errors='ignore')
        stderr_tail = diagnostic_tail(stderr, MAX_BUILD_DIAGNOSTIC//2 if stdout else MAX_BUILD_DIAGNOSTIC)
        stdout_tail = diagnostic_tail(stdout, MAX_BUILD_DIAGNOSTIC-len(stderr_tail.encode('utf-8'))) if stdout else ''
        for name, value in (('stdout', stdout_tail), ('stderr', stderr_tail)):
            if value:
                sys.stderr.write('Native build failure '+name+' (bounded tail):\n')
                sys.stderr.write(value+'\n')
        sys.stderr.flush()
        raise
    # Successful metadata must remain stdout-only: a Cargo/Go warning must
    # never be concatenated into JSON or version text consumed by the builder.
    if completed.stderr:
        sys.stderr.write(completed.stderr.decode('utf-8', errors='replace'))
        sys.stderr.flush()
    output = completed.stdout.decode('utf-8')
    return output.replace('\r\n', '\n').replace('\r', '\n').strip()




def inputs():
    # Complete source fingerprints, excluding standalone regression suites.
    files = [Path(__file__).resolve(), ROOT/'deploy/windows-network-snapshot.py', ROOT/'deploy/build-desktop-pq.py',
             ROOT/'deploy/build-desktop-tor.py', ROOT/'deploy/build-mobile-tor.py',
             ROOT/'deploy/prepare-desktop-rosenpass.py', ROOT/'deploy/prepare-mobile-buffers.py',
             ROOT/'deploy/mobile_udp_socket_policy.py', ROOT/'deploy/seal-native-runtime.py',
             ROOT/'server/scripts/generate-xray-pq.sh', ROOT/'server/scripts/generate-advanced-profiles.sh',
             ROOT/'deploy/prepare-go-windows-sockets.py', ROOT/'deploy/windows_build_owner.py',
             ROOT/'deploy/install-desktop-windows-toolchain.py', ROOT/'deploy/darwin_race_toolchain.py',
             *POLICY.inputs(), *TOR.inputs(), *DNSSEC.inputs(), *PERFORMANCE.inputs(),
             *OPENVPN.inputs(), *EXTERNAL.inputs(), ROOT/'go.mod',
             *sorted((ROOT/'cmd').rglob('*.go')), *sorted((ROOT/'internal').rglob('*.go')),
             *sorted((ROOT/'mobile').rglob('*.tmpl')), ROOT/'cmd/client/ui.html',
             ROOT/'cmd/client/logical_ui.js', ROOT/'.github/workflows/release.yml',
             ROOT/'android/qualification/traffic/AndroidManifest.xml', ROOT/'android/qualification/traffic/TrafficProbe.java',
             *sorted((ROOT/'mobile/rosenpass').rglob('Cargo.*')),
             *sorted((ROOT/'mobile/rosenpass/src').rglob('*.rs'))]
    return sorted({path for path in files if not path.name.endswith(('_test.go','_test.go.tmpl')) and not path.name.startswith(('test_','test-'))}, key=lambda p:p.as_posix())


def digest():
    value = hashlib.sha256()
    for path in inputs():
        value.update(path.relative_to(ROOT).as_posix().encode()+b'\0'+path.read_bytes())
    return value.hexdigest()


def marker(policy):
    return VERSION+'-routervpn-native.'+policy


def environment(target, *, compiler=False):
    if target not in TARGETS:
        raise ValueError('Unsupported native desktop target')
    system, arch = target.split('/')
    env = os.environ.copy()
    env.update(GOTOOLCHAIN=TOOLCHAIN, GOWORK='off', GOFLAGS='', CGO_ENABLED='1',
               GOOS=system, GOARCH=arch, GOAMD64='v1', GOARM64='v8.0', GOSUMDB='sum.golang.org')
    if system == 'windows':
        cc = shutil.which(('x86_64' if arch == 'amd64' else 'aarch64')+'-w64-mingw32-clang')
        if cc:
            env['CC'] = cc
    elif system == 'darwin' and compiler:
        # Receipt inspection also uses this environment on foreign hosts. Only
        # an actual compilation needs Xcode; metadata-only verification does not.
        xcrun = shutil.which('xcrun', path=env.get('PATH', ''))
        if not xcrun:
            raise ValueError('macOS native compilation requires the selected Xcode macOS SDK')
        env.pop('SDKROOT', None)
        selected = run([xcrun, '--sdk', 'macosx', '--show-sdk-path'], env=env).strip()
        sdk = Path(selected)
        if (not selected or any(c in selected for c in '\r\n\0') or
                not sdk.is_absolute() or not sdk.is_dir() or
                any(not (sdk/'usr/include'/name).is_file()
                    for name in ('stdio.h', 'stdlib.h', 'pthread.h'))):
            raise ValueError('The selected Xcode macOS SDK does not contain its C headers')
        machine = 'x86_64' if arch == 'amd64' else 'arm64'
        flags = ['-target', machine+'-apple-macosx13.0', '-isysroot', str(sdk)]
        # Non-Apple Clang does not infer this SDK from its executable location.
        # Keep the C/C++ compiler and the final external linker on the same SDK.
        env.update(SDKROOT=str(sdk), MACOSX_DEPLOYMENT_TARGET='13.0',
                   CGO_CFLAGS=shlex.join(['-O2', '-g', *flags]),
                   CGO_CXXFLAGS=shlex.join(['-O2', '-g', *flags]),
                   CGO_LDFLAGS=shlex.join(flags))
    return env


def tags(target):
    return TAGS+(('with_purego',) if not target.startswith('darwin/') else ())


def regular(path, maximum):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise ValueError('Unsafe or missing native runtime payload: '+str(path))
    return path.read_bytes()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate native runtime receipt key')
        result[key] = value
    return result


def payload(raw):
    return {'size': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def expected_names(target):
    library = library_name(target)
    return set(LICENSES)|{binary_name(target)}|({library} if library else set())|TOR.VERIFY.names(target)|DNSSEC.names(target)


def payload_bound(name, target):
    if name in DNSSEC.names(target):
        return DNSSEC.bound(name, target)
    if name in TOR.VERIFY.names(target):
        return TOR.VERIFY.bound(name, target)
    if name == binary_name(target):
        return MAX_BINARY
    if name == library_name(target):
        return MAX_LIBRARY
    if name == PT_NOTICES:
        return MAX_PT_NOTICES
    if name in LICENSES:
        return MAX_LICENSE
    raise ValueError('Unowned native runtime payload name')


def library_name(target):
    return 'libcronet.dll' if target.startswith('windows/') else 'libcronet.so' if target.startswith('linux/') else ''


def binary_name(target):
    return 'sing-box-routervpn'+('.exe' if target.startswith('windows/') else '')


def pe_dependencies(raw, target):
    """Read bounded ordinary and delay imports without host tools or execution.

    This handles the PE32+ images emitted by our two pinned Windows targets.
    All directory pointers are RVAs; legacy pointer-based delay descriptors are
    rejected. Layout: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
    """
    machine = {'windows/amd64': 0x8664, 'windows/arm64': 0xaa64}.get(target)
    if machine is None:
        raise ValueError('PE dependency inspection requires an exact Windows target')

    def bounded(offset, size):
        if offset < 0 or size < 0 or offset+size > len(raw):
            raise ValueError('Truncated Windows native PE structure')
        return raw[offset:offset+size]

    def fields(fmt, offset):
        return struct.unpack(fmt, bounded(offset, struct.calcsize(fmt)))

    if bounded(0, 2) != b'MZ':
        raise ValueError('Windows native payload has no DOS image signature')
    pe, = fields('<I', 0x3c)
    if pe < 64 or bounded(pe, 4) != b'PE\0\0':
        raise ValueError('Windows native payload has no PE image signature')
    actual, count, _, _, _, optional_size, characteristics = fields('<HHIIIHH', pe+4)
    if actual != machine or not characteristics & 2 or not 1 <= count <= 96:
        raise ValueError('Windows native PE target or section count differs')
    optional = pe+24
    bounded(optional, optional_size)
    if optional_size < 112 or fields('<H', optional)[0] != 0x20b:
        raise ValueError('Windows native payload is not a bounded PE32+ image')
    image_size, header_size = fields('<II', optional+56)
    directories, = fields('<I', optional+108)
    section_table = optional+optional_size
    if (not 14 <= directories <= 16 or 112+8*directories > optional_size or
            not section_table+40*count <= header_size <= len(raw) or
            not header_size < image_size <= 0x80000000):
        raise ValueError('Invalid Windows native PE directories or headers')
    sections = []
    for index in range(count):
        virtual_size, address, raw_size, offset = fields('<IIII', section_table+40*index+8)
        extent = max(virtual_size, raw_size)
        if (not extent or address < header_size or address+extent > image_size or
                (raw_size and (offset < header_size or offset+raw_size > len(raw)))):
            raise ValueError('Invalid Windows native PE section bounds')
        for other_address, other_extent, other_offset, other_size in sections:
            if (max(address, other_address) < min(address+extent, other_address+other_extent) or
                    (raw_size and other_size and
                     max(offset, other_offset) < min(offset+raw_size, other_offset+other_size))):
                raise ValueError('Overlapping Windows native PE sections')
        sections.append((address, extent, offset, raw_size))

    def location(rva, size):
        if rva > 0 and rva < header_size and rva+size <= header_size:
            return rva, header_size-rva
        for address, _, offset, raw_size in sections:
            delta = rva-address
            if delta >= 0 and delta+size <= raw_size:
                return offset+delta, raw_size-delta
        raise ValueError('Unmapped Windows native PE dependency RVA')

    def dll_name(rva):
        offset, available = location(rva, 1)
        end = raw.find(b'\0', offset, offset+min(available, 256))
        name = raw[offset:end] if end >= 0 else b''
        if not re.fullmatch(rb'[A-Za-z0-9][A-Za-z0-9_-]*\.dll', name, re.IGNORECASE):
            raise ValueError('Invalid or unterminated Windows native DLL name')
        return name.decode('ascii').lower()

    dependencies = set()
    for directory, record_size in ((1, 20), (13, 32)):
        rva, size = fields('<II', optional+112+8*directory)
        if rva == size == 0:
            continue
        if not rva or not record_size <= size <= 1024*1024:
            raise ValueError('Invalid Windows native PE dependency directory')
        offset, _ = location(rva, size)
        for index in range(min(size//record_size, 257)):
            values = fields('<'+'I'*(record_size//4), offset+index*record_size)
            if not any(values):
                break
            if index == 256:
                raise ValueError('Windows native PE has too many imported DLLs')
            if directory == 13 and values[0] != 1:
                raise ValueError('Unsupported Windows native PE delay-import attributes')
            dependencies.add(dll_name(values[3 if directory == 1 else 1]))
        else:
            raise ValueError('Unterminated Windows native PE dependency directory')
    if not dependencies:
        raise ValueError('Windows native PE dependency directories are missing or stripped')
    return dependencies


def check_windows_dependencies(directory, target):
    # Cronet is loaded explicitly rather than through the engine's import table,
    # so inspect it even when the executable has no import naming that library.
    owned = {library_name(target)}
    inspected = {}
    for name in (binary_name(target), *sorted(owned)):
        raw = regular(directory/name, MAX_BINARY if name == binary_name(target) else MAX_LIBRARY)
        dependencies = pe_dependencies(raw, target)
        for dependency in dependencies:
            api_set = re.fullmatch(r'(?:api|ext)-ms-win-[a-z0-9-]+-l\d+-\d+-\d+\.dll', dependency)
            if dependency not in WINDOWS_SYSTEM_DLLS and not api_set and dependency not in owned:
                raise ValueError('Windows native payload '+name+' imports an unowned DLL: '+dependency)
        inspected[name] = dependencies
    return inspected


def check_target(binary, target, env, metadata_reader=None):
    metadata = (metadata_reader or run)(['go', 'version', '-m', binary], env=env)
    system, arch = target.split('/')
    for value in (TOOLCHAIN, 'GOOS='+system, 'GOARCH='+arch, 'CGO_ENABLED=1',
                  'github.com/amnezia-vpn/amneziawg-go/v3\t'+POLICY.AMNEZIA.VERSION,
                  'github.com/xtls/xray-core\t'+POLICY.XRAY_VERSION):
        if value not in metadata:
            raise ValueError('Native runtime build metadata differs: '+value)
    setting = next((line.strip().removeprefix('build\t-tags=') for line in metadata.splitlines()
                    if line.strip().startswith('build\t-tags=')), '')
    if set(setting.split(',')) != set(tags(target)):
        raise ValueError('Native runtime omitted an exact required transport build tag')
    if system == 'windows':
        check_windows_dependencies(binary.parent, target)


def receipt_fields(target, policy):
    return {'schema_version': 1, 'runtime': 'sing-box-routervpn', 'version': VERSION,
            'upstream_revision': PIN, 'xray_revision': POLICY.XRAY.XRAY_PIN,
            'amnezia_version': POLICY.AMNEZIA.VERSION, 'amnezia_sum': POLICY.AMNEZIA.SUM,
            'rosenpass_revision': PQ.REVISION, 'policy_sha256': policy,
            'target': target, 'toolchain': TOOLCHAIN, 'rust_toolchain': PQ.RUST,
            'native_pq_abi': 1}


def reuse(directory, target, policy=None, env=None, metadata_reader=None):
    if target not in TARGETS or directory.is_symlink() or not directory.is_dir():
        raise ValueError('Invalid native runtime target or directory')
    policy = policy or digest()
    env = env or environment(target)
    names = expected_names(target)
    if {path.name for path in directory.iterdir()} != names|{'NATIVE-RUNTIME.json'}:
        raise ValueError('Native runtime payload set is incomplete or contains unowned files')
    files = {}
    binary = binary_name(target)
    for name in names:
        files[name] = payload(regular(directory/name, payload_bound(name, target)))
    if regular(directory/PT_NOTICES, MAX_PT_NOTICES) != EXTERNAL.desktop_pt_notices():
        raise ValueError('Native PT notices differ from the captured dependency sources')
    receipt = json.loads(regular(directory/'NATIVE-RUNTIME.json', 32768), object_pairs_hook=unique_object)
    expected = {**receipt_fields(target, policy), **files[binary], 'files': files}
    if receipt != expected:
        raise ValueError('Native runtime differs from the exact source, target or payload receipt')
    TOR.VERIFY.verify(directory, target, source_root=ROOT, exact=False)
    if target.startswith('linux/'):
        DNSSEC.verify(directory, target)
    if marker(policy).encode() not in regular(directory/binary, MAX_BINARY):
        raise ValueError('Native runtime source fingerprint is missing')
    check_target(directory/binary, target, env, metadata_reader=metadata_reader)
    return receipt


def checkout(path, repository, revision):
    run(['git', 'init', path])
    # Keep pinned upstream blobs identical on Windows too. The application's
    # attributes do not govern these separate disposable dependency repos.
    run(['git', '-C', path, 'config', 'core.autocrlf', 'false'])
    run(['git', '-C', path, 'config', 'core.eol', 'lf'])
    run(['git', '-C', path, 'remote', 'add', 'origin', repository])
    run(['git', '-C', path, 'fetch', '--depth=1', 'origin', revision])
    run(['git', '-C', path, 'checkout', '--detach', 'FETCH_HEAD'])


def pristine(path, revision):
    if path.is_symlink() or run(['git', '-C', path, 'rev-parse', 'HEAD']) != revision:
        raise ValueError('Native source must be the exact pinned disposable checkout')
    if run(['git', '-C', path, 'status', '--porcelain', '--untracked-files=all']):
        raise ValueError('Native source contains changes not owned by this fresh build')


def module(source, path, env):
    result = json.loads(run(['go', 'list', '-m', '-json', path], cwd=source, env=env))
    if result.get('Path') != path or result.get('Replace') or not result.get('Sum', '').startswith('h1:'):
        raise ValueError('Native library module has no exact checksum-verified source')
    return result


def stage_cronet(source, stage, target, env):
    system, arch = target.split('/')
    info = module(source, 'github.com/sagernet/cronet-go/lib/'+system+'_'+arch, env)
    if info['Version'] != CRONET_VERSION:
        raise ValueError('Native Naive library revision changed')
    directory = Path(info['Dir'])
    (stage/'CRONET-LICENSE').write_bytes(regular(directory/'LICENSE', MAX_LICENSE))
    library = library_name(target)
    if library:
        (stage/library).write_bytes(regular(directory/library, MAX_LIBRARY))


def stage_pq_licenses(stage, env):
    metadata = json.loads(run(['cargo', 'metadata', '--locked', '--format-version=1',
                              '--manifest-path', ROOT/'mobile/rosenpass/Cargo.toml'], env=env))
    packages = [item for item in metadata['packages'] if item['name'] == 'rosenpass'
                and item.get('source', '').endswith('#'+PQ.REVISION)]
    if len(packages) != 1:
        raise ValueError('Pinned Rosenpass license provenance is ambiguous')
    source = Path(packages[0]['manifest_path']).parent.parent
    for name in ('LICENSE-MIT', 'LICENSE-APACHE'):
        (stage/('ROSENPASS-'+name)).write_bytes(regular(source/name, MAX_LICENSE))


def stage_pt_notices(stage):
    raw = EXTERNAL.desktop_pt_notices()
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_PT_NOTICES:
        raise ValueError('Native PT notices exceed their exact payload bound')
    path = stage/PT_NOTICES
    if path.exists() or path.is_symlink():
        raise ValueError('Unowned native PT notices in the build stage')
    path.write_bytes(raw)


def prepare_native_sources(source, xray, env):
    POLICY.prepare_native(source, xray, env=env)
    PERFORMANCE.prepare(source)
    OPENVPN.prepare(source)
    EXTERNAL.prepare(source, env=env)
    BUFFERS.prepare(source)
    run(['go', 'mod', 'tidy'], cwd=source, env=env)
    run(['go', 'mod', 'verify'], cwd=source, env=env)
    POLICY.AMNEZIA.verify(source)


def smoke_wireguard_proxy_wireguard(binary, env, protocol):
    def stop(process):
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    with ExitStack() as scope:
        work = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix='routervpn-three-hop-')))
        sockets = []
        middle_tcp = scope.enter_context(socket.socket()) if protocol == 'shadowsocks' else None
        for kind in (socket.SOCK_DGRAM,) * 3 + (socket.SOCK_STREAM,) * 8:
            for _ in range(32):
                listener = scope.enter_context(socket.socket(type=kind))
                listener.bind(('127.0.0.1', 0))
                if len(sockets) == 1 and middle_tcp is not None:
                    try:
                        middle_tcp.bind(listener.getsockname())
                    except OSError as error:
                        if error.errno != errno.EADDRINUSE:
                            raise
                        listener.close()
                        continue
                sockets.append(listener)
                break
            else:
                raise RuntimeError('No loopback port available for both Shadowsocks transports')
        entry_port, middle_port, exit_port, client_port, target_port, *ports = [s.getsockname()[1] for s in sockets]
        lanes = list(zip(ports[:3], ports[3:]))
        target = sockets[4]
        target.listen(1)
        target.settimeout(15)
        keys = [dict(line.split(': ', 1) for line in run([binary, 'generate', 'wg-keypair'], env=env, timeout=10).splitlines())
                for _ in range(4)]
        if protocol == 'hysteria2':
            pem = run([binary, 'generate', 'tls-keypair', 'localhost'], env=env, timeout=10)
            key, marker, body = pem.partition('-----BEGIN CERTIFICATE-----')
            trust = {'enabled': True, 'certificate': marker + body}
            password = os.urandom(32).hex()
            inbound = {'type': protocol, 'users': [{'password': password}], 'tls': {**trust, 'key': key}}
            outbound = {'type': protocol, 'password': password, 'tls': {**trust, 'server_name': 'localhost'}}
        else:
            inbound = outbound = {'type': 'shadowsocks', 'method': '2022-blake3-aes-256-gcm',
                                  'password': base64.b64encode(os.urandom(32)).decode('ascii')}

        def wireguard(tag, address, local, remote, allowed, *, listen=None, dial=None, lower=None):
            peer = {'public_key': keys[remote]['PublicKey'], 'allowed_ips': [allowed]}
            endpoint = {'type': 'wireguard', 'tag': tag, 'system': False, 'address': [address + '/32'],
                        'mtu': 1420 if local < 2 else 1280, 'private_key': keys[local]['PrivateKey'], 'peers': [peer]}
            if listen is not None:
                endpoint['listen_port'] = listen
            else:
                peer.update(address=dial[0], port=dial[1])
            if lower:
                endpoint['detour'] = lower
            return endpoint

        # Each peer can reach exactly its next service. WireGuard delivers
        # packets addressed to its own private interface as inner loopback.
        def peer_route(tag, network, address, port, local_port):
            return {'inbound': [tag], 'network': network, 'ip_cidr': [address + '/32'], 'port': [port],
                    'action': 'route', 'outbound': 'local', 'override_address': '127.0.0.1', 'override_port': local_port}

        entry, exit_ip = '198.18.1.1', '198.18.2.1'
        peers = {'endpoints': [wireguard('first', entry, 0, 1, '198.18.1.2/32', listen=entry_port),
                               wireguard('last', exit_ip, 2, 3, '198.18.2.2/32', listen=exit_port)],
                 'inbounds': [{**inbound, 'tag': 'middle', 'listen': '127.0.0.1', 'listen_port': middle_port}],
                 'outbounds': [{'type': 'direct', 'tag': 'local'}],
                 'route': {'rules': [peer_route('first', 'udp', '127.0.0.1', middle_port, middle_port),
                                     peer_route('middle', 'udp', exit_ip, exit_port, exit_port),
                                     peer_route('last', 'tcp', '127.0.0.1', 8787, target_port), {'action': 'reject'}]}}
        client = {'endpoints': [wireguard('entry', '198.18.1.2', 1, 0, entry + '/32', dial=('127.0.0.1', entry_port)),
                                wireguard('exit', '198.18.2.2', 3, 2, exit_ip + '/32', dial=(exit_ip, exit_port), lower='via-proxy')],
                  'inbounds': [{'type': 'direct', 'tag': 'probe', 'listen': '127.0.0.1', 'listen_port': client_port,
                                'network': 'tcp', 'override_address': exit_ip, 'override_port': 8787}],
                  'outbounds': [{**outbound, 'tag': 'via-proxy', 'detour': 'entry', 'server': entry, 'server_port': middle_port}],
                  'route': {'final': 'exit'}}
        # Each benchmark listener reaches one authenticated HTTP fixture only
        # through its corresponding native prefix. WG endpoints deliver locally
        # addressed TCP to loopback. HY2 preserves the inner destination.
        if protocol == 'shadowsocks':
            peers['route']['rules'].insert(1, peer_route('first', 'tcp', '127.0.0.1', middle_port, middle_port))
        client['route']['rules'] = []
        for i, (role, peer, address, delivered, outbound) in enumerate((
                ('entry', 'first', entry, '127.0.0.1', 'entry'),
                ('intermediate', 'middle', '10.79.0.1', '10.79.0.1', 'via-proxy'),
                ('exit', 'last', exit_ip, '127.0.0.1', 'exit'))):
            listen, service = lanes[i]
            tag = 'measure-' + role
            client['inbounds'].append({'type': 'direct', 'tag': tag, 'listen': '127.0.0.1', 'listen_port': listen,
                                       'network': 'tcp', 'override_address': address, 'override_port': 8788})
            client['route']['rules'].append({'inbound': [tag], 'action': 'route', 'outbound': outbound})
            peers['route']['rules'].insert(-1, peer_route(peer, 'tcp', delivered, 8788, service))
        if middle_tcp is not None:
            middle_tcp.close()
        for s in sockets:
            if s is not target:
                s.close()
        processes = []
        for name, config in (('peers', peers), ('client', client)):
            path = work / (name + '.json')
            path.write_text(json.dumps(config), encoding='utf-8')
            child = subprocess.Popen([binary, 'run', '-c', path], env=env)
            scope.callback(stop, child)
            processes.append(child)
        deadline = time.monotonic() + 10
        while all(child.poll() is None for child in processes) and time.monotonic() < deadline:
            try:
                tunnel = scope.enter_context(socket.create_connection(('127.0.0.1', client_port), timeout=1))
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise RuntimeError('Three-hop native traffic probe could not open its client')
        challenge, response = os.urandom(48), os.urandom(48)
        tunnel.settimeout(15)
        tunnel.sendall(challenge)
        with target.accept()[0] as received:
            received.settimeout(5)
            with received.makefile('rb') as stream:
                if stream.read(len(challenge)) != challenge:
                    raise ValueError('Three-hop native upload payload changed')
            received.sendall(response)
        with tunnel.makefile('rb') as stream:
            if stream.read(len(response)) != response:
                raise ValueError('Three-hop native download payload changed')
        print(f'Native WireGuard through {protocol} to WireGuard passed both payload directions', flush=True)
        receipt = run(['go', 'test', '-count=1', '-v', '-run', '^TestMeasuresActualSeparateHopBytesAndLatency$',
                       './internal/hopmeasure'], cwd=ROOT,
                      env={**env, 'ROUTERVPN_SMOKE_HOP_PORTS': json.dumps(lanes)}, timeout=180)
        print(receipt, flush=True)
        if any(receipt.count(f'{role}: 6 authenticated responses, median ') != 1
               for role in ('entry', 'intermediate', 'exit')):
            raise ValueError(f'Native {protocol} run omitted a per-hop measurement receipt')


def smoke_engine(binary, policy, env):
    output = run([binary, 'version'], env=env, timeout=20)
    if not output.startswith('sing-box version '+marker(policy)+'\n'):
        raise ValueError('Native engine version differs from its build receipt')
    help_text = run([binary, 'routervpn-external', '--help'], env=env, timeout=20)
    if '--runtime-dir' not in help_text or '--session' not in help_text:
        raise ValueError('Native engine omitted the external session command')
    if sys.platform == 'linux' and platform.machine() in ('x86_64', 'amd64'):
        for protocol in ('hysteria2', 'shadowsocks'):
            smoke_wireguard_proxy_wireguard(binary, env, protocol)



def publish_native_bundle(stage, destination):
    original = stage.lstat()
    if stage.is_symlink() or not stage.is_dir():
        raise ValueError('Native staging bundle is not an owned directory')
    deadline = time.monotonic() + 20
    while True:
        if not os.path.samestat(original, stage.lstat()) or destination.exists() or destination.is_symlink():
            raise ValueError('Native bundle publication source or destination changed')
        try:
            os.replace(stage, destination)
            return
        except PermissionError as error:
            # Windows can retain a short-lived image/scanner handle after the
            # captured smoke process has exited. Preserve the same verified
            # directory and never replace an existing destination on retry.
            if os.name != 'nt' or getattr(error, 'winerror', None) not in (5, 32, 33) or time.monotonic() >= deadline:
                raise
            time.sleep(0.2)

def build(target, destination, *, source=None, xray=None, pq=None, cache=None, tor_compiled=None, dnssec_compiled=None):
    env, policy = environment(target, compiler=True), digest()
    host = ('darwin' if platform.system() == 'Darwin' else platform.system().lower())+'/'+{
        'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64', 'ARM64': 'arm64'}.get(platform.machine(), '')
    if target.startswith('windows/'):
        env = GO_SOCKETS.environment(env=env)
    destination = Path(destination).absolute()
    if destination.is_symlink():
        raise ValueError('Refusing a linked native runtime destination')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and any(destination.iterdir()):
        reuse(destination, target, policy, env)
        if target == host:
            smoke_engine(destination/binary_name(target), policy, env)
        print('Reused verified complete native runtime '+target, flush=True)
        return destination
    if run(['go', 'env', 'GOVERSION'], env=env) != TOOLCHAIN:
        raise ValueError('Incorrect pinned native Go compiler')
    with tempfile.TemporaryDirectory(prefix='.routervpn-native-', dir=destination.parent) as temp:
        temp = Path(temp)
        if source is None:
            source = temp/'core'
            checkout(source, 'https://github.com/SagerNet/sing-box.git', PIN)
        if xray is None:
            xray = temp/'xray'
            checkout(xray, 'https://github.com/XTLS/Xray-core.git', POLICY.XRAY.XRAY_PIN)
        source, xray = Path(source).resolve(), Path(xray).resolve()
        pristine(source, PIN)
        pristine(xray, POLICY.XRAY.XRAY_PIN)
        if pq is None:
            pq = temp/'pq'
            PQ.build(target, pq, cache or ROOT/'dist/.native-pq-cache')
        pq = Path(pq).absolute()
        pq_receipt = PQ.verify(pq, target)
        prepare_native_sources(source, xray, env)
        # Only the verified build-owned archive and rustc's bounded native
        # dependency names enter the linker command. No user profile does.
        platform_flags = shlex.split(env['CGO_LDFLAGS']) if target.startswith('darwin/') else []
        if target.startswith('windows/'):
            # LLVM-MinGW also ships libunwind.dll.a. Select its static compiler
            # runtime so the delivered engine cannot depend on the build PATH.
            platform_flags.append('-static')
        env['CGO_LDFLAGS'] = shlex.join([*platform_flags, '-L'+str(pq), *pq_receipt['native_static_libs']])
        stage = temp/'bundle'
        stage.mkdir()
        binary = stage/binary_name(target)
        stage_cronet(source, stage, target, env)
        if target.startswith('linux/'):
            validator = DNSSEC.build(target, temp/'dnssec-bundle', compiled=dnssec_compiled, env=env)
            for name in DNSSEC.names(target):
                shutil.copyfile(validator/name, stage/name)
        ldflags = '-s -w -buildid= -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version='+marker(policy)
        if target.startswith('linux/'):
            validator_library = payload(regular(stage/DNSSEC.LIBRARY, DNSSEC.bound(DNSSEC.LIBRARY, target)))
            ldflags += ' -X main.routerVPNDNSSECSHA='+validator_library['sha256']+' -X main.routerVPNDNSSECBytes='+str(validator_library['size'])
        if library_name(target):
            library = payload(regular(stage/library_name(target), MAX_LIBRARY))
            native_loader = source/'cmd/sing-box/routervpn_native_library.go'
            if native_loader.exists() or native_loader.is_symlink():
                raise ValueError('Unowned native library loader in the disposable core')
            native_loader.write_bytes((ROOT/'mobile/desktop/native_library.go.tmpl').read_bytes())
            ldflags += ' -X main.routerVPNCronetSHA='+library['sha256']+' -X main.routerVPNCronetBytes='+str(library['size'])
        run(['go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false', '-tags='+','.join(tags(target)),
             '-ldflags='+ldflags, '-o', binary, './cmd/sing-box'], cwd=source, env=env)
        check_target(binary, target, env)
        for source_name, name in (('LICENSE', 'SING-BOX-LICENSE'),
                                  ('routervpn-amnezia-LICENSE.txt', 'AMNEZIA-LICENSE'),
                                  ('routervpn-xray-LICENSE.txt', 'XRAY-LICENSE')):
            (stage/name).write_bytes(regular(source/source_name, MAX_LICENSE))
        stage_pq_licenses(stage, env)
        stage_pt_notices(stage)
        tor = TOR.build(target, temp/'tor-bundle', compiled=tor_compiled,
                        cache=ROOT/'dist/.tor-source-cache')
        for name in TOR.VERIFY.names(target):
            shutil.copyfile(tor/name, stage/name)
        (stage/TOR.VERIFY.binary_name(target)).chmod(0o755)
        files = {name: payload(regular(stage/name, payload_bound(name, target)))
                 for name in expected_names(target)}
        receipt = {**receipt_fields(target, policy), **files[binary.name], 'files': files}
        (stage/'NATIVE-RUNTIME.json').write_text(json.dumps(receipt, sort_keys=True, indent=2)+'\n')
        binary.chmod(0o755)
        reuse(stage, target, policy, env)
        if target == host:
            smoke_engine(binary, policy, env)
        if destination.exists():
            destination.rmdir()
        publish_native_bundle(stage, destination)
    print('Built complete pinned native runtime '+target+' '+policy, flush=True)
    return destination



def validate_android_native_tun(connected, before, during, uid, client_address, private_address):
    """Bind captured native Builder input to the original app and kernel TUN."""
    import ipaddress
    vpn = connected.get('vpn', {})
    attempts = connected.get('service', {}).get('attempts', [])
    configured = vpn.get('tun_configuration')
    if (not isinstance(configured, dict) or set(configured) != {'mtu', 'addresses', 'dns', 'routes', 'excluded_routes'}
            or len(attempts) != 2 or configured != attempts[1].get('tun_configuration')
            or type(configured.get('mtu')) is not int or configured['mtu'] != 1280 or vpn.get('mtu') != 1280
            or configured.get('excluded_routes') != [] or vpn.get('owner_uid') != uid
            or type(vpn.get('network')) is not int or vpn['network'] <= 0
            or vpn.get('wg_client_address') != client_address or vpn.get('selected_private_dns') != private_address
            or vpn.get('default_ipv4_route') is not True or vpn.get('default_ipv6_route') is not True):
        raise ValueError('The Android TUN differs from its original native configuration or application owner')
    for key, maximum in (('addresses', 16), ('dns', 16), ('routes', 64)):
        values = configured.get(key)
        if type(values) is not list or not 1 <= len(values) <= maximum or any(type(value) is not str for value in values):
            raise ValueError('The captured Android native TUN has an invalid '+key+' set')
    addresses = {ipaddress.ip_interface(value) for value in configured['addresses']}
    dns = {ipaddress.ip_address(value) for value in configured['dns']}
    routes = {ipaddress.ip_network(value) for value in configured['routes']}
    if (len(addresses) != len(configured['addresses']) or len(dns) != len(configured['dns'])
            or {value.version for value in addresses} != {4, 6}
            or not {ipaddress.ip_network('0.0.0.0/0'), ipaddress.ip_network('::/0')} <= routes):
        raise ValueError('The original full-device Android TUN address, DNS or route coverage changed')
    index, name = vpn.get('ifindex'), vpn.get('interface')
    if (type(index) is not int or index <= 0 or type(name) is not str or not re.fullmatch(r'tun[0-9]+', name)
            or any(row['index'] == index or row['name'] == name for row in before['interfaces'])
            or len([row for row in during['interfaces'] if row['index'] == index and row['name'] == name and row['mtu'] == 1280]) != 1):
        raise ValueError('Independent Android kernel TUN identity differs from the original native service')
    actual_addresses, kernel_link_local = set(), set()
    for row in during['address_rows']:
        if re.match(r'^[0-9]+: '+re.escape(name)+r'\s', row):
            match = re.fullmatch(r'([0-9]+): '+re.escape(name)+r'\s+(inet6?)\s+(\S+)\s+(.+)', row)
            if match is None or int(match[1]) != index:
                raise ValueError('The original kernel TUN address row lost its captured interface owner')
            address = ipaddress.ip_interface(match[3])
            if (address.version != (6 if match[2] == 'inet6' else 4)
                    or '%' in match[3] or address in actual_addresses):
                raise ValueError('The original kernel TUN address has a different family, scope, or repeated identity')
            actual_addresses.add(address)
            if address in addresses:
                continue
            # Linux addr_gen_mode 2/3 creates a stable-privacy link-local in
            # addition to Builder addresses. Keep its exact observed identity;
            # it is admitted only with its own kernel on-link route below.
            # https://docs.kernel.org/networking/ip-sysctl.html
            detail = match[4]
            detail_fields = detail.split()
            if (address.version != 6 or address.network != ipaddress.ip_network('fe80::/64')
                    or address.ip == address.network.network_address
                    or detail_fields[:2] != ['scope', 'link'] or detail_fields.count('scope') != 1
                    or detail_fields.count('stable-privacy') != 1
                    or re.search(r'\b(?:tentative|optimistic|dadfailed|deprecated|temporary|dynamic)\b', detail)
                    or re.search(r'\bvalid_lft forever preferred_lft forever\s*$', detail) is None):
                raise ValueError('Independent Android kernel address is neither configured nor a ready generated link-local')
            kernel_link_local.add(address)
    if len(kernel_link_local) > 1 or actual_addresses != addresses | kernel_link_local:
        raise ValueError('Independent Android kernel addresses differ from the native Builder and original generated link-local')
    generated_prefixes = {value.network for value in kernel_link_local}
    configured_v6_prefixes = {value.network for value in addresses if value.version == 6}
    configured_ips = {value.ip for value in addresses}
    generated_ips, generated_hosts = {value.ip for value in kernel_link_local}, set()
    actual_routes, generated_routes, configured_kernel_tables = set(), set(), set()
    configured_kernel_prefixes = set()
    for family in (4, 6):
        for row in during['route'+str(family)+'_rows']:
            if not re.search(r'\bdev '+re.escape(name)+r'(?:\s|$)', row):
                continue
            fields = row.split()
            if (fields.count('dev') != 1 or fields[fields.index('dev')+1] != name
                    or {'via', 'nexthop', 'nhid', 'encap'} & set(fields)):
                raise ValueError('The original kernel TUN route acquired a gateway or different forwarding path')
            attributes = {}
            for key, default in (('proto', None), ('table', 'main')):
                attributes[key] = default if key not in fields else (fields[fields.index(key)+1]
                        if fields.count(key) == 1 and fields.index(key)+1 < len(fields) else None)
            prefix = fields[0]
            if prefix == 'local' and family == 6:
                local = ipaddress.ip_network(fields[1])
                if local.network_address.is_link_local and local.network_address not in configured_ips:
                    if (local.prefixlen != 128 or local.network_address not in generated_ips
                            or attributes['proto'] != 'kernel' or attributes['table'] not in ('local', '255')):
                        raise ValueError('The generated Android link-local host route lost its exact address owner')
                    generated_hosts.add(local.network_address)
            if prefix in ('local', 'broadcast', 'multicast'):
                continue
            if prefix == 'default':
                prefix = '0.0.0.0/0' if family == 4 else '::/0'
            route = ipaddress.ip_network(prefix)
            if route.version != family:
                raise ValueError('The original kernel TUN route changed address family')
            actual_routes.add(route)
            if route in generated_prefixes or route in configured_v6_prefixes:
                protocol, table = attributes['proto'], attributes['table']
                if route in generated_prefixes:
                    if protocol != 'kernel' or table is None:
                        raise ValueError('The generated Android link-local lost its original direct kernel route')
                    generated_routes.add((route, table))
                elif protocol == 'kernel' and table is not None:
                    configured_kernel_tables.add(table)
                    configured_kernel_prefixes.add(route)
    # Require every configured route/address-derived subnet plus the one
    # independently observed generated link-local subnet. Its route must share
    # the one unambiguous original kernel table containing every configured
    # IPv6 on-link subnet; paired insertions into another table remain invalid.
    if (actual_routes != routes | {value.network for value in addresses} | generated_prefixes
            or generated_hosts != generated_ips
            or {route for route, _ in generated_routes} != generated_prefixes
            or (generated_prefixes and (len(configured_kernel_tables) != 1
                or configured_kernel_prefixes != configured_v6_prefixes))
            or any(table not in configured_kernel_tables for _, table in generated_routes)):
        raise ValueError('Independent Android kernel routes differ from the native Builder and original generated link-local')


class AndroidConnectionQualification:
    """One original emulator, normal app controls and OS VPN Settings UI.

    The same-run APK is never rebuilt or replaced. App-private files contain
    observation phases only; VPN policy uses the Settings UI and no alternate
    VPN start/import API is used. Emergency process shutdown is containment and
    cannot replace the app's original service/descriptor join receipt.
    """
    package = 'com.eabusham.routervpn'
    traffic_package = 'com.eabusham.routervpn.traffic'
    serial = 'emulator-5556'
    name = 'routervpn-connect'

    def __init__(self, apk, work, evidence, run_id, command, publish, result, deadline, logs):
        self.apk, self.work, self.evidence, self.run = apk, work, evidence, run_id
        self.command, self.publish, self.result, self.deadline, self.logs = command, publish, result, deadline, logs
        self.owners, self.phases = [], {}
        self.installed = self.app_started = self.settings_changed = self.restored = False
        self.original_settings = self.before = self.final = None
        self.sdk = Path(os.environ['ANDROID_HOME']).resolve(strict=True)
        self.adb_path = self.sdk/'platform-tools/adb'
        self.emulator_path = self.sdk/'emulator/emulator'
        self.env = os.environ.copy()
        user = work/'android-user'
        user.mkdir(mode=0o700)
        (user/'avd').mkdir(mode=0o700)
        (user/'keys').mkdir(mode=0o700)
        self.env.update(ANDROID_USER_HOME=str(user), ANDROID_EMULATOR_HOME=str(user),
                        ANDROID_AVD_HOME=str(user/'avd'), ANDROID_SERIAL=self.serial,
                        ANDROID_ADB_SERVER_PORT='5038', ADB_SERVER_SOCKET='tcp:127.0.0.1:5038',
                        ADB_VENDOR_KEYS=str(user/'keys'))
        self.adb_prefix = [self.adb_path, '-H', '127.0.0.1', '-P', '5038', '-s', self.serial]
        self.emulator = self.adb_server = None
        self.traffic_uid = None
        self.traffic_pending = False
        self.root_observation = False
        self.private_shell = ['shell', 'run-as', self.package, 'sh']
        self.result['android_traffic_probes'] = []

    def adb(self, *args, timeout=20, input_data=None, inspection=None):
        if inspection is not None:
            return self.command(self.adb_prefix+list(args), timeout, env=self.env, input_data=input_data,
                                android_inspection=inspection)
        return self.command(self.adb_prefix+list(args), timeout, env=self.env, input_data=input_data)

    def spawn(self, role, argv):
        log = (self.evidence/(role+'.log')).open('xb')
        self.logs.append(log)
        child = subprocess.Popen([str(v) for v in argv], cwd=self.work, env=self.env,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 start_new_session=True)
        owner = {'role': role, 'child': child, 'pidfd': None, 'pgid': child.pid}
        self.owners.append(owner)  # retain the original handle before fallible pidfd acquisition
        self.result['processes'].append({'role': role, 'pid': child.pid})
        owner['pidfd'] = os.pidfd_open(child.pid)
        return child

    def start(self):
        import xml.etree.ElementTree as ET
        if sys.platform != 'linux' or platform.machine().lower() not in ('x86_64', 'amd64') or not hasattr(os, 'pidfd_open'):
            raise ValueError('Actual x86_64 Linux emulator ownership is required')
        if not os.access('/dev/kvm', os.R_OK | os.W_OK):
            raise ValueError('Actual emulator KVM access is unavailable')
        for path in (self.adb_path, self.emulator_path, self.sdk/'cmdline-tools/latest/bin/avdmanager'):
            if not path.is_file():
                raise ValueError('An actual Android SDK prerequisite is unavailable')
        spec = importlib.util.spec_from_file_location('routervpn_android_delivery_gate', ROOT/'android/verify-delivery.py')
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        receipt = verifier.load_receipt(self.apk, os.environ['GITHUB_SHA'])
        # Verify the shipped APK again with the same delivery verifier. No
        # signing key or substitute debug build is provided to this job.
        metadata = verifier.delivery_metadata(self.apk, os.environ['GITHUB_SHA'])
        badging = self.command([self.sdk/'build-tools/36.0.0/aapt', 'dump', 'badging', self.apk], 60, env=self.env)
        signatures = self.command([self.sdk/'build-tools/36.0.0/apksigner', 'verify', '--verbose', '--print-certs', self.apk], 60, env=self.env)
        verified = verifier.verified_receipt(metadata, badging, signatures, True, metadata['variant'],
                                             metadata['version_code'], metadata['certificate_sha256'], False)
        with self.apk.open('rb') as stream:
            verified['apk_sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
        verified['apk_size'] = self.apk.stat().st_size
        if verified != receipt:
            raise ValueError('Original Android delivery changed during admission')
        self.result['android_delivery'] = receipt
        raw = self.command([self.sdk/'cmdline-tools/latest/bin/apkanalyzer', 'manifest', 'print', self.apk], 30, env=self.env)
        manifest = ET.fromstring(raw)
        ns = '{http://schemas.android.com/apk/res/android}'
        app = manifest.find('application')
        if manifest.get('package') != self.package or app is None:
            raise ValueError('The exact APK has no original application identity')
        debuggable = app.get(ns+'debuggable') == 'true'
        if debuggable != (receipt['variant'] == 'debug'):
            raise ValueError('The delivered variant and actual application debug flag disagree')
        self.root_observation = not debuggable
        self.result['android_private_observation'] = 'owned-rootable-emulator' if self.root_observation else 'debug-run-as'
        services = [s for s in app.findall('service') if any(a.get(ns+'name') == 'android.net.VpnService'
                    for f in s.findall('intent-filter') for a in f.findall('action'))]
        names = [s.get(ns+'name', '') for s in services]
        if not any(n in ('.LayeredVpnService', self.package+'.LayeredVpnService') for n in names):
            raise ValueError('The merged APK lacks the original native VpnService')
        if any(s.get(ns+'permission') != 'android.permission.BIND_VPN_SERVICE' or
               any(m.get(ns+'name') == 'android.net.VpnService.SUPPORTS_ALWAYS_ON' and m.get(ns+'value') == 'false'
                   for m in s.findall('meta-data')) for s in services):
            raise ValueError('The merged APK is not eligible for genuine Android Always-on VPN')
        self.result['merged_vpn_services'] = names
        self.command([self.sdk/'cmdline-tools/latest/bin/avdmanager', 'create', 'avd', '-n', self.name,
                      '-p', Path(self.env['ANDROID_AVD_HOME'])/(self.name+'.avd'),
                      '-k', 'system-images;android-35;google_apis;x86_64'], 60, env=self.env, input_data=b'no\n')
        # These fixed loopback ports must belong only to the new original
        # server/emulator. No existing adb server or emulator is adopted.
        for port in (5038, 5556, 5557):
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', port))
        self.adb_server = self.spawn('android-adb-server', [self.adb_path, '-L', 'tcp:localhost:5038', 'nodaemon', 'server'])
        end = time.monotonic()+10
        while True:
            if self.adb_server.poll() is not None:
                raise ValueError('The original adb server exited before emulator startup')
            try:
                with socket.create_connection(('127.0.0.1', 5038), 0.2):
                    break
            except OSError:
                if time.monotonic() >= end:
                    raise ValueError('The original adb server did not become available')
                time.sleep(0.05)
        self.emulator = self.spawn('android-emulator', [self.emulator_path, '-avd', self.name, '-port', '5556',
                '-no-window', '-no-audio', '-no-snapshot', '-no-boot-anim', '-gpu', 'swiftshader'])
        self.adb('wait-for-device', timeout=120)
        end = min(self.deadline-430, time.monotonic()+360)
        while self.adb('shell', 'getprop', 'sys.boot_completed', timeout=5) != '1':
            if self.emulator.poll() is not None or time.monotonic() >= end:
                raise ValueError('The original emulator did not boot within its setup budget')
            time.sleep(1)
        if self.adb('shell', 'getprop', 'ro.build.version.sdk') != '35':
            raise ValueError('The actual emulator API differs from the captured fixture')
        if self.root_observation:
            for name, expected in (('ro.boot.qemu', '1'), ('ro.debuggable', '1'),
                                   ('ro.build.type', 'userdebug'), ('ro.hardware', 'ranchu')):
                if self.adb('shell', 'getprop', name) != expected:
                    raise ValueError('Release observation requires the original rootable emulator image')
            self.adb('root', timeout=30)
            self.adb('wait-for-device', timeout=30)
            if self.adb('shell', 'id', '-u') != '0':
                raise ValueError('The owned emulator did not admit root private observation')
        self.adb('shell', 'input', 'keyevent', 'KEYCODE_WAKEUP')
        self.adb('shell', 'wm', 'dismiss-keyguard')
        display=self.adb('shell','wm','size')
        match=re.fullmatch(r'Physical size: ([0-9]+)x([0-9]+)',display)
        if not match or min(map(int,match.groups()))<240:
            raise ValueError('The original emulator display dimensions are unavailable')
        self.display=tuple(map(int,match.groups()))
        self.original_settings = self.settings()
        if self.original_settings != {'package': '', 'lockdown': False, 'allowlist': ''}:
            raise ValueError('The fresh original emulator already has a VPN policy owner')
        underlay_deadline = min(end, time.monotonic()+60)
        # The disposable emulator is a Wi-Fi-only fixture. Use the Android
        # radio policy rather than waiting for a default data subscription:
        # API35 can finish loading its SIM with defaultDataSubId still -1.
        # Both the radio policy and actual link/route state are read back below.
        preparation = {'completed':False,'steps':[]}
        self.result['android_underlay_preparation'] = preparation
        for step, args, expected in (
                ('device-provisioned',('shell','settings','get','global','device_provisioned'), '1'),
                ('disable-cellular-radio',('shell','cmd','connectivity','airplane-mode','enable'), ''),
                ('enable-wifi',('shell','cmd','wifi','set-wifi-enabled','enabled'), '')):
            observation = {'step':step,'command_completed':False}
            preparation['steps'].append(observation)
            while True:
                remaining = underlay_deadline-time.monotonic()
                if remaining<=0:
                    raise ValueError('Wi-Fi emulator preparation exceeded its bound: '+step)
                value = self.adb(*args,timeout=min(20,remaining))
                observation.update(command_completed=True,matched=value==expected)
                if value==expected:
                    break
                if step=='device-provisioned' and value=='0':
                    time.sleep(min(1,max(0,underlay_deadline-time.monotonic())))
                    continue
                raise ValueError('Wi-Fi emulator preparation was not acknowledged: '+step)
        preparation['completed']=True
        # A fully empty, administratively DOWN adapter remains in the complete
        # stable baseline. Radio settings and every physical row must also return.
        underlay = previous = accepted = None
        stable = observations = 0
        stable_since = None
        startup_started = time.monotonic()
        wifi_retries, next_wifi_retry = 0, startup_started + 2
        startup = {'snapshots': []}
        self.result['android_underlay_startup'] = startup
        while time.monotonic() < underlay_deadline:
            if self.emulator.poll() is not None:
                raise ValueError('The original emulator exited before network readiness')
            startup['elapsed_seconds'] = time.monotonic()-startup_started
            observed = self.snapshot('startup', persist=False, deadline=underlay_deadline)
            # Keep only the last two original readbacks. This evidence never
            # supplies readiness and performs no additional device query.
            raw_startup = json.dumps(observed,sort_keys=True,separators=(',',':')).encode()
            observation = {'elapsed_seconds':time.monotonic()-startup_started,
                           'bytes':len(raw_startup),'sha256':hashlib.sha256(raw_startup).hexdigest(),
                           'evaluated':False,'accepted':False}
            if len(raw_startup)<=262144:
                observation['snapshot']=observed
            else:
                observation['snapshot_unavailable']='readback-bound'
            startup['snapshots'].append(observation)
            del startup['snapshots'][:-2]
            startup['elapsed_seconds']=observation['elapsed_seconds']
            if time.monotonic() >= underlay_deadline:
                break
            observations += 1
            names = sorted(row['name'] for row in observed['interfaces'] if row['name'] in ('eth0', 'wlan0'))
            ready, inactive = [], []
            for interface in names:
                identity = [row for row in observed['interfaces'] if row['name']==interface]
                links = [row for row in observed['link_rows'] if re.match(
                    r'^[0-9]+: '+re.escape(interface)+r'(?:@[^: ]+)?:', row)]
                if len(identity)!=1 or len(links)!=1:
                    continue
                link = re.fullmatch(r'([0-9]+): '+re.escape(interface)+
                                    r'(?:@[^: ]+)?: <([^>]+)> mtu ([0-9]+) .*', links[0])
                states = re.findall(r'\bstate ([A-Z]+)\b', links[0])
                if (not link or len(states)!=1 or identity[0]['link_type']!='ether'
                        or re.findall(r'\blink/(\S+)', links[0])!=['ether']
                        or (int(link[1]),int(link[3]))!=(identity[0]['index'],identity[0]['mtu'])):
                    continue
                flags = set(link[2].split(','))
                if len(flags)!=len(link[2].split(',')) or not flags<={'BROADCAST','MULTICAST','UP','LOWER_UP'}:
                    continue
                rows = [row for row in observed['address_rows']
                        if re.match(r'^[0-9]+: '+re.escape(interface)+r'(?:@[^: ]+)?\s', row)]
                all_routes = [row for row in observed['route4_rows']+observed['route6_rows']
                              if re.search(r'\bdev\s+'+re.escape(interface)+r'(?:\s|@|$)', row)]
                if states[0]=='DOWN' and flags=={'BROADCAST','MULTICAST'} and not rows and not all_routes:
                    inactive.append(interface)
                    continue
                addresses = [match[1] for row in rows for match in re.finditer(
                    r'\binet (10\.0\.2\.[0-9]{1,3})/[0-9]+\b', row)
                    if 2 < int(match[1].rsplit('.',1)[1]) < 255]
                routes = [row for row in observed['route4_rows'] if re.match(
                    r'^default(?:\s+via\s+10\.0\.2\.2)?\s+dev\s+'+re.escape(interface)+r'\b', row)]
                if (states[0]=='UP' and {'UP','LOWER_UP'}<=flags and len(addresses)==1 and routes and not any(
                        re.search(r'\b(?:tentative|optimistic|dadfailed)\b', row) for row in rows)):
                    ready.append({'interface':interface,'address':addresses[0],'route':routes[0]})
            current = json.dumps(self.network_identity(observed),sort_keys=True,separators=(',',':'))
            observation.update(evaluated=True,observations=observations,interfaces=sorted(set(names)),
                               ready_interfaces=sorted({row['interface'] for row in ready}),
                               inactive_interfaces=inactive,
                               cellular_radio_disabled=observed['airplane_mode']=='1',
                               settings_equal=observed['settings']==self.original_settings,
                               topology_equal_previous=current==previous)
            if (len(ready)==1 and ready[0]['interface']=='wlan0' and len(ready)+len(inactive)==len(names)
                    and observed['airplane_mode']=='1' and observed['settings']==self.original_settings):
                if current == previous:
                    stable += 1
                else:
                    stable, stable_since = 1, time.monotonic()
                previous = current
                observation.update(stable_observations=stable,stable_seconds=time.monotonic()-stable_since)
                if stable>=3 and time.monotonic()-stable_since>=2:
                    underlay, accepted = ready[0], observed
                    observation['accepted']=True
                    self.result['android_underlay_readiness']={
                        'interfaces':names,'inactive_interfaces':inactive,
                        'observations':observations,'stable_observations':stable,
                        'stable_seconds':time.monotonic()-stable_since,
                        'topology_sha256':hashlib.sha256(current.encode()).hexdigest()}
                    break
            else:
                previous, stable, stable_since = None, 0, None
                observation.update(stable_observations=0,stable_seconds=0)
                # Airplane-mode delivery is asynchronous and can turn Wi-Fi
                # off after its first enable. Retry within the same deadline;
                # only subsequent complete network readbacks grant readiness.
                remaining = underlay_deadline-time.monotonic()
                if (observed['airplane_mode']=='1' and not any(row['interface']=='wlan0' for row in ready)
                        and wifi_retries<5 and time.monotonic()>=next_wifi_retry and remaining>0):
                    wifi_retries += 1
                    preparation['wifi_enable_retries'] = wifi_retries
                    if self.adb('shell','cmd','wifi','set-wifi-enabled','enabled',timeout=min(10,remaining))!='':
                        raise ValueError('Wi-Fi emulator enable retry was not acknowledged')
                    next_wifi_retry = time.monotonic()+5
            if time.monotonic() < underlay_deadline:
                time.sleep(min(1,underlay_deadline-time.monotonic()))
        if accepted is None:
            raise ValueError('The original emulator network did not stabilize within setup')
        self.result['android_underlay'] = underlay
        self.before = accepted
        self.publish(self.evidence/'android-network-before.json',self.before)
        if not any(row['name'] == underlay['interface'] for row in self.before['interfaces']) or not any(
                row['address'] == underlay['address'] for row in self.before['addresses']):
            raise ValueError('The original emulator underlay changed before baseline capture')
        if any(row['link_type'] in {'none', '[65534]'} or
               ('tun' in row['name'] and row['link_type'] != 'ipip')
               for row in self.before['interfaces']):
            raise ValueError('The original emulator already has a TUN')
        self.adb('install', '--no-streaming', '-r', self.apk, timeout=90)
        self.installed = True
        if self.root_observation:
            packages = self.adb('shell', 'cmd', 'package', 'list', 'packages', '-U', '--user', '0', self.package)
            identity = re.fullmatch(r'package:' + re.escape(self.package) + r' uid:([0-9]+)', packages)
            if identity is None:
                raise ValueError('The installed release APK has no exact package UID')
            uid = identity[1]
            if not 10000 <= int(uid) < 20000:
                raise ValueError('The installed release package UID is outside the app range')
            if self.adb('shell', 'toybox', 'stat', '-c', '%u:%g', '/data/user/0/' + self.package) != uid + ':' + uid:
                raise ValueError('The installed release private directory differs from its package UID')
            self.private_shell = ['shell', 'su', uid + ',' + uid + ',' + uid, 'sh']
            if self.adb(*self.private_shell[:-1], 'id', '-u') != uid:
                raise ValueError('Private observation did not drop to the installed app UID')
        else:
            uid = self.adb('exec-out', 'run-as', self.package, 'id', '-u')
        if not uid.isascii() or not uid.isdecimal() or not 10000 <= int(uid) < 20000:
            raise ValueError('The exact installed APK has no private observation owner')
        self.result['android_app_uid'] = int(uid)
        self.install_traffic_probe()
        self.result['android_api'] = 35
        self.result['android_traffic_family'] = 'ipv4'
        return self.before

    def install_traffic_probe(self):
        """A separate ordinary UID is required: Android exempts the VPN app
        itself from always-on lockdown so it can establish its transport."""
        import zipfile
        source = ROOT/'android/qualification/traffic'
        build = self.work/'traffic-probe'
        build.mkdir(mode=0o700)
        classes, dex = build/'classes', build/'dex'
        classes.mkdir(mode=0o700);dex.mkdir(mode=0o700)
        android_jar = self.sdk/'platforms/android-36/android.jar'
        build_tools = self.sdk/'build-tools/36.0.0'
        if not android_jar.is_file() or any(not (build_tools/name).is_file() for name in ('aapt','d8','zipalign','apksigner')):
            raise ValueError('Pinned Android tools for the independent ordinary application are unavailable')
        sources = {name: hashlib.sha256(regular(source/name,65536)).hexdigest()
                   for name in ('AndroidManifest.xml','TrafficProbe.java')}
        self.command(['javac','-source','8','-target','8','-bootclasspath',android_jar,
                      '-d',classes,source/'TrafficProbe.java'],60,env=self.env)
        compiled = sorted(classes.rglob('*.class'))
        if not compiled or len(compiled)>16:
            raise ValueError('The independent traffic application has no bounded compiled source')
        self.command([build_tools/'d8','--min-api','29','--lib',android_jar,'--output',dex,*compiled],60,env=self.env)
        unsigned, aligned, apk, key = (build/name for name in ('unsigned.apk','aligned.apk','traffic.apk','key.p12'))
        self.command([build_tools/'aapt','package','-f','-M',source/'AndroidManifest.xml',
                      '-I',android_jar,'-F',unsigned],60,env=self.env)
        regular(dex/'classes.dex',1<<20)
        with zipfile.ZipFile(unsigned,'a',compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(dex/'classes.dex','classes.dex')
        signing_env=self.env.copy();signing_env['ROUTERVPN_PROBE_KEY_PASSWORD']=os.urandom(32).hex()
        self.command(['keytool','-genkeypair','-keystore',key,'-alias','qualification','-keyalg','RSA',
                      '-keysize','2048','-validity','1','-dname','CN=AI-Board-VPN traffic qualification',
                      '-storepass:env','ROUTERVPN_PROBE_KEY_PASSWORD','-keypass:env','ROUTERVPN_PROBE_KEY_PASSWORD'],60,env=signing_env)
        self.command([build_tools/'zipalign','-f','4',unsigned,aligned],60,env=self.env)
        self.command([build_tools/'apksigner','sign','--ks',key,'--ks-key-alias','qualification',
                      '--ks-pass','env:ROUTERVPN_PROBE_KEY_PASSWORD','--out',apk,aligned],60,env=signing_env)
        self.command([build_tools/'apksigner','verify',apk],60,env=self.env)
        if ('package:'+self.traffic_package) in self.adb('shell','pm','list','packages',self.traffic_package).splitlines():
            raise ValueError('The original emulator already has a traffic qualification application')
        self.adb('install','--no-streaming',apk,timeout=60)
        uid=self.adb('exec-out','run-as',self.traffic_package,'id','-u')
        if not uid.isascii() or not uid.isdecimal() or not 10000<=int(uid)<20000 or int(uid)==self.result['android_app_uid']:
            raise ValueError('The traffic probe is not an independent ordinary application UID')
        self.traffic_uid=int(uid)
        self.result['android_traffic_probe']={'package':self.traffic_package,'uid':self.traffic_uid,
            'apk_sha256':hashlib.sha256(regular(apk,2<<20)).hexdigest(),'source_sha256':sources,
            'permissions':['android.permission.INTERNET','android.permission.ACCESS_NETWORK_STATE']}

    def traffic_failure_snapshot(self, phase, kind, network):
        import ipaddress
        # Passive, failure-only readback. Keep the original failed probe pending;
        # these observations cannot acknowledge its process/socket retirement.
        captured={'phase':phase,'kind':kind,'network':network,'net_id':network>>32,
                  'app_uid':self.result['android_app_uid'],'ordinary_uid':self.traffic_uid}
        self.result['android_traffic_failure_network']=captured
        end=min(self.deadline-30,time.monotonic()+6)
        commands=(('rules4',('shell','ip','-4','rule','show')),
                  ('rules6',('shell','ip','-6','rule','show')),
                  ('resolver',('shell','dumpsys','dnsresolver')),
                  ('resolver_log',('shell','logcat','-d','-v','threadtime','-t','256',
                                   '-s','resolv:I','*:S')))
        for label, argv in commands:
            if time.monotonic()>=end:
                captured[label]={'unavailable':'original-budget'}
                continue
            try:
                raw=self.adb(*argv,timeout=min(2,end-time.monotonic()))
                if len(raw.encode())>262144:
                    captured[label]={'unavailable':'readback-bound'}
                    continue
                value={'bytes':len(raw.encode()),'sha256':hashlib.sha256(raw.encode()).hexdigest()}
                if label.startswith('rules'):
                    words={'from','to','all','lookup','table','fwmark','uidrange','iif','oif','not',
                           'unreachable','prohibit','blackhole','throw','local','main','default',
                           'legacy_system','legacy_network','priority','pref','suppress_prefixlength',
                           'ipproto','sport','dport','tcp','udp','icmp','icmpv6','lo'}
                    rows=[]
                    for line in raw.splitlines()[:128]:
                        tokens=[]
                        for token in line.split()[:48]:
                            allowed=token in words or re.fullmatch(r'(?:[0-9]+:|[0-9]+(?:[-/][0-9]+)?|0x[0-9a-f]+(?:/0x[0-9a-f]+)?|(?:tun|eth|wlan|dummy)[0-9]{1,4})',token)
                            if not allowed and re.fullmatch(r'[0-9a-fA-F:./]+',token):
                                try:ipaddress.ip_network(token,strict=False);allowed=True
                                except ValueError:pass
                            tokens.append(token if allowed else '<redacted>')
                        rows.append(' '.join(tokens))
                    value['rows']=rows
                    value['truncated']=len(raw.splitlines())>128
                elif label=='resolver':
                    # The shell cannot find dnsresolver under Android's SELinux
                    # policy. That response is not an empty DNS configuration.
                    if raw=="Can't find service: dnsresolver":
                        value['unavailable']='service-not-found'
                        captured[label]=value
                        continue
                    if not any(re.fullmatch(r'NetId: [0-9]+',line.strip()) for line in raw.splitlines()):
                        value['unavailable']='unrecognized-resolver-dump'
                        captured[label]=value
                        continue
                    # Retain numeric resolver configuration/statistics for this
                    # original netId, never search domains, query names or TLS names.
                    value.update(network_found=False,servers=[])
                    active=False
                    for line in raw.splitlines():
                        line=line.strip()
                        header=re.fullmatch(r'NetId: ([0-9]+)',line)
                        if header:
                            active=int(header[1])==captured['net_id']
                            value['network_found']|=active
                            continue
                        if not active:continue
                        if line=='No DNS servers defined':value['no_dns_servers']=True
                        if re.fullmatch(r'getDnsInfo\(\) failed for netid [0-9]+',line):value['readback_failed']=True
                        mode=re.fullmatch(r'Private DNS mode: (off|opportunistic|strict)',line,re.I)
                        if mode:value['private_dns_mode']=mode[1].lower()
                        server=re.fullmatch(r'([0-9a-fA-F:.]+) (<no data>|<no stats>|\(-?[0-9]+, -?[0-9]+, -?[0-9]+, -?[0-9]+, -?[0-9]+, -?[0-9]+ms, -?[0-9]+s\)(?: BROKEN)?)',line)
                        if server and len(value['servers'])<16:
                            try:address=str(ipaddress.ip_address(server[1]))
                            except ValueError:continue
                            value['servers'].append({'address':address,'statistics':server[2]})
                else:
                    # AOSP logs six unsigned context fields, without the query
                    # name or application PID. Attribute only a unique matching
                    # UID/netId context and event on the same resolver PID/TID.
                    entries=[]
                    malformed=False
                    for line in raw.splitlines():
                        if not line or re.fullmatch(r'-{9} beginning of (main|system|crash)',line):
                            continue
                        row=re.fullmatch(r'[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} +([1-9][0-9]{0,9}) +([1-9][0-9]{0,9}) +([VDIWEF]) +resolv *: (.*)',line)
                        if not row or max(int(row[1]),int(row[2]))>2147483647:
                            malformed=True
                            break
                        entries.append((int(row[1]),int(row[2]),row[3],row[4]))
                    if malformed or len(entries)>=256:
                        value['unavailable']='unrecognized-log-format' if malformed else 'log-window-full'
                    else:
                        contexts=[]
                        for index,entry in enumerate(entries):
                            match=re.fullmatch(r'GetAddrInfoHandler::run: \{([0-9]{1,10}) ([0-9]{1,10}) ([0-9]{1,10}) ([0-9]{1,10}) ([0-9]{1,10}) ([0-9]{1,10})\}',entry[3])
                            if not match or entry[2]!='I':
                                continue
                            numbers=tuple(int(v) for v in match.groups())
                            if max(numbers)<=4294967295 and numbers[4]==self.traffic_uid:
                                contexts.append((index,entry,numbers))
                        if len(contexts)!=1:
                            value['unavailable']='unmatched-context' if not contexts else 'ambiguous-context'
                        else:
                            index,entry,numbers=contexts[0]
                            owned=[(i,row) for i,row in enumerate(entries) if row[:2]==entry[:2]]
                            # Any extra record on that thread could be an earlier,
                            # later or interleaved request. Do not infer its cause.
                            if len(owned)>2 or owned[0][0]!=index:
                                value['unavailable']='ambiguous-thread'
                            else:
                                value['context']=dict(zip(('app_netid','app_mark','dns_netid','dns_mark','uid','flags'),numbers))
                                value['resolver_pid'],value['resolver_tid']=entry[:2]
                                if numbers[2]!=captured['net_id']:
                                    value['unavailable']='network-mismatch'
                                elif len(owned)==1:
                                    value['unavailable']='query-outcome-unavailable'
                                else:
                                    _,event=owned[1]
                                    if event[2]=='I' and event[3]=='GetAddrInfoHandler::run: network access blocked':
                                        value['event']='network-access-blocked'
                                    elif event[2]=='E' and event[3]==f'GetAddrInfoHandler::run: from UID {self.traffic_uid}, max concurrent queries reached':
                                        value['event']='query-limit'
                                    else:
                                        value['unavailable']='ambiguous-event'
                captured[label]=value
            except Exception as failure:
                captured[label]={'unavailable':'timeout' if isinstance(failure,subprocess.TimeoutExpired) else 'readback-failed'}

    def traffic_probe(self, phase, kind, expected, network=0):
        if self.traffic_uid is None or self.traffic_pending or phase not in ('before','strict-refused','connected','loss','disconnected','restored') or kind not in ('control','private'):
            raise ValueError('The ordinary application probe lost its original phase or owner')
        fixture={'schema':1,'run_id':self.run,'phase':phase,'kind':kind,'uid':self.traffic_uid,
                 'private_address':self.traffic_private,'payload_sha256':self.traffic_payload,
                 'port':self.traffic_control_port if kind=='control' else 8787,
                 'expected':expected,'network':network}
        encoded=base64.b64encode(json.dumps(fixture,sort_keys=True,separators=(',',':')).encode()).decode()
        self.traffic_pending=True
        try:
            raw=self.adb('shell','am','instrument','-w','-r','-e','fixture',encoded,
                         self.traffic_package+'/.TrafficProbe',timeout=20)
        except Exception:
            self.traffic_failure_snapshot(phase,kind,network)
            raise
        rows=re.findall(r'^INSTRUMENTATION_RESULT: routervpn_probe=([A-Za-z0-9+/=]+)$',raw,re.M)
        if len(rows)!=1 or not re.search(r'^INSTRUMENTATION_CODE: -1$',raw,re.M):
            raise ValueError('The original ordinary application produced no completed probe')
        value=json.loads(base64.b64decode(rows[0],validate=True),object_pairs_hook=unique_object)
        if not isinstance(value,dict):
            raise ValueError('The ordinary application probe returned an unknown receipt')
        # A failed traffic result still owns its original instrumentation
        # process. Admit that identity separately before observing retirement;
        # malformed or foreign receipts cannot discharge the pending owner.
        if (type(value.get('schema')) is not int or value['schema']!=1 or value.get('run_id')!=self.run
                or value.get('phase')!=phase or value.get('kind')!=kind
                or type(value.get('uid')) is not int or value['uid']!=fixture['uid']
                or type(value.get('network')) is not int or value['network']!=network
                or type(value.get('pid')) is not int or value['pid']<=0):
            self.result['android_traffic_probe_failure']=value
            self.traffic_failure_snapshot(phase,kind,network)
            raise ValueError('The ordinary application probe lost its original receipt identity')
        original_pid, original_uid = value['pid'], fixture['uid']
        end=min(self.deadline,time.monotonic()+10)
        try:
            if (value.get('status')!='passed' or value.get('socket_closed') is not True or value.get('received') is not expected
                    or type(value.get('socket_connected')) is not bool or expected and value['socket_connected'] is not True
                    or phase=='disconnected' and value['socket_connected'] is not False
                    or (value.get('response_sha256')!=self.traffic_payload if expected else 'response_sha256' in value)
                    or value.get('dns_nonce') is not (phase=='connected' and kind=='private')):
                self.result['android_traffic_probe_failure']=value
                self.traffic_failure_snapshot(phase,kind,network)
                raise ValueError('The original ordinary application did not prove its traffic and socket retirement')
            admission=value.get('network_admission')
            admitted=('network_admission' not in value)
            if network:
                admitted=(isinstance(admission,dict)
                    and set(admission)=={'uid','network','startup_completed','first_blocked','elapsed_ms','admitted'}
                    and type(admission['uid']) is int and admission['uid']==original_uid
                    and type(admission['network']) is int and admission['network']==network
                    and admission['startup_completed'] is True and admission['admitted'] is True
                    and type(admission['first_blocked']) is bool
                    and type(admission['elapsed_ms']) is int and 0<=admission['elapsed_ms']<=5000)
            if not admitted:
                self.result['android_traffic_probe_failure']=value
                self.traffic_failure_snapshot(phase,kind,network)
                raise ValueError('The original ordinary application did not prove UID network-policy admission')
        finally:
            # Instrumentation.finish retires its own process even on failed
            # DNS/traffic. Observe the captured PID and the entire original
            # UID set, without adopting or killing a replacement process.
            retirement_stage='process-inventory'
            try:
                while True:
                    processes=self.adb('shell','ps','-A','-o','PID,UID,NAME',timeout=min(5,max(0.1,end-time.monotonic())))
                    lines=processes.splitlines()
                    if len(lines)<2 or lines[0].split()!=['PID','UID','NAME']:
                        raise ValueError('The ordinary application process inventory is unavailable')
                    present=False
                    for row in lines[1:]:
                        fields=row.split()
                        if len(fields)!=3 or not fields[0].isdecimal() or not fields[1].isdecimal():
                            raise ValueError('The ordinary application process inventory is unrecognized')
                        if int(fields[0])==original_pid or int(fields[1])==original_uid:
                            present=True
                    if not present:
                        break
                    if time.monotonic()>=end:
                        retirement_stage='original-owner-present'
                        raise ValueError('The original ordinary application has not retired')
                    time.sleep(0.05)
                value['process_retired']=True
                self.traffic_pending=False
            except BaseException:
                value['process_retired']=False
                value['process_retirement_failure']=retirement_stage
                self.result['android_traffic_probe_failure']=value
                raise
        self.result['android_traffic_probes'].append(value)
        self.publish(self.evidence/('android-traffic-'+phase+'-'+kind+'.json'),value)
        return value

    def settings(self, deadline=None):
        raw = {}
        for key in ('always_on_vpn_app', 'always_on_vpn_lockdown', 'always_on_vpn_lockdown_whitelist'):
            timeout=20 if deadline is None else min(20,deadline-time.monotonic())
            if timeout<=0:
                raise ValueError('Original Android VPN settings observation exceeded its bound')
            raw[key]=self.adb('shell','settings','get','secure',key,timeout=timeout)
        self.result.setdefault('android_settings_readbacks', []).append(raw)
        if raw['always_on_vpn_lockdown'] not in ('null', '0', '1'):
            raise ValueError('Android returned an unknown lockdown state')
        return {'package': '' if raw['always_on_vpn_app'] == 'null' else raw['always_on_vpn_app'],
                'lockdown': raw['always_on_vpn_lockdown'] == '1',
                'allowlist': '' if raw['always_on_vpn_lockdown_whitelist'] == 'null' else raw['always_on_vpn_lockdown_whitelist']}

    @staticmethod
    def network_identity(value):
        # Retain every raw field and row. Only positive finite countdowns are
        # equivalent; forever and zero/expired remain distinct observations.
        result=dict(value)
        result['address_rows']=[re.sub(r'\b((?:valid_lft|preferred_lft)\s+)[1-9][0-9]*sec\b',
                                      r'\1<positive-finite-sec>',row) for row in value['address_rows']]
        result['route6_rows']=[re.sub(r'\b(expires\s+)[1-9][0-9]*sec\b',
                                     r'\1<positive-finite-sec>',row) for row in value['route6_rows']]
        return result

    def snapshot(self, phase, *, persist=True, deadline=None):
        def observe(args, detail):
            timeout=20 if deadline is None else min(5,deadline-time.monotonic())
            if timeout<=0:
                raise ValueError('Original Android network observation exceeded its setup bound')
            return self.adb(*args,timeout=timeout,inspection=(phase,detail))
        links = observe(('shell', 'ip', '-o', 'link'), 'links')
        addresses = observe(('shell', 'ip', '-o', 'addr', 'show'), 'addresses')
        routes4 = observe(('shell', 'ip', '-4', 'route', 'show', 'table', 'all'), 'routes4')
        routes6 = observe(('shell', 'ip', '-6', 'route', 'show', 'table', 'all'), 'routes6')
        mobile_data = observe(('shell','settings','get','global','mobile_data'), 'mobile-data')
        if mobile_data not in ('null','0','1'):
            raise ValueError('Original emulator mobile-data state is not recognized')
        airplane_mode = observe(('shell','settings','get','global','airplane_mode_on'), 'airplane-mode')
        if airplane_mode not in ('0','1'):
            raise ValueError('Emulator radio policy is not recognized')
        interfaces = []
        for line in links.splitlines():
            match = re.match(r'([0-9]+): ([^:@ ]+)(?:@[^: ]+)?:.*\bmtu ([0-9]+)', line)
            link_types = re.findall(r'\blink/(\S+)', line)
            if not match or len(link_types) != 1:
                raise ValueError('Actual Android interface output is not recognized')
            interfaces.append({'index': int(match[1]), 'name': match[2], 'mtu': int(match[3]),
                               'link_type': link_types[0]})
        prefixes = []
        for line in (routes4+'\n'+routes6).splitlines():
            words = line.split()
            if not words:
                continue
            value = words[1] if words[0] in ('local', 'broadcast', 'unreachable', 'throw', 'blackhole', 'prohibit') and len(words)>1 else words[0]
            prefixes.append({'prefix': value})
        result = {'interfaces': sorted(interfaces,key=lambda row:row['index']),
                  'addresses': [{'address': match[1]} for match in re.finditer(r'\binet ([0-9.]+)/[0-9]+', addresses)],
                  'routes': sorted(prefixes,key=lambda row:row['prefix']),
                  'link_rows': sorted(links.splitlines()), 'address_rows': sorted(addresses.splitlines()),
                  'route4_rows': sorted(routes4.splitlines()), 'route6_rows': sorted(routes6.splitlines()),
                  'mobile_data': mobile_data, 'airplane_mode': airplane_mode,
                  'settings': self.settings(deadline)}
        if persist:
            self.publish(self.evidence/('android-network-'+phase+'.json'),result)
        return result

    def ui(self):
        import xml.etree.ElementTree as ET
        self.adb('shell', 'uiautomator', 'dump', '--compressed', '/data/local/tmp/routervpn-connect-ui.xml', timeout=20)
        raw = self.adb('exec-out', 'cat', '/data/local/tmp/routervpn-connect-ui.xml')
        if len(raw) > 512*1024:
            raise ValueError('Actual Android UI hierarchy exceeded its bound')
        self.last_ui = raw
        return ET.fromstring(raw)

    def tap_node(self, node):
        match = re.fullmatch(r'\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]',node.get('bounds',''))
        if not match or node.get('enabled') != 'true':
            raise ValueError('The actual Android control is unavailable')
        x1,y1,x2,y2 = map(int,match.groups())
        if x2<=x1 or y2<=y1:
            raise ValueError('The actual Android control has empty bounds')
        self.adb('shell','input','tap',str((x1+x2)//2),str((y1+y2)//2))

    def find(self, text=None, description=None, resource=None, root=None):
        root = self.ui() if root is None else root
        rows = [n for n in root.iter('node') if (text is None or n.get('text')==text) and
                (description is None or n.get('content-desc')==description) and
                (resource is None or n.get('resource-id')==resource) and n.get('enabled')=='true']
        if len(rows)>1:
            raise ValueError('The actual Android control is ambiguous')
        return rows[0] if rows else None

    def scroll_home_controls(self, root, earlier, deadline):
        panes=[n for n in root.iter('node') if n.get('package')==self.package and
               n.get('class')=='android.widget.ScrollView' and n.get('enabled')=='true' and
               n.get('scrollable')=='true']
        if not panes:
            return False
        if len(panes)!=1:
            raise ValueError('The actual Android Home control pane is ambiguous')
        match=re.fullmatch(r'\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]',panes[0].get('bounds',''))
        if not match:
            raise ValueError('The actual Android Home control pane has invalid bounds')
        x1,y1,x2,y2=map(int,match.groups())
        width,height=self.display
        if not (0<=x1<x2<=width and 0<=y1<y2<=height and x2-x1>=8 and y2-y1>=8):
            raise ValueError('The actual Android Home control pane is outside the captured display')
        remaining=deadline-time.monotonic()
        if remaining<=0:
            return False
        x=(x1+x2)//2
        top,bottom=y1+(y2-y1)//4,y2-(y2-y1)//4
        # A visible gesture only; mode and Connect still require their real controls.
        self.adb('shell','input','swipe',str(x),str(top if earlier else bottom),
                 str(x),str(bottom if earlier else top),'350',timeout=min(20,remaining))
        return True

    def tap(self, text=None, description=None, resource=None, timeout=20):
        end = min(self.deadline-100,time.monotonic()+timeout)
        while True:
            root=self.ui()
            node=self.find(text,description,resource,root=root)
            if node is not None:
                self.tap_node(node)
                return
            if time.monotonic()>=end:
                raise ValueError('The required normal Android control did not appear')
            if text in ('Connect','Disconnect') and description is None and resource is None:
                self.scroll_home_controls(root,True,end)
            time.sleep(0.1)

    def foreground(self):
        self.adb('shell','am','start','-W','-n',self.package+'/.ProductActivity')

    def private_script(self, script, *, publication=None):
        inspection=(publication,'phase-publication') if publication is not None else None
        directory = 'cd /data/user/0/' + self.package + '\n' if self.root_observation else ''
        return self.adb(*self.private_shell, input_data=('set -eu\n'+directory+script+'\n').encode(),
                        inspection=inspection)

    def private_phase_paths(self, phase):
        if phase not in ('fixture','peer-stopped','settings-restored','cancel',
                         'armed','strict-refused','connected','loss','disconnected','result'):
            raise ValueError('Unknown Android private phase')
        uid=self.result.get('android_app_uid')
        if type(uid) is not int or uid<=0:
            raise ValueError('The original Android app UID is missing')
        return """rv_android_dir=files/android-connect
rv_android_json=$rv_android_dir/@PHASE@.json
rv_android_ready=$rv_android_dir/@PHASE@.ready
test ! -L files
rv_android_directory=$(toybox stat -c '%d:%i:%f:%u' "$rv_android_dir")
case "$rv_android_directory" in *:41c0:@UID@) ;; *) exit 1 ;; esac
rv_android_check_payload() {
    rv_android_payload=$(toybox stat -c '%d:%i:%f:%u:%h:%s' "$rv_android_json")
    rv_android_size=${rv_android_payload##*:}
    case "$rv_android_payload" in *:8180:@UID@:1:"$rv_android_size") ;; *) exit 1 ;; esac
    test "$rv_android_size" -ge 2
    test "$rv_android_size" -le 32768
}
rv_android_check_ready() {
    rv_android_marker=$(toybox stat -c '%d:%i:%f:%u:%h:%s' "$rv_android_ready")
    case "$rv_android_marker" in *:8180:@UID@:1:0) ;; *) exit 1 ;; esac
}
""".replace('@UID@',str(uid)).replace('@PHASE@',phase)

    def publish_device(self, phase, value):
        if phase not in ('fixture','peer-stopped','settings-restored','cancel'):
            raise ValueError('Unknown Android observation phase')
        path=self.work/('android-'+phase+'.json')
        self.publish(path,value)
        # Only the empty exclusive marker publishes the completed private bytes.
        # A partial unmarked payload remains owned and cannot be overwritten.
        payload=path.read_bytes()
        encoded=base64.b64encode(payload).decode('ascii')
        script='umask 077\nset -C\n'
        if phase=='fixture':
            script+='mkdir -p -m 700 files\ntest ! -e files/android-connect\ntest ! -L files/android-connect\nmkdir -m 700 files/android-connect\n'
        script+=self.private_phase_paths(phase)
        script+=('test ! -e "$rv_android_json"\ntest ! -L "$rv_android_json"\n'
                 'test ! -e "$rv_android_ready"\ntest ! -L "$rv_android_ready"\n'
                 "printf '%s' '"+encoded+"' | base64 -d > \"$rv_android_json\"\n"
                 'chmod 600 "$rv_android_json"\nrv_android_check_payload\n'
                 'test "$rv_android_size" -eq '+str(len(payload))+'\n'
                 'toybox fsync "$rv_android_json"\n'
                 'rv_android_hash=$(toybox sha256sum "$rv_android_json")\n'
                 'test "${rv_android_hash%% *}" = '+hashlib.sha256(payload).hexdigest()+'\n'
                 'test "$rv_android_payload" = "$(toybox stat -c \'%d:%i:%f:%u:%h:%s\' "$rv_android_json")"\n'
                 'test "$rv_android_directory" = "$(toybox stat -c \'%d:%i:%f:%u\' "$rv_android_dir")"\n')
        if self.root_observation:
            # Keep the marker unpublished while root restores standard app
            # SELinux labels. Files are created under the actual app UID.
            script += ': > "$rv_android_ready.pending"\n'
            self.private_script(script, publication=phase)
            self.adb('shell', 'restorecon', '-RF', '/data/user/0/' + self.package + '/files')
            script = self.private_phase_paths(phase)
            script += ('test ! -e "$rv_android_ready"\ntest ! -L "$rv_android_ready"\n'
                       'rv_android_pending=$(toybox stat -c \'%d:%i:%f:%u:%h:%s\' "$rv_android_ready.pending")\n'
                       'case "$rv_android_pending" in *:8180:' + str(self.result['android_app_uid']) + ':1:0) ;; *) exit 1 ;; esac\n'
                       'mv -n "$rv_android_ready.pending" "$rv_android_ready"\n'
                       'test ! -e "$rv_android_ready.pending"\nrv_android_check_payload\nrv_android_check_ready\n')
        else:
            script += ': > "$rv_android_ready"\nrv_android_check_ready\n'
        self.private_script(script,publication=phase)

    def phase(self, phase):
        if phase not in ('armed','strict-refused','connected','loss','disconnected','result'):
            raise ValueError('Unknown actual Android result phase')
        script=self.private_phase_paths(phase)
        script+=('if test ! -e "$rv_android_ready" && test ! -L "$rv_android_ready"; then printf missing; exit 0; fi\n'
                 'rv_android_check_ready\nrv_android_check_payload\ncat "$rv_android_json"\n'
                 'test "$rv_android_payload" = "$(toybox stat -c \'%d:%i:%f:%u:%h:%s\' "$rv_android_json")"\n'
                 'test "$rv_android_marker" = "$(toybox stat -c \'%d:%i:%f:%u:%h:%s\' "$rv_android_ready")"\n'
                 'test "$rv_android_directory" = "$(toybox stat -c \'%d:%i:%f:%u\' "$rv_android_dir")"\n')
        raw=self.private_script(script)
        if raw=='missing':
            return None
        if len(raw.encode())>32768:
            raise ValueError('Actual Android phase exceeded its bound')
        value=json.loads(raw,object_pairs_hook=unique_object)
        if type(value.get('schema')) is not int or value.get('schema')!=1 or value.get('run_id')!=self.run or value.get('phase')!=phase:
            raise ValueError('Actual Android phase lost its original run identity')
        if phase in self.phases and self.phases[phase]!=value:
            raise ValueError('An original Android phase changed after publication')
        if phase not in self.phases:
            self.phases[phase]=value
            self.publish(self.evidence/('android-connect-'+phase+'.json'),value)
        return value

    def wait_phase(self, phase, timeout=60, cleanup=False):
        end=min(self.deadline-(15 if cleanup else 100),time.monotonic()+timeout)
        while time.monotonic()<end:
            if self.emulator is None or self.emulator.poll() is not None:
                raise ValueError('The original emulator exited before app evidence')
            value=self.phase(phase)
            if value is not None:
                return value
            if phase!='result':
                failed=self.phase('result')
                if failed is not None:
                    raise ValueError('The original Android observer failed at '+str(failed.get('failure_stage','unknown')))
            time.sleep(0.2)
        raise ValueError('Actual Android phase exceeded its original bound: '+phase)

    def settings_screen(self):
        # Return to the real list even when its existing task is on app details.
        self.adb('shell','am','start','-W','--activity-clear-top','-a','android.settings.VPN_SETTINGS')
        self.tap(description='Settings')

    def wait_settings(self, expected):
        # An input tap does not publish the OS callback's completed policy write.
        # Observe only; never repeat the original switch or confirmation action.
        end=min(self.deadline-15,time.monotonic()+20)
        while time.monotonic()<end:
            if self.emulator is None or self.emulator.poll() is not None:
                raise ValueError('The original emulator exited before VPN policy readback')
            actual=self.settings(deadline=end)
            if actual['package'] not in ('',self.package) or actual['allowlist']!='':
                raise ValueError('The original Android VPN policy owner changed')
            if actual==expected:
                return
            if time.monotonic()<end:
                time.sleep(min(0.1,end-time.monotonic()))
        raise ValueError('Original Android VPN settings did not settle within their bound')

    def set_switch(self, label, wanted):
        root=self.ui()
        label_node=self.find(text=label,root=root)
        if label_node is None:
            raise ValueError('The actual VPN Settings control is absent: '+label)
        parents={child:parent for parent in root.iter() for child in parent}
        node=label_node
        matches=[]
        while node in parents:
            node=parents[node]
            matches=[n for n in node.iter('node') if n.get('checkable')=='true']
            if matches:
                break
        if len(matches)!=1 or matches[0].get('enabled')!='true':
            raise ValueError('The actual VPN Settings switch is ambiguous or disabled')
        state=matches[0].get('checked')=='true'
        if state==wanted:
            return
        self.settings_changed=True
        self.tap_node(matches[0])
        # AOSP may present a normal confirmation dialog for enabling lockdown.
        # Only its actual positive button is clicked, never a secure-settings write.
        root=self.ui()
        positive=self.find(resource='android:id/button1',root=root)
        if positive is not None:
            words=' '.join(n.get('text','') for n in root.iter('node'))
            recognized='Block connections without VPN' in words or 'Always-on VPN' in words
            if not recognized and label=='Block connections without VPN' and wanted is True:
                title=self.find(resource='com.android.settings:id/alertTitle',root=root)
                message=self.find(resource='android:id/message',root=root)
                cancel=self.find(resource='android:id/button2',root=root)
                recognized=(all(n is not None and n.get('package')=='com.android.settings'
                                for n in (label_node,matches[0],title,message,positive,cancel)) and
                            title.get('text')=='Require VPN connection?' and
                            message.get('text')=="When this setting is on, you won't have an internet connection until the VPN successfully connects" and
                            positive.get('text')=='Turn on' and cancel.get('text')=='Cancel' and
                            all(n.get('class')=='android.widget.Button' and n.get('clickable')=='true'
                                for n in (positive,cancel)))
            if not recognized:
                raise ValueError('Unexpected Android VPN policy confirmation')
            self.tap_node(positive)

    def enable_lockdown(self):
        self.settings_screen()
        self.set_switch('Always-on VPN',True)
        self.set_switch('Block connections without VPN',True)
        self.wait_settings({'package':self.package,'lockdown':True,'allowlist':''})
        self.foreground()

    def restore_settings(self):
        if self.original_settings is None:
            return
        if self.settings()!=self.original_settings:
            self.settings_screen()
            self.set_switch('Block connections without VPN',False)
            self.set_switch('Always-on VPN',False)
        self.wait_settings(self.original_settings)
        self.foreground()
        self.restored=True

    def arm(self,bundle,node_id,private,client,host,body_hash,control_port):
        if self.deadline-time.monotonic()<400:
            raise ValueError('Android setup left insufficient original app/cleanup budget')
        self.traffic_private,self.traffic_payload,self.traffic_control_port=private,body_hash,control_port
        self.traffic_probe('before','control',True)
        source=json.dumps(bundle,sort_keys=True,separators=(',',':')).encode()
        bundle_path=self.work/('routervpn-connect-'+self.run+'.json')
        fd=os.open(bundle_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(source);stream.flush();os.fsync(stream.fileno())
        download='/sdcard/Download/'+bundle_path.name
        self.adb('push',bundle_path,download)
        self.adb('shell','am','broadcast','-a','android.intent.action.MEDIA_SCANNER_SCAN_FILE','-d','file://'+download)
        fixture={'schema':1,'kind':'routervpn-android-connect','run_id':self.run,
                 'bundle_sha256':hashlib.sha256(source).hexdigest(),'node_proof_id':node_id,
                 'private_address':private,'client_address':client,'dns_host':host,
                 'payload_sha256':body_hash,'control_port':control_port,'logical_mode':'base-raw'}
        self.publish_device('fixture',fixture)
        self.app_started=True
        self.foreground()
        self.wait_phase('armed',30)
        # Navigate the actual in-app Add Router menu and Android's document picker.
        # There is no broadcast, intent extra or private store write for import.
        if self.find(text='Add Router') is None:
            expand=self.find(description='Expand connection controls')
            if expand is not None:
                self.tap_node(expand)
        for _ in range(4):
            button=self.find(text='Add Router')
            if button is not None:
                self.tap_node(button);break
            width,height=self.display
            self.adb('shell','input','swipe',str(width//2),str(height*4//5),str(width//2),str(height*2//5),'350')
        else:
            # Observe the last original swipe before declaring its control absent.
            button=self.find(text='Add Router')
            if button is None:
                raise ValueError('Normal Add Router control is unavailable')
            self.tap_node(button)
        self.tap(text='Import Router bundle file')
        self.tap(description='Show roots')
        self.tap(text='Downloads')
        self.tap(text=bundle_path.name)
        end=time.monotonic()+30
        while True:
            root=self.ui()
            spinners=[n for n in root.iter('node') if n.get('class')=='android.widget.Spinner' and
                      any(c.get('text') in ('SMART AUTO — recommended','AUTO — first proven path','Raw tunnel') for c in n.iter('node'))]
            if len(spinners)==1:
                self.tap_node(spinners[0]);break
            if time.monotonic()>=end:
                raise ValueError('Normal captured mode selector is unavailable after import')
            if not spinners:
                later=any(n.get('package')==self.package and n.get('text') in
                          ('DNS','Speed','Nodes','Router nodes','Add Router','Add custom','Help') for n in root.iter('node'))
                self.scroll_home_controls(root,later,end)
            time.sleep(0.1)
        self.tap(text='Raw tunnel')
        self.tap(text='Connect')
        end=time.monotonic()+20
        while True:
            consent=self.ui()
            button=self.find(resource='android:id/button1',root=consent)
            if button is not None and button.get('package')=='com.android.vpndialogs':
                self.tap_node(button);break
            if time.monotonic()>=end:
                raise ValueError('The actual Android VPN consent dialog did not appear')
            time.sleep(0.1)
        self.wait_phase('strict-refused',60)
        if self.settings()!=self.original_settings:
            raise ValueError('Strict refusal changed the OS VPN settings')
        self.traffic_probe('strict-refused','control',True)
        self.enable_lockdown()
        self.tap(text='Connect')
        return self.wait_phase('connected',60)

    def capture(self, phase):
        if phase not in ('connected','disconnected'):
            raise ValueError('Unknown Android capture phase')
        remote='/data/local/tmp/routervpn-connect-'+phase+'.png'
        self.adb('shell','screencap','-p',remote)
        path=self.evidence/('android-'+phase+'.png')
        self.adb('pull',remote,path)
        raw=regular(path,16*1024*1024)
        if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('The original Android screenshot is not a PNG')
        self.result.setdefault('android_captures',[]).append({'phase':phase,'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)})

    def remaining_group_observation(self, owner):
        # Failure evidence only. This never replaces the original killpg result,
        # joins a different process, or turns containment into service cleanup.
        observed = {'pgid': owner['pgid'], 'members': [], 'entries_examined': 0,
                    'unreadable': 0, 'truncated': False}
        with os.scandir('/proc') as entries:
            for entry in entries:
                if observed['entries_examined'] >= 4096:
                    observed['truncated'] = True
                    break
                observed['entries_examined'] += 1
                if not entry.name.isascii() or not entry.name.isdecimal():
                    continue
                try:
                    with open(entry.path+'/stat', 'rb') as stream:
                        raw = stream.read(8193)
                    end = raw.rfind(b')')
                    fields = raw[end+2:].split()
                    if len(raw) > 8192 or end < 1 or len(fields) < 20:
                        raise ValueError('Unrecognized bounded process stat')
                    pid = int(entry.name)
                    if int(raw.split(b' ', 1)[0]) != pid:
                        raise ValueError('Process stat identity changed')
                    if int(fields[2]) != owner['pgid']:
                        continue
                    state = fields[0].decode('ascii')
                    if len(state) != 1 or state not in 'RSDZTWtXxKPI':
                        raise ValueError('Unrecognized bounded process state')
                    observed['members'].append({'pid': pid, 'ppid': int(fields[1]),
                        'pgid': int(fields[2]), 'session_id': int(fields[3]),
                        'state': state, 'starttime_ticks': int(fields[19])})
                    if len(observed['members']) >= 32:
                        observed['truncated'] = True
                        break
                except FileNotFoundError:
                    continue  # exited during this passive observation
                except (OSError, ValueError, UnicodeError, IndexError):
                    observed['unreadable'] += 1
        observed['members'].sort(key=lambda value: value['pid'])
        return observed

    def close(self):
        import select
        failures=[]
        if self.traffic_pending:
            # Containment of a failed helper cannot become a successful traffic
            # or original process-retirement receipt.
            failures.append('ordinary-application-probe-incomplete')
            try:self.adb('shell','am','force-stop',self.traffic_package,timeout=10)
            except BaseException as failure:failures.append('ordinary-application-containment-'+type(failure).__name__)
        if self.app_started:
            try:
                self.final=self.phase('result')
                if self.final is None:
                    self.publish_device('cancel',{'schema':1,'run_id':self.run,'phase':'cancel'})
                    self.final=self.wait_phase('result',45,cleanup=True)
            except BaseException as failure:
                failures.append('app-original-'+type(failure).__name__)
            try:
                original_cleanup=bool(self.final and all(self.final.get(key) is True for key in
                                      ('cleanup_proved','worker_joined','supervisor_joined')))
                if self.settings()!=self.original_settings:
                    if not original_cleanup:
                        self.result['android_policy_restoration_withheld']=True
                        raise ValueError('Original service and observer retirement is unproved; retain OS lockdown')
                    self.restore_settings()
                else:
                    self.restored=True  # read-only equality; no policy change without original cleanup
                if 'android-network-after' not in self.result:
                    self.result['android-network-cleanup']=self.snapshot('cleanup')
            except BaseException as failure:
                failures.append('settings-restoration-'+type(failure).__name__)
        # Terminating the emulator is separate containment. It never supplies
        # the service/PFD/Network cleanup proof required above.
        # Every Popen is retained before pidfd acquisition or convenience-field
        # assignment. Retire those exact records even when either setup step failed.
        for owner in reversed(self.owners):
            role,child=owner['role'],owner['child']
            owner['joined']=False
            running=True
            try:running=child.poll() is None
            except BaseException as failure:failures.append(role+'-poll-'+type(failure).__name__)
            args={'android-emulator':('emu','kill'),'android-adb-server':('kill-server',)}.get(role)
            if running and args is not None:
                try:self.adb(*args,timeout=10)
                except BaseException as failure:failures.append(role+'-stop-'+type(failure).__name__)
            # This original owner's leader and group share one initial join budget.
            owner.setdefault('join_deadline_monotonic',time.monotonic()+10)
            try:
                child.wait(max(0.0,owner['join_deadline_monotonic']-time.monotonic()));owner['joined']=True
            except BaseException as failure:
                failures.append(role+'-join-'+type(failure).__name__)
                try:child.terminate()
                except BaseException as failure:failures.append(role+'-term-'+type(failure).__name__)
                try:
                    child.wait(5);owner['joined']=True
                except BaseException as failure:
                    failures.append(role+'-term-join-'+type(failure).__name__)
                    try:child.kill()
                    except BaseException as failure:failures.append(role+'-kill-'+type(failure).__name__)
                    try:
                        child.wait(5);owner['joined']=True
                    except BaseException as failure:failures.append(role+'-kill-join-'+type(failure).__name__)
        receipts=[]
        for owner in self.owners:
            child,fd=owner['child'],owner['pidfd']
            terminal=False
            if fd is not None:
                try:
                    poll=select.poll();poll.register(fd,select.POLLIN);terminal=bool(poll.poll(0))
                except BaseException as failure:failures.append(owner['role']+'-pidfd-'+type(failure).__name__)
            joined=owner.get('joined') is True
            group_empty=False
            try:
                while True:
                    try:os.killpg(owner['pgid'],0)
                    except ProcessLookupError:
                        group_empty=True
                        break
                    if not joined or not terminal:break
                    remaining=owner.get('join_deadline_monotonic',0.0)-time.monotonic()
                    if remaining<=0:break
                    time.sleep(min(0.05,remaining))
            except BaseException as failure:failures.append(owner['role']+'-group-'+type(failure).__name__)
            receipts.append({'role':owner['role'],'pid':child.pid,'joined':joined,'exit_code':child.returncode,
                             'pidfd_terminal':terminal,'original_group_empty':group_empty})
            if not group_empty and owner['role'] == 'android-emulator':
                try:
                    receipts[-1]['remaining_group_observation'] = self.remaining_group_observation(owner)
                except BaseException as observation_error:
                    receipts[-1]['remaining_group_observation'] = {'available': False,
                        'failure': type(observation_error).__name__}
            if not joined or not terminal or not group_empty:failures.append(owner['role']+'-original-owner-retained')
            if fd is not None and terminal:
                try:os.close(fd);owner['pidfd']=None
                except BaseException as failure:failures.append(owner['role']+'-pidfd-close-'+type(failure).__name__)
        if hasattr(self,'last_ui'):
            try:
                path=self.evidence/'android-last-ui.xml'
                fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(self.last_ui.encode())
            except BaseException as failure:failures.append('ui-receipt-'+type(failure).__name__)
        self.result['android_process_retirement']=receipts
        self.result['android_app_result']=self.final
        self.result['android_cleanup_errors']=failures
        self.result['android_original_service_cleanup_proved']=bool(self.final and all(self.final.get(key) is True for key in ('cleanup_proved','worker_joined','supervisor_joined')))
        self.result['android_containment_proved']=not failures and bool(receipts) and all(r['joined'] and r['pidfd_terminal'] and r['original_group_empty'] for r in receipts)
        return failures


def desktop_connect(package, family, evidence, android_apk=None):
    """One real packaged App/WG/system-TUN cycle on this native desktop."""
    import ipaddress
    import socketserver
    import stat
    import signal
    import ssl
    from urllib.parse import parse_qs, urlsplit

    windows = os.name == 'nt'
    android = family == 'android'
    if android and (sys.platform != 'linux' or android_apk is None):
        raise ValueError('The Android connection gate requires its exact APK and native Linux peer')
    if not android and ((windows and family not in ('windows', 'portable-windows')) or (
            not windows and (sys.platform != 'darwin' or family != 'macos'))):
        raise ValueError('The connection gate requires the actual native desktop')
    package = package.resolve(strict=True)
    evidence = evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    os.chmod(evidence, 0o700)
    run_id = uuid.uuid4().hex
    result = {'schema': 1, 'kind': 'routervpn-android-connect' if android else 'routervpn-desktop-connect', 'run_id': run_id,
              'family': family, 'status': 'failed', 'processes': [], 'cleanup_proved': False}
    app = peer = None
    peer_log_capture = None
    android_session = None
    witness_trust = {}
    workers, servers, logs = [], [], []
    command_children = []
    workers_stop = threading.Event()
    deadline_all = time.monotonic()+(900 if android else 360)
    phase_root = None
    counts, lock = Counter(), threading.Lock()
    error = None
    stage = 'preflight'
    windows_snapshot_source = windows_snapshot_sha256 = None

    def publish(path, value):
        data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
        if len(data) > 1 << 20:
            raise ValueError('Desktop connection JSON exceeded its bound')
        temporary = path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
        created = False
        publication_error = None
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, path)  # exclusive publication; never replace a prior phase
        except BaseException as failure:
            publication_error = failure
            raise
        finally:
            if created:
                try:
                    temporary.unlink(missing_ok=True)
                except BaseException as cleanup_error:
                    if publication_error is None:
                        raise
                    publication_error.add_note('Original publication temp retirement failed: '+type(cleanup_error).__name__)

    def read_json(path, limit=16384):
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError('Desktop connection phase is not an exclusive regular file')
        if not windows and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError('Desktop connection phase lost its private owner')
        with path.open('rb') as stream:
            captured = os.fstat(stream.fileno())
            if (captured.st_dev, captured.st_ino) != (info.st_dev, info.st_ino):
                raise ValueError('Desktop connection phase identity changed')
            value = json.loads(stream.read(limit+1), object_pairs_hook=unique_object)
        current = path.lstat()
        if (current.st_dev, current.st_ino, current.st_size) != (info.st_dev, info.st_ino, info.st_size):
            raise ValueError('Desktop connection phase changed during readback')
        return value

    def command(argv, timeout=20, inspection=None, env=None, input_data=None, android_inspection=None, owned_cleanup=False):
        # Fixed OS inspection / package commands only. The original child is
        # retained before wait, and every timeout joins that child before error.
        if inspection not in (None, 'before', 'during', 'after', 'cleanup'):
            raise ValueError('Unknown fixed desktop network inspection')
        if android_inspection is not None:
            fixed_android = {
                'links': ['shell', 'ip', '-o', 'link'],
                'addresses': ['shell', 'ip', '-o', 'addr', 'show'],
                'routes4': ['shell', 'ip', '-4', 'route', 'show', 'table', 'all'],
                'routes6': ['shell', 'ip', '-6', 'route', 'show', 'table', 'all'],
                'mobile-data': ['shell', 'settings', 'get', 'global', 'mobile_data'],
                'airplane-mode': ['shell', 'settings', 'get', 'global', 'airplane_mode_on'],
                'phase-publication': android_session.private_shell if android_session is not None else [],
            }
            if (not android or inspection is not None or android_session is None or
                    not isinstance(android_inspection, tuple) or len(android_inspection) != 2):
                raise ValueError('Unknown fixed Android inspection')
            phase, kind = android_inspection
            network = phase in ('startup', 'before', 'during', 'after', 'cleanup') and kind in ('links','addresses','routes4','routes6','mobile-data','airplane-mode')
            publication = (phase in ('fixture','peer-stopped','settings-restored','cancel') and
                           kind == 'phase-publication' and input_data is not None)
            if (not (network or publication) or kind not in fixed_android or
                    [str(v) for v in argv] != [str(v) for v in android_session.adb_prefix+fixed_android[kind]]):
                raise ValueError('Android inspection changed its original command owner')
        command_deadline = time.monotonic()+timeout if owned_cleanup else min(deadline_all, time.monotonic()+timeout)
        if inspection == 'before':
            command_deadline = min(command_deadline, deadline_all-280)
        if command_deadline <= time.monotonic():
            raise ValueError('Desktop inspection exhausted its original absolute budget')
        if input_data is not None and (not isinstance(input_data,bytes) or len(input_data)>8192):
            raise ValueError('Fixed command input exceeded its bound')
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics, tempfile.TemporaryFile() as supplied:
            if input_data is not None:
                supplied.write(input_data);supplied.seek(0)
            child = subprocess.Popen([str(v) for v in argv], stdout=output, env=env,
                                     stdin=supplied if input_data is not None else None,
                                     stderr=diagnostics if inspection is not None else subprocess.STDOUT)
            command_children.append(child)  # original handles survive every failed wait through final readback
            primary = None
            command_joined = False
            try:
                remaining = command_deadline-time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired([str(v) for v in argv], timeout)
                code = child.wait(remaining)
                command_joined = True
                if code != 0:
                    # This fixed compiler consumes only the public probe source.
                    # Preserve its bounded error instead of hiding SDK failures.
                    if (android and str(argv[0]) == 'javac' and
                            str(argv[-1]) == str(ROOT/'android/qualification/traffic/TrafficProbe.java')):
                        output.seek(0)
                        detail = output.read(4096).decode('utf-8', errors='replace')
                        raise ValueError('Android traffic probe compilation failed:\n'+detail)
                    raise ValueError('A fixed desktop inspection or installation command failed')
            except BaseException as failure:
                primary = failure
                signal_error = join_error = None
                if child.poll() is None:
                    try:
                        child.kill()
                    except BaseException as failure:
                        signal_error = failure
                try:
                    child.wait(5)
                    command_joined = True
                except BaseException as failure:
                    join_error = failure
                    result.setdefault('retained_command_pids', []).append(child.pid)
                if signal_error or join_error:
                    primary.add_note('Original inspection child retirement: signal='+str(type(signal_error).__name__ if signal_error else 'ok')+' join='+str(type(join_error).__name__ if join_error else 'ok'))
                raise
            finally:
                if inspection is not None:
                    try:
                        captured = {'schema': 1, 'phase': inspection, 'pid': child.pid,
                                    'exit_code': child.returncode, 'joined': child.returncode is not None,
                                    'timeout_seconds': timeout, 'observer_sha256': windows_snapshot_sha256, 'streams': {}}
                        for name, stream in (('stdout', output), ('stderr', diagnostics)):
                            size = stream.seek(0, os.SEEK_END)
                            stream.seek(0)
                            sample = stream.read(1 << 20)
                            target = evidence/('windows-network-'+inspection+'.'+name+'.log')
                            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                            with os.fdopen(fd, 'wb') as retained:
                                retained.write(sample)
                            captured['streams'][name] = {'bytes': size, 'retained_bytes': len(sample),
                                'truncated': size > len(sample), 'sha256': hashlib.sha256(sample).hexdigest()}
                        publish(evidence/('windows-network-'+inspection+'.json'), captured)
                    except BaseException as capture_error:
                        if primary is None:
                            raise
                        primary.add_note('Fixed network inspection evidence could not be retained: '+type(capture_error).__name__)
                if android_inspection is not None and primary is not None:
                    if not command_joined:
                        primary.add_note('Android inspection output was not read before original child join')
                    else:
                        try:
                            phase, kind = android_inspection
                            size = output.seek(0, os.SEEK_END)
                            output.seek(0)
                            sample = output.read(1 << 16)
                            prefix = 'android-observation-' if kind == 'phase-publication' else 'android-network-'
                            stem = prefix+phase+'-'+kind+'-failure'
                            target = evidence/(stem+'.log')
                            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                            with os.fdopen(fd, 'wb') as retained:
                                retained.write(sample)
                            captured = {'schema': 1, 'phase': phase, 'command': kind,
                                'pid': child.pid, 'exit_code': child.returncode, 'joined': True,
                                'timeout_seconds': timeout, 'stream': 'combined-stdout-stderr',
                                'bytes': size, 'retained_bytes': len(sample), 'truncated': size > len(sample),
                                'sha256': hashlib.sha256(sample).hexdigest()}
                            publish(evidence/(stem+'.json'), captured)
                            key = 'android_failed_observation_publications' if kind == 'phase-publication' else 'android_failed_network_inspections'
                            result.setdefault(key, []).append(captured)
                        except BaseException as capture_error:
                            primary.add_note('Fixed Android inspection evidence could not be retained: '+type(capture_error).__name__)
            output.seek(0)
            data = output.read((1 << 20)+1)
            diagnostic_size = diagnostics.seek(0, os.SEEK_END)
        if len(data) > 1 << 20 or diagnostic_size > 1 << 20 or code != 0:
            raise ValueError('A fixed desktop inspection or installation command failed')
        return data.decode('utf-8-sig').strip()

    def windows_witness_trust(action):
        script = r'''
$ErrorActionPreference='Stop'
$store=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
$hash=[Security.Cryptography.SHA256]::Create()
$store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
try {
  $find=[Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint
  $found=$store.Certificates.Find($find,$env:ROUTERVPN_WITNESS_THUMBPRINT,$false)
  if($env:ROUTERVPN_WITNESS_ACTION -eq 'install') {
    if($found.Count -ne 0){throw 'Witness certificate already exists'}
    $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($env:ROUTERVPN_WITNESS_CERT)
    $digest=[BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-','').ToLowerInvariant()
    if($cert.Thumbprint -ne $env:ROUTERVPN_WITNESS_THUMBPRINT -or $digest -ne $env:ROUTERVPN_WITNESS_SHA256){throw 'Witness certificate changed'}
    $marker=[IO.File]::Open($env:ROUTERVPN_WITNESS_OWNER,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {$bytes=[Text.Encoding]::ASCII.GetBytes($digest);$marker.Write($bytes,0,$bytes.Length);$marker.Flush($true)} finally {$marker.Dispose()}
    $store.Add($cert)
    if($store.Certificates.Find($find,$env:ROUTERVPN_WITNESS_THUMBPRINT,$false).Count -ne 1){throw 'Witness trust installation was not confirmed'}
  } else {
    if(-not [IO.File]::Exists($env:ROUTERVPN_WITNESS_OWNER)){if($found.Count -ne 0){throw 'Witness trust ownership is unavailable'};return}
    if([IO.File]::ReadAllText($env:ROUTERVPN_WITNESS_OWNER) -ne $env:ROUTERVPN_WITNESS_SHA256){throw 'Witness trust ownership changed'}
    foreach($cert in $found) {
      $digest=[BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-','').ToLowerInvariant()
      if($digest -ne $env:ROUTERVPN_WITNESS_SHA256){throw 'Witness trust identity changed'}
      $store.Remove($cert)
    }
    if($store.Certificates.Find($find,$env:ROUTERVPN_WITNESS_THUMBPRINT,$false).Count -ne 0){throw 'Witness trust did not retire'}
  }
} finally {$store.Close();$hash.Dispose()}
'''
        env = dict(os.environ, ROUTERVPN_WITNESS_ACTION=action,
                   ROUTERVPN_WITNESS_CERT=str(witness_trust['certificate']),
                   ROUTERVPN_WITNESS_OWNER=str(witness_trust['owner']),
                   ROUTERVPN_WITNESS_THUMBPRINT=witness_trust['thumbprint'],
                   ROUTERVPN_WITNESS_SHA256=witness_trust['sha256'])
        command(['powershell', '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
                 base64.b64encode(script.encode('utf-16le')).decode('ascii')],
                timeout=15, env=env, owned_cleanup=action == 'remove')

    def snapshot(inspection):
        if windows:
            # Every phase executes the same captured source in its original
            # child. Native IP Helper avoids CIM startup during a live tunnel.
            if windows_snapshot_source is None:
                raise ValueError('The original Windows observer was not captured')
            timeout = 60 if inspection == 'before' else 20
            return json.loads(command([sys.executable, '-I', '-c', windows_snapshot_source],
                                      timeout=timeout, inspection=inspection), object_pairs_hook=unique_object)
        interfaces, addresses, routes = [], [], []
        current = None
        for line in command(['/sbin/ifconfig', '-a']).splitlines():
            head = re.match(r'^(\S+): flags=\d+<([^>]*)> mtu (\d+)', line)
            if head:
                current = head[1]
                interfaces.append({'name': current, 'flags': head[2], 'mtu': int(head[3])})
            address = re.match(r'\s+inet ([0-9.]+) netmask (\S+)', line)
            if address and current:
                addresses.append({'name': current, 'address': address[1], 'netmask': address[2]})
        for version in ('inet', 'inet6'):
            for line in command(['/usr/sbin/netstat', '-rn', '-f', version]).splitlines():
                parts = line.split()
                if len(parts) >= 4 and re.fullmatch(r'[A-Za-z!]+', parts[2]) and parts[0] != 'Destination':
                    # Link-layer neighbour cache entries are not routing policy.
                    if 'L' not in parts[2] or parts[3].startswith('utun'):
                        routes.append({'family': version, 'prefix': parts[0], 'gateway': parts[1],
                                       'flags': parts[2], 'name': parts[3]})
        dns = '\n'.join(line.strip() for line in command(['/usr/sbin/scutil', '--dns']).splitlines()
                        if not line.strip().startswith('reach'))
        return {'interfaces': interfaces, 'addresses': addresses, 'routes': routes, 'dns': dns}

    def canonical(value):
        if isinstance(value, list):
            return sorted((canonical(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
        if isinstance(value, dict):
            return {k: canonical(v) for k, v in sorted(value.items())}
        return value

    def network(prefix):
        if prefix == 'default' or prefix == '0.0.0.0/0' or ':' in prefix:
            return None
        address, slash, bits = prefix.partition('/')
        if not re.fullmatch(r'[0-9.]+', address):
            return None
        fields = address.split('.')
        return ipaddress.ip_network('.'.join(fields+['0']*(4-len(fields)))+'/'+
                                    (bits if slash else str(len(fields)*8)), strict=False)

    def phase(name, expected):
        path = phase_root/name
        if not path.exists():
            return None
        if path.lstat().st_nlink == 2:  # publisher has not removed its exact temp yet
            return None
        value = read_json(path)
        if type(value.get('schema')) is not int or value.get('schema') != 1 or value.get('run_id') != run_id or value.get('phase') != expected:
            raise ValueError('Desktop connection phase does not belong to this run')
        return value

    def stop_peer():
        if peer is None:
            return
        failures = []
        if peer.poll() is None:
            try:
                peer.terminate()
            except BaseException as failure:
                failures.append(type(failure).__name__)
        try:
            code = peer.wait(8)
        except BaseException as failure:
            failures.append(type(failure).__name__)
            try:
                peer.kill()
            except BaseException as kill_failure:
                failures.append(type(kill_failure).__name__)
            try:
                code = peer.wait(5)
            except BaseException as join_failure:
                failures.append(type(join_failure).__name__)
                result['original_peer_retained'] = True
                code = None
        result['peer_exit_code'] = code
        if failures or code not in (0, -signal.SIGTERM) and not (windows and code == 1):
            result['peer_retirement_errors'] = failures
            raise ValueError('The original WG peer did not retire normally')

    try:
        target = ('linux/' if android else 'windows/' if windows else 'darwin/') + ('arm64' if platform.machine().lower() in ('arm64', 'aarch64') else 'amd64')
        payload_root = package/'App/RouterVPN' if family == 'portable-windows' else package
        if android:
            if not re.fullmatch('[0-9a-f]{40}',os.environ.get('GITHUB_SHA','')) or os.environ.get('GITHUB_REPOSITORY')!='Eabusham2/AI-Board-VPN':
                raise ValueError('The Android gate requires the exact same-run source identity')
            provenance={'source_sha':os.environ['GITHUB_SHA']}
            native=package
        else:
            provenance = json.loads(regular(package/'ROUTER-VPN-SOURCE.json', 32768))
            repository = os.environ.get('GITHUB_REPOSITORY')
            if repository == 'Eabusham2/AI-Board-VPN':
                repository = 'Eabusham2/router-vpn'  # Stable package wire identity.
            if provenance.get('source_sha') != os.environ.get('GITHUB_SHA') or provenance.get('repository') != repository:
                raise ValueError('The connection gate requires the exact same-run package')
            native = payload_root/'runtime/native'
        if (family == 'macos' and os.environ.get('GITHUB_ACTIONS') == 'true'
                and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'):
            stage = 'environment-admission'
            limitation = ('The hosted macOS runner shares this whole-device PF/TUN network; '
                          'the private fixture cannot carry runner control traffic. '
                          'An independently controlled isolated Mac is required for this connection gate.')
            result.update(source_sha=provenance['source_sha'], target=target,
                          environment_limitation=limitation, qualification_started=False,
                          network_mutation_attempted=False)
            raise ValueError(limitation)
        native_receipt = reuse(native, target, metadata_reader=command)
        binary = native/binary_name(target)
        result.update(source_sha=provenance['source_sha'], target=target,
                      native_sha256=hashlib.sha256(regular(binary, MAX_BINARY)).hexdigest(),
                      native_policy_sha256=native_receipt['policy_sha256'])
        if windows:
            observer = regular(ROOT/'deploy/windows-network-snapshot.py', 24 << 10)
            windows_snapshot_source = observer.decode('utf-8')
            observer_argv = [sys.executable, '-I', '-c', windows_snapshot_source]
            if len(subprocess.list2cmdline(observer_argv).encode('utf-16le')) // 2 >= 30000:
                raise ValueError('The captured Windows observer exceeds its command bound')
            windows_snapshot_sha256 = hashlib.sha256(observer).hexdigest()
            result['network_observer_sha256'] = windows_snapshot_sha256
        if android:
            phase_root=Path(tempfile.mkdtemp(prefix='routervpn-android-connect-')).resolve(strict=True)
            os.chmod(phase_root,0o700)
        elif windows:
            phase_root = package/'Data' if family == 'portable-windows' else package
            phase_root.mkdir(exist_ok=True)
            launcher = package/('RouterVPNPortable.exe' if family == 'portable-windows' else 'RouterVPN.exe')
            regular(launcher, MAX_BINARY)
        else:
            if os.getuid() == 0 or Path('/opt/router-vpn-client').exists() or Path('/opt/router-vpn-client').is_symlink():
                raise ValueError('A native Mac connection gate requires an uninstalled original desktop account')
            stage = 'install'
            command(['/bin/bash', payload_root/'client/install-macos-native.sh', payload_root], 90)
            launcher = Path('/opt/router-vpn-client/RouterVPN.app/Contents/MacOS/RouterVPN')
            regular(launcher, MAX_BINARY)
            if hashlib.sha256(launcher.read_bytes()).digest() != hashlib.sha256(
                    regular(payload_root/'RouterVPN.app/Contents/MacOS/RouterVPN', MAX_BINARY)).digest():
                raise ValueError('The installed original App differs from the verified package')
            phase_root = Path(tempfile.mkdtemp(prefix='routervpn-desktop-connect-')).resolve(strict=True)
            os.chmod(phase_root, 0o700)
        work = Path(tempfile.mkdtemp(prefix='.desktop-connect-', dir=phase_root))
        os.chmod(work, 0o700)
        for name in ('fixture', 'connected', 'peer-stopped', 'result', 'cancel'):
            if (phase_root/('desktop-connect-'+name+'.json')).exists():
                raise ValueError('The original data root already contains a connection gate')
        stage = 'network-capture'
        if android:
            android_session=AndroidConnectionQualification(android_apk.resolve(strict=True),work,evidence,run_id,command,publish,result,deadline_all,logs)
            before=android_session.start()
        else:
            before = snapshot('before')
        result['before'] = before
        if android:
            physical='original-emulator-host-alias';candidates=['10.0.2.2']
        elif windows:
            defaults = [r for r in before['routes'] if r['prefix'] == '0.0.0.0/0']
            chosen = min(defaults, key=lambda r: r['metric']+r['interface_metric'])
            physical = chosen['index']
            candidates = [a['address'] for a in before['addresses'] if a['index'] == physical and ':' not in a['address']]
            if not any(i['index'] == physical and i['status'] == 'Up' for i in before['interfaces']):
                raise ValueError('The original Windows default interface is not up')
        else:
            match = re.search(r'^\s*interface:\s*(\S+)', command(['/sbin/route', '-n', 'get', 'default']), re.M)
            physical = match[1] if match else ''
            candidates = [a['address'] for a in before['addresses'] if a['name'] == physical]
            if not any(i['name'] == physical and 'UP' in i['flags'].split(',') for i in before['interfaces']):
                raise ValueError('The original Mac default interface is not up')
        outer = next((x for x in candidates if ipaddress.ip_address(x).is_private and
                      not ipaddress.ip_address(x).is_loopback and not ipaddress.ip_address(x).is_link_local), None)
        if not outer:
            raise ValueError('The real default NIC has no captured private IPv4 address')
        occupied = [n for r in before['routes'] if (n := network(r['prefix']))]
        occupied.extend(ipaddress.ip_network(a['address']+'/32') for a in before['addresses'] if ':' not in a['address'])
        subnet = next((ipaddress.ip_network('10.253.'+str(i)+'.0/24') for i in range(240, 255)
                       if not any(ipaddress.ip_network('10.253.'+str(i)+'.0/24').overlaps(n) for n in occupied)), None)
        if subnet is None:
            raise ValueError('No non-overlapping private test subnet is available')
        private, client_address = str(subnet[1]), str(subnet[2])
        result.update(physical_interface=physical, physical_address=outer, private_address=private,
                      private_subnet=str(subnet), topology=('Android emulator 10.0.2.2 host alias; private addresses exist only inside WG' if android else 'own-NIC encrypted WG; private addresses exist only inside WG'))
        keys = []
        for _ in range(2):
            keys.append(dict(line.split(': ', 1) for line in command([binary, 'generate', 'wg-keypair']).splitlines()))
        server_key, client_key = keys
        node_id = hashlib.sha256(('router-vpn-node-proof-v1\n'+server_key['PublicKey']).encode()).hexdigest()
        host = run_id+'.desktop-smoke.invalid'
        path = '/desktop-connect/'+run_id
        body = os.urandom(32768)
        body_hash = hashlib.sha256(body).hexdigest()
        def counted(name):
            with lock:
                counts[name] += 1
        class HTTP(http.server.BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(2)
            def log_message(self, *_):
                pass
            def do_GET(self):
                if getattr(self.server,'routervpn_control_only',False) and self.path!='/control/'+run_id:
                    self.send_error(404)
                    return
                if getattr(self.server, 'routervpn_isolated_witness', False):
                    target = urlsplit(self.path)
                    nonce = parse_qs(target.query).get('routervpn_proof', [])
                    if target.path != '/cdn-cgi/trace' or len(nonce) != 1 or not re.fullmatch('[0-9a-f]{32}', nonce[0]):
                        self.send_error(404)
                        return
                    data = ('h=1.1.1.1\nip='+str(expected_exit)+'\n').encode('ascii')
                    counted('public_witness')
                elif self.path == '/health':
                    data = json.dumps({'ok': True, 'node_id': node_id, 'proof': 'router-vpn-private-agent-v1'}).encode()
                    counted('health')
                elif self.path == path:
                    data = body
                    counted('payload')
                elif self.path == '/control/'+run_id:
                    data = body
                    counted('control')
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header('Content-Length', str(len(data)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(data)
        def dns_response(data):
            if len(data) < 17 or len(data) > 4096 or data[2] & 0x80 or data[4:6] != b'\0\1':
                raise ValueError('Invalid bounded local DNS question')
            cursor, labels = 12, []
            while cursor < len(data) and data[cursor]:
                length = data[cursor]
                if length > 63 or cursor+1+length >= len(data):
                    raise ValueError('Invalid local DNS label')
                labels.append(data[cursor+1:cursor+1+length].decode('ascii').lower())
                cursor += length+1
            end = cursor+5
            if end > len(data):
                raise ValueError('Truncated local DNS question')
            name, kind, cls = '.'.join(labels), *struct.unpack('!HH', data[cursor+1:end])
            application_nonce = android and name == run_id+'.app.desktop-smoke.invalid'
            if application_nonce and cls==1 and kind in (1,28):
                counted('dns_application_query_a' if kind==1 else 'dns_application_query_aaaa')
            allowed = (name in (host, 'example.com') or application_nonce) and cls == 1
            answer = b''
            if allowed and kind == 1:
                # The native readiness proof requires a non-private A answer.
                # It is DNS data only: no connection to this address is made.
                address = private if name == host or application_nonce else '1.1.1.1'
                answer = b'\xc0\x0c'+struct.pack('!HHIH', 1, 1, 0, 4)+socket.inet_aton(address)
                counted('dns_application_nonce' if application_nonce else 'dns_nonce' if name == host else 'dns_readiness')
            return (data[:2]+struct.pack('!HHHHH', 0x8180 if allowed else 0x8183, 1, bool(answer), 0, 0)+data[12:end]+answer)
        class UDPDNS(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    data, channel = self.request
                    channel.sendto(dns_response(data), self.client_address)
                except (ValueError, OSError, UnicodeError):
                    counted('dns_rejected')
        class TCPDNS(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(2)
                def receive(length):
                    data = b''
                    while len(data) < length:
                        chunk = self.request.recv(length-len(data))
                        if not chunk:
                            raise ValueError('Local DNS stream closed')
                        data += chunk
                    return data
                try:
                    size = struct.unpack('!H', receive(2))[0]
                    if not 17 <= size <= 4096:
                        raise ValueError('Local DNS stream exceeded its bound')
                    answer = dns_response(receive(size))
                    self.request.sendall(struct.pack('!H', len(answer))+answer)
                except (ValueError, OSError):
                    counted('dns_rejected')
        http_server = http.server.HTTPServer(('127.0.0.1', 0), HTTP)
        servers.append(http_server)
        control_server = http_server
        if android:
            class ControlServer(http.server.HTTPServer):
                routervpn_control_only = True
                def get_request(self):
                    accepted = super().get_request()
                    counted('control_tcp_accepted')
                    return accepted
            # This physical destination is separate from the tunneled health
            # and payload server, so legitimate in-tunnel polling cannot mask
            # or be mistaken for a physical TCP escape without an HTTP body.
            control_server = ControlServer(('127.0.0.1',0),HTTP)
            servers.append(control_server)
        udp_dns = socketserver.UDPServer(('127.0.0.1', 0), UDPDNS)
        servers.append(udp_dns)
        tcp_dns = socketserver.TCPServer(('127.0.0.1', 0), TCPDNS)
        servers.append(tcp_dns)
        def serve(server):
            while not workers_stop.is_set():
                server.handle_request()
        def start_server(server):
            server.timeout = 0.1
            thread = threading.Thread(target=serve, args=(server,))
            workers.append((thread, server))  # retain the pair before attempting Start
            thread.start()
        for server in servers:
            start_server(server)
        # WG opens wildcard IPv4 and IPv6 UDP on the same port. Probe that
        # exact listener set, including Windows excluded UDP ranges.
        port = None
        for _ in range(32):
            reservations, selected = [], 0
            try:
                bindings = [(socket.AF_INET, '0.0.0.0')]
                if socket.has_ipv6:
                    bindings.append((socket.AF_INET6, '::'))
                for address_family, address in bindings:
                    try:
                        reservation = socket.socket(address_family, socket.SOCK_DGRAM)
                        reservations.append(reservation)
                        if address_family == socket.AF_INET6:
                            reservation.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                        if windows:
                            reservation.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                        reservation.bind((address, selected))
                        selected = reservation.getsockname()[1]
                    except OSError as failure:
                        if address_family == socket.AF_INET6 and (failure.errno == errno.EAFNOSUPPORT or getattr(failure, 'winerror', None) == 10047):
                            continue
                        raise
                port = selected
                break
            except OSError as failure:
                if failure.errno not in (errno.EACCES, errno.EADDRINUSE) and getattr(failure, 'winerror', None) not in (10013, 10048):
                    raise
            finally:
                for reservation in reservations:
                    reservation.close()
        if port is None:
            raise ValueError('No actual dual-stack UDP listener port was available')
        result['physical_peer_port'] = port
        # The pinned WG endpoint rewrites its own private address to loopback
        # before route matching. Bind that view to the actual peer and client.
        rules = [{'inbound': ['peer'], 'source_ip_cidr': [client_address+'/32'],
                  'ip_cidr': ['127.0.0.1/32'], 'port': [8787 if protocol == 'http' else 53],
                  'network': transport, 'action': 'route', 'outbound': 'local',
                  'override_address': '127.0.0.1', 'override_port': server.server_address[1]}
                 for protocol, transport, server in (('http', 'tcp', http_server), ('dns', 'udp', udp_dns), ('dns', 'tcp', tcp_dns))]
        # The fixture only forwards the public proof destination through its
        # WG peer. The app still performs the production authenticated TLS
        # exchange. The independent host lookup pins this peer's expected exit.
        stage = 'public-exit-witness'
        witness = http.client.HTTPSConnection('1.1.1.1', timeout=5)
        try:
            witness.request('GET', '/cdn-cgi/trace?routervpn_gate='+run_id,
                            headers={'Cache-Control': 'no-store', 'Accept-Encoding': 'identity'})
            response = witness.getresponse()
            trace = response.read(8193)
            if response.status != 200 or len(trace) > 8192:
                raise ValueError('The selected peer could not establish its public exit')
            observed = [line[3:] for line in trace.decode('ascii').splitlines() if line.startswith('ip=')]
            if len(observed) != 1:
                raise ValueError('The selected peer received no unique public exit')
            expected_exit = ipaddress.IPv4Address(observed[0])
            if not expected_exit.is_global or expected_exit.is_multicast:
                raise ValueError('The selected peer has no public IPv4 exit')
        finally:
            witness.close()
        witness_rule = {'inbound': ['peer'], 'source_ip_cidr': [client_address+'/32'],
                        'ip_cidr': ['1.1.1.1/32'], 'network': 'tcp', 'port': [443],
                        'action': 'route', 'outbound': 'local'}
        if windows:
            # This controlled peer shares the client's Windows routes. Its TLS
            # witness stays behind WG without any physical WFP exception.
            if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
                raise ValueError('Isolated witness trust requires a disposable hosted Windows runner')
            stage = 'isolated-tls-witness'
            git = shutil.which('git')
            openssl = shutil.which('openssl')
            if not openssl and git:
                candidate = Path(git).resolve().parent.parent/'usr/bin/openssl.exe'
                if candidate.is_file():
                    openssl = str(candidate)
            if not openssl:
                raise ValueError('The hosted Windows image has no OpenSSL certificate tool')
            root_key, root_cert = work/'witness-root.key', work/'witness-root.pem'
            key, request, cert = work/'witness.key', work/'witness.csr', work/'witness.pem'
            command([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                     '-subj', '/CN=RouterVPN-isolated-witness-'+run_id, '-addext', 'basicConstraints=critical,CA:TRUE',
                     '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', root_key, '-out', root_cert])
            command([openssl, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=1.1.1.1',
                     '-keyout', key, '-out', request])
            extensions = work/'witness.ext'
            extensions.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                                  'extendedKeyUsage=serverAuth\nsubjectAltName=IP:1.1.1.1\n')
            command([openssl, 'x509', '-req', '-in', request, '-CA', root_cert, '-CAkey', root_key,
                     '-set_serial', '0x'+os.urandom(16).hex(), '-days', '1', '-extfile', extensions, '-out', cert])
            encoded = ssl.PEM_cert_to_DER_cert(root_cert.read_text())
            certificate = work/'witness-root.cer'
            certificate.write_bytes(encoded)
            witness_trust.update(certificate=certificate, owner=work/'witness-root.owned',
                                 thumbprint=hashlib.sha1(encoded).hexdigest().upper(),
                                 sha256=hashlib.sha256(encoded).hexdigest())
            result['public_witness'] = {'kind': 'isolated-tls-witness', 'wan_acceptance': False,
                                        'normal_system_tls': True, 'root_sha256': witness_trust['sha256']}
            windows_witness_trust('install')
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(cert, key)
            witness_server = http.server.HTTPServer(('127.0.0.1', 0), HTTP)
            servers.append(witness_server)
            witness_server.routervpn_isolated_witness = True
            witness_server.socket = context.wrap_socket(witness_server.socket, server_side=True,
                                                         do_handshake_on_connect=False)
            start_server(witness_server)
            witness_rule.update(override_address='127.0.0.1', override_port=witness_server.server_address[1])
        else:
            result['public_witness'] = {'kind': 'public-https-witness', 'wan_acceptance': True,
                                        'normal_system_tls': True}
        rules.append(witness_rule)
        config = {'log': {'level': 'info'}, 'endpoints': [{'type': 'wireguard', 'tag': 'peer',
                  'system': False, 'mtu': 1280, 'address': [private+'/32'], 'private_key': server_key['PrivateKey'],
                  'listen_port': port, 'peers': [{'public_key': client_key['PublicKey'],
                  'allowed_ips': [client_address+'/32']}]}],
                  'outbounds': [{'type': 'direct', 'tag': 'local'}],
                  'route': {'rules': rules+[{'action': 'reject'}]}}
        publish(work/'peer.json', config)
        log = (work/'peer.log').open('xb')
        logs.append(log)
        if windows or android:
            try:
                peer_log_capture = (log, os.fstat(log.fileno()))
            except (OSError, ValueError):
                pass  # Failure evidence must not change original peer admission.
        peer = subprocess.Popen([str(binary), 'run', '-c', str(work/'peer.json')],
                                cwd=work, stdout=log, stderr=subprocess.STDOUT)
        result['processes'].append({'role': 'peer', 'pid': peer.pid})
        stage = 'peer-start'
        ready_deadline = time.monotonic()+5
        while True:
            if peer.poll() is not None:
                raise ValueError('The original private WG peer exited during startup')
            if 'sing-box started' in (work/'peer.log').read_text(errors='replace')[-16384:]:
                break
            if time.monotonic() >= ready_deadline:
                raise ValueError('The original private WG peer did not start')
            time.sleep(0.05)
        wg = ('[Interface]\nPrivateKey = '+client_key['PrivateKey']+'\nAddress = '+client_address+
              '/32\nDNS = '+private+'\nMTU = 1280\n[Peer]\nPublicKey = '+server_key['PublicKey']+
              '\nEndpoint = '+outer+':'+str(port)+'\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 15\n')
        result['expected_public_exit_sha256'] = hashlib.sha256(str(expected_exit).encode('ascii')).hexdigest()
        profile = {'id': 'desktop-connect', 'name': 'Desktop private connection', 'node_kind': 'router-vpn',
                   'endpoint': outer, 'node_proof_id': node_id, 'api_token': os.urandom(32).hex(),
                   'router_api': 'http://'+private+':8787', 'path_probe_url': 'http://'+private+':8787/health',
                   'adguard_ipv4': private, 'dns_mode': 'home', 'dns_protocol': 'udp', 'start_layer': 'off',
                   'ipv6_mode': 'off', 'kill_switch': True, 'kill_switch_policy': 'on-connect',
                   'home_lan_access': False, 'mtu_policy': 'manual', 'manual_mtu': 1280, 'base_tunnel': 'wg',
                   'public_ip': str(expected_exit)}
        bundle = {'endpoint': outer, 'nodeProofId': node_id, 'apiToken': profile['api_token'],
                  'routerAPI': profile['router_api'], 'adGuardIPv4': private, 'selectedRouterID': profile['id'],
                  'routerProfiles': [profile], 'profiles': {'wg': {'wg.conf': base64.b64encode(wg.encode()).decode()}}}
        if android:
            stage='android-app-connect'
            profile.update(name='Android private connection',base_fallback=False,auto_connect=False)
            bundle['modes']=[row for row in json.loads((ROOT/'configs/client/modes.json').read_text()) if row['id']=='wg']
            bundle['logicalModes']=[row for row in json.loads((ROOT/'configs/client/logical-modes.json').read_text()) if row['id']=='base-raw']
            if len(bundle['modes'])!=1 or len(bundle['logicalModes'])!=1:
                raise ValueError('The captured ordinary Android WG catalog changed')
            connected=android_session.arm(bundle,node_id,private,client_address,host,body_hash,control_server.server_address[1])
            if connected.get('runtime_mode')!='wg' or connected.get('payload_sha256')!=body_hash or connected.get('dns_nonce') is not True or connected.get('physical_denied') is not True:
                raise ValueError('Actual Android connected evidence changed')
            during=android_session.snapshot('during');result['during']=during
            vpn=connected.get('vpn',{})
            if vpn.get('public_exit_sha256') != hashlib.sha256(str(expected_exit).encode('ascii')).hexdigest():
                raise ValueError('The Android app did not observe its original peer\'s public exit on the VPN Network')
            validate_android_native_tun(connected,before,during,result['android_app_uid'],client_address,private)
            if (during['settings']!={'package':android_session.package,'lockdown':True,'allowlist':''}
                    or during['mobile_data']!=before['mobile_data'] or during['airplane_mode']!='1'):
                raise ValueError('Actual Android kernel or underlay policy changed while connected')
            android_session.traffic_probe('connected','private',True,network=vpn['network'])
            android_session.traffic_probe('connected','control',False,network=vpn['network'])
            with lock:
                first_counts=dict(counts)
            if (first_counts.get('health',0)<1 or first_counts.get('payload',0)!=2 or first_counts.get('dns_nonce',0)<1
                    or first_counts.get('dns_readiness',0)<1
                    or first_counts.get('dns_application_nonce',0)<1 or first_counts.get('control',0)!=4):
                raise ValueError('The original peer did not observe the exact Android private/control traffic')
            if first_counts.get('control_tcp_accepted',0)!=4:
                raise ValueError('Android application TCP escaped the connected original tunnel')
            result['connected_peer_counters']=first_counts
            android_session.capture('connected')
            def live_control():
                control=http.client.HTTPConnection('127.0.0.1',control_server.server_address[1],timeout=5)
                try:
                    control.request('GET','/control/'+run_id)
                    response=control.getresponse()
                    try:
                        value=response.read(65537)
                        if response.status!=200 or len(value)>65536 or hashlib.sha256(value).hexdigest()!=body_hash:
                            raise ValueError('The original host control did not remain live')
                    finally:response.close()
                finally:control.close()
            stage='android-peer-loss';stop_peer();live_control()
            android_session.publish_device('peer-stopped',{'schema':1,'run_id':run_id,'phase':'peer-stopped'})
            loss=android_session.wait_phase('loss',30)
            if loss.get('private_denied') is not True or loss.get('physical_denied') is not True:
                raise ValueError('Actual Android fail-closed evidence is absent')
            android_session.traffic_probe('loss','private',False)
            android_session.traffic_probe('loss','control',False)
            with lock:
                if (counts['payload']!=first_counts['payload'] or counts['control']!=first_counts['control']+1
                        or counts['control_tcp_accepted']!=first_counts['control_tcp_accepted']+1):
                    raise ValueError('Android application traffic bypassed the stopped original peer')
            live_control()
            stage='android-original-disconnect'
            android_session.foreground();android_session.tap(text='Disconnect')
            disconnected=android_session.wait_phase('disconnected',45)
            if disconnected.get('owned_vpn_absent') is not True:
                raise ValueError('Actual Android original service disconnect is unproved')
            if android_session.settings()!={'package':android_session.package,'lockdown':True,'allowlist':''}:
                raise ValueError('OS lockdown was released before the original disconnect proof')
            android_session.traffic_probe('disconnected','control',False)
            with lock:
                if (counts['control']!=first_counts['control']+2
                        or counts['control_tcp_accepted']!=first_counts['control_tcp_accepted']+2):
                    raise ValueError('Android physical traffic escaped before OS lockdown restoration')
            android_session.capture('disconnected')
            stage='android-settings-restoration';android_session.restore_settings()
            android_session.publish_device('settings-restored',{'schema':1,'run_id':run_id,'phase':'settings-restored'})
            final=android_session.wait_phase('result',30);android_session.final=final
            if final.get('status')!='passed' or any(final.get(key) is not True for key in ('connect','traffic','loss','disconnect','worker_joined','supervisor_joined','cleanup_proved')) or final.get('connect_clicks')!=2 or final.get('disconnect_clicks')!=1:
                raise ValueError('The original Android service did not prove its complete lifecycle')
            after=android_session.snapshot('after');result['after']=after;result['android-network-after']=after
            if canonical(android_session.network_identity(before))!=canonical(android_session.network_identity(after)):
                raise ValueError('Original emulator interfaces, routes or OS VPN settings did not return')
            android_session.traffic_probe('restored','control',True)
            with lock:
                if (counts['payload']!=first_counts['payload'] or counts['control']!=first_counts['control']+4
                        or counts['control_tcp_accepted']!=first_counts['control_tcp_accepted']+4):
                    raise ValueError('Fresh physical control did not resume exactly after OS policy restoration')
            result['controller_cleanup_proved']=True;result['status']='passed'
        else:
            fixture = {'schema': 1, 'kind': 'routervpn-desktop-connect', 'run_id': run_id, 'profile_bundle': bundle,
                       'logical_mode': 'base-raw', 'runtime_mode': 'wg', 'private_address': private, 'dns_host': host,
                       'payload_url': 'http://'+host+':8787'+path, 'literal_payload_url': 'http://'+private+':8787'+path,
                       'payload_sha256': body_hash}
            publish(phase_root/'desktop-connect-fixture.json', fixture)
            stage = 'app-connect'
            app_log = (evidence/'desktop-connect-app.log').open('xb')
            logs.append(app_log)
            env = os.environ.copy()
            env['ROUTERVPN_CONNECTION_SELF_TEST'] = '1'
            if windows:
                env['ROUTERVPN_CAPTURE_SELF_TEST_LAYOUT'] = '1'
            arguments = [str(launcher), '--self-test'] if windows else [str(launcher), '--connection-self-test', str(phase_root/'desktop-connect-fixture.json')]
            # Reserve the complete original 180s watchdog + 85s checked cleanup
            # before granting the App any tunnel authority. Slow setup cannot spend
            # the shutdown budget and strand a newly admitted connection.
            if deadline_all-time.monotonic() < 280:
                raise ValueError('Desktop setup left insufficient original App cleanup budget')
            app = subprocess.Popen(arguments, cwd=phase_root, env=env, stdout=app_log, stderr=subprocess.STDOUT)
            result['processes'].append({'role': 'original-app', 'pid': app.pid})
            deadline = min(deadline_all-15, time.monotonic()+265)
            connected = None
            while time.monotonic() < deadline:
                connected = phase('desktop-connect-connected.json', 'connected')
                if connected:
                    break
                if app.poll() is not None or phase('desktop-connect-result.json', 'complete'):
                    raise ValueError('The original App did not complete its connection phase')
                time.sleep(0.1)
            if not connected:
                raise ValueError('The original App connection phase exceeded its bound')
            if (connected.get('runtime_mode') != 'wg' or connected.get('private_address') != private
                    or connected.get('payload_sha256') != body_hash or not connected.get('profile_id')):
                raise ValueError('The original App reported a different connection')
            during = snapshot('during')
            result['during'] = during
            if windows:
                original = {i['index'] for i in before['interfaces']}
                created = [i for i in during['interfaces'] if i['index'] not in original and i['status'] == 'Up']
                matching = [r for r in during['routes'] if ':' not in r['prefix'] and
                            ipaddress.ip_address(private) in ipaddress.ip_network(r['prefix'], strict=False)]
                best = min(matching, key=lambda r: (-ipaddress.ip_network(r['prefix'], strict=False).prefixlen,
                                                    r['metric']+r['interface_metric']))
                if len(created) != 1 or best['index'] != created[0]['index']:
                    raise ValueError('Fresh private traffic is not routed by the original new Windows TUN')
            else:
                original = {i['name'] for i in before['interfaces']}
                created = [i for i in during['interfaces'] if i['name'] not in original and i['name'].startswith('utun')]
                route = command(['/sbin/route', '-n', 'get', private])
                if len(created) != 1 or not re.search(r'^\s*interface:\s*'+re.escape(created[0]['name'])+r'\s*$', route, re.M):
                    raise ValueError('Fresh private traffic is not routed by the original new utun')
            if canonical(during['dns']) == canonical(before['dns']):
                raise ValueError('The original connection did not change the OS DNS configuration')
            with lock:
                first_counts = dict(counts)
            if any(first_counts.get(k, 0) < 1 for k in ('health', 'payload', 'dns_nonce', 'dns_readiness')):
                raise ValueError('The real private HTTP/DNS peer did not observe all connection proofs')
            if windows and first_counts.get('public_witness', 0) < 1:
                raise ValueError('The selected encrypted peer did not reach its isolated TLS witness')
            result.update(connected=connected, tunnel_interface=created[0], connected_peer_counters=first_counts)
            stage = 'peer-loss'
            stop_peer()
            # The decrypted destination stays independently live; only the exact
            # encrypted upstream is retired before the App's fresh literal probe.
            control = http.client.HTTPConnection('127.0.0.1', http_server.server_address[1], timeout=3)
            try:
                control.request('GET', '/control/'+run_id)
                response = control.getresponse()
                if response.status != 200 or hashlib.sha256(response.read(65537)).hexdigest() != body_hash:
                    raise ValueError('The independent private destination control failed')
            finally:
                control.close()
            publish(phase_root/'desktop-connect-peer-stopped.json', {'schema': 1, 'run_id': run_id, 'phase': 'peer-stopped'})
            stage = 'app-disconnect'
            code = app.wait(max(1, deadline-time.monotonic()))
            result['app_exit_code'] = code
            final = phase('desktop-connect-result.json', 'complete')
            result['app_result'] = final
            if (code != 0 or not final or final.get('status') != 'passed' or
                    any(final.get(k) is not True for k in ('connect', 'traffic', 'loss', 'disconnect')) or
                    (not windows and final.get('cleanup_proved') is not True)):
                raise ValueError('The original App did not prove its full connection and shutdown')
            with lock:
                if (counts['payload'] != first_counts['payload'] or
                        windows and counts['public_witness'] != first_counts['public_witness']):
                    raise ValueError('The stopped encrypted peer was bypassed')
            stage = 'restoration'
            after = snapshot('after')
            result['after'] = after
            if canonical(after) != canonical(before):
                raise ValueError('Original desktop interfaces, routes or DNS were not restored')
            result['controller_cleanup_proved'] = True
            result['status'] = 'passed'
    except BaseException as failure:
        error = failure
        result['failure_stage'] = stage
        if android:result['android_failure']=str(failure)[:240]
    finally:
        cleanup = []
        if android_session is not None:
            try:cleanup.extend(android_session.close())
            except BaseException as failure:cleanup.append('original-android-cleanup-'+type(failure).__name__)
        if error is not None and phase_root is not None and app is not None and app.poll() is None:
            try:
                publish(phase_root/'desktop-connect-cancel.json', {'schema': 1, 'run_id': run_id, 'phase': 'cancel'})
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
            try:
                # The independent original App/session watchdog owns shutdown,
                # including when the native UI dispatcher has stalled.
                app.wait(max(1, deadline_all-time.monotonic()-10))
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
                result['original_app_retained'] = app.poll() is None
        try:
            stop_peer()
        except BaseException as failure:
            cleanup.append(type(failure).__name__)
        workers_stop.set()
        retained_servers = set()
        for worker, server in workers:
            try:
                worker.join(5)
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
            if worker.is_alive():
                cleanup.append('owned-worker-not-joined')
                retained_servers.add(server)
        for server in servers:
            if server in retained_servers:
                continue
            try:
                server.server_close()
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
        if witness_trust:
            try:
                windows_witness_trust('remove')
                result['public_witness']['root_removed'] = True
            except BaseException as failure:
                result['public_witness']['root_removed'] = False
                cleanup.append('witness-trust-'+type(failure).__name__)
        for log in logs:
            try:
                log.close()
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
        with lock:
            result['final_peer_counters'] = dict(counts)
        if app is not None and app.poll() is not None:
            result['app_exit_code'] = app.wait()
        if not android and 'before' in result and 'after' not in result and app is not None and app.poll() is not None:
            try:
                result['after'] = snapshot('cleanup')
            except BaseException as failure:
                cleanup.append(type(failure).__name__)
        result['restoration_proved'] = ('before' in result and 'after' in result and
                (canonical(android_session.network_identity(result['before'])) ==
                 canonical(android_session.network_identity(result['after'])) if android else
                 canonical(result['before']) == canonical(result['after'])))
        inspections = []
        for child in command_children:
            joined, code = False, None
            try:
                code = child.wait(5)
                joined = True
            except BaseException as failure:
                cleanup.append('original-inspection-child-'+type(failure).__name__)
            inspections.append({'pid': child.pid, 'joined': joined, 'exit_code': code})
        result['inspection_children'] = inspections
        result['cleanup_errors'] = cleanup
        result['cleanup_proved'] = (not cleanup and all(child['joined'] for child in inspections) and
                                   ((android and result.get('android_original_service_cleanup_proved') is True and result.get('android_containment_proved') is True) or
                                    (not android and app is not None and app.poll() == 0)) and
                                   peer is not None and peer.poll() is not None and
                                   result.get('controller_cleanup_proved') is True and
                                   result['restoration_proved'])
        if not result['cleanup_proved']:
            result['status'] = 'failed'
        if (windows or android) and result['status'] == 'failed':
            try:
                if peer is None or result.get('peer_exit_code') is None or peer_log_capture is None:
                    raise ValueError('The original peer join or log identity is unavailable')
                original_log, original_info = peer_log_capture
                if not original_log.closed:
                    raise ValueError('The original peer log is still open')
                peer_log_path = Path(original_log.name)
                info = peer_log_path.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        (info.st_dev, info.st_ino) != (original_info.st_dev, original_info.st_ino) or
                        info.st_size > 1 << 20):
                    raise ValueError('The original peer log changed identity or exceeded its bound')
                with peer_log_path.open('rb') as stream:
                    opened = os.fstat(stream.fileno())
                    if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size):
                        raise ValueError('The original peer log changed before readback')
                    peer_log_bytes = stream.read((1 << 20)+1)
                current = peer_log_path.lstat()
                if (len(peer_log_bytes) != info.st_size or
                        (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) !=
                        (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)):
                    raise ValueError('The original peer log changed during readback')
                peer_log_evidence = evidence/'desktop-connect-peer.log'
                with peer_log_evidence.open('xb') as stream:
                    stream.write(peer_log_bytes)
                result['peer_log_diagnostic'] = {'available': True, 'path': peer_log_evidence.name,
                    'size': len(peer_log_bytes), 'sha256': hashlib.sha256(peer_log_bytes).hexdigest(),
                    'original_peer_pid': peer.pid, 'original_peer_exit_code': result['peer_exit_code']}
            except BaseException as diagnostic_error:
                result['peer_log_diagnostic'] = {'available': False, 'failure': type(diagnostic_error).__name__}
        try:
            publish(evidence/('android-connect-qualification.json' if android else 'desktop-connect-qualification.json'), result)
        except BaseException as publication_error:
            if error is None:
                error = publication_error
                result['failure_stage'] = 'receipt-publication'
            else:
                error.add_note('The bounded desktop failure receipt could not be published: '+type(publication_error).__name__)
    if error is not None:
        if not android:
            # Surface the original App's own failure stage and log tail in the
            # job log, so a CI failure is diagnosable without the artifact.
            try:
                if phase_root is not None and (phase_root/'desktop-connect-result.json').exists():
                    app_final = read_json(phase_root/'desktop-connect-result.json')
                    print('Original App result:', json.dumps({k: app_final.get(k) for k in
                          ('status', 'failure_stage', 'connect', 'traffic', 'loss', 'disconnect')}), flush=True)
                receipt_path = phase_root/'windows-self-test-error.json' if phase_root is not None else None
                if windows and receipt_path is not None and receipt_path.exists() and receipt_path.stat().st_size <= 16384:
                    print('Original App self-test receipt:', receipt_path.read_text('utf-8', 'replace'), flush=True)
                app_log_path = evidence/'desktop-connect-app.log'
                if app_log_path.exists():
                    tail = app_log_path.read_bytes()[-8192:].decode('utf-8', 'replace')
                    print('Original App log tail:\n'+tail, flush=True)
            except BaseException as diagnostic_error:
                print('Original App diagnostics unavailable:', type(diagnostic_error).__name__, flush=True)
        raise ValueError('Desktop connection gate failed at '+result['failure_stage']) from error
    if result['status'] != 'passed':
        raise ValueError('Desktop connection ownership cleanup was not proved')
    print('Verified actual Android App / strict VpnService / kernel TUN / private DNS+HTTP / peer loss / lockdown / original retirement and OS restoration' if android else 'Verified real packaged App Connect / WG system TUN / private DNS+HTTP / loss / original disconnect restoration', flush=True)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--android-connect']:
        connection=argparse.ArgumentParser(description='Actual same-run Android App/VpnService/lockdown qualification')
        connection.add_argument('--android-connect',action='store_true')
        connection.add_argument('--native',type=Path,required=True)
        connection.add_argument('--apk',type=Path,required=True)
        connection.add_argument('--evidence',type=Path,required=True)
        request=connection.parse_args()
        desktop_connect(request.native,'android',request.evidence,android_apk=request.apk)
        raise SystemExit(0)
    if sys.argv[1:2] == ['--desktop-connect']:
        connection = argparse.ArgumentParser(description='Actual packaged desktop Connect/TUN connection gate')
        connection.add_argument('--desktop-connect', action='store_true')
        connection.add_argument('--package', type=Path, required=True)
        connection.add_argument('--family', choices=('windows', 'portable-windows', 'macos'), required=True)
        connection.add_argument('--evidence', type=Path, required=True)
        request = connection.parse_args()
        desktop_connect(request.package, request.family, request.evidence)
        raise SystemExit(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--source', type=Path, help='pristine disposable exact core checkout')
    parser.add_argument('--xray', type=Path, help='pristine disposable exact Xray checkout')
    parser.add_argument('--pq', type=Path, help='verified desktop PQ link-input directory')
    parser.add_argument('--cache', type=Path, help='owned Rust incremental build cache')
    parser.add_argument('--tor-compiled', type=Path, help='exact Windows Tor compile artifact; accepted only after native tests')
    parser.add_argument('--dnssec-compiled', type=Path, help='exact native Linux pinned validator build; verified and cryptographically tested before packaging')
    args = parser.parse_args()
    build(args.target, args.destination, source=args.source, xray=args.xray, pq=args.pq, cache=args.cache, tor_compiled=args.tor_compiled, dnssec_compiled=args.dnssec_compiled)

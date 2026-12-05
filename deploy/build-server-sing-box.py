#!/usr/bin/env python3
"""Build the full, exactly pinned server CLI with masked UDP batching.

Only owned dependency copies are patched. The canonical image keeps the original
checksum-verified libcronet.so and release license. No live runtime is started.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('server_hy2_policy', ROOT/'deploy/prepare-hysteria2-deadlines.py')
POLICY = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(POLICY)
CORE = '36c518d82febfc36a2ce65ab5557ab14948e9afa'
VERSION = '1.14.7'
TOOLCHAIN = 'go1.26.11'
INSTALLER_SHA256 = 'bd6c98664579071e3c3dacccca684ac47c2cb04762402131b4a0a717c6f687ab'
TARGETS = ('linux/amd64', 'linux/arm64')
TAGS = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego'
SHARED_LDFLAGS = '-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0'
MAX_BINARY = 200 * 1024 * 1024
SOURCE_INPUTS = {
    'go.mod': '7474d73a63c67cf73253f7d3bd771deecbc096d3fa939bd365480e4d04cb2c21',
    'go.sum': 'dfc0142498cdc87a404f764348e61f21bf2406b20ebe27d85ec566835ae02162',
    'constant/version.go': '127973f39452f1160c1f43bd3a7c711f1b0578e834cab543e0bf003f1bedcffc',
    'release/DEFAULT_BUILD_TAGS': '82e10e608ca6e958c9d7fe1f4a523b151e6c25407682264e2434a081e108befa',
    'release/LDFLAGS': 'd0a3a04eb9ac5f3018978515e4864ba61cca69d9a99101d11d7970e537a1991d',
    'LICENSE': '650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c',
}
QUIC = {
    'module': 'github.com/sagernet/quic-go', 'version': 'v0.61.0-sing-box-mod.16',
    'sum': 'h1:lbYSW7JcDaNnBKIc6x4c8FHGrQXQ9i5DuYXQrzbe5QA=',
    'copy': 'routervpn-server-quic-packet-transform',
    'guards': {'sys_conn.go': 'ead513686887d6560d36a2b81807a14b89e78581',
               'sys_conn_oob.go': '6de32e129825996101430d74bbb58adacb8dc312',
               'send_conn.go': '48a9b7e4c391f25a3a70379727f31691d82273cd'},
    'patches': POLICY.QUIC_PACKET_TRANSFORM_PATCHES,
    'extra': {'routervpn_packet_transform.go': 'quic_packet_transform.go.tmpl'},
}
HY2 = {
    'module': 'github.com/sagernet/sing-quic',
    'version': 'v0.7.2-0.20261130061349-ffca1ff8aeb0',
    'sum': 'h1:Oc4PALE0jEbB+OBO2gNiku7msKj/Ia/Jnkap0xNFixs=',
    'copy': 'routervpn-server-hysteria2-packet-transform',
    'guards': {POLICY.SALAMANDER: '7769e7a9da062c983923b254c9110dd134ddc601'},
    'patches': {POLICY.SALAMANDER: POLICY.SALAMANDER_READ_CAPACITY_PATCHES},
    'extra': {'hysteria2/routervpn_salamander_transform.go': 'salamander_packet_transform.go.tmpl'},
}
MODULES = (QUIC, HY2)


def run(arguments, *, cwd=None, env=None, timeout=1200):
    result = subprocess.run(arguments, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Server engine command failed: ' + ' '.join(arguments[:3]) + '\n' + result.stdout[-8000:] + result.stderr[-8000:])
    return result.stdout.strip()


def environment(target, *, compile=True):
    if target not in TARGETS:
        raise ValueError('Unsupported server sing-box target')
    system, arch = target.split('/')
    env = os.environ.copy()
    env.update(GOTOOLCHAIN=TOOLCHAIN if compile else 'local', GOWORK='off', GOFLAGS='',
               GOEXPERIMENT='', CGO_ENABLED='0', GOOS=system, GOARCH=arch,
               GOAMD64='v1', GOARM64='v8.0', GOMAXPROCS='2', GOSUMDB='sum.golang.org',
               GOPRIVATE='', GONOSUMDB='', GONOPROXY='', GOPROXY='https://proxy.golang.org,direct')
    env.pop('GOARM', None)
    return env


def regular(path, maximum):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1 or not 0 < path.stat().st_size <= maximum:
        raise ValueError('Invalid owned server input: ' + str(path))
    return path.read_bytes()


def inputs():
    return [Path(__file__).resolve(), ROOT/'deploy/prepare-hysteria2-deadlines.py',
            ROOT/'mobile/hysteria2/quic_packet_transform.go.tmpl',
            ROOT/'mobile/hysteria2/salamander_packet_transform.go.tmpl',
            ROOT/'server/sing-box/install-release.sh']


def admit_installer():
    raw = regular(ROOT/'server/sing-box/install-release.sh', 16*1024)
    if hashlib.sha256(raw).hexdigest() != INSTALLER_SHA256:
        raise ValueError('Server installer differs from the pinned 1.14.7 library/archive release')


def digest():
    admit_installer()
    result = hashlib.sha256(b'routervpn-server-sing-box\0')
    for path in dict.fromkeys(inputs()):
        result.update(path.relative_to(ROOT).as_posix().encode() + b'\0' + path.read_bytes())
    return result.hexdigest()


def replacement_suffix():
    return ('\n' + ''.join('replace ' + item['module'] + ' ' + item['version'] + ' => ./' + item['copy'] + '\n' for item in MODULES)).encode()


def checkout(source):
    source = Path(source).resolve()
    if run(['git', '-C', str(source), 'rev-parse', 'HEAD']) != CORE:
        raise ValueError('Server sing-box requires exact revision ' + CORE)
    original = subprocess.check_output(['git', '-C', str(source), 'show', 'HEAD:go.mod'])
    if hashlib.sha256(original).hexdigest() != SOURCE_INPUTS['go.mod']:
        raise ValueError('Pinned server module identity changed')
    for name, expected in SOURCE_INPUTS.items():
        raw = regular(source/name, 512 * 1024)
        if name == 'go.mod' and raw == original + replacement_suffix():
            continue
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('Pinned server source changed: ' + name)
    changed = run(['git', '-C', str(source), 'diff', '--name-only', 'HEAD']).splitlines()
    if set(changed) - {'go.mod'}:
        raise ValueError('Unrelated tracked server source edits')
    untracked = run(['git', '-C', str(source), 'ls-files', '--others', '--exclude-standard']).splitlines()
    prefixes = tuple(item['copy'] + '/' for item in MODULES)
    if any(not name.startswith(prefixes) for name in untracked):
        raise ValueError('Unrelated untracked server source files')
    return source, original


def prepare(source, env):
    source, original = checkout(source)
    POLICY.module_plan(source, env=env, modules=MODULES)
    for item in MODULES:
        target = source/item['copy']
        if target.exists() or target.is_symlink():
            POLICY.verify_tree(item, target)
            continue
        info = json.loads(run(['go', 'mod', 'download', '-json', item['module'] + '@' + item['version']], cwd=source, env=env))
        if info.get('Path') != item['module'] or info.get('Version') != item['version'] or info.get('Sum') != item['sum'] or info.get('Error'):
            raise ValueError('Pinned server dependency download differs')
        with tempfile.TemporaryDirectory(prefix='.routervpn-server-module-', dir=source) as temp:
            stage = Path(temp)/'module'
            stage.mkdir()
            POLICY.extract_verified(item, Path(info['Zip']), stage)
            stage.rename(target)
    # All module trees verify before a single byte of the module graph changes.
    for item in MODULES:
        POLICY.verify_tree(item, source/item['copy'])
    current = (source/'go.mod').read_bytes()
    expected = original + replacement_suffix()
    if current != expected:
        fd, name = tempfile.mkstemp(prefix='.routervpn-server-', suffix='.mod', dir=source)
        temp = Path(name)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(expected)
            temp.chmod(stat.S_IMODE((source/'go.mod').stat().st_mode))
            if (source/'go.mod').read_bytes() != current:
                raise ValueError('Server module changed during preparation')
            os.replace(temp, source/'go.mod')
        finally:
            temp.unlink(missing_ok=True)
    verify_source(source, env)
    return source


def verify_source(source, env):
    source, _ = checkout(source)
    POLICY.verify(source, env=env, modules=MODULES)


def fetch_source(destination):
    destination.mkdir()
    run(['git', 'init', '--quiet', str(destination)])
    run(['git', '-C', str(destination), 'remote', 'add', 'origin', 'https://github.com/SagerNet/sing-box.git'])
    run(['git', '-C', str(destination), 'fetch', '--quiet', '--depth=1', 'origin', CORE])
    run(['git', '-C', str(destination), 'checkout', '--quiet', '--detach', 'FETCH_HEAD'])
    checkout(destination)


def check_binary(binary, target, env):
    raw = regular(binary, MAX_BINARY)
    if raw[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Server engine is not a little-endian ELF64 binary')
    arch = target.split('/')[1]
    if int.from_bytes(raw[18:20], 'little') != {'amd64': 62, 'arm64': 183}[arch]:
        raise ValueError('Server engine machine type differs')
    metadata = run(['go', 'version', '-m', str(binary)], env=env)
    for expected in (TOOLCHAIN, 'GOOS=linux', 'GOARCH='+arch, 'CGO_ENABLED=0', '-tags='+TAGS, 'vcs.revision='+CORE):
        if expected not in metadata:
            raise ValueError('Server build metadata differs: ' + expected)
    for item in MODULES:
        if '\tdep\t'+item['module']+'\t'+item['version'] not in metadata or '\t=>\t./'+item['copy']+'\t' not in metadata:
            raise ValueError('Server engine lost its owned dependency copy')
    # Keep the compiler metadata portable when the verified bundle is staged or
    # its binary is copied beside the original libcronet.so in the final image.
    lines = metadata.splitlines()
    if not lines[0].endswith(': ' + TOOLCHAIN):
        raise ValueError('Server engine compiler header differs')
    lines[0] = 'sing-box: ' + TOOLCHAIN
    return raw, '\n'.join(lines)


def verify(destination, target, env=None, binary=None):
    admit_installer()
    destination = Path(destination).absolute()
    env = environment(target, compile=False) if env is None else env
    receipt = json.loads(regular(destination/'SING-BOX-RUNTIME.json', 64 * 1024))
    raw, metadata = check_binary(destination/'sing-box' if binary is None else Path(binary), target, env)
    expected = {'schema_version': 1, 'runtime': 'sing-box', 'upstream_version': VERSION, 'upstream_revision': CORE,
                'toolchain': TOOLCHAIN, 'target': target, 'cgo_enabled': False, 'build_tags': TAGS,
                'policy_sha256': digest(), 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                'official_binary': False, 'requires_official_libcronet': True,
                'modules': [{'module': item['module'], 'version': item['version'], 'upstream_h1': item['sum'], 'copy': item['copy']} for item in MODULES]}
    if receipt != expected:
        raise ValueError('Server engine receipt differs from the exact build policy')
    if hashlib.sha256(regular(destination/'SING-BOX-LICENSE', 128*1024)).hexdigest() != SOURCE_INPUTS['LICENSE']:
        raise ValueError('Server engine source license differs')
    if regular(destination/'BUILDINFO.txt', 128*1024) != (metadata+'\n').encode():
        raise ValueError('Server engine build-info receipt differs')
    return receipt


def build(target, destination, source=None):
    env = environment(target)
    policy = digest()
    if run(['go', 'env', 'GOVERSION'], env=env) != TOOLCHAIN:
        raise ValueError('Server sing-box requires ' + TOOLCHAIN)
    destination = Path(destination).absolute()
    if destination.is_symlink():
        raise ValueError('Refusing a linked server output')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and any(destination.iterdir()):
        verify(destination, target, env)
        return destination
    with tempfile.TemporaryDirectory(prefix='.server-sing-box-build-', dir=destination.parent) as temp:
        temp = Path(temp)
        if source is None:
            source = temp/'source'
            fetch_source(source)
        source = prepare(source, env)
        print('Prepared exact full-feature sing-box server source', flush=True)
        # Resolve only this target's compiled closure; do not download Cronet
        # libraries for every other architecture or modify cached dependencies.
        run(['go', 'list', '-mod=readonly', '-tags='+TAGS, '-deps', './cmd/sing-box'], cwd=source, env=env)
        run(['go', 'mod', 'verify'], cwd=source, env=env)
        stage = temp/'bundle'
        stage.mkdir()
        ldflags = '-X github.com/sagernet/sing-box/constant.Version='+VERSION+' '+SHARED_LDFLAGS+' -s -w -buildid='
        print('Compiling exact full-feature sing-box server '+target, flush=True)
        run(['go', 'build', '-mod=readonly', '-p', '2', '-trimpath', '-buildvcs=true', '-tags='+TAGS,
             '-ldflags='+ldflags, '-o', str(stage/'sing-box'), './cmd/sing-box'], cwd=source, env=env)
        verify_source(source, env)
        if digest() != policy:
            raise ValueError('Server build policy changed during compilation')
        raw, metadata = check_binary(stage/'sing-box', target, env)
        receipt = {'schema_version': 1, 'runtime': 'sing-box', 'upstream_version': VERSION, 'upstream_revision': CORE,
                   'toolchain': TOOLCHAIN, 'target': target, 'cgo_enabled': False, 'build_tags': TAGS,
                   'policy_sha256': policy, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                   'official_binary': False, 'requires_official_libcronet': True,
                   'modules': [{'module': item['module'], 'version': item['version'], 'upstream_h1': item['sum'], 'copy': item['copy']} for item in MODULES]}
        (stage/'SING-BOX-RUNTIME.json').write_text(json.dumps(receipt, sort_keys=True, indent=2)+'\n')
        (stage/'SING-BOX-LICENSE').write_bytes((source/'LICENSE').read_bytes())
        (stage/'BUILDINFO.txt').write_text(metadata+'\n')
        (stage/'sing-box').chmod(0o755)
        verify(stage, target, env)
        if destination.exists():
            destination.rmdir()
        os.replace(stage, destination)
    print('Built verified patched sing-box '+target, flush=True)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--binary', type=Path, help='installed binary to check against an existing receipt')
    args = parser.parse_args()
    if args.binary is not None and not args.verify:
        parser.error('--binary requires --verify')
    verify(args.destination, args.target, binary=args.binary) if args.verify else build(args.target, args.destination, args.source)

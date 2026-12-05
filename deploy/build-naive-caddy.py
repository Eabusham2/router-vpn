#!/usr/bin/env python3
"""Build the checksum-pinned Naive Caddy and its narrow writer/UOT adapter."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
INPUT = ROOT / 'server/naive/caddy'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def environment():
    env = dict(os.environ, GOTOOLCHAIN='local', GOWORK='off', GOENV='off', CGO_ENABLED='0',
               GOMAXPROCS='4', GOPROXY='https://proxy.golang.org', GOSUMDB='sum.golang.org',
               GOPRIVATE='', GONOPROXY='', GONOSUMDB='', GOFLAGS='')
    for name in ('GOOS', 'GOARCH', 'GOAMD64', 'GOARM64', 'GOEXPERIMENT', 'GODEBUG'):
        env.pop(name, None)
    return env


def download(go, record, env, work):
    raw = subprocess.check_output([go, 'mod', 'download', '-json', record['module'] + '@' + record['version']],
                                  cwd=work, env=env, timeout=180)
    value = json.loads(raw)
    if (value.get('Error') or value.get('Path') != record['module'] or value.get('Version') != record['version']
            or value.get('Sum') != record['sum'] or value.get('GoModSum') != record['go_mod_sum']):
        raise ValueError('Pinned module checksum changed: ' + record['module'])
    return value


def stage_caddy(work, info, record, patch_sha256):
    archive = Path(info['Zip'])
    patch = INPUT / 'caddy-quic-payload.patch'
    if sha(archive) != record['zip_sha256'] or sha(patch) != patch_sha256:
        raise ValueError('Pinned Caddy patch inputs changed')
    before, after = record['source_files_sha256'], record['patched_files_sha256']
    if set(before) != set(after) or not before:
        raise ValueError('Pinned Caddy patch file set differs')
    prefix = record['module'] + '@' + record['version'] + '/'
    members = {}
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            if not member.filename.startswith(prefix):
                raise ValueError('Unexpected Caddy source archive path')
            relative = Path(member.filename[len(prefix):])
            if (not relative.parts or relative.is_absolute() or '..' in relative.parts
                    or member.is_dir() or relative.as_posix() in members):
                raise ValueError('Unexpected Caddy source archive entry')
            members[relative.as_posix()] = bundle.read(member)
    for name, expected in before.items():
        if name not in members or hashlib.sha256(members[name]).hexdigest() != expected:
            raise ValueError('Pinned Caddy source changed: ' + name)
    expected_files = {name: hashlib.sha256(data).hexdigest() for name, data in members.items()}
    expected_files.update(after)
    source = work / 'caddy-owned'
    def verify():
        if source.is_symlink() or not source.is_dir():
            raise ValueError('Caddy module copy is not owned')
        actual = set()
        for path in source.rglob('*'):
            if path.is_symlink():
                raise ValueError('Linked source in Caddy module copy')
            if path.is_file():
                relative = path.relative_to(source).as_posix()
                if path.stat().st_nlink != 1 or expected_files.get(relative) != sha(path):
                    raise ValueError('Caddy module copy changed: ' + relative)
                actual.add(relative)
        if actual != set(expected_files):
            raise ValueError('Caddy module copy file set changed')
    if source.exists():
        verify()
        return source
    source.mkdir()
    for name, data in members.items():
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(patch)],
                   cwd=source, check=True, timeout=10)
    verify()
    return source


def prepare(work, go, env):
    lock = json.loads((INPUT / 'sources.json').read_text())
    if subprocess.check_output([go, 'env', 'GOVERSION'], env=env, text=True).strip() != lock['go']:
        raise ValueError('Naive Caddy requires the pinned Go toolchain ' + lock['go'])
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()):
        raise ValueError('Use an empty owned Naive build workspace')
    for name in ('go.mod', 'go.sum', 'main.go'):
        shutil.copyfile(INPUT / name, work / name)
    modules = {name: download(go, lock[name], env, work) for name in ('caddy', 'forwardproxy', 'sing_uot')}
    record = lock['forwardproxy']
    archive = Path(modules['forwardproxy']['Zip'])
    if sha(archive) != record['zip_sha256']:
        raise ValueError('Pinned forwardproxy source archive changed')
    prefix = record['module'] + '@' + record['version'] + '/'
    source = work / 'forwardproxy'
    source.mkdir()
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.infolist():
            if not member.filename.startswith(prefix):
                raise ValueError('Unexpected forwardproxy source archive path')
            relative = Path(member.filename[len(prefix):])
            if relative.is_absolute() or '..' in relative.parts or member.is_dir():
                raise ValueError('Unexpected forwardproxy source archive entry')
            target = source / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bundle.read(member))
    target = source / 'forwardproxy.go'
    patch = INPUT / 'forwardproxy-response-controller.patch'
    if sha(target) != record['source_sha256'] or sha(patch) != lock['patch_sha256']:
        raise ValueError('Pinned forwardproxy patch input changed')
    subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(patch)], cwd=source, check=True, timeout=10)
    if sha(target) != record['patched_sha256']:
        raise ValueError('Patched forwardproxy source digest differs')
    caddy_source = stage_caddy(work, modules['caddy'], lock['caddy'], lock['caddy_patch_sha256'])
    subprocess.run([go, 'mod', 'edit', '-replace=' + lock['caddy']['module'] + '@'
                    + lock['caddy']['version'] + '=./' + caddy_source.name],
                   cwd=work, env=env, check=True, timeout=10)
    return lock, modules


def build(work, go, target, output):
    env = environment()
    lock, modules = prepare(work, go, env)
    subprocess.run([go, 'mod', 'verify'], cwd=work, env=env, check=True, timeout=180)
    system, arch = target.split('/')
    if system not in ('linux', 'darwin') or arch not in ('amd64', 'arm64'):
        raise ValueError('Unsupported Naive Caddy target')
    env.update(GOOS=system, GOARCH=arch)
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([go, 'build', '-p', '4', '-mod=readonly', '-trimpath', '-buildvcs=false',
                    '-ldflags=-s -w -buildid=', '-o', str(output), '.'], cwd=work, env=env, check=True, timeout=1200)
    receipt = {'schema': 1, 'target': target, 'go': lock['go'], 'caddy': lock['caddy'],
               'forwardproxy': lock['forwardproxy'], 'sing_uot': lock['sing_uot'],
               'patch_sha256': lock['patch_sha256'],
               'caddy_patch_sha256': lock['caddy_patch_sha256'], 'binary_sha256': sha(output)}
    output.with_suffix('.build.json').write_text(json.dumps(receipt, indent=2) + '\n')
    licenses = output.parent / 'caddy-licenses'
    licenses.mkdir(exist_ok=True)
    for name, source in (('caddy.LICENSE', Path(modules['caddy']['Dir']) / 'LICENSE'),
                         ('forwardproxy.LICENSE', work / 'forwardproxy/LICENSE')):
        shutil.copyfile(source, licenses / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', default='go')
    parser.add_argument('--target', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()
    if args.work:
        build(args.work.resolve(), args.go, args.target, args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='routervpn-naive-build-') as directory:
            build(Path(directory), args.go, args.target, args.output.resolve())


if __name__ == '__main__':
    main()

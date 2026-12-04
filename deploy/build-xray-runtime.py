#!/usr/bin/env python3
"""Build corrected Xray from its exact revision for one desktop/server target.

The destination is an owned build directory, not an installed live runtime.
No precompiled upstream or moving-ref fallback is accepted.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('shared_xray',ROOT/'deploy/prepare-xray-runtime.py')
POLICY=importlib.util.module_from_spec(spec);spec.loader.exec_module(POLICY)
go_spec=importlib.util.spec_from_file_location('xray_windows_go_sockets',ROOT/'deploy/prepare-go-windows-sockets.py')
GO_SOCKETS=importlib.util.module_from_spec(go_spec);go_spec.loader.exec_module(GO_SOCKETS)
TARGETS=tuple(f'{system}/{arch}' for system in ('linux','darwin','windows') for arch in ('amd64','arm64'))
TOOLCHAIN='go1.26.3'
MAX_BINARY=160*1024*1024
CLIENT_POLICY=POLICY
SERVER_TOOLCHAIN='go1.27.4'
SERVER_MODE=False


class ServerPolicy:
    """New server engine; native client source/API pins remain unchanged."""
    XRAY_PIN='676eaf66f8f05d4d558ee7a74b4736623d3feeb9'
    VERSION='26.11.9'
    # Exact upstream and complete corrected bytes. Unchanged TLS access files
    # retain upstream's type checks and immediate, GC-safe pointer conversion.
    HASHES={
        'proxy/freedom/freedom.go': ('c3b162c361d114612616fe0067ff47e63bf3b0f212ed66f1a2d1b02c608cc48a', 'a4d2023ed0601ad5966bc7a9d7567001edbc3dee789a5a034e81ea3df4328cff'),
        'common/xudp/xudp.go': ('b34735e9297496e671f957b609b04008f4314b30661a2439d8aae505bcd39a73', 'a3526b3d22bdb024b611cfc5dee469a3bb127347a50487188e9dd96b3fbcc567'),
        'common/mux/reader.go': ('5c9d351301aea7e45d60f0ea1ef3cc39758fabd314c3a7d5d7731bf5bb2d9b57', '2b24dc6e90be56437643fc23f3a0f709a52d7ee5cbae434ad637bb7e05ee523b'),
        'common/buf/reader.go': ('240248dc3b9001477a46ae471eaedde858ca4cd6c7fd10870f30f974211b5a4c', 'b44e53d3eb85529df88dbec6cdc4b47927d59b72de909c5cebf9f9e1b71c1332'),
        'transport/internet/finalmask/fragment/conn.go': ('724d1eec92e2fef12f9589230d7b8b3f205725458a0553c3d89ae51b005ec7fc', '374ccfa227d1d2203926f5383dcb11f4c17a7c21d3d0422c0d8047f545c45d95'),
        'proxy/proxy.go': ('2fbb0ccef9d4a6d81139976494289b349c26e8468076a491d5f80481136a2b84', '9d27b2cc566eacb28b72a501bbf4a7fa5019ed6cb339950b696030a7fa30bc41'),
        'transport/internet/splithttp/client.go': ('b528c116a72e77cb51e4fb1978a07d0e92d6b0587e0bafb3011d4891a63499dc', '19e6b44b3cf5828499f7c075a37a39151f62e34ee7fdb7acb050c61fd152f669'),
        'proxy/vless/vless.go': ('c84230c108ba2683640a8020e5b363f7ff6d381428180a13ec92825fb050ce4d', 'c84230c108ba2683640a8020e5b363f7ff6d381428180a13ec92825fb050ce4d'),
        'common/utils/access_field.go': ('48ee87e8ea38c1eac7fd4efeaba63a8ec544cbdd30f4dc14a1ead1d14773fd41', '48ee87e8ea38c1eac7fd4efeaba63a8ec544cbdd30f4dc14a1ead1d14773fd41'),
        'proxy/vless/inbound/inbound.go': ('bca095d17af679ba7e6c0793fe624ac71dff0a36a316a436170bc643f13a392b', 'bca095d17af679ba7e6c0793fe624ac71dff0a36a316a436170bc643f13a392b'),
        'proxy/vless/outbound/outbound.go': ('c8fe91583d2de7d507a8cfb8766e543558910ded8110431076c914443e154537', 'c8fe91583d2de7d507a8cfb8766e543558910ded8110431076c914443e154537'),
    }

    @staticmethod
    def digest():
        value=hashlib.sha256(b'routervpn-server-xray\0')
        for path in (Path(__file__).resolve(), *CLIENT_POLICY.sources()):
            value.update(str(path.relative_to(ROOT)).encode()+b'\0'+path.read_bytes())
        return value.hexdigest()

    @staticmethod
    def checkout(root):
        actual=subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD'],text=True).strip()
        if actual!=ServerPolicy.XRAY_PIN or not (root/'go.mod').read_text().startswith('module github.com/xtls/xray-core\n'):
            raise ValueError('Server Xray requires its exact pinned source')

    @staticmethod
    def http_publication(text):
        # Retain the tested client publication/close ownership semantics while
        # adapting only the upstream channel wrapper introduced since26.7.11.
        pairs=CLIENT_POLICY.CONNECTIONS.PATCHES['transport/internet/splithttp/client.go']
        fixed=next(new for old,new in pairs if old.startswith('type WaitReadCloser'))
        fixed=fixed.replace('Wait chan struct{}','wait *done.Instance')
        fixed=fixed.replace('close(w.Wait)','w.wait.Close()').replace('<-w.Wait','<-w.wait.Wait()')
        if 'w.Wait' in fixed:
            raise ValueError('Server HTTP publication retained a stale channel API')
        text=text[:text.index('type WaitReadCloser struct {')]+fixed+'\n'
        anchor='func (c *DefaultDialerClient) Close() error {\n'
        if text.count(anchor)!=1:
            raise ValueError('Server HTTP close owner changed')
        return text.replace(anchor,anchor+'\tc.closed.Store(true)\n',1)

    @staticmethod
    def prepare(root):
        root=Path(root).resolve()
        ServerPolicy.checkout(root)
        candidates={}
        for relative,(before,after) in ServerPolicy.HASHES.items():
            path=root/relative
            text=path.read_text()
            actual=hashlib.sha256(text.encode()).hexdigest()
            if actual==after:
                continue
            if actual!=before:
                raise ValueError('Server Xray source boundary changed: '+relative)
            if relative in CLIENT_POLICY.DATAGRAMS.PATCHES:
                text=CLIENT_POLICY.DATAGRAMS.patch_text(relative,text)
            elif relative=='transport/internet/splithttp/client.go':
                text=ServerPolicy.http_publication(text)
            elif relative in CLIENT_POLICY.CONNECTIONS.PATCHES:
                text=CLIENT_POLICY.CONNECTIONS.patch_text(relative,text)
            elif relative==CLIENT_POLICY.VISION.SOURCE:
                text=CLIENT_POLICY.VISION.transformed(text)
            if hashlib.sha256(text.encode()).hexdigest()!=after:
                raise ValueError('Server Xray correction differs: '+relative)
            candidates[path]=text
        # Validate every boundary before publishing any correction.
        for path,text in candidates.items():
            path.write_text(text)
        return ServerPolicy.digest()


def select_server():
    global POLICY, TOOLCHAIN, SERVER_MODE
    POLICY,TOOLCHAIN,SERVER_MODE=ServerPolicy,SERVER_TOOLCHAIN,True

def run(args,*,cwd=None,env=None):
    return subprocess.check_output(args,cwd=cwd,env=env,text=True,timeout=600).strip()

def marker(policy):
    return 'routervpn-'+POLICY.XRAY_PIN+'.'+policy

def environment(target):
    if target not in TARGETS:raise ValueError('Unsupported Xray build target')
    if SERVER_MODE and not target.startswith('linux/'):
        raise ValueError('The isolated server Xray profile supports Linux only')
    system,arch=target.split('/')
    env=os.environ.copy()
    env.update(GOTOOLCHAIN=TOOLCHAIN,GOWORK='off',GOFLAGS='',CGO_ENABLED='0',GOOS=system,GOARCH=arch,
               GOAMD64='v1',GOARM64='v8.0',GOSUMDB='sum.golang.org')
    return env

def regular(path,maximum):
    if path.is_symlink() or not path.is_file() or not 0<path.stat().st_size<=maximum:
        raise ValueError('Invalid engine package input: '+str(path))
    return path.read_bytes()

def check_target(binary,target,env):
    metadata=run(['go','version','-m',str(binary)],env=env)
    system,arch=target.split('/')
    for required in ('GOOS='+system,'GOARCH='+arch,'CGO_ENABLED=0',TOOLCHAIN):
        if required not in metadata:raise ValueError('Engine build metadata differs: '+required)

def reuse(destination,target,policy,env):
    receipt=json.loads(regular(destination/'XRAY-RUNTIME.json',8192))
    binary=destination/('xray.exe' if target.startswith('windows/') else 'xray')
    raw=regular(binary,MAX_BINARY)
    expected={'schema_version':1,'runtime':'xray','version':POLICY.VERSION,'upstream_revision':POLICY.XRAY_PIN,
              'policy_sha256':policy,'target':target,'toolchain':TOOLCHAIN,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    if receipt!=expected:raise ValueError('Existing engine bundle differs from this exact source policy')
    regular(destination/'XRAY-LICENSE',128*1024)
    check_target(binary,target,env)
    return receipt

def fetch_source(path):
    run(['git','init',str(path)])
    run(['git','-C',str(path),'remote','add','origin','https://github.com/XTLS/Xray-core.git'])
    # Retry only the same public origin and exact revision. A failed download
    # cannot become an unchecked archive, moving-ref fallback or ready runtime.
    command=['git','-C',str(path),'fetch','--depth=1','origin',POLICY.XRAY_PIN]
    for attempt in range(3):
        try:
            run(command)
            break
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt==2:raise
            time.sleep(2**attempt)
    run(['git','-C',str(path),'checkout','--detach','FETCH_HEAD'])
    POLICY.checkout(Path(path))

def build(target,destination,source=None):
    env=environment(target)
    if target.startswith('windows/'):
        env=GO_SOCKETS.environment(env=env)
    destination=Path(destination).absolute()
    if destination.is_symlink():raise ValueError('Refusing a symlink engine destination')
    destination.parent.mkdir(parents=True,exist_ok=True)
    policy=POLICY.digest()
    if destination.is_dir() and any(destination.iterdir()):
        reuse(destination,target,policy,env)
        print('Reused verified corrected Xray '+target,flush=True)
        return destination
    # Publish all files together. A failed compile or validation cannot leave a
    # partial directory that another package builder mistakes for ready.
    with tempfile.TemporaryDirectory(prefix='.xray-build-',dir=destination.parent) as temp:
        temp=Path(temp)
        if source is None:
            source=temp/'source';fetch_source(source)
        source=Path(source).resolve()
        POLICY.prepare(source)
        if run(['go','env','GOVERSION'],env=env)!=TOOLCHAIN:raise ValueError('Incorrect pinned Go compiler')
        run(['go','mod','download'],cwd=source,env=env)
        run(['go','mod','verify'],cwd=source,env=env)
        stage=temp/'bundle';stage.mkdir()
        binary=stage/('xray.exe' if target.startswith('windows/') else 'xray')
        ldflags='-s -w -buildid= -checklinkname=0 -X github.com/xtls/xray-core/core.build='+marker(policy)
        run(['go','build','-mod=readonly','-trimpath','-buildvcs=false','-ldflags='+ldflags,'-o',str(binary),'./main'],cwd=source,env=env)
        check_target(binary,target,env)
        raw=regular(binary,MAX_BINARY)
        receipt={'schema_version':1,'runtime':'xray','version':POLICY.VERSION,'upstream_revision':POLICY.XRAY_PIN,
                 'policy_sha256':policy,'target':target,'toolchain':TOOLCHAIN,'size':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        (stage/'XRAY-RUNTIME.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
        license=regular(source/'LICENSE',128*1024)
        (stage/'XRAY-LICENSE').write_bytes(license)
        binary.chmod(0o755)
        reuse(stage,target,policy,env)
        if destination.exists():destination.rmdir() # require an empty owned staging destination
        os.replace(stage,destination)
    print('Built corrected Xray '+target+' '+policy,flush=True)
    return destination

def build_matrix(destination,source=None):
    """Reuse one build-owned verified checkout across all six native targets.

    Each architecture still passes the ordinary compile/receipt/metadata path.
    Per-target publication remains atomic; the release gate owns matrix closure.
    """
    destination=Path(destination).absolute()
    if destination.is_symlink():raise ValueError('Refusing a symlink engine matrix')
    destination.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.xray-matrix-',dir=destination.parent) as temp:
        if source is None:
            source=Path(temp)/'source'
            fetch_source(source)
        source=Path(source).resolve()
        POLICY.checkout(source)
        targets=tuple(t for t in TARGETS if t.startswith('linux/')) if SERVER_MODE else TARGETS
        return [build(target,destination/target.replace('/','-'),source) for target in targets]


def verify_server(directory,target):
    """Verify the owned Linux image payload without downloading a Go compiler."""
    if target not in ('linux/amd64','linux/arm64'):
        raise ValueError('Invalid server Xray target')
    receipt=json.loads(regular(directory/'XRAY-RUNTIME.json',8192))
    raw=regular(directory/'xray',MAX_BINARY)
    policy=ServerPolicy.digest()
    expected={'schema_version':1,'runtime':'xray','version':ServerPolicy.VERSION,
              'upstream_revision':ServerPolicy.XRAY_PIN,'policy_sha256':policy,
              'target':target,'toolchain':SERVER_TOOLCHAIN,'size':len(raw),
              'sha256':hashlib.sha256(raw).hexdigest()}
    if receipt!=expected or raw[:6]!=b'\x7fELF\x02\x01':
        raise ValueError('Server Xray receipt or ELF payload differs')
    if struct.unpack_from('<H',raw,18)[0] != {'linux/amd64':62,'linux/arm64':183}[target]:
        raise ValueError('Server Xray ELF architecture differs')
    regular(directory/'XRAY-LICENSE',128*1024)
    output=subprocess.check_output([str(directory/'xray'),'version'],text=True,timeout=10)
    if not any('Xray '+ServerPolicy.VERSION in line and SERVER_TOOLCHAIN in line and
               'routervpn-'+ServerPolicy.XRAY_PIN+'.'+policy in line for line in output.splitlines()):
        raise ValueError('Server Xray does not identify its corrected source/compiler')
    return receipt

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target',choices=(*TARGETS,'all'));parser.add_argument('destination',type=Path)
    parser.add_argument('--source',type=Path,help='existing disposable exact-pinned source checkout')
    parser.add_argument('--server',action='store_true',help='isolated modern Linux server engine; client defaults stay pinned')
    parser.add_argument('--verify',action='store_true',help='verify and execute an already built native server payload')
    args=parser.parse_args()
    if args.server:select_server()
    if args.verify:
        if not args.server:parser.error('--verify requires the server profile')
        print(json.dumps(verify_server(args.destination,args.target),sort_keys=True))
    elif args.target=='all':build_matrix(args.destination,args.source)
    else:build(args.target,args.destination,args.source)

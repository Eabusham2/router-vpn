#!/usr/bin/env python3
"""Preserve native HY2 deadlines, cleanup ownership and upstream masking speed.

Only checksum-verified, disposable copies of the two pinned modules are changed.
The shared QUIC connection, normal SendDatagram API, framing, and socket owner
remain unchanged. The pinned Salamander implementation receives its exact
upstream XOR optimization. All clients and the relay use these source inputs.
"""
from pathlib import Path, PurePosixPath
import argparse
import base64
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CORE = '1ac1a339cb1223e9c70eae14c44411c75033c02d'
MAX_BYTES, MAX_FILES = 32 * 1024 * 1024, 5000
QUIC = {
    'module': 'github.com/sagernet/quic-go',
    'version': 'v0.61.0-sing-box-mod.7',
    'sum': 'h1:sW2O+DoNF+my1PGlSZ3zG2N+fdxLR3DC0l4sXCM0lBE=',
    'copy': 'routervpn-patched-quic-deadlines',
    'guards': {'connection.go': '3df2ac2a8c64a9504c5843b49e3138318e734894',
               'datagram_queue.go': '06329ce7137cabf590c7c09b4c012f9a89e06d55'},
    'patches': {},
    'extra': {'routervpn_datagram_deadline.go': 'quic_datagram_deadline.go.tmpl',
              'routervpn_datagram_deadline_test.go': 'quic_datagram_deadline_test.go.tmpl'},
}
HY2 = {
    'module': 'github.com/sagernet/sing-quic', 'version': 'v0.7.0',
    'sum': 'h1:dgbJdRYsa9DXbgjchnuVf2xhAvjY4/jylWdNNVZWmRU=',
    'copy': 'routervpn-patched-hysteria2-deadlines',
    'guards': {'hysteria2/packet.go': '316f475b0c37c0751482124d283d24f3afe71d58',
               'hysteria2/client.go': '72671aa578a4656ab087225f1cc3477cebd9ddda',
               'hysteria2/service.go': 'e79582f0d3d56b5bc522dcc253ba04aa58272e8b'},
    'patches': {'hysteria2/packet.go': (
        ('\tquicConn        *quic.Conn\n', '\tquicConn        routerVPNHysteriaPacketConnection\n'),
        ('\treadDeadline    pipe.Deadline\n', '\treadDeadline    pipe.Deadline\n\twriteDeadline   pipe.Deadline\n\tdeadlineMu      sync.Mutex\n'),
        ('func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, onDestroy func())',
         'func newUDPPacketConn(ctx context.Context, quicConn routerVPNHysteriaPacketConnection, onDestroy func())'),
        ('\t\treadDeadline: pipe.MakeDeadline(),\n', '\t\treadDeadline: pipe.MakeDeadline(),\n\t\twriteDeadline: pipe.MakeDeadline(),\n'),
        ('return c.quicConn.SendDatagram(buffer.Bytes())',
         'err := c.quicConn.RouterVPNSendDatagram(c.ctx, c.writeDeadline.Wait(), buffer.Bytes())\n'
         '\tif c.ctx.Err() != nil {\n\t\treturn net.ErrClosed\n\t}\n\treturn err'),
        ('func (c *udpPacketConn) closeWithError(err error) {\n\tc.cancel(err)\n}',
         'func (c *udpPacketConn) closeWithError(err error) {\n'
         '\tc.deadlineMu.Lock()\n\tdefer c.deadlineMu.Unlock()\n\tc.cancel(err)\n'
         '\tc.readDeadline.Set(time.Time{})\n\tc.writeDeadline.Set(time.Time{})\n}'),
        ('func (c *udpPacketConn) SetDeadline(t time.Time) error {\n\treturn os.ErrInvalid\n}',
         'func (c *udpPacketConn) SetDeadline(t time.Time) error {\n\treturn c.routerVPNSetPacketDeadlines(t, true, true)\n}'),
        ('func (c *udpPacketConn) SetReadDeadline(t time.Time) error {\n\tc.readDeadline.Set(t)\n\treturn nil\n}',
         'func (c *udpPacketConn) SetReadDeadline(t time.Time) error {\n\treturn c.routerVPNSetPacketDeadlines(t, true, false)\n}'),
        ('func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {\n\treturn os.ErrInvalid\n}',
         'func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {\n\treturn c.routerVPNSetPacketDeadlines(t, false, true)\n}'),
    ), 'hysteria2/client.go': (
        ('\tconnAccess sync.Mutex\n',
         '\tconnAccess sync.Mutex\n\trouterVPNWorkers sync.WaitGroup\n\trouterVPNRetiring bool\n'),
        ('func (c *Client) offer(ctx context.Context) (*clientQUICConnection, error) {\n\tc.connAccess.Lock()\n',
         'func (c *Client) offer(ctx context.Context) (*clientQUICConnection, error) {\n\tc.connAccess.Lock()\n'
         '\tif c.routerVPNRetiring {\n\t\tc.connAccess.Unlock()\n\t\treturn nil, net.ErrClosed\n\t}\n'),
        ('\tc.pending = pending\n\tc.connAccess.Unlock()\n\n\tgo c.completeOffer(pending, offerCtx)\n',
         '\tc.pending = pending\n\tc.routerVPNWorkers.Add(1)\n\tc.connAccess.Unlock()\n\n'
         '\tgo func() {\n\t\tdefer c.routerVPNWorkers.Done()\n\t\tc.completeOffer(pending, offerCtx)\n\t}()\n'),
        ('\tgo func() {\n\t\t<-quicConn.Context().Done()\n\t\tconn.closeWithError(context.Cause(quicConn.Context()))\n\t}()\n',
         '\tc.routerVPNWorkers.Add(1)\n\tgo func() {\n\t\tdefer c.routerVPNWorkers.Done()\n'
         '\t\t<-quicConn.Context().Done()\n\t\tconn.closeWithError(context.Cause(quicConn.Context()))\n\t}()\n'),
        ('\t\tn, err = c.Stream.Read(p)\n\t\treturn n, qtls.WrapError(err)\n',
         '\t\tn, err = c.Stream.Read(p)\n\t\treturn n, routerVPNHysteriaReadError(err)\n'),
        ('\tn, err = c.Stream.Read(p)\n\treturn n, qtls.WrapError(err)\n}',
         '\tn, err = c.Stream.Read(p)\n\treturn n, routerVPNHysteriaReadError(err)\n}'),
        ('func (c *clientConn) Close() error {\n'
         '\tc.Stream.CancelRead(0)\n\terr := c.Stream.Close()\n'
         '\t// quic-go\'s Stream.Close does not unblock a Write blocked on flow control,\n'
         '\t// but a past write deadline does; buffered data and the FIN are unaffected.\n'
         '\tc.Stream.SetWriteDeadline(time.Now())\n\treturn err\n}',
         'func (c *clientConn) Close() error {\n'
         '\tc.Stream.CancelRead(0)\n\terr := c.Stream.Close()\n'
         '\t// quic-go\'s Stream.Close does not unblock a Write blocked on flow control,\n'
         '\t// but a past write deadline does; buffered data and the FIN are unaffected.\n'
         '\tc.Stream.SetWriteDeadline(time.Now())\n\treturn routerVPNHysteriaCloseResult(c.Stream, err)\n}'),
    ), 'hysteria2/service.go': (
        ('func (c *serverConn) Close() error {\n'
         '\tc.Stream.CancelRead(0)\n\terr := c.Stream.Close()\n'
         '\t// quic-go\'s Stream.Close does not unblock a Write blocked on flow control,\n'
         '\t// but a past write deadline does; buffered data and the FIN are unaffected.\n'
         '\tc.Stream.SetWriteDeadline(time.Now())\n\treturn err\n}',
         'func (c *serverConn) Close() error {\n'
         '\treturn routerVPNHysteriaCloseServer(c.Stream)\n}'),
    )},
    'extra': {'hysteria2/routervpn_packet_deadline.go': 'packet_deadline.go.tmpl',
              'hysteria2/routervpn_packet_deadline_test.go': 'packet_deadline_test.go.tmpl',
              'hysteria2/routervpn_stream_close.go': 'stream_close.go.tmpl',
              'hysteria2/routervpn_stream_close_test.go': 'stream_close_test.go.tmpl'},
}
# Backport the exact Salamander implementation shipped by official sing-box 1.14.7.
# Source: SagerNet/sing-quic ffca1ff8aeb0dd69d056e7dafd71dd6f1948bc02.
# Result SHA256: 5d41e59e0b631569e9631144b3a67e79276e122435372ffc775164364c8abd64.
# Mask framing and password capacity stay upstream-identical. XORBytes selects
# Go's architecture implementation; the wrapper never exposes its raw socket.
SALAMANDER = 'hysteria2/salamander.go'
HY2['guards'][SALAMANDER] = 'a18ea5f7af9f9f762a41152831debe81e632239b'
HY2['patches'][SALAMANDER] = (
    (
        '\nimport (\n\t"net"\n\n\t"github.com/sagernet/sing/common"\n\t"github.com/sagernet/sing/common/buf"\n'
        '\t"github.com/sagernet/sing/common/bufio"\n',
        '\nimport (\n\t"crypto/subtle"\n\t"net"\n\n\t"github.com/sagernet/sing/common/buf"\n'
        '\t"github.com/sagernet/sing/common/bufio"\n'
    ),
    (
        '\nconst ObfsTypeSalamander = "salamander"\n\ntype SalamanderPacketConn struct {\n',
        '\nconst ObfsTypeSalamander = "salamander"\n\n'
        'func salamanderXOR(dst, src []byte, key *[blake2b.Size256]byte, keyOffset int) int {\n'
        '\tfor len(src) > 0 {\n\t\tn := subtle.XORBytes(dst, src, key[keyOffset:])\n'
        '\t\tdst, src = dst[n:], src[n:]\n\t\tkeyOffset = (keyOffset + n) % blake2b.Size256\n\t}\n'
        '\treturn keyOffset\n}\n\ntype SalamanderPacketConn struct {\n'
    ),
    (
        '\t}\n\tif n <= salamanderSaltLen {\n\t\treturn\n\t}\n'
        '\tkey := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))\n'
        '\tfor index, c := range p[salamanderSaltLen:n] {\n\t\tp[index] = c ^ key[index%blake2b.Size256]\n\t}\n'
        '\treturn n - salamanderSaltLen, addr, nil\n}\n',
        '\t}\n\tif n <= salamanderSaltLen {\n\t\treturn 0, addr, nil\n\t}\n'
        '\tkey := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))\n'
        '\tdata := p[:copy(p, p[salamanderSaltLen:n])]\n\tsalamanderXOR(data, data, &key, 0)\n'
        '\treturn n - salamanderSaltLen, addr, nil\n}\n'
    ),
    (
        '\tbuffer := buf.NewSize(len(p) + salamanderSaltLen)\n\tdefer buffer.Release()\n'
        '\tbuffer.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.Bytes()...))\n\tfor index, c := range p {\n'
        '\t\tcommon.Must(buffer.WriteByte(c ^ key[index%blake2b.Size256]))\n\t}\n'
        '\t_, err = s.PacketConn.WriteTo(buffer.Bytes(), addr)\n\tif err != nil {\n',
        '\tbuffer := buf.NewSize(len(p) + salamanderSaltLen)\n\tdefer buffer.Release()\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.WriteRandom(salamanderSaltLen)...))\n'
        '\tsalamanderXOR(buffer.Extend(len(p)), p, &key, 0)\n'
        '\t_, err = s.PacketConn.WriteTo(buffer.Bytes(), addr)\n\tif err != nil {\n'
    ),
    (
        '}\n\nfunc (s *VectorisedSalamanderPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {\n'
        '\tbuffer := buf.NewSize(salamanderSaltLen)\n\tbuffer.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.Bytes()...))\n\tfor i := range p {\n'
        '\t\tp[i] ^= key[i%blake2b.Size256]\n\t}\n'
        '\terr = s.writer.WriteVectorisedPacket([]*buf.Buffer{buffer, buf.As(p)}, M.SocksaddrFromNet(addr))\n'
        '\tif err != nil {\n\t\treturn\n\t}\n\treturn len(p), nil\n}\n\n'
        'func (s *VectorisedSalamanderPacketConn) WriteVectorisedPacket(buffers []*buf.Buffer, destination M.Socksaddr) error {\n'
        '\theader := buf.NewSize(salamanderSaltLen)\n\tdefer header.Release()\n'
        '\theader.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, header.Bytes()...))\n\tvar bufferIndex int\n'
        '\tfor _, buffer := range buffers {\n\t\tcontent := buffer.Bytes()\n'
        '\t\tfor index, c := range content {\n'
        '\t\t\tcontent[bufferIndex+index] = c ^ key[bufferIndex+index%blake2b.Size256]\n\t\t}\n'
        '\t\tbufferIndex += len(content)\n\t}\n'
        '\treturn s.writer.WriteVectorisedPacket(append([]*buf.Buffer{header}, buffers...), destination)\n',
        '}\n\n'
        'func (s *VectorisedSalamanderPacketConn) WriteVectorisedPacket(buffers []*buf.Buffer, destination M.Socksaddr) error {\n'
        '\theader := buf.NewSize(salamanderSaltLen)\n\theader.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, header.Bytes()...))\n\tvar keyOffset int\n'
        '\tfor _, buffer := range buffers {\n\t\tcontent := buffer.Bytes()\n'
        '\t\tkeyOffset = salamanderXOR(content, content, &key, keyOffset)\n\t}\n'
        '\treturn s.writer.WriteVectorisedPacket(append([]*buf.Buffer{header}, buffers...), destination)\n'
    ),
    (
        '\nfunc NewSalamanderClientConn(conn net.Conn, password []byte) net.Conn {\n'
        '\twriter, isVectorised := bufio.CreateVectorisedWriter(conn)\n\tif isVectorised {\n'
        '\t\treturn &VectorisedSalamanderConn{\n\t\t\tSalamanderConn: SalamanderConn{\n'
        '\t\t\t\tConn:     conn,\n\t\t\t\tpassword: password[:len(password):len(password)],\n\t\t\t},\n'
        '\t\t\twriter: writer,\n\t\t}\n\t} else {\n\t\treturn &SalamanderConn{\n\t\t\tConn:     conn,\n'
        '\t\t\tpassword: password[:len(password):len(password)],\n\t\t}\n\t}\n}\n',
        '\nfunc NewSalamanderClientConn(conn net.Conn, password []byte) net.Conn {\n\treturn &SalamanderConn{\n'
        '\t\tConn:     conn,\n\t\tpassword: password[:len(password):len(password)],\n\t}\n}\n'
    ),
    (
        '\t}\n\tif n <= salamanderSaltLen {\n\t\treturn\n\t}\n'
        '\tkey := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))\n'
        '\tfor index, c := range p[salamanderSaltLen:n] {\n\t\tp[index] = c ^ key[index%blake2b.Size256]\n\t}\n'
        '\treturn n - salamanderSaltLen, nil\n}\n',
        '\t}\n\tif n <= salamanderSaltLen {\n\t\treturn 0, nil\n\t}\n'
        '\tkey := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))\n'
        '\tdata := p[:copy(p, p[salamanderSaltLen:n])]\n\tsalamanderXOR(data, data, &key, 0)\n'
        '\treturn n - salamanderSaltLen, nil\n}\n'
    ),
    (
        '\tbuffer := buf.NewSize(len(p) + salamanderSaltLen)\n\tdefer buffer.Release()\n'
        '\tbuffer.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.Bytes()...))\n\tfor index, c := range p {\n'
        '\t\tcommon.Must(buffer.WriteByte(c ^ key[index%blake2b.Size256]))\n\t}\n'
        '\t_, err = s.Conn.Write(buffer.Bytes())\n\tif err != nil {\n',
        '\tbuffer := buf.NewSize(len(p) + salamanderSaltLen)\n\tdefer buffer.Release()\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.WriteRandom(salamanderSaltLen)...))\n'
        '\tsalamanderXOR(buffer.Extend(len(p)), p, &key, 0)\n\t_, err = s.Conn.Write(buffer.Bytes())\n'
        '\tif err != nil {\n'
    ),
    (
        '\treturn s.Conn\n}\n\ntype VectorisedSalamanderConn struct {\n\tSalamanderConn\n'
        '\twriter N.VectorisedWriter\n}\n\n'
        'func (s *VectorisedSalamanderConn) Write(p []byte) (n int, err error) {\n'
        '\tbuffer := buf.NewSize(salamanderSaltLen)\n\tdefer buffer.Release()\n'
        '\tbuffer.WriteRandom(salamanderSaltLen)\n'
        '\tkey := blake2b.Sum256(append(s.password, buffer.Bytes()...))\n\tfor i := range p {\n'
        '\t\tp[i] ^= key[i%blake2b.Size256]\n\t}\n'
        '\t_, err = bufio.WriteVectorised(s.writer, [][]byte{buffer.Bytes(), p})\n\tif err != nil {\n'
        '\t\treturn\n\t}\n\treturn len(p), nil\n}\n',
        '\treturn s.Conn\n}\n'
    ),
)
MODULES = (QUIC, HY2)


def inputs():
    return [Path(__file__).resolve(), *sorted((ROOT/'mobile/hysteria2').glob('*.tmpl'))]


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def transform(spec, relative, data, reverse=False):
    guard = spec['guards'].get(relative)
    if not reverse and guard and git_blob(data) != guard:
        raise ValueError('Pinned HY2 deadline source changed: ' + relative)
    edits = spec['patches'].get(relative, ())
    for old, new in reversed(edits) if reverse else edits:
        source, target = (new, old) if reverse else (old, new)
        source, target = source.encode(), target.encode()
        if data.count(source) != 1:
            raise ValueError('Unexpected HY2 deadline patch boundary: ' + relative)
        data = data.replace(source, target, 1)
    if reverse and guard and git_blob(data) != guard:
        raise ValueError('Prepared HY2 deadline source has unrelated changes: ' + relative)
    return data


def h1(rows):
    value = ''.join(digest + '  ' + name + '\n' for name, digest in sorted(rows))
    return 'h1:' + base64.b64encode(hashlib.sha256(value.encode()).digest()).decode()


def safe_relative(name):
    path = PurePosixPath(name)
    if (not name or str(path) != name or path.is_absolute() or '..' in path.parts or
            any(char in name for char in ('\\', '\n', '\r', '\0', ':'))):
        raise ValueError('Unsafe deadline module path')
    return name


def template(name):
    return (ROOT/'mobile/hysteria2'/name).read_bytes()


def verify_tree(spec, directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('HY2 deadline copy must be an owned directory')
    rows, total, extras = [], 0, set()
    prefix = spec['module'] + '@' + spec['version'] + '/'
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError('HY2 deadline copy contains a linked or special entry')
        if path.is_dir():
            continue
        relative = safe_relative(path.relative_to(directory).as_posix())
        if path.stat().st_nlink != 1:
            raise ValueError('HY2 deadline source has a foreign hardlink owner')
        total += path.stat().st_size
        if total > MAX_BYTES or len(rows) + len(extras) >= MAX_FILES:
            raise ValueError('HY2 deadline module exceeds source bounds')
        data = path.read_bytes()
        if relative in spec['extra']:
            if data != template(spec['extra'][relative]):
                raise ValueError('Prepared HY2 deadline helper differs: ' + relative)
            extras.add(relative)
        else:
            rows.append((prefix + relative, hashlib.sha256(transform(spec, relative, data, True)).hexdigest()))
    if extras != set(spec['extra']) or h1(rows) != spec['sum']:
        raise ValueError('Prepared HY2 deadline copy lost its exact module identity')


def prepare_existing(spec, directory):
    try:
        verify_tree(spec, directory)
        return
    except ValueError:
        if spec['module'] != HY2['module']:
            raise
    # Upgrade only a complete, checksum-verified copy from before the upstream
    # Salamander backport; unrelated or partially modified trees still fail.
    legacy = dict(spec, guards={key: value for key, value in spec['guards'].items() if key != SALAMANDER},
                  patches={key: value for key, value in spec['patches'].items() if key != SALAMANDER})
    verify_tree(legacy, directory)
    path = directory / SALAMANDER
    before = path.read_bytes()
    after = transform(spec, SALAMANDER, before)
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, name = tempfile.mkstemp(prefix='.routervpn-salamander-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(after)
        temporary.chmod(mode)
        if path.is_symlink() or path.read_bytes() != before:
            raise ValueError('Pinned Salamander source changed during its owned upgrade')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    verify_tree(spec, directory)


def extract_verified(spec, archive, target):
    rows, total, seen = [], 0, set()
    prefix = spec['module'] + '@' + spec['version'] + '/'
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        if not entries or len(entries) > MAX_FILES:
            raise ValueError('Invalid HY2 deadline archive size')
        for entry in entries:
            name = entry.filename
            if not name.startswith(prefix):
                raise ValueError('HY2 deadline archive has a foreign module prefix')
            relative = safe_relative(name[len(prefix):])
            if (entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16) or
                    relative in seen or relative in spec['extra']):
                raise ValueError('Unsafe or duplicate HY2 deadline archive member')
            seen.add(relative)
            total += entry.file_size
            if total > MAX_BYTES or entry.file_size > MAX_BYTES:
                raise ValueError('HY2 deadline archive exceeds source bounds')
            data = source.read(entry)
            rows.append((name, hashlib.sha256(data).hexdigest()))
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(transform(spec, relative, data))
        if h1(rows) != spec['sum']:
            raise ValueError('HY2 deadline archive does not match its pinned h1 checksum')
    for relative, name in spec['extra'].items():
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(template(name))
    verify_tree(spec, target)


def module_plan(vendor, go='go', env=None, *, modules=MODULES):
    plan = json.loads(subprocess.check_output([go, 'mod', 'edit', '-json'], cwd=vendor, env=env, text=True))
    if plan.get('Module', {}).get('Path') != 'github.com/sagernet/sing-box':
        raise ValueError('Expected the owned native core module')
    for spec in modules:
        requirements = [r for r in plan.get('Require', []) if r['Path'] == spec['module']]
        if len(requirements) != 1 or requirements[0]['Version'] != spec['version']:
            raise ValueError('HY2 deadlines require the exact pinned dependency versions')
        replacements = [r for r in plan.get('Replace', []) or [] if r['Old']['Path'] == spec['module']]
        expected = {'Old': {'Path': spec['module'], 'Version': spec['version']},
                    'New': {'Path': './' + spec['copy']}}
        if replacements and replacements != [expected]:
            raise ValueError('Refusing an unrelated HY2 deadline replacement')


def prepare(vendor, *, modules=MODULES):
    vendor = vendor.resolve()
    if subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip() != CORE:
        raise ValueError('HY2 deadlines require the exact disposable native core')
    module_plan(vendor, modules=modules)
    for spec in modules:
        target = vendor / spec['copy']
        if target.exists() or target.is_symlink():
            prepare_existing(spec, target)
            continue
        info = json.loads(subprocess.check_output(
            ['go', 'mod', 'download', '-json', spec['module'] + '@' + spec['version']], cwd=vendor, text=True))
        if (info.get('Path') != spec['module'] or info.get('Version') != spec['version'] or
                info.get('Sum') != spec['sum'] or info.get('Error')):
            raise ValueError('HY2 deadline download metadata differs from the pinned module')
        with tempfile.TemporaryDirectory(prefix='.routervpn-hy2-', dir=vendor) as temporary:
            staged = Path(temporary) / 'module'
            staged.mkdir()
            extract_verified(spec, Path(info['Zip']), staged)
            staged.rename(target)
    for spec in modules:
        subprocess.run(['go', 'mod', 'edit', '-replace=' + spec['module'] + '@' + spec['version'] + '=./' + spec['copy']], cwd=vendor, check=True)
    verify(vendor, modules=modules)
    print('Prepared exact HY2 deadlines, stream cleanup and upstream Salamander XOR acceleration')


def verify(vendor, go='go', env=None, *, modules=MODULES):
    vendor = vendor.resolve()
    module_plan(vendor, go, env, modules=modules)
    for spec in modules:
        info = json.loads(subprocess.check_output([go, 'list', '-m', '-json', spec['module']], cwd=vendor, env=env, text=True))
        replacement = info.get('Replace') or {}
        if (info.get('Version') != spec['version'] or replacement.get('Path') != './' + spec['copy'] or
                Path(replacement.get('Dir', '')).resolve() != vendor / spec['copy']):
            raise ValueError('Native core lost its verified HY2 deadline module copy')
        verify_tree(spec, vendor / spec['copy'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    verify(args.vendor) if args.verify else prepare(args.vendor)

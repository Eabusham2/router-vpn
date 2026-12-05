#!/usr/bin/env python3
"""Preserve native HY2 deadlines, ownership and transform-aware UDP batching.

Only checksum-verified, disposable copies of the two pinned modules are changed.
The shared QUIC connection, normal SendDatagram API, framing, and socket owner
remain unchanged. The pinned Salamander implementation receives its exact
upstream XOR optimization and reserves salt outside the caller's receive buffer.
Optimized UDP I/O always passes through the explicit per-datagram mask codec.
All clients and the relay use these source inputs.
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
# Receive capacity belongs to the unmasked QUIC datagram. Its eight-byte salt
# must fit in addition to the caller's buffer; this does not raise the path MTU.
# Keep the upstream-only form so complete older prepared copies can be verified
# and upgraded without accepting unrelated dependency edits.
SALAMANDER_UPSTREAM_PATCHES = HY2['patches'][SALAMANDER]
SALAMANDER_READ_CAPACITY_PATCHES = (
    (
        '''func (s *SalamanderPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = s.PacketConn.ReadFrom(p)
	if err != nil {
		return
	}
	if n <= salamanderSaltLen {
		return 0, addr, nil
	}
	key := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))
	data := p[:copy(p, p[salamanderSaltLen:n])]
	salamanderXOR(data, data, &key, 0)
	return n - salamanderSaltLen, addr, nil
}
''',
        '''func (s *SalamanderPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	if len(p) == 0 {
		_, addr, err = s.PacketConn.ReadFrom(p)
		return 0, addr, err
	}
	// The caller's capacity is for QUIC ciphertext; the wire also carries salt.
	buffer := buf.NewSize(len(p) + salamanderSaltLen)
	defer buffer.Release()
	wire := buffer.FreeBytes()
	for {
		n, addr, err = s.PacketConn.ReadFrom(wire)
		if err != nil {
			return 0, addr, err
		}
		if n <= salamanderSaltLen {
			continue
		}
		key := blake2b.Sum256(append(s.password, wire[:salamanderSaltLen]...))
		salamanderXOR(p, wire[salamanderSaltLen:n], &key, 0)
		return n - salamanderSaltLen, addr, nil
	}
}
''',
    ),
    (
        '''func (s *SalamanderConn) Read(p []byte) (n int, err error) {
	n, err = s.Conn.Read(p)
	if err != nil {
		return
	}
	if n <= salamanderSaltLen {
		return 0, nil
	}
	key := blake2b.Sum256(append(s.password, p[:salamanderSaltLen]...))
	data := p[:copy(p, p[salamanderSaltLen:n])]
	salamanderXOR(data, data, &key, 0)
	return n - salamanderSaltLen, nil
}
''',
        '''func (s *SalamanderConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		_, err = s.Conn.Read(p)
		return 0, err
	}
	// The caller's capacity is for QUIC ciphertext; the wire also carries salt.
	buffer := buf.NewSize(len(p) + salamanderSaltLen)
	defer buffer.Release()
	wire := buffer.FreeBytes()
	for {
		n, err = s.Conn.Read(wire)
		if err != nil {
			return 0, err
		}
		if n <= salamanderSaltLen {
			continue
		}
		key := blake2b.Sum256(append(s.password, wire[:salamanderSaltLen]...))
		salamanderXOR(p, wire[salamanderSaltLen:n], &key, 0)
		return n - salamanderSaltLen, nil
	}
}
''',
    ),
)
HY2['patches'][SALAMANDER] += SALAMANDER_READ_CAPACITY_PATCHES
# Both pinned QUIC versions use these exact edit hunks. The server builder
# supplies its own original-file guards and complete upstream module checksum.
QUIC_PACKET_TRANSFORM_PATCHES = {
    'sys_conn.go': (
        ('''
func wrapConn(pc net.PacketConn) (rawConn, error) {
	var sysConn syscall.RawConn
	syscallConn, isSyscallConn := pc.(syscall.Conn)
''', '''
func wrapConn(pc net.PacketConn) (rawConn, error) {
	if conn, handled, err := wrapPacketTransform(pc); handled {
		return conn, err
	}
	var sysConn syscall.RawConn
	syscallConn, isSyscallConn := pc.(syscall.Conn)
'''),
        ('''// as passed to [DialConn] and [DialEarlyConn].
func wrapNetConn(c net.Conn) (rawConn, error) {
	var sysConn syscall.RawConn
	syscallConn, isSyscallConn := c.(syscall.Conn)
''', '''// as passed to [DialConn] and [DialEarlyConn].
func wrapNetConn(c net.Conn) (rawConn, error) {
	if conn, handled, err := wrapConnectedPacketTransform(c); handled {
		return conn, err
	}
	var sysConn syscall.RawConn
	syscallConn, isSyscallConn := c.(syscall.Conn)
'''),
        ('''type basicConn struct {
	net.PacketConn
	supportsDF bool
}

''', '''type basicConn struct {
	net.PacketConn
	supportsDF     bool
	packetReadSize int
}

'''),
        ('''
func (c *basicConn) ReadPacket() (receivedPacket, error) {
	buffer := getPacketBuffer()
	// The packet size should not exceed protocol.MaxPacketBufferSize bytes
	// If it does, we only read a truncated packet, which will then end up undecryptable
	buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
	n, addr, err := c.ReadFrom(buffer.Data)
	if err != nil {
''', '''
func (c *basicConn) ReadPacket() (receivedPacket, error) {
	buffer := readPacketBuffer(c.packetReadSize)
	n, addr, err := c.ReadFrom(buffer.Data)
	if err != nil {
'''),
        ('''type basicConnectedConn struct {
	net.Conn
	remoteAddr net.Addr
	supportsDF bool
}

''', '''type basicConnectedConn struct {
	net.Conn
	remoteAddr     net.Addr
	supportsDF     bool
	packetReadSize int
}

'''),
        ('''
func (c *basicConnectedConn) ReadPacket() (receivedPacket, error) {
	buffer := getPacketBuffer()
	// The packet size should not exceed protocol.MaxPacketBufferSize bytes
	// If it does, we only read a truncated packet, which will then end up undecryptable
	buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
	n, err := c.Read(buffer.Data)
	if err != nil {
''', '''
func (c *basicConnectedConn) ReadPacket() (receivedPacket, error) {
	buffer := readPacketBuffer(c.packetReadSize)
	n, err := c.Read(buffer.Data)
	if err != nil {
'''),
    ),
    'sys_conn_oob.go': (
        ('''	remoteAddr     net.Addr
	remoteAddrPort netip.AddrPort

	readPos uint8
	// Packets received from the kernel, but not yet returned by ReadPacket().
	messages []ipv4.Message
	buffers  [batchSize]*packetBuffer
''', '''	remoteAddr     net.Addr
	remoteAddrPort netip.AddrPort

	readPos        uint8
	packetReadSize int
	// Packets received from the kernel, but not yet returned by ReadPacket().
	messages []ipv4.Message
	buffers  [batchSize]*packetBuffer
'''),
        ('''		c.messages = c.messages[:batchSize]
		// replace buffers data buffers up to the packet that has been consumed during the last ReadBatch call
		for i := uint8(0); i < c.readPos; i++ {
			buffer := getPacketBuffer()
			buffer.Data = buffer.Data[:protocol.MaxPacketBufferSize]
			c.buffers[i] = buffer
			c.messages[i].Buffers[0] = c.buffers[i].Data
		}
''', '''		c.messages = c.messages[:batchSize]
		// replace buffers data buffers up to the packet that has been consumed during the last ReadBatch call
		for i := uint8(0); i < c.readPos; i++ {
			buffer := readPacketBuffer(c.packetReadSize)
			c.buffers[i] = buffer
			c.messages[i].Buffers[0] = c.buffers[i].Data
		}
'''),
        ('''	binary.NativeEndian.PutUint32(b[offset:offset+dataLen], uint32(val.ToHeaderBits()))
	return b
}
''', '''	binary.NativeEndian.PutUint32(b[offset:offset+dataLen], uint32(val.ToHeaderBits()))
	return b
}

func (c *oobConn) setReadPacketSize(size int) { c.packetReadSize = size }

// Transform wrappers account each datagram and accepted wire byte exactly once,
// instead of the native path's first-packet/whole-offered-buffer notifications.
func (c *oobConn) takePacketActivityFuncs() (func(int), func(int)) {
	read, write := c.onRead, c.onWrite
	c.onRead, c.onWrite = nil, nil
	return read, write
}
'''),
    ),
    'send_conn.go': (
        ('''func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && isGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError = true
''', '''func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	n, err := c.writePacketCount(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && gsoSize > 0 && isGSOError(err) {
		p = p[min(max(n, 0), len(p)):]
		// disable GSO for future calls
		c.gotGSOError = true
'''),
        ('''
func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && isPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

''', '''
func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.writePacketCount(p, addr, oob, gsoSize, ecn)
	return err
}

func (c *sconn) writePacketCount(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	n, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && n <= 0 && !c.wroteFirstPacket && isPermissionError(err) {
		n, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return max(n, 0), err
}

'''),
    ),
}

def previous_module_copy(spec):
    return dict(spec, guards=dict(spec['guards']), patches=dict(spec['patches']), extra=dict(spec['extra']))

# New owned paths preserve old prepared sources intact until all current module
# copies verify. Go replacements change only after both fresh copies are ready.
QUIC['previous'] = previous_module_copy(QUIC)
HY2['previous'] = previous_module_copy(HY2)
QUIC['copy'] = 'routervpn-patched-quic-packet-transform'
HY2['copy'] = 'routervpn-patched-hysteria2-packet-transform'
QUIC['guards'].update({
    'sys_conn.go': '112d9e54efc4654a60449e534c72a20e9aec57af',
    'sys_conn_oob.go': 'bf1eac0e27d2d3918d42bf2f589a4f94bb60d111',
    'send_conn.go': '48a9b7e4c391f25a3a70379727f31691d82273cd',
})
QUIC['patches'].update(QUIC_PACKET_TRANSFORM_PATCHES)
QUIC['extra']['routervpn_packet_transform.go'] = 'quic_packet_transform.go.tmpl'
HY2['extra']['hysteria2/routervpn_salamander_transform.go'] = 'salamander_packet_transform.go.tmpl'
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
        if spec['module'] != HY2['module'] or spec['version'] != HY2['version']:
            raise
    # Accept only a complete exact module from before either Salamander change.
    # Reverse the verified former edits before applying the complete current set.
    # A partially modified tree cannot match either full upstream module checksum.
    upstream = dict(spec, patches=dict(spec['patches'], **{SALAMANDER: SALAMANDER_UPSTREAM_PATCHES}))
    unpatched = dict(spec, guards={key: value for key, value in spec['guards'].items() if key != SALAMANDER},
                     patches={key: value for key, value in spec['patches'].items() if key != SALAMANDER})
    for legacy in (upstream, unpatched):
        try:
            verify_tree(legacy, directory)
            break
        except ValueError:
            continue
    else:
        raise ValueError('Prepared HY2 deadline source has unrelated changes')
    path = directory / SALAMANDER
    before = path.read_bytes()
    after = transform(spec, SALAMANDER, transform(legacy, SALAMANDER, before, reverse=True))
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


def previous_module_specs(spec):
    previous = spec.get('previous')
    if previous is None:
        return ()
    candidates = [previous]
    if previous['module'] == HY2['module'] and previous['version'] == HY2['version']:
        candidates.append(dict(previous, patches=dict(previous['patches'], **{SALAMANDER: SALAMANDER_UPSTREAM_PATCHES})))
        candidates.append(dict(previous,
            guards={key: value for key, value in previous['guards'].items() if key != SALAMANDER},
            patches={key: value for key, value in previous['patches'].items() if key != SALAMANDER}))
    return tuple(candidates)


def module_plan(vendor, go='go', env=None, *, modules=MODULES, allow_previous=False):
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
            previous = spec.get('previous')
            old_expected = None if previous is None else {
                'Old': {'Path': previous['module'], 'Version': previous['version']},
                'New': {'Path': './' + previous['copy']}}
            if not allow_previous or replacements != [old_expected]:
                raise ValueError('Refusing an unrelated HY2 deadline replacement')
            # A path name alone never authorizes replacement of an old module.
            # Verify its full original checksum through an exact historical view.
            for historical in previous_module_specs(spec):
                try:
                    verify_tree(historical, vendor / previous['copy'])
                    break
                except ValueError:
                    continue
            else:
                raise ValueError('Previous HY2 module copy has unrelated source changes')


def prepare(vendor, *, modules=MODULES):
    vendor = vendor.resolve()
    if subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip() != CORE:
        raise ValueError('HY2 deadlines require the exact disposable native core')
    module_plan(vendor, modules=modules, allow_previous=True)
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
    print('Prepared exact HY2 deadlines, stream cleanup and Salamander XOR/receive capacity')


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

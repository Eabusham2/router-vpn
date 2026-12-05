"""Own accepted streams and guard authenticated streams and whole datagrams."""
from pathlib import Path
import hashlib
ROOT=Path(__file__).resolve().parents[1]
SOURCE_SHA='10dd204d5f2516e5e7501c610484ed7103c8884f'
INBOUND_SOURCE_SHA='3fc9dc747ade863f92831b199183a38ecedb82f9'
INBOUND_OLD='\terr := h.service.NewConnection(ctx, conn, adapter.UpstreamMetadata(metadata))'
INBOUND_NEW='\tconn = routerVPNOwnInboundStream(conn)\n'+INBOUND_OLD
OLD='return h.method.DialEarlyConn(outConn, destination), nil'
LEGACY='return routerVPNGuardStream(outConn, h.method.DialEarlyConn(outConn, destination)), nil'
NEW='return routerVPNDialStream(ctx, outConn, h.method, destination)'
PACKET_OLD='h.method.DialPacketConn(outConn)'
PACKET_NEW='routerVPNGuardPacket(outConn, h.method)'
ORIGINAL_PEER_BINDING = '''	if options.RouterVPNOriginalPeerExclusions != nil {
		if options.Detour == "" || options.DomainResolver == nil {
			return nil, E.New("ordered hostname requires its saved detour and resolver")
		}
		outboundDialer, err = dialer.BindRouterVPNOriginalPeer(outboundDialer, options.ServerOptions.Build(), options.DomainResolver.Server, *options.RouterVPNOriginalPeerExclusions)
		if err != nil {
			return nil, err
		}
	}
'''
ORIGINAL_PEER_ANCHOR = '\toutbound := &Outbound{'

def bind_original_peer(text):
    if text.count(ORIGINAL_PEER_ANCHOR) != 1:
        raise ValueError('Original Shadowsocks peer constructor changed')
    attached = ORIGINAL_PEER_BINDING + ORIGINAL_PEER_ANCHOR
    if attached in text:
        original = text.replace(attached, ORIGINAL_PEER_ANCHOR, 1)
    else:
        original = text
    if 'RouterVPNOriginalPeerExclusions' in original or 'BindRouterVPNOriginalPeer' in original:
        raise ValueError('Partial or displaced Shadowsocks original peer binding')
    return original.replace(ORIGINAL_PEER_ANCHOR, attached, 1)

TEMPLATES={'ss_stream_guard.go.tmpl':'routervpn_stream_guard.go',
           'ss_packet_guard_test.go.tmpl':'routervpn_packet_guard_test.go'}
def blobsha(data):return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def inputs():return [Path(__file__).resolve(),*(ROOT/'mobile/startwhitening'/name for name in TEMPLATES)]
def patch(text):
    # The ordered compiler can run between two lifecycle preparations. Undo
    # only its complete constructor edit before checking the pinned Git blob.
    attached = ORIGINAL_PEER_BINDING + ORIGINAL_PEER_ANCHOR
    bound = text.count(attached) == 1
    if bound:
        text = text.replace(attached, ORIGINAL_PEER_ANCHOR, 1)
    original=text
    if text.count(PACKET_NEW)==2:original=text.replace(PACKET_NEW,PACKET_OLD)
    elif text.count(PACKET_NEW)!=0:raise ValueError('Partial Shadowsocks packet lifecycle patch')
    if original.count(NEW)==1:original=original.replace(NEW,OLD,1)
    elif original.count(LEGACY)==1:original=original.replace(LEGACY,OLD,1)
    if original.count(OLD)!=1 or original.count(PACKET_OLD)!=2 or blobsha(original.encode())!=SOURCE_SHA:raise ValueError('Pinned Shadowsocks outbound differs; lifecycle patch refused')
    previous=original.replace(OLD,NEW,1)
    output=previous.replace(PACKET_OLD,PACKET_NEW)
    if text not in (original,output,previous,original.replace(OLD,LEGACY,1)):raise ValueError('Partial Shadowsocks lifecycle patch')
    return bind_original_peer(output) if bound else output

def patch_inbound(text):
    original=text
    if text.count(INBOUND_NEW)==1:
        original=text.replace(INBOUND_NEW,INBOUND_OLD,1)
    if original.count(INBOUND_OLD)!=1 or blobsha(original.encode())!=INBOUND_SOURCE_SHA:
        raise ValueError('Pinned Shadowsocks inbound differs; original stream ownership patch refused')
    output=original.replace(INBOUND_OLD,INBOUND_NEW,1)
    if text not in (original,output):
        raise ValueError('Partial Shadowsocks inbound ownership patch')
    return output

WEBSOCKET_SOURCE_SHA='ef2772339f9118c669a99ba586b0a1e5c6e36a53'
WEBSOCKET_EDITS = (
    ('''import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/debug"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

''',
     '''import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/debug"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

'''),
    ('''type WebsocketConn struct {
	net.Conn
	*Writer
	state          ws.State
	reader         *wsutil.Reader
	controlHandler wsutil.FrameHandlerFunc
	remoteAddr     net.Addr
}

''',
     '''type WebsocketConn struct {
	net.Conn
	*Writer
	state                     ws.State
	reader                    *wsutil.Reader
	controlHandler            wsutil.FrameHandlerFunc
	remoteAddr                net.Addr
	readMu                    sync.Mutex
	writeDeadlineMu           sync.Mutex
	writeDeadline             time.Time
	closing                   bool
	closeOnce                 sync.Once
	closeErr                  error
	closeTransport, closeWire func() error
	releaseCache              func()
}

'''),
    ('''func NewConn(conn net.Conn, remoteAddr net.Addr, state ws.State) *WebsocketConn {
	controlHandler := wsutil.ControlFrameHandler(conn, state)
	return &WebsocketConn{
		Conn:  conn,
		state: state,
		reader: &wsutil.Reader{
			Source:          conn,
			State:           state,
			SkipHeaderCheck: !debug.Enabled,
			OnIntermediate:  controlHandler,
		},
		controlHandler: controlHandler,
		remoteAddr:     remoteAddr,
		Writer:         NewWriter(conn, state),
	}
}

func (c *WebsocketConn) Close() error {
	c.Conn.SetWriteDeadline(time.Now().Add(C.TCPTimeout))
	frame := ws.NewCloseFrame(ws.NewCloseFrameBody(
		ws.StatusNormalClosure, "",
	))
	if c.state == ws.StateClientSide {
		frame = ws.MaskFrameInPlace(frame)
	}
	ws.WriteFrame(c.Conn, frame)
	c.Conn.Close()
	return nil
}

''',
     '''func NewConn(conn net.Conn, remoteAddr net.Addr, state ws.State) *WebsocketConn {
	controlHandler := wsutil.ControlFrameHandler(conn, state)
	closeTransport, closeWire, releaseCache := routerVPNWebsocketClosers(conn)
	return &WebsocketConn{
		Conn:           conn,
		closeTransport: closeTransport, closeWire: closeWire, releaseCache: releaseCache,
		state: state,
		reader: &wsutil.Reader{
			Source:          conn,
			State:           state,
			SkipHeaderCheck: !debug.Enabled,
			OnIntermediate:  controlHandler,
		},
		controlHandler: controlHandler,
		remoteAddr:     remoteAddr,
		Writer:         NewWriter(conn, state),
	}
}

// Keep retirement authorities private: they can close only this original
// input. In particular a TLS abort must not enter TLS.Close's fresh 5s alert
// deadline. The only read cache is the pinned WebSocket upgrade's wrapper.
func routerVPNWebsocketClosers(conn net.Conn) (func() error, func() error, func()) {
	transport := conn
	releaseCache := func() {}
	if cached, ok := conn.(*bufio.CachedConn); ok {
		transport = cached.Conn
		releaseCache = func() {
			if buffer := cached.ReadCached(); buffer != nil {
				buffer.Release()
			}
		}
	}
	wire := transport
	if tls, ok := transport.(interface{ NetConn() net.Conn }); ok {
		if original := tls.NetConn(); original != nil {
			wire = original
		}
	}
	return transport.Close, wire.Close, releaseCache
}

func (c *WebsocketConn) Close() error {
	c.closeOnce.Do(func() {
		expired, deadlineErr := c.routerVPNCloseWriteDeadline(time.Now().Add(C.TCPTimeout))
		if expired || deadlineErr != nil {
			c.closeErr = c.closeWire()
		} else {
			frame := ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
			if c.state == ws.StateClientSide {
				frame = ws.MaskFrameInPlace(frame)
			}
			if err := ws.WriteFrame(c.Conn, frame); err != nil {
				c.closeErr = c.closeWire()
			} else {
				c.closeErr = c.closeTransport()
			}
		}
		c.readMu.Lock()
		c.releaseCache()
		c.readMu.Unlock()
	})
	return c.closeErr
}

'''),
    ('''func (c *WebsocketConn) Read(b []byte) (n int, err error) {
	var header ws.Header
	for {
		n, err = c.reader.Read(b)
		if n > 0 {
			err = nil
			return
		}
		if !E.IsMulti(err, io.EOF, wsutil.ErrNoFrameAdvance) {
			err = wrapWsError(err)
			return
		}
		header, err = wrapWsError0(c.reader.NextFrame())
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			if header.Length > 128 {
				err = wsutil.ErrFrameTooLarge
				return
			}
			err = wrapWsError(c.controlHandler(header, c.reader))
			if err != nil {
				return
			}
			continue
		}
		if header.OpCode&ws.OpBinary == 0 {
			err = wrapWsError(c.reader.Discard())
			if err != nil {
				return
			}
			continue
		}
	}
}

''',
     '''func (c *WebsocketConn) Read(b []byte) (n int, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var header ws.Header
	for {
		n, err = c.reader.Read(b)
		if n > 0 {
			err = nil
			return
		}
		if !E.IsMulti(err, io.EOF, wsutil.ErrNoFrameAdvance) {
			err = wrapWsError(err)
			return
		}
		header, err = wrapWsError0(c.reader.NextFrame())
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			if header.Length > 128 {
				err = wsutil.ErrFrameTooLarge
				return
			}
			err = wrapWsError(c.controlHandler(header, c.reader))
			if err != nil {
				return
			}
			continue
		}
		if header.OpCode&ws.OpBinary == 0 {
			err = wrapWsError(c.reader.Discard())
			if err != nil {
				return
			}
			continue
		}
	}
}

'''),
    ('''func (c *WebsocketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

''',
     '''func (c *WebsocketConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadlineMu.Lock()
	defer c.writeDeadlineMu.Unlock()
	if c.closing {
		return net.ErrClosed
	}
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	c.writeDeadline = t
	return nil
}

func (c *WebsocketConn) routerVPNCloseWriteDeadline(when time.Time) (bool, error) {
	c.writeDeadlineMu.Lock()
	defer c.writeDeadlineMu.Unlock()
	c.closing = true
	expired := !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline)
	if !c.writeDeadline.IsZero() && c.writeDeadline.Before(when) {
		when = c.writeDeadline
	}
	return expired, c.Conn.SetWriteDeadline(when)
}

'''),
)

def patch_websocket(text):
    original = text
    for old, new in reversed(WEBSOCKET_EDITS):
        if original.count(new) == 1:
            original = original.replace(new, old, 1)
    if blobsha(original.encode()) != WEBSOCKET_SOURCE_SHA:
        raise ValueError('Pinned WebSocket write-deadline source differs')
    output = original
    for old, new in WEBSOCKET_EDITS:
        if output.count(old) != 1:
            raise ValueError('Pinned WebSocket write-deadline boundary is not unique')
        output = output.replace(old, new, 1)
    if text not in (original, output):
        raise ValueError('Partial WebSocket write-deadline source')
    return output

def prepare(vendor):
    source=Path(vendor)/'protocol/shadowsocks/outbound.go'
    inbound=source.with_name('inbound.go')
    websocket=Path(vendor)/'transport/v2raywebsocket/conn.go'
    helpers={source.with_name(target):(ROOT/'mobile/startwhitening'/name).read_bytes() for name,target in TEMPLATES.items()}
    if source.is_symlink() or inbound.is_symlink() or any(helper.is_symlink() for helper in helpers):raise ValueError('Unsafe native lifecycle target')
    if websocket.is_symlink() or not websocket.resolve().is_relative_to(Path(vendor).resolve()):raise ValueError('Unsafe native WebSocket deadline target')
    websocket_output=patch_websocket(websocket.read_text())
    output=patch(source.read_text())
    inbound_output=patch_inbound(inbound.read_text())
    source.write_bytes(output.encode())
    inbound.write_bytes(inbound_output.encode())
    websocket.write_bytes(websocket_output.encode())
    for helper,data in helpers.items():helper.write_bytes(data)
    print('Verified original Shadowsocks stream ownership, authenticated teardown and complete ciphertext reads')

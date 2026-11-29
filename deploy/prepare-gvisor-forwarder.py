#!/usr/bin/env python3
"""Exact pinned TCP forwarder ownership correction used by the gVisor owner.

A newer SYN for an actively closed forwarded TCP tuple must re-enter the
same forwarder after the old TIME_WAIT owner is removed. Keep registered
listener precedence, TCP sequence eligibility, and the original flow judge.
Freeze and release only the retired endpoint queue so duplicate SYNs cannot
reset its replacement. Serialize forwarded registration against protocol
shutdown, never the remote handshake wait, then abort late registrations.

RouterVPN's explicit TCP factory also retains a process-private CSPRNG ISN
seed and monotonic ISN epoch across otherwise independent native stacks.
Only the existing ISN hash uses this metadata: ordinary factories, injected
clocks/RNGs, timestamp policy, socket owners, and TIME_WAIT eligibility stay
unchanged. The saved opt-in rebinds process metadata after restore; a new
process has new metadata and does not claim continuity across a restart.

Every changed source is bound to its complete original git blob. The parent
materializer restores these exact edits plus its ARM64 scheduler instruction
before checking the complete original Go h1 checksum; the module pin stays
unchanged and the global module cache is never edited.
"""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parents[1]
TEST = 'pkg/tcpip/transport/tcp/routervpn_forwarder_test.go'
TEMPLATE = ROOT / 'mobile/gvisorforwarder/forwarder_test.go.tmpl'

# These are edits to the exact pinned source, not replacements for whole files.
PATCHES = {
    'pkg/tcpip/transport/tcp/accept.go': {
        'blob': 'baf2b93d7619bf78011918dfff9987e1018987b3',
        'changes': (
            (b'''	isn := generateSecureISN(s.id, l.stack.Clock(), l.protocol.seqnumSecret)
''', b'''	isn := l.protocol.initialSequenceNumber(s.id)
'''),
            (b'''	queue.EventRegister(&waitEntry)
	defer queue.EventUnregister(&waitEntry)

	h, err := l.startHandshake(s, opts, queue, owner)
	if err != nil {
		return nil, err
	}
''', b'''	queue.EventRegister(&waitEntry)
	defer queue.EventUnregister(&waitEntry)

	var h *handshake
	var err tcpip.Error
	if l.listenEP == nil {
		l.protocol.routerVPNForwarderMu.Lock()
		if l.protocol.routerVPNForwarderClosed {
			l.protocol.routerVPNForwarderMu.Unlock()
			return nil, &tcpip.ErrConnectionAborted{}
		}
		h, err = l.startHandshake(s, opts, queue, owner)
		l.protocol.routerVPNForwarderMu.Unlock()
	} else {
		h, err = l.startHandshake(s, opts, queue, owner)
	}
	if err != nil {
		return nil, err
	}
'''),
        ),
    },
    'pkg/tcpip/transport/tcp/connect.go': {
        'blob': 'a735d9dcf56bfaae85639900b63101b5db590952',
        'changes': (
            (b'''	h.iss = generateSecureISN(h.ep.TransportEndpointInfo.ID, h.ep.stack.Clock(), h.ep.protocol.seqnumSecret)
''', b'''	h.iss = h.ep.protocol.initialSequenceNumber(h.ep.TransportEndpointInfo.ID)
'''),
            (b'''					}
				}
			}
		}
		if extTW {
			extendTimeWait = true
''', b'''					}
				}
			}
			// A forwarded flow has no registered listening endpoint. Retain
			// its original forwarder, and use the same validated newer-SYN
			// transition as listeners. handleTimeWait removes and drains
			// this exact old tuple before invoking the callback.
			if owner := e.routerVPNForwarder; owner != nil && owner.stack == e.stack &&
				s.id == info.ID && s.pkt.NetworkProtocolNumber == info.NetProto &&
				s.csumValid && s.flags.Contains(header.TCPFlagSyn) &&
				s.flags&(header.TCPFlagAck|header.TCPFlagRst|header.TCPFlagFin) == 0 {
				// Drain only the retired endpoint queue. A duplicate SYN must
				// not be reset by the closed-endpoint drain before the original
				// forwarder has admitted the replacement.
				e.segmentQueue.freeze()
				for queued := e.segmentQueue.dequeue(); queued != nil; queued = e.segmentQueue.dequeue() {
					queued.DecRef()
				}
				return false, func() {
					defer s.DecRef()
					owner.HandlePacket(s.id, s.pkt)
				}
			}
		}
		if extTW {
			extendTimeWait = true
'''),
        ),
    },
    'pkg/tcpip/transport/tcp/endpoint.go': {
        'blob': '5479212cf24eef5031f6a15473597812ba2d4de9',
        'changes': (
            (b'''	// listenCtx is used by listening endpoints to store state used while listening for
	// connections. Nil otherwise.
	listenCtx *listenContext `state:"nosave"`

	// limRdr is reused to avoid allocations.
	//
''', b'''	// listenCtx is used by listening endpoints to store state used while listening for
	// connections. Nil otherwise.
	listenCtx *listenContext `state:"nosave"`

	// routerVPNForwarder is the exact owner that created an accepted
	// forwarded endpoint. Only a valid newer SYN may return to this owner
	// after TIME-WAIT cleanup; arbitrary stack handlers are never selected.
	// +checklocks:mu
	routerVPNForwarder *Forwarder `state:"nosave"`

	// limRdr is reused to avoid allocations.
	//
'''),
        ),
    },
    'pkg/tcpip/transport/tcp/forwarder.go': {
        'blob': '646b23f468cfae533aff918154ce23b7c6fcd865',
        'changes': (
            (b'''
	// We only care about well-formed SYN packets (not SYN-ACK) packets.
	if !s.csumValid || !s.flags.Contains(header.TCPFlagSyn) || s.flags.Contains(header.TCPFlagAck) {
		return false
	}

''', b'''
	// We only care about well-formed SYN packets (not SYN-ACK) packets.
	if !s.csumValid || !s.flags.Contains(header.TCPFlagSyn) || s.flags.Contains(header.TCPFlagAck) {
		return false
	}

	f.listen.protocol.routerVPNForwarderMu.Lock()
	closed := f.listen.protocol.routerVPNForwarderClosed
	f.listen.protocol.routerVPNForwarderMu.Unlock()
	if closed {
		return false
	}

'''),
            (b'''		return nil, err
	}

	return ep, nil
}

''', b'''		return nil, err
	}

	ep.mu.Lock()
	ep.routerVPNForwarder = f
	ep.mu.Unlock()
	return ep, nil
}

'''),
        ),
    },
    'pkg/tcpip/transport/tcp/protocol.go': {
        'blob': 'eb75ec3c20fc6e194dcd9dae30bab31a5ac8e5e8',
        'changes': (
            (b'''import (
	"crypto/sha256"
''', b'''import (
	cryptorand "crypto/rand"
	"crypto/sha256"
'''),
            (b'''	tsOffsetSecret [16]byte `state:"nosave"`
}
''', b'''	tsOffsetSecret [16]byte `state:"nosave"`

	// The explicit RouterVPN factory saves only this policy choice.
	// Process ISN metadata is private, immutable, and never checkpointed.
	routerVPNProcessISNEnabled bool
}
'''),
            (b'''// NewProtocol returns a TCP transport protocol with Reno congestion control.
''', b'''type routerVPNISNMetadata struct {
	secret [16]byte
	clock  tcpip.Clock
}

// A native client may retire its complete stack and reconnect to the same
// peer before that peer retires TIME_WAIT. Keep the RFC 6528 per-tuple hash
// and its 64 ns clock continuous without retaining any socket or stack.
// The caller's injected RNG and clock cannot initialize this process secret.
var routerVPNProcessISN = sync.OnceValue(func() routerVPNISNMetadata {
	var metadata routerVPNISNMetadata
	if n, err := cryptorand.Read(metadata.secret[:]); err != nil || n != len(metadata.secret) {
		panic(fmt.Sprintf("RouterVPN process ISN entropy failed: %v", err))
	}
	metadata.clock = tcpip.NewStdClock()
	return metadata
})

// NewProtocolWithProcessISN creates an independent Reno protocol whose ISN
// hash alone uses process-private entropy and a process monotonic epoch.
// Stack timers, TCP timestamps, port allocation, and all owners remain local.
// Checkpoint restoration in this process retains this policy; a different
// process creates a new seed and epoch, as for a fresh TCP implementation.
func NewProtocolWithProcessISN(s *stack.Stack) stack.TransportProtocol {
	routerVPNProcessISN()
	p := newProtocol(s, ccReno, nil).(*protocol)
	p.routerVPNProcessISNEnabled = true
	return p
}

func (p *protocol) initialSequenceNumber(id stack.TransportEndpointID) seqnum.Value {
	if p.routerVPNProcessISNEnabled {
		metadata := routerVPNProcessISN()
		return generateSecureISN(id, metadata.clock, metadata.secret)
	}
	return generateSecureISN(id, p.stack.Clock(), p.seqnumSecret)
}

// NewProtocol returns a TCP transport protocol with Reno congestion control.
'''),
            (b'''	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
''', b'''	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
'''),
            (b'''// +stateify savable
type protocol struct {
	stack *stack.Stack

	mu                         protocolRWMutex `state:"nosave"`
	sackEnabled                bool
''', b'''// +stateify savable
type protocol struct {
	stack *stack.Stack

	// The forwarded handshake gate covers registration, never the remote
	// handshake wait. Close shuts admission before its final abort pass.
	routerVPNForwarderMu sync.Mutex `state:"nosave"`
	// +checklocks:routerVPNForwarderMu
	routerVPNForwarderClosed bool `state:"nosave"`

	mu                         protocolRWMutex `state:"nosave"`
	sackEnabled                bool
'''),
            (b'''
// Close implements stack.TransportProtocol.Close.
func (p *protocol) Close() {
	p.dispatcher.close()
}

''', b'''
// Close implements stack.TransportProtocol.Close.
func (p *protocol) Close() {
	p.routerVPNForwarderMu.Lock()
	p.routerVPNForwarderClosed = true
	p.routerVPNForwarderMu.Unlock()
	// Stack.Close enumerates endpoints before closing protocols. A
	// previously admitted forwarded registration may finish in between;
	// admission is now closed, so abort those exact TCP owners as well.
	// Stack.Wait joins their protocol workers after this close returns.
	for _, registered := range p.stack.RegisteredEndpoints() {
		if endpoint, ok := registered.(*Endpoint); ok && endpoint.protocol == p {
			endpoint.Abort()
		}
	}
	p.dispatcher.close()
}

'''),
        ),
    },
    'pkg/tcpip/transport/tcp/protocol_state.go': {
        'blob': '2b3e7613180556034bfba56d0d13c038a9b8d1e7',
        'changes': (
            (b'''func (p *protocol) afterLoad(ctx context.Context) {
	rng := p.stack.SecureRNG()
''', b'''func (p *protocol) afterLoad(ctx context.Context) {
	if p.routerVPNProcessISNEnabled {
		// Rebind only the saved policy to this process's private ISN epoch.
		routerVPNProcessISN()
	}
	rng := p.stack.SecureRNG()
'''),
        ),
    },
    'pkg/tcpip/transport/tcp/tcp_state_autogen.go': {
        'blob': '334c2984657b49c81cef77a8cf738356eb50f6ea',
        'changes': (
            (b'''		"dispatcher",
	}
}

func (p *protocol) beforeSave() {}
''', b'''		"dispatcher",
		"routerVPNProcessISNEnabled",
	}
}

func (p *protocol) beforeSave() {}
'''),
            (b'''	stateSinkObject.Save(17, &p.dispatcher)
}
''', b'''	stateSinkObject.Save(17, &p.dispatcher)
	stateSinkObject.Save(18, &p.routerVPNProcessISNEnabled)
}
'''),
            (b'''	stateSourceObject.Load(17, &p.dispatcher)
	stateSourceObject.AfterLoad(func() { p.afterLoad(ctx) })
''', b'''	stateSourceObject.Load(17, &p.dispatcher)
	stateSourceObject.Load(18, &p.routerVPNProcessISNEnabled)
	stateSourceObject.AfterLoad(func() { p.afterLoad(ctx) })
'''),
        ),
    },
}


def inputs():
    return [Path(__file__).resolve(), TEMPLATE]


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def patch(relative, data):
    specification = PATCHES[relative]
    if git_blob(data) != specification['blob']:
        raise ValueError('Pinned gVisor TCP forwarder source changed: ' + relative)
    for old, new in specification['changes']:
        if data.count(old) != 1 or new in data:
            raise ValueError('Pinned gVisor TCP forwarder edit boundary changed: ' + relative)
        data = data.replace(old, new, 1)
    return data


def original(relative, data):
    specification = PATCHES[relative]
    for old, new in reversed(specification['changes']):
        if data.count(new) != 1:
            raise ValueError('Prepared gVisor TCP forwarder edit boundary differs: ' + relative)
        data = data.replace(new, old, 1)
    if git_blob(data) != specification['blob']:
        raise ValueError('Prepared gVisor TCP forwarder has unrelated changes: ' + relative)
    return data


def test_source():
    if (TEMPLATE.is_symlink() or not TEMPLATE.is_file() or
            TEMPLATE.stat().st_nlink != 1 or not 0 < TEMPLATE.stat().st_size < 256 * 1024):
        raise ValueError('gVisor forwarder regression source is missing or unowned')
    return TEMPLATE.read_bytes()

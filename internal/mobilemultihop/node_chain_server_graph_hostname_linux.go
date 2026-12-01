//go:build linux

package mobilemultihop

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"syscall"
	"time"

	"router-vpn/internal/dnsmeasure"
)

// This auxiliary observer belongs to the bootstrap query alone. It never
// contributes a physical application root or a tunnel MTU.
func resolveRegisteredFirstPeerContext(ctx, lifetime context.Context, source, sourceSHA, gateway, home, hostname string) (netip.Addr, *NodeChainServerCarrier, error) {
	var none netip.Addr
	gw, e := netip.ParseAddr(gateway)
	ip, f := netip.ParseAddr(home)
	if ctx == nil || ctx.Err() != nil || lifetime == nil || lifetime.Err() != nil || source == "" || !proofID.MatchString(sourceSHA) || e != nil || f != nil ||
		!gw.IsPrivate() || !ip.IsPrivate() || gw.String() != gateway || ip.String() != home || gw.Is4In6() || ip.Is4In6() || gw.Zone() != "" || ip.Zone() != "" {
		return none, nil, nodeChainServerCarrierError
	}
	if _, err := dnsmeasure.TransportBootstrapQuery(hostname, false); err != nil {
		return none, nil, err
	}
	target := PhysicalEgress{Network: "tcp", Host: home, Port: 53}
	o, err := newNodeChainServerLinuxCarrier(lifetime, target)
	if err != nil {
		return none, nil, err
	}
	c := &NodeChainServerCarrier{family: 9, source: source, sourceSHA: sourceSHA, target: target, read: func(call context.Context) (nodeChainServerCarrierSnapshot, error) { return o.homeSnapshot(call, gw) }, check: o.admit, close: o.closeContext, retired: o.done}
	o.authority.Store(c)
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	stop := context.AfterFunc(o.ctx, cancel)
	defer func() { stop(); cancel() }()
	fail := func(err error) (netip.Addr, *NodeChainServerCarrier, error) {
		o.invalidate()
		o.cancel()
		return none, c, errors.Join(err, nodeChainServerCarrierError)
	}
	c.snapshot, err = c.read(call)
	if err != nil {
		return fail(err)
	}
	c.seal = c.digest()
	for _, ipv6 := range []bool{false, true} {
		q, err := dnsmeasure.TransportBootstrapQuery(hostname, ipv6)
		if err != nil {
			return fail(err)
		}
		if err = c.CurrentContext(call); err != nil {
			return fail(err)
		}
		answers, err := c.exchangeHomeQuery(call, q)
		if err != nil {
			return fail(err)
		}
		if err = c.CurrentContext(call); err != nil {
			return fail(err)
		}
		slices.SortFunc(answers, netip.Addr.Compare)
		for _, answer := range answers {
			if registeredPublicPeer(answer) {
				return answer, c, nil
			}
		}
	}
	return fail(nodeChainServerCarrierError)
}

func registeredPublicPeer(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.Is4In6() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, subnet := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:2::/48", "3fff::/20"} {
		if netip.MustParsePrefix(subnet).Contains(a) {
			return false
		}
	}
	return true
}

func (o *nodeChainServerLinuxCarrier) homeSnapshot(ctx context.Context, gateway netip.Addr) (nodeChainServerCarrierSnapshot, error) {
	var empty nodeChainServerCarrierSnapshot
	if err := o.begin(ctx); err != nil {
		return empty, err
	}
	defer o.active.Done()
	call, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	dev, ino, err := nodeChainServerNamespace()
	if err != nil || dev != o.namespaceDevice || ino != o.namespaceInode || o.events(call) != nil {
		return empty, nodeChainServerCarrierError
	}
	message, err := nodeChainServerQueryLinuxRoute(call, o.target, nil, false)
	if err != nil {
		return empty, err
	}
	route, err := nodeChainServerParseLinuxRouteKind(message, o.target, true)
	if err != nil {
		return empty, err
	}
	iface, err := net.InterfaceByIndex(route.index)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return empty, nodeChainServerCarrierError
	}
	addresses, err := net.Interfaces()
	if err != nil {
		return empty, err
	}
	gatewayIndex, sourceIndex, destIndex := 0, 0, 0
	for _, i := range addresses {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return empty, err
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			addr := p.Addr().Unmap()
			for _, binding := range []struct {
				host  string
				index *int
			}{{gateway.String(), &gatewayIndex}, {route.source, &sourceIndex}, {o.target.Host, &destIndex}} {
				if addr.String() == binding.host {
					if *binding.index != 0 && *binding.index != i.Index {
						return empty, nodeChainServerCarrierError
					}
					*binding.index = i.Index
				}
			}
		}
	}
	src, err := netip.ParseAddr(route.source)
	local := message.Data[7] == syscall.RTN_LOCAL
	if err != nil || !src.IsPrivate() || gatewayIndex == 0 || sourceIndex == 0 || local != (destIndex != 0) || local != (iface.Flags&net.FlagLoopback != 0) || !local && sourceIndex != iface.Index {
		return empty, nodeChainServerCarrierError
	}
	s := nodeChainServerCarrierSnapshot{NamespaceDevice: dev, NamespaceInode: ino, InterfaceIndex: iface.Index, InterfaceName: iface.Name, InterfaceAddress: iface.HardwareAddr.String(), InterfaceMTU: iface.MTU, RouteMTU: route.mtu, SourceAddress: route.source, RouteSHA256: desktopExternalObjectDigest([]any{route.digest, gateway.String(), gatewayIndex, sourceIndex, destIndex})}
	if s.validate(o.target) != nil || o.events(call) != nil {
		return empty, nodeChainServerCarrierError
	}
	// Keep o.identity empty. A change to either the leased gateway or the
	// resolver route must invalidate this DNS epoch, even if values revert.
	return s, nil
}

func (c *NodeChainServerCarrier) exchangeHomeQuery(ctx context.Context, q []byte) ([]netip.Addr, error) {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: netip.MustParseAddr(c.snapshot.SourceAddress).AsSlice()}, Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		err := raw.Control(func(fd uintptr) {
			e = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, c.snapshot.InterfaceName)
		})
		return errors.Join(err, e)
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.target.Host, "53"))
	if err != nil {
		return nil, err
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(joined); _ = conn.Close() })
	defer func() {
		if !stop() {
			<-joined
		}
		_ = conn.Close()
	}()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	frame = append(frame, q...)
	if _, err = io.CopyN(conn, bytes.NewReader(frame), int64(len(frame))); err != nil {
		return nil, err
	}
	var length [2]byte
	if _, err = io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err = io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	return dnsmeasure.TransportBootstrapAnswers(q, reply)
}

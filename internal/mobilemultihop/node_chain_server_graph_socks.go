package mobilemultihop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"sync/atomic"
)

// Implemented by the original native SOCKS5 handshake owner. Readback keeps
// its still-open TCP control connection and authenticated UDP response bound
// to the exact physical carrier; a saved relay address is not a witness.
type RegisteredSOCKSAssociation interface {
	ReadRegisteredSOCKSContext(context.Context, *NodeChainServerGraphCarrier) (control, relay string, err error)
}

type NodeChainServerSOCKSAssociation struct {
	self           *NodeChainServerSOCKSAssociation
	parent         *NodeChainServerGraphCarrier
	witness        RegisteredSOCKSAssociation
	control, relay string
	route          *NodeChainServerCarrier
	closed         atomic.Bool
}

func (c *NodeChainServerGraphCarrier) OpenSOCKSAssociationContext(ctx, lifetime context.Context, witness RegisteredSOCKSAssociation) (*NodeChainServerSOCKSAssociation, error) {
	if c.CurrentContext(ctx) != nil || lifetime == nil || lifetime.Err() != nil || witness == nil || !reflect.TypeOf(witness).Comparable() {
		return nil, nodeChainServerCarrierError
	}
	control, relay, err := witness.ReadRegisteredSOCKSContext(ctx, c)
	if err != nil {
		return nil, err
	}
	controlHost, controlPort, err := net.SplitHostPort(control)
	port, other := strconv.Atoi(controlPort)
	if err != nil || other != nil || strconv.Itoa(port) != controlPort {
		return nil, nodeChainServerCarrierError
	}
	captured := false
	for _, root := range c.roots {
		if root.DynamicSOCKSUDP && root.SOCKSVersion == "5" && root.SOCKSControl != nil && *root.SOCKSControl == (PhysicalEgress{Network: "tcp", Host: controlHost, Port: port}) {
			captured = true
		}
	}
	if !captured {
		return nil, nodeChainServerCarrierError
	}
	host, text, err := net.SplitHostPort(relay)
	ip, ipErr := netip.ParseAddr(host)
	port, other = strconv.Atoi(text)
	if err != nil || ipErr != nil || other != nil || ip.String() != host || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsPrivate() && host != controlHost || port < 1 || port > 65535 || strconv.Itoa(port) != text {
		return nil, nodeChainServerCarrierError
	}
	s := &NodeChainServerSOCKSAssociation{parent: c, witness: witness, control: control, relay: relay}
	s.self = s
	s.route, err = captureNodeChainPrefixCarrier(ctx, lifetime, c.source, c.sourceSHA, PhysicalEgress{Network: "udp", Host: host, Port: port})
	if err != nil || s.route == nil {
		return s, errors.Join(err, nodeChainServerCarrierError)
	}
	bound := min(c.minimumMTU, s.route.snapshot.InterfaceMTU)
	if s.route.snapshot.RouteMTU != 0 {
		bound = min(bound, s.route.snapshot.RouteMTU)
	}
	if err := validateRegisteredPhysicalMTU(c.baseConfig, bound); err != nil {
		return s, err
	}
	return s, s.CurrentContext(ctx)
}

func (s *NodeChainServerSOCKSAssociation) current(ctx context.Context, full bool) error {
	if s == nil || s.self != s || s.closed.Load() || s.parent == nil || s.witness == nil || s.route == nil {
		return nodeChainServerCarrierError
	}
	if err := s.parent.AdmitContext(ctx); err != nil {
		return err
	}
	control, relay, err := s.witness.ReadRegisteredSOCKSContext(ctx, s.parent)
	if err != nil || control != s.control || relay != s.relay {
		return errors.Join(err, nodeChainServerCarrierError)
	}
	if full {
		return s.route.CurrentContext(ctx)
	}
	return s.route.AdmitContext(ctx)
}
func (s *NodeChainServerSOCKSAssociation) CurrentContext(ctx context.Context) error {
	return s.current(ctx, true)
}
func (s *NodeChainServerSOCKSAssociation) AdmitContext(ctx context.Context) error {
	return s.current(ctx, false)
}
func (s *NodeChainServerSOCKSAssociation) DialOptionsContext(ctx context.Context, network, address string) (string, error) {
	if network != "udp" || s == nil || address != s.relay || s.current(ctx, false) != nil {
		return "", nodeChainServerCarrierError
	}
	return prefixCarrierDialOptions(s.route)
}
func (s *NodeChainServerSOCKSAssociation) Done() <-chan struct{} {
	if s == nil || s.route == nil {
		return nil
	}
	return s.route.Done()
}
func (s *NodeChainServerSOCKSAssociation) CloseContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	if s.route == nil {
		return nil
	}
	return s.route.CloseContext(ctx)
}

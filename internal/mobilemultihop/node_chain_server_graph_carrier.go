package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"sync/atomic"

	"router-vpn/internal/multihoprelay"
)

const NodeChainServerGraphPhysicalTag = "routervpn-registered-physical"

// A graph keeps every actual first-member route observer. The native private
// outbound asks this same owner for exact per-destination dial options; it
// cannot substitute the default interface or a fresh route after retirement.
type NodeChainServerGraphCarrier struct {
	self                                                   *NodeChainServerGraphCarrier
	source, sourceSHA, captureSHA, config, configSHA, seal string
	baseConfig, baseSHA                                    string
	minimumMTU                                             int
	roots                                                  []ExternalDesktopPhysicalRoot
	carriers                                               []*NodeChainServerCarrier
	first                                                  *NodeProfile
	original                                               func() bool
	policy, projected                                      *NodeChainServerPolicy
	cancel                                                 context.CancelFunc
	lifetime                                               context.Context
	done                                                   chan struct{}
	closed                                                 atomic.Bool
}

func registeredFirstRoots(node *NodeProfile, imported *registeredImportedCapture) ([]ExternalDesktopPhysicalRoot, error) {
	if (node == nil) == (imported == nil) {
		return nil, nodeChainServerCarrierError
	}
	if node != nil {
		if node.enrolledPeer != nil {
			ip, err := netip.ParseAddr(predecessorText(node.profile, "endpoint"))
			if err != nil || netip.MustParsePrefix("2001:db8::/32").Contains(ip) {
				return nil, nodeChainServerCarrierError
			}
		}
		capture, err := node.DesktopCapture()
		return capture.PhysicalRoots, err
	}
	capture, err := imported.policy.DesktopCapture()
	return capture.PhysicalRoots, err
}

func (c *NodeChainServerGraphCarrier) digest() string {
	if c == nil {
		return ""
	}
	seals := make([]string, len(c.carriers))
	for i, carrier := range c.carriers {
		if carrier == nil {
			return ""
		}
		seals[i] = carrier.seal
	}
	return desktopExternalObjectDigest([]any{"routervpn-registered-physical-owner-v1", c.sourceSHA, c.captureSHA, c.configSHA, c.baseSHA, c.minimumMTU, c.roots, seals})
}
func (c *NodeChainServerGraphCarrier) sealed() bool {
	return c != nil && c.self == c && !c.closed.Load() && c.original != nil && c.cancel != nil && c.done != nil && c.lifetime != nil && c.lifetime.Err() == nil &&
		len(c.carriers) > 0 && c.seal != "" && c.seal == c.digest()
}

func newRegisteredGraphCarrier(ctx, lifetime context.Context, source, sourceSHA, captureSHA, config, firstSource string, roots []ExternalDesktopPhysicalRoot, bootstrap *NodeChainServerCarrier, original func() bool) (*NodeChainServerGraphCarrier, error) {
	if lifetime == nil {
		return nil, nodeChainServerCarrierError
	}
	owned, cancel := context.WithCancel(lifetime)
	c := &NodeChainServerGraphCarrier{source: source, sourceSHA: sourceSHA, captureSHA: captureSHA, roots: slices.Clone(roots), original: original, cancel: cancel, lifetime: owned, done: make(chan struct{})}
	c.self = c
	if bootstrap != nil {
		c.carriers = append(c.carriers, bootstrap)
	}
	defer c.watch(owned)
	if ctx == nil || ctx.Err() != nil || lifetime.Err() != nil || original == nil || !original() ||
		!proofID.MatchString(sourceSHA) || !proofID.MatchString(captureSHA) || !proofID.MatchString(firstSource) || len(roots) == 0 {
		cancel()
		return c, nodeChainServerCarrierError
	}
	seen := map[PhysicalEgress]bool{}
	bound := 9000
	for _, root := range roots {
		for _, target := range root.Destinations {
			if seen[target] {
				continue
			}
			seen[target] = true
			carrier, err := captureNodeChainPrefixCarrier(ctx, owned, source, sourceSHA, target)
			if carrier != nil {
				c.carriers = append(c.carriers, carrier)
			}
			if err != nil || carrier == nil {
				cancel()
				return c, errors.Join(err, nodeChainServerCarrierError)
			}
			bound = min(bound, carrier.snapshot.InterfaceMTU)
			if carrier.snapshot.RouteMTU != 0 {
				bound = min(bound, carrier.snapshot.RouteMTU)
			}
		}
	}
	if len(c.carriers) == 0 {
		cancel()
		return c, nodeChainServerCarrierError
	}
	c.baseConfig, c.baseSHA, c.minimumMTU = config, externalDigest([]byte(config)), bound
	if err := validateRegisteredPhysicalMTU(config, bound); err != nil {
		cancel()
		return c, err
	}
	var graph map[string]any
	if exactJSON([]byte(config), &graph, 4<<20) != nil {
		cancel()
		return c, nodeChainServerCarrierError
	}
	if err := bindRegisteredPhysicalRoots(graph, roots, firstSource, NodeChainServerGraphPhysicalTag); err != nil {
		cancel()
		return c, err
	}
	rows, _ := graph["outbounds"].([]any)
	graph["outbounds"] = append(rows, map[string]any{"type": NodeChainServerGraphPhysicalTag, "tag": NodeChainServerGraphPhysicalTag, "source_sha256": sourceSHA, "capture_sha256": captureSHA})
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		cancel()
		return c, nodeChainServerCarrierError
	}
	c.config, c.configSHA = string(raw), externalDigest(raw)
	c.seal = c.digest()
	return c, c.CurrentContext(ctx)
}

func bindRegisteredPhysicalRoots(graph map[string]any, roots []ExternalDesktopPhysicalRoot, firstSource, lower string) error {
	for _, root := range roots {
		kind := "node"
		if root.Family == "services" {
			kind = "service"
		}
		if root.Family == "dns" {
			kind = "dns"
		}
		tag := nodeChainNamespace(0, firstSource, kind, root.Tag)
		rows, _ := graph[root.Family].([]any)
		if root.Family == "dns" {
			rows, _ = graph["dns"].(map[string]any)["servers"].([]any)
		}
		found := false
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			if predecessorText(row, "tag") != tag {
				continue
			}
			if found || row["detour"] != nil && row["detour"] != "" {
				return nodeChainServerCarrierError
			}
			row["detour"], found = lower, true
		}
		if !found {
			return nodeChainServerCarrierError
		}
	}
	return nil
}

func (c *NodeChainServerGraphCarrier) watch(ctx context.Context) {
	go func() {
		cases := []reflect.SelectCase{{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())}}
		for _, carrier := range c.carriers {
			if carrier.Done() != nil {
				cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(carrier.Done())})
			}
		}
		reflect.Select(cases)
		c.cancel()
		for _, carrier := range c.carriers {
			if carrier.close != nil {
				_ = carrier.CloseContext(context.WithoutCancel(ctx))
			}
		}
		for _, carrier := range c.carriers {
			if carrier.Done() != nil {
				<-carrier.Done()
			}
		}
		close(c.done)
	}()
}

func (c *NodeChainServerGraphCarrier) CurrentContext(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || !c.sealed() || !c.original() {
		return nodeChainServerCarrierError
	}
	for _, carrier := range c.carriers {
		if err := carrier.CurrentContext(ctx); err != nil {
			c.cancel()
			return err
		}
	}
	return ctx.Err()
}
func (c *NodeChainServerGraphCarrier) AdmitContext(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || !c.sealed() {
		return nodeChainServerCarrierError
	}
	for _, carrier := range c.carriers {
		if err := carrier.AdmitContext(ctx); err != nil {
			c.cancel()
			return err
		}
	}
	return ctx.Err()
}
func (c *NodeChainServerGraphCarrier) SourceSHA256() string {
	if !c.sealed() {
		return ""
	}
	return c.sourceSHA
}
func (c *NodeChainServerGraphCarrier) CaptureSHA256() string {
	if !c.sealed() {
		return ""
	}
	return c.captureSHA
}
func (c *NodeChainServerGraphCarrier) Done() <-chan struct{} {
	if c == nil {
		return nil
	}
	return c.done
}
func (c *NodeChainServerGraphCarrier) CloseContext(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		return nodeChainServerCarrierError
	}
	c.closed.Store(true)
	c.cancel()
	var failure error
	for _, carrier := range c.carriers {
		failure = errors.Join(failure, carrier.CloseContext(ctx))
	}
	select {
	case <-c.done:
		return failure
	case <-ctx.Done():
		return errors.Join(failure, ctx.Err())
	}
}
func (c *NodeChainServerGraphCarrier) ConfigContext(ctx context.Context) (string, error) {
	if err := c.CurrentContext(ctx); err != nil {
		return "", err
	}
	return c.config, nil
}
func (c *NodeChainServerGraphCarrier) DialOptionsContext(ctx context.Context, network, address string) (string, error) {
	if err := c.AdmitContext(ctx); err != nil {
		return "", err
	}
	host, port, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	n, portErr := strconv.Atoi(port)
	if err != nil || ipErr != nil || portErr != nil || ip.String() != host || strconv.Itoa(n) != port {
		return "", nodeChainServerCarrierError
	}
	target := PhysicalEgress{Network: network, Host: host, Port: n}
	allowed := false
	for _, root := range c.roots {
		allowed = allowed || slices.Contains(root.Destinations, target)
	}
	if !allowed {
		return "", nodeChainServerCarrierError
	}
	for _, carrier := range c.carriers {
		if carrier.target == target {
			return prefixCarrierDialOptions(carrier)
		}
	}
	return "", nodeChainServerCarrierError
}

func NewNodeChainRegisteredServerCarrierContext(ctx, lifetime context.Context, policy *NodeChainServerPolicy, capture multihoprelay.NodeChainCapture) (*NodeChainServerGraphCarrier, error) {
	if policy == nil || policy.registered == nil || policy.validateCapture() != nil || capture.Validate() != nil {
		return nil, nodeChainServerCarrierError
	}
	want, err := capture.Source.Digest()
	got, other := policy.descriptor.Digest()
	if err != nil || other != nil || got != want {
		return nil, nodeChainServerCarrierError
	}
	sha, err := capture.Digest()
	if err != nil {
		return nil, err
	}
	c, err := newRegisteredWorkerCarrierContext(ctx, lifetime, policy.sourceJSON, policy.sourceSHA, sha, policy.config, policy.proofs[0].SourceSHA256,
		policy.nodes, policy.registered.imports, capture.Host, policy.registered.record.EntryHomeDNS, func() bool { return policy.validateCapture() == nil })
	if c != nil {
		c.policy = policy
	}
	return c, err
}

func newRegisteredWorkerCarrierContext(ctx, lifetime context.Context, source, sourceSHA, captureSHA, config, firstSource string, nodes []*NodeProfile, imports []*registeredImportedCapture, gateway, home string, original func() bool) (*NodeChainServerGraphCarrier, error) {
	if ctx == nil || ctx.Err() != nil || lifetime == nil || lifetime.Err() != nil || len(nodes) == 0 || len(nodes) != len(imports) || original == nil || !original() {
		return nil, nodeChainServerCarrierError
	}
	var bootstrap *NodeChainServerCarrier
	var err error
	if nodes[0] != nil && nodes[0].enrolledPeer != nil {
		profile, failure := nodes[0].enrolledPeer.profile()
		if failure != nil {
			return nil, failure
		}
		var address netip.Addr
		address, bootstrap, err = resolveRegisteredFirstPeerContext(ctx, lifetime, source, sourceSHA, gateway, home, predecessorText(profile, "endpoint"))
		if err == nil {
			nodes, err = bindRegisteredFirstNode(nodes, address)
		}
		if err == nil {
			var worker *registeredWorkerPath
			worker, err = compileRegisteredWorkerPath(nodes, imports, sourceSHA, home)
			if err == nil {
				config = worker.config
			}
		}
	}
	var roots []ExternalDesktopPhysicalRoot
	if err == nil {
		roots, err = registeredFirstRoots(nodes[0], imports[0])
	}
	c, captureErr := newRegisteredGraphCarrier(ctx, lifetime, source, sourceSHA, captureSHA, config, firstSource, roots, bootstrap, original)
	if c != nil && err == nil {
		c.first = nodes[0]
	}
	return c, errors.Join(err, captureErr)
}

func (c *NodeChainServerGraphCarrier) ProjectContext(ctx context.Context) (*NodeChainServerPolicy, error) {
	if c.CurrentContext(ctx) != nil || c.policy == nil || c.policy.registered == nil {
		return nil, nodeChainServerCarrierError
	}
	if c.projected != nil {
		return c.projected, c.projected.validateCapture()
	}
	p := *c.policy
	g := *c.policy.registered
	p.registered, g.owner, g.carrier = &g, &p, c
	p.config, p.configSHA = c.config, c.configSHA
	var graph map[string]any
	if exactJSON([]byte(p.config), &graph, 4<<20) != nil {
		return nil, nodeChainServerCarrierError
	}
	dns, err := json.Marshal(graph["dns"])
	if err != nil {
		return nil, err
	}
	p.dns.RouterJSON = string(dns)
	options, _ := graph["dns"].(map[string]any)
	servers, _ := options["servers"].([]any)
	for _, raw := range servers {
		row, _ := raw.(map[string]any)
		if predecessorText(row, "tag") == p.dns.ResolverTag {
			encoded, err := json.Marshal(row)
			if err != nil {
				return nil, err
			}
			p.dns.ResolverSHA256 = externalDigest(encoded)
		}
	}
	p.seal = p.captureSeal()
	c.projected = &p
	return c.projected, p.validateCapture()
}

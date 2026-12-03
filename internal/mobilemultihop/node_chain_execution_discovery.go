package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"router-vpn/internal/multihoprelay"
)

var errNodeChainControlCapacity = errors.New("ordered Server and Compare exceed the lease control message limit")

type NodeChainExecutionDiscoveryEngine interface {
	ObserveChainContext(context.Context) (NodeChainIdentity, error)
	Dial(context.Context, string, string) (net.Conn, error)
}

// A discovery owner owns only its original entered control operations. The
// host retains the preparation Box, TUN, entry and closed application gate.
// Close must succeed before that host adopts a final execution projection.
type NodeChainExecutionDiscoveryOwner struct {
	mu       sync.Mutex
	prep     *NodeChainExecutionPreparation
	engine   NodeChainExecutionDiscoveryEngine
	io       *nodeChainExecutionIO
	identity NodeChainIdentity
	raw      string
	planned  bool
}

func NewNodeChainExecutionDiscoveryOwner(prep *NodeChainExecutionPreparation, engine NodeChainExecutionDiscoveryEngine) (*NodeChainExecutionDiscoveryOwner, error) {
	if prep.validateCapture() != nil || engine == nil {
		return nil, nodeChainExecutionError
	}
	if prep.RequiresExternalFinalExecutionObserver() {
		if _, ok := engine.(NodeChainExternalFinalExecutionObserver); !ok {
			return nil, nodeChainExecutionError
		}
	}
	if prep.RequiresMultipleImportedExecutionObserver() {
		if _, ok := engine.(NodeChainMultipleImportedExecutionObserver); !ok {
			return nil, nodeChainExecutionError
		}
	}
	if prep.RequiresOpenVPNExecutionObserver() {
		if _, ok := engine.(NodeChainOpenVPNExecutionObserver); !ok {
			return nil, nodeChainExecutionError
		}
		if _, ok := engine.(NodeChainOpenVPNEngine); !ok {
			return nil, nodeChainExecutionError
		}
	}
	if prep.RequiresSOCKSExecutionObserver() {
		if _, ok := engine.(NodeChainSOCKSExecutionObserver); !ok {
			return nil, nodeChainExecutionError
		}
	}
	if prep.RequiresCONNECTExecutionObserver() {
		if _, ok := engine.(NodeChainCONNECTExecutionObserver); !ok {
			return nil, nodeChainExecutionError
		}
	}
	discovery, err := prep.Discovery()
	if err != nil {
		return nil, err
	}
	owner := &NodeChainExecutionDiscoveryOwner{prep: prep, engine: engine}
	owner.io, err = newNodeChainExecutionIO(discovery.Entry.Tag, discovery.API, discovery.Token, engine.Dial, owner.current)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

func (o *NodeChainExecutionDiscoveryOwner) current(ctx context.Context) error {
	if o == nil || ctx == nil || ctx.Err() != nil || o.io.closed.Load() || o.prep.validateCapture() != nil {
		return nodeChainExecutionError
	}
	if err := o.prep.observeExternalFinalExecution(ctx, o.engine); err != nil {
		return err
	}
	if err := o.prep.observeMultipleImportedExecutionContext(ctx, o.engine); err != nil {
		return err
	}
	if o.prep.RequiresOpenVPNExecutionObserver() {
		if err := o.prep.observeOpenVPNExecutionOwnerContext(ctx, o.engine); err != nil {
			return err
		}
	} else {
		if err := o.prep.observeSOCKSExecutionContext(ctx, o.engine); err != nil {
			return err
		}
		if err := o.prep.observeCONNECTExecutionContext(ctx, o.engine); err != nil {
			return err
		}
	}
	observed, err := o.engine.ObserveChainContext(ctx)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || o.io.closed.Load() || !nodeChainIdentityText(observed.EngineID) || !nodeChainIdentityText(observed.SessionID) || !nodeChainIdentityText(observed.NetworkID) ||
		observed.SourceSHA256 != o.prep.SourceSHA256() || observed.ConfigSHA256 != o.prep.ConfigSHA256() {
		return nodeChainExecutionError
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.io.closed.Load() {
		return nodeChainExecutionError
	}
	if o.identity == (NodeChainIdentity{}) {
		o.identity = observed
	}
	if o.identity != observed {
		return nodeChainExecutionError
	}
	return nil
}

// Identity is the original observed snapshot, not a fresh observation. A zero
// value means no successful native observation has yet been captured.
func (o *NodeChainExecutionDiscoveryOwner) Identity() NodeChainIdentity {
	if o == nil {
		return NodeChainIdentity{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.identity
}

func parseNodeChainExecutionDiscovery(raw string, entryNodeID string, now time.Time) (NodeChainExecutionDiscovery, error) {
	var d NodeChainExecutionDiscovery
	if now.IsZero() || exactJSON([]byte(raw), &d, multihoprelay.MaxNodeChainCapabilitiesBytes) != nil || d.NodeID != entryNodeID ||
		d.Challenge.Validate() != nil || d.Challenge.ExpiresAt <= now.Unix() || d.Challenge.ExpiresAt > now.Add(time.Minute).Unix() ||
		d.FirstPort < 1024 || d.LastPort > 65535 || d.LastPort < d.FirstPort || d.LastPort-d.FirstPort > 63 ||
		len(d.Sources) < 1 || len(d.Sources) > multihoprelay.MaxPairedExits {
		return NodeChainExecutionDiscovery{}, nodeChainExecutionError
	}
	seen := map[string]bool{}
	for _, source := range d.Sources {
		if source.Validate() != nil || source.EntryNodeID != d.NodeID || seen[source.SourceSHA256] {
			return NodeChainExecutionDiscovery{}, nodeChainExecutionError
		}
		seen[source.SourceSHA256] = true
	}
	return d, nil
}

func (o *NodeChainExecutionDiscoveryOwner) Discover(ctx context.Context) (NodeChainExecutionDiscovery, error) {
	if o == nil || ctx == nil {
		return NodeChainExecutionDiscovery{}, nodeChainExecutionError
	}
	o.mu.Lock()
	already := o.raw != "" || o.planned
	o.mu.Unlock()
	if already {
		return NodeChainExecutionDiscovery{}, nodeChainExecutionError
	}
	data, err := o.io.exchange(ctx, "GET", "/health", nil, 8192)
	if err != nil {
		return NodeChainExecutionDiscovery{}, err
	}
	var proof struct {
		OK     bool   `json:"ok"`
		NodeID string `json:"node_id"`
		Proof  string `json:"proof"`
	}
	entry := o.prep.local.proofs[0]
	if exactJSON(data, &proof, 8192) != nil || !proof.OK || proof.NodeID != entry.NodeID || proof.Proof != "router-vpn-private-agent-v1" {
		return NodeChainExecutionDiscovery{}, nodeChainExecutionError
	}
	if enrolledEntryProfile(o.prep.local.nodes[0].profile) {
		var source NodeChainSource
		if exactJSON([]byte(o.prep.local.sourceJSON), &source, NodeChainInputLimit) != nil || len(source.IdentitySources) == 0 {
			return NodeChainExecutionDiscovery{}, nodeChainExecutionError
		}
		if err := o.io.delegateEnrolledEntry(ctx, o.prep.local.nodes[0], source.IdentitySources[0], o.prep.local.sourceJSON); err != nil {
			return NodeChainExecutionDiscovery{}, err
		}
	}
	data, err = o.io.exchange(ctx, "GET", nodeChainExecutionLeasePath, nil, multihoprelay.MaxNodeChainCapabilitiesBytes)
	if err != nil {
		return NodeChainExecutionDiscovery{}, err
	}
	discovery, err := parseNodeChainExecutionDiscovery(string(data), entry.NodeID, time.Now())
	if err != nil {
		return NodeChainExecutionDiscovery{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.io.closed.Load() || ctx.Err() != nil || o.raw != "" || o.planned {
		return NodeChainExecutionDiscovery{}, nodeChainExecutionError
	}
	o.raw = string(data)
	return discovery, nil
}

// PlanContext accepts an explicit source digest or exactly one complete
// identity match. It never picks the first advertised source, changes the
// requested port or silently substitutes different source/DNS/key identities.
// The caller must close this discovery owner before native graph adoption.
func (o *NodeChainExecutionDiscoveryOwner) PlanContext(ctx context.Context, sourceSHA string, port int) (*NodeChainExecutionProjection, error) {
	if o == nil || ctx == nil || sourceSHA != "" && !proofID.MatchString(sourceSHA) {
		return nil, nodeChainExecutionError
	}
	if err := o.io.observe(ctx); err != nil {
		return nil, err
	}
	o.mu.Lock()
	raw, planned := o.raw, o.planned
	o.mu.Unlock()
	if raw == "" || planned {
		return nil, nodeChainExecutionError
	}
	discovery, err := parseNodeChainExecutionDiscovery(raw, o.prep.local.proofs[0].NodeID, time.Now())
	if err != nil || port < discovery.FirstPort || port > discovery.LastPort {
		return nil, nodeChainExecutionError
	}
	var selected *NodeChainExecutionPolicy
	var capacityErr error
	for _, descriptor := range discovery.Sources {
		if ctx.Err() != nil || o.io.closed.Load() {
			return nil, nodeChainExecutionError
		}
		if sourceSHA != "" && sourceSHA != descriptor.SourceSHA256 {
			continue
		}
		policy, err := o.prep.policyForDiscovery(descriptor, discovery, port)
		if errors.Is(err, errNodeChainControlCapacity) {
			capacityErr = err
		}
		if err != nil {
			continue
		}
		if selected != nil {
			return nil, errors.New("ordered server source selection is ambiguous")
		}
		selected = policy
	}
	if selected == nil {
		if capacityErr != nil {
			return nil, capacityErr
		}
		return nil, nodeChainExecutionError
	}
	projection, err := o.prep.BindExecution(selected)
	if err != nil {
		return nil, err
	}
	// All pure compilation work remains outside a native/Home lock; observe
	// again after it so a changed network cannot authorize an old result.
	if err := o.io.observe(ctx); err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.io.closed.Load() || ctx.Err() != nil || o.raw != raw || o.planned {
		return nil, nodeChainExecutionError
	}
	o.planned = true
	return projection, nil
}

func (p *NodeChainExecutionPreparation) policyForDiscovery(descriptor multihoprelay.NodeChainDescriptor, discovery NodeChainExecutionDiscovery, port int) (*NodeChainExecutionPolicy, error) {
	if p.validateCapture() != nil {
		return nil, nodeChainExecutionError
	}
	if p.externalFinal != nil && !p.externalFinal.matches(descriptor) || p.externalFinal == nil && descriptor.Schema == 8 {
		return nil, nodeChainExecutionError
	}
	digest, err := descriptor.Digest()
	if err != nil {
		return nil, err
	}
	request := multihoprelay.NodeChainRequest{Schema: descriptor.Schema, EntryNodeID: descriptor.EntryNodeID, SourceSHA256: descriptor.SourceSHA256,
		DescriptorSHA256: digest, DNSPolicySHA256: descriptor.DNSPolicySHA256, Epoch: discovery.Challenge.Epoch,
		Peer: discovery.Challenge.Peer, AcquireExpiresAt: discovery.Challenge.ExpiresAt, Port: port}
	request.SessionID, err = randomHex(16)
	if err != nil {
		return nil, err
	}
	if descriptor.Schema == 9 {
		if err := registeredExecutionMatches(p.local, descriptor); err != nil {
			return nil, err
		}
		add := func(m multihoprelay.NodeChainPrefixMember) {
			if m.ClientPublicKey != "" {
				request.LocalPacketPositions = append(request.LocalPacketPositions, m.Position)
				request.LocalPacketPublicKeys = append(request.LocalPacketPublicKeys, m.ClientPublicKey)
			}
		}
		add(descriptor.Graph.Entry)
		for _, pair := range descriptor.Graph.Pairs {
			add(pair.Local)
		}
	} else if p.source.Schema == 9 {
		return nil, nodeChainExecutionError
	} else {
		for position, node := range p.local.nodes[:len(p.local.nodes)-1] {
			if node == nil {
				imported := position == len(p.local.nodes)-2 && p.local.importedMiddle != nil && descriptor.Schema == 2 && p.connect == nil && p.socks == nil
				typed := position == len(p.local.nodes)-2 && (p.socks != nil && p.local.socksSource == p.socks.source && descriptor.Schema == 3 || p.connect != nil && p.local.connectSource == p.connect.source && descriptor.Schema == 4 || p.openvpn != nil && p.local.openVPNMiddle == p.openvpn.middle && descriptor.Schema == 5)
				multiple := p.multiple != nil && descriptor.Schema == 6 && p.local.importedSSMemberAt(position) != nil
				if !imported && !typed && !multiple && p.externalFinal == nil {
					return nil, nodeChainExecutionError
				}
				continue
			}
			if p.multiple != nil && p.local.selectedPrivateStream(position) && descriptor.PrivateStreamAt(position) {
				continue
			}
			key, err := node.PacketClientPublicKey()
			if err != nil {
				return nil, err
			}
			request.LocalPacketPublicKeys = append(request.LocalPacketPublicKeys, key)
			if descriptor.Schema == 2 || descriptor.Schema == 3 || descriptor.Schema == 4 || descriptor.Schema == 5 || descriptor.Schema == 6 || descriptor.Schema == 8 {
				request.LocalPacketPositions = append(request.LocalPacketPositions, position)
			}
		}
	}

	if descriptor.Schema == 9 {
		request, err = multihoprelay.NewRegisteredGraphFrontCredentials(request, len(descriptor.Members))
		if err != nil {
			return nil, err
		}
	} else if p.externalFinal != nil {
		request, err = multihoprelay.NewExternalFinalFrontCredentials(request, len(descriptor.Members))
		if err != nil {
			return nil, err
		}
	} else {
		for _, member := range descriptor.Members {
			username, err := randomHex(24)
			if err != nil {
				return nil, err
			}
			password, err := randomHex(24)
			if err != nil {
				return nil, err
			}
			request.Users = append(request.Users, multihoprelay.NodeChainUser{Position: member.Position, Username: username, Password: password})
		}
	}
	source := NodeChainExecutionSource{Schema: 1, Execution: p.source.Execution, LocalSource: p.source.LocalSource,
		Server: descriptor.Clone(), Request: request, FirstPort: discovery.FirstPort, LastPort: discovery.LastPort}
	if descriptor.Schema == 9 {
		source.Schema = 9
	}
	if p.externalFinal != nil {
		source.Schema = 8
	}
	if p.multiple != nil {
		source.Schema = 6
	}
	if p.openvpn != nil {
		source.Schema = 5
	}
	if p.socks != nil {
		source.Schema = 3
	}
	if p.connect != nil {
		source.Schema = 4
	}
	compile := func() (*NodeChainExecutionPolicy, error) {
		raw, err := json.Marshal(source)
		if err != nil {
			return nil, err
		}
		return newNodeChainExecutionPolicyFamilyExternalFinal(string(raw), p.connect, p.socks, p.openvpn, p.multiple, p.externalFinal)
	}
	// Preserve the existing expanded format whenever every mandatory frame fits.
	// A large request can be recognized before the first source compilation.
	var policy *NodeChainExecutionPolicy
	deepPrivate := source.Schema == 6 && len(descriptor.Members) > multihoprelay.NodeChainMaximumMembers
	if deepPrivate {
		body, sizeErr := nodeChainStatusRequest(source.Request, strings.Repeat("0", 64))
		if sizeErr != nil {
			return nil, sizeErr
		}
		if len(body) > multihoprelay.NodeChainLeaseRequestMaximumBytes {
			err = errNodeChainControlCapacity
		}
		clear(body)
	}
	if err == nil {
		policy, err = compile()
	}
	if deepPrivate && errors.Is(err, errNodeChainControlCapacity) {
		clear(source.Request.Users)
		source.Request.Users = nil
		source.Request, err = multihoprelay.NewExtendedPrivateFrontCredentials(source.Request, len(descriptor.Members))
		if err != nil {
			return nil, err
		}
		policy, err = compile()
	}
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(policy.Descriptor(), descriptor) {
		return nil, nodeChainExecutionError
	}
	return policy, nil
}

func (o *NodeChainExecutionDiscoveryOwner) Close(ctx context.Context) error {
	if o == nil {
		return nodeChainExecutionError
	}
	return o.io.close(ctx)
}

package mobilemultihop

import (
	"encoding/json"
	"slices"

	"router-vpn/internal/multihoprelay"
)

type registeredServerPrefixGraph struct {
	owner            *NodeChainServerPrefixPolicy
	imports          []*registeredImportedCapture
	candidateImports []*registeredImportedCapture
	physical         []PhysicalEgress
	home             *NodeChainServerHomeDNS
	complete         *NodeChainServerPolicy
}

func newRegisteredServerPrefixPlan(plan map[string]any) (*NodeChainServerPrefixPolicy, error) {
	entryRaw, a := plan["entry"].(map[string]any)
	members, b := plan["members"].([]any)
	candidates, c := plan["candidates"].([]any)
	if !a || !b || !c || len(members) >= multihoprelay.NodeChainPrefixMaximumMembers || len(candidates) < 1 || len(candidates) > multihoprelay.NodeChainPrefixMaximumCandidates {
		return nil, errNodeChainAppendExecution
	}
	entry, err := nodeChainPlanCapture(entryRaw)
	if err != nil || plan["entry_node_id"] != predecessorText(entry.profile, "node_proof_id") {
		return nil, errNodeChainAppendExecution
	}
	m, peers, home, err := registeredPlanEntry(entry)
	if err != nil {
		return nil, err
	}
	ipv6, blocked, err := externalDevicePolicy(entry.profile)
	if err != nil {
		return nil, err
	}
	homes, err := registeredEntryHomeAddresses(entry.profile)
	if err != nil {
		return nil, err
	}
	source := NodeChainServerPrefixSource{Kind: nodeChainServerPrefixSourceKind, Schema: 8, LocalPrefix: []multihoprelay.NodeChainPrefixMember{m},
		EntryPeerAddresses: peers, EntryHomeDNS: home, EntryHomeDNSAddresses: homes, EntryBlockIPv6: ipv6 == "off", EntryBlockedCIDRs: slices.Clone(blocked),
		Nodes: []string{}, IdentitySources: []string{}, Candidates: []string{}, CandidateIdentitySources: []string{}}
	for i, row := range members {
		value, ok := row.(map[string]any)
		if !ok {
			return nil, errNodeChainAppendExecution
		}
		pair, err := captureRegisteredPlanPair(value, i+1)
		if err != nil {
			return nil, err
		}
		source.LocalPrefix = append(source.LocalPrefix, pair.pair.Local)
		source.Nodes, source.IdentitySources = append(source.Nodes, pair.inputs[1]), append(source.IdentitySources, pair.identities[1])
	}
	for _, row := range candidates {
		value, ok := row.(map[string]any)
		if !ok {
			return nil, errNodeChainAppendExecution
		}
		pair, err := captureRegisteredPlanPair(value, len(source.LocalPrefix))
		if err != nil {
			return nil, err
		}
		source.GraphCandidatePairs = append(source.GraphCandidatePairs, pair.pair)
		source.Candidates, source.CandidateIdentitySources = append(source.Candidates, pair.inputs[1]), append(source.CandidateIdentitySources, pair.identities[1])
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	return NewNodeChainServerPrefixPolicy(string(raw))
}

func registeredSourceMember(input, identity string, position int) (*NodeProfile, *registeredImportedCapture, multihoprelay.NodeChainPrefixMember, error) {
	var member multihoprelay.NodeChainPrefixMember
	if identity == "" {
		m, err := parseRegisteredImport(input)
		if err != nil {
			return nil, nil, member, err
		}
		member, err = m.member(position)
		return nil, m, member, err
	}
	n, err := parseEnrolledNodeInput(input)
	if err != nil {
		return nil, nil, member, err
	}
	member, err = registeredPairedMember(n, identity, position)
	return n, nil, member, err
}

func newRegisteredServerPrefix(source NodeChainServerPrefixSource) (*NodeChainServerPrefixPolicy, error) {
	if source.PacketCandidatePairs != nil || source.HysteriaCandidatePairs != nil || len(source.GraphCandidatePairs) != len(source.Candidates) {
		return nil, errNodeChainAppendExecution
	}
	p := &NodeChainServerPrefixPolicy{record: source, nodes: make([]*NodeProfile, len(source.Nodes)), candidates: make([]*NodeProfile, len(source.Candidates))}
	p.self = p
	g := &registeredServerPrefixGraph{owner: p, imports: make([]*registeredImportedCapture, len(source.Nodes)), candidateImports: make([]*registeredImportedCapture, len(source.Candidates))}
	p.registered = g
	raw, err := json.Marshal(source)
	if err != nil || len(raw) > NodeChainInputLimit {
		return nil, errNodeChainAppendExecution
	}
	p.source = string(raw)
	p.sourceSHA, err = nodeChainAppendExecutionDigest("routervpn-server-node-chain-prefix-source-v8", source)
	if err != nil {
		return nil, err
	}
	p.descriptor = multihoprelay.NodeChainPrefixDescriptor{Schema: 8, Purpose: multihoprelay.NodeChainPrefixPurpose, EntryNodeID: source.LocalPrefix[0].NodeID,
		SourceSHA256: p.sourceSHA, LocalPrefix: slices.Clone(source.LocalPrefix), EntryPeerAddresses: slices.Clone(source.EntryPeerAddresses), Members: []multihoprelay.NodeChainPrefixMember{}, GraphCandidatePairs: slices.Clone(source.GraphCandidatePairs)}
	for i, input := range source.Nodes {
		var member multihoprelay.NodeChainPrefixMember
		p.nodes[i], g.imports[i], member, err = registeredSourceMember(input, source.IdentitySources[i], i+1)
		if err != nil {
			return nil, err
		}
		p.descriptor.Members = append(p.descriptor.Members, member)
	}
	for i, input := range source.Candidates {
		var member multihoprelay.NodeChainPrefixMember
		p.candidates[i], g.candidateImports[i], member, err = registeredSourceMember(input, source.CandidateIdentitySources[i], len(source.LocalPrefix))
		if err != nil || member != source.GraphCandidatePairs[i].Server {
			return nil, errNodeChainAppendExecution
		}
		m := source.GraphCandidatePairs[i].Local
		p.descriptor.Candidates = append(p.descriptor.Candidates, multihoprelay.NodeChainPrefixCandidate{ProfileID: m.ProfileID, NodeID: m.NodeID, Mode: m.Mode, StartLayer: m.StartLayer, SourceSHA256: m.SourceSHA256})
	}
	if p.descriptor.Validate() != nil {
		return nil, errNodeChainAppendExecution
	}
	if len(p.nodes) > 0 {
		home, err := registeredSelectedHome(g.imports[len(g.imports)-1], source.EntryHomeDNSAddresses)
		if err != nil {
			return nil, err
		}
		w, err := compileRegisteredWorkerPath(p.nodes, g.imports, p.sourceSHA, home)
		if err != nil {
			return nil, err
		}
		p.config, p.configSHA, g.physical, g.home = w.config, externalDigest([]byte(w.config)), slices.Clone(w.physical), w.home
		p.proofs, err = registeredServerProofs(p.nodes, g.imports, w.proofs)
		if err != nil {
			return nil, err
		}
	}
	// One selected continuation also retains its complete independent worker.
	// Availability is published only by that same live catalog selection owner.
	if len(p.candidates) == 1 {
		home, err := registeredSelectedHome(g.candidateImports[0], source.EntryHomeDNSAddresses)
		if err != nil {
			return nil, err
		}
		if home == "" {
			home = source.EntryHomeDNS
		}
		s := nodeChainRegisteredServerSource{Schema: 9, EntryID: source.LocalPrefix[0].ProfileID, EntryNodeID: source.LocalPrefix[0].NodeID, EntryMode: source.LocalPrefix[0].Mode,
			Graph: multihoprelay.NodeChainRegisteredGraph{Entry: source.LocalPrefix[0], EntryPeerAddresses: slices.Clone(source.EntryPeerAddresses)},
			Nodes: append(slices.Clone(source.Nodes), source.Candidates[0]), IdentitySources: append(slices.Clone(source.IdentitySources), source.CandidateIdentitySources[0]),
			EntryHomeDNS: home, EntryBlockIPv6: source.EntryBlockIPv6, EntryBlockedCIDRs: append([]string{}, source.EntryBlockedCIDRs...)}
		for i, server := range p.descriptor.Members {
			s.Graph.Pairs = append(s.Graph.Pairs, multihoprelay.NodeChainPrefixGraphCandidatePair{Local: source.LocalPrefix[i+1], Server: server})
		}
		s.Graph.Pairs = append(s.Graph.Pairs, source.GraphCandidatePairs[0])
		raw, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		g.complete, err = NewNodeChainRegisteredServerPolicy(string(raw))
		if err != nil {
			return nil, err
		}
	}
	p.originalNodes, p.originalCandidates = slices.Clone(p.nodes), slices.Clone(p.candidates)
	p.seal = p.digest()
	return p, p.validate()
}

func (g *registeredServerPrefixGraph) current(p *NodeChainServerPrefixPolicy) bool {
	if g == nil || g.owner != p || p.self != p || p.registered != g || p.record.Schema != 8 || p.descriptor.Schema != 8 ||
		p.seal == "" || p.seal != p.digest() || p.descriptor.Validate() != nil || p.prefix != nil || p.plan != nil ||
		!slices.Equal(p.nodes, p.originalNodes) || !slices.Equal(p.candidates, p.originalCandidates) ||
		len(g.imports) != len(p.nodes) || len(g.candidateImports) != len(p.candidates) || len(p.proofs) != len(p.nodes) {
		return false
	}
	for _, family := range []struct {
		nodes   []*NodeProfile
		imports []*registeredImportedCapture
	}{{p.nodes, g.imports}, {p.candidates, g.candidateImports}} {
		for i, n := range family.nodes {
			m := family.imports[i]
			if (n == nil) == (m == nil) || n != nil && n.validateNodeDesktopCapture() != nil || m != nil && m.validate() != nil {
				return false
			}
		}
	}
	return len(p.candidates) != 1 && g.complete == nil || len(p.candidates) == 1 && g.complete != nil && g.complete.validateCapture() == nil
}

func (p *NodeChainServerPrefixPolicy) RegisteredCompletePolicy() (*NodeChainServerPolicy, error) {
	if p == nil || p.registered == nil || p.validate() != nil || p.registered.complete == nil {
		return nil, errNodeChainAppendExecution
	}
	return p.registered.complete, nil
}

func (p *NodeChainServerPrefixPolicy) GraphCandidateRuntimeKeys(c multihoprelay.NodeChainPrefixCandidateCapture) ([]string, string, error) {
	if p == nil || p.registered == nil || p.BindCapture(c.Lease) != nil || c.Validate() != nil {
		return nil, "", errNodeChainAppendExecution
	}
	pair, err := c.GraphPair()
	if err != nil {
		return nil, "", err
	}
	found := slices.Contains(p.descriptor.GraphCandidatePairs, pair)
	if !found {
		return nil, "", errNodeChainAppendExecution
	}
	digest, err := pair.Digest()
	keys := []string{}
	if pair.Server.ClientPublicKey != "" {
		keys = append(keys, pair.Server.ClientPublicKey, pair.Server.ServerPublicKey, pair.Local.ClientPublicKey)
	}
	return keys, digest, err
}

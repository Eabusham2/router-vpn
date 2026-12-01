package mobilemultihop

import (
	"encoding/json"
	"slices"

	"router-vpn/internal/multihoprelay"
)

// Discovery is authenticated by the entry. Independently reconstruct the Local
// half of every advertised pair before accepting the selected Server worker.
func registeredExecutionMatches(c *NodeChain, d multihoprelay.NodeChainDescriptor) error {
	if c == nil || c.validateCapture() != nil || d.Schema != 9 || d.Graph == nil || d.Validate() != nil || len(d.Graph.Pairs)+1 != len(c.proofs) {
		return nodeChainExecutionError
	}
	var source NodeChainSource
	if exactJSON([]byte(c.sourceJSON), &source, NodeChainInputLimit) != nil || (source.Schema != 1 && source.Schema != 9) || len(source.IdentitySources) != len(c.nodes) {
		return nodeChainExecutionError
	}
	entry := c.nodes[0]
	if entry == nil {
		return nodeChainExecutionError
	}
	member, peers, _, err := registeredPlanEntry(&nodeChainPlanNode{node: entry, mode: entry.mode, profile: entry.profile, identity: source.IdentitySources[0]})
	if err != nil || member != d.Graph.Entry || !slices.Equal(peers, d.Graph.EntryPeerAddresses) {
		return nodeChainExecutionError
	}
	for index, pair := range d.Graph.Pairs {
		position := index + 1
		if n := c.nodes[position]; n != nil {
			member, err = registeredPairedMember(n, source.IdentitySources[position], position)
		} else if c.registered != nil && c.registered.imports[position] != nil {
			member, err = c.registered.imports[position].member(position)
		} else {
			return nodeChainExecutionError
		}
		if err != nil || member != pair.Local || c.proofs[position].SourceSHA256 != member.SourceSHA256 {
			return nodeChainExecutionError
		}
	}
	var sha string
	if c.registered != nil {
		sha, err = c.RegisteredDNSPolicySHA256()
	} else {
		var dns map[string]any
		dns, err = registeredDNSPolicy(c.nodes[len(c.nodes)-1], nil, "")
		if err == nil {
			var raw []byte
			raw, err = json.Marshal(dns)
			sha = externalDigest(raw)
		}
	}
	if err != nil || sha != d.DNSPolicySHA256 {
		return nodeChainExecutionError
	}
	return nil
}

func (c *NodeChain) registeredPublicPositions() []bool {
	mask := make([]bool, len(c.proofs))
	if c.registered != nil {
		for i, m := range c.registered.imports {
			mask[i] = m != nil
		}
	}
	return mask
}

func (c *NodeChain) executionResolverTag(public *nodeChainExternalFinalExecutionBinding) string {
	if c.HasRegisteredPublicFinal() {
		mode := predecessorText(c.finalPreferences(), "dns_mode")
		if mode == "" || mode == "home" {
			return c.proofs[0].Tag
		}
	}
	return public.resolverTag()
}

func (p *NodeChainExecutionProjection) registeredLatencyMembers(proofs []NodeChainProof) *nodeChainExecutionLatencyMultipleImported {
	rows := []nodeChainExecutionLatencyPublic{}
	for i, proof := range proofs {
		if p.policy.importedPublicAt(i) {
			rows = append(rows, nodeChainExecutionLatencyPublic{i, proof.Tag, proof.SourceSHA256})
		}
	}
	return &nodeChainExecutionLatencyMultipleImported{9, p.policy.local.sourceSHA, rows}
}

// The retained execution projection owns the independent Server member hashes.
func (p *NodeChainExecutionProjection) ValidateRegisteredGraphLatencyCapture(raw string) error {
	if p.validateCapture() != nil || p.policy.source.Schema != 9 {
		return nodeChainExecutionError
	}
	var frame nodeChainExecutionLatencyCapture
	if exactJSON([]byte(raw), &frame, 128<<10) != nil || frame.Schema != 1 || frame.MultipleImported != nil || frame.ExternalFinal != nil || frame.RegisteredGraph == nil ||
		frame.SourceSHA256 != p.SourceSHA256() || frame.ConfigSHA256 != p.ConfigSHA256() || !proofID.MatchString(frame.GenerationSHA256) {
		return nodeChainExecutionError
	}
	proofs, err := p.policy.proofInventoryValidated(frame.Execution)
	if err != nil || len(proofs) != len(frame.Nodes) || frame.RegisteredGraph.Schema != 9 || frame.RegisteredGraph.OriginalSourceSHA256 != p.policy.local.sourceSHA || frame.RegisteredGraph.Public == nil ||
		!slices.Equal(frame.RegisteredGraph.Public, p.registeredLatencyMembers(proofs).Public) {
		return nodeChainExecutionError
	}
	for i, proof := range proofs {
		role := "intermediate"
		if i == 0 {
			role = "entry"
		} else if i == len(proofs)-1 {
			role = "exit"
		}
		kind := "private-node"
		if p.policy.importedPublicAt(i) {
			kind = "public-path"
		}
		if frame.Nodes[i] != (nodeChainExecutionLatencyHop{proof.ProfileID, i, role, kind}) {
			return nodeChainExecutionError
		}
	}
	return nil
}

func (p *NodeChainExecutionPreparation) OriginalRegisteredSource() (*NodeChain, error) {
	if p.validateCapture() != nil || p.local.registered == nil {
		return nil, nodeChainExecutionError
	}
	return p.local, nil
}

// This offline check describes the saved original Local roster. A Server row's
// independent source and a measurement epoch are checked by the retained projection.
func (c *NodeChain) ValidateRegisteredGraphLatencySource(raw string) error {
	if c.validateCapture() != nil || c.registered == nil {
		return nodeChainExecutionError
	}
	var f nodeChainExecutionLatencyCapture
	if exactJSON([]byte(raw), &f, 128<<10) != nil || f.Schema != 1 || f.RegisteredGraph == nil || f.RegisteredGraph.Schema != 9 || f.RegisteredGraph.OriginalSourceSHA256 != c.sourceSHA || f.RegisteredGraph.Public == nil || f.ExternalFinal != nil || f.MultipleImported != nil || !proofID.MatchString(f.ConfigSHA256) || !proofID.MatchString(f.GenerationSHA256) || !proofID.MatchString(f.SourceSHA256) || f.Execution != "local" && f.Execution != "server" || len(f.Nodes) != len(c.proofs) {
		return nodeChainExecutionError
	}
	public := 0
	for i, proof := range c.proofs {
		role := "intermediate"
		if i == 0 {
			role = "entry"
		} else if i == len(c.proofs)-1 {
			role = "exit"
		}
		kind := "private-node"
		if c.registered.imports[i] != nil {
			kind = "public-path"
			if public >= len(f.RegisteredGraph.Public) {
				return nodeChainExecutionError
			}
			row := f.RegisteredGraph.Public[public]
			if row.Position != i || !proofID.MatchString(row.SourceSHA256) || (f.Execution == "local" && (row.SourceSHA256 != proof.SourceSHA256 || row.Tag != proof.Tag)) || (f.Execution == "server" && row.Tag != nodeChainExecutionServerTag(i, f.SourceSHA256)) {
				return nodeChainExecutionError
			}
			public++
		}
		if f.Nodes[i] != (nodeChainExecutionLatencyHop{proof.ProfileID, i, role, kind}) {
			return nodeChainExecutionError
		}
	}
	if public != len(f.RegisteredGraph.Public) {
		return nodeChainExecutionError
	}
	return nil
}

func (p *NodeChainExecutionProjection) RegisteredGraphNodeCount() int {
	if p.validateCapture() != nil || p.policy.source.Schema != 9 {
		return 0
	}
	return len(p.policy.local.proofs)
}
func (p *NodeChainExecutionProjection) OriginalRegisteredSource() (*NodeChain, error) {
	if p.RegisteredGraphNodeCount() == 0 {
		return nil, nodeChainExecutionError
	}
	return p.policy.local, nil
}

func (c *NodeChain) allPairedOriginals() bool {
	return len(c.nodes) >= 2 && !slices.Contains(c.nodes, nil) && c.connectSource == nil && c.socksSource == nil && c.importedNodes == nil && c.openVPNMiddle == nil
}

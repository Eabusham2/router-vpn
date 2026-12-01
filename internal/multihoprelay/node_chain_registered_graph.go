package multihoprelay

import "slices"

type NodeChainRegisteredGraph struct {
	Entry              NodeChainPrefixMember               `json:"entry"`
	EntryPeerAddresses []string                            `json:"entry_peer_addresses"`
	Pairs              []NodeChainPrefixGraphCandidatePair `json:"pairs"`
}

func (g NodeChainRegisteredGraph) PQRuntimeKeys() []string {
	keys := []string{}
	if g.Entry.PQClientIdentity != "" {
		keys = append(keys, g.Entry.PQClientIdentity)
	}
	for _, pair := range g.Pairs {
		if pair.Local.PQClientIdentity != "" {
			keys = append(keys, pair.Local.PQClientIdentity, pair.Server.PQClientIdentity)
		}
	}
	return keys
}

func GraphRegisteredMember(m NodeChainPrefixMember) NodeChainMember {
	row := NodeChainMember{Position: m.Position, ProfileID: m.ProfileID, NodeID: m.NodeID, Mode: m.Mode, StartLayer: m.StartLayer,
		ClientPublicKey: m.ClientPublicKey, ServerPublicKey: m.ServerPublicKey, SourceSHA256: m.SourceSHA256,
		ExpectedPublicIP: m.ExpectedPublicIP, OpenVPNPairSHA256: m.OpenVPNPairSHA256, StreamIdentitySHA256: m.CompanionSHA256}
	if m.ExpectedPublicIP != "" {
		row.NodeKind, row.ProofKind = "external", "public-path"
	}
	return row
}

func (s NodeChainDescriptor) validateRegisteredGraph() error {
	g := s.Graph
	if s.Schema != 9 || g == nil || s.ExternalFinal != nil || !ident.MatchString(s.EntryID) || !proofID.MatchString(s.EntryNodeID) ||
		!proofID.MatchString(s.SourceSHA256) || !proofID.MatchString(s.DNSPolicySHA256) || !validMemberCount(9, len(s.Members)) ||
		len(g.Pairs) != len(s.Members) || g.Entry.ProfileID != s.EntryID || g.Entry.NodeID != s.EntryNodeID || g.Entry.Mode != s.EntryMode {
		return nodeChainCaptureError
	}
	view := NodeChainPrefixDescriptor{Schema: 8, Purpose: NodeChainPrefixPurpose, SourceSHA256: s.SourceSHA256,
		EntryNodeID: s.EntryNodeID, EntryPeerAddresses: g.EntryPeerAddresses, LocalPrefix: []NodeChainPrefixMember{g.Entry}, Members: []NodeChainPrefixMember{}}
	for i, pair := range g.Pairs {
		if pair.Local.Position != i+1 || s.Members[i] != GraphRegisteredMember(pair.Server) {
			return nodeChainCaptureError
		}
		if i == len(g.Pairs)-1 {
			view.Candidates = []NodeChainPrefixCandidate{pair.Local.graphCandidate()}
			view.GraphCandidatePairs = []NodeChainPrefixGraphCandidatePair{pair}
		} else {
			view.LocalPrefix = append(view.LocalPrefix, pair.Local)
			view.Members = append(view.Members, pair.Server)
		}
	}
	if view.Validate() != nil {
		return nodeChainCaptureError
	}
	return nil
}

func (q NodeChainRequest) validateRegisteredGraph(s NodeChainDescriptor) error {
	if s.Graph == nil || !slices.Contains(s.Graph.EntryPeerAddresses, q.Peer) {
		return nodeChainCaptureError
	}
	positions, keys := []int{}, []string{}
	add := func(member NodeChainPrefixMember) {
		if member.ClientPublicKey != "" {
			positions = append(positions, member.Position)
			keys = append(keys, member.ClientPublicKey)
		}
	}
	add(s.Graph.Entry)
	for _, pair := range s.Graph.Pairs {
		add(pair.Local)
	}
	if !slices.Equal(positions, q.LocalPacketPositions) || !slices.Equal(keys, q.LocalPacketPublicKeys) {
		return nodeChainCaptureError
	}
	return nil
}

func NewRegisteredGraphFrontCredentials(q NodeChainRequest, positions int) (NodeChainRequest, error) {
	if q.Schema != 9 {
		return NodeChainRequest{}, nodeChainCaptureError
	}
	return newRegisteredFrontCredentials(q, positions)
}

package multihoprelay

import "router-vpn/internal/mobilepq"

// Registered graphs retain both original projections. A public commitment is
// descriptive; only the matching private catalog can construct its transport.
type NodeChainPrefixGraphCandidatePair struct {
	Local  NodeChainPrefixMember `json:"local"`
	Server NodeChainPrefixMember `json:"server"`
}

func graphStartLayer(layer string) bool {
	return layer == "off" || layer == "aes-256-gcm" || layer == "aes-256-gcm+xor-whitening"
}

func graphPairedMode(mode string) bool {
	switch mode {
	case "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "wg", "awg2-fast", "awg2-strong", "ss-v2ray", "split", "max", "wg-pq", "awg2-pq", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg":
		return true
	}
	return false
}

func graphImportedMode(mode string) bool {
	switch mode {
	case "shadowsocks", "socks5", "http-connect", "https-connect", "openvpn", "hysteria2", "wireguard", "amneziawg":
		return true
	}
	return false
}

// ValidGraph validates a remotely registered prefix. Its first member must be
// paired, and a provider OpenVPN member must carry its independent pairing.
func (m NodeChainPrefixMember) ValidGraph(position int) bool {
	return m.validGraph(position, false)
}

// ValidLocalGraph validates source-only Local members without granting any
// authority to use a Server registration.
func (m NodeChainPrefixMember) ValidLocalGraph(position int) bool {
	return m.validGraph(position, true)
}

func (m NodeChainPrefixMember) validGraph(position int, local bool) bool {
	if position < 0 || position > NodeChainPrefixMaximumMembers || m.Position != position || !prefixProfileID(m.ProfileID) ||
		!graphStartLayer(m.StartLayer) || !proofID.MatchString(m.SourceSHA256) || !proofID.MatchString(m.TransportSHA256) {
		return false
	}
	packet := m.ClientPublicKey != "" || m.ServerPublicKey != ""
	if packet && (!nodeChainPacketPublic(m.ClientPublicKey) || !nodeChainPacketPublic(m.ServerPublicKey) || m.ClientPublicKey == m.ServerPublicKey) {
		return false
	}
	pq := mobilepq.IsMode(m.Mode) || CompleteMAXMode(m.Mode)
	if pq && (!packet || !proofID.MatchString(m.PQClientIdentity)) || !pq && m.PQClientIdentity != "" {
		return false
	}
	if m.ExpectedPublicIP != "" {
		return (position > 0 || local) && m.NodeID == "" && graphImportedMode(m.Mode) && externalPublicIP(m.ExpectedPublicIP) &&
			m.CompanionSHA256 == "" && m.CompanionClientPublicKey == "" && m.CompanionServerPublicKey == "" &&
			packet == (m.Mode == "wireguard" || m.Mode == "amneziawg") &&
			(m.Mode == "openvpn" && (proofID.MatchString(m.OpenVPNPairSHA256) || local && m.OpenVPNPairSHA256 == "") || m.Mode != "openvpn" && m.OpenVPNPairSHA256 == "")
	}
	return proofID.MatchString(m.NodeID) && graphPairedMode(m.Mode) && m.OpenVPNPairSHA256 == "" &&
		proofID.MatchString(m.CompanionSHA256) && nodeChainPacketPublic(m.CompanionClientPublicKey) &&
		nodeChainPacketPublic(m.CompanionServerPublicKey) && m.CompanionClientPublicKey != m.CompanionServerPublicKey
}

func (p NodeChainPrefixGraphCandidatePair) Validate() error {
	a, b := p.Local, p.Server
	if a.Position < 1 || !a.ValidGraph(a.Position) || !b.ValidGraph(a.Position) || a.ProfileID != b.ProfileID ||
		a.NodeID != b.NodeID || a.Mode != b.Mode || a.StartLayer != b.StartLayer || a.TransportSHA256 != b.TransportSHA256 ||
		a.ExpectedPublicIP != b.ExpectedPublicIP || a.OpenVPNPairSHA256 != b.OpenVPNPairSHA256 ||
		(a.ClientPublicKey == "") != (b.ClientPublicKey == "") || a.ServerPublicKey != b.ServerPublicKey {
		return errNodeChainPrefix
	}
	if a.ClientPublicKey != "" && (a.ClientPublicKey == b.ClientPublicKey || a.SourceSHA256 == b.SourceSHA256) {
		return errNodeChainPrefix
	}
	if a.PQClientIdentity != "" && a.PQClientIdentity == b.PQClientIdentity {
		return errNodeChainPrefix
	}
	if a.ExpectedPublicIP != "" {
		if a.Mode == "openvpn" && a.SourceSHA256 == b.SourceSHA256 {
			return errNodeChainPrefix
		}
	} else if a.CompanionSHA256 == b.CompanionSHA256 || a.CompanionClientPublicKey == b.CompanionClientPublicKey || a.CompanionServerPublicKey != b.CompanionServerPublicKey {
		return errNodeChainPrefix
	}
	for _, key := range []string{b.ClientPublicKey, b.CompanionClientPublicKey} {
		if key != "" && (key == a.ClientPublicKey || key == a.ServerPublicKey || key == a.CompanionClientPublicKey || key == a.CompanionServerPublicKey) {
			return errNodeChainPrefix
		}
	}
	return nil
}

// The existing process ledger reserves both native identities. A different WG
// key cannot make concurrent Rosenpass negotiations with one KEM identity safe.
func (p NodeChainPrefixGraphCandidatePair) RuntimeKeys() ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	keys := []string{}
	if p.Server.ClientPublicKey != "" {
		keys = append(keys, p.Server.ClientPublicKey, p.Server.ServerPublicKey, p.Local.ClientPublicKey)
	}
	if p.Server.PQClientIdentity != "" {
		keys = append(keys, p.Server.PQClientIdentity, p.Local.PQClientIdentity)
	}
	return keys, nil
}

// PQRuntimeKeys is public identity readback for the existing owner ledger.
// Candidates acquire their own reservation only when their operation starts.
func (s NodeChainPrefixDescriptor) PQRuntimeKeys() []string {
	var keys []string
	for _, members := range [][]NodeChainPrefixMember{s.LocalPrefix, s.Members} {
		for _, member := range members {
			if member.PQClientIdentity != "" {
				keys = append(keys, member.PQClientIdentity)
			}
		}
	}
	return keys
}

func (p NodeChainPrefixGraphCandidatePair) Digest() (string, error) {
	if p.Validate() != nil {
		return "", errNodeChainPrefix
	}
	return nodeChainDigest("routervpn-node-chain-prefix-graph-pair-v1", p)
}

// Separate namespaces permit a WG identity to also be its selected transport,
// while preventing another position from borrowing its source or packet keys.
type graphMemberInventory struct {
	ids, nodes, sources, companions, keys map[string]int
}

func newGraphMemberInventory() graphMemberInventory {
	return graphMemberInventory{map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}}
}

func (v graphMemberInventory) add(m NodeChainPrefixMember, owner int) bool {
	for _, field := range []struct {
		values map[string]int
		value  string
	}{{v.ids, m.ProfileID}, {v.nodes, m.NodeID}, {v.sources, m.SourceSHA256}, {v.companions, m.CompanionSHA256},
		{v.keys, m.ClientPublicKey}, {v.keys, m.ServerPublicKey}, {v.keys, m.CompanionClientPublicKey}, {v.keys, m.CompanionServerPublicKey}, {v.keys, m.PQClientIdentity}} {
		if field.value == "" {
			continue
		}
		if prior, found := field.values[field.value]; found && prior != owner {
			return false
		}
		field.values[field.value] = owner
	}
	return true
}

func (s NodeChainPrefixDescriptor) validateGraph() error {
	if s.Schema != 8 || s.Purpose != NodeChainPrefixPurpose || !proofID.MatchString(s.SourceSHA256) || !proofID.MatchString(s.EntryNodeID) ||
		len(s.LocalPrefix) < 1 || len(s.LocalPrefix) > NodeChainPrefixMaximumMembers || s.Members == nil || len(s.Members) != len(s.LocalPrefix)-1 ||
		len(s.Candidates) < 1 || len(s.Candidates) > NodeChainPrefixMaximumCandidates || len(s.GraphCandidatePairs) != len(s.Candidates) ||
		s.PacketCandidatePairs != nil || s.HysteriaCandidatePairs != nil || s.LocalPrefix[0].NodeID != s.EntryNodeID ||
		len(s.EntryPeerAddresses) < 1 || len(s.EntryPeerAddresses) > 64 {
		return errNodeChainPrefix
	}
	for i, address := range s.EntryPeerAddresses {
		if !nodeChainPrivateAddress(address) || i > 0 && s.EntryPeerAddresses[i-1] >= address {
			return errNodeChainPrefix
		}
	}
	inventory := newGraphMemberInventory()
	for i, member := range s.LocalPrefix {
		if !member.ValidGraph(i) || !inventory.add(member, i) {
			return errNodeChainPrefix
		}
	}
	for i, member := range s.Members {
		pair := NodeChainPrefixGraphCandidatePair{s.LocalPrefix[i+1], member}
		if pair.Validate() != nil || !inventory.add(member, i+1) {
			return errNodeChainPrefix
		}
	}
	for i, candidate := range s.Candidates {
		pair := s.GraphCandidatePairs[i]
		if pair.Validate() != nil || pair.Local.Position != len(s.LocalPrefix) || pair.Local.Mode != s.Candidates[0].Mode ||
			candidate != pair.Local.graphCandidate() || !inventory.add(pair.Local, len(s.LocalPrefix)+i) || !inventory.add(pair.Server, len(s.LocalPrefix)+i) {
			return errNodeChainPrefix
		}
	}
	return nil
}

func (m NodeChainPrefixMember) graphCandidate() NodeChainPrefixCandidate {
	return NodeChainPrefixCandidate{m.ProfileID, m.NodeID, m.Mode, m.StartLayer, m.SourceSHA256}
}

func (c NodeChainPrefixSelectionCandidate) GraphMember(position int) NodeChainPrefixMember {
	return NodeChainPrefixMember{Position: position, ProfileID: c.ProfileID, NodeID: c.NodeID, Mode: c.Mode, StartLayer: c.StartLayer,
		SourceSHA256: c.SourceSHA256, TransportSHA256: c.TransportSHA256, ClientPublicKey: c.ClientPublicKey, ServerPublicKey: c.ServerPublicKey,
		CompanionSHA256: c.CompanionSHA256, CompanionClientPublicKey: c.CompanionClientPublicKey, CompanionServerPublicKey: c.CompanionServerPublicKey,
		ExpectedPublicIP: c.ExpectedPublicIP, OpenVPNPairSHA256: c.OpenVPNPairSHA256, PQClientIdentity: c.PQClientIdentity}
}

func (q NodeChainPrefixSelectionRequest) validateGraph() error {
	challenge := ExternalPacketChallenge{Epoch: q.Epoch, Peer: q.Peer, ExpiresAt: q.AcquireExpiresAt}
	if q.Schema != 3 || q.Purpose != NodeChainPrefixSelectionPurpose || !proofID.MatchString(q.EntryNodeID) ||
		!proofID.MatchString(q.CatalogSHA256) || !proofID.MatchString(q.CatalogGenerationSHA256) || !proofID.MatchString(q.Nonce) ||
		!proofID.MatchString(q.ExecutionSourceSHA256) || !proofID.MatchString(q.OriginalSourceSHA256) || !proofID.MatchString(q.InventorySHA256) ||
		challenge.Validate() != nil || !nodeChainPrivateAddress(q.Peer) || len(q.LocalPrefix) < 1 || len(q.LocalPrefix) > NodeChainPrefixMaximumMembers ||
		q.AppendPosition != len(q.LocalPrefix) || len(q.Candidates) < 1 || len(q.Candidates) > NodeChainPrefixMaximumCandidates || q.LocalPrefix[0].NodeID != q.EntryNodeID {
		return errNodeChainPrefix
	}
	inventory := newGraphMemberInventory()
	for i, member := range q.LocalPrefix {
		if !member.ValidGraph(i) || !inventory.add(member, i) {
			return errNodeChainPrefix
		}
	}
	for i, candidate := range q.Candidates {
		member := candidate.GraphMember(q.AppendPosition)
		if member.Mode != q.Candidates[0].Mode || !member.ValidGraph(q.AppendPosition) || !inventory.add(member, q.AppendPosition+i) {
			return errNodeChainPrefix
		}
	}
	return nil
}

func (q NodeChainPrefixCandidateRequest) IsGraph() bool { return q.Schema == 4 }

func (c NodeChainPrefixCandidateCapture) GraphPair() (NodeChainPrefixGraphCandidatePair, error) {
	q, source := c.Request, c.Lease.Source
	if !q.IsGraph() || source.Schema != 8 || len(source.GraphCandidatePairs) != len(source.Candidates) {
		return NodeChainPrefixGraphCandidatePair{}, errNodeChainPrefix
	}
	for i, candidate := range source.Candidates {
		if candidate != c.Candidate {
			continue
		}
		pair := source.GraphCandidatePairs[i]
		digest, err := pair.Digest()
		if err == nil && digest == q.CandidateGraphSHA256 && pair.Local.Position == q.AppendPosition &&
			pair.Local.graphCandidate() == candidate && pair.Local.Mode == q.CandidateMode &&
			(q.ChildPurpose != NodeChainPrefixPublicResponse || pair.Local.ExpectedPublicIP != "") &&
			(q.ChildPurpose != NodeChainPrefixPrivateResponse || pair.Local.ExpectedPublicIP == "") {
			return pair, nil
		}
	}
	return NodeChainPrefixGraphCandidatePair{}, errNodeChainPrefix
}

package multihoprelay

// Family 7 has a real paired SS or HY2 entry, paired SS/HY2 suffix members, and no
// packet endpoints. SS candidates retain the legacy response identity; HY2
// candidates additionally bind independent Local and Server companions and the
// same TLS/QUIC transport. Companions never grant packet endpoint authority.
func (m NodeChainPrefixMember) validProxyEntry(position int) bool {
	if position < 0 || position >= NodeChainPrefixMaximumMembers || m.Position != position {
		return false
	}
	member := m
	if position == 0 {
		member.Position = 1
	}
	return member.validRetainedSS(member.Position) || member.validRetainedHysteria(member.Position)
}

func (s NodeChainPrefixDescriptor) validateProxyEntry() error {
	if s.Schema != 7 || s.Purpose != NodeChainPrefixPurpose || !proofID.MatchString(s.SourceSHA256) || !proofID.MatchString(s.EntryNodeID) ||
		len(s.LocalPrefix) < 1 || len(s.LocalPrefix) > NodeChainPrefixMaximumMembers || s.Members == nil || len(s.Members) != len(s.LocalPrefix)-1 ||
		len(s.Candidates) < 1 || len(s.Candidates) > NodeChainPrefixMaximumCandidates || len(s.EntryPeerAddresses) != 1 ||
		!nodeChainPrivateAddress(s.EntryPeerAddresses[0]) || s.LocalPrefix[0].NodeID != s.EntryNodeID ||
		s.PacketCandidatePairs != nil {
		return errNodeChainPrefix
	}
	mode := s.Candidates[0].Mode
	if mode == "hysteria2" {
		if len(s.HysteriaCandidatePairs) != len(s.Candidates) {
			return errNodeChainPrefix
		}
	} else if mode != "shadowsocks" || s.HysteriaCandidatePairs != nil {
		return errNodeChainPrefix
	}
	ids, nodes, sources, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	companions, transports := map[string]bool{}, map[string]bool{}
	for i, member := range s.LocalPrefix {
		if !member.validProxyEntry(i) || ids[member.ProfileID] || nodes[member.NodeID] || sources[member.SourceSHA256] ||
			keys[member.CompanionClientPublicKey] || keys[member.CompanionServerPublicKey] ||
			companions[member.CompanionSHA256] || transports[member.TransportSHA256] {
			return errNodeChainPrefix
		}
		ids[member.ProfileID], nodes[member.NodeID], sources[member.SourceSHA256] = true, true, true
		keys[member.CompanionClientPublicKey], keys[member.CompanionServerPublicKey] = true, true
		companions[member.CompanionSHA256], transports[member.TransportSHA256] = true, true
	}
	serverSources, serverKeys, serverCompanions := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, member := range s.Members {
		local := s.LocalPrefix[i+1]
		if !member.validProxyEntry(i+1) || member.ProfileID != local.ProfileID || member.NodeID != local.NodeID ||
			member.Mode != local.Mode || member.TransportSHA256 != local.TransportSHA256 ||
			member.CompanionServerPublicKey != local.CompanionServerPublicKey ||
			keys[member.CompanionClientPublicKey] || serverKeys[member.CompanionClientPublicKey] ||
			companions[member.CompanionSHA256] || serverCompanions[member.CompanionSHA256] ||
			serverSources[member.SourceSHA256] || sources[member.SourceSHA256] && member.SourceSHA256 != local.SourceSHA256 {
			return errNodeChainPrefix
		}
		serverSources[member.SourceSHA256], serverKeys[member.CompanionClientPublicKey], serverCompanions[member.CompanionSHA256] = true, true, true
	}
	for i, candidate := range s.Candidates {
		if mode == "shadowsocks" {
			if !candidate.valid() || ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[candidate.SourceSHA256] || serverSources[candidate.SourceSHA256] {
				return errNodeChainPrefix
			}
			ids[candidate.ProfileID], nodes[candidate.NodeID], sources[candidate.SourceSHA256] = true, true, true
			continue
		}
		pair := s.HysteriaCandidatePairs[i]
		if !candidate.validHysteria() || pair.Validate() != nil || pair.Position != len(s.LocalPrefix) ||
			pair.ProfileID != candidate.ProfileID || pair.NodeID != candidate.NodeID || pair.Mode != candidate.Mode || pair.LocalSourceSHA256 != candidate.SourceSHA256 ||
			ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[pair.LocalSourceSHA256] || sources[pair.ServerSourceSHA256] ||
			serverSources[pair.LocalSourceSHA256] || serverSources[pair.ServerSourceSHA256] || transports[pair.TransportSHA256] ||
			companions[pair.LocalCompanionSHA256] || companions[pair.ServerCompanionSHA256] ||
			serverCompanions[pair.LocalCompanionSHA256] || serverCompanions[pair.ServerCompanionSHA256] ||
			keys[pair.LocalCompanionClientPublicKey] || keys[pair.ServerCompanionClientPublicKey] || keys[pair.CompanionServerPublicKey] ||
			serverKeys[pair.LocalCompanionClientPublicKey] || serverKeys[pair.ServerCompanionClientPublicKey] || serverKeys[pair.CompanionServerPublicKey] {
			return errNodeChainPrefix
		}
		ids[candidate.ProfileID], nodes[candidate.NodeID] = true, true
		sources[pair.LocalSourceSHA256], sources[pair.ServerSourceSHA256] = true, true
		companions[pair.LocalCompanionSHA256], companions[pair.ServerCompanionSHA256] = true, true
		keys[pair.LocalCompanionClientPublicKey], keys[pair.ServerCompanionClientPublicKey], keys[pair.CompanionServerPublicKey] = true, true, true
		transports[pair.TransportSHA256] = true
	}
	return nil
}

// Selection schema 2 is exclusively the packetless proxy-entry family. It
// still selects only genuine rows from the original captured private catalog.
func (q NodeChainPrefixSelectionRequest) validateProxyEntry() error {
	challenge := ExternalPacketChallenge{Epoch: q.Epoch, Peer: q.Peer, ExpiresAt: q.AcquireExpiresAt}
	if q.Schema != 2 || q.Purpose != NodeChainPrefixSelectionPurpose || !proofID.MatchString(q.EntryNodeID) ||
		!proofID.MatchString(q.CatalogSHA256) || !proofID.MatchString(q.CatalogGenerationSHA256) ||
		!proofID.MatchString(q.Nonce) || !proofID.MatchString(q.ExecutionSourceSHA256) ||
		!proofID.MatchString(q.OriginalSourceSHA256) || !proofID.MatchString(q.InventorySHA256) ||
		challenge.Validate() != nil || !nodeChainPrivateAddress(q.Peer) ||
		len(q.LocalPrefix) < 1 || len(q.LocalPrefix) > NodeChainPrefixMaximumMembers || q.AppendPosition != len(q.LocalPrefix) ||
		len(q.Candidates) < 1 || len(q.Candidates) > NodeChainPrefixMaximumCandidates || q.LocalPrefix[0].NodeID != q.EntryNodeID {
		return errNodeChainPrefix
	}
	ids, nodes, sources, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	companions, transports := map[string]bool{}, map[string]bool{}
	for i, member := range q.LocalPrefix {
		if !member.validProxyEntry(i) || ids[member.ProfileID] || nodes[member.NodeID] || sources[member.SourceSHA256] ||
			keys[member.CompanionClientPublicKey] || keys[member.CompanionServerPublicKey] ||
			companions[member.CompanionSHA256] || transports[member.TransportSHA256] {
			return errNodeChainPrefix
		}
		ids[member.ProfileID], nodes[member.NodeID], sources[member.SourceSHA256] = true, true, true
		keys[member.CompanionClientPublicKey], keys[member.CompanionServerPublicKey] = true, true
		companions[member.CompanionSHA256], transports[member.TransportSHA256] = true, true
	}
	mode := q.Candidates[0].Mode
	if mode != "shadowsocks" && mode != "hysteria2" {
		return errNodeChainPrefix
	}
	for _, candidate := range q.Candidates {
		if !candidate.valid(mode) || ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[candidate.SourceSHA256] {
			return errNodeChainPrefix
		}
		ids[candidate.ProfileID], nodes[candidate.NodeID], sources[candidate.SourceSHA256] = true, true, true
		if mode == "hysteria2" {
			if companions[candidate.CompanionSHA256] || transports[candidate.TransportSHA256] ||
				keys[candidate.CompanionClientPublicKey] || keys[candidate.CompanionServerPublicKey] {
				return errNodeChainPrefix
			}
			companions[candidate.CompanionSHA256], transports[candidate.TransportSHA256] = true, true
			keys[candidate.CompanionClientPublicKey], keys[candidate.CompanionServerPublicKey] = true, true
		}
	}
	return nil
}

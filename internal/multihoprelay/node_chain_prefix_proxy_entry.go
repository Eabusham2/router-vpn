package multihoprelay

// Family 7 retains its real paired SS/HY2 entry across recursive appends. Later
// packet members use their actual packet keys; proxy companions never grant
// packet authority. NEXT retains the existing independent packet or HY2 pair.
func (m NodeChainPrefixMember) validProxyEntry(position int) bool {
	if position < 0 || position >= NodeChainPrefixMaximumMembers || m.Position != position {
		return false
	}
	if position > 0 && nodeChainPacketMode(m.Mode) {
		return m.valid(position)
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
		!nodeChainPrivateAddress(s.EntryPeerAddresses[0]) || s.LocalPrefix[0].NodeID != s.EntryNodeID {
		return errNodeChainPrefix
	}
	mode := s.Candidates[0].Mode
	if mode == "hysteria2" {
		if len(s.HysteriaCandidatePairs) != len(s.Candidates) || s.PacketCandidatePairs != nil {
			return errNodeChainPrefix
		}
	} else if nodeChainPacketMode(mode) {
		if len(s.PacketCandidatePairs) != len(s.Candidates) || s.HysteriaCandidatePairs != nil {
			return errNodeChainPrefix
		}
	} else if mode != "shadowsocks" || s.HysteriaCandidatePairs != nil || s.PacketCandidatePairs != nil {
		return errNodeChainPrefix
	}
	ids, nodes, sources, keys := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	companions, transports := map[string]bool{}, map[string]bool{}
	for i, member := range s.LocalPrefix {
		client, server := member.hysteriaIdentityKeys()
		if !member.validProxyEntry(i) || ids[member.ProfileID] || nodes[member.NodeID] || sources[member.SourceSHA256] ||
			keys[client] || keys[server] {
			return errNodeChainPrefix
		}
		if !nodeChainPacketMode(member.Mode) {
			if companions[member.CompanionSHA256] || transports[member.TransportSHA256] {
				return errNodeChainPrefix
			}
			companions[member.CompanionSHA256], transports[member.TransportSHA256] = true, true
		}
		ids[member.ProfileID], nodes[member.NodeID], sources[member.SourceSHA256] = true, true, true
		keys[client], keys[server] = true, true
	}
	serverSources, serverKeys, serverCompanions := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, member := range s.Members {
		local := s.LocalPrefix[i+1]
		client, server := member.hysteriaIdentityKeys()
		_, localServer := local.hysteriaIdentityKeys()
		if !member.validProxyEntry(i+1) || member.ProfileID != local.ProfileID || member.NodeID != local.NodeID ||
			member.Mode != local.Mode || server != localServer || keys[client] || serverKeys[client] || serverSources[member.SourceSHA256] {
			return errNodeChainPrefix
		}
		if nodeChainPacketMode(member.Mode) {
			if sources[member.SourceSHA256] {
				return errNodeChainPrefix
			}
		} else {
			if member.TransportSHA256 != local.TransportSHA256 || companions[member.CompanionSHA256] || serverCompanions[member.CompanionSHA256] ||
				sources[member.SourceSHA256] && member.SourceSHA256 != local.SourceSHA256 {
				return errNodeChainPrefix
			}
			serverCompanions[member.CompanionSHA256] = true
		}
		serverSources[member.SourceSHA256], serverKeys[client] = true, true
	}
	for i, candidate := range s.Candidates {
		if mode == "shadowsocks" {
			if !candidate.valid() || ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[candidate.SourceSHA256] || serverSources[candidate.SourceSHA256] {
				return errNodeChainPrefix
			}
			ids[candidate.ProfileID], nodes[candidate.NodeID], sources[candidate.SourceSHA256] = true, true, true
			continue
		}
		if nodeChainPacketMode(mode) {
			pair := s.PacketCandidatePairs[i]
			if !candidate.validPacket(mode) || pair.Validate() != nil || pair.Position != len(s.LocalPrefix) ||
				pair.ProfileID != candidate.ProfileID || pair.NodeID != candidate.NodeID || pair.Mode != candidate.Mode || pair.LocalSourceSHA256 != candidate.SourceSHA256 ||
				ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[pair.LocalSourceSHA256] || sources[pair.ServerSourceSHA256] ||
				serverSources[pair.LocalSourceSHA256] || serverSources[pair.ServerSourceSHA256] || transports[pair.TransportSHA256] ||
				keys[pair.LocalClientPublicKey] || keys[pair.ServerClientPublicKey] || keys[pair.PeerPublicKey] ||
				serverKeys[pair.LocalClientPublicKey] || serverKeys[pair.ServerClientPublicKey] || serverKeys[pair.PeerPublicKey] {
				return errNodeChainPrefix
			}
			ids[candidate.ProfileID], nodes[candidate.NodeID] = true, true
			sources[pair.LocalSourceSHA256], sources[pair.ServerSourceSHA256] = true, true
			keys[pair.LocalClientPublicKey], keys[pair.ServerClientPublicKey], keys[pair.PeerPublicKey] = true, true, true
			transports[pair.TransportSHA256] = true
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

// Selection schema 2 retains the original proxy entry and selects each later
// member or candidate only from the original captured private catalog.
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
		client, server := member.hysteriaIdentityKeys()
		if !member.validProxyEntry(i) || ids[member.ProfileID] || nodes[member.NodeID] || sources[member.SourceSHA256] ||
			keys[client] || keys[server] {
			return errNodeChainPrefix
		}
		if !nodeChainPacketMode(member.Mode) {
			if companions[member.CompanionSHA256] || transports[member.TransportSHA256] {
				return errNodeChainPrefix
			}
			companions[member.CompanionSHA256], transports[member.TransportSHA256] = true, true
		}
		ids[member.ProfileID], nodes[member.NodeID], sources[member.SourceSHA256] = true, true, true
		keys[client], keys[server] = true, true
	}
	mode := q.Candidates[0].Mode
	if mode != "shadowsocks" && mode != "hysteria2" && !nodeChainPacketMode(mode) {
		return errNodeChainPrefix
	}
	for _, candidate := range q.Candidates {
		if !candidate.valid(mode) || ids[candidate.ProfileID] || nodes[candidate.NodeID] || sources[candidate.SourceSHA256] {
			return errNodeChainPrefix
		}
		ids[candidate.ProfileID], nodes[candidate.NodeID], sources[candidate.SourceSHA256] = true, true, true
		if mode == "shadowsocks" {
			continue
		}
		client, server := candidate.ClientPublicKey, candidate.ServerPublicKey
		if mode == "hysteria2" {
			if companions[candidate.CompanionSHA256] {
				return errNodeChainPrefix
			}
			companions[candidate.CompanionSHA256] = true
			client, server = candidate.CompanionClientPublicKey, candidate.CompanionServerPublicKey
		}
		if transports[candidate.TransportSHA256] || keys[client] || keys[server] {
			return errNodeChainPrefix
		}
		transports[candidate.TransportSHA256], keys[client], keys[server] = true, true, true
	}
	return nil
}

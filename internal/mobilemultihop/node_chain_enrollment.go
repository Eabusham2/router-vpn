package mobilemultihop

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"router-vpn/internal/multihoprelay"
)

const NodeChainEnrollmentPath = "/api/multihop/chain/enrollment"

// This is private, authenticated delegation of an existing client capture.
// The server must match every raw asset against the current issuer projection
// before passing it to these source-only constructors.
type EnrolledNodeChainCapture struct {
	Entry          string `json:"entry"`
	IdentitySource string `json:"identity_source"`
	LocalSource    string `json:"local_source,omitempty"`
}

func enrolledEntryProfile(profile map[string]any) bool {
	raw := predecessorText(profile, "id")
	if !strings.HasPrefix(raw, "home-") {
		return false
	}
	id := strings.TrimPrefix(raw, "home-")
	decoded, err := hex.DecodeString(id)
	return err == nil && len(decoded) == 16 && len(id) == 32
}

func (s *nodeChainExecutionIO) delegateEnrolledEntry(ctx context.Context, node *NodeProfile, identity, local string) error {
	if node == nil || !enrolledEntryProfile(node.profile) {
		return nil
	}
	entry, err := node.LaunchInput()
	if err != nil {
		return err
	}
	body, err := json.Marshal(EnrolledNodeChainCapture{entry, identity, local})
	if err != nil || len(body) > 2*NodeChainInputLimit+4096 {
		return nodeChainExecutionError
	}
	defer clear(body)
	raw, err := s.exchangeCaptured(ctx, "POST", NodeChainEnrollmentPath, body, 4096)
	if err != nil {
		return err
	}
	var receipt struct {
		Registered bool `json:"registered"`
	}
	if exactJSON(raw, &receipt, 4096) != nil || !receipt.Registered {
		return nodeChainExecutionError
	}
	return nil
}

func enrolledEntrySelection(c EnrolledNodeChainCapture) (map[string]any, *nodeChainPlanNode, error) {
	entry, err := nodeChainCapturedPlanNode(c.Entry, c.IdentitySource)
	return map[string]any{"input": c.Entry, "identity_source": c.IdentitySource}, entry, err
}

// Keep the exact constructor strings. Rebuilding a bundle would reorder a
// mobile client's profile JSON and change its otherwise identical source hash.
func nodeChainCapturedPlanNode(input, identity string) (*nodeChainPlanNode, error) {
	n, err := parseEnrolledNodeInput(input)
	if err != nil || validateNodeChainIdentity(identity, n) != nil {
		return nil, nodeChainServerPlanError
	}
	inputs := n.inputs
	if n.enrolledPeer != nil {
		inputs = n.enrolledPeer.nodeProfileInputs
	}
	var profile map[string]any
	if exactJSON([]byte(inputs.ProfileJSON), &profile, 256<<10) != nil {
		return nil, nodeChainServerPlanError
	}
	bound, boundProfile, err := n.boundCompanion(identity)
	if err != nil {
		return nil, err
	}
	public, remote, err := chainCompanionKeys(bound, boundProfile)
	if err != nil {
		return nil, err
	}
	return &nodeChainPlanNode{node: n, identity: identity, identityKey: public, identityRemote: remote, profile: profile, mode: inputs.Mode, bootstrap: inputs.DNSBootstrap}, nil
}

func enrolledEntryPeer(entry *nodeChainPlanNode, peer string) bool {
	if entry == nil || !proofID.MatchString(predecessorText(entry.profile, "node_proof_id")) {
		return false
	}
	peers, err := enrolledRuntimePeers(entry)
	return err == nil && slices.Contains(peers, peer)
}

func enrolledRuntimePeers(entry *nodeChainPlanNode) ([]string, error) {
	var graph map[string]any
	if entry == nil || entry.node == nil || entry.node.validateNodeDesktopCapture() != nil || json.Unmarshal([]byte(entry.node.config), &graph) != nil {
		return nil, nodeChainServerPlanError
	}
	seen := map[string]bool{}
	rows, _ := graph["endpoints"].([]any)
	for _, value := range rows {
		endpoint, ok := value.(map[string]any)
		if !ok || endpoint["type"] != "wireguard" && endpoint["type"] != AmneziaType && endpoint["type"] != PQType {
			continue
		}
		addresses, _ := endpoint["address"].([]any)
		for _, raw := range addresses {
			text, ok := raw.(string)
			prefix, err := netip.ParsePrefix(text)
			if !ok || err != nil || !prefix.Addr().IsPrivate() {
				return nil, nodeChainServerPlanError
			}
			seen[prefix.Addr().String()] = true
		}
	}
	if len(seen) != 0 {
		peers := make([]string, 0, len(seen))
		for peer := range seen {
			peers = append(peers, peer)
		}
		sort.Strings(peers)
		return peers, nil
	}
	// A proxy terminates on a server-owned origin. Bind its logical identity
	// to the issued ordinary WG companion's exact IPv4 host route.
	identity, profile, err := entry.node.boundCompanion(entry.identity)
	if err != nil {
		return nil, err
	}
	assets, err := nodeProfileAssets(identity)
	if err != nil {
		return nil, err
	}
	defer clearNodeChainIdentityAssets(assets)
	raw, err := NativeBaseSourceForEndpoint("wg", assets, predecessorText(profile, "endpoint"))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	wg, err := parseWireGuardProfile(string(raw), predecessorText(profile, "node_proof_id"))
	if err != nil {
		return nil, err
	}
	addresses, _ := wg.Endpoint["address"].([]string)
	for _, value := range addresses {
		prefix, err := netip.ParsePrefix(value)
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() {
			return []string{prefix.Addr().String()}, nil
		}
	}
	return nil, nodeChainServerPlanError
}

// RebindEnrolledEntry keeps all independently provisioned suffix sources.
// It recompiles the original family with the admitted entry's public identity.
func (p *NodeChainServerPolicy) RebindEnrolledEntry(c EnrolledNodeChainCapture, peer string) (*NodeChainServerPolicy, error) {
	if p == nil || p.validateCapture() != nil {
		return nil, nodeChainServerPlanError
	}
	_, entry, err := enrolledEntrySelection(c)
	if err != nil || predecessorText(entry.profile, "node_proof_id") != p.descriptor.EntryNodeID || !enrolledEntryPeer(entry, peer) {
		return nil, nodeChainServerPlanError
	}
	if p.registered != nil {
		s := p.registered.record
		member, peers, home, err := registeredPlanEntry(entry)
		if err != nil {
			return nil, err
		}
		homes, err := registeredEntryHomeAddresses(entry.profile)
		if err != nil {
			return nil, err
		}
		selected, err := registeredSelectedHome(p.registered.imports[len(p.registered.imports)-1], homes)
		if err != nil {
			return nil, err
		}
		if selected != "" {
			home = selected
		}
		ipv6, blocked, err := externalDevicePolicy(entry.profile)
		if err != nil {
			return nil, err
		}
		s.EntryID, s.EntryMode = member.ProfileID, member.Mode
		s.Graph.Entry, s.Graph.EntryPeerAddresses = member, slices.Clone(peers)
		s.EntryHomeDNS, s.EntryBlockIPv6, s.EntryBlockedCIDRs = home, ipv6 == "off", append([]string{}, blocked...)
		raw, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		return NewNodeChainRegisteredServerPolicy(string(raw))
	}
	if p.descriptor.Schema == 8 {
		// The complete Local capture is needed because its imported final
		// also commits to the original entry and selected resolver tree.
		local, err := NewNodeChain(c.LocalSource)
		if err != nil || !local.HasExternalFinal() || len(local.nodes) == 0 || local.nodes[0].enrolledSourceSHA() != entry.node.enrolledSourceSHA() {
			return nil, nodeChainServerPlanError
		}
		var original NodeChainSource
		if exactJSON([]byte(c.LocalSource), &original, NodeChainInputLimit) != nil || len(original.IdentitySources) == 0 || original.IdentitySources[0] != c.IdentitySource || original.Nodes[0] != c.Entry {
			return nil, nodeChainServerPlanError
		}
		var source nodeChainExternalFinalServerSource
		if json.Unmarshal([]byte(p.sourceJSON), &source) != nil {
			return nil, nodeChainServerPlanError
		}
		if len(original.Nodes) != len(source.Nodes)+1 {
			return nil, nodeChainServerPlanError
		}
		for i, input := range source.Nodes[:len(source.Nodes)-1] {
			if original.Nodes[i+1] != input {
				return nil, nodeChainServerPlanError
			}
		}
		last := local.importedNodes.members[len(local.proofs)-1]
		transport, err := externalFinalStreamCommitment(last)
		if err != nil || transport != source.ExternalFinal.FinalTransportSHA256 {
			return nil, nodeChainServerPlanError
		}
		entrySHA, err := externalFinalOriginalEntry(local)
		if err != nil {
			return nil, err
		}
		finalInput, err := NodeChainExternalFinalFromEntry(c.Entry, source.Nodes[len(source.Nodes)-1])
		if err != nil {
			return nil, err
		}
		expectedFinal, err := parseNodeChainExternalFinal(finalInput)
		if err != nil {
			return nil, err
		}
		finalSHA, err := externalFinalOriginalCapture(last)
		if err != nil {
			return nil, err
		}
		expectedSHA, err := externalFinalOriginalCapture(expectedFinal)
		if err != nil || expectedSHA != finalSHA {
			return nil, nodeChainServerPlanError
		}
		profiles := []map[string]any{entry.profile}
		for _, member := range local.importedNodes.members[1:] {
			profiles = append(profiles, member.selection.Profile)
		}
		wholeIPv6, _, err := externalDevicePolicy(profiles...)
		if err != nil {
			return nil, err
		}
		dns, selectedDNS, err := externalSelectedDNS(last.selection, wholeIPv6, true)
		if err != nil {
			return nil, err
		}
		source.DNSPolicy, err = json.Marshal(dns)
		if err != nil {
			return nil, err
		}
		source.ExternalFinal.DNSOwner = "external-final"
		if selectedDNS.mode == "home" {
			source.ExternalFinal.DNSOwner = "entry-home"
		}
		key, err := entry.node.PacketClientPublicKey()
		if err != nil {
			return nil, err
		}
		peers, err := externalFinalPacketPeerAddresses(entry.node)
		if err != nil {
			return nil, err
		}
		ipv6, blocked, err := externalDevicePolicy(entry.profile)
		if err != nil {
			return nil, err
		}
		source.EntryID, source.EntryMode = predecessorText(entry.profile, "id"), entry.mode
		source.EntryBlockIPv6, source.EntryBlockedCIDRs = ipv6 == "off", append([]string{}, blocked...)
		source.ExternalFinal.EntrySourceSHA256, source.ExternalFinal.LocalFinalSourceSHA256 = entrySHA, finalSHA
		source.ExternalFinal.EntryClientPublicKey, source.ExternalFinal.EntryPeerAddresses = key, peers
		source.ExternalFinal.EntryStartLayer = local.proofs[0].StartLayer
		raw, err := json.Marshal(source)
		if err != nil {
			return nil, err
		}
		return NewNodeChainExternalFinalServerPolicy(string(raw))
	}
	if p.registered == nil && !NodeChainPrefixMode(entry.mode) {
		return nil, nodeChainServerPlanError
	}
	var source NodeChainServerSource
	if json.Unmarshal([]byte(p.sourceJSON), &source) != nil {
		return nil, nodeChainServerPlanError
	}
	source.EntryID, source.EntryMode = predecessorText(entry.profile, "id"), entry.mode
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	switch source.Schema {
	case 3:
		return NewNodeChainSOCKSServerPolicy(string(raw))
	case 4:
		return NewNodeChainCONNECTServerPolicy(string(raw))
	case 5:
		return NewNodeChainOpenVPNServerPolicy(string(raw))
	case 6:
		return NewNodeChainMultipleImportedServerPolicy(string(raw))
	default:
		return NewNodeChainServerPolicy(string(raw))
	}
}

func (p *NodeChainServerPrefixPolicy) RebindEnrolledEntry(c EnrolledNodeChainCapture, peer string) (*NodeChainServerPrefixPolicy, error) {
	if p == nil || p.validate() != nil {
		return nil, nodeChainServerPlanError
	}
	_, entry, err := enrolledEntrySelection(c)
	if err != nil || !enrolledEntryPeer(entry, peer) || predecessorText(entry.profile, "node_proof_id") != p.descriptor.EntryNodeID {
		return nil, nodeChainServerPlanError
	}
	source := p.record
	var member multihoprelay.NodeChainPrefixMember
	var peers []string
	if p.registered != nil {
		member, peers, _, err = registeredPlanEntry(entry)
	} else {
		member, peers, err = nodeChainPrefixPlanEntry(entry, source.Schema == 7)
	}
	if err != nil {
		return nil, err
	}
	if p.registered == nil && !NodeChainPrefixMode(entry.mode) {
		peers = []string{peer}
	}
	source.LocalPrefix = slices.Clone(source.LocalPrefix)
	source.LocalPrefix[0], source.EntryPeerAddresses = member, slices.Clone(peers)
	if p.registered != nil {
		ipv6, blocked, err := externalDevicePolicy(entry.profile)
		if err != nil {
			return nil, err
		}
		_, _, home, err := registeredPlanEntry(entry)
		if err != nil {
			return nil, err
		}
		homes, err := registeredEntryHomeAddresses(entry.profile)
		if err != nil {
			return nil, err
		}
		source.EntryHomeDNS, source.EntryHomeDNSAddresses = home, homes
		source.EntryBlockIPv6, source.EntryBlockedCIDRs = ipv6 == "off", append([]string{}, blocked...)
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	return NewNodeChainServerPrefixPolicy(string(raw))
}

func (c *NodeChainServerPrefixCatalog) RebindEnrolledEntry(capture EnrolledNodeChainCapture, peer string) (*NodeChainServerPrefixCatalog, error) {
	if !c.valid() {
		return nil, nodeChainServerPlanError
	}
	selection, entry, err := enrolledEntrySelection(capture)
	if err != nil || !enrolledEntryPeer(entry, peer) || predecessorText(entry.profile, "node_proof_id") != c.EntryNodeID() {
		return nil, nodeChainServerPlanError
	}
	source := c.record
	source.Entry, err = json.Marshal(selection)
	if err != nil {
		return nil, err
	}
	if c.record.Schema == 2 && !NodeChainPrefixMode(entry.mode) {
		source.EnrolledEntryPeers = []string{peer}
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	return NewNodeChainServerPrefixCatalog(string(raw))
}

func (c *NodeChainServerPrefixCatalog) bindEnrolledPeers(entry *nodeChainPlanNode) error {
	if len(c.record.EnrolledEntryPeers) == 0 {
		return nil
	}
	if len(c.record.EnrolledEntryPeers) != 1 || !enrolledEntryPeer(entry, c.record.EnrolledEntryPeers[0]) || NodeChainPrefixMode(entry.mode) {
		return nodeChainServerPlanError
	}
	c.peers = slices.Clone(c.record.EnrolledEntryPeers)
	return nil
}

func (c *NodeChainServerPrefixCatalog) bindEnrolledPolicy(p *NodeChainServerPrefixPolicy) (*NodeChainServerPrefixPolicy, error) {
	if len(c.record.EnrolledEntryPeers) == 0 {
		return p, nil
	}
	source := p.record
	source.EntryPeerAddresses = slices.Clone(c.record.EnrolledEntryPeers)
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	return NewNodeChainServerPrefixPolicy(string(raw))
}

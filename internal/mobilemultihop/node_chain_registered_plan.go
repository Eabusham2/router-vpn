package mobilemultihop

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"

	"router-vpn/internal/multihoprelay"
)

// The private plan retains the two original constructors. Their public graph
// commitments cannot stand in for either independently provisioned source.
type registeredPlanPair struct {
	pair       multihoprelay.NodeChainPrefixGraphCandidatePair
	nodes      [2]*NodeProfile
	imports    [2]*registeredImportedCapture
	inputs     [2]string
	identities [2]string
}

func registeredPlanEntry(entry *nodeChainPlanNode) (multihoprelay.NodeChainPrefixMember, []string, string, error) {
	var empty multihoprelay.NodeChainPrefixMember
	if entry == nil || entry.node == nil {
		return empty, nil, "", nodeChainServerPlanError
	}
	member, err := registeredPairedMember(entry.node, entry.identity, 0)
	if err != nil {
		return empty, nil, "", err
	}
	api, err := privateAPI(predecessorText(entry.profile, "router_api"))
	if err != nil {
		return empty, nil, "", err
	}
	ip, err := netip.ParseAddr(api.Hostname())
	if err != nil || !ip.IsPrivate() || ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" {
		return empty, nil, "", nodeChainServerPlanError
	}
	peers := []string{ip.String()}
	if NodeChainPrefixMode(entry.mode) {
		peers, err = externalFinalPacketPeerAddresses(entry.node)
	}
	if enrolledEntryProfile(entry.profile) {
		peers, err = enrolledRuntimePeers(entry)
	}
	home := ""
	addresses, homeErr := registeredEntryHomeAddresses(entry.profile)
	if homeErr != nil {
		return empty, nil, "", homeErr
	}
	if len(addresses) > 0 {
		home = addresses[0]
	}
	return member, peers, home, err
}

func captureRegisteredPlanPair(row map[string]any, position int) (*registeredPlanPair, error) {
	p := &registeredPlanPair{}
	if nodeChainPlanKeys(row, []string{"paired", "server_peer"}, nil) {
		selection, a := row["paired"].(map[string]any)
		peer, b := row["server_peer"].(map[string]any)
		if !a || !b || !nodeChainPlanKeys(peer, []string{"bundle", "profile_id"}, nil) {
			return nil, nodeChainServerPlanError
		}
		local, err := nodeChainPlanCapture(selection)
		if err != nil {
			return nil, err
		}
		bundle, profile, err := nodeChainPlanSelectedBundle(peer["bundle"], peer["profile_id"])
		if err != nil {
			return nil, err
		}
		for _, key := range []string{"node_proof_id", "endpoint", "router_api"} {
			if !reflect.DeepEqual(local.profile[key], profile[key]) {
				return nil, nodeChainServerPlanError
			}
		}
		server, err := nodeChainPlanNodeFromBundle(bundle, local.profile, local.mode, local.bootstrap)
		if err != nil {
			return nil, err
		}
		for i, selected := range []*nodeChainPlanNode{local, server} {
			p.nodes[i], p.identities[i] = selected.node, selected.identity
			p.inputs[i], err = selected.node.LaunchInput()
			if err != nil {
				return nil, err
			}
		}
	} else {
		var captures [2]map[string]any
		var pairing *NodeChainOpenVPNServerPairing
		if nodeChainPlanKeys(row, []string{"openvpn"}, nil) {
			value, ok := row["openvpn"].(map[string]any)
			if !ok || !nodeChainPlanKeys(value, []string{"local", "server", "pairing"}, nil) {
				return nil, nodeChainServerPlanError
			}
			// This existing constructor verifies both provider profiles and the
			// signed role pairing before the generic graph can retain them.
			_, _, pair, err := nodeChainOpenVPNPlanMember(value)
			if err != nil {
				return nil, err
			}
			pairing = pair
			captures[0], _ = value["local"].(map[string]any)
			captures[1], _ = value["server"].(map[string]any)
		} else if nodeChainPlanKeys(row, []string{"imported"}, []string{"server_peer"}) {
			captures[0], _ = row["imported"].(map[string]any)
			captures[1] = captures[0]
			if other, present := row["server_peer"]; present {
				captures[1], _ = other.(map[string]any)
			}
		} else {
			return nil, nodeChainServerPlanError
		}
		for i, capture := range captures {
			if !nodeChainPlanKeys(capture, []string{"config", "capture"}, nil) {
				return nil, nodeChainServerPlanError
			}
			config, a := capture["config"].(string)
			source, b := capture["capture"].(string)
			if !a || !b {
				return nil, nodeChainServerPlanError
			}
			var pair *NodeChainOpenVPNServerPairing
			if i == 1 {
				pair = pairing
			}
			input, err := registeredExternalMemberInput(config, source, pair)
			if err != nil {
				return nil, err
			}
			p.inputs[i] = input
			p.imports[i], err = parseRegisteredImport(input)
			if err != nil {
				return nil, err
			}
		}
	}
	for i, destination := range []*multihoprelay.NodeChainPrefixMember{&p.pair.Local, &p.pair.Server} {
		var err error
		if p.nodes[i] != nil {
			*destination, err = registeredPairedMember(p.nodes[i], p.identities[i], position)
		} else {
			*destination, err = p.imports[i].member(position)
		}
		if err != nil {
			return nil, err
		}
	}
	if p.pair.Validate() != nil {
		return nil, nodeChainServerPlanError
	}
	return p, nil
}

func registeredSelectionCandidate(m multihoprelay.NodeChainPrefixMember) multihoprelay.NodeChainPrefixSelectionCandidate {
	return multihoprelay.NodeChainPrefixSelectionCandidate{ProfileID: m.ProfileID, NodeID: m.NodeID, Mode: m.Mode, StartLayer: m.StartLayer,
		SourceSHA256: m.SourceSHA256, TransportSHA256: m.TransportSHA256, ClientPublicKey: m.ClientPublicKey, ServerPublicKey: m.ServerPublicKey,
		CompanionSHA256: m.CompanionSHA256, CompanionClientPublicKey: m.CompanionClientPublicKey, CompanionServerPublicKey: m.CompanionServerPublicKey,
		ExpectedPublicIP: m.ExpectedPublicIP, OpenVPNPairSHA256: m.OpenVPNPairSHA256, PQClientIdentity: m.PQClientIdentity}
}

func registeredServerRecord(entry *nodeChainPlanNode, pairs []*registeredPlanPair) (nodeChainRegisteredServerSource, error) {
	m, peers, home, err := registeredPlanEntry(entry)
	if err != nil {
		return nodeChainRegisteredServerSource{}, err
	}
	if len(pairs) > 0 {
		addresses, e := registeredEntryHomeAddresses(entry.profile)
		if e != nil {
			return nodeChainRegisteredServerSource{}, e
		}
		selected, e := registeredSelectedHome(pairs[len(pairs)-1].imports[1], addresses)
		err = e
		if err != nil {
			return nodeChainRegisteredServerSource{}, err
		}
		if selected != "" {
			home = selected
		}
	}
	ipv6, blocked, err := externalDevicePolicy(entry.profile)
	if err != nil {
		return nodeChainRegisteredServerSource{}, err
	}
	s := nodeChainRegisteredServerSource{Schema: 9, EntryID: m.ProfileID, EntryNodeID: m.NodeID, EntryMode: m.Mode,
		Graph: multihoprelay.NodeChainRegisteredGraph{Entry: m, EntryPeerAddresses: slices.Clone(peers), Pairs: make([]multihoprelay.NodeChainPrefixGraphCandidatePair, len(pairs))},
		Nodes: make([]string, len(pairs)), IdentitySources: make([]string, len(pairs)), EntryHomeDNS: home, EntryBlockIPv6: ipv6 == "off", EntryBlockedCIDRs: append([]string{}, blocked...)}
	for i, p := range pairs {
		if p == nil || p.pair.Local.Position != i+1 || p.pair.Validate() != nil {
			return nodeChainRegisteredServerSource{}, nodeChainServerPlanError
		}
		s.Graph.Pairs[i], s.Nodes[i], s.IdentitySources[i] = p.pair, p.inputs[1], p.identities[1]
	}
	return s, nil
}

func NewNodeChainRegisteredServerPlan(input string) (*NodeChainServerPolicy, error) {
	var plan map[string]any
	if exactJSON([]byte(input), &plan, NodeChainInputLimit) != nil || !nodeChainPlanKeys(plan, []string{"schema", "entry_node_id", "entry", "members"}, nil) || plan["schema"] != float64(9) {
		return nil, nodeChainServerPlanError
	}
	entryRaw, ok := plan["entry"].(map[string]any)
	rows, rowsOK := plan["members"].([]any)
	if !ok || !rowsOK || len(rows) < 1 || len(rows) > multihoprelay.NodeChainExtendedMaximumMembers {
		return nil, nodeChainServerPlanError
	}
	entry, err := nodeChainPlanCapture(entryRaw)
	if err != nil || plan["entry_node_id"] != predecessorText(entry.profile, "node_proof_id") {
		return nil, nodeChainServerPlanError
	}
	localInput, err := entry.node.LaunchInput()
	if err != nil {
		return nil, err
	}
	local := NodeChainSource{Schema: 1, Execution: "local", Nodes: []string{localInput}, IdentitySources: []string{entry.identity}}
	pairs := make([]*registeredPlanPair, len(rows))
	for i, row := range rows {
		value, ok := row.(map[string]any)
		if !ok {
			return nil, nodeChainServerPlanError
		}
		pairs[i], err = captureRegisteredPlanPair(value, i+1)
		if err != nil {
			return nil, err
		}
		p := pairs[i]
		local.Nodes, local.IdentitySources = append(local.Nodes, p.inputs[0]), append(local.IdentitySources, p.identities[0])
		if p.imports[0] != nil {
			local.Schema = 9
		}
	}
	// Compile both original paths before publishing the independent worker.
	if _, err := registeredLocalChain(local, true); err != nil {
		return nil, err
	}
	source, err := registeredServerRecord(entry, pairs)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(source)
	if err != nil {
		return nil, err
	}
	return NewNodeChainRegisteredServerPolicy(string(raw))
}

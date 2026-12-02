package mobilemultihop

import (
	"encoding/json"
	"errors"
	"slices"
)

func compileNodeChain(nodes []*NodeProfile) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	bad := errors.New("ordered chain lost a complete captured node closure")
	fail := func(err error) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
		return "", nil, NodeChainDNSCapture{}, nil, err
	}
	if len(nodes) < 2 || len(nodes) > NodeChainMaximumNodes && !extendedPairedLocalNodes(nodes) {
		return fail(bad)
	}
	closures := make([]*externalPredecessor, len(nodes))
	for i, node := range nodes {
		if node == nil || node.validateNodeDesktopCapture() != nil {
			return fail(bad)
		}
		closure, err := nodeMultihopPredecessor(node)
		if err != nil || closure == nil {
			return fail(bad)
		}
		if services, _ := closure.graph["services"].([]any); len(services) != 0 {
			return fail(errors.New("ordered chain cover services require their per-position native owner integration"))
		}
		if i < len(nodes)-1 && (!NodeChainPrefixMode(node.mode) || closure.final["type"] != nodeChainPrefixType(node.mode)) ||
			i == len(nodes)-1 && !nodeChainFinalClosure(node, closure) {
			return fail(bad)
		}
		closures[i] = closure
	}
	members := make([]nodeChainGraphMember, len(nodes))
	for i, node := range nodes {
		members[i] = nodeChainGraphMember{profile: node.profile, source: node.source, mode: node.mode}
	}
	expected, err := nodes[0].PhysicalEgress()
	if err != nil {
		return fail(err)
	}
	return compileNodeChainClosures(members, closures, expected)
}

type nodeChainGraphMember struct {
	profile      map[string]any
	source, mode string
	imported     bool
	externalHome bool // Final DNS is the authenticated first Router’s selected AdGuard.
}

func compileNodeChainClosures(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainClosuresWithCONNECT(nodes, closures, expected, nil)
}

func compileNodeChainClosuresWithCONNECT(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect *nodeChainCONNECTProofScope) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	var scope nodeChainCapturedTransportScope
	if connect != nil {
		scope = connect
	}
	return compileNodeChainClosuresWithTransport(nodes, closures, expected, scope)
}

func compileNodeChainClosuresWithTransport(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainClosuresWithServerScope(nodes, closures, expected, connect, nil)
}

func compileNodeChainClosuresWithServerScope(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope, server *nodeChainMultipleImportedServerScope) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainGraph(nodes, closures, expected, connect, server, nil)
}

func compileNodeChainGraph(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope, server *nodeChainMultipleImportedServerScope, closed *NodeChainCandidatePlan) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainGraphWithHome(nodes, closures, expected, connect, server, closed, nil)
}

func compileNodeChainGraphWithHome(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope, server *nodeChainMultipleImportedServerScope, closed *NodeChainCandidatePlan, home *NodeChainServerHomeDNS) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainGraphWithAppend(nodes, closures, expected, connect, server, closed, home, nil)
}

func compileNodeChainGraphWithAppend(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope, server *nodeChainMultipleImportedServerScope, closed *NodeChainCandidatePlan, home *NodeChainServerHomeDNS, appendScope *nodeChainAppendGraphScope) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileNodeChainGraphWithOwnedScopes(nodes, closures, expected, connect, server, closed, home, appendScope, nil)
}

func compileNodeChainGraphWithOwnedScopes(nodes []nodeChainGraphMember, closures []*externalPredecessor, expected []PhysicalEgress, connect nodeChainCapturedTransportScope, server *nodeChainMultipleImportedServerScope, closed *NodeChainCandidatePlan, home *NodeChainServerHomeDNS, appendScope *nodeChainAppendGraphScope, completeScope nodeChainCompleteLocalScope) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	bad := errors.New("ordered chain lost a complete captured node closure")
	fail := func(err error) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
		return "", nil, NodeChainDNSCapture{}, nil, err
	}
	registered, _ := completeScope.(*registeredGraphScope)
	// A literal imported intermediate has no application resolver. A closed
	// test may keep the original entry resolver attached to its own outbound.
	// Only the separately owned closed-ingress constructor can request this.
	resolverPosition := len(nodes) - 1
	if completeScope != nil {
		if connect != nil || server != nil || closed != nil || home != nil && registered == nil || appendScope != nil || completeScope.validate(nodes, closures, expected) != nil {
			return fail(bad)
		}
		// A complete source keeps its actual final application resolver.
	}
	if appendScope != nil {
		if connect != nil || server != nil || closed != nil || home != nil && registered == nil || appendScope.validate(nodes, closures, expected) != nil {
			return fail(bad)
		}
		// The literal stream stop owns no application resolver. Its separate
		// append scope retains the first real prefix resolver with ingress closed.
		resolverPosition = 0
	}
	if closed != nil {
		if closed.validate() != nil || closed.measurement == "" || len(nodes) != closed.prefix.Position+1 || connect != nil || server != nil {
			return fail(bad)
		}
		resolverPosition = 0
	}
	if connect != nil {
		if err := connect.validate(nodes, closures); err != nil {
			return fail(err)
		}
	}
	if err := applyNodeChainMemberMTUWithOwnedScopes(nodes, closures, server, appendScope, completeScope); err != nil {
		return fail(err)
	}
	last := closures[len(closures)-1]
	tun := predecessorCopy(last.tun)
	tun["tag"] = "routervpn-chain-tun"
	dns := predecessorCopy(closures[resolverPosition].graph["dns"].(map[string]any))
	route := predecessorCopy(last.graph["route"].(map[string]any))
	delete(route, "default_domain_resolver")
	route["final"] = SelectorTag
	graph := map[string]any{"log": last.graph["log"], "inbounds": []any{tun},
		"outbounds": []any{}, "endpoints": []any{}, "route": route, "dns": dns}
	if home != nil {
		if connect != nil || server != nil || closed != nil || len(nodes) < 2 && registered == nil || !nodes[len(nodes)-1].imported {
			return fail(bad)
		}
		graph["outbounds"] = []any{home.outbound()}
	}
	proofs := make([]NodeChainProof, 0, len(nodes))
	servers := []any{}
	for position, closure := range closures {
		node := nodes[position]
		names, dnsNames := map[string]string{}, map[string]string{}
		for tag := range closure.nodes {
			names[tag] = nodeChainNamespace(position, node.source, "node", tag)
		}
		for tag := range closure.resolvers {
			dnsNames[tag] = nodeChainNamespace(position, node.source, "dns", tag)
		}
		finalTag := names[closure.finalTag]
		var roots []map[string]any
		if registered != nil {
			for _, r := range registered.roots[position] {
				root := closure.nodes[r.Tag]
				if root == nil || root["type"] != r.Type || root["detour"] != nil {
					return fail(bad)
				}
				roots = append(roots, root)
			}
		} else {
			outer := closure.final
			for depth := 0; outer["detour"] != nil; depth++ {
				owner := predecessorText(outer, "detour")
				if depth > 1 || owner != NativeStartLayerTag || closure.nodes[owner] == nil {
					return fail(bad)
				}
				outer = closure.nodes[owner]
			}
			roots = []map[string]any{outer}
		}
		for _, family := range []string{"endpoints", "outbounds"} {
			rows, _ := closure.graph[family].([]any)
			for _, raw := range rows {
				value := raw.(map[string]any)
				value["tag"] = names[predecessorText(value, "tag")]
				for _, field := range []string{"detour", "tcp", "udp"} {
					if original, exists := value[field]; exists {
						tag, ok := original.(string)
						if !ok || names[tag] == "" {
							return fail(bad)
						}
						value[field] = names[tag]
					}
				}
				if err := predecessorRelabelResolver(value, dnsNames); err != nil {
					return fail(err)
				}
			}
			graph[family] = append(graph[family].([]any), rows...)
		}
		if position != 0 {
			// The captured layer, when present, remains between this node's
			// inner protocol and the entire preceding selected-node prefix.
			for j, root := range roots {
				lower := proofs[position-1].Tag
				root["detour"] = lower
				if registered != nil && registered.enrolled[position] != nil && registered.enrolled[position].enrolledPeer != nil {
					prior := closures[position-1].graph["dns"].(map[string]any)
					resolver := nodeChainNamespace(position-1, nodes[position-1].source, "dns", predecessorText(prior, "final"))
					if !resolverOwnedBy(servers, resolver, lower) {
						return fail(bad)
					}
					profiles := make([]map[string]any, len(nodes))
					for k, m := range nodes {
						profiles[k] = m.profile
					}
					excluded := enrolledExcluded(profiles, registered.roots)
					if err := bindEnrolledPeer(registered.enrolled[position], root, registered.roots[position][j], resolver, lower, excluded, dns["strategy"] == "ipv4_only"); err != nil {
						return fail(err)
					}
				}
			}
		}
		if registered != nil {
			rows, _ := closure.graph["services"].([]any)
			for _, raw := range rows {
				service, _ := raw.(map[string]any)
				service["tag"] = nodeChainNamespace(position, node.source, "service", predecessorText(service, "tag"))
				for _, field := range []string{"proof_tag", "packet_tag"} {
					tag := names[predecessorText(service, field)]
					if tag == "" {
						return fail(bad)
					}
					service[field] = tag
				}
				services, _ := graph["services"].([]any)
				graph["services"] = append(services, service)
			}
		}
		originalDNS := closure.graph["dns"].(map[string]any)
		for _, raw := range originalDNS["servers"].([]any) {
			server := raw.(map[string]any)
			server["tag"] = dnsNames[predecessorText(server, "tag")]
			if home != nil && position == len(nodes)-1 && server["detour"] == externalEntryTag {
				server["detour"] = NodeChainServerEntryHomeTag
			} else if node.externalHome && server["detour"] == externalEntryTag && (position == len(nodes)-1 || registered != nil) && len(proofs) > 0 {
				server["detour"] = proofs[0].Tag
			} else if original, exists := server["detour"]; exists {
				tag, ok := original.(string)
				if !ok || names[tag] == "" {
					return fail(bad)
				}
				server["detour"] = names[tag]
			} else if position != 0 && server["type"] != ParallelDNSType {
				server["detour"] = proofs[position-1].Tag
			}
			if err := predecessorRelabelResolver(server, dnsNames); err != nil {
				return fail(err)
			}
			servers = append(servers, server)
		}
		if position == resolverPosition {
			dns["final"] = dnsNames[predecessorText(originalDNS, "final")]
			if dns["final"] == "" {
				return fail(bad)
			}
		}
		layer := predecessorText(node.profile, "start_layer")
		if layer == "" {
			layer = "off"
		}
		proof := NodeChainProof{Position: position, ProfileID: predecessorText(node.profile, "id"), NodeID: predecessorText(node.profile, "node_proof_id"), Mode: node.mode, StartLayer: layer, SourceSHA256: node.source, Tag: finalTag}
		if node.imported {
			proof.NodeKind, proof.Kind = "external", "public-path"
		}
		proofs = append(proofs, proof)
	}
	dns["servers"] = servers
	if err := applyNodeChainRestrictions(graph, nodes, closures); err != nil {
		return fail(err)
	}
	finalTag := proofs[len(proofs)-1].Tag
	graph["outbounds"] = append(graph["outbounds"].([]any), map[string]any{
		"type": "selector", "tag": SelectorTag, "outbounds": []any{finalTag},
		"default": finalTag, "interrupt_exist_connections": true})
	encoded, err := json.Marshal(graph)
	if err != nil || len(encoded) > 4<<20 {
		return fail(bad)
	}
	// Generic physical traversal sees the sealed single choice directly; it
	// does not gain the legacy two-candidate selector's Local/Server authority.
	projection := predecessorCopy(graph)
	projection["route"].(map[string]any)["final"] = finalTag
	projected, _ := json.Marshal(projection)
	var connectPhysical nodeChainCapturedTransportProof
	if connect != nil {
		connectPhysical, err = connect.captureTransport(string(projected), proofs)
		if err != nil {
			return fail(err)
		}
	}
	var physical []PhysicalEgress
	var projections [][]PhysicalEgress
	aggregate := server != nil && server.firstPacket > 0
	// These exact complete/append owners were validated against their original
	// members, closures and first physical root above. A later packet or HY2
	// carrier uses the UDP half of an SS root; the root's proof still uses TCP.
	_, aggregateProxy := completeScope.(*nodeChainPairedProxyEntryGraphScope)
	aggregateProxy = aggregateProxy || appendScope != nil && appendScope.owner.record.Schema == 3 && len(proofs) > 1
	traversal, err := parseCapturedEgressGraph(string(projected), connectPhysical)
	if err != nil {
		return fail(err)
	}
	traversal.serverHome = home
	for _, proof := range proofs {
		physical, err = traversal.orderedPhysical(proof, registered != nil, nil)
		if err != nil || registered == nil && !aggregate && !aggregateProxy && !nodeChainSamePhysical(physical, expected) {
			return fail(errors.New("ordered chain introduced physical egress outside its original first node"))
		}
		if registered != nil || aggregate || aggregateProxy {
			projections = append(projections, append([]PhysicalEgress(nil), physical...))
		}
	}
	if registered != nil {
		physical, err = registeredPhysicalUnion(projections, expected)
		if err != nil {
			return fail(err)
		}
	}
	if aggregate {
		physical, err = server.completePhysicalEgress(projections, expected)
		if err != nil {
			return fail(err)
		}
	}
	if aggregateProxy {
		physical, err = nodeChainPairedProxyPhysical(projections, expected, len(proofs))
		if err != nil {
			return fail(err)
		}
	}
	selected := predecessorText(dns, "final")
	resolverDetour := proofs[resolverPosition].Tag
	if home != nil {
		resolverDetour = NodeChainServerEntryHomeTag
	} else if nodes[resolverPosition].externalHome {
		resolverDetour = proofs[0].Tag
	}
	var resolver map[string]any
	for _, raw := range servers {
		row := raw.(map[string]any)
		if row["tag"] == selected {
			if resolver != nil || selectedDNSPrimary(servers, row, resolverDetour) == nil {
				return fail(bad)
			}
			resolver = row
		}
	}
	if resolver == nil {
		return fail(bad)
	}
	resolverBytes, _ := json.Marshal(resolver)
	capture := NodeChainDNSCapture{TUNTag: predecessorText(tun, "tag"), ResolverTag: selected,
		ResolverSHA256: externalDigest(resolverBytes), FinalTag: finalTag}
	return string(encoded), proofs, capture, physical, nil
}

func registeredPhysicalUnion(projections [][]PhysicalEgress, expected []PhysicalEgress) ([]PhysicalEgress, error) {
	var physical []PhysicalEgress
	for _, projection := range projections {
		for _, root := range projection {
			if !slices.Contains(expected, root) {
				return nil, nodeChainError
			}
			if !slices.Contains(physical, root) {
				physical = append(physical, root)
			}
		}
	}
	if !nodeChainSamePhysical(physical, expected) {
		return nil, nodeChainError
	}
	return physical, nil
}

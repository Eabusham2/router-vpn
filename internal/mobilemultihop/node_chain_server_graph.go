package mobilemultihop

import (
	"encoding/json"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"

	"router-vpn/internal/multihoprelay"
)

// The client entry is a public commitment. Only independently captured suffix
// sources are executable inside this private server registration.
type nodeChainRegisteredServerSource struct {
	Schema            int                                    `json:"schema"`
	EntryID           string                                 `json:"entry_id"`
	EntryNodeID       string                                 `json:"entry_node_id"`
	EntryMode         string                                 `json:"entry_mode"`
	Graph             multihoprelay.NodeChainRegisteredGraph `json:"graph"`
	Nodes             []string                               `json:"nodes"`
	IdentitySources   []string                               `json:"identity_sources"`
	EntryHomeDNS      string                                 `json:"entry_home_dns"`
	EntryBlockIPv6    bool                                   `json:"entry_block_ipv6"`
	EntryBlockedCIDRs []string                               `json:"entry_blocked_cidrs"`
}

type registeredServerGraph struct {
	owner    *NodeChainServerPolicy
	nodes    []*NodeProfile
	imports  []*registeredImportedCapture
	physical []PhysicalEgress
	carrier  *NodeChainServerGraphCarrier
	record   nodeChainRegisteredServerSource
}

type registeredWorkerPath struct {
	config   string
	proofs   []NodeChainProof
	physical []PhysicalEgress
	dns      NodeChainDNSCapture
	home     *NodeChainServerHomeDNS
}

func compileRegisteredWorkerPath(nodes []*NodeProfile, imports []*registeredImportedCapture, sourceSHA, entryHomeDNS string) (*registeredWorkerPath, error) {
	if len(nodes) == 0 || len(nodes) != len(imports) || !proofID.MatchString(sourceSHA) {
		return nil, nodeChainServerError
	}
	w := &registeredWorkerPath{}
	last := imports[len(imports)-1]
	if last != nil {
		mode := predecessorText(last.selected.Profile, "dns_mode")
		if mode == "" || mode == "home" {
			ip, err := netip.ParseAddr(entryHomeDNS)
			if err != nil || ip.Is4In6() || ip.Zone() != "" || ip.String() != entryHomeDNS || !ip.IsPrivate() || ip.IsLoopback() {
				return nil, nodeChainServerError
			}
			selection := last.selected
			selection.Profile = predecessorCopy(selection.Profile)
			selection.Profile["dns_mode"], selection.Profile["dns_host"] = "custom", entryHomeDNS
			if predecessorText(selection.Profile, "dns_protocol") == "" {
				selection.Profile["dns_protocol"] = "udp"
			}
			ipv6, _, err := externalDevicePolicy(selection.Profile)
			if err != nil {
				return nil, err
			}
			// Home uses the independently captured entry, including when the
			// imported final carries only TCP.
			_, meta, err := externalSelectedDNS(selection, ipv6, true)
			if err != nil {
				return nil, err
			}
			network := "tcp"
			if meta.protocol == "udp" || meta.protocol == "h3" {
				network = "udp"
			}
			w.home = &NodeChainServerHomeDNS{sourceSHA, network, net.JoinHostPort(entryHomeDNS, strconv.Itoa(meta.port))}
		}
	}
	var err error
	w.config, w.proofs, w.dns, w.physical, err = compileRegisteredPath(nodes, imports, entryHomeDNS, w.home)
	if err != nil {
		return nil, err
	}
	var graph map[string]any
	if exactJSON([]byte(w.config), &graph, 4<<20) != nil {
		return nil, nodeChainServerError
	}
	graph["inbounds"] = []any{}
	route := graph["route"].(map[string]any)
	route["rules"], route["final"] = []any{}, w.dns.FinalTag
	rows := graph["outbounds"].([]any)
	kept := make([]any, 0, len(rows))
	for _, row := range rows {
		if row.(map[string]any)["tag"] != SelectorTag {
			kept = append(kept, row)
		}
	}
	graph["outbounds"] = kept
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return nil, nodeChainServerError
	}
	w.config = string(raw)
	return w, nil
}

func NewNodeChainRegisteredServerPolicy(input string) (*NodeChainServerPolicy, error) {
	var source nodeChainRegisteredServerSource
	if exactJSON([]byte(input), &source, NodeChainInputLimit) != nil || source.Schema != 9 || len(source.Nodes) < 1 || len(source.Nodes) > multihoprelay.NodeChainExtendedMaximumMembers ||
		len(source.IdentitySources) != len(source.Nodes) || len(source.Graph.Pairs) != len(source.Nodes) || source.EntryBlockedCIDRs == nil || len(source.EntryBlockedCIDRs) > 32 {
		return nil, nodeChainServerError
	}
	raw, err := json.Marshal(source)
	if err != nil || len(raw) > NodeChainInputLimit {
		return nil, nodeChainServerError
	}
	digest, _ := json.Marshal([]string{"routervpn-server-node-chain-source-v9", string(raw)})
	p := &NodeChainServerPolicy{sourceJSON: string(raw), sourceSHA: externalDigest(digest), nodes: make([]*NodeProfile, len(source.Nodes))}
	g := &registeredServerGraph{owner: p, nodes: p.nodes, imports: make([]*registeredImportedCapture, len(source.Nodes)), record: source}
	p.registered = g
	p.descriptor = multihoprelay.NodeChainDescriptor{Schema: 9, EntryID: source.EntryID, EntryNodeID: source.EntryNodeID, EntryMode: source.EntryMode, SourceSHA256: p.sourceSHA, Graph: &source.Graph}
	restriction := map[string]any{"home_lan_access": len(source.EntryBlockedCIDRs) == 0}
	if source.EntryBlockIPv6 {
		restriction["ipv6_mode"] = "off"
	}
	if len(source.EntryBlockedCIDRs) != 0 {
		ranges := make([]any, len(source.EntryBlockedCIDRs))
		for i, value := range source.EntryBlockedCIDRs {
			ranges[i] = value
		}
		restriction["home_lan_cidrs"] = ranges
	}
	_, ranges, err := externalDevicePolicy(restriction)
	if err != nil || !slices.Equal(ranges, source.EntryBlockedCIDRs) {
		return nil, nodeChainServerError
	}
	profiles := []map[string]any{restriction}
	for i, input := range source.Nodes {
		var member multihoprelay.NodeChainPrefixMember
		if source.IdentitySources[i] == "" {
			m, err := parseRegisteredImport(input)
			if err != nil {
				return nil, err
			}
			member, err = m.member(i + 1)
			if err != nil {
				return nil, err
			}
			g.imports[i] = m
			profiles = append(profiles, m.selected.Profile)
		} else {
			n, err := parseEnrolledNodeInput(input)
			if err != nil {
				return nil, err
			}
			member, err = registeredPairedMember(n, source.IdentitySources[i], i+1)
			if err != nil {
				return nil, err
			}
			p.nodes[i] = n
			profiles = append(profiles, n.profile)
		}
		if member != source.Graph.Pairs[i].Server {
			return nil, nodeChainServerError
		}
		p.descriptor.Members = append(p.descriptor.Members, multihoprelay.GraphRegisteredMember(member))
	}
	ipv6, blocked, err := externalDevicePolicy(profiles...)
	if err != nil {
		return nil, err
	}
	p.blockIPv6, p.blockedCIDRs = ipv6 == "off", blocked
	w, err := compileRegisteredWorkerPath(p.nodes, g.imports, p.sourceSHA, source.EntryHomeDNS)
	if err != nil {
		return nil, err
	}
	p.config, p.configSHA, g.physical = w.config, externalDigest([]byte(w.config)), slices.Clone(w.physical)
	var graph map[string]any
	if exactJSON([]byte(w.config), &graph, 4<<20) != nil {
		return nil, nodeChainServerError
	}
	router, err := json.Marshal(graph["dns"])
	if err != nil {
		return nil, err
	}
	policy, err := registeredDNSPolicy(p.nodes[len(p.nodes)-1], g.imports[len(g.imports)-1], source.EntryHomeDNS)
	if err != nil {
		return nil, err
	}
	dns, err := json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	if exactJSON(dns, &policy, 4<<20) != nil {
		return nil, nodeChainServerError
	}
	p.descriptor.DNSPolicySHA256 = externalDigest(dns)
	p.dns = NodeChainServerDNSCapture{EntryHome: w.home, PolicySHA256: p.descriptor.DNSPolicySHA256, PolicyJSON: string(dns), RouterJSON: string(router),
		ResolverTag: w.dns.ResolverTag, ResolverSHA256: w.dns.ResolverSHA256, FinalTag: w.dns.FinalTag}
	for _, raw := range policy["servers"].([]any) {
		row := raw.(map[string]any)
		host := predecessorText(row, "server")
		if host == "" {
			continue
		}
		port, ok := row["server_port"].(float64)
		if !ok || !externalPort(port) {
			return nil, nodeChainServerError
		}
		network := "tcp"
		if row["type"] == "udp" || row["type"] == "h3" {
			network = "udp"
		}
		p.dns.Destinations = append(p.dns.Destinations, NodeChainServerDestination{Network: network, Address: net.JoinHostPort(host, strconv.Itoa(int(port)))})
	}
	p.proofTargets, err = registeredServerProofs(p.nodes, g.imports, w.proofs)
	if err != nil {
		return nil, err
	}
	for _, target := range p.proofTargets {
		p.proofs = append(p.proofs, target.Proof)
	}
	p.seal = p.captureSeal()
	if p.validateCapture() != nil {
		return nil, nodeChainServerError
	}
	return p, nil
}

func registeredServerProofs(nodes []*NodeProfile, imports []*registeredImportedCapture, proofs []NodeChainProof) ([]NodeChainServerProof, error) {
	if len(nodes) != len(imports) || len(nodes) != len(proofs) {
		return nil, nodeChainServerError
	}
	targets := make([]NodeChainServerProof, 0, len(proofs))
	for i, proof := range proofs {
		proof.Position = i + 1
		target := NodeChainServerProof{Proof: proof, Network: "tcp"}
		if m := imports[i]; m != nil {
			target.Address, target.ExpectedPublicIP = externalPublicWitnessHost(m.selected.ExpectedPublicIP)+":443", m.selected.ExpectedPublicIP
		} else if n := nodes[i]; n != nil {
			target.API, target.Token = predecessorText(n.profile, "router_api"), predecessorText(n.profile, "api_token")
			api, err := privateAPI(target.API)
			if err != nil {
				return nil, err
			}
			target.Address = api.Host
		} else {
			return nil, nodeChainServerError
		}
		targets = append(targets, target)
	}
	return targets, nil
}

func (g *registeredServerGraph) current(p *NodeChainServerPolicy) bool {
	if g == nil || g.owner != p || p.registered != g || p.descriptor.Schema != 9 || p.descriptor.Graph == nil ||
		p.externalFinal != nil || p.multiple != nil || p.socks != nil || p.connect != nil || p.openvpn != nil ||
		!slices.Equal(g.nodes, p.nodes) || len(g.imports) != len(p.nodes) || len(p.proofs) != len(p.nodes) || len(p.proofTargets) != len(p.nodes) ||
		p.seal == "" || p.captureSeal() != p.seal || p.descriptor.Validate() != nil {
		return false
	}
	if g.carrier != nil && (g.carrier.projected != p || !g.carrier.sealed() || p.configSHA != g.carrier.configSHA) {
		return false
	}
	for i, proof := range p.proofs {
		member := p.descriptor.Graph.Pairs[i].Server
		if proof.Position != i+1 || proof.ProfileID != member.ProfileID || proof.NodeID != member.NodeID || proof.Mode != member.Mode ||
			proof.SourceSHA256 != member.SourceSHA256 || proof.StartLayer != member.StartLayer || p.proofTargets[i].Proof != proof {
			return false
		}
		if m := g.imports[i]; m != nil {
			if p.nodes[i] != nil || m.validate() != nil || m.sourceSHA != proof.SourceSHA256 || proof.NodeKind != "external" || proof.Kind != "public-path" {
				return false
			}
		} else if p.nodes[i] == nil || p.nodes[i].validateNodeDesktopCapture() != nil || p.nodes[i].enrolledSourceSHA() != proof.SourceSHA256 {
			return false
		}
	}
	raw, err := json.Marshal(g.record)
	return err == nil && string(raw) == p.sourceJSON && reflect.DeepEqual(g.record.Graph, *p.descriptor.Graph)
}

package mobilemultihop

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"router-vpn/internal/multihoprelay"
)

// Every dispatchable root belongs to the private single-member constructor.
// This includes composite lanes, Start Layers, and packet cover services.
type registeredGraphScope struct {
	closures []*externalPredecessor
	roots    [][]ExternalDesktopPhysicalRoot
	enrolled []*NodeProfile
	physical []PhysicalEgress
}

func (s *registeredGraphScope) validate(m []nodeChainGraphMember, c []*externalPredecessor, p []PhysicalEgress) error {
	if s == nil || !slices.Equal(s.closures, c) || len(m) != len(s.roots) || !nodeChainSamePhysical(s.physical, p) {
		return nodeChainError
	}
	return nil
}
func (s *registeredGraphScope) admitsProxy(i int, c *externalPredecessor, mode string) bool {
	return s != nil && i >= 0 && i < len(s.closures) && s.closures[i] == c && (mode == "hysteria2" || mode == "shadowsocks")
}

func compileRegisteredClosures(nodes []*NodeProfile, imports []*registeredImportedCapture, entryHomeDNS string) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileRegisteredPathOwned(nodes, imports, entryHomeDNS, nil, false, true)
}
func compileRegisteredPath(nodes []*NodeProfile, imports []*registeredImportedCapture, entryHomeDNS string, home *NodeChainServerHomeDNS) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	return compileRegisteredPathOwned(nodes, imports, entryHomeDNS, home, true, false)
}

func compileRegisteredPathOwned(nodes []*NodeProfile, imports []*registeredImportedCapture, entryHomeDNS string, home *NodeChainServerHomeDNS, server, draft bool) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
	fail := func(e error) (string, []NodeChainProof, NodeChainDNSCapture, []PhysicalEgress, error) {
		return "", nil, NodeChainDNSCapture{}, nil, e
	}
	if len(nodes) == 0 || len(nodes) > NodeChainExtendedLocalMaximumNodes || len(imports) != len(nodes) {
		return fail(nodeChainError)
	}
	closures := make([]*externalPredecessor, len(nodes))
	members := make([]nodeChainGraphMember, len(nodes))
	scope := &registeredGraphScope{enrolled: nodes, closures: closures, roots: make([][]ExternalDesktopPhysicalRoot, len(nodes))}
	for i, n := range nodes {
		var e error
		m := imports[i]
		if (n == nil) == (m == nil) {
			return fail(nodeChainError)
		}
		if n != nil {
			if n.validateNodeDesktopCapture() != nil {
				return fail(nodeChainError)
			}
			if n.enrolledAddress != "" && i != 0 {
				return fail(nodeChainError)
			}
			if i == 0 && n.enrolledPeer != nil && n.enrolledAddress == "" && !server {
				return fail(errors.New("enrolled peer needs its original captured lower resolver"))
			}
			closures[i], e = nodeMultihopPredecessor(n)
			if e != nil {
				return fail(e)
			}
			meta, e := n.DesktopCapture()
			if e != nil {
				return fail(e)
			}
			scope.roots[i] = meta.PhysicalRoots
			members[i] = nodeChainGraphMember{profile: n.profile, source: n.enrolledSourceSHA(), mode: n.mode}
		} else {
			closures[i], e = m.closure()
			if e != nil {
				return fail(e)
			}
			meta, e := m.policy.DesktopCapture()
			if e != nil {
				return fail(e)
			}
			scope.roots[i] = meta.PhysicalRoots
			members[i] = nodeChainGraphMember{profile: m.selected.Profile, source: m.sourceSHA, mode: m.mode, imported: true}
			// A measured draft tail becomes an intermediate on the next
			// extension. Keep the same resolver and original entry detour.
			if draft || i == len(nodes)-1 {
				selection := m.selected
				mode := predecessorText(selection.Profile, "dns_mode")
				if mode == "" || mode == "home" {
					if home != nil {
						ip, e := netip.ParseAddr(entryHomeDNS)
						saved := predecessorText(selection.Profile, "dns_host")
						if e != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsPrivate() || ip.String() != entryHomeDNS || saved != "" && saved != entryHomeDNS {
							return fail(nodeChainError)
						}
						selection.Profile = predecessorCopy(selection.Profile)
						selection.Profile["dns_mode"], selection.Profile["dns_host"] = "custom", entryHomeDNS
						if predecessorText(selection.Profile, "dns_protocol") == "" {
							selection.Profile["dns_protocol"] = "udp"
						}
					} else {
						if nodes[0] == nil || entryHomeDNS != "" {
							return fail(errors.New("Home DNS requires its original paired first hop; choose an explicit resolver for an imported-first path"))
						}
						selection.Entry = nodes[0].profile
						selection.EntryTag = externalEntryTag
					}
					members[i].externalHome = true
				}
				ipv6, _, e := externalDevicePolicy(selection.Profile)
				if e != nil {
					return fail(e)
				}
				dns, meta, e := externalSelectedDNS(selection, ipv6, externalUDP(m.mode) || members[i].externalHome)
				if e == nil && home != nil {
					netw := "tcp"
					if meta.protocol == "udp" || meta.protocol == "h3" {
						netw = "udp"
					}
					if home.Address != net.JoinHostPort(entryHomeDNS, strconv.Itoa(meta.port)) || !proofID.MatchString(home.SourceSHA256) || home.Network != netw {
						return fail(nodeChainError)
					}
					for _, row := range dns["servers"].([]any) {
						v := row.(map[string]any)
						if v["detour"] == ExternalFinalTag {
							v["detour"] = externalEntryTag
						}
					}
				}
				if e != nil {
					return fail(e)
				}
				c := closures[i]
				c.graph["dns"] = dns
				c.resolvers = map[string]map[string]any{}
				for _, raw := range dns["servers"].([]any) {
					v := raw.(map[string]any)
					c.resolvers[predecessorText(v, "tag")] = v
				}
			}
		}
		if len(scope.roots[i]) == 0 {
			return fail(nodePhysicalEgressError)
		}
		if i == 0 {
			for _, root := range scope.roots[i] {
				for _, dst := range root.Destinations {
					if !slices.Contains(scope.physical, dst) {
						scope.physical = append(scope.physical, dst)
					}
				}
			}
			if len(scope.physical) == 0 {
				return fail(nodePhysicalEgressError)
			}
			sortPhysicalEgress(scope.physical)
		}
	}
	if home != nil {
		address, err := netip.ParseAddrPort(home.Address)
		if err != nil || !address.Addr().IsPrivate() || address.Addr().Is4In6() || address.Addr().Zone() != "" || address.Port() == 0 ||
			address.String() != home.Address || home.Network != "tcp" && home.Network != "udp" || !proofID.MatchString(home.SourceSHA256) {
			return fail(nodeChainError)
		}
		// This separate private DNS owner is part of the Server worker's
		// physical inventory, never an additional first-node transport root.
		target := PhysicalEgress{Host: address.Addr().String(), Port: int(address.Port()), Network: home.Network}
		if !slices.Contains(scope.physical, target) {
			scope.physical = append(scope.physical, target)
			sortPhysicalEgress(scope.physical)
		}
	}
	return compileNodeChainGraphWithOwnedScopes(members, closures, scope.physical, nil, nil, nil, home, nil, scope)
}

type registeredLocalGraph struct {
	owner   *NodeChain
	nodes   []*NodeProfile
	imports []*registeredImportedCapture
	sources []string
}

func (r *registeredLocalGraph) current(c *NodeChain) bool {
	if r == nil || r.owner != c || !slices.Equal(r.nodes, c.nodes) || len(r.nodes) != len(r.imports) || len(r.sources) != len(c.proofs) {
		return false
	}
	for i, p := range c.proofs {
		n, m := r.nodes[i], r.imports[i]
		if (n == nil) == (m == nil) || p.Position != i || r.sources[i] != p.SourceSHA256 {
			return false
		}
		if n != nil {
			if n.validateNodeDesktopCapture() != nil || n.enrolledSourceSHA() != p.SourceSHA256 || n.mode != p.Mode || p.NodeID != predecessorText(n.profile, "node_proof_id") || p.ProfileID != predecessorText(n.profile, "id") {
				return false
			}
		} else if m.validate() != nil || m.sourceSHA != p.SourceSHA256 || m.mode != p.Mode || m.selected.ExitID != p.ProfileID || p.NodeID != "" || p.Kind != "public-path" || p.NodeKind != "external" {
			return false
		}
	}
	return true
}
func newRegisteredLocalChain(source NodeChainSource) (*NodeChain, error) {
	return registeredLocalChain(source, false)
}
func registeredLocalChain(source NodeChainSource, operatorPreview bool) (*NodeChain, error) {
	if source.Execution != "local" || (source.Schema != 1 && source.Schema != 9) || len(source.Nodes) < 2 || len(source.Nodes) > NodeChainExtendedLocalMaximumNodes || len(source.Nodes) != len(source.IdentitySources) {
		return nil, nodeChainError
	}
	raw, e := json.Marshal(source)
	if e != nil || len(raw) > NodeChainInputLimit {
		return nil, nodeChainError
	}
	c := &NodeChain{sourceJSON: string(raw), nodes: make([]*NodeProfile, len(source.Nodes))}
	owner := &registeredLocalGraph{owner: c, imports: make([]*registeredImportedCapture, len(source.Nodes)), sources: make([]string, len(source.Nodes))}
	c.registered = owner
	hash, _ := json.Marshal([]string{"routervpn-node-chain-source-v1", c.sourceJSON})
	c.sourceSHA = externalDigest(hash)
	seen := map[string]int{}
	hasImport := false
	for i, input := range source.Nodes {
		var descriptor multihoprelay.NodeChainPrefixMember
		if identity := source.IdentitySources[i]; identity != "" {
			n, e := parseEnrolledNodeInput(input)
			if e != nil {
				return nil, e
			}
			descriptor, e = registeredPairedMember(n, identity, i)
			if e != nil {
				return nil, e
			}
			c.nodes[i] = n
		} else {
			if source.Schema != 9 {
				return nil, nodeChainError
			}
			m, e := parseRegisteredImport(input)
			if e != nil {
				return nil, e
			}
			// Capture the original transport identity without requiring a
			// Server certificate pairing for an ordinary Local import.
			descriptor, e = m.localMember(i)
			if e != nil {
				return nil, e
			}
			owner.imports[i] = m
			hasImport = true
		}
		owner.sources[i] = descriptor.SourceSHA256
		for _, id := range []string{descriptor.ProfileID, descriptor.NodeID, descriptor.SourceSHA256, descriptor.TransportSHA256, descriptor.CompanionSHA256, descriptor.ClientPublicKey, descriptor.ServerPublicKey, descriptor.CompanionClientPublicKey, descriptor.CompanionServerPublicKey, descriptor.PQClientIdentity} {
			if id == "" {
				continue
			}
			if pos, ok := seen[id]; ok && pos != i {
				return nil, nodeChainError
			}
			seen[id] = i
		}
	}
	if source.Schema == 9 && !hasImport {
		return nil, nodeChainError
	}
	owner.nodes = slices.Clone(c.nodes)
	c.config, c.proofs, c.dns, c.physical, e = compileRegisteredPathOwned(c.nodes, owner.imports, "", nil, operatorPreview, false)
	if e != nil {
		return nil, e
	}
	c.dns.SourceSHA256, c.dns.ConfigSHA256 = c.sourceSHA, externalDigest([]byte(c.config))
	c.originalConfigSHA = c.dns.ConfigSHA256
	if e = c.refreshMetadata(); e != nil {
		return nil, e
	}
	c.seal = c.captureSeal()
	if e = c.freezeLaunchInput(); e != nil {
		return nil, e
	}
	return c, nil
}
func (c *NodeChain) RegisteredGraphNodeCount() int {
	if c == nil || c.registered == nil || !c.registered.current(c) {
		return 0
	}
	return len(c.nodes)
}
func (c *NodeChain) OriginalPairedGraphNodeCount() int {
	if c == nil || c.registered == nil || c.HasRegisteredImports() {
		return 0
	}
	return c.RegisteredGraphNodeCount()
}
func (c *NodeChain) HasRegisteredImports() bool {
	if c != nil && c.registered != nil {
		for _, m := range c.registered.imports {
			if m != nil {
				return true
			}
		}
	}
	return false
}
func (c *NodeChain) HasRegisteredPublicFinal() bool {
	return c != nil && c.registered != nil && len(c.nodes) > 0 && c.registered.imports[len(c.nodes)-1] != nil
}

func registeredRootCoverage(rows [][]PhysicalEgress, expected []PhysicalEgress) bool {
	var actual []PhysicalEgress
	for _, row := range rows {
		for _, r := range row {
			if !slices.Contains(expected, r) {
				return false
			}
			if !slices.Contains(actual, r) {
				actual = append(actual, r)
			}
		}
	}
	return nodeChainSamePhysical(actual, expected)
}

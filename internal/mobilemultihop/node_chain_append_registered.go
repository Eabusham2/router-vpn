package mobilemultihop

import (
	"encoding/json"
	"reflect"
	"slices"

	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/multihoprelay"
)

type registeredAppendMembers struct {
	imports     []*registeredImportedCapture
	original    []*registeredImportedCapture
	descriptors []multihoprelay.NodeChainPrefixMember
}

// IdentitySources belongs to the actual original paired catalog. Imports have no paired companion.
func (s *NodeChainCandidateAppendSource) RequiresCandidateGraphIdentity() bool {
	return s != nil && s.graph != nil && s.record.NextKind == ""
}
func (s *NodeChainCandidateAppendSource) captureRegisteredMembers() error {
	n := len(s.record.Nodes)
	s.graph = &registeredAppendMembers{imports: make([]*registeredImportedCapture, n), descriptors: make([]multihoprelay.NodeChainPrefixMember, n)}
	s.nodes = make([]*NodeProfile, n)
	s.imports = make([]*nodeChainImportedMember, n)
	for i, raw := range s.record.Nodes {
		identity := s.record.IdentitySources[i]
		var e error
		if identity != "" {
			s.nodes[i], e = parseEnrolledNodeInput(raw)
			if e != nil {
				return e
			}
			s.graph.descriptors[i], e = registeredPairedMember(s.nodes[i], identity, i)
		} else {
			if i == 0 || s.record.Schema != 4 {
				return nodeChainCandidateAppendError
			}
			s.graph.imports[i], e = parseRegisteredImport(raw)
			if e != nil {
				return e
			}
			s.graph.descriptors[i], e = s.graph.imports[i].member(i)
		}
		if e != nil {
			return e
		}
	}
	s.originalNodes = slices.Clone(s.nodes)
	s.graph.original = slices.Clone(s.graph.imports)
	_, e := s.graph.identities()
	return e
}
func (m *registeredAppendMembers) identities() (map[string]bool, error) {
	used := map[string]bool{}
	for _, d := range m.descriptors {
		if !claimGraphIdentities(used, d) {
			return nil, nodeChainCandidateAppendError
		}
	}
	return used, nil
}
func claimGraphIdentities(used map[string]bool, d multihoprelay.NodeChainPrefixMember) bool {
	keys := []string{d.NodeID, d.ProfileID, d.SourceSHA256, d.ClientPublicKey, d.ServerPublicKey, d.CompanionClientPublicKey, d.CompanionServerPublicKey, d.PQClientIdentity}
	for _, k := range keys {
		if k != "" && used[k] {
			return false
		}
	}
	for _, k := range keys {
		if k != "" {
			used[k] = true
		}
	}
	return true
}
func (s *NodeChainCandidateAppendSource) registeredMembersCurrent() error {
	if s.self != s || s.graph == nil || s.device != s.originalDevice || !s.deviceCapture.matches(s.device) || !slices.Equal(s.nodes, s.originalNodes) || !slices.Equal(s.graph.imports, s.graph.original) || len(s.graph.descriptors) != len(s.nodes) {
		return nodeChainCandidateAppendError
	}
	for i, n := range s.nodes {
		m := s.graph.imports[i]
		if (m == nil) == (n == nil) {
			return nodeChainCandidateAppendError
		}
		d := s.graph.descriptors[i]
		if n != nil {
			if n.validateNodeDesktopCapture() != nil || n.enrolledSourceSHA() != d.SourceSHA256 {
				return nodeChainCandidateAppendError
			}
		} else if m.validate() != nil || m.sourceSHA != d.SourceSHA256 {
			return nodeChainCandidateAppendError
		}
	}
	return nil
}
func (s *NodeChainCandidateAppendSource) memberSeal(i int) string {
	if s.graph != nil {
		return s.graph.descriptors[i].SourceSHA256
	}
	if m := s.imports[i]; m != nil {
		return m.seal
	}
	return s.nodes[i].desktopSeal
}

type NodeChainCandidateNativeGraph struct {
	seal         string
	Config       string
	FinalTag     string
	PrefixTag    string
	AllowAddress string
	ExtraAddress string
	SourceSHA256 string
}
type registeredCandidate struct {
	member     multihoprelay.NodeChainPrefixMember
	graph      NodeChainCandidateNativeGraph
	proof      candidateResponseSource
	expectedIP string
}

func (s *NodeChainCandidateAppendSource) registeredCandidate(input, identity string) (registeredCandidate, multihoprelay.NodeChainPrefixMember, error) {
	var c registeredCandidate
	var d multihoprelay.NodeChainPrefixMember
	var n *NodeProfile
	var m *registeredImportedCapture
	var e error
	i := len(s.nodes)
	if s.record.NextKind == "external" {
		if identity != "" {
			return c, d, nodeChainCandidateAppendError
		}
		m, e = parseRegisteredImport(input)
		if e != nil {
			return c, d, e
		}
		d, e = m.member(i)
		if e != nil {
			return c, d, e
		}
		c.expectedIP = m.selected.ExpectedPublicIP
		c.graph.AllowAddress = "1.1.1.1:443"
	} else {
		n, e = parseEnrolledNodeInput(input)
		if e != nil {
			return c, d, e
		}
		if identity != "" {
			d, e = registeredPairedMember(n, identity, i)
			if e != nil {
				return c, d, e
			}
		} else {
			// A per-row preview can be called before its companion is chosen. The full inventory below always revalidates the exact companion.
			d = multihoprelay.NodeChainPrefixMember{Position: i, ProfileID: predecessorText(n.profile, "id"), NodeID: predecessorText(n.profile, "node_proof_id"), Mode: n.mode, SourceSHA256: n.enrolledSourceSHA()}
		}
		api, e := privateAPI(predecessorText(n.profile, "router_api"))
		if e != nil {
			return c, d, e
		}
		c.graph.AllowAddress = api.Host
		c.proof.NodeID = d.NodeID
		c.proof.API = predecessorText(n.profile, "router_api")
		c.proof.Token = predecessorText(n.profile, "api_token")
	}
	if d.Mode != s.record.NextMode {
		return c, d, nodeChainCandidateAppendError
	}
	nodes := append(slices.Clone(s.nodes), n)
	imports := append(slices.Clone(s.graph.imports), m)
	cfg, proofs, _, physical, e := compileRegisteredClosures(nodes, imports, "")
	if e != nil || !nodeChainSamePhysical(physical, s.physical) || !slices.Equal(proofs[:i], s.proofs) {
		return c, d, nodeChainCandidateAppendError
	}
	current, e := candidatePrefixClosure(s.config, s.proofs)
	if e != nil {
		return c, d, e
	}
	next, e := candidatePrefixClosure(cfg, proofs[:i])
	if e != nil || !reflect.DeepEqual(current, next) {
		return c, d, nodeChainCandidateAppendError
	}
	var g map[string]any
	if exactJSON([]byte(cfg), &g, 4<<20) != nil {
		return c, d, nodeChainCandidateAppendError
	}
	// Only the new original is instantiated. The prefix rows and its original resolver stay in the existing Box.
	selected, e := candidateGraphRows(g, i, d.SourceSHA256)
	if e != nil {
		return c, d, e
	}
	raw, e := json.Marshal(selected)
	if e != nil {
		return c, d, e
	}
	c.graph.Config, c.graph.FinalTag, c.graph.PrefixTag, c.graph.SourceSHA256 = string(raw), proofs[i].Tag, s.proofs[i-1].Tag, d.SourceSHA256
	c.graph.seal = c.graph.digest()
	c.proof.Target = hopmeasure.CandidateTarget{ID: d.ProfileID, SourceSHA256: d.SourceSHA256, Address: c.graph.AllowAddress}
	return c, d, nil
}
func graphOwnsTag(position int, source, kind, tag string) bool {
	prefix := nodeChainNamespace(position, source, kind, "")
	return len(tag) >= len(prefix) && tag[:len(prefix)-12] == prefix[:len(prefix)-12]
}
func (s *NodeChainCandidateAppendSource) newRegisteredPlan(inventory string, r NodeChainCandidateInventory) (*NodeChainCandidatePlan, error) {
	if len(r.Inputs) == 0 || (s.record.NextKind == "" && len(r.IdentitySources) != len(r.Inputs)) || (s.record.NextKind == "external" && r.IdentitySources != nil) {
		return nil, nodeChainCandidateAppendError
	}
	used, e := s.graph.identities()
	if e != nil {
		return nil, e
	}
	p := &NodeChainCandidatePlan{appendSource: s, metadataPages: &nodeChainCandidateMetadataCache{}, inventory: inventory, revision: r.Revision, prefix: s.proofs[len(s.proofs)-1], measurement: s.CandidateMeasurement(), responseMode: r.ResponseMode}
	for i, input := range r.Inputs {
		identity := ""
		if s.record.NextKind == "" {
			identity = r.IdentitySources[i]
			if identity == "" {
				return nil, nodeChainCandidateAppendError
			}
		}
		c, d, e := s.registeredCandidate(input, identity)
		if e != nil || !claimGraphIdentities(used, d) {
			return nil, nodeChainCandidateAppendError
		}
		c.member = d
		p.responses = append(p.responses, c.proof)
		p.graphCandidates = append(p.graphCandidates, c)
		p.targets = append(p.targets, c.proof.Target)
	}
	raw, e := json.Marshal([]any{nodeChainCandidateAppendPurpose, s.seal, s.sourceSHA, s.configSHA, p.prefix, inventory})
	if e != nil {
		return nil, e
	}
	p.capture = externalDigest(raw)
	p.seal = p.digest()
	return p, p.validate()
}

func (g NodeChainCandidateNativeGraph) digest() string {
	raw, e := json.Marshal([]string{"routervpn-registered-candidate-graph-v1", g.Config, g.FinalTag, g.PrefixTag, g.AllowAddress, g.ExtraAddress, g.SourceSHA256})
	if e != nil {
		return ""
	}
	return externalDigest(raw)
}
func (g NodeChainCandidateNativeGraph) Valid() bool { return g.seal != "" && g.seal == g.digest() }

// candidateGraphRows takes only the new original's executable closure. Its application resolver is outside a candidate measurement.
func candidateGraphRows(graph map[string]any, position int, source string) (map[string]any, error) {
	selected := map[string]any{}
	needed := map[string]bool{}
	reference := func(v map[string]any) error {
		if q := v["domain_resolver"]; q != nil {
			query, e := predecessorResolverSelection(q)
			if e != nil {
				return e
			}
			needed[predecessorText(query, "server")] = true
		}
		return nil
	}
	for _, family := range []string{"outbounds", "endpoints", "services"} {
		rows, _ := graph[family].([]any)
		kind := "node"
		if family == "services" {
			kind = "service"
		}
		keep := []any{}
		for _, raw := range rows {
			v, ok := raw.(map[string]any)
			if !ok {
				return nil, nodeChainError
			}
			if graphOwnsTag(position, source, kind, predecessorText(v, "tag")) {
				keep = append(keep, v)
				if e := reference(v); e != nil {
					return nil, e
				}
			}
		}
		selected[family] = keep
	}
	dns, _ := graph["dns"].(map[string]any)
	rows, _ := dns["servers"].([]any)
	added := map[string]bool{}
	keep := []any{}
	for len(added) < len(rows) {
		previous := len(added)
		for _, raw := range rows {
			v, ok := raw.(map[string]any)
			if !ok {
				return nil, nodeChainError
			}
			tag := predecessorText(v, "tag")
			if added[tag] || !needed[tag] || !graphOwnsTag(position, source, "dns", tag) {
				continue
			}
			added[tag] = true
			keep = append(keep, v)
			if err := reference(v); err != nil {
				return nil, err
			}
			if v["type"] == ParallelDNSType {
				members, e := parallelDNSMembers(v)
				if e != nil {
					return nil, e
				}
				for _, m := range members {
					needed[m] = true
				}
			}
		}
		if previous == len(added) {
			break
		}
	}
	selected["dns"] = map[string]any{"servers": keep}
	return selected, nil
}

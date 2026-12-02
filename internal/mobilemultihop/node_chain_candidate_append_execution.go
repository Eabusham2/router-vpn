package mobilemultihop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/multihoprelay"
)

const nodeChainAppendExecutionKind = "routervpn-node-chain-append-execution-source"

var errNodeChainAppendExecution = errors.New("append execution requires its original supported paired prefix, independent registered suffix and current native owner")

type nodeChainAppendExecutionSource struct {
	Kind        string `json:"kind"`
	Schema      int    `json:"schema"`
	Execution   string `json:"execution"`
	LocalSource string `json:"local_source"`
	Inventory   string `json:"inventory"`
}

// This purpose retains a real Local append preparation; it is not a shortened
// complete NodeChain. Authenticated runtime discovery, never a UI descriptor,
// binds the independent remote source and its proposed listener separately.
type NodeChainCandidateAppendExecutionPolicy struct {
	self                                  *NodeChainCandidateAppendExecutionPolicy
	originalInputSeal                     *nodeChainCandidateAppendExecutionSeal
	record                                nodeChainAppendExecutionSource
	original, capturedOriginal            *NodeChainCandidatePreparation
	localMembers                          []multihoprelay.NodeChainPrefixMember
	candidates                            []multihoprelay.NodeChainPrefixCandidate
	inputs                                []string
	packetCandidates                      []nodeChainAppendExecutionPacketIdentity
	hysteriaCandidates                    []nodeChainAppendExecutionHysteriaIdentity
	source, sourceSHA, inventorySHA, seal string
	metadata                              string
	projection                            *DesktopNodeCandidatePreparationPolicy
	originalPolicy                        *NodeChainCandidateAppendExecutionPolicy
}

func nodeChainAppendExecutionDigest(domain string, value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", errNodeChainAppendExecution
	}
	defer clear(raw)
	hash := sha256.New()
	_, _ = hash.Write([]byte(domain + "\x00"))
	_, _ = hash.Write(raw)
	return hex.EncodeToString(hash.Sum(nil)), nil
}
func NewNodeChainCandidateAppendExecutionPolicy(input string) (*NodeChainCandidateAppendExecutionPolicy, error) {
	var record nodeChainAppendExecutionSource
	if exactJSON([]byte(input), &record, NodeChainInputLimit) != nil || record.Kind != nodeChainAppendExecutionKind || record.Schema != 1 ||
		record.Execution != "server" && record.Execution != "auto" {
		return nil, errNodeChainAppendExecution
	}
	original, err := NewNodeChainCandidateAppendPreparation(record.LocalSource, record.Inventory)
	if err != nil || original == nil || original.validateAppend() != nil || original.prefixNode(0) == nil {
		return nil, errors.Join(err, errNodeChainAppendExecution)
	}
	p := &NodeChainCandidateAppendExecutionPolicy{record: record, original: original, capturedOriginal: original}
	p.self = p
	if original.appendSource.graph != nil {
		var inventory NodeChainCandidateInventory
		if exactJSON([]byte(record.Inventory), &inventory, NodeChainInputLimit) != nil || len(inventory.Inputs) != len(original.candidates.graphCandidates) || len(inventory.Inputs) > multihoprelay.NodeChainPrefixMaximumCandidates {
			return nil, errNodeChainAppendExecution
		}
		p.inputs = append([]string(nil), inventory.Inputs...)
		p.localMembers = append([]multihoprelay.NodeChainPrefixMember(nil), original.appendSource.graph.descriptors...)
		for _, c := range original.candidates.graphCandidates {
			m := c.member
			p.candidates = append(p.candidates, multihoprelay.NodeChainPrefixCandidate{ProfileID: m.ProfileID, NodeID: m.NodeID, Mode: m.Mode, StartLayer: m.StartLayer, SourceSHA256: m.SourceSHA256})
		}
	} else if err := p.captureLegacyMembers(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > NodeChainInputLimit {
		return nil, errNodeChainAppendExecution
	}
	p.source = string(raw)
	p.sourceSHA, err = nodeChainAppendExecutionDigest("routervpn-append-execution-source-v1", record)
	if err != nil {
		return nil, err
	}
	p.inventorySHA, err = nodeChainAppendExecutionDigest("routervpn-append-prefix-inventory-v1", record.Inventory)
	if err != nil {
		return nil, err
	}
	p.seal = p.digest()
	if p.seal == "" {
		return nil, errNodeChainAppendExecution
	}
	p.metadata = p.buildMetadata()
	if p.metadata == "" {
		return nil, errNodeChainAppendExecution
	}
	p.seal = p.digest()
	p.rememberAppendExecutionSeal()
	return p, p.validate()
}
func (p *NodeChainCandidateAppendExecutionPolicy) captureLegacyMembers() error {
	record, original := p.record, p.original
	source := original.appendSource
	schema, remoteSchema, schemaErr := nodeChainPrefixExecutionSchemas(source.nodes, source.record.NextMode)
	packetNext := nodeChainAppendExecutionPacketMode(source.record.NextMode)
	hysteriaNext := source.record.NextMode == "hysteria2"
	nativeNext := packetNext || hysteriaNext
	if schemaErr != nil || source.record.Schema != schema || source.record.Execution != "local" || source.record.NextKind != "" || source.record.NextMode != "shadowsocks" && !nativeNext ||
		source.source != record.LocalSource || len(source.nodes) < 1 || len(source.nodes) > multihoprelay.NodeChainPrefixMaximumMembers ||
		len(original.candidates.responses) < 1 || len(original.candidates.responses) > multihoprelay.NodeChainPrefixMaximumCandidates ||
		original.candidates.measurement != hopmeasure.CandidatePrivateResponseMeasurement || original.candidates.preparedNativeResponse != nativeNext {
		return errNodeChainAppendExecution
	}
	var inventory NodeChainCandidateInventory
	if exactJSON([]byte(record.Inventory), &inventory, NodeChainInputLimit) != nil || inventory.Schema != 1 || inventory.ResponseMode != source.record.NextMode || len(inventory.Inputs) != len(original.candidates.responses) ||
		hysteriaNext && len(inventory.IdentitySources) != len(inventory.Inputs) || !hysteriaNext && inventory.IdentitySources != nil {
		return errNodeChainAppendExecution
	}
	p.inputs = append([]string(nil), inventory.Inputs...)
	memberSchema := schema
	if remoteSchema == 5 || remoteSchema == 6 || remoteSchema == 7 {
		memberSchema = remoteSchema
	}
	for position, node := range source.nodes {
		proof := source.proofs[position]
		if node == nil || source.imports[position] != nil || proof.StartLayer != "off" || proof.NodeKind != "" || proof.Kind != "" {
			return errNodeChainAppendExecution
		}
		member, err := nodeChainPrefixCapturedMember(node, source.record.IdentitySources[position], position, memberSchema)
		if err != nil || member.ProfileID != proof.ProfileID || member.NodeID != proof.NodeID || member.Mode != proof.Mode || member.SourceSHA256 != proof.SourceSHA256 {
			return errNodeChainAppendExecution
		}
		p.localMembers = append(p.localMembers, member)
	}
	for i, response := range original.candidates.responses {
		candidate, err := ParseNodeLaunchInput(inventory.Inputs[i])
		if err != nil || candidate == nil || candidate.mode != source.record.NextMode || candidate.source != response.Target.SourceSHA256 ||
			predecessorText(candidate.profile, "node_proof_id") != response.NodeID || !nativeNext && response.Method != NativeStartLayerMethod ||
			source.CandidateInputFitsSource(inventory.Inputs[i]) == false {
			return errNodeChainAppendExecution
		}
		if packetNext {
			identity, err := nodeChainAppendExecutionPacketIdentityFromNode(len(source.nodes), candidate)
			if err != nil || identity.ProfileID != response.Target.ID || identity.NodeID != response.NodeID ||
				identity.SourceSHA256 != response.Target.SourceSHA256 || identity.ClientPublicKey != response.ClientKey ||
				identity.PeerPublicKey != response.ServerKey || response.PacketOptions == "" || response.Method != "" || response.Password != "" {
				return errNodeChainAppendExecution
			}
			p.packetCandidates = append(p.packetCandidates, identity)
		}
		if hysteriaNext {
			identity, err := nodeChainPrefixHysteriaIdentity(len(source.nodes), candidate, inventory.IdentitySources[i])
			if err != nil || identity.ProfileID != response.Target.ID || identity.NodeID != response.NodeID ||
				identity.SourceSHA256 != response.Target.SourceSHA256 || response.Hysteria2Options == "" || response.PacketOptions != "" ||
				response.ClientKey != "" || response.ServerKey != "" || response.Method != "" || response.Password != "" {
				return errNodeChainAppendExecution
			}
			p.hysteriaCandidates = append(p.hysteriaCandidates, identity)
		}
		p.candidates = append(p.candidates, multihoprelay.NodeChainPrefixCandidate{ProfileID: response.Target.ID, NodeID: response.NodeID, Mode: source.record.NextMode, StartLayer: "off", SourceSHA256: response.Target.SourceSHA256})
	}
	return nil
}

func (p *NodeChainCandidateAppendExecutionPolicy) digest() string {
	if p == nil || p.original == nil {
		return ""
	}
	if p.originalInputSeal.matches(p) {
		return p.originalInputSeal.seal
	}
	projection, original := "", ""
	if p.projection != nil {
		projection = p.projection.seal
	}
	if p.originalPolicy != nil {
		original = p.originalPolicy.seal
	}
	values := []any{p.record, p.original.seal, p.localMembers, p.candidates, p.inputs, p.source, p.sourceSHA, p.inventorySHA, p.metadata, projection, original}
	domain := "routervpn-append-execution-policy-seal-v1"
	if len(p.packetCandidates) != 0 {
		domain = "routervpn-append-execution-packet-policy-seal-v1"
		values = append(values, p.packetCandidates)
	}
	if len(p.hysteriaCandidates) != 0 {
		domain = "routervpn-append-execution-hysteria-policy-seal-v1"
		values = append(values, p.hysteriaCandidates)
	}
	value, err := nodeChainAppendExecutionDigest(domain, values)
	if err != nil {
		return ""
	}
	return value
}
func (p *NodeChainCandidateAppendExecutionPolicy) validate() error {
	if p == nil || p.self != p || p.original == nil || p.original != p.capturedOriginal || p.original.validateAppend() != nil || p.original.prefixNode(0) == nil || p.seal == "" || p.seal != p.digest() ||
		p.record.LocalSource != p.original.appendSource.source || p.record.Inventory != p.original.candidates.inventory ||
		len(p.localMembers) != len(p.original.proofs) || len(p.candidates) != len(p.original.candidates.responses) || len(p.inputs) != len(p.candidates) {
		return errNodeChainAppendExecution
	}
	if p.projection != nil {
		if p.originalPolicy == nil || p.originalPolicy == p || p.originalPolicy.validate() != nil || p.projection.Validate() != nil || p.projection.original != p.originalPolicy.original || p.projection.preparation != p.original || p.source != p.originalPolicy.source || p.sourceSHA != p.originalPolicy.sourceSHA || !reflect.DeepEqual(p.record, p.originalPolicy.record) || !reflect.DeepEqual(p.localMembers, p.originalPolicy.localMembers) || !reflect.DeepEqual(p.candidates, p.originalPolicy.candidates) || !reflect.DeepEqual(p.packetCandidates, p.originalPolicy.packetCandidates) || !reflect.DeepEqual(p.hysteriaCandidates, p.originalPolicy.hysteriaCandidates) {
			return errNodeChainAppendExecution
		}
	} else if p.originalPolicy != nil {
		return errNodeChainAppendExecution
	}
	if s := p.original.appendSource; s.graph != nil {
		if !reflect.DeepEqual(p.localMembers, s.graph.descriptors) || len(p.original.candidates.graphCandidates) != len(p.candidates) {
			return errNodeChainAppendExecution
		}
		for i, member := range p.localMembers {
			if !member.ValidGraph(i) {
				return errNodeChainAppendExecution
			}
		}
		for i, c := range p.original.candidates.graphCandidates {
			m, d := c.member, p.candidates[i]
			if !m.ValidGraph(len(p.localMembers)) || m.ProfileID != d.ProfileID || m.NodeID != d.NodeID || m.Mode != d.Mode || m.StartLayer != d.StartLayer || m.SourceSHA256 != d.SourceSHA256 {
				return errNodeChainAppendExecution
			}
		}
		return nil
	}
	packetNext := nodeChainAppendExecutionPacketMode(p.original.candidates.responseMode)
	hysteriaNext := p.original.candidates.responseMode == "hysteria2"
	if (packetNext || hysteriaNext) != p.original.candidates.preparedNativeResponse ||
		packetNext && len(p.packetCandidates) != len(p.candidates) || !packetNext && p.packetCandidates != nil ||
		hysteriaNext && len(p.hysteriaCandidates) != len(p.candidates) || !hysteriaNext && p.hysteriaCandidates != nil ||
		!packetNext && !hysteriaNext && p.original.candidates.responseMode != "shadowsocks" {
		return errNodeChainAppendExecution
	}
	localSchema, _, schemaErr := nodeChainPrefixExecutionSchemas(p.original.appendSource.nodes, p.original.candidates.responseMode)
	if schemaErr != nil || p.original.appendSource.record.Schema != localSchema {
		return errNodeChainAppendExecution
	}
	for i, identity := range p.packetCandidates {
		response, candidate := p.original.candidates.responses[i], p.candidates[i]
		if identity.Position != len(p.localMembers) || identity.ProfileID != candidate.ProfileID || identity.NodeID != candidate.NodeID ||
			identity.Mode != candidate.Mode || identity.Mode != p.original.candidates.responseMode ||
			identity.SourceSHA256 != candidate.SourceSHA256 || identity.ClientPublicKey != response.ClientKey || identity.PeerPublicKey != response.ServerKey ||
			!proofID.MatchString(identity.TransportSHA256) || response.PacketOptions == "" {
			return errNodeChainAppendExecution
		}
	}
	for i, identity := range p.hysteriaCandidates {
		response, candidate := p.original.candidates.responses[i], p.candidates[i]
		if identity.Position != len(p.localMembers) || identity.ProfileID != candidate.ProfileID || identity.NodeID != candidate.NodeID ||
			identity.Mode != "hysteria2" || candidate.Mode != identity.Mode || identity.SourceSHA256 != candidate.SourceSHA256 ||
			!proofID.MatchString(identity.TransportSHA256) || !proofID.MatchString(identity.CompanionSHA256) ||
			identity.CompanionClientPublicKey == identity.CompanionServerPublicKey || response.Hysteria2Options == "" ||
			response.PacketOptions != "" || response.ClientKey != "" || response.ServerKey != "" {
			return errNodeChainAppendExecution
		}
	}
	for i, member := range p.localMembers {
		proof := p.original.proofs[i]
		if member.Position != i || member.ProfileID != proof.ProfileID || member.NodeID != proof.NodeID || member.SourceSHA256 != proof.SourceSHA256 || member.Mode != proof.Mode || proof.StartLayer != "off" || proof.NodeKind != "" || proof.Kind != "" {
			return errNodeChainAppendExecution
		}
	}
	return nil
}
func (p *NodeChainCandidateAppendExecutionPolicy) buildMetadata() string {
	if p.validate() != nil {
		return ""
	}
	var metadata map[string]any
	if json.Unmarshal([]byte(p.original.Metadata()), &metadata) != nil {
		return ""
	}
	metadata["purpose"] = multihoprelay.NodeChainPrefixPurpose
	metadata["source_sha256"], metadata["execution_source_sha256"] = p.sourceSHA, p.sourceSHA
	metadata["capture_sha256"], metadata["execution_capture_sha256"] = "", ""
	metadata["requested_execution"] = p.record.Execution
	metadata["original_preparation_source_sha256"], metadata["original_preparation_capture_sha256"] = p.original.sourceSHA, p.original.capture
	raw, err := json.Marshal(metadata)
	if err != nil || len(raw) > nodeChainCandidateLegacyMetadataBytes {
		return ""
	}
	return string(raw)
}
func (p *NodeChainCandidateAppendExecutionPolicy) Source() string {
	if p.validate() != nil {
		return ""
	}
	return p.source
}
func (p *NodeChainCandidateAppendExecutionPolicy) SourceSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.sourceSHA
}
func (p *NodeChainCandidateAppendExecutionPolicy) LocalSource() string {
	if p.validate() != nil {
		return ""
	}
	return p.record.LocalSource
}
func (p *NodeChainCandidateAppendExecutionPolicy) OriginalSourceSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.appendSource.sourceSHA
}
func (p *NodeChainCandidateAppendExecutionPolicy) Config() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.config
}
func (p *NodeChainCandidateAppendExecutionPolicy) ConfigSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.configSHA
}
func (p *NodeChainCandidateAppendExecutionPolicy) Metadata() string {
	if p.validate() != nil {
		return ""
	}
	return p.metadata
}
func (p *NodeChainCandidateAppendExecutionPolicy) AppendSourceMetadata() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.AppendSourceMetadata()
}
func (p *NodeChainCandidateAppendExecutionPolicy) CandidateMode() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.candidates.responseMode
}
func (p *NodeChainCandidateAppendExecutionPolicy) CandidateKind() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.appendSource.CandidateKind()
}
func (p *NodeChainCandidateAppendExecutionPolicy) CandidateMeasurement() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.appendSource.CandidateMeasurement()
}
func (p *NodeChainCandidateAppendExecutionPolicy) AppendPosition() int {
	if p.validate() != nil {
		return -1
	}
	return len(p.localMembers)
}
func (p *NodeChainCandidateAppendExecutionPolicy) Execution() string {
	if p.validate() != nil {
		return ""
	}
	return p.record.Execution
}
func (p *NodeChainCandidateAppendExecutionPolicy) CandidateInputFitsSource(input string) bool {
	if p.validate() != nil {
		return false
	}
	found := false
	for _, original := range p.inputs {
		if original == input {
			found = true
			break
		}
	}
	return found && p.original.appendSource.CandidateInputFitsSource(input)
}
func (p *NodeChainCandidateAppendExecutionPolicy) matchesDescriptor(s multihoprelay.NodeChainPrefixDescriptor) bool {
	if p.validate() != nil || s.Validate() != nil || !reflect.DeepEqual(s.LocalPrefix, p.localMembers) {
		return false
	}
	if graph := p.original.appendSource.graph; graph != nil {
		entry := p.original.appendSource.nodes[0]
		_, peers, _, err := registeredPlanEntry(&nodeChainPlanNode{node: entry, profile: entry.profile, mode: entry.mode, identity: p.original.appendSource.record.IdentitySources[0]})
		if err != nil || s.Schema != 8 || !reflect.DeepEqual(peers, s.EntryPeerAddresses) {
			return false
		}
		for _, c := range p.original.candidates.graphCandidates {
			found := false
			for _, pair := range s.GraphCandidatePairs {
				if pair.Local == c.member {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	_, expectedSchema, schemaErr := nodeChainPrefixExecutionSchemas(p.original.appendSource.nodes, p.original.candidates.responseMode)
	if expectedSchema == 7 && !p.proxyEntryPeerMatches(s.EntryPeerAddresses) {
		return false
	}
	packetNext := len(p.packetCandidates) != 0
	hysteriaNext := len(p.hysteriaCandidates) != 0
	if schemaErr != nil || s.Schema != expectedSchema || packetNext && s.PacketCandidateMode() != p.original.candidates.responseMode || !packetNext && s.PacketCandidateMode() != "" ||
		hysteriaNext && s.HysteriaCandidateMode() != "hysteria2" || !hysteriaNext && s.HysteriaCandidateMode() != "" {
		return false
	}
	for index, candidate := range p.candidates {
		count := 0
		for i, registered := range s.Candidates {
			if candidate == registered {
				if packetNext && (i >= len(s.PacketCandidatePairs) || !p.packetCandidates[index].matches(s.PacketCandidatePairs[i])) {
					return false
				}
				if hysteriaNext && (i >= len(s.HysteriaCandidatePairs) || !p.hysteriaCandidates[index].matches(s.HysteriaCandidatePairs[i])) {
					return false
				}
				count++
			}
		}
		if count != 1 {
			return false
		}
	}
	return true
}

type NodeChainCandidateAppendExecutionPreparation struct {
	self                   *NodeChainCandidateAppendExecutionPreparation
	policy, capturedPolicy *NodeChainCandidateAppendExecutionPolicy
	original               *NodeChainCandidatePreparation
}

func NewNodeChainCandidateAppendExecutionPreparation(input string) (*NodeChainCandidateAppendExecutionPreparation, error) {
	policy, err := NewNodeChainCandidateAppendExecutionPolicy(input)
	if err != nil {
		return nil, err
	}
	p := &NodeChainCandidateAppendExecutionPreparation{policy: policy, capturedPolicy: policy, original: policy.original}
	p.self = p
	return p, p.validate()
}
func ParseNodeChainCandidateAppendExecutionPreparationCapture(input string) (*NodeChainCandidateAppendExecutionPreparation, error) {
	p, err := NewNodeChainCandidateAppendExecutionPreparation(input)
	if err != nil || p == nil || p.Source() != input {
		return nil, errors.Join(err, errNodeChainAppendExecution)
	}
	return p, nil
}
func (p *NodeChainCandidateAppendExecutionPreparation) validate() error {
	if p == nil || p.self != p || p.policy == nil || p.policy != p.capturedPolicy || p.policy.validate() != nil || p.original != p.policy.original {
		return errNodeChainAppendExecution
	}
	return nil
}
func (p *NodeChainCandidateAppendExecutionPreparation) OriginalPreparation() *NodeChainCandidatePreparation {
	if p.validate() != nil {
		return nil
	}
	return p.original
}
func (p *NodeChainCandidateAppendExecutionPreparation) Source() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.source
}
func (p *NodeChainCandidateAppendExecutionPreparation) SourceSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.sourceSHA
}
func (p *NodeChainCandidateAppendExecutionPreparation) LocalSource() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.record.LocalSource
}
func (p *NodeChainCandidateAppendExecutionPreparation) OriginalSourceSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.appendSource.sourceSHA
}
func (p *NodeChainCandidateAppendExecutionPreparation) Config() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.config
}
func (p *NodeChainCandidateAppendExecutionPreparation) ConfigSHA256() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.configSHA
}
func (p *NodeChainCandidateAppendExecutionPreparation) Metadata() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.metadata
}
func (p *NodeChainCandidateAppendExecutionPreparation) MetadataPage(offset int32) string {
	if offset != 0 {
		return ""
	}
	return p.Metadata()
}
func (p *NodeChainCandidateAppendExecutionPreparation) AppendSourceMetadata() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.AppendSourceMetadata()
}
func (p *NodeChainCandidateAppendExecutionPreparation) CandidateMode() string {
	if p.validate() != nil {
		return ""
	}
	return p.original.candidates.responseMode
}
func (p *NodeChainCandidateAppendExecutionPreparation) CandidateKind() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.CandidateKind()
}
func (p *NodeChainCandidateAppendExecutionPreparation) CandidateMeasurement() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.CandidateMeasurement()
}
func (p *NodeChainCandidateAppendExecutionPreparation) AppendPosition() int {
	if p.validate() != nil {
		return -1
	}
	return len(p.policy.localMembers)
}
func (p *NodeChainCandidateAppendExecutionPreparation) Execution() string {
	if p.validate() != nil {
		return ""
	}
	return p.policy.record.Execution
}

func (p *NodeChainCandidateAppendExecutionPreparation) CandidateInputFitsSource(input string) bool {
	if p.validate() != nil {
		return false
	}
	return p.policy.CandidateInputFitsSource(input)
}

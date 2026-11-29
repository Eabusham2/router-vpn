package mobilemultihop

import (
	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/multihoprelay"
	"slices"
)

// These independent copies cover every input to the canonical append digests.
// Every read still compares the current fields, slices and original member
// captures. Native engine, route and retirement observations are separate.
type nodeChainCandidateAppendSourceSeal struct {
	owner                                      *NodeChainCandidateAppendSource
	record                                     nodeChainCandidateAppendSourceRecord
	device                                     string
	nodes                                      []string
	source, sourceSHA, config, configSHA, seal string
	proofs                                     []NodeChainProof
	physical                                   []PhysicalEgress
	mtu                                        NodeChainMTUPlan
}

func (s *NodeChainCandidateAppendSource) rememberAppendSourceSeal() {
	c := &nodeChainCandidateAppendSourceSeal{owner: s, record: s.record, device: s.device.desktopSeal,
		source: s.source, sourceSHA: s.sourceSHA, config: s.config, configSHA: s.configSHA, seal: s.seal,
		nodes: make([]string, len(s.nodes)), proofs: slices.Clone(s.proofs), physical: slices.Clone(s.physical), mtu: s.mtu}
	c.record.Nodes = slices.Clone(s.record.Nodes)
	c.record.IdentitySources = slices.Clone(s.record.IdentitySources)
	c.mtu.Prefixes = slices.Clone(s.mtu.Prefixes)
	for i, node := range s.nodes {
		if member := s.imports[i]; member != nil {
			c.nodes[i] = member.seal
		} else {
			c.nodes[i] = node.desktopSeal
		}
	}
	s.originalInputSeal = c
}

func (c *nodeChainCandidateAppendSourceSeal) matches(s *NodeChainCandidateAppendSource) bool {
	if c == nil || c.owner != s || c.device != s.device.desktopSeal || c.source != s.source || c.sourceSHA != s.sourceSHA ||
		c.config != s.config || c.configSHA != s.configSHA || !sameNodeChainCandidateAppendSourceRecord(c.record, s.record) ||
		len(c.nodes) != len(s.nodes) || !sameTypedSlice(c.proofs, s.proofs) || !sameTypedSlice(c.physical, s.physical) || !sameNodeChainMTUPlan(c.mtu, s.mtu) {
		return false
	}
	for i, node := range s.nodes {
		if member := s.imports[i]; member != nil {
			if c.nodes[i] != member.seal {
				return false
			}
		} else if c.nodes[i] != node.desktopSeal {
			return false
		}
	}
	return true
}

func sameNodeChainCandidateAppendSourceRecord(a, b nodeChainCandidateAppendSourceRecord) bool {
	return a.Kind == b.Kind && a.Schema == b.Schema && a.Execution == b.Execution && a.DraftRevision == b.DraftRevision &&
		a.DeviceRevision == b.DeviceRevision && a.DeviceSource == b.DeviceSource && a.DeviceMTURevision == b.DeviceMTURevision &&
		a.DeviceFixedMTU == b.DeviceFixedMTU && a.NextMode == b.NextMode && a.NextKind == b.NextKind &&
		a.AppendPosition == b.AppendPosition && sameTypedSlice(a.Nodes, b.Nodes) && sameTypedSlice(a.IdentitySources, b.IdentitySources)
}

// Private plans compare every current canonical input with an independent
// original-value copy. Source/member and native-owner checks remain separate;
// external candidates continue through the unchanged canonical encoder.
type nodeChainCandidateAppendPlanSeal struct {
	owner                  *NodeChainCandidatePlan
	source                 *NodeChainCandidateAppendSource
	sourceSeal             string
	inventory, revision    string
	prefix                 NodeChainProof
	targets                []hopmeasure.CandidateTarget
	responses              []candidateResponseSource
	measurement            string
	preparedNativeResponse bool
	responseMode           string
	capture, seal          string
}

func (p *NodeChainCandidatePlan) rememberAppendPlanSeal() {
	if p == nil || p.appendSource == nil || p.appendSource.record.NextKind != "" {
		return
	}
	p.originalAppendPlanSeal = &nodeChainCandidateAppendPlanSeal{
		owner: p, source: p.appendSource, sourceSeal: p.appendSource.seal,
		inventory: p.inventory, revision: p.revision, prefix: p.prefix,
		targets: slices.Clone(p.targets), responses: slices.Clone(p.responses),
		measurement: p.measurement, preparedNativeResponse: p.preparedNativeResponse,
		responseMode: p.responseMode, capture: p.capture, seal: p.seal,
	}
}

func (c *nodeChainCandidateAppendPlanSeal) matches(p *NodeChainCandidatePlan) bool {
	return c != nil && p != nil && p.appendSource != nil && p.appendSource.record.NextKind == "" &&
		c.owner == p && c.source == p.appendSource && c.sourceSeal == p.appendSource.seal &&
		c.inventory == p.inventory && c.revision == p.revision && c.prefix == p.prefix &&
		sameTypedSlice(c.targets, p.targets) && sameTypedSlice(c.responses, p.responses) &&
		c.measurement == p.measurement && c.preparedNativeResponse == p.preparedNativeResponse &&
		c.responseMode == p.responseMode && c.capture == p.capture
}

type nodeChainCandidateAppendPreparationSeal struct {
	owner                                                   *NodeChainCandidatePreparation
	source                                                  *NodeChainCandidateAppendSource
	candidates                                              *NodeChainCandidatePlan
	sourceSeal, candidatesSeal                              string
	sourceJSON, sourceSHA, config, configSHA, capture, seal string
	position                                                int
	proofs                                                  []NodeChainProof
	physical                                                []PhysicalEgress
	mtu                                                     NodeChainMTUPlan
}

func (p *NodeChainCandidatePreparation) rememberAppendPreparationSeal() {
	if p.appendSource == nil || p.candidates == nil {
		return
	}
	c := &nodeChainCandidateAppendPreparationSeal{owner: p, source: p.appendSource, candidates: p.candidates,
		sourceSeal: p.appendSource.seal, candidatesSeal: p.candidates.seal, sourceJSON: p.source, sourceSHA: p.sourceSHA,
		config: p.config, configSHA: p.configSHA, capture: p.capture, seal: p.seal, position: p.position,
		proofs: slices.Clone(p.proofs), physical: slices.Clone(p.physical), mtu: p.mtu}
	c.mtu.Prefixes = slices.Clone(p.mtu.Prefixes)
	p.originalAppendSeal = c
}

func (c *nodeChainCandidateAppendPreparationSeal) matches(p *NodeChainCandidatePreparation) bool {
	return c != nil && c.owner == p && c.source == p.appendSource && c.candidates == p.candidates &&
		c.sourceSeal == p.appendSource.seal && c.candidatesSeal == p.candidates.seal && c.sourceJSON == p.source &&
		c.sourceSHA == p.sourceSHA && c.config == p.config && c.configSHA == p.configSHA && c.capture == p.capture && c.position == p.position &&
		sameTypedSlice(c.proofs, p.proofs) && sameTypedSlice(c.physical, p.physical) && sameNodeChainMTUPlan(c.mtu, p.mtu)
}

// Execution policy observations still validate the original preparation and
// each native identity. This copy replaces only repeated canonical encoding.
type nodeChainCandidateAppendExecutionSeal struct {
	owner                                           *NodeChainCandidateAppendExecutionPolicy
	original                                        *NodeChainCandidatePreparation
	projection                                      *DesktopNodeCandidatePreparationPolicy
	originalPolicy                                  *NodeChainCandidateAppendExecutionPolicy
	originalSeal, projectionSeal, policySeal        string
	record                                          nodeChainAppendExecutionSource
	localMembers                                    []multihoprelay.NodeChainPrefixMember
	candidates                                      []multihoprelay.NodeChainPrefixCandidate
	inputs                                          []string
	packet                                          []nodeChainAppendExecutionPacketIdentity
	hysteria                                        []nodeChainAppendExecutionHysteriaIdentity
	source, sourceSHA, inventorySHA, metadata, seal string
}

func (p *NodeChainCandidateAppendExecutionPolicy) rememberAppendExecutionSeal() {
	c := &nodeChainCandidateAppendExecutionSeal{owner: p, original: p.original, projection: p.projection, originalPolicy: p.originalPolicy,
		originalSeal: p.original.seal, record: p.record, localMembers: slices.Clone(p.localMembers), candidates: slices.Clone(p.candidates), inputs: slices.Clone(p.inputs),
		packet: slices.Clone(p.packetCandidates), hysteria: slices.Clone(p.hysteriaCandidates), source: p.source, sourceSHA: p.sourceSHA, inventorySHA: p.inventorySHA, metadata: p.metadata, seal: p.seal}
	if p.projection != nil {
		c.projectionSeal = p.projection.seal
	}
	if p.originalPolicy != nil {
		c.policySeal = p.originalPolicy.seal
	}
	p.originalInputSeal = c
}

func (c *nodeChainCandidateAppendExecutionSeal) matches(p *NodeChainCandidateAppendExecutionPolicy) bool {
	return c != nil && c.owner == p && c.original == p.original && c.projection == p.projection && c.originalPolicy == p.originalPolicy &&
		c.originalSeal == p.original.seal && (p.projection == nil || c.projectionSeal == p.projection.seal) &&
		(p.originalPolicy == nil || c.policySeal == p.originalPolicy.seal) && c.record == p.record &&
		sameTypedSlice(c.localMembers, p.localMembers) && sameTypedSlice(c.candidates, p.candidates) && sameTypedSlice(c.inputs, p.inputs) &&
		sameTypedSlice(c.packet, p.packetCandidates) && sameTypedSlice(c.hysteria, p.hysteriaCandidates) &&
		c.source == p.source && c.sourceSHA == p.sourceSHA && c.inventorySHA == p.inventorySHA && c.metadata == p.metadata
}

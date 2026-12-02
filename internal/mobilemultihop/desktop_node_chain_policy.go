package mobilemultihop

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"sort"
)

// DesktopNodeChainMetadata binds one physical owner to the complete ordered
// source. SourceSHA256 identifies that session/platform owner; the separate
// OriginalSourceSHA256 is the unchanged ordered source used by NodeChainEngine.
// ConfigSHA256 is the one final executable graph hash used by both owners.
type NodeChainExternalFinalMetadata struct {
	ProfileID        string `json:"profile_id"`
	ExpectedPublicIP string `json:"expected_public_ip"`
	SourceSHA256     string `json:"source_sha256"`
}

type DesktopNodeChainMetadata struct {
	AppTCP                 bool                            `json:"app_tcp,omitempty"`
	ExternalFinal          *NodeChainExternalFinalMetadata `json:"external_final,omitempty"`
	Schema                 int                             `json:"schema"`
	SessionID              string                          `json:"session_id"`
	TargetOS               string                          `json:"target_os"`
	SourceSHA256           string                          `json:"source_sha256"`
	ConfigSHA256           string                          `json:"config_sha256"`
	OriginalSourceSHA256   string                          `json:"original_source_sha256"`
	OriginalConfigSHA256   string                          `json:"original_config_sha256"`
	OriginalMetadataSHA256 string                          `json:"original_metadata_sha256"`
	OriginalCaptureSHA256  string                          `json:"original_capture_sha256"`
	ProfileID              string                          `json:"profile_id"`
	NodeID                 string                          `json:"node_id"`
	Mode                   string                          `json:"mode"`
	StartLayer             string                          `json:"start_layer"`
	FinalTag               string                          `json:"final_tag"`
	TUNTag                 string                          `json:"tun_tag"`
	OriginalTUNSHA256      string                          `json:"original_tun_sha256"`
	DerivedTUNSHA256       string                          `json:"derived_tun_sha256"`
	Prefixes               []NodeChainProof                `json:"prefixes"`
	Roots                  []DesktopNodeRootMetadata       `json:"roots"`
	KillSwitchPolicy       string                          `json:"kill_switch_policy"`
	IPv6Mode               string                          `json:"ipv6_mode"`
	HomeLANAccess          bool                            `json:"home_lan_access"`
	DeviceRevision         string                          `json:"device_mtu_revision,omitempty"`
	DeviceFixedMTU         int                             `json:"device_fixed_mtu,omitempty"`
	RestoredMTU            int                             `json:"restored_mtu,omitempty"`
}

// DesktopNodeChainPolicy is an independent sealed constructor, never a pair
// cast or caller-created metadata adapter. Its NodeChain contains the actual
// native physical service graph; launch parsing repeats this exact derivation.
// The existing platform connection owner still owns admission and retirement.
type DesktopNodeChainPolicy struct {
	original   *NodeChain
	chain      *NodeChain
	metadata   DesktopNodeChainMetadata
	inputs     desktopNodePolicyInputs
	seal       string
	derivation *desktopNodeChainDerivation
}

// This constructor-owned result retains only the canonical immutable derivation.
// Every read still validates both live source captures. It carries no native
// process, readiness, protection, lifetime or observation authority.
type desktopNodeChainDerivation struct {
	owner                               *DesktopNodeChainPolicy
	original, chain                     *NodeChain
	inputs                              desktopNodePolicyInputs
	originalSeal, chainSeal, policySeal string
	captureJSON, captureSHA256          string
}

var desktopNodeChainPolicyError = errors.New("desktop ordered chain requires its complete sealed source and original physical owner")

func NewDesktopNodeChainPolicy(original *NodeChain, sessionID, targetOS string, restoredMTU int) (*DesktopNodeChainPolicy, error) {
	return NewDesktopNodeChainPolicyWithDevicePreference(original, sessionID, targetOS, restoredMTU, "", 0)
}
func NewDesktopNodeChainPolicyWithDevicePreference(original *NodeChain, sessionID, targetOS string, restoredMTU int, revision string, fixed int) (*DesktopNodeChainPolicy, error) {
	policy, _, err := deriveDesktopNodeChainPolicy(original, desktopNodePolicyInputs{sessionID: sessionID, targetOS: targetOS, restoredMTU: restoredMTU, deviceRevision: revision, deviceFixed: fixed})
	if err != nil || policy.Validate() != nil {
		return nil, desktopNodeChainPolicyError
	}
	return policy, nil
}

func deriveDesktopNodeChainPolicy(original *NodeChain, inputs desktopNodePolicyInputs) (*DesktopNodeChainPolicy, DesktopPhysicalCapture, error) {
	bad := func() (*DesktopNodeChainPolicy, DesktopPhysicalCapture, error) {
		return nil, DesktopPhysicalCapture{}, desktopNodeChainPolicyError
	}
	if original == nil || original.validateCapture() != nil || original.projection.Kind != "" ||
		!desktopExternalSessionID.MatchString(inputs.sessionID) ||
		inputs.targetOS != "linux" && inputs.targetOS != "windows" && inputs.targetOS != "darwin" {
		return bad()
	}
	// Normalize only through the complete constructor source. A prior TUN-only
	// projection grants no implicit restore value or inherited platform owner.
	base := original
	if !original.HasExternalFinal() || original.projection != (nodeChainProjection{}) ||
		!original.importedNodes.localSeal.matches(original) || original.originalConfigSHA != original.ConfigSHA256() {
		var err error
		base, err = NewNodeChain(original.sourceJSON)
		if err != nil {
			return bad()
		}
	}
	// The constructor-bound, unprojected public source is read-only here.
	// Projection below still constructs a distinct graph from its exact raw bytes.
	derived, err := projectNodeChainWithDevice(base, inputs)
	if err != nil {
		return bad()
	}
	capture, kill, lan, err := captureDesktopNodeChain(base, derived)
	if err != nil || (kill != "on-connect" && kill != "always" && !(kill == "off" && (inputs.targetOS == "linux" || inputs.targetOS == "windows" || inputs.targetOS == "darwin"))) {
		return bad()
	}
	launch, err := base.LaunchInput()
	if err != nil {
		return bad()
	}
	var oldGraph, graph map[string]any
	if exactJSON([]byte(base.config), &oldGraph, 4<<20) != nil || exactJSON([]byte(derived.config), &graph, 4<<20) != nil {
		return bad()
	}
	oldTUN := oldGraph["inbounds"].([]any)[0].(map[string]any)
	tun := graph["inbounds"].([]any)[0].(map[string]any)
	final := derived.proofs[len(derived.proofs)-1]
	meta := DesktopNodeChainMetadata{
		Schema: 1, SessionID: inputs.sessionID, TargetOS: inputs.targetOS,
		OriginalSourceSHA256: base.sourceSHA, OriginalConfigSHA256: base.originalConfigSHA,
		OriginalMetadataSHA256: externalDigest([]byte(base.metadata)), OriginalCaptureSHA256: externalDigest([]byte(launch)),
		ProfileID: final.ProfileID, NodeID: final.NodeID, Mode: final.Mode, StartLayer: final.StartLayer,
		FinalTag: final.Tag, TUNTag: capture.TUNTag, Prefixes: derived.ProofInventory(),
		OriginalTUNSHA256: desktopExternalObjectDigest(oldTUN), DerivedTUNSHA256: desktopExternalObjectDigest(tun),
		KillSwitchPolicy: kill, IPv6Mode: capture.IPv6Mode, HomeLANAccess: lan, RestoredMTU: inputs.restoredMTU, DeviceRevision: inputs.deviceRevision, DeviceFixedMTU: inputs.deviceFixed,
	}
	if base.HasRegisteredPublicFinal() {
		exit := base.registered.imports[len(base.proofs)-1]
		meta.ExternalFinal = &NodeChainExternalFinalMetadata{ProfileID: exit.selected.ExitID, ExpectedPublicIP: exit.selected.ExpectedPublicIP, SourceSHA256: exit.sourceSHA}
	} else if base.HasExternalFinal() {
		exit := base.importedSSMemberAt(len(base.proofs) - 1)
		meta.ExternalFinal = &NodeChainExternalFinalMetadata{ProfileID: exit.id(), ExpectedPublicIP: exit.selection.ExpectedPublicIP, SourceSHA256: exit.source}
	}
	physical := make([]map[string]any, 0, len(capture.PhysicalRoots))
	for _, root := range capture.PhysicalRoots {
		var found map[string]any
		rows, _ := graph[root.Family].([]any)
		for _, raw := range rows {
			value := raw.(map[string]any)
			if value["tag"] != root.Tag {
				continue
			}
			if found != nil || value["type"] != root.Type || predecessorText(value, "detour") != "" ||
				desktopExternalObjectDigest(value) != root.ConfigSHA256 || root.DynamicSOCKSUDP && (base.registered == nil || !desktopNodeSOCKSRoot(root, value)) {
				return bad()
			}
			found = value
		}
		if found == nil {
			return bad()
		}
		physical = append(physical, found)
		meta.Roots = append(meta.Roots, DesktopNodeRootMetadata{Family: root.Family, Tag: root.Tag, Type: root.Type, OriginalSHA256: root.ConfigSHA256})
	}
	apps, appErr := DesktopAppProfile(base.desktopAppProfiles()...)
	if appErr != nil {
		return bad()
	}
	meta.AppTCP = apps != nil
	meta.SourceSHA256 = desktopExternalObjectDigest(struct {
		Domain string                   `json:"domain"`
		Policy DesktopNodeChainMetadata `json:"policy"`
	}{"routervpn-desktop-node-chain-source-v1", meta})
	if !proofID.MatchString(meta.SourceSHA256) {
		return bad()
	}
	for index, root := range physical {
		root["detour"] = DesktopNodePhysicalTag
		if capture.PhysicalRoots[index].DynamicSOCKSUDP {
			root["type"] = DesktopImportedSOCKSType
			root["session_id"], root["source_sha256"] = inputs.sessionID, meta.SourceSHA256
		}
		meta.Roots[index].DerivedSHA256 = desktopExternalObjectDigest(root)
	}
	if adaptDesktopPhysicalDNS(graph, capture.SelectedDNS, capture.BootstrapDNS) != nil {
		return bad()
	}
	graph["outbounds"] = append(graph["outbounds"].([]any), map[string]any{
		"type": DesktopNodePhysicalType, "tag": DesktopNodePhysicalTag,
		"session_id": inputs.sessionID, "source_sha256": meta.SourceSHA256,
	})
	services, _ := graph["services"].([]any)
	graph["services"] = append(services, map[string]any{
		"type": DesktopNodeNetworkType, "tag": DesktopNodeNetworkTag,
		"session_id": inputs.sessionID, "source_sha256": meta.SourceSHA256,
	})
	if AdaptDesktopAppRouting(graph, apps, meta.TargetOS, meta.SessionID, meta.SourceSHA256, meta.TUNTag, DesktopNodePhysicalTag, meta.KillSwitchPolicy) != nil {
		return bad()
	}
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return bad()
	}
	derived.projection.Kind, derived.projection.SessionID = nodeChainDesktopPhysicalKind, inputs.sessionID
	derived.projection.PhysicalSourceSHA256, derived.projection.BaseConfigSHA256 = meta.SourceSHA256, derived.ConfigSHA256()
	if meta.AppTCP {
		derived.projection.AppRoutingSHA256, err = desktopAppProjection(graph, false)
		if err != nil {
			return bad()
		}
	}
	derived.config, derived.dns.ConfigSHA256 = string(raw), externalDigest(raw)
	if derived.refreshMetadata() != nil {
		return bad()
	}
	derived.seal = derived.captureSeal()
	if derived.importedNodes != nil {
		// Physical construction changes config, DNS, metadata and projection.
		// Capture this final private graph only after its full canonical reseal.
		derived.importedNodes.rememberLocalSeal(derived)
	}
	if err := derived.freezeLaunchInput(); err != nil {
		return bad()
	}
	meta.ConfigSHA256 = derived.ConfigSHA256()
	policy := &DesktopNodeChainPolicy{original: original, chain: derived, metadata: meta, inputs: inputs}
	policy.seal = policy.currentSeal()
	captureJSON, err := json.Marshal(capture)
	if err != nil {
		return bad()
	}
	policy.derivation = &desktopNodeChainDerivation{
		owner: policy, original: original, chain: derived, inputs: inputs,
		originalSeal: original.seal, chainSeal: derived.seal, policySeal: policy.seal,
		captureJSON: string(captureJSON), captureSHA256: externalDigest(captureJSON),
	}
	return policy, capture, nil
}

// Capture the unadapted graph using the same strict lower-transport traversal
// as other native policies. Every prefix must converge on the original first
// transport; neither a private proof target nor selected DNS becomes an allow.
func captureDesktopNodeChain(base, projected *NodeChain) (DesktopPhysicalCapture, string, bool, error) {
	bad := func() (DesktopPhysicalCapture, string, bool, error) {
		return DesktopPhysicalCapture{}, "", false, desktopNodeChainPolicyError
	}
	finalCapture, err := base.finalDesktopCapture()
	if err != nil {
		return bad()
	}
	kill, ipv6, lan := "off", "on", true
	for position, node := range base.nodes {
		var capture nodeChainImportedDevicePolicy
		var err error
		if base.registered != nil && base.registered.imports[position] != nil {
			m := base.registered.imports[position]
			meta, e := m.policy.DesktopCapture()
			err = e
			capture.KillSwitchPolicy, capture.IPv6Mode, capture.HomeLANAccess = meta.KillSwitchPolicy, meta.IPv6Mode, meta.HomeLANAccess
		} else if imported := base.importedSSMemberAt(position); imported != nil {
			capture, err = imported.devicePolicy()
		} else if position == base.importedMiddlePosition() && base.openVPNMiddle != nil {
			capture, err = base.openVPNMiddle.devicePolicy()
		} else {
			var paired NodeDesktopCapture
			paired, err = node.DesktopCapture()
			capture.KillSwitchPolicy, capture.IPv6Mode, capture.HomeLANAccess = paired.KillSwitchPolicy, paired.IPv6Mode, paired.HomeLANAccess
		}
		if err != nil {
			return bad()
		}
		if capture.KillSwitchPolicy == "always" || kill == "off" && capture.KillSwitchPolicy == "on-connect" {
			kill = capture.KillSwitchPolicy
		}
		if capture.IPv6Mode == "off" {
			ipv6 = "off"
		}
		lan = lan && capture.HomeLANAccess
	}
	if base.registered != nil {
		if projected == nil || projected.registered == nil || projected.validateCapture() != nil || base.validateCapture() != nil || base.sourceSHA != projected.sourceSHA {
			return bad()
		}
		return captureDesktopNodeChainGraphWithCompleteProxy(base.config, projected.config, projected.proofs, projected.dns, base.physical, finalCapture, kill, ipv6, lan, nil, base)
	}
	if base.pairedProxyEntry != nil {
		if projected == nil || base.validateCapture() != nil || projected.validateCapture() != nil ||
			!base.pairedProxyEntry.current(base) || !projected.pairedProxyEntry.current(projected) ||
			base.sourceJSON != projected.sourceJSON || base.sourceSHA != projected.sourceSHA ||
			!reflect.DeepEqual(base.proofs, projected.proofs) || !nodeChainSamePhysical(base.physical, projected.physical) {
			return bad()
		}
		return captureDesktopNodeChainGraphWithCompleteProxy(base.config, projected.config, projected.proofs, projected.dns, base.physical, finalCapture, kill, ipv6, lan, nil, base)
	}
	return captureDesktopNodeChainGraph(base.config, projected.config, projected.proofs, projected.dns, base.physical, finalCapture, kill, ipv6, lan)
}

// The original and typed SOCKS desktop families share this private traversal.
// Neither a selected proof nor application DNS can add a physical tuple.
func captureDesktopNodeChainGraph(originalConfig, projectedConfig string, proofs []NodeChainProof, dnsCapture NodeChainDNSCapture, physical []PhysicalEgress, finalCapture NodeDesktopCapture, kill, ipv6 string, lan bool) (DesktopPhysicalCapture, string, bool, error) {
	return captureDesktopNodeChainGraphWithCONNECT(originalConfig, projectedConfig, proofs, dnsCapture, physical, finalCapture, kill, ipv6, lan, nil)
}

// Only a sealed CONNECT constructor can supply its final UoT capability. The
// ordinary physical scanner remains closed to inline or caller-supplied UoT.
func captureDesktopNodeChainGraphWithCONNECT(originalConfig, projectedConfig string, proofs []NodeChainProof, dnsCapture NodeChainDNSCapture, physical []PhysicalEgress, finalCapture NodeDesktopCapture, kill, ipv6 string, lan bool, original *NodeChainCONNECTSource) (DesktopPhysicalCapture, string, bool, error) {
	return captureDesktopNodeChainGraphWithCompleteProxy(originalConfig, projectedConfig, proofs, dnsCapture, physical, finalCapture, kill, ipv6, lan, original, nil)
}

func captureDesktopNodeChainGraphWithCompleteProxy(originalConfig, projectedConfig string, proofs []NodeChainProof, dnsCapture NodeChainDNSCapture, physical []PhysicalEgress, finalCapture NodeDesktopCapture, kill, ipv6 string, lan bool, original *NodeChainCONNECTSource, complete *NodeChain) (DesktopPhysicalCapture, string, bool, error) {
	bad := func() (DesktopPhysicalCapture, string, bool, error) {
		return DesktopPhysicalCapture{}, "", false, desktopNodeChainPolicyError
	}
	if len(proofs) < 2 || len(proofs) > NodeChainExtendedLocalMaximumNodes || (complete == nil || complete.registered == nil) && len(proofs) > NodeChainMaximumNodes && !extendedLocalProofs(proofs) && !extendedPairedLocalProofs(proofs) && !pairedHysteriaLocalProofs(proofs) && !pairedProxyEntryLocalProofs(proofs) {
		return bad()
	}
	var graph map[string]any
	if exactJSON([]byte(projectedConfig), &graph, 4<<20) != nil {
		return bad()
	}
	graph["route"].(map[string]any)["final"] = proofs[len(proofs)-1].Tag
	projection, err := json.Marshal(graph)
	if err != nil {
		return bad()
	}
	var connect nodeChainCapturedTransportProof
	if original != nil {
		if original.config != originalConfig || !reflect.DeepEqual(original.metadata.Proofs, proofs) {
			return bad()
		}
		connect, err = desktopNodeChainCONNECTPhysicalProof(original, string(projection))
		if err != nil {
			return bad()
		}
	}
	aggregateProxy := complete != nil
	if aggregateProxy && (original != nil || complete.validateCapture() != nil || complete.registered == nil && !complete.pairedProxyEntry.current(complete) ||
		complete.config != originalConfig || !reflect.DeepEqual(complete.proofs, proofs) || !nodeChainSamePhysical(complete.physical, physical)) {
		return bad()
	}
	var projections [][]PhysicalEgress
	collector := &externalDesktopRecorder{families: map[string]string{}, roots: map[string]*ExternalDesktopPhysicalRoot{}, bootstrap: map[string]ExternalDesktopDNS{}}
	traversal, err := parseCapturedEgressGraph(string(projection), connect)
	if err != nil {
		return bad()
	}
	for _, proof := range proofs {
		nets := []string{"tcp", "udp"}
		if complete != nil && complete.registered != nil && (proof.Mode == "http-connect" || proof.Mode == "https-connect") {
			nets = []string{"tcp"}
		}
		tuples, err := traversal.physical(nets, collector, proof.Tag, false)
		if err != nil || !aggregateProxy && !nodeChainSamePhysical(tuples, physical) {
			return bad()
		}
		if aggregateProxy {
			projections = append(projections, tuples)
		}
	}
	if complete != nil && complete.registered != nil {
		if !registeredRootCoverage(projections, physical) {
			return bad()
		}
	} else if aggregateProxy {
		if _, err = nodeChainPairedProxyPhysical(projections, physical, len(proofs)); err != nil {
			return bad()
		}
	}
	selectedDetour := proofs[len(proofs)-1].Tag
	if (externalFinalProofs(proofs) || complete != nil && complete.HasRegisteredPublicFinal()) && finalCapture.SelectedDNS.Mode == "home" {
		selectedDetour = proofs[0].Tag
	}
	selectedFound := false
	servers := graph["dns"].(map[string]any)["servers"].([]any)
	for _, raw := range servers {
		server := raw.(map[string]any)
		if server["tag"] != dnsCapture.ResolverTag {
			continue
		}
		primary := selectedDNSPrimary(servers, server, selectedDetour)
		if selectedFound || primary == nil ||
			desktopExternalObjectDigest(server) != dnsCapture.ResolverSHA256 ||
			collector.dns(ExternalDNSTag, primary, false, false, finalCapture.SelectedDNS.Port) != nil {
			return bad()
		}
		collector.selected.ConfigSHA256 = dnsCapture.ResolverSHA256
		collector.selected.Tag, collector.selected.Mode, selectedFound = dnsCapture.ResolverTag, finalCapture.SelectedDNS.Mode, true
	}
	if !selectedFound || len(collector.roots) == 0 || len(collector.roots) > 32 {
		return bad()
	}
	var baseGraph map[string]any
	if exactJSON([]byte(originalConfig), &baseGraph, 4<<20) != nil {
		return bad()
	}
	configured, err := mtuNumber(baseGraph["inbounds"].([]any)[0].(map[string]any)["mtu"])
	if err != nil {
		return bad()
	}
	result := DesktopPhysicalCapture{TUNTag: dnsCapture.TUNTag, IPv6Mode: ipv6, ConfiguredMTU: configured, SelectedDNS: collector.selected}
	for _, bootstrap := range collector.bootstrap {
		result.BootstrapDNS = append(result.BootstrapDNS, bootstrap)
	}
	sort.Slice(result.BootstrapDNS, func(i, j int) bool { return result.BootstrapDNS[i].Tag < result.BootstrapDNS[j].Tag })
	for _, root := range collector.roots {
		sort.Strings(root.Networks)
		sortPhysicalEgress(root.Destinations)
		result.PhysicalRoots = append(result.PhysicalRoots, *root)
	}
	sort.Slice(result.PhysicalRoots, func(i, j int) bool {
		if result.PhysicalRoots[i].Family != result.PhysicalRoots[j].Family {
			return result.PhysicalRoots[i].Family < result.PhysicalRoots[j].Family
		}
		return result.PhysicalRoots[i].Tag < result.PhysicalRoots[j].Tag
	})
	for _, tuple := range physical {
		address, err := netip.ParseAddr(tuple.Host)
		if err == nil && address.IsPrivate() {
			result.PrivateDestinations = append(result.PrivateDestinations, tuple)
		}
	}
	return result, kill, lan, nil
}

func (p *DesktopNodeChainPolicy) currentSeal() string {
	if p == nil || p.chain == nil {
		return ""
	}
	return desktopExternalObjectDigest(struct {
		Domain   string                   `json:"domain"`
		Chain    string                   `json:"chain_seal"`
		Metadata DesktopNodeChainMetadata `json:"metadata"`
	}{"routervpn-desktop-node-chain-plan-v1", p.chain.captureSeal(), p.metadata})
}

func (p *DesktopNodeChainPolicy) validatedCapture() (DesktopPhysicalCapture, error) {
	if p == nil || p.original == nil || p.chain == nil || p.derivation == nil {
		return DesktopPhysicalCapture{}, desktopNodeChainPolicyError
	}
	d := p.derivation
	// Exact constructor identities and original seals prevent a copied policy,
	// replacement source or coherently re-sealed graph from borrowing this result.
	if d.owner != p || d.original != p.original || d.chain != p.chain || d.inputs != p.inputs ||
		d.originalSeal == "" || d.originalSeal != p.original.seal || d.chainSeal != p.chain.seal ||
		d.policySeal != p.seal || p.currentSeal() != p.seal ||
		p.original.validateCapture() != nil || p.chain.validateCapture() != nil ||
		p.metadata.Schema != 1 || p.metadata.ConfigSHA256 != p.chain.ConfigSHA256() ||
		p.metadata.OriginalSourceSHA256 != p.chain.SourceSHA256() ||
		d.captureSHA256 == "" || externalDigest([]byte(d.captureJSON)) != d.captureSHA256 {
		return DesktopPhysicalCapture{}, desktopNodeChainPolicyError
	}
	// Decode a fresh value so nested DNS query pointers, root slices and private
	// destinations never alias the constructor result or another reader.
	var capture DesktopPhysicalCapture
	if json.Unmarshal([]byte(d.captureJSON), &capture) != nil {
		return DesktopPhysicalCapture{}, desktopNodeChainPolicyError
	}
	return capture, nil
}

func (p *DesktopNodeChainPolicy) Validate() error {
	_, err := p.validatedCapture()
	return err
}

func (p *DesktopNodeChainPolicy) ReadValidated() (string, DesktopNodeChainMetadata, DesktopPhysicalCapture, error) {
	capture, err := p.validatedCapture()
	if err != nil {
		return "", DesktopNodeChainMetadata{}, DesktopPhysicalCapture{}, err
	}
	return p.chain.config, p.metadata.clone(), capture, nil
}

func (meta DesktopNodeChainMetadata) clone() DesktopNodeChainMetadata {
	if meta.ExternalFinal != nil {
		final := *meta.ExternalFinal
		meta.ExternalFinal = &final
	}
	meta.Prefixes = slices.Clone(meta.Prefixes)
	meta.Roots = slices.Clone(meta.Roots)
	return meta
}

// DesktopNodeChainLaunchCapture is one validated immutable launch observation.
// Original retains constructor identity; callers must compare its exact pointer.
// It grants no readiness, physical ownership, or lifetime authority.
type DesktopNodeChainLaunchCapture struct {
	Config   string
	Metadata DesktopNodeChainMetadata
	Physical DesktopPhysicalCapture
	Original *NodeChain
	Input    string
}

func (p *DesktopNodeChainPolicy) ReadValidatedLaunch() (DesktopNodeChainLaunchCapture, error) {
	config, metadata, physical, err := p.ReadValidated()
	if err != nil {
		return DesktopNodeChainLaunchCapture{}, err
	}
	input, err := p.chain.LaunchInput()
	if err != nil {
		return DesktopNodeChainLaunchCapture{}, err
	}
	return DesktopNodeChainLaunchCapture{config, metadata, physical, p.original, input}, nil
}

func (p *DesktopNodeChainPolicy) Config() string {
	if p.Validate() != nil {
		return ""
	}
	return p.chain.config
}

func (p *DesktopNodeChainPolicy) NodeChain() *NodeChain {
	if p.Validate() != nil {
		return nil
	}
	return p.chain
}

func (p *DesktopNodeChainPolicy) OriginalChain() *NodeChain {
	if p.Validate() != nil {
		return nil
	}
	return p.original
}

func (p *DesktopNodeChainPolicy) Metadata() DesktopNodeChainMetadata {
	_, meta, _, err := p.ReadValidated()
	if err != nil {
		return DesktopNodeChainMetadata{}
	}
	return meta
}

func (*DesktopNodeChainPolicy) desktopPhysicalPolicy() {}

func (p *DesktopNodeChainPolicy) PhysicalReadValidated() (string, DesktopPhysicalMetadata, DesktopPhysicalCapture, error) {
	config, meta, capture, err := p.ReadValidated()
	if err != nil {
		return "", DesktopPhysicalMetadata{}, DesktopPhysicalCapture{}, err
	}
	return config, DesktopPhysicalMetadata{Kind: "node-chain", SessionID: meta.SessionID, TargetOS: meta.TargetOS,
		SourceSHA256: meta.SourceSHA256, ConfigSHA256: meta.ConfigSHA256,
		ProfileID: meta.ProfileID, NodeID: meta.NodeID, Mode: meta.Mode, StartLayer: meta.StartLayer,
		KillSwitchPolicy: meta.KillSwitchPolicy, IPv6Mode: meta.IPv6Mode, HomeLANAccess: meta.HomeLANAccess, AppTCP: meta.AppTCP, RestoredMTU: meta.RestoredMTU, DeviceFixedMTU: meta.DeviceFixedMTU, DeviceRevision: meta.DeviceRevision}, capture, nil
}

// ParseDesktopNodeChainLaunchInput is the child-side typed authority parser.
// It does not project an already-derived chain a second time or adopt caller
// supplied graph bytes. The embedded source and derivation receipt must agree.
func ParseDesktopNodeChainLaunchInput(input string) (*DesktopNodeChainPolicy, error) {
	chain, policy, err := parseNodeChainLaunchInput(input)
	if err != nil || chain == nil || policy == nil || policy.chain != chain ||
		chain.projection.Kind != nodeChainDesktopPhysicalKind {
		return nil, desktopNodeChainPolicyError
	}
	actual, err := policy.chain.LaunchInput()
	if err != nil || actual != input {
		return nil, desktopNodeChainPolicyError
	}
	return policy, nil
}

package mobilemultihop

import (
	"encoding/json"
	"errors"
	"reflect"
)

// DesktopNodeChainCONNECTMetadata is distinct from generic ordered admission.
// Its physical owner hash binds the target/session and the complete original
// typed source; the runtime still proves the unchanged original prefix IDs.
type DesktopNodeChainCONNECTMetadata struct {
	Kind string `json:"kind"`
	DesktopNodeChainMetadata
}

type DesktopNodeChainCONNECTPolicy struct {
	original   *NodeChainCONNECTSource
	native     *NodeChainCONNECTSource
	metadata   DesktopNodeChainCONNECTMetadata
	inputs     desktopNodePolicyInputs
	seal       string
	derivation *desktopNodeChainCONNECTDerivation
}

// Retain only the complete constructor's immutable physical derivation. Every
// observation still checks the exact original/native owners and their captured
// inputs. This receipt grants no live proof, process or protection authority.
type desktopNodeChainCONNECTDerivation struct {
	owner                                *DesktopNodeChainCONNECTPolicy
	original, native                     *NodeChainCONNECTSource
	binding                              *nodeChainCONNECTDesktopBinding
	inputs                               desktopNodePolicyInputs
	originalSeal, nativeSeal, policySeal string
	captureJSON, captureSHA256           string
}

// This private binding is created only by the typed desktop derivation.
// It does not make arbitrary graph bytes a NodeChainCONNECTSource.
type nodeChainCONNECTDesktopBinding struct {
	original       *NodeChainCONNECTSource
	projection     nodeChainProjection
	metadata       DesktopNodeChainCONNECTMetadata
	nativeMetadata NodeChainCONNECTSourceMetadata
	seal           string
}

var desktopNodeChainCONNECTPolicyError = errors.New("desktop CONNECT path requires its exact original source and captured physical owner")

func NewDesktopNodeChainCONNECTPolicy(original *NodeChainCONNECTSource, sessionID, targetOS string, restoredMTU int) (*DesktopNodeChainCONNECTPolicy, error) {
	return NewDesktopNodeChainCONNECTPolicyWithDevicePreference(original, sessionID, targetOS, restoredMTU, "", 0)
}
func NewDesktopNodeChainCONNECTPolicyWithDevicePreference(original *NodeChainCONNECTSource, sessionID, targetOS string, restoredMTU int, revision string, fixed int) (*DesktopNodeChainCONNECTPolicy, error) {
	policy, _, err := deriveDesktopNodeChainCONNECTPolicy(original, desktopNodePolicyInputs{sessionID: sessionID, targetOS: targetOS, restoredMTU: restoredMTU, deviceRevision: revision, deviceFixed: fixed})
	if err != nil || policy.Validate() != nil {
		return nil, desktopNodeChainCONNECTPolicyError
	}
	return policy, nil
}

func deriveDesktopNodeChainCONNECTPolicy(original *NodeChainCONNECTSource, inputs desktopNodePolicyInputs) (*DesktopNodeChainCONNECTPolicy, DesktopPhysicalCapture, error) {
	bad := func() (*DesktopNodeChainCONNECTPolicy, DesktopPhysicalCapture, error) {
		return nil, DesktopPhysicalCapture{}, desktopNodeChainCONNECTPolicyError
	}
	if original == nil || original.desktop != nil || original.validate() != nil ||
		!desktopExternalSessionID.MatchString(inputs.sessionID) ||
		inputs.targetOS != "linux" && inputs.targetOS != "windows" && inputs.targetOS != "darwin" {
		return bad()
	}
	config, originalMeta, err := original.ReadValidated()
	if err != nil || len(originalMeta.Proofs) != len(original.pair.nodes)+1 || len(originalMeta.Devices) != len(originalMeta.Proofs) {
		return bad()
	}
	sourceConfig := config
	if inputs.deviceRevision != "" || inputs.deviceFixed != 0 {
		runtime, err := NewNodeChainCONNECTRuntime(original)
		if err != nil {
			return bad()
		}
		sourceConfig, err = projectOrderedDeviceTUN(runtime.chain, config, original.pair.nodes[len(original.pair.nodes)-1].profile, inputs)
		if err != nil {
			return bad()
		}
	}
	projectedConfig, err := projectNodeChainTUN(sourceConfig, original.pair.nodes[len(original.pair.nodes)-1].profile, inputs.targetOS, inputs.restoredMTU)
	if err != nil {
		return bad()
	}
	finalCapture, err := original.pair.nodes[len(original.pair.nodes)-1].DesktopCapture()
	if err != nil {
		return bad()
	}
	kill, ipv6, lan := "off", "on", true
	for position, device := range originalMeta.Devices {
		if device.Position != position || device.ProfileID != originalMeta.Proofs[position].ProfileID {
			return bad()
		}
		if device.KillSwitchPolicy == "always" || kill == "off" && device.KillSwitchPolicy == "on-connect" {
			kill = device.KillSwitchPolicy
		}
		if device.IPv6Mode == "off" {
			ipv6 = "off"
		}
		lan = lan && device.HomeLANAccess
	}
	capture, kill, lan, err := captureDesktopNodeChainGraphWithCONNECT(config, projectedConfig, originalMeta.Proofs, originalMeta.DNS, originalMeta.Physical, finalCapture, kill, ipv6, lan, original)
	if err != nil || (kill != "always" && kill != "on-connect" && !(kill == "off" && (inputs.targetOS == "linux" || inputs.targetOS == "windows" || inputs.targetOS == "darwin"))) {
		return bad()
	}
	var originalGraph, graph map[string]any
	if exactJSON([]byte(config), &originalGraph, 4<<20) != nil ||
		exactJSON([]byte(projectedConfig), &graph, 4<<20) != nil {
		return bad()
	}
	oldTUN := originalGraph["inbounds"].([]any)[0].(map[string]any)
	tun := graph["inbounds"].([]any)[0].(map[string]any)
	encodedMeta, err := json.Marshal(originalMeta)
	if err != nil {
		return bad()
	}
	final := originalMeta.Proofs[len(originalMeta.Proofs)-1]
	meta := DesktopNodeChainCONNECTMetadata{
		Kind: "routervpn-desktop-node-chain-connect",
		DesktopNodeChainMetadata: DesktopNodeChainMetadata{
			Schema: 1, SessionID: inputs.sessionID, TargetOS: inputs.targetOS,
			OriginalSourceSHA256: originalMeta.SourceSHA256, OriginalConfigSHA256: originalMeta.ConfigSHA256,
			OriginalMetadataSHA256: externalDigest(encodedMeta), OriginalCaptureSHA256: externalDigest([]byte(original.sourceJSON)),
			ProfileID: final.ProfileID, NodeID: final.NodeID, Mode: final.Mode, StartLayer: final.StartLayer,
			FinalTag: final.Tag, TUNTag: capture.TUNTag, Prefixes: originalMeta.Proofs,
			OriginalTUNSHA256: desktopExternalObjectDigest(oldTUN), DerivedTUNSHA256: desktopExternalObjectDigest(tun),
			KillSwitchPolicy: kill, IPv6Mode: capture.IPv6Mode, HomeLANAccess: lan, RestoredMTU: inputs.restoredMTU, DeviceRevision: inputs.deviceRevision, DeviceFixedMTU: inputs.deviceFixed,
		},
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
				desktopExternalObjectDigest(value) != root.ConfigSHA256 || root.DynamicSOCKSUDP {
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
	apps, appErr := desktopAppProfile(append(original.pair.desktopAppProfiles(), original.middle.selection.Profile)...)
	if appErr != nil {
		return bad()
	}
	meta.AppTCP = apps != nil
	meta.SourceSHA256 = desktopExternalObjectDigest(struct {
		Domain string                          `json:"domain"`
		Policy DesktopNodeChainCONNECTMetadata `json:"policy"`
	}{"routervpn-desktop-node-chain-connect-source-v1", meta})
	if !proofID.MatchString(meta.SourceSHA256) {
		return bad()
	}
	for index, root := range physical {
		root["detour"] = DesktopNodePhysicalTag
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
	if adaptDesktopAppRouting(graph, apps, meta.TargetOS, meta.SessionID, meta.SourceSHA256, meta.TUNTag, DesktopNodePhysicalTag, meta.KillSwitchPolicy) != nil {
		return bad()
	}
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return bad()
	}
	meta.ConfigSHA256 = externalDigest(raw)
	projection := nodeChainProjection{
		TargetOS: inputs.targetOS, RestoredMTU: inputs.restoredMTU, DeviceRevision: inputs.deviceRevision, DeviceFixedMTU: inputs.deviceFixed,
		Kind: nodeChainDesktopPhysicalKind, SessionID: inputs.sessionID,
		PhysicalSourceSHA256: meta.SourceSHA256, BaseConfigSHA256: externalDigest([]byte(projectedConfig)),
	}
	if meta.AppTCP {
		projection.AppRoutingSHA256, err = desktopAppProjection(graph, false)
		if err != nil {
			return bad()
		}
	}
	mtu, err := nodeChainProjectedMTUPlan(string(raw), originalMeta.Proofs, projection)
	if err != nil {
		return bad()
	}
	nativeMeta := originalMeta
	nativeMeta.ConfigSHA256, nativeMeta.DNS.ConfigSHA256, nativeMeta.MTU = meta.ConfigSHA256, meta.ConfigSHA256, mtu
	binding := &nodeChainCONNECTDesktopBinding{original: original, projection: projection, metadata: meta, nativeMetadata: nativeMeta}
	binding.seal = binding.currentSeal()
	native := &NodeChainCONNECTSource{
		sourceJSON: original.sourceJSON, config: string(raw), pair: original.pair, middle: original.middle,
		metadata: nativeMeta, desktop: binding,
	}
	native.seal = native.digest()
	if native.retainIntegrity() != nil {
		return bad()
	}
	policy := &DesktopNodeChainCONNECTPolicy{original: original, native: native, metadata: meta, inputs: inputs}
	policy.seal = policy.currentSeal()
	captureJSON, err := json.Marshal(capture)
	if err != nil {
		return bad()
	}
	policy.derivation = &desktopNodeChainCONNECTDerivation{
		owner: policy, original: original, native: native, binding: binding, inputs: inputs,
		originalSeal: original.seal, nativeSeal: native.seal, policySeal: policy.seal,
		captureJSON: string(captureJSON), captureSHA256: externalDigest(captureJSON),
	}
	return policy, capture, nil
}

func (b *nodeChainCONNECTDesktopBinding) currentSeal() string {
	if b == nil || b.original == nil {
		return ""
	}
	raw, err := json.Marshal([]any{"routervpn-connect-desktop-binding-v1", b.original.seal, b.projection, b.metadata, b.nativeMetadata})
	if err != nil {
		return ""
	}
	return externalDigest(raw)
}

func (b *nodeChainCONNECTDesktopBinding) validate(source *NodeChainCONNECTSource) error {
	if b == nil || b.original == nil || b.original.desktop != nil || b.original.validate() != nil ||
		source == nil || source.desktop != b || b.seal == "" || b.currentSeal() != b.seal ||
		source.sourceJSON != b.original.sourceJSON || source.pair != b.original.pair || source.middle != b.original.middle ||
		b.metadata.Kind != "routervpn-desktop-node-chain-connect" || b.metadata.Schema != 1 ||
		b.metadata.OriginalSourceSHA256 != b.original.metadata.SourceSHA256 ||
		b.metadata.OriginalConfigSHA256 != b.original.metadata.ConfigSHA256 ||
		b.metadata.ConfigSHA256 != externalDigest([]byte(source.config)) ||
		b.projection.PhysicalSourceSHA256 != b.metadata.SourceSHA256 ||
		b.projection.SessionID != b.metadata.SessionID || b.projection.TargetOS != b.metadata.TargetOS ||
		b.projection.RestoredMTU != b.metadata.RestoredMTU || b.projection.DeviceRevision != b.metadata.DeviceRevision || b.projection.DeviceFixedMTU != b.metadata.DeviceFixedMTU {
		return desktopNodeChainCONNECTPolicyError
	}
	// The complete graph/MTU derivation was validated before this private
	// binding was sealed. Observation keeps that exact receipt; it does not
	// repeatedly recompile all prefixes inside an owned caller deadline.
	if !reflect.DeepEqual(source.metadata, b.nativeMetadata) {
		return desktopNodeChainCONNECTPolicyError
	}
	return nil
}

func (p *NodeChainCONNECTSource) runtimeProjection() nodeChainProjection {
	if p != nil && p.desktop != nil {
		return p.desktop.projection
	}
	return nodeChainProjection{}
}

func (p *NodeChainCONNECTSource) originalConfigSHA256() string {
	if p != nil && p.desktop != nil {
		return p.desktop.original.metadata.ConfigSHA256
	}
	if p == nil {
		return ""
	}
	return p.metadata.ConfigSHA256
}

func (p *DesktopNodeChainCONNECTPolicy) currentSeal() string {
	if p == nil || p.original == nil || p.native == nil {
		return ""
	}
	// The derived native source keeps an independent copy of its complete
	// metadata. Only an exact original derivation can reuse the canonical seal.
	if d, i := p.derivation, p.native.integrity; d != nil && i != nil && d.owner == p && d.original == p.original && d.native == p.native &&
		d.originalSeal == p.original.seal && d.nativeSeal == p.native.seal && i.owner == p.native && i.desktop != nil && i.desktop == p.native.desktop &&
		p.metadata.Kind == i.binding.metadata.Kind && sameDesktopNodeChainMetadata(p.metadata.DesktopNodeChainMetadata, i.binding.metadata.DesktopNodeChainMetadata) {
		return d.policySeal
	}
	return desktopExternalObjectDigest([]any{"routervpn-desktop-node-chain-connect-plan-v1", p.original.seal, p.native.seal, p.metadata})
}

func (p *DesktopNodeChainCONNECTPolicy) validatedCapture() (DesktopPhysicalCapture, error) {
	if p == nil || p.original == nil || p.native == nil || p.derivation == nil {
		return DesktopPhysicalCapture{}, desktopNodeChainCONNECTPolicyError
	}
	d := p.derivation
	// Constructor identities and initial seals reject copied policies, identical
	// replacement sources and coherently re-sealed data. No reader can refresh
	// this receipt; child launch parsing repeats the complete constructor.
	if d.owner != p || d.original != p.original || d.native != p.native ||
		d.binding == nil || d.binding != p.native.desktop || d.inputs != p.inputs ||
		d.originalSeal == "" || d.originalSeal != p.original.seal ||
		d.nativeSeal != p.native.seal || d.policySeal != p.seal || p.currentSeal() != p.seal ||
		p.native.validate() != nil ||
		p.native.desktop.original != p.original ||
		d.captureSHA256 == "" || externalDigest([]byte(d.captureJSON)) != d.captureSHA256 {
		return DesktopPhysicalCapture{}, desktopNodeChainCONNECTPolicyError
	}
	// A fresh decode prevents nested DNS query pointers, destination slices and
	// physical roots from aliasing either another reader or the retained result.
	var capture DesktopPhysicalCapture
	if json.Unmarshal([]byte(d.captureJSON), &capture) != nil {
		return DesktopPhysicalCapture{}, desktopNodeChainCONNECTPolicyError
	}
	return capture, nil
}

func (p *DesktopNodeChainCONNECTPolicy) Validate() error {
	_, err := p.validatedCapture()
	return err
}

func (p *DesktopNodeChainCONNECTPolicy) ReadValidated() (string, DesktopNodeChainCONNECTMetadata, DesktopPhysicalCapture, error) {
	capture, err := p.validatedCapture()
	if err != nil {
		return "", DesktopNodeChainCONNECTMetadata{}, DesktopPhysicalCapture{}, err
	}
	meta := p.metadata
	meta.DesktopNodeChainMetadata = meta.DesktopNodeChainMetadata.clone()
	return p.native.config, meta, capture, nil
}

// DesktopNodeChainCONNECTLaunchCapture keeps the distinct typed constructor and
// one fully validated launch observation. It contains no live proof or owner.
type DesktopNodeChainCONNECTLaunchCapture struct {
	Config   string
	Metadata DesktopNodeChainCONNECTMetadata
	Physical DesktopPhysicalCapture
	Original *NodeChainCONNECTSource
	Input    string
}

func (p *DesktopNodeChainCONNECTPolicy) ReadValidatedLaunch() (DesktopNodeChainCONNECTLaunchCapture, error) {
	config, metadata, physical, err := p.ReadValidated()
	if err != nil {
		return DesktopNodeChainCONNECTLaunchCapture{}, err
	}
	input, err := p.launchInputValidated()
	if err != nil {
		return DesktopNodeChainCONNECTLaunchCapture{}, err
	}
	return DesktopNodeChainCONNECTLaunchCapture{config, metadata, physical, p.original, input}, nil
}

// NativeSource retains the typed constructor object for the actual local CONNECT
// registry and opaque proof/MTU runtime. It never returns a generic NodeChain.
func (p *DesktopNodeChainCONNECTPolicy) NativeSource() (*NodeChainCONNECTSource, error) {
	if p.Validate() != nil {
		return nil, desktopNodeChainCONNECTPolicyError
	}
	return p.native, nil
}

func (p *DesktopNodeChainCONNECTPolicy) Config() string {
	config, _, _, err := p.ReadValidated()
	if err != nil {
		return ""
	}
	return config
}

func (p *DesktopNodeChainCONNECTPolicy) OriginalSource() (*NodeChainCONNECTSource, error) {
	if p.Validate() != nil {
		return nil, desktopNodeChainCONNECTPolicyError
	}
	return p.original, nil
}

func (*DesktopNodeChainCONNECTPolicy) desktopPhysicalPolicy() {}

func (p *DesktopNodeChainCONNECTPolicy) PhysicalReadValidated() (string, DesktopPhysicalMetadata, DesktopPhysicalCapture, error) {
	config, meta, capture, err := p.ReadValidated()
	if err != nil {
		return "", DesktopPhysicalMetadata{}, DesktopPhysicalCapture{}, err
	}
	return config, DesktopPhysicalMetadata{
		Kind: "node-chain-connect", SessionID: meta.SessionID, TargetOS: meta.TargetOS,
		SourceSHA256: meta.SourceSHA256, ConfigSHA256: meta.ConfigSHA256,
		ProfileID: meta.ProfileID, NodeID: meta.NodeID, Mode: meta.Mode, StartLayer: meta.StartLayer,
		KillSwitchPolicy: meta.KillSwitchPolicy, IPv6Mode: meta.IPv6Mode, HomeLANAccess: meta.HomeLANAccess, AppTCP: meta.AppTCP, RestoredMTU: meta.RestoredMTU, DeviceFixedMTU: meta.DeviceFixedMTU, DeviceRevision: meta.DeviceRevision,
	}, capture, nil
}

type desktopNodeChainCONNECTLaunch struct {
	Kind           string                          `json:"kind"`
	Schema         int                             `json:"schema"`
	OriginalSource string                          `json:"original_source"`
	Metadata       DesktopNodeChainCONNECTMetadata `json:"metadata"`
}

func (p *DesktopNodeChainCONNECTPolicy) LaunchInput() (string, error) {
	if p.Validate() != nil {
		return "", desktopNodeChainCONNECTPolicyError
	}
	return p.launchInputValidated()
}

// Called only immediately after this exact concrete policy's full validation.
func (p *DesktopNodeChainCONNECTPolicy) launchInputValidated() (string, error) {
	raw, err := json.Marshal(desktopNodeChainCONNECTLaunch{
		"routervpn-desktop-node-chain-connect", 1, p.original.sourceJSON, p.metadata,
	})
	if err != nil || len(raw) > NodeChainInputLimit {
		return "", desktopNodeChainCONNECTPolicyError
	}
	return string(raw), nil
}

func ParseDesktopNodeChainCONNECTLaunchInput(input string) (*DesktopNodeChainCONNECTPolicy, error) {
	var captured desktopNodeChainCONNECTLaunch
	if exactJSON([]byte(input), &captured, NodeChainInputLimit) != nil ||
		captured.Kind != "routervpn-desktop-node-chain-connect" || captured.Schema != 1 {
		return nil, desktopNodeChainCONNECTPolicyError
	}
	original, err := NewNodeChainCONNECTSource(captured.OriginalSource)
	if err != nil {
		return nil, err
	}
	meta := captured.Metadata
	policy, err := NewDesktopNodeChainCONNECTPolicyWithDevicePreference(original, meta.SessionID, meta.TargetOS, meta.RestoredMTU, meta.DeviceRevision, meta.DeviceFixedMTU)
	if err != nil {
		return nil, err
	}
	canonical, err := policy.LaunchInput()
	if err != nil || canonical != input {
		return nil, desktopNodeChainCONNECTPolicyError
	}
	return policy, nil
}

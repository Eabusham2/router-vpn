package mobilemultihop

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"reflect"
	"regexp"
	"strings"

	"router-vpn/internal/mobilemtu"
)

const (
	DesktopNodeNetworkType  = "routervpn-desktop-node-network"
	DesktopNodeNetworkTag   = "routervpn-node-network-owner"
	DesktopNodePhysicalType = "routervpn-desktop-node-physical"
	DesktopNodePhysicalTag  = "routervpn-node-physical-egress"
	DesktopAppTCPTag        = "routervpn-desktop-app-tcp"
)

type DesktopNodeRootMetadata struct {
	Family         string `json:"family"`
	Tag            string `json:"tag"`
	Type           string `json:"type"`
	OriginalSHA256 string `json:"original_sha256"`
	DerivedSHA256  string `json:"derived_sha256"`
}

// DesktopNodeMetadata binds the retained original compiler output and exact
// desktop adaptation. Its hashes describe bytes and captured identity; none is
// a successful node/DNS/MTU proof or a native socket capability.
type DesktopNodeMetadata struct {
	Schema                 int                       `json:"schema"`
	SessionID              string                    `json:"session_id"`
	TargetOS               string                    `json:"target_os"`
	SourceSHA256           string                    `json:"source_sha256"`
	ConfigSHA256           string                    `json:"config_sha256"`
	OriginalSourceSHA256   string                    `json:"original_source_sha256"`
	OriginalConfigSHA256   string                    `json:"original_config_sha256"`
	OriginalMetadataSHA256 string                    `json:"original_metadata_sha256"`
	OriginalCaptureSHA256  string                    `json:"original_capture_sha256"`
	ProfileID              string                    `json:"profile_id"`
	NodeID                 string                    `json:"node_id"`
	Mode                   string                    `json:"mode"`
	StartLayer             string                    `json:"start_layer"`
	FinalTag               string                    `json:"final_tag"`
	TUNTag                 string                    `json:"tun_tag"`
	OriginalTUNSHA256      string                    `json:"original_tun_sha256"`
	DerivedTUNSHA256       string                    `json:"derived_tun_sha256"`
	Roots                  []DesktopNodeRootMetadata `json:"roots"`
	KillSwitchPolicy       string                    `json:"kill_switch_policy"`
	IPv6Mode               string                    `json:"ipv6_mode"`
	HomeLANAccess          bool                      `json:"home_lan_access"`
	RestoredMTU            int                       `json:"restored_mtu,omitempty"`
	AppTCP                 bool                      `json:"app_tcp,omitempty"`
	DeviceRevision         string                    `json:"device_mtu_revision,omitempty"`
	DeviceFixedMTU         int                       `json:"device_fixed_mtu,omitempty"`
}

// DesktopNodePolicy derives only from a sealed NodeProfile. It is distinct from
// the direct ordinary-proxy DesktopExternalPolicy and never broadens that
// constructor. Native availability, retained kernel ownership and readiness are
// separately proved by the target host; there is no public metadata constructor.
type DesktopNodePolicy struct {
	original *NodeProfile
	config   string
	metadata DesktopNodeMetadata
	inputs   desktopNodePolicyInputs
	seal     string
}

type desktopNodePolicyInputs struct {
	sessionID      string
	targetOS       string
	restoredMTU    int
	deviceRevision string
	deviceFixed    int
}

var desktopNodePolicyError = errors.New("desktop Router node lower path requires its complete sealed native source")

func NewDesktopNodePolicy(original *NodeProfile, sessionID, targetOS string) (*DesktopNodePolicy, error) {
	return NewDesktopNodePolicyWithMTU(original, sessionID, targetOS, 0)
}

// NewDesktopNodePolicyWithMTU restores only a previously captured live system
// TUN value. Zero retains the original compiler's configured MTU and exact
// existing desktop bytes. A nonzero value is part of the new source identity,
// even when it equals the original. The caller must own the live readback and
// path; compilation neither measures a path nor proves that this value worked.
// The original profile, packet endpoint MTUs, private inputs and saved policy
// remain unchanged. Fixed and explicit Jumbo selections cannot be overridden.
func NewDesktopNodePolicyWithMTU(original *NodeProfile, sessionID, targetOS string, restoredMTU int) (*DesktopNodePolicy, error) {
	return NewDesktopNodePolicyWithDevicePreference(original, sessionID, targetOS, restoredMTU, "", 0)
}

// The device preference is a separately sealed, session-scoped input. Its
// exact source revision stays distinct from prior live TUN restoration.
func NewDesktopNodePolicyWithDevicePreference(original *NodeProfile, sessionID, targetOS string, restoredMTU int, revision string, fixed int) (*DesktopNodePolicy, error) {
	policy, err := deriveDesktopNodePolicy(original, desktopNodePolicyInputs{sessionID: sessionID, targetOS: targetOS, restoredMTU: restoredMTU, deviceRevision: revision, deviceFixed: fixed})
	if err != nil || policy.Validate() != nil {
		return nil, desktopNodePolicyError
	}
	return policy, nil
}

func deriveDesktopNodePolicy(original *NodeProfile, inputs desktopNodePolicyInputs) (*DesktopNodePolicy, error) {
	return deriveDesktopNodePolicyCapture(original, inputs, nil)
}

func deriveDesktopNodePolicyCapture(original *NodeProfile, inputs desktopNodePolicyInputs, captured *NodeDesktopCapture) (*DesktopNodePolicy, error) {
	sessionID, targetOS, restoredMTU := inputs.sessionID, inputs.targetOS, inputs.restoredMTU
	if original == nil || !desktopExternalSessionID.MatchString(sessionID) ||
		(targetOS != "linux" && targetOS != "windows" && targetOS != "darwin") {
		return nil, desktopNodePolicyError
	}
	capture, err := original.DesktopCapture()
	if err != nil || (capture.KillSwitchPolicy != "on-connect" && capture.KillSwitchPolicy != "always" && !(capture.KillSwitchPolicy == "off" && (targetOS == "windows" || targetOS == "linux" || targetOS == "darwin" && DesktopLinuxNodePhysicalGraphSupported(capture.Mode, capture.StartLayer)))) ||
		(capture.IPv6Mode != "on" && capture.IPv6Mode != "off") || !capture.UDPAvailable ||
		capture.FinalTag != "proxy" || len(capture.PhysicalRoots) == 0 || len(capture.PhysicalRoots) > 32 {
		return nil, desktopNodePolicyError
	}
	if inputs.deviceRevision != "" || inputs.deviceFixed != 0 {
		if restoredMTU != 0 || !desktopExternalSessionID.MatchString(inputs.deviceRevision) || inputs.deviceFixed < 1280 || inputs.deviceFixed > 9000 {
			return nil, desktopNodePolicyError
		}
		jumbo, err := externalJumboPreference(original.profile)
		if err != nil || jumbo && inputs.deviceFixed != 9000 {
			return nil, desktopNodePolicyError
		}
		plan, err := mobilemtu.NewDeviceFixedPlan(original.Config(), capture.ConfiguredMTU)
		if err != nil {
			return nil, err
		}
		if _, err := plan.Config(inputs.deviceFixed); err != nil {
			return nil, err
		}
	}
	if restoredMTU != 0 {
		if _, err := mtuNumber(float64(restoredMTU)); err != nil {
			return nil, desktopNodePolicyError
		}
		jumbo, err := externalJumboPreference(original.profile)
		if err != nil || capture.MTUPolicy == "fixed" && restoredMTU != capture.ConfiguredMTU ||
			jumbo && (capture.ConfiguredMTU != 9000 || restoredMTU != capture.ConfiguredMTU) {
			return nil, desktopNodePolicyError
		}
	}
	var graph map[string]any
	if exactJSON([]byte(original.Config()), &graph, 4<<20) != nil || graph == nil {
		return nil, desktopNodePolicyError
	}
	for _, family := range []string{"inbounds", "outbounds", "endpoints", "services"} {
		if raw, exists := graph[family]; exists {
			rows, ok := raw.([]any)
			if !ok {
				return nil, desktopNodePolicyError
			}
			for _, raw := range rows {
				value, ok := raw.(map[string]any)
				if !ok || value["tag"] == DesktopNodePhysicalTag || value["tag"] == DesktopNodeNetworkTag ||
					value["type"] == DesktopNodePhysicalType || value["type"] == DesktopNodeNetworkType || value["tag"] == DesktopAppTCPTag || value["type"] == DesktopAppTCPTag {
					return nil, desktopNodePolicyError
				}
			}
		}
	}
	ins, ok := graph["inbounds"].([]any)
	if !ok || len(ins) != 1 {
		return nil, desktopNodePolicyError
	}
	tun, ok := ins[0].(map[string]any)
	if !ok || tun["tag"] != capture.TUNTag || tun["type"] != "tun" {
		return nil, desktopNodePolicyError
	}
	meta := DesktopNodeMetadata{
		Schema: 1, SessionID: sessionID, TargetOS: targetOS,
		OriginalSourceSHA256: capture.SourceSHA256, OriginalConfigSHA256: capture.ConfigSHA256,
		OriginalMetadataSHA256: capture.MetadataSHA256, OriginalCaptureSHA256: capture.CaptureSHA256,
		ProfileID: capture.ProfileID, NodeID: capture.NodeID, Mode: capture.Mode, StartLayer: capture.StartLayer,
		FinalTag: capture.FinalTag, TUNTag: capture.TUNTag, OriginalTUNSHA256: desktopExternalObjectDigest(tun),
		KillSwitchPolicy: capture.KillSwitchPolicy, IPv6Mode: capture.IPv6Mode, HomeLANAccess: capture.HomeLANAccess,
		RestoredMTU: restoredMTU, DeviceRevision: inputs.deviceRevision, DeviceFixedMTU: inputs.deviceFixed,
	}
	appMode := predecessorText(original.profile, "split_tunnel_mode")
	meta.AppTCP = appMode != "" && appMode != "off"
	physical := make([]map[string]any, 0, len(capture.PhysicalRoots))
	for _, root := range capture.PhysicalRoots {
		if (root.Family != "endpoints" && root.Family != "outbounds") || root.DynamicSOCKSUDP ||
			!proofID.MatchString(root.ConfigSHA256) || len(root.Destinations) == 0 {
			return nil, desktopNodePolicyError
		}
		var found map[string]any
		rows, _ := graph[root.Family].([]any)
		for _, raw := range rows {
			value := raw.(map[string]any)
			if value["tag"] == root.Tag {
				if found != nil || value["type"] != root.Type || predecessorText(value, "detour") != "" ||
					desktopExternalObjectDigest(value) != root.ConfigSHA256 {
					return nil, desktopNodePolicyError
				}
				found = value
			}
		}
		if found == nil {
			return nil, desktopNodePolicyError
		}
		physical = append(physical, found)
		meta.Roots = append(meta.Roots, DesktopNodeRootMetadata{Family: root.Family, Tag: root.Tag, Type: root.Type, OriginalSHA256: root.ConfigSHA256})
	}
	// The pre-derivation source identity binds the complete original, session
	// and target before inserting owner objects. The final ConfigSHA256 binds
	// all adapted bytes without introducing a self-referential graph digest.
	meta.SourceSHA256 = desktopExternalObjectDigest(struct {
		Domain string              `json:"domain"`
		Policy DesktopNodeMetadata `json:"policy"`
	}{"routervpn-desktop-node-source-v1", meta})
	if !proofID.MatchString(meta.SourceSHA256) {
		return nil, desktopNodePolicyError
	}
	for index, root := range physical {
		root["detour"] = DesktopNodePhysicalTag
		meta.Roots[index].DerivedSHA256 = desktopExternalObjectDigest(root)
	}
	// Desktop naming is part of the sealed adaptation. A launcher must never
	// post-edit this graph to select a different interface or config identity.
	if targetOS == "darwin" {
		delete(tun, "interface_name")
	} else {
		tun["interface_name"] = "router-vpn"
	}
	if restoredMTU != 0 {
		tun["mtu"] = float64(restoredMTU)
	} else if inputs.deviceFixed != 0 {
		tun["mtu"] = float64(inputs.deviceFixed)
	}
	meta.DerivedTUNSHA256 = desktopExternalObjectDigest(tun)
	if err := adaptDesktopNodeDNS(graph, capture); err != nil {
		return nil, err
	}
	rows, _ := graph["outbounds"].([]any)
	graph["outbounds"] = append(rows, map[string]any{
		"type": DesktopNodePhysicalType, "tag": DesktopNodePhysicalTag,
		"session_id": sessionID, "source_sha256": meta.SourceSHA256,
	})
	if err := AdaptDesktopAppRouting(graph, original.profile, meta.TargetOS, meta.SessionID, meta.SourceSHA256, meta.TUNTag, DesktopNodePhysicalTag, meta.KillSwitchPolicy); err != nil {
		return nil, err
	}
	services, _ := graph["services"].([]any)
	graph["services"] = append(services, map[string]any{
		"type": DesktopNodeNetworkType, "tag": DesktopNodeNetworkTag,
		"session_id": sessionID, "source_sha256": meta.SourceSHA256,
	})
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return nil, desktopNodePolicyError
	}
	meta.ConfigSHA256 = externalDigest(raw)
	policy := &DesktopNodePolicy{original: original, config: string(raw), metadata: meta, inputs: inputs}
	policy.seal = policy.currentSeal()
	if policy.seal == "" {
		return nil, desktopNodePolicyError
	}
	if captured != nil {
		*captured = capture
	}
	return policy, nil
}

// Desktop app choices identify bundles, including their nested helper executables.
// The paired graph keeps normal DNS, private control and IPv6 rules ahead of app routing.
func ValidateDesktopAppChoices(target, mode string, apps []string) error {
	if mode == "" || mode == "off" {
		return nil
	}
	if target != "darwin" && target != "windows" && target != "linux" || mode != "exclude" && mode != "include" || len(apps) == 0 || len(apps) > 64 {
		return errors.New("per-app routing requires a supported desktop and one to 64 applications")
	}
	seen := make(map[string]bool)
	for _, app := range apps {
		key := app
		valid := path.IsAbs(app) && path.Clean(app) == app && strings.HasSuffix(app, ".app")
		if target == "linux" {
			valid = path.IsAbs(app) && path.Clean(app) == app && len(app) > 1
		}
		if target == "windows" {
			key = strings.ToLower(app)
			slashes := strings.ReplaceAll(key, "\\", "/")
			valid = len(slashes) > 3 && slashes[0] >= 'a' && slashes[0] <= 'z' && slashes[1:3] == ":/" && path.Clean(slashes) == slashes &&
				!strings.Contains(app, "/") && !strings.ContainsAny(app[2:], `<>:"|?*`) && strings.HasSuffix(key, ".exe")
		}
		if !valid || len(app) > 1024 || strings.ContainsAny(app, "\x00\r\n") || seen[key] {
			return errors.New("choose each installed application once by its full path")
		}
		seen[key] = true
	}
	return nil
}

// All nonempty application settings describe the one device TUN. Combining
// conflicting saved selections would silently change a member's policy.
func DesktopAppProfile(profiles ...map[string]any) (map[string]any, error) {
	var selected map[string]any
	for _, profile := range profiles {
		mode, ok := profile["split_tunnel_mode"].(string)
		if !ok && profile["split_tunnel_mode"] != nil {
			return nil, errors.New("desktop application mode requires a string")
		}
		if mode == "" || mode == "off" {
			continue
		}
		if selected != nil && (predecessorText(selected, "split_tunnel_mode") != mode || !reflect.DeepEqual(selected["split_tunnel_apps"], profile["split_tunnel_apps"])) {
			return nil, errors.New("ordered members have different saved application selections")
		}
		selected = profile
	}
	return selected, nil
}

func (c *NodeChain) desktopAppProfiles() []map[string]any {
	profiles := make([]map[string]any, 0, len(c.nodes))
	for position, node := range c.nodes {
		switch {
		case node != nil:
			profiles = append(profiles, node.profile)
		case c.registered != nil && c.registered.imports[position] != nil:
			profiles = append(profiles, c.registered.imports[position].selected.Profile)
		case c.importedSSMemberAt(position) != nil:
			profiles = append(profiles, c.importedSSMemberAt(position).selection.Profile)
		case c.openVPNMiddle != nil:
			profiles = append(profiles, c.openVPNMiddle.selection.Profile)
		}
	}
	return profiles
}

// The native socket broker enforces the same per-flow authority over each
// supported whole-device protection baseline.
func DesktopAppProtectionSupported(kill string) bool {
	return kill == "off" || kill == "on-connect" || kill == "always"
}

func DesktopAppChoices(profile map[string]any, target string) (string, []string, error) {
	mode, ok := profile["split_tunnel_mode"].(string)
	if !ok && profile["split_tunnel_mode"] != nil {
		return "", nil, desktopNodePolicyError
	}
	if mode == "" || mode == "off" {
		return mode, nil, nil
	}
	rawApps, _ := profile["split_tunnel_apps"].([]any)
	apps := make([]string, 0, len(rawApps))
	for _, value := range rawApps {
		app, ok := value.(string)
		if !ok {
			return "", nil, desktopNodePolicyError
		}
		apps = append(apps, app)
	}
	return mode, apps, ValidateDesktopAppChoices(target, mode, apps)
}

func AdaptDesktopAppRouting(graph, profile map[string]any, target, session, source, tun, physical, kill string) error {
	mode, apps, err := DesktopAppChoices(profile, target)
	if err != nil || len(apps) == 0 {
		return err
	}
	var patterns []string
	for _, app := range apps {
		pattern := "^" + regexp.QuoteMeta(app) + "/Contents/"
		if target == "linux" {
			pattern = "^" + regexp.QuoteMeta(app) + "$"
		}
		if target == "windows" {
			pattern = "(?i)^" + regexp.QuoteMeta(app) + "$"
		}
		patterns = append(patterns, pattern)
	}
	if !DesktopAppProtectionSupported(kill) {
		return desktopNodePolicyError
	}
	route, _ := graph["route"].(map[string]any)
	final := predecessorText(route, "final")
	rules, ok := route["rules"].([]any)
	outbounds, rowsOK := graph["outbounds"].([]any)
	if !ok || !rowsOK || final == "" || tun == "" || final == DesktopAppTCPTag {
		return desktopNodePolicyError
	}
	for _, row := range outbounds {
		out, ok := row.(map[string]any)
		if !ok || out["tag"] == DesktopAppTCPTag || out["type"] == DesktopAppTCPTag {
			return desktopNodePolicyError
		}
	}
	if mode == "include" {
		rules = append(rules, map[string]any{"inbound": tun, "network": []string{"tcp", "udp"}, "process_path_regex": patterns, "action": "route", "outbound": final})
		patterns = []string{`^/.+\.app/Contents/`}
		if target == "linux" {
			patterns = []string{`^/.+`}
		}
		if target == "windows" {
			patterns = []string{`(?i)^[a-z]:\\.+\.exe$`}
		}
	}
	route["rules"] = append(rules, map[string]any{"inbound": tun, "network": []string{"tcp", "udp"}, "process_path_regex": patterns, "action": "route", "outbound": DesktopAppTCPTag})
	graph["outbounds"] = append(outbounds, map[string]any{
		"type": DesktopAppTCPTag, "tag": DesktopAppTCPTag, "session_id": session,
		"source_sha256": source, "physical": physical, "tun": tun, "final": final, "mode": mode, "apps": apps,
	})
	return nil
}

func adaptDesktopNodeDNS(graph map[string]any, capture NodeDesktopCapture) error {
	return adaptDesktopPhysicalDNS(graph, capture.SelectedDNS, capture.BootstrapDNS)
}

func adaptDesktopPhysicalDNS(graph map[string]any, selectedDNS ExternalDesktopDNS, bootstrapDNS []ExternalDesktopDNS) error {
	dns, ok := graph["dns"].(map[string]any)
	if !ok {
		return desktopNodePolicyError
	}
	servers, ok := dns["servers"].([]any)
	if !ok {
		return desktopNodePolicyError
	}
	selected := false
	for _, raw := range servers {
		server, ok := raw.(map[string]any)
		if !ok {
			return desktopNodePolicyError
		}
		if server["tag"] == selectedDNS.Tag {
			if selected || selectedDNS.Physical || desktopExternalObjectDigest(server) != selectedDNS.ConfigSHA256 {
				return desktopNodePolicyError
			}
			selected = true
		}
	}
	if !selected {
		return desktopNodePolicyError
	}
	for _, bootstrap := range bootstrapDNS {
		if !bootstrap.Physical {
			continue
		}
		found := false
		for _, raw := range servers {
			server := raw.(map[string]any)
			if server["tag"] != bootstrap.Tag {
				continue
			}
			if found || bootstrap.Tag == selectedDNS.Tag || predecessorText(server, "detour") != "" ||
				desktopExternalObjectDigest(server) != bootstrap.ConfigSHA256 {
				return desktopNodePolicyError
			}
			server["detour"], found = DesktopNodePhysicalTag, true
		}
		if !found {
			return desktopNodePolicyError
		}
	}
	return nil
}

func (p *DesktopNodePolicy) currentSeal() string {
	if p == nil || p.original == nil || p.config == "" {
		return ""
	}
	return desktopExternalObjectDigest(struct {
		Domain   string              `json:"domain"`
		Config   string              `json:"config"`
		Metadata DesktopNodeMetadata `json:"metadata"`
	}{"routervpn-desktop-node-plan-v1", p.config, p.metadata})
}

func (p *DesktopNodePolicy) Validate() error {
	_, err := p.validatedCapture()
	return err
}

func (p *DesktopNodePolicy) validatedCapture() (NodeDesktopCapture, error) {
	var capture NodeDesktopCapture
	if p == nil || p.original == nil || p.seal == "" || p.currentSeal() != p.seal || p.metadata.Schema != 1 ||
		p.metadata.ConfigSHA256 != externalDigest([]byte(p.config)) {
		return capture, desktopNodePolicyError
	}
	// Rebuild from the retained constructor inputs. A matching recomputed hash
	// must not authorize caller-edited graph bytes, metadata or an MTU value
	// substituted after the original desktop capture. The fresh capture used by
	// this exact derivation can also serve the same synchronous read operation.
	derived, err := deriveDesktopNodePolicyCapture(p.original, p.inputs, &capture)
	if err != nil || derived.config != p.config || derived.seal != p.seal {
		return NodeDesktopCapture{}, desktopNodePolicyError
	}
	return capture, nil
}

// ReadValidated returns one coherent read of the complete original and desktop
// adaptation after the same full validation as Validate. It avoids repeating
// predecessor/graph derivation for each field in a synchronous preparation.
// Nothing is cached: every call rechecks the retained source and constructor
// inputs. Returned slices and nested capture data are fresh, and these values
// grant no native authority or permission to skip a later operation's checks.
func (p *DesktopNodePolicy) ReadValidated() (string, DesktopNodeMetadata, NodeDesktopCapture, error) {
	capture, err := p.validatedCapture()
	if err != nil {
		return "", DesktopNodeMetadata{}, NodeDesktopCapture{}, err
	}
	meta := p.metadata
	meta.Roots = append([]DesktopNodeRootMetadata(nil), p.metadata.Roots...)
	return p.config, meta, capture, nil
}

func (p *DesktopNodePolicy) Config() string {
	if p.Validate() != nil {
		return ""
	}
	return p.config
}

func (p *DesktopNodePolicy) Metadata() DesktopNodeMetadata {
	if p.Validate() != nil {
		return DesktopNodeMetadata{}
	}
	copy := p.metadata
	copy.Roots = append([]DesktopNodeRootMetadata(nil), p.metadata.Roots...)
	return copy
}

func (p *DesktopNodePolicy) Capture() (NodeDesktopCapture, error) {
	return p.validatedCapture()
}

func (p *DesktopNodePolicy) OriginalProfile() *NodeProfile {
	if p.Validate() != nil {
		return nil
	}
	return p.original
}

// Rebuild a Windows/Linux startup projection from the retained original and the
// expected source/configuration digests carried by its private process owner.
func RebuildDesktopNodeDevicePreference(original *NodeProfile, session, target, expectedSource, expectedConfig string, raw []byte) (*DesktopNodePolicy, error) {
	var captured DesktopNodeMetadata
	if len(raw) == 0 || len(raw) > 1<<20 || json.Unmarshal(raw, &captured) != nil || captured.DeviceFixedMTU == 0 || captured.RestoredMTU != 0 ||
		captured.SourceSHA256 != expectedSource || captured.ConfigSHA256 != expectedConfig || captured.SessionID != session || captured.TargetOS != target {
		return nil, desktopNodePolicyError
	}
	policy, err := NewDesktopNodePolicyWithDevicePreference(original, session, target, 0, captured.DeviceRevision, captured.DeviceFixedMTU)
	if err != nil {
		return nil, err
	}
	rebuilt, err := json.Marshal(policy.Metadata())
	if err != nil || !bytes.Equal(raw, rebuilt) {
		return nil, desktopNodePolicyError
	}
	return policy, nil
}

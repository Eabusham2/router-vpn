package mobilemultihop

import (
	"reflect"

	"router-vpn/internal/multihoprelay"
)

// Linux's retained Local owner consumes the already sealed ordinary compiler
// product, including its original imported entry or Router WG predecessor.
// Every original graph object stays in place; this checks the actual root and
// eager endpoint before the common adapter attaches the private socket source.
func newDesktopLinuxExternalLocalPolicy(original *ExternalPolicy, capture ExternalDesktopCapture, session, revision string, fixed int) (*DesktopExternalPolicy, error) {
	bad := desktopExternalPolicyError
	if original == nil || !desktopExternalSessionID.MatchString(session) || !externalOrdinaryProtocol(capture.Protocol) ||
		capture.Execution != "" || original.capture.Execution != nil || len(capture.PhysicalRoots) != 1 ||
		capture.FinalTag != ExternalFinalTag || capture.KillSwitchPolicy != "off" && capture.KillSwitchPolicy != "on-connect" && capture.KillSwitchPolicy != "always" ||
		capture.IPv6Mode != "on" && capture.IPv6Mode != "off" {
		return nil, bad
	}
	if selected, err := externalSavedExecution(original.capture.Profile); err != nil || selected != "local" {
		return nil, bad
	}
	var graph map[string]any
	if exactJSON([]byte(original.Config()), &graph, 4<<20) != nil || graph == nil {
		return nil, bad
	}
	objects := map[string]map[string]any{}
	families := map[string]string{}
	for _, family := range []string{"endpoints", "outbounds"} {
		rows, ok := graph[family].([]any)
		if graph[family] != nil && !ok || len(rows) > 64 {
			return nil, bad
		}
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			tag := predecessorText(row, "tag")
			if !ok || !exactID.MatchString(tag) || objects[tag] != nil || tag == DesktopExternalPhysicalTag || tag == DesktopExternalNetworkTag {
				return nil, bad
			}
			objects[tag], families[tag] = row, family
		}
	}
	root := capture.PhysicalRoots[0]
	physical := objects[root.Tag]
	if physical == nil || families[root.Tag] != root.Family || physical["type"] != root.Type || physical["detour"] != nil ||
		desktopExternalObjectDigest(physical) != root.ConfigSHA256 {
		return nil, bad
	}
	switch root.Type {
	case "wireguard", AmneziaType, "openvpn-client", "socks", "http", "shadowsocks", "hysteria2", "routervpn-aes-xor":
	default:
		return nil, bad
	}
	if root.DynamicSOCKSUDP && (root.Type != "socks" || root.SOCKSVersion != "5" || root.SOCKSControl == nil ||
		root.SOCKSControl.Network != "tcp" || len(root.Destinations) != 1 || root.Destinations[0] != *root.SOCKSControl) {
		return nil, bad
	}
	var startup map[string]any
	if capture.PredecessorSHA256 != "" {
		if original.capture.Entry["node_kind"] != "router-vpn" || original.capture.Profile["multihop_entry_mode"] != "wg" {
			return nil, bad
		}
		inner, outer, err := desktopExternalRouterEntryExpected(original.capture, capture)
		if err != nil || !reflect.DeepEqual(objects[capture.EntryTag], inner) || families[capture.EntryTag] != "endpoints" {
			return nil, bad
		}
		if outer == nil {
			if root.Tag != capture.EntryTag {
				return nil, bad
			}
		} else {
			if !reflect.DeepEqual(physical, outer) || root.Family != "outbounds" {
				return nil, bad
			}
			startup = inner
		}
	} else if capture.EntryID != "" {
		external, ok := original.capture.Entry["external"].(map[string]any)
		protocol, _ := external["protocol"].(string)
		if !ok || original.capture.Entry["node_kind"] != "external" || !externalOrdinaryProtocol(protocol) ||
			capture.EntryNodeID != "" || capture.EntryTag != externalEntryTag || objects[capture.EntryTag] == nil {
			return nil, bad
		}
	} else if capture.EntryTag != "" || original.capture.Entry != nil || root.Tag != capture.FinalTag && capture.StartLayer == "" {
		return nil, bad
	}
	if startup == nil && root.Type != "wireguard" && root.Type != AmneziaType && root.Type != "openvpn-client" {
		// A packet final may open its original lower while the graph starts,
		// even when its encrypted entry is a lazy proxy. Retain that actual
		// endpoint separately from the sole physical root.
		rows, _ := graph["endpoints"].([]any)
		for _, raw := range rows {
			row := raw.(map[string]any) // The complete family scan checked every row.
			if row["type"] == "wireguard" || row["type"] == AmneziaType || row["type"] == "openvpn-client" {
				startup = row
				break
			}
		}
	}
	return newDesktopExternalDerivedPolicy(original, capture, session, "linux", revision, fixed, graph, physical, startup)
}

// Rebuild only the original predecessor's namespace and captured MTU rewrite.
// The candidate graph supplies no credentials, layer selection or expected row.
// The same validated merger used by NewExternalPolicy preserves resolver names
// and every WG/outer field while assigning the entry's role in the full graph.
func desktopExternalRouterEntryExpected(original externalPolicyCapture, capture ExternalDesktopCapture) (map[string]any, map[string]any, error) {
	bad := desktopExternalPolicyError
	layer, err := externalOptionalString(original.Entry, "start_layer")
	if layer == "off" {
		layer = ""
	}
	if err != nil || layer != capture.EntryStartLayer || layer != "" && !multihoprelay.ValidLayerMode(layer) ||
		capture.EntryTag != externalEntryTag || capture.EntryNodeID != original.Entry["node_proof_id"] || capture.EntryMTU <= 0 {
		return nil, nil, bad
	}
	predecessor, err := newExternalPredecessor(original)
	if err != nil || predecessor == nil || predecessor.final["type"] != "wireguard" {
		return nil, nil, bad
	}
	predecessor.final["mtu"] = float64(capture.EntryMTU)
	graph := map[string]any{
		"endpoints": []any{}, "outbounds": []any{},
		"dns": map[string]any{"servers": []any{}}, "route": map[string]any{"rules": []any{}},
	}
	if predecessor.merge(graph, map[string]any{"tag": capture.TUNTag}, map[string]any{}) != nil {
		return nil, nil, bad
	}
	endpoints, ok := graph["endpoints"].([]any)
	if !ok || len(endpoints) != 1 {
		return nil, nil, bad
	}
	inner, ok := endpoints[0].(map[string]any)
	if !ok || inner["type"] != "wireguard" || inner["tag"] != externalEntryTag {
		return nil, nil, bad
	}
	rows, ok := graph["outbounds"].([]any)
	if !ok {
		return nil, nil, bad
	}
	if layer == "" {
		if len(rows) != 0 || inner["detour"] != nil {
			return nil, nil, bad
		}
		return inner, nil, nil
	}
	tag := predecessorNamespace("node", NativeStartLayerTag)
	if len(rows) != 1 || inner["detour"] != tag {
		return nil, nil, bad
	}
	outer, ok := rows[0].(map[string]any)
	if !ok || outer["tag"] != tag || outer["type"] != desktopExternalLayerKind(layer) || outer["method"] != NativeStartLayerMethod || outer["detour"] != nil {
		return nil, nil, bad
	}
	return inner, outer, nil
}

func desktopExternalRouterEntryEndpoint(rows []any, original externalPolicyCapture, capture ExternalDesktopCapture) (map[string]any, error) {
	expected, _, err := desktopExternalRouterEntryExpected(original, capture)
	if err != nil || len(rows) != 1 {
		return nil, desktopExternalPolicyError
	}
	inner, ok := rows[0].(map[string]any)
	if !ok || !reflect.DeepEqual(inner, expected) {
		return nil, desktopExternalPolicyError
	}
	return inner, nil
}

// StartupSocketRequired describes the endpoint's need for its already-owned
// lower transport during Start. It grants neither TUN nor proof readiness.
// A layered Router WG endpoint is separately sealed from its SS/XOR physical
// root; an ordinary lazy SS graph cannot manufacture this phase from its type.
func (p *DesktopExternalPolicy) StartupSocketRequired(targetOS string) (bool, error) {
	if p == nil || p.Validate() != nil || p.metadata.TargetOS != targetOS ||
		(targetOS != "windows" && targetOS != "linux" && targetOS != "darwin") {
		return false, desktopExternalPolicyError
	}
	meta := p.metadata
	if meta.StartupEndpointTag == "" && meta.StartupEndpointType == "" && meta.StartupEndpointSHA256 == "" {
		return meta.RootType == "wireguard" || meta.RootType == AmneziaType || meta.RootType == "openvpn-client", nil
	}
	if targetOS == "linux" {
		if p.ValidateLinuxControlledAdmission() != nil || meta.StartupEndpointTag == meta.RootTag ||
			(meta.StartupEndpointType != "wireguard" && meta.StartupEndpointType != AmneziaType && meta.StartupEndpointType != "openvpn-client") {
			return false, desktopExternalPolicyError
		}
		var graph map[string]any
		if exactJSON([]byte(p.config), &graph, 4<<20) != nil {
			return false, desktopExternalPolicyError
		}
		found := false
		rows, _ := graph["endpoints"].([]any)
		for _, raw := range rows {
			row, ok := raw.(map[string]any)
			if !ok {
				return false, desktopExternalPolicyError
			}
			if row["tag"] != meta.StartupEndpointTag {
				continue
			}
			if found || row["type"] != meta.StartupEndpointType || desktopExternalObjectDigest(row) != meta.StartupEndpointSHA256 {
				return false, desktopExternalPolicyError
			}
			found = true
		}
		if !found {
			return false, desktopExternalPolicyError
		}
		return true, nil
	}
	capture, err := p.Capture()
	if err != nil || targetOS != "windows" || meta.StartupEndpointTag != externalEntryTag || meta.StartupEndpointTag != capture.EntryTag ||
		meta.StartupEndpointType != "wireguard" || !proofID.MatchString(meta.StartupEndpointSHA256) ||
		meta.RootTag != predecessorNamespace("node", NativeStartLayerTag) || meta.RootTag == meta.StartupEndpointTag ||
		!multihoprelay.ValidLayerMode(capture.EntryStartLayer) || meta.RootType != desktopExternalLayerKind(capture.EntryStartLayer) ||
		capture.EntryNodeID == "" || capture.PredecessorSHA256 == "" {
		return false, desktopExternalPolicyError
	}
	return true, nil
}

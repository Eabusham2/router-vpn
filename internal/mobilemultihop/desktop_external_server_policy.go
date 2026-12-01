package mobilemultihop

import (
	"encoding/json"
	"reflect"

	"router-vpn/internal/multihoprelay"
)

// The original compiler already authenticates the complete relay proposal.
// This additional boundary admits only its exact paired WG/SS2022 execution row
// set. Both candidates and their selector remain owned by that same execution.
func newDesktopExternalRouterServerPolicy(original *ExternalPolicy, capture ExternalDesktopCapture, session, revision string, fixed int) (*DesktopExternalPolicy, error) {
	bad := desktopExternalPolicyError
	p := original.capture
	final, _ := p.Profile["external"].(map[string]any)
	if (capture.Execution != "server" && capture.Execution != "local" && capture.Execution != "auto") || (p.Profile["multihop_execution"] != capture.Execution && p.Profile["multihop_execution"] != "auto") || p.Profile["multihop_entry_mode"] != "wg" ||
		p.Entry["node_kind"] != "router-vpn" || capture.EntryNodeID == "" || capture.EntryTag != externalEntryTag ||
		capture.PredecessorSHA256 == "" || capture.Protocol != "shadowsocks" || !desktopExternalSS2022Import(final) ||
		capture.StartLayer != "" && !multihoprelay.ValidLayerMode(capture.StartLayer) || capture.EntryStartLayer != "" && !multihoprelay.ValidLayerMode(capture.EntryStartLayer) || len(capture.PhysicalRoots) != 1 ||
		(capture.KillSwitchPolicy != "off" && capture.KillSwitchPolicy != "on-connect" && capture.KillSwitchPolicy != "always") ||
		(capture.IPv6Mode != "on" && capture.IPv6Mode != "off") || p.Execution == nil || p.Execution.Selection != capture.Execution {
		return nil, bad
	}
	root := capture.PhysicalRoots[0]
	family, tag, kind := "endpoints", externalEntryTag, "wireguard"
	if capture.EntryStartLayer != "" {
		family, tag, kind = "outbounds", predecessorNamespace("node", NativeStartLayerTag), desktopExternalLayerKind(capture.EntryStartLayer)
	}
	if root.Family != family || root.Tag != tag || root.Type != kind || root.DynamicSOCKSUDP {
		return nil, bad
	}
	var graph map[string]any
	if exactJSON([]byte(original.Config()), &graph, 4<<20) != nil || graph == nil {
		return nil, bad
	}
	if services, exists := graph["services"]; exists {
		rows, ok := services.([]any)
		if !ok || len(rows) != 0 {
			return nil, bad
		}
	}
	endpoints, ok := graph["endpoints"].([]any)
	if !ok || len(endpoints) != 1 {
		return nil, bad
	}
	inner, err := desktopExternalRouterEntryEndpoint(endpoints, p, capture)
	if err != nil {
		return nil, bad
	}
	rows, ok := graph["outbounds"].([]any)
	if !ok || desktopExternalRouterServerRows(rows, p, capture) != nil {
		return nil, bad
	}
	physical := inner
	if capture.EntryStartLayer != "" {
		physical = nil
		for _, raw := range rows {
			row := raw.(map[string]any) // The exact row validator rejected every non-object.
			if row["tag"] == root.Tag {
				physical = row
			}
		}
	}
	if physical == nil || physical["tag"] != root.Tag || physical["type"] != root.Type || physical["detour"] != nil || desktopExternalObjectDigest(physical) != root.ConfigSHA256 {
		return nil, bad
	}
	meta := DesktopExternalMetadata{Schema: 1, DeviceRevision: revision, DeviceFixedMTU: fixed, SessionID: session, TargetOS: "windows", OriginalSourceSHA256: capture.SourceSHA256, OriginalConfigSHA256: capture.ConfigSHA256, OriginalMetadataSHA256: capture.MetadataSHA256, OriginalCaptureSHA256: capture.CaptureSHA256, Protocol: capture.Protocol, RootTag: root.Tag, RootType: root.Type, OriginalRootSHA256: root.ConfigSHA256, KillSwitchPolicy: capture.KillSwitchPolicy, IPv6Mode: capture.IPv6Mode, HomeLANAccess: capture.HomeLANAccess}
	if capture.EntryStartLayer != "" {
		meta.StartupEndpointTag, meta.StartupEndpointType = externalEntryTag, "wireguard"
		meta.StartupEndpointSHA256 = desktopExternalObjectDigest(inner)
	}
	apps, appErr := desktopAppProfile(original.capture.Profile, original.capture.Entry)
	if appErr != nil {
		return nil, appErr
	}
	meta.AppTCP = apps != nil
	meta.SourceSHA256 = desktopExternalObjectDigest(struct {
		Domain string                  `json:"domain"`
		Policy DesktopExternalMetadata `json:"policy"`
	}{"routervpn-desktop-external-source-v1", meta})
	if meta.SourceSHA256 == "" {
		return nil, bad
	}
	physical["detour"] = DesktopExternalPhysicalTag
	meta.DerivedRootSHA256 = desktopExternalObjectDigest(physical)
	dns, ok := graph["dns"].(map[string]any)
	if !ok {
		return nil, bad
	}
	servers, ok := dns["servers"].([]any)
	if !ok {
		return nil, bad
	}
	selected := false
	for _, raw := range servers {
		server, ok := raw.(map[string]any)
		if !ok {
			return nil, bad
		}
		if server["tag"] == capture.SelectedDNS.Tag {
			if selected || capture.SelectedDNS.Physical || desktopExternalObjectDigest(server) != capture.SelectedDNS.ConfigSHA256 {
				return nil, bad
			}
			selected = true
		}
	}
	if !selected {
		return nil, bad
	}
	for _, bootstrap := range capture.BootstrapDNS {
		if !bootstrap.Physical {
			continue
		}
		found := false
		for _, raw := range servers {
			server := raw.(map[string]any)
			if server["tag"] != bootstrap.Tag {
				continue
			}
			if found || bootstrap.Tag == capture.SelectedDNS.Tag || server["detour"] != nil || desktopExternalObjectDigest(server) != bootstrap.ConfigSHA256 {
				return nil, bad
			}
			server["detour"], found = DesktopExternalPhysicalTag, true
		}
		if !found {
			return nil, bad
		}
	}
	graph["outbounds"] = append(rows, map[string]any{"type": DesktopExternalPhysicalType, "tag": DesktopExternalPhysicalTag, "session_id": session, "source_sha256": meta.SourceSHA256})
	if err := projectDesktopExternalDevicePolicy(graph, original, capture, meta, apps); err != nil {
		return nil, err
	}
	body, err := json.Marshal(graph)
	if err != nil || len(body) > 4<<20 {
		return nil, bad
	}
	meta.ConfigSHA256 = externalDigest(body)
	policy := &DesktopExternalPolicy{original: original, config: string(body), metadata: meta}
	policy.seal = policy.currentSeal()
	if policy.Validate() != nil {
		return nil, bad
	}
	return policy, nil
}

// Validate the candidate rows against the already-sealed original capture.
// Reconstructing the private inner/outer pair here cannot re-pair an imported
// key or infer a layer from a runtime row. Only the captured entry owns physical
// socket intent; the final wrapper keeps its original entry detour.
func desktopExternalRouterServerRows(rows []any, original externalPolicyCapture, capture ExternalDesktopCapture) error {
	bad := desktopExternalPolicyError
	if original.Execution == nil || original.Execution.Selection != capture.Execution || capture.FinalTag != ExternalFinalTag {
		return bad
	}
	final, _ := original.Profile["external"].(map[string]any)
	if capture.Protocol != "shadowsocks" || !desktopExternalSS2022Import(final) {
		return bad
	}
	local, err := multihoprelay.ExternalTransport(capture.Protocol, final)
	if err != nil {
		return bad
	}
	local["tag"], local["detour"] = LocalTag, capture.EntryTag
	layer, err := externalCapturedStartLayer(original)
	if err != nil || multihoprelay.LayerMode(layer) != capture.StartLayer || original.Execution.Request.ExitStartLayer != capture.StartLayer {
		return bad
	}
	var outer map[string]any
	if layer != nil {
		delete(local, "detour")
		local, outer, err = multihoprelay.WrapStartLayer(local, capture.Protocol, layer, multihoprelay.ExitStartLayerTag, capture.EntryTag)
		if err != nil {
			return bad
		}
	}
	apiText, _ := original.Entry["router_api"].(string)
	api, err := privateAPI(apiText)
	if err != nil {
		return bad
	}
	request := original.Execution.Request
	initial := LocalTag
	if capture.Execution == "server" {
		initial = ServerTag
	}
	wanted := map[string]map[string]any{
		LocalTag:         predecessorCopy(local),
		ServerTag:        {"type": "socks", "tag": ServerTag, "server": api.Hostname(), "server_port": float64(request.Port), "version": "5", "username": request.Username, "password": request.Password, "detour": capture.EntryTag},
		ExternalFinalTag: {"type": "selector", "tag": ExternalFinalTag, "outbounds": []any{LocalTag, ServerTag}, "default": initial, "interrupt_exist_connections": true},
	}
	if outer != nil {
		wanted[multihoprelay.ExitStartLayerTag] = predecessorCopy(outer)
	}
	_, entryOuter, err := desktopExternalRouterEntryExpected(original, capture)
	if err != nil {
		return bad
	}
	if entryOuter != nil {
		wanted[predecessorNamespace("node", NativeStartLayerTag)] = entryOuter
	}
	if len(rows) != len(wanted) {
		return bad
	}
	seen := map[string]bool{}
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			return bad
		}
		tag, _ := row["tag"].(string)
		want, exists := wanted[tag]
		if !exists || seen[tag] {
			return bad
		}
		seen[tag] = true
		if !reflect.DeepEqual(row, want) {
			return bad
		}
	}
	return nil
}

package mobilemultihop

import "encoding/json"

const nodeChainDesktopPhysicalKind = "desktop-physical"

func nodeChainProjectedMTUPlan(config string, proofs []NodeChainProof, projection nodeChainProjection) (NodeChainMTUPlan, error) {
	base, err := nodeChainProjectionBaseConfig(config, projection)
	if err != nil {
		return NodeChainMTUPlan{}, err
	}
	return nodeChainMTUPlan(base, proofs)
}

// Return the graph before the desktop physical broker was attached. Its sealed
// digest must match after removing the broker edges. Callers use this copy for
// MTU and candidate-prefix comparisons only.
func nodeChainProjectionBaseConfig(config string, projection nodeChainProjection) (string, error) {
	if projection.Kind == "" {
		if projection.AppRoutingSHA256 != "" || projection.SessionID != "" || projection.PhysicalSourceSHA256 != "" || projection.BaseConfigSHA256 != "" {
			return "", nodeChainError
		}
		return config, nil
	}
	if projection.Kind != nodeChainDesktopPhysicalKind || !desktopExternalSessionID.MatchString(projection.SessionID) ||
		!proofID.MatchString(projection.PhysicalSourceSHA256) || !proofID.MatchString(projection.BaseConfigSHA256) ||
		projection.TargetOS != "linux" && projection.TargetOS != "windows" && projection.TargetOS != "darwin" {
		return "", nodeChainError
	}
	var graph map[string]any
	if exactJSON([]byte(config), &graph, 4<<20) != nil {
		return "", nodeChainError
	}
	if projection.AppRoutingSHA256 != "" {
		if digest, err := desktopAppProjection(graph, true); err != nil || digest != projection.AppRoutingSHA256 {
			return "", nodeChainError
		}
	}
	ownerMatches := func(value map[string]any, kind, tag string) bool {
		return len(value) == 4 && value["type"] == kind && value["tag"] == tag &&
			value["session_id"] == projection.SessionID && value["source_sha256"] == projection.PhysicalSourceSHA256
	}
	services, ok := graph["services"].([]any)
	if !ok || len(services) == 0 {
		return "", nodeChainError
	}
	last, ok := services[len(services)-1].(map[string]any)
	if !ok || !ownerMatches(last, DesktopNodeNetworkType, DesktopNodeNetworkTag) {
		return "", nodeChainError
	}
	if len(services) == 1 {
		delete(graph, "services")
	} else {
		graph["services"] = services[:len(services)-1]
	}
	physicalFound, roots := false, 0
	for _, family := range []string{"outbounds", "endpoints"} {
		rows, ok := graph[family].([]any)
		if !ok {
			return "", nodeChainError
		}
		kept := make([]any, 0, len(rows))
		for _, raw := range rows {
			value, ok := raw.(map[string]any)
			if !ok {
				return "", nodeChainError
			}
			if value["tag"] == DesktopNodePhysicalTag || value["type"] == DesktopNodePhysicalType {
				if physicalFound || family != "outbounds" || !ownerMatches(value, DesktopNodePhysicalType, DesktopNodePhysicalTag) {
					return "", nodeChainError
				}
				physicalFound = true
				continue
			}
			if value["detour"] == DesktopNodePhysicalTag {
				if value["type"] == DesktopImportedSOCKSType {
					if family != "outbounds" || value["session_id"] != projection.SessionID || value["source_sha256"] != projection.PhysicalSourceSHA256 {
						return "", nodeChainError
					}
					value["type"] = "socks"
					delete(value, "session_id")
					delete(value, "source_sha256")
				}
				delete(value, "detour")
				roots++
			}
			kept = append(kept, value)
		}
		graph[family] = kept
	}
	dns, ok := graph["dns"].(map[string]any)
	if !ok {
		return "", nodeChainError
	}
	servers, ok := dns["servers"].([]any)
	if !ok {
		return "", nodeChainError
	}
	for _, raw := range servers {
		server, ok := raw.(map[string]any)
		if !ok {
			return "", nodeChainError
		}
		if server["detour"] == DesktopNodePhysicalTag {
			delete(server, "detour")
		}
	}
	raw, err := json.Marshal(graph)
	// The base hash is derived from the complete original source and captured
	// target/restore. An injected physical edge on a middle node, application
	// DNS or another object cannot disappear into this validation projection.
	if err != nil || !physicalFound || roots == 0 || externalDigest(raw) != projection.BaseConfigSHA256 {
		return "", nodeChainError
	}
	return string(raw), nil
}

// The parent source binds both the inert app outbound and all appended TUN
// rules. Remove that exact suffix only when rebuilding its original projection.
func desktopAppProjection(graph map[string]any, strip bool) (string, error) {
	rows, ok := graph["outbounds"].([]any)
	if !ok || len(rows) == 0 {
		return "", nodeChainError
	}
	app, _ := rows[len(rows)-1].(map[string]any)
	if app["type"] != DesktopAppTCPTag || app["tag"] != DesktopAppTCPTag || app["physical"] != DesktopNodePhysicalTag {
		return "", nodeChainError
	}
	route, _ := graph["route"].(map[string]any)
	rules, ok := route["rules"].([]any)
	count := 1
	if app["mode"] == "include" {
		count = 2
	} else if app["mode"] != "exclude" {
		return "", nodeChainError
	}
	if !ok || len(rules) < count {
		return "", nodeChainError
	}
	owned := rules[len(rules)-count:]
	for i, raw := range owned {
		rule, ok := raw.(map[string]any)
		tag := DesktopAppTCPTag
		if count == 2 && i == 0 {
			tag = predecessorText(app, "final")
		}
		if !ok || predecessorText(rule, "inbound") != predecessorText(app, "tun") || predecessorText(rule, "outbound") != tag {
			return "", nodeChainError
		}
	}
	digest := desktopExternalObjectDigest([]any{app, owned})
	if strip {
		graph["outbounds"] = rows[:len(rows)-1]
		route["rules"] = rules[:len(rules)-count]
	}
	return digest, nil
}

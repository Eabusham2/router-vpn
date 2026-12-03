package mobilemultihop

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilepq"
	"router-vpn/internal/multihoprelay"
)

// Unit inputs are private source files, never caller-supplied runnable graphs.
// Their sequence is application -> outer network; protocol-internal order is
// fixed by each existing raw compiler. There is one resulting system VPN.
type customTransportUnit struct {
	Mode  string `json:"mode"`
	Files string `json:"files"`
}
type customTransportSource struct {
	Schema int                   `json:"schema"`
	Units  []customTransportUnit `json:"units"`
}

var customTransportError = errors.New("ordered CUSTOM lost its exact captured native transports or carrier order")

// CapturedStartLayerPort is metadata from the original Router source. An
// absent field is the legacy listener; callers cannot infer a new port.
func CapturedStartLayerPort(profile map[string]any) (float64, error) {
	value, exists := profile["start_layer_port"]
	if !exists {
		return float64(common.RouterStartLayerPort(0)), nil
	}
	port, ok := value.(float64)
	if !ok || port != float64(int(port)) || port != 0 && (port < 1024 || port > 65535) {
		return 0, errors.New("Start Layer port lost its captured Router listener")
	}
	return float64(common.RouterStartLayerPort(int(port))), nil
}

func customTransportOrder(profile map[string]any) ([]string, error) {
	raw, ok := profile["custom_transports"].([]any)
	if !ok || len(raw) == 0 || len(raw) > common.CustomTransportMaximum {
		return nil, customTransportError
	}
	units := make([]string, len(raw))
	for i, item := range raw {
		unit, ok := item.(string)
		if !ok || !common.CustomTransportMode(unit) {
			return nil, fmt.Errorf("CUSTOM transport %d is not a complete supported native protocol", i+1)
		}
		units[i] = unit
	}
	return units, nil
}

func customUnitTag(position int, tag string) string {
	if position == 0 && tag == "proxy" {
		return "proxy"
	}
	return fmt.Sprintf("routervpn-custom-%d-%s", position, tag)
}

func customUnitProfile(profile map[string]any) map[string]any {
	unit := predecessorCopy(profile)
	// Protocol compilers retain their complete mandatory PQ/key material. Only
	// device policy and optional global wrappers are applied by the top owner.
	unit["start_layer"] = "off"
	unit["auto_require_pq"] = false
	unit["daita_enabled"], unit["jumbo_tun"], unit["socks_enabled"] = false, false, false
	unit["mtu_policy"], unit["manual_mtu"] = "auto", float64(0)
	delete(unit, "effective_mtu")
	delete(unit, "effective_mtu_source")
	return unit
}

func readCustomTransportSource(files map[string][]byte, profile map[string]any) (customTransportSource, error) {
	var source customTransportSource
	order, err := customTransportOrder(profile)
	if err != nil || len(files) != 1 || exactJSON(files["custom.json"], &source, 4<<20) != nil || source.Schema != 1 || len(source.Units) != len(order) {
		return source, customTransportError
	}
	for i, unit := range source.Units {
		if unit.Mode != order[i] || unit.Files == "" || len(unit.Files) > 16<<20 {
			return source, customTransportError
		}
	}
	return source, nil
}

func compileCustomTransportSource(files map[string][]byte, profile map[string]any, start, bootstrap string) (string, error) {
	source, err := readCustomTransportSource(files, profile)
	if err != nil {
		return "", err
	}
	neutral := customUnitProfile(profile)
	profileJSON, _ := json.Marshal(neutral)
	graph := map[string]any{
		"log":      map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{"type": "tun", "tag": "tun-in", "auto_route": true, "strict_route": true, "stack": "system", "mtu": 1280, "address": []any{"172.29.94.1/30", "fd29:94::1/126"}}},
		"route":    map[string]any{"final": "proxy", "auto_detect_interface": true},
	}
	layer := predecessorText(profile, "start_layer")
	if layer == "off" {
		layer = ""
	}
	if !multihoprelay.ValidLayerMode(layer) && layer != "" || (layer == "") != (start == "") {
		return "", errors.New("ordered CUSTOM requires its exact optional outer Start Layer source")
	}
	for position, unit := range source.Units {
		compiled, err := NewNodeProfile(unit.Mode, unit.Files, string(profileJSON), "", bootstrap)
		if err != nil {
			return "", fmt.Errorf("CUSTOM transport %d (%s) source: %w", position+1, unit.Mode, err)
		}
		var original map[string]any
		if exactJSON([]byte(compiled.Config()), &original, 4<<20) != nil {
			return "", customTransportError
		}
		recorder := &externalDesktopRecorder{families: map[string]string{}, roots: map[string]*ExternalDesktopPhysicalRoot{}, bootstrap: map[string]ExternalDesktopDNS{}}
		if _, err := compiledPhysicalEgressWithDesktop(compiled.Config(), []string{"tcp", "udp"}, recorder); err != nil || len(recorder.roots) == 0 {
			return "", fmt.Errorf("CUSTOM transport %d has no validated TCP/UDP native lower", position+1)
		}
		roots := map[string]bool{}
		for _, root := range recorder.roots {
			roots[root.Tag] = true
		}
		next := ""
		if position+1 < len(source.Units) {
			next = customUnitTag(position+1, "proxy")
		} else if layer != "" {
			next = NativeStartLayerTag
		}
		for _, family := range []string{"outbounds", "endpoints"} {
			rows, _ := original[family].([]any)
			for _, raw := range rows {
				row := raw.(map[string]any)
				if row["type"] == "direct" || row["type"] == "block" {
					continue
				}
				old := predecessorText(row, "tag")
				if row["domain_resolver"] != nil {
					// The source validator captures a resolver even for a
					// literal Naive endpoint. The top owner recreates that
					// same selected DNS tree through this unit's new lower.
					if row["type"] != "naive" {
						return "", fmt.Errorf("CUSTOM transport %d requires its endpoint frozen before ordering", position+1)
					}
					if _, err := netip.ParseAddr(predecessorText(row, "server")); err != nil {
						return "", customTransportError
					}
					delete(row, "domain_resolver")
				}
				row["tag"] = customUnitTag(position, old)
				for _, field := range []string{"detour", "tcp", "udp"} {
					if ref, exists := row[field]; exists {
						name, ok := ref.(string)
						if !ok {
							return "", customTransportError
						}
						row[field] = customUnitTag(position, name)
					}
				}
				if roots[old] && next != "" {
					if row["detour"] != nil {
						return "", customTransportError
					}
					row["detour"] = next
				}
				values, _ := graph[family].([]any)
				graph[family] = append(values, row)
			}
		}
	}
	if layer != "" {
		encoded, err := CompileProxyEntry(start, "shadowsocks")
		var outer map[string]any
		if err != nil || exactJSON([]byte(encoded), &outer, 4<<20) != nil || outer["method"] != NativeStartLayerMethod {
			return "", errors.New("ordered CUSTOM Start Layer requires the captured authenticated SS2022 AES source")
		}
		outer["tag"] = NativeStartLayerTag
		if layer == "aes-256-gcm+xor-whitening" {
			port, err := CapturedStartLayerPort(profile)
			if err != nil {
				return "", err
			}
			outer["type"], outer["server_port"] = "routervpn-aes-xor", port
		}
		rows, _ := graph["outbounds"].([]any)
		graph["outbounds"] = append(rows, outer)
	}
	encoded, err := json.Marshal(graph)
	if err != nil || len(encoded) > 4<<20 {
		return "", customTransportError
	}
	// Validate each reconstructed protocol family and every exact carrier edge
	// before device/DNS policy is attached by NewNodeProfile.
	checker := &externalPredecessor{graph: graph, nodes: map[string]map[string]any{}, resolvers: map[string]map[string]any{}, finalTag: "proxy"}
	for _, family := range []string{"outbounds", "endpoints"} {
		rows, _ := graph[family].([]any)
		for _, raw := range rows {
			row := raw.(map[string]any)
			checker.nodes[predecessorText(row, "tag")] = row
		}
	}
	checker.final = checker.nodes["proxy"]
	if err := checker.validateCustomFamily(profile); err != nil {
		return "", err
	}
	return string(encoded), nil
}

// Reconstructing each original unit checks its complete closure after all tag
// changes. Only its physical roots may cross the next ordered carrier boundary.
func (p *externalPredecessor) validateCustomFamily(profile map[string]any) error {
	order, err := customTransportOrder(profile)
	if err != nil || len(p.nodes) > 32 {
		return customTransportError
	}
	layer := predecessorText(profile, "start_layer")
	if layer == "off" {
		layer = ""
	}
	neutral := customUnitProfile(profile)
	owned := map[string]bool{}
	packetPeers := map[string]bool{}
	pqClients := map[string]bool{}
	quantum := false
	for position, mode := range order {
		unit := &externalPredecessor{nodes: map[string]map[string]any{}, resolvers: map[string]map[string]any{}, finalTag: "proxy"}
		prefix := fmt.Sprintf("routervpn-custom-%d-", position)
		for tag, row := range p.nodes {
			if !(position == 0 && tag == "proxy") && !strings.HasPrefix(tag, prefix) {
				continue
			}
			name := strings.TrimPrefix(tag, prefix)
			if name == "" || !exactID.MatchString(name) || owned[tag] {
				return customTransportError
			}
			owned[tag] = true
			copy := predecessorCopy(row)
			if copy["domain_resolver"] != nil {
				if copy["type"] != "naive" {
					return customTransportError
				}
				if _, err := netip.ParseAddr(predecessorText(copy, "server")); err != nil {
					return customTransportError
				}
				delete(copy, "domain_resolver")
			}
			copy["tag"] = name
			unit.nodes[name] = copy
		}
		unit.final = unit.nodes["proxy"]
		if unit.final == nil {
			return customTransportError
		}
		next := ""
		if position+1 < len(order) {
			next = customUnitTag(position+1, "proxy")
		} else if layer != "" {
			next = NativeStartLayerTag
		}
		boundary := map[string]bool{}
		for name, row := range unit.nodes {
			for _, field := range []string{"detour", "tcp", "udp"} {
				if ref, exists := row[field]; exists {
					text, ok := ref.(string)
					if !ok {
						return customTransportError
					}
					if field == "detour" && next != "" && text == next {
						boundary[name] = true
						delete(row, field)
						continue
					}
					original := strings.TrimPrefix(text, prefix)
					if position == 0 && text == "proxy" {
						original = "proxy"
					} else if original == text {
						return customTransportError
					}
					if unit.nodes[original] == nil {
						return customTransportError
					}
					row[field] = original
				}
			}
		}
		unit.graph = map[string]any{}
		for name, row := range unit.nodes {
			family := "outbounds"
			packet := row["type"] == "wireguard" || row["type"] == AmneziaType || row["type"] == PQType
			if packet {
				family = "endpoints"
			}
			if row["domain_resolver"] != nil || unit.validateNode(row, family, neutral) != nil {
				return fmt.Errorf("CUSTOM transport %d (%s) lost its original authenticated protocol", position+1, mode)
			}
			if packet {
				peers, ok := row["peers"].([]any)
				if !ok || len(peers) != 1 {
					return customTransportError
				}
				peer, ok := peers[0].(map[string]any)
				remote := predecessorText(peer, "public_key")
				client, err := packetEndpointClientPublicKey(row)
				if !ok || !nodeChainCanonicalPeer(remote) || err != nil {
					return customTransportError
				}
				// Different enrolled clients can share a server. Reusing the
				// same client/server key pair can roam a live packet peer.
				pair := client + "\x00" + remote
				if packetPeers[pair] {
					return errors.New("ordered CUSTOM cannot reuse a packet client/server identity across WG/AWG/PQ/MAX units")
				}
				packetPeers[pair] = true
				if row["type"] == PQType {
					identity, err := customPQClientIdentity(row)
					if err != nil {
						return err
					}
					if pqClients[identity] {
						return errors.New("ordered CUSTOM cannot reuse a Rosenpass client identity across PQ/MAX units")
					}
					pqClients[identity] = true
				}
			}
			rows, _ := unit.graph[family].([]any)
			unit.graph[family] = append(rows, row)
			physical := row["type"] != "routervpn-composite" && row["detour"] == nil
			if physical != boundary[name] && next != "" || next == "" && boundary[name] {
				return fmt.Errorf("CUSTOM transport %d has a missing or extra carrier boundary", position+1)
			}
		}
		if err := unit.validateFamily(neutral); err != nil {
			return fmt.Errorf("CUSTOM transport %d (%s) closure: %w", position+1, mode, err)
		}
		if unit.validateSelectedMode(map[string]any{"multihop_entry_mode": mode}) != nil || unit.validateDependencies() != nil {
			return customTransportError
		}
		quantum = quantum || common.ModeHasQuantumResistance(mode)
	}
	if layer != "" {
		start := p.nodes[NativeStartLayerTag]
		if start == nil || start["detour"] != nil || start["method"] != NativeStartLayerMethod {
			return customTransportError
		}
		copy := predecessorCopy(start)
		if layer == "aes-256-gcm+xor-whitening" {
			port, err := CapturedStartLayerPort(profile)
			if err != nil {
				return err
			}
			if copy["type"] != "routervpn-aes-xor" || copy["server_port"] != port {
				return customTransportError
			}
			copy["type"] = "shadowsocks"
		} else if layer != "aes-256-gcm" || copy["type"] != "shadowsocks" {
			return customTransportError
		}
		if validateProxyEntry(copy, "shadowsocks") != nil {
			return customTransportError
		}
		owned[NativeStartLayerTag] = true
	}
	if len(owned) != len(p.nodes) {
		return customTransportError
	}
	for _, field := range []string{"auto_require_pq", "auto_require_encrypted", "auto_require_obfuscation"} {
		if raw, exists := profile[field]; exists {
			if _, ok := raw.(bool); !ok {
				return errors.New("ordered CUSTOM security requirements must be boolean")
			}
		}
	}
	if required, _ := profile["auto_require_obfuscation"].(bool); required {
		for _, row := range p.nodes {
			if row["detour"] != nil || row["type"] == "routervpn-composite" {
				continue
			}
			obfuscated := false
			switch row["type"] {
			case AmneziaType, "routervpn-xray", "naive", "routervpn-aes-xor":
				obfuscated = true
			case PQType:
				obfuscated = row["mode"] == "awg2-pq"
			case "hysteria2":
				obfs, _ := row["obfs"].(map[string]any)
				obfuscated = obfs != nil && (obfs["type"] == "salamander" || obfs["type"] == "gecko")
			case "shadowsocks":
				obfuscated = row["plugin"] == "v2ray-plugin"
			}
			if !obfuscated {
				return errors.New("ordered CUSTOM outer transport does not provide the required obfuscation on every traffic lane")
			}
		}
	}
	if required, ok := profile["auto_require_pq"].(bool); ok && required && !quantum {
		return errors.New("ordered CUSTOM requires a complete quantum-resistant TCP and UDP unit")
	}
	return nil
}

// Freeze each captured unit independently; protocol identities and unrelated
// inner destinations remain untouched by the ordinary bootstrap freezer.
func freezeCustomTransportAssets(body []byte, host, address string) ([]byte, error) {
	var source customTransportSource
	if exactJSON(body, &source, 4<<20) != nil || source.Schema != 1 || len(source.Units) == 0 || len(source.Units) > common.CustomTransportMaximum {
		return nil, customTransportError
	}
	for i := range source.Units {
		unit := &source.Units[i]
		if !common.CustomTransportMode(unit.Mode) {
			return nil, customTransportError
		}
		files, err := nodeProfileAssets(unit.Files)
		if files["custom.json"] != nil {
			return nil, errors.New("ordered CUSTOM units cannot contain another ordered envelope")
		}
		if err != nil {
			return nil, err
		}
		frozen, err := FreezeNodeTransportAssets(files, host, address)
		for _, value := range files {
			clear(value)
		}
		if err != nil {
			return nil, err
		}
		encoded := map[string]string{}
		for name, value := range frozen {
			encoded[name] = base64.StdEncoding.EncodeToString(value)
			clear(value)
		}
		raw, err := json.Marshal(encoded)
		if err != nil {
			return nil, err
		}
		unit.Files = string(raw)
	}
	return json.Marshal(source)
}

// A Rosenpass public identity must be independent even when packet clients or
// peer keys differ. Reuse the native key semantics and erase temporary keys.
func customPQClientIdentity(endpoint map[string]any) (string, error) {
	encoded, err := json.Marshal(endpoint)
	if err != nil {
		return "", customTransportError
	}
	runtime, err := PQRuntimeConfig(string(encoded))
	clear(encoded)
	defer runtime.PQ.Erase()
	if err != nil {
		return "", customTransportError
	}
	return mobilepq.ClientIdentity(runtime.PQ)
}

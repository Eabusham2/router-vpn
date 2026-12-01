package mobilemtu

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/nativeopenvpn"
)

// RegisteredGraphPlan follows the actual member graph, including both lanes of
// a composite. A front added by Server cannot raise the original TUN ceiling.
func RegisteredGraphPlan(config string, actual int, tags []string, execution bool) (*Plan, []int, error) {
	bad := errors.New("registered MTU lost its original prefix, carrier or selected route")
	if len(tags) < 2 || len(tags) > hopmeasure.PhysicalTraversalDepth || len(config) > 4<<20 {
		return nil, nil, bad
	}
	var graph map[string]any
	if strictJSON(config, &graph, 4<<20) != nil {
		return nil, nil, bad
	}
	nodes := extendedMTUNodes(graph)
	route, _ := graph["route"].(map[string]any)
	selector := nodes["proxy"]
	choices, _ := selector["outbounds"].([]any)
	if len(selector) != 5 || selector["type"] != "selector" || selector["interrupt_exist_connections"] != true || len(choices) == 0 || choices[0] != tags[len(tags)-1] {
		return nil, nil, bad
	}
	if execution {
		gate := nodes["routervpn-chain-application"]
		if route["final"] != "routervpn-chain-application" || len(gate) != 3 || gate["type"] != "routervpn-node-chain-gate" || gate["detour"] != "proxy" || len(choices) != 2 {
			return nil, nil, bad
		}
		server, _ := choices[1].(string)
		front := nodes[server]
		uot, _ := front["udp_over_tcp"].(map[string]any)
		version, err := intField(uot, "version", 0)
		if !executionServerMTUTag.MatchString(server) || !strings.HasPrefix(server, "routervpn-chain-server-"+strconv.Itoa(len(tags)-1)+"-") || front["type"] != "socks" || front["detour"] != tags[0] || uot["enabled"] != true || err != nil || version != 2 || selector["default"] != choices[0] && selector["default"] != server {
			return nil, nil, bad
		}
	} else if route["final"] != "proxy" || len(choices) != 1 || selector["default"] != choices[0] {
		return nil, nil, bad
	}
	rows, _ := graph["inbounds"].([]any)
	if len(rows) != 1 {
		return nil, nil, bad
	}
	tun, _ := rows[0].(map[string]any)
	v, err := intField(tun, "mtu", 0)
	tunTag, _ := tun["tag"].(string)
	if err != nil || !idPattern.MatchString(tunTag) || v != actual || actual < MinMTU || actual > MaxMTU || tun["type"] != "tun" || tun["auto_route"] != true || tun["strict_route"] != true {
		return nil, nil, bad
	}

	// Packet envelope arithmetic uses the production native decoder's numeric representation.
	encoded, err := json.Marshal(nodes)
	var packets map[string]map[string]any
	if err != nil || json.Unmarshal(encoded, &packets) != nil {
		return nil, nil, bad
	}
	for _, node := range packets {
		if node["type"] == "routervpn-pq" {
			switch node["mode"] {
			case "wg-pq":
				node["type"] = "wireguard"
			case "awg2-pq":
				node["type"] = awgpolicy.Type
			default:
				return nil, nil, bad
			}
		}
		if node["detour"] == "routervpn-node-physical-egress" {
			delete(node, "detour")
		}
	}
	ceilings := make([]int, len(tags))
	plan := &Plan{Original: actual, Ceiling: MaxMTU, TunTag: tunTag, source: config}
	for i, tag := range tags {
		if !extendedLocalMTUTag.MatchString(tag) || !strings.HasPrefix(tag, "routervpn-chain-"+strconv.Itoa(i)+"-") {
			return nil, nil, bad
		}
		namespace, _, _ := strings.Cut(tag, "-node-")
		seen := map[string]bool{}
		capacity := max(1500, actual)
		var walk func(string) error
		walk = func(here string) error {
			if i > 0 && here == tags[i-1] {
				return nil
			}
			if !strings.HasPrefix(here, namespace+"-node-") || seen[here] {
				return bad
			}
			row := nodes[here]
			if row == nil {
				return bad
			}
			seen[here] = true
			defer delete(seen, here)
			switch row["type"] {
			case "routervpn-composite":
				for _, field := range []string{"tcp", "udp"} {
					next, _ := row[field].(string)
					if err := walk(next); err != nil {
						return err
					}
				}
				return nil
			case "wireguard", awgpolicy.Type, "routervpn-pq":
				mtu, err := intField(row, "mtu", 0)
				if err != nil || mtu < MinMTU || mtu > MaxMTU {
					return bad
				}
				inner, err := awgpolicy.CapturedPacketCapacity(packets[here], packets, MaxMTU, mtu, true)
				if err != nil {
					return err
				}
				capacity = min(capacity, inner)
			case "openvpn-client":
				mtu, err := intField(row, "mtu", 1500)
				if err != nil || mtu < MinMTU || mtu > MaxMTU {
					return bad
				}
				capacity = min(capacity, mtu)
				next, _ := row["detour"].(string)
				if nodes[next]["type"] == nativeopenvpn.LayerMapType {
					n, err := openVPNMappedCeiling(row, nodes[next], nodes)
					if err != nil {
						return err
					}
					capacity = min(capacity, n)
				}
			}
			next, _ := row["detour"].(string)
			if next == "" || next == "routervpn-node-physical-egress" {
				if i != 0 {
					return bad
				}
				return nil
			}
			return walk(next)
		}
		if err := walk(tag); err != nil {
			return nil, nil, err
		}
		if actual > capacity {
			return nil, nil, bad
		}
		ceilings[i] = capacity
		plan.Ceiling = min(plan.Ceiling, capacity)
	}
	return capturePlan(plan), ceilings, nil
}

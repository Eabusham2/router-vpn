package mobilemultihop

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"router-vpn/internal/common"
)

const ParallelDNSType = "routervpn-parallel"

type DNSUpstream = common.DNSUpstream

func ValidateDNSUpstreams(upstreams []DNSUpstream, enabled bool) error {
	return common.ValidateDNSUpstreams(upstreams, enabled)
}

func ParallelDNSUpstreams(profile map[string]any) ([]DNSUpstream, bool, error) {
	enabled, exists := profile["dns_parallel"].(bool)
	if _, present := profile["dns_parallel"]; present && !exists {
		return nil, false, errors.New("parallel DNS must be a Boolean")
	}
	var upstreams []DNSUpstream
	if raw, present := profile["dns_upstreams"]; present {
		encoded, err := json.Marshal(raw)
		if err != nil || exactJSON(encoded, &upstreams, 8192) != nil {
			return nil, false, errors.New("invalid explicit DNS resolver list")
		}
	}
	return upstreams, enabled, ValidateDNSUpstreams(upstreams, enabled)
}

// ApplyParallelDNS preserves the final resolver tag and the original outbound.
// It is called while constructing the graph, before any native owner seals it.
func ApplyParallelDNS(dnsConfig, profile map[string]any, udp bool) error {
	upstreams, enabled, err := ParallelDNSUpstreams(profile)
	if err != nil || !enabled {
		return err
	}
	tag, ok := dnsConfig["final"].(string)
	servers, rowsOK := dnsConfig["servers"].([]any)
	if !ok || tag == "" || !rowsOK {
		return errors.New("parallel DNS requires the captured final resolver")
	}
	var original map[string]any
	for _, raw := range servers {
		if row, ok := raw.(map[string]any); ok && row["tag"] == tag {
			original = row
			break
		}
	}
	if original == nil {
		return errors.New("parallel DNS final resolver is missing")
	}
	group := original["type"] == ParallelDNSType
	owned := map[string]bool{}
	if group {
		members, err := parallelDNSMembers(original)
		if err != nil {
			return err
		}
		for _, member := range members {
			owned[member] = true
		}
		for _, raw := range servers {
			if row, ok := raw.(map[string]any); ok && row["tag"] == tag+"-upstream-0" {
				original = row
				break
			}
		}
	}
	detour, _ := original["detour"].(string)
	if detour == "" || detour == "direct" {
		return errors.New("parallel DNS requires an explicit VPN outbound")
	}
	kept := make([]any, 0, len(servers)+len(upstreams))
	for _, raw := range servers {
		row, ok := raw.(map[string]any)
		if !ok {
			return errors.New("invalid DNS server")
		}
		name, _ := row["tag"].(string)
		if strings.HasPrefix(name, tag+"-upstream-") && !owned[name] {
			return errors.New("parallel DNS member tag collides with an existing resolver")
		}
		if name != tag && !owned[name] {
			kept = append(kept, raw)
		}
	}
	members := make([]string, 0, len(upstreams))
	for i, upstream := range upstreams {
		if !udp && (upstream.Protocol == "udp" || upstream.Protocol == "h3") {
			return errors.New("this VPN path requires TCP, DoT or DoH resolvers")
		}
		address, _ := netip.ParseAddr(upstream.Host)
		if profile["ipv6_mode"] == "off" && address.Is6() {
			return errors.New("an IPv6 resolver requires IPv6 enabled")
		}
		name := fmt.Sprintf("%s-upstream-%d", tag, i)
		row := map[string]any{"type": upstream.Protocol, "tag": name, "server": upstream.Host, "server_port": float64(upstream.Port), "detour": detour}
		if upstream.ServerName != "" {
			row["tls"] = map[string]any{"enabled": true, "server_name": upstream.ServerName}
		}
		if upstream.Path != "" {
			row["path"] = upstream.Path
		}
		kept = append(kept, row)
		members = append(members, name)
	}
	// Keep the final resolver first for existing graph capture consumers.
	dnsConfig["servers"] = append([]any{map[string]any{"type": ParallelDNSType, "tag": tag, "servers": members}}, kept...)
	return nil
}

// The group owns no socket. Its literal members must all use the same captured
// final outbound. The native proof queries the group; the first member supplies
// the original primary resolver fields for existing status views.
func selectedDNSPrimary(servers []any, selected map[string]any, detour string) map[string]any {
	if selected == nil || detour == "" {
		return nil
	}
	if selected["type"] != ParallelDNSType {
		if selected["detour"] != detour {
			return nil
		}
		return selected
	}
	members, err := parallelDNSMembers(selected)
	if err != nil || len(selected) != 3 {
		return nil
	}
	var primary map[string]any
	for i, tag := range members {
		var member map[string]any
		for _, raw := range servers {
			row, _ := raw.(map[string]any)
			if row["tag"] == tag {
				if member != nil || externalDNSTransport(row, detour, true, true) != nil {
					return nil
				}
				member = row
			}
		}
		if member == nil {
			return nil
		}
		if i == 0 {
			primary = member
		}
	}
	return primary
}

func parallelDNSMembers(server map[string]any) ([]string, error) {
	var members []string
	raw, err := json.Marshal(server["servers"])
	if err != nil || json.Unmarshal(raw, &members) != nil || len(members) < 2 || len(members) > 4 {
		return nil, errors.New("parallel DNS requires two to four captured resolver tags")
	}
	seen := map[string]bool{}
	for _, tag := range members {
		if !exactID.MatchString(tag) || tag == server["tag"] || seen[tag] {
			return nil, errors.New("invalid parallel DNS resolver identity")
		}
		seen[tag] = true
	}
	return members, nil
}

func ApplyDNSPolicy(configJSON, profileJSON string) (string, error) {
	var graph, profile map[string]any
	if exactJSON([]byte(configJSON), &graph, 8<<20) != nil || exactJSON([]byte(profileJSON), &profile, 4<<20) != nil {
		return "", errors.New("DNS policy requires the original graph and profile")
	}
	_, enabled, err := ParallelDNSUpstreams(profile)
	if err != nil {
		return "", err
	}
	if !enabled {
		return configJSON, nil
	}
	dnsConfig, ok := graph["dns"].(map[string]any)
	if !ok {
		return "", errors.New("this native graph has no selected DNS owner")
	}
	udp := true
	if ext, ok := profile["external"].(map[string]any); ok {
		protocol, _ := ext["protocol"].(string)
		udp = externalUDP(protocol) || protocol == "openvpn"
	}
	if err := ApplyParallelDNS(dnsConfig, profile, udp); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(graph)
	return string(encoded), err
}

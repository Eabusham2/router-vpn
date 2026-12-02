package mobilemultihop

import (
	"encoding/json"
	"net/netip"
	"slices"
)

func registeredEntryHomeAddresses(profile map[string]any) ([]string, error) {
	addresses := []string{}
	for _, field := range []string{"adguard_ipv4", "adguard_ipv6"} {
		text, err := externalOptionalString(profile, field)
		if err != nil {
			return nil, err
		}
		if text == "" {
			continue
		}
		ip, err := netip.ParseAddr(text)
		if err != nil || ip.String() != text || ip.Is4In6() || ip.Zone() != "" || !ip.IsPrivate() || ip.IsLoopback() || field == "adguard_ipv4" && !ip.Is4() || field == "adguard_ipv6" && !ip.Is6() {
			return nil, nodeChainServerPlanError
		}
		addresses = append(addresses, text)
	}
	return addresses, nil
}

func registeredSelectedHome(m *registeredImportedCapture, addresses []string) (string, error) {
	if m == nil {
		return "", nil
	}
	mode := predecessorText(m.selected.Profile, "dns_mode")
	if mode != "" && mode != "home" {
		return "", nil
	}
	if len(addresses) == 0 {
		return "", nodeChainServerPlanError
	}
	host := predecessorText(m.selected.Profile, "dns_host")
	if host == "" {
		host = addresses[0]
	}
	if !slices.Contains(addresses, host) {
		return "", nodeChainServerPlanError
	}
	return host, nil
}

// The commitment precedes all tag namespacing and independent device keys.
// Home records the original entry resolver, including its transport and TLS
// policy, so the Local and Server projections bind the same DNS intent.
func registeredDNSPolicy(final *NodeProfile, imported *registeredImportedCapture, home string) (map[string]any, error) {
	if (final == nil) == (imported == nil) {
		return nil, nodeChainServerError
	}
	if final != nil {
		var graph map[string]any
		if final.validateNodeDesktopCapture() != nil || exactJSON([]byte(final.config), &graph, 4<<20) != nil {
			return nil, nodeChainServerError
		}
		dns, ok := graph["dns"].(map[string]any)
		if !ok {
			return nil, nodeChainServerError
		}
		return dns, nil
	}
	if imported.validate() != nil {
		return nil, nodeChainServerError
	}
	selection := imported.selected
	mode := predecessorText(selection.Profile, "dns_mode")
	isHome := mode == "" || mode == "home"
	if isHome {
		ip, err := netip.ParseAddr(home)
		if err != nil || ip.String() != home || ip.Is4In6() || ip.Zone() != "" || !ip.IsPrivate() || ip.IsLoopback() {
			return nil, nodeChainServerError
		}
		selection.Profile = predecessorCopy(selection.Profile)
		selection.Profile["dns_mode"], selection.Profile["dns_host"] = "custom", home
		if predecessorText(selection.Profile, "dns_protocol") == "" {
			selection.Profile["dns_protocol"] = "udp"
		}
	}
	ipv6, _, err := externalDevicePolicy(selection.Profile)
	if err != nil {
		return nil, err
	}
	dns, _, err := externalSelectedDNS(selection, ipv6, externalUDP(imported.mode) || isHome)
	if err != nil {
		return nil, err
	}
	if isHome {
		for _, raw := range dns["servers"].([]any) {
			row := raw.(map[string]any)
			if row["detour"] == ExternalFinalTag {
				row["detour"] = NodeChainServerEntryHomeTag
			}
		}
	}
	return dns, nil
}

func (c *NodeChain) RegisteredDNSPolicySHA256() (string, error) {
	if c == nil || c.registered == nil || c.validateCapture() != nil {
		return "", nodeChainError
	}
	last := len(c.nodes) - 1
	var entry map[string]any
	if c.nodes[0] != nil {
		entry = c.nodes[0].profile
	}
	addresses, err := registeredEntryHomeAddresses(entry)
	if err != nil {
		return "", err
	}
	home, err := registeredSelectedHome(c.registered.imports[last], addresses)
	if err != nil {
		return "", err
	}
	dns, err := registeredDNSPolicy(c.nodes[last], c.registered.imports[last], home)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(dns)
	return externalDigest(raw), err
}

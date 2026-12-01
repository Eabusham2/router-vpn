package mobilemultihop

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"

	"router-vpn/internal/applexray"
)

func importedPairedFinal(mode, files, profile, start, bootstrap string) (*NodeProfile, error) {
	var value map[string]any
	if exactJSON([]byte(profile), &value, 256<<10) != nil || value == nil {
		return nil, nodeLaunchInputError
	}
	if kind, ok := value["node_kind"]; ok && kind != "" && kind != "router-vpn" {
		return nil, nodeLaunchInputError
	}
	value["node_kind"] = "router-vpn"
	encoded, e := json.Marshal(value)
	if e != nil {
		return nil, e
	}
	if applexray.ValidNodeHostname(predecessorText(value, "endpoint")) {
		source := nodeChainEnrolledPeer{enrolledPeerKind, nodeProfileInputs{mode, files, string(encoded), start, bootstrap}}
		return source.model()
	}
	return NewNodeProfile(mode, files, string(encoded), start, bootstrap)
}

func ImportedPairedFinalPreview(mode, files, profile, start, bootstrap string) (string, error) {
	n, e := importedPairedFinal(mode, files, profile, start, bootstrap)
	if e != nil {
		return "", e
	}
	return n.config, nil
}

func enrolledExcluded(profiles []map[string]any, physical [][]ExternalDesktopPhysicalRoot) []string {
	var ips []string
	add := func(text string) {
		ip, e := netip.ParseAddr(text)
		if e == nil && !slices.Contains(ips, ip.String()) {
			ips = append(ips, ip.String())
		}
	}
	for _, profile := range profiles {
		add(predecessorText(profile, "endpoint"))
		if u, e := privateAPI(predecessorText(profile, "router_api")); e == nil {
			add(u.Hostname())
		}
	}
	for _, group := range physical {
		for _, root := range group {
			for _, v := range root.Destinations {
				add(v.Host)
			}
		}
	}
	slices.Sort(ips)
	return ips
}

func bindEnrolledPeer(n *NodeProfile, row map[string]any, root ExternalDesktopPhysicalRoot, resolver, lower string, exclusions []string, only4 bool) error {
	if n == nil || n.enrolledPeer == nil || row == nil || lower == "" || resolver == "" || row["detour"] != lower || row["type"] != root.Type {
		return nodeChainError
	}
	original, e := n.enrolledPeer.profile()
	if e != nil {
		return e
	}
	model := predecessorText(n.profile, "endpoint")
	var networks []string
	for _, peer := range root.Destinations {
		if peer.Host != model || peer.Port < 1 || peer.Port > 65535 || peer.Network != "tcp" && peer.Network != "udp" {
			return nodeChainError
		}
		text := peer.Network + "/" + strconv.Itoa(peer.Port)
		if !slices.Contains(networks, text) {
			networks = append(networks, text)
		}
	}
	if len(networks) == 0 {
		return nodeChainError
	}
	slices.Sort(networks)
	q := map[string]any{"server": resolver}
	if only4 {
		q["strategy"] = "ipv4_only"
	}
	row["domain_resolver"] = q
	row["routervpn_enrolled_peer"] = map[string]any{"owner": n.enrolledSourceSHA(), "host": predecessorText(original, "endpoint"), "model": model, "roots": networks, "excluded": exclusions}
	return nil
}

func bindImportedPairedPeer(first, last map[string]any, n *NodeProfile, entry *ExternalPolicy) error {
	src := first["dns"].(map[string]any)
	target := last["dns"].(map[string]any)
	rows, _ := src["servers"].([]any)
	names := map[string]string{}
	for i, raw := range rows {
		v := raw.(map[string]any)
		names[predecessorText(v, "tag")] = "routervpn-imported-entry-dns-" + strconv.Itoa(i)
	}
	original := predecessorText(src, "final")
	tag := names[original]
	if tag == "" {
		return nodeChainError
	}
	servers, _ := target["servers"].([]any)
	for _, raw := range rows {
		v := predecessorCopy(raw.(map[string]any))
		v["tag"] = names[predecessorText(v, "tag")]
		if v["type"] != ParallelDNSType {
			v["detour"] = "entry-wg"
		}
		if e := predecessorRelabelResolver(v, names); e != nil {
			return e
		}
		servers = append(servers, v)
	}
	target["servers"] = servers
	if !resolverOwnedBy(servers, tag, "entry-wg") {
		return nodeChainError
	}
	upper, e := n.DesktopCapture()
	if e != nil {
		return e
	}
	lower, e := entry.DesktopCapture()
	if e != nil {
		return e
	}
	excluded := enrolledExcluded([]map[string]any{entry.capture.Profile, n.profile}, [][]ExternalDesktopPhysicalRoot{lower.PhysicalRoots})
	for _, root := range upper.PhysicalRoots {
		var matches []map[string]any
		for _, family := range []string{"outbounds", "endpoints"} {
			group, _ := last[family].([]any)
			for _, raw := range group {
				row := raw.(map[string]any)
				if row["detour"] == "entry-wg" && row["type"] == root.Type {
					matches = append(matches, row)
				}
			}
		}
		if len(matches) != 1 {
			return nodeChainError
		}
		if e := bindEnrolledPeer(n, matches[0], root, tag, "entry-wg", excluded, target["strategy"] == "ipv4_only"); e != nil {
			return e
		}
	}
	return nil
}

func resolverOwnedBy(servers []any, tag, lower string) bool {
	for _, raw := range servers {
		v, _ := raw.(map[string]any)
		if v["tag"] == tag {
			return selectedDNSPrimary(servers, v, lower) != nil
		}
	}
	return false
}

package mobilemultihop

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
)

// FreezeNodeTransportAssets binds the selected transport's saved dial address while preserving its TLS name, credentials and unrelated endpoints.
func FreezeNodeTransportAssets(files map[string][]byte, host, address string) (map[string][]byte, error) {
	copy := map[string][]byte{}
	for name, body := range files {
		copy[name] = append([]byte(nil), body...)
		switch name {
		case "wg.conf", "wg-socks.conf", "awg.conf", "awg-socks.conf":
			lines := strings.Split(string(body), "\n")
			for i, line := range lines {
				key, value, ok := strings.Cut(line, "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "Endpoint") {
					continue
				}
				value = strings.TrimSpace(strings.SplitN(value, "#", 2)[0])
				captured, port, e := net.SplitHostPort(value)
				if e != nil {
					return nil, errors.New("native peer endpoint is malformed")
				}
				if SameNativeNodeHost(captured, host) {
					lines[i] = key + "= " + net.JoinHostPort(address, port)
				}
			}
			copy[name] = []byte(strings.Join(lines, "\n"))
		case "sing-box.json", "xray.json", "outer-xray.json", "middle-sing-box.json":
			var graph map[string]any
			if exactJSON(body, &graph, 4<<20) != nil {
				return nil, errors.New("native transport JSON is ambiguous")
			}
			outs, _ := graph["outbounds"].([]any)
			for _, raw := range outs {
				out, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if server, ok := out["server"].(string); ok && strings.EqualFold(server, host) {
					out["server"] = address
					if tls, ok := out["tls"].(map[string]any); ok && tls["enabled"] == true && (tls["server_name"] == nil || tls["server_name"] == "") {
						tls["server_name"] = host
					}
				}
				settings, _ := out["settings"].(map[string]any)
				peers, _ := settings["vnext"].([]any)
				for _, raw := range peers {
					if peer, ok := raw.(map[string]any); ok {
						if value, ok := peer["address"].(string); ok && strings.EqualFold(value, host) {
							peer["address"] = address
						}
					}
				}
			}
			value, e := json.Marshal(graph)
			if e != nil {
				return nil, e
			}
			copy[name] = value
		case "sslocal.json":
			// SIP003 keeps its physical TCP address at the document root.
			// Freeze that exact node alongside the wrapper's HY2 UDP address;
			// plugin TLS name/path and credentials remain captured verbatim.
			var helper map[string]any
			if exactJSON(body, &helper, 4<<20) != nil {
				return nil, errors.New("native SIP003 JSON is ambiguous")
			}
			if server, ok := helper["server"].(string); ok && strings.EqualFold(server, host) {
				helper["server"] = address
			}
			value, err := json.Marshal(helper)
			if err != nil {
				return nil, err
			}
			copy[name] = value
		}
	}
	return copy, nil
}

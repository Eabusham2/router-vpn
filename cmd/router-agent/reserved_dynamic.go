package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
)

// withReservedPorts captures fixed and generated listener reservations before
// the tunnel and administrator services receive their startup configuration.
func withReservedPorts(c cfg, path string) cfg {
	reserved := map[int]bool{}
	controllers := map[int]bool{}
	services := map[int]bool{}
	for _, port := range c.ReservedPorts {
		if port >= 1 && port <= 65535 {
			reserved[port] = true
		}
	}
	// These fixed/default management, transport, and private-control ports are
	// protected on every startup even when the persisted router-agent.json came
	// from an older release that did not list them yet. Public transport ports
	// are reserved from broad Protected DMZ so only their explicit owner can use
	// them. Custom listener ports are added below from generated configuration.
	for _, p := range []int{
		22,    // SSH
		53,    // DNS / AdGuard service
		80,    // ACME external control
		1080,  // private SOCKS5
		3000,  // AdGuard admin UI
		8389,  // AES-256-GCM ciphertext XOR-whitening public transport
		8786,  // authenticated Setup Center
		8787,  // private router-agent API
		8789,  // loopback read-only admin plane
		8790,  // loopback mutation admin plane
		8791,  // loopback forwarding/Protected-DMZ admin extension
		8792,  // loopback Stop/Emergency/Resume server control plane
		8793,  // loopback exact-SHA Portainer update controller
		9443,  // Portainer
		14444, // default OverTLS loopback backend
		18080, // default ACME internal target; external 80 may map here
		45999, // DAITA-like private cover sink
	} {
		reserved[p] = true
	}

	// Private per-session multihop relay listeners must never enter broad WAN forwarding.
	for port := 26240; port <= 26271; port++ {
		reserved[port] = true
	}

	root := filepath.Dir(path)
	for _, conf := range []string{
		filepath.Join(root, "wireguard", "wg0.conf"),
		filepath.Join(root, "awg2", "awg0.conf"),
	} {
		if x, err := os.ReadFile(conf); err == nil {
			for _, m := range regexp.MustCompile(`(?mi)^ListenPort\s*=\s*(\d+)\s*$`).FindAllSubmatch(x, -1) {
				if p, err := strconv.Atoi(string(m[1])); err == nil && p >= 1 && p <= 65535 {
					reserved[p], services[p] = true, true
				}
			}
		}
	}

	addJSONPorts := func(file string) {
		x, err := os.ReadFile(file)
		if err != nil {
			return
		}
		var v map[string]any
		if json.Unmarshal(x, &v) != nil {
			return
		}
		if list, ok := v["inbounds"].([]any); ok {
			for _, item := range list {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				for _, key := range []string{"listen_port", "port"} {
					if n, ok := m[key].(float64); ok && n >= 1 && n <= 65535 {
						reserved[int(n)], services[int(n)] = true, true
					}
				}
			}
		}
		if experimental, ok := v["experimental"].(map[string]any); ok {
			if api, ok := experimental["clash_api"].(map[string]any); ok {
				if address, ok := api["external_controller"].(string); ok {
					host, raw, err := net.SplitHostPort(address)
					port, portErr := strconv.Atoi(raw)
					ip := net.ParseIP(host)
					if err == nil && portErr == nil && ip != nil && ip.IsLoopback() && port > 0 && port <= 65535 {
						reserved[port], controllers[port] = true, true
					}
				}
			}
		}
	}
	addJSONPorts(filepath.Join(root, "transports", "server.json"))
	addJSONPorts(filepath.Join(root, "xray", "server.json"))
	addJSONPorts(filepath.Join(root, "socks5.json"))

	addScalarPorts := func(file string, keys ...string) {
		x, err := os.ReadFile(file)
		if err != nil {
			return
		}
		var v map[string]any
		if json.Unmarshal(x, &v) != nil {
			return
		}
		for _, key := range keys {
			if n, ok := v[key].(float64); ok && n >= 1 && n <= 65535 {
				reserved[int(n)], services[int(n)] = true, true
			}
		}
	}
	addScalarPorts(filepath.Join(root, "tls", "generated.json"), "ss_v2ray_port", "naive_port")
	addScalarPorts(filepath.Join(root, "aux", "generated.json"), "overtls_port", "overtls_internal_port", "ssr_port")

	if x, err := os.ReadFile(filepath.Join(root, "rosenpass", "server.toml")); err == nil {
		for _, m := range regexp.MustCompile(`(?m)["'](?:0\.0\.0\.0|\[::\]):(\d+)["']`).FindAllSubmatch(x, -1) {
			if p, err := strconv.Atoi(string(m[1])); err == nil && p >= 1 && p <= 65535 {
				reserved[p], services[p] = true, true
			}
		}
	}

	ports := make([]int, 0, len(reserved))
	for p := range reserved {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	c.LegacyReservedPorts = append([]int(nil), ports...)
	c.ReservedPorts = ports
	if all, err := withEnrollmentReservedPorts(ports); err == nil {
		c.ReservedPorts = all
	}
	// A loopback TCP controller can share a numeric port with a public UDP
	// service or a TCP listener on another local address. Preserve Stop's service
	// role in that case. WAN input rules never block the loopback controller.
	for port := range services {
		delete(controllers, port)
	}
	c.ProxyControllerOnlyPorts = sortedIntKeys(controllers)
	return c
}

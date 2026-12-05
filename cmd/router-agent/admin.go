package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultAdminListen = "127.0.0.1:8789"

type adminServer struct {
	token string
	cfg   cfg
}

type adminPeer struct {
	Source              string   `json:"source"`
	Interface           string   `json:"interface"`
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips,omitempty"`
	LatestHandshakeUnix int64    `json:"latest_handshake_unix,omitempty"`
	HandshakeAgeSeconds int64    `json:"handshake_age_seconds,omitempty"`
	RXBytes             uint64   `json:"rx_bytes,omitempty"`
	TXBytes             uint64   `json:"tx_bytes,omitempty"`
	State               string   `json:"state"`
}

type adminListener struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
}

// The admin plane is intentionally separate from the tunnel-client API. It is
// loopback-only and uses the Setup Center's server-side token, so a VPN client's
// forwarding token never becomes a blanket server-administration credential.
func startAdminPlane(c cfg) {
	tokenPath := getenv("ROUTER_VPN_ADMIN_TOKEN_FILE", "/etc/router-vpn/setup-center.token")
	var token string
	for attempt := 0; attempt < 60; attempt++ {
		if b, err := os.ReadFile(tokenPath); err == nil {
			token = strings.TrimSpace(string(b))
		}
		if len(token) >= 32 && c.WANInterface != "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if len(token) < 32 || c.WANInterface == "" {
		log.Printf("router admin plane disabled: setup token/config unavailable")
		return
	}
	if c.NftTable == "" {
		c.NftTable = "router_vpn"
	}
	a := &adminServer{token: token, cfg: c}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/admin/clients", a.clients)
	mux.HandleFunc("/api/admin/status", a.status)
	listen := getenv("ROUTER_VPN_ADMIN_LISTEN", defaultAdminListen)
	host, _, err := net.SplitHostPort(listen)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !ip.IsLoopback() {
		log.Printf("router admin plane disabled: listen address must be loopback")
		return
	}
	server := &http.Server{Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("router read-only admin plane listening on %s", listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("router admin plane stopped: %v", err)
	}
}

func (a *adminServer) authorized(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.token)) == 1
}

func (a *adminServer) requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return false
	}
	if !a.authorized(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return false
	}
	return true
}

func writeAdminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (a *adminServer) clients(w http.ResponseWriter, r *http.Request) {
	if !a.requireGET(w, r) {
		return
	}
	peers, sources, errs := collectWireGuardPeers()
	flows, transports, coverage := collectProxyConnections(r.Context(), proxyConfigRoot())
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"clients":           peers,
		"proxy_connections": flows,
		"proxy_transports":  transports,
		"proxy_coverage":    coverage,
		"coverage": map[string]any{
			"sources":               sources,
			"semantics":             "WireGuard-family peers use handshake state. Proxy connections are separately reported live flows, with source endpoints rather than device identity.",
			"other_proxy_protocols": "Native engine flows and established TCP transport observations have separate coverage and authentication limits.",
		},
		"errors": errs,
	})
}

// Native controllers are read from private server configuration. Their secrets
// and browsing destinations never enter the administrator response or bundles.
type proxyFlow struct {
	Backend        string `json:"backend"`
	ID             string `json:"id"`
	Protocol       string `json:"protocol"`
	Network        string `json:"network"`
	SourceEndpoint string `json:"source_endpoint"`
	UploadBytes    int64  `json:"upload_bytes"`
	DownloadBytes  int64  `json:"download_bytes"`
	StartedAt      string `json:"started_at"`
	Identity       string `json:"identity"`
}

type proxyTransport struct {
	Protocol       string  `json:"protocol"`
	SourceEndpoint string  `json:"source_endpoint"`
	LocalEndpoint  string  `json:"local_endpoint"`
	Process        string  `json:"process,omitempty"`
	UploadBytes    *uint64 `json:"upload_bytes,omitempty"`
	DownloadBytes  *uint64 `json:"download_bytes,omitempty"`
}

type proxyCoverage struct {
	Backend    string `json:"backend"`
	State      string `json:"state"`
	ObservedAt string `json:"observed_at,omitempty"`
	Count      int    `json:"count"`
	Detail     string `json:"detail"`
}

type proxyController struct {
	backend  string
	path     string
	address  string
	secret   string
	original []byte
	inbounds map[string]string
}

var proxyFlowID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func proxyConfigRoot() string {
	return filepath.Dir(getenv("ROUTER_VPN_CONFIG", getenv("HOMEVPN_ROUTER_CONFIG", "/etc/router-vpn/router-agent.json")))
}

func loadProxyController(root, backend string) (proxyController, error) {
	relative := map[string]string{"sing-box-transports": "transports/server.json", "sing-box-socks5": "socks5.json"}[backend]
	if relative == "" {
		return proxyController{}, fmt.Errorf("unknown proxy backend")
	}
	c := proxyController{backend: backend, path: filepath.Join(root, relative), inbounds: map[string]string{}}
	body, err := readPrivilegedState(c.path, 2<<20)
	if err != nil {
		return c, fmt.Errorf("private engine configuration unavailable")
	}
	var conf struct {
		Experimental struct {
			ClashAPI struct {
				Address string `json:"external_controller"`
				Secret  string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
		Inbounds []struct {
			Type string `json:"type"`
			Tag  string `json:"tag"`
			Port int    `json:"listen_port"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(body, &conf) != nil {
		return c, fmt.Errorf("invalid engine configuration")
	}
	api := conf.Experimental.ClashAPI
	host, rawPort, err := net.SplitHostPort(api.Address)
	ip := net.ParseIP(host)
	port, portErr := strconv.Atoi(rawPort)
	if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || port < 1 || port > 65535 {
		return c, fmt.Errorf("authenticated loopback connection API is not configured")
	}
	if len(api.Secret) == 0 || len(api.Secret) > 4096 {
		return c, fmt.Errorf("private connection API credential unavailable")
	}
	for _, char := range api.Secret {
		if char < 33 || char > 126 {
			return c, fmt.Errorf("private connection API credential invalid")
		}
	}
	for _, inbound := range conf.Inbounds {
		protocol := map[string]string{"shadowsocks": "Shadowsocks 2022", "hysteria2": "Hysteria2", "socks": "Private SOCKS5"}[inbound.Type]
		if protocol != "" && inbound.Port > 0 && inbound.Port <= 65535 {
			key := inbound.Type
			if inbound.Tag != "" {
				key += "/" + inbound.Tag
			}
			c.inbounds[key] = protocol
		}
	}
	if len(c.inbounds) == 0 {
		return c, fmt.Errorf("no supported proxy inbounds configured")
	}
	c.address, c.secret, c.original = net.JoinHostPort(ip.String(), rawPort), api.Secret, body
	return c, nil
}

func (c proxyController) unchanged() bool {
	body, err := readPrivilegedState(c.path, 2<<20)
	return err == nil && bytes.Equal(body, c.original)
}

func (c proxyController) request(ctx context.Context, method, path string) ([]byte, error) {
	if !(method == http.MethodGet && path == "/connections") && !(method == http.MethodDelete && strings.HasPrefix(path, "/connections/") && proxyFlowID.MatchString(strings.TrimPrefix(path, "/connections/"))) {
		return nil, fmt.Errorf("invalid connection API path")
	}
	if !c.unchanged() {
		return nil, fmt.Errorf("engine configuration changed before observation")
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+c.address+path, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid connection API request")
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 750 * time.Millisecond}).DialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 1500 * time.Millisecond, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connection API unavailable")
	}
	defer resp.Body.Close()
	if (method == http.MethodGet && resp.StatusCode != http.StatusOK) || (method == http.MethodDelete && resp.StatusCode != http.StatusNoContent) {
		return nil, fmt.Errorf("connection API rejected request")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(body) > 2<<20 {
		return nil, fmt.Errorf("invalid or oversized connection API response")
	}
	if !c.unchanged() {
		return nil, fmt.Errorf("engine configuration changed during observation")
	}
	return body, nil
}

func parseProxyFlows(c proxyController, body []byte) ([]proxyFlow, error) {
	var snapshot struct {
		Connections json.RawMessage `json:"connections"`
	}
	if json.Unmarshal(body, &snapshot) != nil || len(snapshot.Connections) == 0 {
		return nil, fmt.Errorf("invalid connection snapshot")
	}
	var rows []struct {
		ID       string `json:"id"`
		Metadata struct {
			Network string `json:"network"`
			Type    string `json:"type"`
			IP      string `json:"sourceIP"`
			Port    string `json:"sourcePort"`
		} `json:"metadata"`
		Upload   int64     `json:"upload"`
		Download int64     `json:"download"`
		Start    time.Time `json:"start"`
	}
	if json.Unmarshal(snapshot.Connections, &rows) != nil || len(rows) > 1024 {
		return nil, fmt.Errorf("invalid or oversized connection snapshot")
	}
	out := make([]proxyFlow, 0, len(rows))
	seen := map[string]bool{}
	for _, row := range rows {
		protocol := c.inbounds[row.Metadata.Type]
		if protocol == "" {
			continue
		}
		ip := net.ParseIP(row.Metadata.IP)
		port, err := strconv.Atoi(row.Metadata.Port)
		if !proxyFlowID.MatchString(row.ID) || seen[row.ID] || ip == nil || ip.IsUnspecified() || err != nil || port < 1 || port > 65535 || row.Upload < 0 || row.Download < 0 || row.Start.IsZero() || (row.Metadata.Network != "tcp" && row.Metadata.Network != "udp") {
			return nil, fmt.Errorf("invalid native flow record")
		}
		seen[row.ID] = true
		identity := "Protocol accepted; shared credential does not identify a device"
		if protocol == "Private SOCKS5" {
			identity = "Private listener; device identity unavailable"
		}
		out = append(out, proxyFlow{Backend: c.backend, ID: row.ID, Protocol: protocol, Network: row.Metadata.Network, SourceEndpoint: net.JoinHostPort(ip.String(), row.Metadata.Port), UploadBytes: row.Upload, DownloadBytes: row.Download, StartedAt: row.Start.UTC().Format(time.RFC3339), Identity: identity})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func collectProxyConnections(ctx context.Context, root string) ([]proxyFlow, []proxyTransport, []proxyCoverage) {
	flows := []proxyFlow{}
	coverage := []proxyCoverage{}
	for _, backend := range []string{"sing-box-transports", "sing-box-socks5"} {
		c, err := loadProxyController(root, backend)
		var rows []proxyFlow
		if err == nil {
			var body []byte
			body, err = c.request(ctx, http.MethodGet, "/connections")
			if err == nil {
				rows, err = parseProxyFlows(c, body)
			}
		}
		if err != nil {
			coverage = append(coverage, proxyCoverage{Backend: backend, State: "unavailable", Detail: err.Error()})
			continue
		}
		flows = append(flows, rows...)
		coverage = append(coverage, proxyCoverage{Backend: backend, State: "available", ObservedAt: time.Now().UTC().Format(time.RFC3339), Count: len(rows), Detail: "Native active flows and payload counters. Multiple flows may belong to one device. Destinations and credentials are omitted. Closing one flow permits reconnecting."})
	}
	transports, observation := collectProxyTCP(ctx, root)
	coverage = append(coverage, observation)
	return flows, transports, coverage
}

// Other engines have no configured authenticated session API. Established TCP
// sockets show transport activity only, including possible pre-authentication
// traffic. Shared UDP listeners cannot enumerate clients and are not fabricated.
func collectProxyTCP(ctx context.Context, root string) ([]proxyTransport, proxyCoverage) {
	coverage := proxyCoverage{Backend: "other-proxy-tcp", State: "unavailable", Detail: "Established TCP transport only; authentication and device identity are unknown. TCP socket bytes include framing. Process names require visibility into the engine PID namespace. Shared UDP listeners cannot enumerate clients."}
	listeners, err := proxyTCPListeners(root)
	if err != nil {
		coverage.Detail = err.Error() + ". " + coverage.Detail
		return []proxyTransport{}, coverage
	}
	ctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ss", "-H", "-t", "-n", "-i", "-p", "-a")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return []proxyTransport{}, coverage
	}
	if err = cmd.Start(); err != nil {
		return []proxyTransport{}, coverage
	}
	body, readErr := io.ReadAll(io.LimitReader(stdout, (1<<20)+1))
	if len(body) > 1<<20 || readErr != nil {
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	if err != nil || readErr != nil || len(body) > 1<<20 {
		return []proxyTransport{}, coverage
	}
	rows := parseProxyTCP(string(body), listeners)
	if len(rows) > 2048 {
		coverage.Detail = "TCP observation exceeds the bounded snapshot limit. " + coverage.Detail
		return []proxyTransport{}, coverage
	}
	coverage.State, coverage.Count, coverage.ObservedAt = "available", len(rows), time.Now().UTC().Format(time.RFC3339)
	return rows, coverage
}

type proxyTCPListener struct {
	Protocol  string
	Addresses []net.IP
}

func proxyTCPListeners(root string) (map[int]proxyTCPListener, error) {
	ports := map[int]proxyTCPListener{}
	add := func(port int, protocol, listen string) error {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid configured proxy listener")
		}
		if ports[port].Protocol != "" && ports[port].Protocol != protocol {
			return fmt.Errorf("ambiguous configured proxy TCP listener")
		}
		var address net.IP
		if listen != "" {
			address = net.ParseIP(strings.Trim(listen, "[]"))
			if address == nil {
				return fmt.Errorf("proxy listener bind address is not observable as a literal TCP address")
			}
		}
		entry := ports[port]
		entry.Protocol = protocol
		entry.Addresses = append(entry.Addresses, address)
		ports[port] = entry
		return nil
	}
	for _, item := range []struct {
		path string
		keys map[string]string
	}{
		{"tls/generated.json", map[string]string{"naive_port": "Naive", "ss_v2ray_port": "SS + v2ray-plugin"}},
		{"aux/generated.json", map[string]string{"overtls_port": "OverTLS", "ssr_port": "ShadowsocksR"}},
	} {
		body, err := readPrivilegedState(filepath.Join(root, item.path), 512<<10)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("private proxy listener configuration unavailable")
		}
		var conf map[string]json.RawMessage
		if json.Unmarshal(body, &conf) != nil {
			return nil, fmt.Errorf("invalid proxy listener configuration")
		}
		for key, name := range item.keys {
			if raw, exists := conf[key]; exists {
				var port int
				if json.Unmarshal(raw, &port) != nil {
					return nil, fmt.Errorf("invalid proxy listener port")
				}
				if err = add(port, name, ""); err != nil {
					return nil, err
				}
			}
		}
	}
	body, err := readPrivilegedState(filepath.Join(root, "xray/server.json"), 2<<20)
	if err == nil {
		var conf struct {
			Inbounds []struct {
				Protocol string `json:"protocol"`
				Port     int    `json:"port"`
				Listen   string `json:"listen"`
			} `json:"inbounds"`
		}
		if json.Unmarshal(body, &conf) != nil {
			return nil, fmt.Errorf("invalid Xray listener configuration")
		}
		for _, inbound := range conf.Inbounds {
			if inbound.Protocol == "vless" {
				if err = add(inbound.Port, "Xray VLESS (REALITY/XHTTP)", inbound.Listen); err != nil {
					return nil, err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("private Xray listener configuration unavailable")
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no other proxy TCP listeners configured")
	}
	return ports, nil
}

var proxySocketCounter = regexp.MustCompile(`\b(bytes_sent|bytes_received):(\d+)\b`)
var proxySocketProcess = regexp.MustCompile(`users:\(\("([A-Za-z0-9_.+-]{1,64})",pid=(\d+)`)

func parseProxyTCP(body string, listeners map[int]proxyTCPListener) []proxyTransport {
	rows := []proxyTransport{}
	listening := map[int][]net.IP{}
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "LISTEN" {
			continue
		}
		host, raw, err := net.SplitHostPort(fields[3])
		port, portErr := strconv.Atoi(raw)
		if host == "*" {
			host = "::"
		}
		ip := net.ParseIP(host)
		if err == nil && portErr == nil && ip != nil && listeners[port].Protocol != "" {
			listening[port] = append(listening[port], ip)
		}
	}
	index := -1
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] != "ESTAB" {
			if len(fields) >= 5 {
				_, recvErr := strconv.ParseUint(fields[1], 10, 64)
				_, sendErr := strconv.ParseUint(fields[2], 10, 64)
				if recvErr == nil && sendErr == nil {
					index = -1
				}
			}
			if index >= 0 {
				for _, match := range proxySocketCounter.FindAllStringSubmatch(line, -1) {
					value, err := strconv.ParseUint(match[2], 10, 64)
					if err == nil {
						if match[1] == "bytes_sent" {
							rows[index].DownloadBytes = &value
						} else {
							rows[index].UploadBytes = &value
						}
					}
				}
			}
			continue
		}
		offset := 1
		index = -1
		if len(fields) >= offset+4 {
			local, remote := fields[offset+2], fields[offset+3]
			host, rawPort, err := net.SplitHostPort(local)
			port, portErr := strconv.Atoi(rawPort)
			remoteIP, remotePort, remoteErr := net.SplitHostPort(remote)
			rp, rpErr := strconv.Atoi(remotePort)
			if err == nil && portErr == nil && net.ParseIP(host) != nil && remoteErr == nil && net.ParseIP(remoteIP) != nil && rpErr == nil && rp > 0 && rp <= 65535 {
				index = -1
				bound := false
				configured := false
				for _, ip := range listeners[port].Addresses {
					if ip == nil || ip.IsUnspecified() || ip.Equal(net.ParseIP(host)) {
						configured = true
					}
				}
				for _, ip := range listening[port] {
					if ip.IsUnspecified() || ip.Equal(net.ParseIP(host)) {
						bound = true
					}
				}
				if protocol := listeners[port].Protocol; protocol != "" && bound && configured {
					rows = append(rows, proxyTransport{Protocol: protocol, LocalEndpoint: local, SourceEndpoint: remote})
					index = len(rows) - 1
				}
			}
		}
		if index < 0 {
			continue
		}
		if match := proxySocketProcess.FindStringSubmatch(line); len(match) > 0 {
			rows[index].Process = match[1] + " (PID " + match[2] + ")"
		}
		for _, match := range proxySocketCounter.FindAllStringSubmatch(line, -1) {
			value, err := strconv.ParseUint(match[2], 10, 64)
			if err != nil {
				continue
			}
			if match[1] == "bytes_sent" {
				rows[index].DownloadBytes = &value
			} else {
				rows[index].UploadBytes = &value
			}
		}
	}
	return rows
}

func (a *adminServer) status(w http.ResponseWriter, r *http.Request) {
	if !a.requireGET(w, r) {
		return
	}
	listeners, listenerErr := collectListeners()
	forwardCount, forwardErr := countForwardRules(a.cfg)
	forwardContext, stopForwardRead := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	forwarded, forwardPortErr := collectEnrollmentForwardedPorts(forwardContext, a.cfg.NftTable, a.cfg.WANInterface, a.cfg)
	stopForwardRead()
	reserved, reservedErr := withEnrollmentReservedPorts(a.cfg.ReservedPorts)
	reservationSource := "current-projection"
	if reservedErr != nil {
		// Recovery preserves every durably claimed port while the manager
		// reconstructs its missing public projection from private state.
		if ledger, err := readEnrollmentPeerLedger(); err == nil {
			known := map[int]bool{}
			for _, port := range a.cfg.ReservedPorts {
				known[port] = true
			}
			for _, port := range ledger.ControlPorts {
				known[port.Port] = true
			}
			for _, device := range ledger.Devices {
				for _, port := range device.Ports {
					known[port.Port] = true
				}
			}
			reserved = sortedIntKeys(known)
			reservationSource = "durable-owner-recovery"
		}
	}
	activeProtected := map[int]bool{}
	for _, item := range listeners {
		for _, port := range reserved {
			if item.Port == port {
				activeProtected[port] = true
			}
		}
	}
	sort.Ints(reserved)
	writeAdminJSON(w, http.StatusOK, map[string]any{
		"ok":                       true,
		"listeners":                listeners,
		"reserved_ports":           reserved,
		"reserved_ports_verified":  reservedErr == nil || reservationSource == "durable-owner-recovery",
		"reservation_source":       reservationSource,
		"active_reserved_ports":    sortedIntKeys(activeProtected),
		"forwarded_ports":          forwarded,
		"forwarded_ports_verified": forwardPortErr == nil,
		"forwarding": map[string]any{
			"nft_table":  a.cfg.NftTable,
			"rule_count": forwardCount,
			"master":     "runtime-table-present",
		},
		"capabilities": map[string]any{
			"enrollment_loopback_udp_reservations_v1": true,
			"connected_clients":                       true,
			"service_listener_status":                 true,
			"forwarding_read_only":                    true,
			"ban_unban":                               false,
			"peer_revoke":                             false,
			"settings_write":                          false,
			"server_update":                           false,
		},
		"errors": compactErrors(listenerErr, forwardErr, forwardPortErr, reservedErr),
	})
}

func collectWireGuardPeers() ([]adminPeer, []string, []string) {
	commands := []string{"wg"}
	if _, err := exec.LookPath("awg"); err == nil {
		commands = append(commands, "awg")
	}
	all := map[string]*adminPeer{}
	var sources []string
	var errs []string
	for _, command := range commands {
		if _, err := exec.LookPath(command); err != nil {
			continue
		}
		rows, err := collectPeersFrom(command)
		if err != nil {
			errs = append(errs, command+": "+err.Error())
			continue
		}
		sources = append(sources, command)
		for _, peer := range rows {
			key := peer.Interface + "\x00" + peer.PublicKey
			if existing := all[key]; existing != nil {
				mergeAdminPeer(existing, peer)
				continue
			}
			copyPeer := peer
			all[key] = &copyPeer
		}
	}
	out := make([]adminPeer, 0, len(all))
	for _, peer := range all {
		classifyPeer(peer)
		out = append(out, *peer)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].PublicKey < out[j].PublicKey
	})
	return out, sources, errs
}

func collectPeersFrom(command string) ([]adminPeer, error) {
	peers := map[string]*adminPeer{}
	kinds := []string{"latest-handshakes", "transfer", "endpoints", "allowed-ips"}
	for _, kind := range kinds {
		out, err := exec.Command(command, "show", "all", kind).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("%s: %v: %s", kind, err, strings.TrimSpace(string(out)))
		}
		if err := applyWGOutput(peers, command, kind, string(out)); err != nil {
			return nil, err
		}
	}
	out := make([]adminPeer, 0, len(peers))
	for _, peer := range peers {
		out = append(out, *peer)
	}
	return out, nil
}

func parseNativeAllowedIPs(fields []string) ([]string, error) {
	if len(fields) == 1 && fields[0] == "(none)" {
		return nil, nil
	}
	values := strings.FieldsFunc(strings.Join(fields, " "), func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
	if len(values) == 0 {
		return nil, fmt.Errorf("native peer has no allowed-IP field")
	}
	addresses := make([]string, 0, len(values))
	for _, value := range values {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("invalid native allowed-IP route")
		}
		addresses = append(addresses, network.String())
	}
	return addresses, nil
}

func applyWGOutput(peers map[string]*adminPeer, source, kind, output string) error {
	for _, raw := range strings.Split(strings.TrimSpace(output), "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			return fmt.Errorf("unexpected %s output", kind)
		}
		key := fields[0] + "\x00" + fields[1]
		peer := peers[key]
		if peer == nil {
			peer = &adminPeer{Source: source, Interface: fields[0], PublicKey: fields[1]}
			peers[key] = peer
		}
		switch kind {
		case "latest-handshakes":
			v, err := strconv.ParseInt(fields[2], 10, 64)
			if err != nil {
				return fmt.Errorf("bad handshake timestamp")
			}
			peer.LatestHandshakeUnix = v
		case "transfer":
			if len(fields) < 4 {
				return fmt.Errorf("unexpected transfer output")
			}
			rx, err1 := strconv.ParseUint(fields[2], 10, 64)
			tx, err2 := strconv.ParseUint(fields[3], 10, 64)
			if err1 != nil || err2 != nil {
				return fmt.Errorf("bad transfer counters")
			}
			peer.RXBytes, peer.TXBytes = rx, tx
		case "endpoints":
			if fields[2] != "(none)" {
				peer.Endpoint = fields[2]
			}
		case "allowed-ips":
			addresses, err := parseNativeAllowedIPs(fields[2:])
			if err != nil {
				return err
			}
			peer.AllowedIPs = addresses
		}
	}
	return nil
}

func mergeAdminPeer(dst *adminPeer, src adminPeer) {
	if dst.Source == "" {
		dst.Source = src.Source
	}
	if src.Endpoint != "" {
		dst.Endpoint = src.Endpoint
	}
	if len(src.AllowedIPs) > 0 {
		dst.AllowedIPs = src.AllowedIPs
	}
	if src.LatestHandshakeUnix > dst.LatestHandshakeUnix {
		dst.LatestHandshakeUnix = src.LatestHandshakeUnix
	}
	if src.RXBytes > dst.RXBytes {
		dst.RXBytes = src.RXBytes
	}
	if src.TXBytes > dst.TXBytes {
		dst.TXBytes = src.TXBytes
	}
}

func classifyPeer(peer *adminPeer) {
	if peer.LatestHandshakeUnix <= 0 {
		peer.State = "never-handshaken"
		return
	}
	age := time.Now().Unix() - peer.LatestHandshakeUnix
	if age < 0 {
		age = 0
	}
	peer.HandshakeAgeSeconds = age
	switch {
	case age <= 180:
		peer.State = "recent-handshake"
	case age <= 900:
		peer.State = "idle"
	default:
		peer.State = "stale"
	}
}

func collectListeners() ([]adminListener, error) {
	out, err := exec.Command("ss", "-H", "-lntu").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("ss: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return parseListeners(string(out)), nil
}

func parseListeners(output string) []adminListener {
	seen := map[string]bool{}
	var result []adminListener
	for _, raw := range strings.Split(strings.TrimSpace(output), "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 5 {
			continue
		}
		proto := fields[0]
		local := fields[4]
		port := listenerPort(local)
		if port <= 0 {
			continue
		}
		key := proto + "\x00" + local
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, adminListener{Protocol: proto, Address: local, Port: port})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Port != result[j].Port {
			return result[i].Port < result[j].Port
		}
		return result[i].Protocol < result[j].Protocol
	})
	return result
}

func listenerPort(address string) int {
	if _, port, err := net.SplitHostPort(address); err == nil {
		value, _ := strconv.Atoi(port)
		return value
	}
	idx := strings.LastIndex(address, ":")
	if idx < 0 || idx+1 >= len(address) {
		return 0
	}
	value, _ := strconv.Atoi(strings.Trim(address[idx+1:], "[]"))
	return value
}

func countForwardRules(c cfg) (int, error) {
	count := 0
	if handled, err := withLegacyForwarding(c, func(_ context.Context, backends []*legacyForwardingBackend) error {
		for _, backend := range backends {
			if !backend.nat.owned[legacyForwardChain] {
				return fmt.Errorf("legacy forwarding table ownership is unavailable")
			}
			for _, chain := range legacyNATChains(c.WANInterface)[1:] {
				count += len(backend.nat.bodies[chain.name])
			}
		}
		return nil
	}); handled {
		if err != nil {
			return 0, err
		}
		return count, err
	}
	out, err := exec.Command("nft", "list", "chain", "inet", c.NftTable, "prerouting").CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, " dnat to ") {
			count++
		}
	}
	return count, nil
}

func sortedIntKeys(values map[int]bool) []int {
	out := make([]int, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func compactErrors(values ...error) []string {
	out := []string{}
	for _, err := range values {
		if err != nil {
			out = append(out, err.Error())
		}
	}
	return out
}

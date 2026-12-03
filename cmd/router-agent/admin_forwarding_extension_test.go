package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProtectedForwardingRetainsPrivateTargetsAndReservedPorts(t *testing.T) {
	root := t.TempDir()
	for path, body := range map[string]string{
		"wireguard/wg0.conf":     "ListenPort = 23456\n",
		"transports/server.json": `{"inbounds":[{"listen_port":8794},{"listen_port":23457},{"type":"hysteria2","listen_port":23460}],"experimental":{"clash_api":{"external_controller":"127.0.0.1:23460"}}}`,
		"socks5.json":            `{"experimental":{"clash_api":{"external_controller":"[::1]:23461"}}}`,
		"tls/generated.json":     `{"naive_port":23458}`,
		"aux/generated.json":     `{"overtls_internal_port":23459}`,
	} {
		name := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	captured := withReservedPorts(cfg{ReservedPorts: []int{11111}}, filepath.Join(root, "router-agent.json"))
	for _, port := range []int{22, 8786, 8793, 8794, 11111, 23456, 23457, 23458, 23459, 23460, 23461, 26240, 26271} {
		if rangesContainPort(protectedDMZAllowedRanges(captured.ReservedPorts, nil), port) {
			t.Fatalf("startup configuration lost protected port %d", port)
		}
	}
	services := serverControlServicePorts(captured.ReservedPorts, captured.ProxyControllerOnlyPorts)
	for _, port := range services {
		if port == 23461 {
			t.Fatal("private engine controller became a public Stop target")
		}
	}
	publicPreserved, sharedPreserved := false, false
	for _, port := range services {
		if port == 8794 {
			publicPreserved = true
		}
		if port == 23460 {
			sharedPreserved = true
		}
	}
	if !publicPreserved || !sharedPreserved {
		t.Fatal("existing custom public transport port lost its service role")
	}
	_, network, _ := net.ParseCIDR("10.77.0.0/24")
	local := []net.Addr{&net.IPNet{IP: net.ParseIP("10.77.0.1"), Mask: net.CIDRMask(24, 32)}}
	if err := validateForwardingPeer(net.ParseIP("10.77.0.1"), local); err == nil {
		t.Fatal("peer forwarding admitted a server-owned source")
	}
	if err := validateForwardingPeer(net.ParseIP("10.77.0.25"), local); err != nil {
		t.Fatalf("original routable tunnel peer rejected: %v", err)
	}
	s := &adminForwardingExtensionServer{
		cfg:        cfg{NftTable: "router_vpn", WANInterface: "eth0", ReservedPorts: []int{22, 53, 8786}},
		tunnelNets: []*net.IPNet{network},
	}
	if err := s.validateTunnelTarget("10.77.0.25"); err != nil {
		t.Fatal(err)
	}
	if err := s.validateTunnelTarget("192.168.50.25"); err == nil {
		t.Fatal("forwarding admitted a non-tunnel target")
	}
	admin := defaultAdminState()
	admin.ForwardRules = []adminForwardRule{
		{ID: "game", Protocol: "tcp", From: 25565, To: 25567, TargetIP: "10.77.0.9", Enabled: true},
	}
	ranges := protectedDMZAllowedRanges(s.cfg.ReservedPorts, admin.ForwardRules)
	for _, blocked := range []int{22, 53, 8786, 25565, 25566, 25567} {
		if rangesContainPort(ranges, blocked) {
			t.Fatalf("protected forwarding includes reserved/explicit port %d", blocked)
		}
	}
	if !rangesContainPort(ranges, 25564) || !rangesContainPort(ranges, 25568) {
		t.Fatal("unused neighboring ports were lost")
	}
	script := s.protectedDMZScript(adminProtectedDMZ{TargetIP: "10.77.0.25", Protocol: "both", Enabled: true}, admin)
	if !strings.Contains(script, adminProtectedDMZComment) ||
		strings.Count(script, "add rule inet router_vpn prerouting") != 2*len(ranges) {
		t.Fatal("forwarding did not preserve its owned dual-protocol rules")
	}
}

func TestProxyFlowInventoryAndExactDisconnect(t *testing.T) {
	root := t.TempDir()
	const id = "b07fc4a0-771b-44ed-833c-7c7f39a68d14"
	var active atomic.Bool
	active.Store(true)
	var deletes atomic.Int32
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer engine-only-secret" {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/connections/"+id {
			deletes.Add(1)
			active.Store(false)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/connections" {
			t.Errorf("unexpected engine request %s %s", r.Method, r.URL.Path)
			http.Error(w, "invalid", 400)
			return
		}
		rows := []any{}
		if active.Load() {
			rows = append(rows, map[string]any{"id": id, "metadata": map[string]any{"type": "shadowsocks/ss-in", "network": "tcp", "sourceIP": "203.0.113.2", "sourcePort": "12345", "host": "private-browsing.example"}, "upload": 17, "download": 29, "start": "2026-12-02T12:00:00Z"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"connections": rows})
	}))
	defer engine.Close()
	if err := os.MkdirAll(filepath.Join(root, "transports"), 0700); err != nil {
		t.Fatal(err)
	}
	value := map[string]any{"experimental": map[string]any{"clash_api": map[string]any{"external_controller": strings.TrimPrefix(engine.URL, "http://"), "secret": "engine-only-secret"}}, "inbounds": []any{map[string]any{"type": "shadowsocks", "tag": "ss-in", "listen_port": 8388}}}
	body, _ := json.Marshal(value)
	if err := os.WriteFile(filepath.Join(root, "transports/server.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := loadProxyController(root, "sing-box-transports")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := c.request(context.Background(), http.MethodGet, "/connections")
	if err != nil {
		t.Fatal(err)
	}
	flows, err := parseProxyFlows(c, snapshot)
	if err != nil || len(flows) != 1 || flows[0].UploadBytes != 17 || flows[0].DownloadBytes != 29 {
		t.Fatalf("native counters unavailable %v %v", flows, err)
	}
	public, _ := json.Marshal(flows)
	if strings.Contains(string(public), "private-browsing") || strings.Contains(string(public), "engine-only-secret") {
		t.Fatal("private engine fields escaped the inventory")
	}
	t.Setenv("ROUTER_VPN_CONFIG", filepath.Join(root, "router-agent.json"))
	a := adminMutationServer{token: "setup-admin-secret"}
	for i := 0; i < 2; i++ {
		request := httptest.NewRequest(http.MethodPost, "/api/admin/proxy-connections/close", strings.NewReader(`{"backend":"sing-box-transports","id":"`+id+`"}`))
		request.RemoteAddr = "127.0.0.1:1234"
		request.Header.Set("Authorization", "Bearer setup-admin-secret")
		response := httptest.NewRecorder()
		a.closeProxyConnection(response, request)
		if response.Code != 200 {
			t.Fatalf("disconnect %d %s", response.Code, response.Body.String())
		}
	}
	if deletes.Load() != 1 {
		t.Fatal("idempotent disconnect repeated a destructive native operation")
	}
	if _, err := parseProxyFlows(c, []byte(`{}`)); err == nil {
		t.Fatal("malformed snapshot reported zero flows")
	}
	if _, err := c.request(context.Background(), http.MethodDelete, "/connections"); err == nil {
		t.Fatal("bulk engine disconnect was admitted")
	}
	if err := os.WriteFile(c.path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.request(context.Background(), http.MethodGet, "/connections"); err == nil {
		t.Fatal("stale controller configuration remained usable")
	}
	rows := parseProxyTCP("LISTEN 0 4096 0.0.0.0:24443 0.0.0.0:*\nLISTEN 0 4096 192.0.2.1:11111 0.0.0.0:*\nESTAB 0 0 192.0.2.1:24443 203.0.113.2:12345 users:((\"xray\",pid=4,fd=6))\n\t cubic bytes_sent:29 bytes_received:17\nFIN-WAIT-1 0 0 192.0.2.1:24443 203.0.113.5:12347\n\t cubic bytes_sent:999 bytes_received:888\nESTAB 0 0 192.0.2.1:11111 203.0.113.3:12346\n", map[int]proxyTCPListener{24443: {Protocol: "Xray", Addresses: []net.IP{nil}}, 11111: {Protocol: "other-address", Addresses: []net.IP{net.ParseIP("127.0.0.1")}}})
	if len(rows) != 1 || rows[0].UploadBytes == nil || *rows[0].UploadBytes != 17 || rows[0].DownloadBytes == nil || *rows[0].DownloadBytes != 29 || rows[0].Process != "xray (PID 4)" {
		t.Fatalf("TCP observation lost actual listener/counters %v", rows)
	}
}

func rangesContainPort(ranges []string, wanted int) bool {
	for _, raw := range ranges {
		var from, to int
		if strings.Contains(raw, "-") {
			if _, err := fmt.Sscanf(raw, "%d-%d", &from, &to); err != nil {
				continue
			}
		} else {
			if _, err := fmt.Sscanf(raw, "%d", &from); err != nil {
				continue
			}
			to = from
		}
		if wanted >= from && wanted <= to {
			return true
		}
	}
	return false
}

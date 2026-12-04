package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"router-vpn/internal/enrollment"
	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/mtuprobe"
)

func TestCommentlessEnrollmentOwnership(t *testing.T) {
	parse := func(text string) [][]string {
		t.Helper()
		var rows [][]string
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			row, err := ingressIPTArgs(line)
			if err != nil {
				t.Fatal(err)
			}
			rows = append(rows, row)
		}
		return rows
	}
	listing := `-P INPUT ACCEPT
-P FORWARD ACCEPT
-N ROUTER_VPN_GUARD
-N RV_ENROLL_INGRESS
-N RV_ENROLL_OWN_V1
-A INPUT -i eth0 -j ROUTER_VPN_GUARD
-A ROUTER_VPN_GUARD -s 192.168.50.0/24 -j ACCEPT
-A ROUTER_VPN_GUARD -i eth0 -j RV_ENROLL_INGRESS
-A ROUTER_VPN_GUARD -j DROP
-A RV_ENROLL_INGRESS -p tcp -m tcp --dport 30001 -j ACCEPT
-A RV_ENROLL_INGRESS -p udp -m udp --dport 30002 -j ACCEPT
-A RV_ENROLL_INGRESS -j RV_ENROLL_OWN_V1
-A RV_ENROLL_OWN_V1 -j RETURN`
	state, err := readEnrollmentCompatIPTIngress(parse(listing), "iptables-legacy", "eth0")
	if err != nil || !state.compat || !reflect.DeepEqual(state.ports, []enrollmentIngressPort{{"tcp", 30001}, {"udp", 30002}}) {
		t.Fatalf("native comment-free graph lost exact TCP/UDP listeners: %v", err)
	}
	for name, invalid := range map[string]string{
		"foreign owner reference":   listing + "\n-A FORWARD -j RV_ENROLL_OWN_V1",
		"foreign ingress reference": listing + "\n-A FORWARD -g RV_ENROLL_INGRESS",
		"duplicate WAN hook":        listing + "\n-A INPUT -i eth0 -j ROUTER_VPN_GUARD",
		"changed owner meaning":     strings.Replace(listing, "-A RV_ENROLL_OWN_V1 -j RETURN", "-A RV_ENROLL_OWN_V1 -j ACCEPT", 1),
		"changed protocol":          strings.Replace(listing, "-p udp -m udp", "-p tcp -m udp", 1),
		"misplaced accept hook":     strings.Replace(listing, "-A ROUTER_VPN_GUARD -i eth0 -j RV_ENROLL_INGRESS\n-A ROUTER_VPN_GUARD -j DROP", "-A ROUTER_VPN_GUARD -j DROP\n-A ROUTER_VPN_GUARD -i eth0 -j RV_ENROLL_INGRESS", 1),
		"empty marker collision":    strings.Replace(listing, "\n-A RV_ENROLL_OWN_V1 -j RETURN", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := readEnrollmentCompatIPTIngress(parse(invalid), "iptables-legacy", "eth0"); err == nil {
				t.Fatal("foreign or changed native graph was adopted")
			}
		})
	}
	for _, fixture := range []struct {
		line, chain string
		ipv6        bool
		want        enrollmentGuardRule
	}{
		{"-A RV_ENROLL_DENY_PRE -i eth0 -p tcp -m tcp --dport 34001 -j DROP", "RV_ENROLL_DENY_PRE", false, enrollmentGuardRule{Chain: "prerouting", Protocol: "tcp", Port: 34001}},
		{"-A RV_ENROLL_DENY_FWD -i eth0 -p udp -m conntrack --ctorigdstport 30002 -j DROP", "RV_ENROLL_DENY_FWD", true, enrollmentGuardRule{Chain: "forward", Protocol: "udp", Port: 30002, Original: true}},
		{"-A RV_ENROLL_DENY_IN -s 10.77.0.16/32 -i wg0 -j DROP", "RV_ENROLL_DENY_IN", false, enrollmentGuardRule{Chain: "input", Tunnel: "wg0", Address: "10.77.0.16"}},
		{"-A RV_ENROLL_DENY_FWD -s fd78:78::10/128 -i awg0 -j DROP", "RV_ENROLL_DENY_FWD", true, enrollmentGuardRule{Chain: "forward", Tunnel: "awg0", Address: "fd78:78::10"}},
	} {
		row := parse(fixture.line)[0]
		got, err := enrollmentCompatIPTGuardRule(row, fixture.chain, "eth0", fixture.ipv6)
		if err != nil || got != fixture.want {
			t.Fatalf("native comment-free denial lost its actual meaning: %s: %v", fixture.line, err)
		}
		row[len(row)-1] = "ACCEPT"
		if _, err := enrollmentCompatIPTGuardRule(row, fixture.chain, "eth0", fixture.ipv6); err == nil {
			t.Fatal("a changed denial verdict was adopted")
		}
	}
}

func TestEnrolledCredentialsAreSourceBoundAndRevocable(t *testing.T) {
	peerOutput := map[string]*adminPeer{}
	if err := applyWGOutput(peerOutput, "wg", "allowed-ips", "wg0 test-peer\t10.77.0.16/32 fd77:77::10/128\n"); err != nil || len(peerOutput["wg0\x00test-peer"].AllowedIPs) != 2 {
		t.Fatal("real dual-stack WireGuard CLI output lost a peer route")
	}
	path := filepath.Join(t.TempDir(), "access.json")
	t.Setenv("ROUTER_VPN_ENROLLMENT_ACCESS", path)
	t.Setenv("ROUTER_VPN_ENROLLMENT_PEERS_STATE", filepath.Join(filepath.Dir(path), "peer-ownership.json"))
	device := enrollment.AccessDevice{ID: strings.Repeat("a", 32), Revision: 1, Enabled: true, Published: true, Token: strings.Repeat("b", 64), Ports: []enrollment.Port{{Network: "tcp", Bind: "::", Port: 30000}}}
	for index := 0; index < 4; index++ {
		family, iface, prefix6, prefix4 := "wg", "wg0", "fd77:77::", "10.77.0."
		if index > 1 {
			family, iface, prefix6, prefix4 = "awg", "awg0", "fd78:78::", "10.78.0."
		}
		device.Peers = append(device.Peers, enrollment.Peer{Source: family, Interface: iface, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32)), AllowedIPs: []string{fmt.Sprintf("%s%d/32", prefix4, 16+index%2), fmt.Sprintf("%s%x/128", prefix6, 16+index%2)}, PresharedKeySHA256: strings.Repeat("c", 64), PQ: index%2 == 1})
	}
	publish := func() {
		t.Helper()
		device.SourceSHA256 = enrollment.DigestAccessDevice(device)
		access := enrollment.Access{Version: 1, Devices: []enrollment.AccessDevice{device}}
		if err := enrollment.ValidateAccess(access); err != nil {
			t.Fatal(err)
		}
		if err := enrollmentWrite(path, access); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	reserved, err := withEnrollmentReservedPorts([]int{443})
	if err != nil || len(reserved) != 1 || reserved[0] != 443 {
		t.Fatal("an unadmitted proposal took ownership of a listener port")
	}
	ledger := enrollmentPeerLedger{Version: 1, Devices: map[string]enrollmentPeerOwnership{device.ID: {Revision: device.Revision, Peers: device.Peers, Ports: device.Ports}}}
	if err := enrollmentWrite(enrollmentPeerStatePath(), ledger); err != nil {
		t.Fatal(err)
	}
	reserved, err = withEnrollmentReservedPorts([]int{443})
	if err != nil || len(reserved) != 2 || reserved[1] != 30000 {
		t.Fatal("a durable device lost its listener reservation")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := withEnrollmentReservedPorts(nil); err == nil {
		t.Fatal("missing projection discarded durable enrollment ownership")
	}
	publish()
	link := path + ".link"
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentAccess(); err == nil {
		t.Fatal("hard-linked private enrollment source was accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	_, network, _ := net.ParseCIDR("10.77.0.0/24")
	s := server{cfg: cfg{Token: strings.Repeat("d", 64), NodeID: strings.Repeat("e", 64)}, nets: []*net.IPNet{network}}
	owned := []net.Addr{&net.IPNet{IP: net.ParseIP("10.77.0.1"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("192.168.50.133"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}}
	if !enrollmentOwnedProxyOrigin(net.ParseIP("10.77.0.1"), owned) || !enrollmentOwnedProxyOrigin(net.ParseIP("192.168.50.133"), owned) || !enrollmentOwnedProxyOrigin(net.ParseIP("127.0.0.1"), owned) || enrollmentOwnedProxyOrigin(net.ParseIP("192.168.50.134"), owned) || enrollmentOwnedProxyOrigin(net.ParseIP("10.77.0.16"), owned) {
		t.Fatal("proxy source authorization did not require a real server-owned private or loopback address")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "10.77.0.16:12345"
	request.Header.Set("Authorization", "Bearer "+device.Token)
	if _, err := s.authorized(request); err != nil {
		t.Fatalf("own enrolled credential rejected: %v", err)
	}
	request.RemoteAddr = "10.77.0.25:12345"
	if _, err := s.authorized(request); err == nil {
		t.Fatal("enrolled credential authorized a different peer")
	}
	nonce := strings.Repeat("f", 32)
	challenge := httptest.NewRequest(http.MethodGet, hopmeasure.CandidateChallengePath+"?nonce="+nonce, nil)
	challenge.RemoteAddr = "10.77.0.16:12345"
	challenge.Header.Set("Authorization", "Bearer "+hopmeasure.CandidateChallengeMAC(device.Token, s.cfg.NodeID, nonce, false))
	response := httptest.NewRecorder()
	s.candidateResponse(response, challenge)
	if response.Code != 200 || !strings.Contains(response.Body.String(), hopmeasure.CandidateChallengeMAC(device.Token, s.cfg.NodeID, nonce, true)) {
		t.Fatal("enrolled candidate proof did not use its own credential")
	}
	now := time.Now()
	packet, err := mtuprobe.Request(1400, device.Token, s.cfg.NodeID, now)
	if err != nil {
		t.Fatal(err)
	}
	peer := &net.UDPAddr{IP: net.ParseIP("10.77.0.16"), Port: 12345}
	reply, handled := s.mtuDatagram(packet, peer, &mtuprobe.Limiter{})
	if !handled || mtuprobe.ValidateReply(packet, reply, device.Token, s.cfg.NodeID, now) != nil {
		t.Fatal("enrolled UDP proof used a shared credential")
	}
	device.Enabled, device.Published, device.Revoked = false, false, true
	device.Revision++
	publish()
	request.RemoteAddr = "10.77.0.16:12345"
	if _, err := s.authorized(request); err == nil {
		t.Fatal("revoked enrolled credential still authorized")
	}
	response = httptest.NewRecorder()
	s.candidateResponse(response, challenge)
	if response.Code != http.StatusForbidden {
		t.Fatal("revoked candidate credential still proved possession")
	}
	if reply, _ := s.mtuDatagram(packet, peer, &mtuprobe.Limiter{}); reply != nil {
		t.Fatal("revoked UDP credential still replied")
	}
	request.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	if _, err := s.authorized(request); err != nil {
		t.Fatal("legacy shared access silently changed")
	}
	listeners := map[int]proxyTCPListener{30000: {Protocol: "enrolled SSR", Addresses: []net.IP{net.ParseIP("0.0.0.0")}}}
	body := "ipv4 2 udp 17 29 src=203.0.113.4 dst=192.0.2.1 sport=54321 dport=30000 packets=2 bytes=80 src=192.0.2.1 dst=203.0.113.4 sport=30000 dport=54321 packets=1 bytes=40 [ASSURED]\n" +
		"ipv4 2 udp 17 29 src=203.0.113.5 dst=192.0.2.1 sport=54322 dport=30000 src=10.0.0.2 dst=203.0.113.5 sport=30000 dport=54322\n"
	rows := parseEnrollmentUDP(body, listeners, map[string]bool{"192.0.2.1": true})
	if len(rows) != 1 || rows[0].UploadBytes == nil || *rows[0].UploadBytes != 80 || rows[0].SourceEndpoint != "203.0.113.4:54321" {
		t.Fatal("UDP observation invented a NAT-forwarded client or lost native counters")
	}
}

func TestFailedDurableResumeDoesNotOpenIngress(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "native-called")
	if err := os.WriteFile(filepath.Join(bin, "nft"), []byte("#!/bin/sh\n: > '"+logPath+"'\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.Symlink(root, filepath.Join(root, "unowned")); err != nil {
		t.Fatal(err)
	}
	previous := enrollmentServerPolicy.Load()
	t.Cleanup(func() { enrollmentServerPolicy.Store(previous) })
	control := adminServerControl{cfg: cfg{WANInterface: "eth0"}, state: adminServerControlState{Version: 1, Paused: true}, statePath: filepath.Join(root, "unowned", "server-control.json")}
	if err := control.setState(false, false); err == nil {
		t.Fatal("unsafe durable Resume was accepted")
	}
	if !control.state.Paused {
		t.Fatal("failed durable Resume changed its stopped intent")
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("Resume opened native ingress before durable publication")
	}
}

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

// This branch runs only in an explicitly required, fresh Linux network
// namespace. It exercises the actual kernel/tool JSON and both original
// firewall backends; no native command below can touch the host namespace.
func TestEnrollmentNativeKernelIngress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native firewall proof requires Linux")
	}
	const marker = "--enrollment-ingress-parent-netns="
	parent := ""
	for _, arg := range os.Args {
		if strings.HasPrefix(arg, marker) {
			parent = strings.TrimPrefix(arg, marker)
		}
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent == "" {
		if os.Getenv("ROUTER_VPN_NATIVE_KERNEL_TESTS") != "1" {
			t.Skip("set ROUTER_VPN_NATIVE_KERNEL_TESTS=1 for isolated native firewall proof")
		}
		for _, tool := range []string{"sudo", "unshare", "ip", "nft", "python3", "iptables-legacy", "ip6tables-legacy", "iptables-legacy-save", "ip6tables-legacy-save", "iptables-legacy-restore", "ip6tables-legacy-restore"} {
			if _, err := exec.LookPath(tool); err != nil {
				t.Fatalf("required native firewall tool %s unavailable: %v", tool, err)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "sudo", "-n", "unshare", "--net", "--", os.Args[0], "-test.run=^TestEnrollmentNativeKernelIngress$", "-test.v", "--", marker+current)
		if body, err := command.CombinedOutput(); err != nil || !bytes.Contains(body, []byte("--- PASS: TestEnrollmentNativeKernelIngress")) {
			t.Fatalf("isolated native firewall proof failed or did not execute: %v\n%s", err, body)
		}
		return
	}
	if parent == current || os.Geteuid() != 0 {
		t.Fatal("refusing native firewall test outside a new root-owned network namespace")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	run := func(command string, input string, args ...string) []byte {
		t.Helper()
		c := exec.CommandContext(ctx, command, args...)
		c.Stdin = strings.NewReader(input)
		body, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("native %s %v: %v\n%s", command, args, err, body)
		}
		return body
	}
	run("ip", "", "link", "set", "lo", "up")
	script, err := filepath.Abs(filepath.Join("..", "..", "server", "scripts", "apply-runtime.sh"))
	if err != nil {
		t.Fatal(err)
	}
	wan := "lo"
	reapply := func(backend string) {
		t.Helper()
		command := exec.CommandContext(ctx, "bash", script, wan, "192.168.50.0/24")
		command.Env = append(os.Environ(), "ROUTER_VPN_FIREWALL_BACKEND="+backend)
		if body, err := command.CombinedOutput(); err != nil {
			t.Fatalf("original %s guard reapply: %v\n%s", backend, err, body)
		}
	}
	device := enrollment.AccessDevice{ID: strings.Repeat("a", 32), Revision: 1, Enabled: true, Published: true, Token: strings.Repeat("b", 64), Ports: []enrollment.Port{{Network: "tcp", Bind: "::", Port: 30001}, {Network: "udp", Bind: "0.0.0.0", Port: 30002}, {Network: "tcp", Bind: "192.168.50.133", Port: 32001}, {Network: "tcp", Bind: "127.0.0.1", Port: 34002}}}
	for index := 0; index < 4; index++ {
		family, iface, prefix4, prefix6 := "wg", "wg0", "10.77.0.", "fd77:77::"
		if index > 1 {
			family, iface, prefix4, prefix6 = "awg", "awg0", "10.78.0.", "fd78:78::"
		}
		device.Peers = append(device.Peers, enrollment.Peer{Source: family, Interface: iface, PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{byte(index + 1)}, 32)), AllowedIPs: []string{fmt.Sprintf("%s%d/32", prefix4, 16+index%2), fmt.Sprintf("%s%x/128", prefix6, 16+index%2)}, PresharedKeySHA256: strings.Repeat("c", 64), PQ: index%2 == 1})
	}
	device.SourceSHA256 = enrollment.DigestAccessDevice(device)
	access := enrollment.Access{Version: 1, ControlPorts: []enrollment.Port{{Network: "tcp", Bind: "127.0.0.1", Port: 34001}}, Devices: []enrollment.AccessDevice{device}}
	if err := enrollment.ValidateAccess(access); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:30001")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dial := func(want bool) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", "127.0.0.1:30001", 250*time.Millisecond)
		if c != nil {
			_ = c.Close()
		}
		if (err == nil) != want {
			t.Fatalf("native public ingress connected=%t want=%t: %v", err == nil, want, err)
		}
	}
	apply := func(paused bool, pending string) {
		t.Helper()
		for index := range access.Devices {
			access.Devices[index].SourceSHA256 = enrollment.DigestAccessDevice(access.Devices[index])
		}
		if err := enrollment.ValidateAccess(access); err != nil {
			t.Fatal(err)
		}
		if err := applyEnrollmentGuard(ctx, wan, access, paused, pending); err != nil {
			t.Fatal(err)
		}
		if err := verifyEnrollmentGuard(ctx, wan, enrollmentExpectedGuardRules(ctx, access, paused, pending)); err != nil {
			t.Fatal(err)
		}
		if err := applyEnrollmentLegacyIngress(ctx, access, wan, paused, pending); err != nil {
			t.Fatal(err)
		}
		if err := verifyEnrollmentLegacyIngress(ctx, access, wan, paused, pending); err != nil {
			t.Fatal(err)
		}
	}
	reapply("auto")
	before, err := readEnrollmentNFTIngress(ctx, "lo")
	if err != nil || before == nil {
		t.Fatalf("source nft guard unavailable: %v", err)
	}
	// Also exercise upgrade from the original pre-enrollment guard: remove
	// only the empty source hook, then let the owner insert before WAN drop.
	var hooks struct {
		Entries []struct {
			Rule *struct {
				Comment string
				Handle  uint64
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(run("nft", "", "-j", "-a", "list", "chain", "inet", "router_vpn_guard", "input"), &hooks); err != nil {
		t.Fatal(err)
	}
	handle := uint64(0)
	for _, entry := range hooks.Entries {
		if entry.Rule != nil && entry.Rule.Comment == enrollmentIngressJump {
			handle = entry.Rule.Handle
		}
	}
	if handle == 0 {
		t.Fatal("original source did not install the narrow enrollment hook")
	}
	run("nft", fmt.Sprintf("delete rule inet router_vpn_guard input handle %d\ndelete chain inet router_vpn_guard router_vpn_enrollment_ingress\n", handle), "-f", "-")
	if err := applyEnrollmentGuard(ctx, "lo", access, false, device.ID); err != nil {
		t.Fatal(err)
	}
	if err := applyEnrollmentLegacyIngress(ctx, access, "lo", false, ""); err != nil {
		t.Fatal(err)
	}
	dial(false) // A staged accept cannot bypass the still-pending early deny.
	apply(false, "")
	dial(true)
	actual, err := readEnrollmentNFTIngress(ctx, "lo")
	if err != nil || !reflect.DeepEqual(actual.ports, []enrollmentIngressPort{{"tcp", 30001}, {"udp", 30002}}) {
		t.Fatalf("native accepts include private/controller ports: %+v %v", actual, err)
	}
	apply(false, device.ID)
	dial(false)
	apply(true, "")
	dial(false)
	access.Devices[0].Enabled, access.Devices[0].Published = false, false
	apply(false, "")
	dial(false)
	after, err := readEnrollmentNFTIngress(ctx, "lo")
	if err != nil || !bytes.Equal(before.legacy, after.legacy) {
		t.Fatal("native legacy established/LAN/service/drop ownership changed")
	}
	access.Devices[0] = device
	apply(false, "")
	dial(true)
	// Reapplying the real installer restores an empty narrow hook. It cannot
	// certify Ready until this exact enrollment source is populated again.
	reapply("auto")
	if verifyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil {
		t.Fatal("empty reapplied hook falsely proved active enrollment ingress")
	}
	apply(false, "")
	dial(true)
	for _, wrong := range []string{"tcp dport 30009", "udp dport 30001"} {
		run("nft", fmt.Sprintf("flush chain inet router_vpn_guard router_vpn_enrollment_ingress\nadd rule inet router_vpn_guard router_vpn_enrollment_ingress %s accept comment \"router-vpn enrollment ingress tcp 30001 v1\"\nadd rule inet router_vpn_guard router_vpn_enrollment_ingress udp dport 30002 accept comment \"router-vpn enrollment ingress udp 30002 v1\"\n", wrong), "-f", "-")
		if verifyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil || applyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil {
			t.Fatal("native accept comment hid a changed protocol or port")
		}
		reapply("auto")
		apply(false, "")
	}
	bad := strings.Replace(renderEnrollmentGuard("lo", enrollmentGuardRules(access, false, "")), "hook input priority -30", "hook input priority -31", 1)
	run("nft", bad, "-f", "-")
	if verifyEnrollmentGuard(ctx, "lo", enrollmentGuardRules(access, false, "")) == nil {
		t.Fatal("native deny guard accepted a changed base hook")
	}
	if err := applyEnrollmentGuard(ctx, "lo", access, false, ""); err != nil {
		t.Fatal(err)
	}
	run("nft", "flush chain inet router_vpn_guard input\ndelete chain inet router_vpn_guard input\nadd chain inet router_vpn_guard input { type filter hook input priority -99; policy accept; }\n", "-f", "-")
	if verifyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil || applyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil {
		t.Fatal("changed native legacy hook was accepted or rewritten")
	}
	run("nft", "", "delete", "table", "inet", "router_vpn_guard")
	reapply("iptables")
	for _, tool := range []string{"iptables-legacy", "ip6tables-legacy"} {
		hook := ingressIPTHook("lo")
		run(tool, "", append([]string{"-t", "filter", "-D", "ROUTER_VPN_GUARD"}, hook[2:]...)...)
		run(tool, "", "-t", "filter", "-F", "RV_ENROLL_INGRESS")
		run(tool, "", "-t", "filter", "-X", "RV_ENROLL_INGRESS")
	}
	apply(false, "")
	dial(true)
	apply(false, device.ID)
	dial(false)
	reapply("iptables")
	if verifyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil {
		t.Fatal("empty iptables source hook falsely proved active enrollment ingress")
	}
	apply(false, "")
	dial(true)
	access.Devices[0].Enabled, access.Devices[0].Published = false, false
	apply(false, "")
	dial(false)
	ipt, err := readEnrollmentIPTIngress(ctx, "iptables-legacy", "lo")
	if err != nil || ipt == nil {
		t.Fatalf("native iptables owner absent: %v", err)
	}
	hook := ingressIPTHook("lo")
	run("iptables-legacy", "", append([]string{"-t", "filter", "-D", "ROUTER_VPN_GUARD"}, hook[2:]...)...)
	run("iptables-legacy", "", append([]string{"-t", "filter", "-I", "ROUTER_VPN_GUARD", "1"}, hook[2:]...)...)
	if verifyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil || applyEnrollmentLegacyIngress(ctx, access, "lo", false, "") == nil {
		t.Fatal("native iptables accepted a misplaced tagged jump")
	}
	// Restore only the rule deliberately moved by this negative fixture. The
	// installer must reject a changed owner graph rather than silently adopt it.
	run("iptables-legacy", "", append([]string{"-t", "filter", "-D", "ROUTER_VPN_GUARD"}, hook[2:]...)...)
	run("iptables-legacy", "", append([]string{"-t", "filter", "-I", "ROUTER_VPN_GUARD", strconv.Itoa(len(ipt.guard) - 2)}, hook[2:]...)...)
	// Read actual anonymous range/set encodings and distinguish explicit
	// client forwarding from only the owned Protected DMZ catchall.
	run("nft", "add table inet router_vpn_forwarding_test\nadd chain inet router_vpn_forwarding_test prerouting { type nat hook prerouting priority -100; policy accept; }\nadd rule inet router_vpn_forwarding_test prerouting tcp dport { 30050-30052, 30055 } dnat ip to 10.77.0.9 comment \"router-vpn admin rule native-range\"\nadd rule inet router_vpn_forwarding_test prerouting udp dport 30060 dnat ip to 10.77.0.9 comment \"router-vpn admin rule native-udp\"\nadd rule inet router_vpn_forwarding_test prerouting tcp dport 1-65535 dnat ip to 10.77.0.9 comment \"router-vpn admin protected dmz\"\n", "-f", "-")
	forwarded, err := collectEnrollmentForwardedPorts(ctx, "router_vpn_forwarding_test", wan)
	if err != nil || !reflect.DeepEqual(forwarded, []int{30050, 30051, 30052, 30055, 30060}) {
		t.Fatalf("native explicit forwarding range/set ownership lost or DMZ consumed all ports: %v %v", forwarded, err)
	}

	// Require the complete legacy path with nft genuinely absent from PATH.
	// These are real native binaries and real kernel packets in this same
	// private namespace; an executable returning canned success cannot pass.
	run("nft", "", "delete", "table", "inet", "router_vpn_forwarding_test")
	run("nft", "", "delete", "table", "inet", enrollmentGuardTable)
	reapply("iptables")
	for _, tool := range []string{"iptables-legacy", "ip6tables-legacy"} {
		owner, err := readEnrollmentIPTIngress(ctx, tool, "lo")
		if err != nil || owner == nil || !owner.owned || !owner.hook {
			t.Fatalf("cannot retire the fixture's original loopback guard: %v", err)
		}
		// This fixture now changes WAN interfaces. Remove its proved old
		// graph explicitly; the installer must not adopt a hook for another WAN.
		run(tool, "", "-D", "INPUT", "-i", "lo", "-j", "ROUTER_VPN_GUARD")
		for _, chain := range []string{"ROUTER_VPN_GUARD", enrollmentIngressIPTChain} {
			run(tool, "", "-F", chain)
			run(tool, "", "-X", chain)
		}
		if owner.compat {
			run(tool, "", "-F", enrollmentIPTMarker)
			run(tool, "", "-X", enrollmentIPTMarker)
		}
	}
	for _, pair := range [][2]string{{"rvwan0", "rvwanp"}, {"wg0", "rvwgp"}, {"awg0", "rvawgp"}} {
		run("ip", "", "link", "add", pair[0], "type", "veth", "peer", "name", pair[1])
		run("ip", "", "link", "set", pair[0], "up")
		run("ip", "", "link", "set", pair[1], "up")
	}
	run("ip", "", "addr", "add", "192.0.2.1/24", "dev", "rvwan0")
	run("ip", "", "-6", "addr", "add", "2001:db8:1::1/64", "dev", "rvwan0", "nodad")
	run("ip", "", "addr", "add", "10.77.0.1/24", "dev", "wg0")
	run("ip", "", "-6", "addr", "add", "fd77:77::1/64", "dev", "wg0", "nodad")
	run("ip", "", "addr", "add", "10.78.0.1/24", "dev", "awg0")
	run("ip", "", "-6", "addr", "add", "fd78:78::1/64", "dev", "awg0", "nodad")
	run("ip", "", "link", "add", "rvegress", "type", "dummy")
	run("ip", "", "link", "set", "rvegress", "up")
	run("ip", "", "addr", "add", "198.51.100.1/24", "dev", "rvegress")
	run("ip", "", "-6", "addr", "add", "2001:db8:2::1/64", "dev", "rvegress", "nodad")
	wan = "rvwan0"
	privatePath := t.TempDir()
	for _, tool := range []string{"bash", "sh", "python3", "sysctl", "iptables-legacy", "ip6tables-legacy", "iptables-legacy-save", "ip6tables-legacy-save", "iptables-legacy-restore", "ip6tables-legacy-restore"} {
		path, err := exec.LookPath(tool)
		if err != nil || os.Symlink(path, filepath.Join(privatePath, tool)) != nil {
			t.Fatalf("cannot retain real legacy tool %s: %v", tool, err)
		}
	}
	t.Setenv("PATH", privatePath)
	if _, err := exec.LookPath("nft"); err == nil {
		t.Fatal("fallback proof still has an nft executable")
	}
	reapply("iptables")
	for _, tool := range []string{"iptables-legacy", "ip6tables-legacy"} {
		run(tool, "", "-t", "raw", "-A", "PREROUTING", "-m", "comment", "--comment", "unrelated host raw accept", "-j", "ACCEPT")
		run(tool, "", "-A", "FORWARD", "-m", "comment", "--comment", "unrelated host forward accept", "-j", "ACCEPT")
	}
	access.Devices[0] = device
	apply(false, "")
	for _, tool := range []string{"iptables-legacy", "ip6tables-legacy"} {
		run(tool, "", "-t", "raw", "-C", "PREROUTING", "-m", "comment", "--comment", "unrelated host raw accept", "-j", "ACCEPT")
		run(tool, "", "-C", "FORWARD", "-m", "comment", "--comment", "unrelated host forward accept", "-j", "ACCEPT")
	}
	inject := func(peer, incoming, source, destination string, port int) {
		t.Helper()
		run("python3", "", "-c", `import fcntl,os,socket,struct,sys
peer,incoming,source,destination,port=sys.argv[1:];port=int(port)
def checksum(value):
 if len(value)%2:value+=b'\0'
 total=sum(struct.unpack('!%dH'%(len(value)//2),value));total=(total&65535)+(total>>16);total=(total&65535)+(total>>16)
 return (~total)&65535
def mac(name):
 probe=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 try:return fcntl.ioctl(probe.fileno(),0x8927,struct.pack('256s',name.encode()))[18:24]
 finally:probe.close()
payload=b'enrollment-native-kernel-proof';udp=struct.pack('!HHHH',40000+os.getpid()%20000,port,len(payload)+8,0)+payload
if ':' in source:
 src=socket.inet_pton(socket.AF_INET6,source);dst=socket.inet_pton(socket.AF_INET6,destination)
 value=checksum(src+dst+struct.pack('!I3xB',len(udp),17)+udp) or 65535;udp=udp[:6]+struct.pack('!H',value)+udp[8:]
 header=struct.pack('!IHBB16s16s',6<<28,len(udp),17,64,src,dst);protocol=b'\x86\xdd'
else:
 header=struct.pack('!BBHHHBBH4s4s',0x45,0,len(udp)+20,0,0,64,17,0,socket.inet_aton(source),socket.inet_aton(destination))
 header=header[:10]+struct.pack('!H',checksum(header))+header[12:];protocol=b'\x08\x00'
sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW);sock.bind((peer,0));sock.send(mac(incoming)+mac(peer)+protocol+header+udp);sock.close()
`, peer, incoming, source, destination, strconv.Itoa(port))
	}
	public4, err := net.ListenPacket("udp4", "192.0.2.1:30002")
	if err != nil {
		t.Fatal(err)
	}
	defer public4.Close()
	public6, err := net.ListenPacket("udp6", "[2001:db8:1::1]:30002")
	if err != nil {
		t.Fatal(err)
	}
	defer public6.Close()
	legacy4, err := net.ListenPacket("udp4", "192.0.2.1:51820")
	if err != nil {
		t.Fatal(err)
	}
	defer legacy4.Close()
	legacy6, err := net.ListenPacket("udp6", "[2001:db8:1::1]:51820")
	if err != nil {
		t.Fatal(err)
	}
	defer legacy6.Close()
	receive := func(listener net.PacketConn, peer, incoming, source, destination string, port int, want bool) {
		t.Helper()
		inject(peer, incoming, source, destination, port)
		_ = listener.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buffer := make([]byte, 128)
		n, _, err := listener.ReadFrom(buffer)
		if (err == nil && string(buffer[:n]) == "enrollment-native-kernel-proof") != want {
			t.Fatalf("native legacy packet delivered=%t want=%t from=%s to=%s:%d: %v", err == nil, want, source, destination, port, err)
		}
	}
	public := func(want bool) {
		receive(public4, "rvwanp", wan, "192.0.2.2", "192.0.2.1", 30002, want)
		receive(public6, "rvwanp", wan, "2001:db8:1::2", "2001:db8:1::1", 30002, want)
	}
	public(true)
	apply(false, device.ID)
	public(false)
	apply(false, "")
	public(true)
	access.Devices[0].Enabled, access.Devices[0].Published = false, false
	apply(false, "")
	public(false)
	// These packets arrive on the named tunnel interfaces. The early INPUT
	// and FORWARD hooks must beat unrelated/legacy accepts in both families.
	count := func(tool, table, comment string) uint64 {
		t.Helper()
		body := run(tool+"-save", "", "-c", "-t", table)
		for _, line := range strings.Split(string(body), "\n") {
			if strings.Contains(line, "--comment \""+comment+"\"") {
				match := regexp.MustCompile(`^\[([0-9]+):[0-9]+\] `).FindStringSubmatch(line)
				if len(match) == 2 {
					value, _ := strconv.ParseUint(match[1], 10, 64)
					return value
				}
			}
		}
		t.Fatalf("native rule counter missing: %s", comment)
		return 0
	}
	for _, row := range []struct{ tool, peer, iface, source, local, remote string }{
		{"iptables-legacy", "rvwgp", "wg0", "10.77.0.16", "192.0.2.1", "198.51.100.9"},
		{"ip6tables-legacy", "rvwgp", "wg0", "fd77:77::10", "2001:db8:1::1", "2001:db8:2::9"},
		{"iptables-legacy", "rvawgp", "awg0", "10.78.0.16", "192.0.2.1", "198.51.100.9"},
		{"ip6tables-legacy", "rvawgp", "awg0", "fd78:78::10", "2001:db8:1::1", "2001:db8:2::9"},
	} {
		for _, chain := range []string{"input", "forward"} {
			comment := "router-vpn enrollment deny " + chain + " " + row.iface + " " + row.source + " v1"
			before := count(row.tool, "filter", comment)
			destination := row.local
			if chain == "forward" {
				destination = row.remote
			}
			inject(row.peer, row.iface, row.source, destination, 39000)
			if count(row.tool, "filter", comment) != before+1 {
				t.Fatalf("real %s %s source packet bypassed its denial", row.iface, chain)
			}
		}
	}
	access.Devices[0] = device
	apply(false, "")
	stateRoot := t.TempDir()
	t.Setenv("ROUTER_VPN_ENROLLMENT_ACCESS", filepath.Join(stateRoot, "access.json"))
	t.Setenv("ROUTER_VPN_ENROLLMENT_PEERS_STATE", filepath.Join(stateRoot, "peers.json"))
	if err := enrollmentWrite(enrollmentAccessPath(), access); err != nil {
		t.Fatal(err)
	}
	ledger := enrollmentPeerLedger{Version: 1, ControlPorts: access.ControlPorts, Devices: map[string]enrollmentPeerOwnership{device.ID: {Revision: device.Revision, Peers: device.Peers, Ports: device.Ports}}}
	if err := enrollmentWrite(enrollmentPeerStatePath(), ledger); err != nil {
		t.Fatal(err)
	}
	control := &adminServerControl{cfg: cfg{WANInterface: wan, ReservedPorts: []int{51820}}, state: defaultServerControlState(), statePath: filepath.Join(stateRoot, "server-control.json")}
	legacy := func(want bool) {
		receive(legacy4, "rvwanp", wan, "192.0.2.2", "192.0.2.1", 51820, want)
		receive(legacy6, "rvwanp", wan, "2001:db8:1::2", "2001:db8:1::1", 51820, want)
	}
	legacy(true)
	if err := control.setState(true, false); err != nil {
		t.Fatal(err)
	}
	legacy(false)
	apply(true, "") // Enrollment reconciliation must retain the global Stop.
	legacy(false)
	if err := control.setState(false, false); err != nil {
		t.Fatal(err)
	}
	legacy(true)
	public(true)
	for _, row := range []struct{ tool, source, destination string }{{"iptables-legacy", "192.0.2.2", "198.51.100.9:39999"}, {"ip6tables-legacy", "2001:db8:1::2", "[2001:db8:2::9]:39999"}} {
		run(row.tool, "", "-t", "nat", "-A", "PREROUTING", "-i", wan, "-p", "udp", "--dport", "30002", "-j", "DNAT", "--to-destination", row.destination)
		comment := "router-vpn enrollment deny forward udp 30002 v1"
		before := count(row.tool, "filter", comment)
		local := "192.0.2.1"
		if strings.HasPrefix(row.tool, "ip6") {
			local = "2001:db8:1::1"
		}
		inject("rvwanp", wan, row.source, local, 30002)
		if count(row.tool, "filter", comment) != before+1 {
			t.Fatal("DNAT changed the visible destination port and bypassed the original-port fence")
		}
		run(row.tool, "", "-t", "nat", "-D", "PREROUTING", "-i", wan, "-p", "udp", "--dport", "30002", "-j", "DNAT", "--to-destination", row.destination)
	}
	// Reapplying the installer preserves denial-first ordering. Deliberately
	// move this fixture's WAN hook to prove reconciliation repairs only its owner.
	reapply("iptables")
	if err := verifyEnrollmentGuard(ctx, wan, enrollmentGuardRules(access, false, "")); err != nil {
		t.Fatalf("legacy installer displaced a verified denial hook: %v", err)
	}
	for _, tool := range []string{"iptables-legacy", "ip6tables-legacy"} {
		run(tool, "", "-D", "INPUT", "-i", wan, "-j", "ROUTER_VPN_GUARD")
		run(tool, "", "-I", "INPUT", "1", "-i", wan, "-j", "ROUTER_VPN_GUARD")
	}
	if verifyEnrollmentGuard(ctx, wan, enrollmentGuardRules(access, false, "")) == nil {
		t.Fatal("a WAN accept hook ahead of enrollment denial passed verification")
	}
	apply(false, "")
	public(true)
	run("iptables-legacy", "", "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "-m", "multiport", "--dports", "30050:30052,30055", "-m", "comment", "--comment", "router-vpn admin rule native-range", "-j", "DNAT", "--to-destination", "198.51.100.9")
	run("iptables-legacy", "", "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", "30060", "-m", "comment", "--comment", "router-vpn admin rule native-udp", "-j", "DNAT", "--to-destination", "198.51.100.9")
	run("iptables-legacy", "", "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "--dport", "1:65535", "-m", "comment", "--comment", adminProtectedDMZComment, "-j", "DNAT", "--to-destination", "198.51.100.9")
	forwarded, err = collectEnrollmentForwardedPorts(ctx, "router_vpn_forwarding_test", wan)
	if err != nil || !reflect.DeepEqual(forwarded, []int{30050, 30051, 30052, 30055, 30060}) {
		t.Fatalf("real legacy NAT ownership range/UDP/DMZ accounting failed with nft unavailable: %v %v", forwarded, err)
	}
	run("iptables-legacy", "", "-t", "raw", "-R", "RV_ENROLL_DENY_PRE", "1", "-i", wan, "-p", "tcp", "--dport", "34009", "-m", "comment", "--comment", "router-vpn enrollment deny prerouting tcp 34001 v1", "-j", "DROP")
	if verifyEnrollmentGuard(ctx, wan, enrollmentGuardRules(access, false, "")) == nil || applyEnrollmentGuard(ctx, wan, access, false, "") == nil {
		t.Fatal("legacy denial owner comment hid a changed port or allowed a foreign rule to be rewritten")
	}
}

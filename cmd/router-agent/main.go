package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"router-vpn/internal/mtuprobe"
	"strconv"
	"strings"
	"sync"

	"router-vpn/internal/common"
	"router-vpn/internal/multihoprelay"
)

type cfg struct {
	Listen                   string   `json:"listen"`
	Token                    string   `json:"token"`
	NodeID                   string   `json:"node_id"`
	TunnelCIDRs              []string `json:"tunnel_cidrs"`
	WANInterface             string   `json:"wan_interface"`
	ReservedPorts            []int    `json:"reserved_ports"`
	LegacyReservedPorts      []int    `json:"-"`
	ProxyControllerOnlyPorts []int    `json:"-"`
	NftTable                 string   `json:"nft_table"`
	DAITAListen              string   `json:"daita_listen"`
}

type server struct {
	relay *multihoprelay.Manager
	cfg   cfg
	nets  []*net.IPNet
	mu    sync.Mutex
	dnsMu sync.Mutex
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "verify-runtime-ingress" {
		if len(os.Args) != 3 {
			log.Fatal("verify-runtime-ingress requires the preserved WAN interface")
		}
		if err := verifyRuntimeIngress(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "enrollment-manager" {
		if err := runEnrollmentManager(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-server-node-chain-prefix-catalog" {
		if len(os.Args) != 2 {
			log.Fatal("catalog compiler accepts only bounded private stdin")
		}
		if err := compileServerNodeChainPrefixCatalog(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "compile-server-node-chain-prefix-plan" || os.Args[1] == "compile-server-node-chain-prefix-source") {
		if len(os.Args) != 2 {
			log.Fatal("prefix compiler accepts only bounded private stdin")
		}
		if err := compileServerNodeChainPrefix(os.Stdin, os.Stdout, os.Args[1] == "compile-server-node-chain-prefix-plan"); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-server-node-chain-plan" {
		if len(os.Args) != 2 {
			log.Fatal("compile-server-node-chain-plan accepts only bounded private stdin")
		}
		if err := compileServerNodeChainPlan(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-server-node-chain-source" {
		if len(os.Args) != 2 {
			log.Fatal("compile-server-node-chain-source accepts only bounded private stdin")
		}
		if err := compileServerNodeChainSource(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-server-tor-source" {
		if len(os.Args) != 2 {
			log.Fatal("compile-server-tor-source accepts only bounded private stdin")
		}
		if err := compileServerTorSource(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "describe-external-openvpn-peer" || os.Args[1] == "compile-external-openvpn-pair") {
		if len(os.Args) != 2 {
			log.Fatal("OpenVPN pairing commands accept only bounded private stdin")
		}
		command := describeExternalOpenVPNPeer
		if os.Args[1] == "compile-external-openvpn-pair" {
			command = compileExternalOpenVPNPair
		}
		if err := command(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "describe-external-packet-peer" {
		if len(os.Args) != 2 {
			log.Fatal("describe-external-packet-peer accepts only bounded private stdin")
		}
		if err := describeExternalPacketPeer(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-external-packet-pair" {
		if len(os.Args) != 2 {
			log.Fatal("compile-external-packet-pair accepts only bounded private stdin")
		}
		if err := compileExternalPacketPair(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-max-relay-profile" {
		if len(os.Args) != 6 {
			log.Fatal("compile-max-relay-profile requires the captured complete mode, node, endpoint and private API")
		}
		if err := compileMAXRelayProfile(os.Stdin, os.Stdout, os.Args[2], os.Args[3], os.Args[4], os.Args[5]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-composite-relay-profile" {
		if len(os.Args) != 6 {
			log.Fatal("compile-composite-relay-profile requires the captured mode, node, endpoint and private API")
		}
		if err := compileCompositeRelayProfile(os.Stdin, os.Stdout, os.Args[2], os.Args[3], os.Args[4], os.Args[5]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-relay-start-layer" {
		if len(os.Args) != 4 {
			log.Fatal("compile-relay-start-layer requires the captured endpoint and private API")
		}
		if err := compileRelayStartLayer(os.Stdin, os.Stdout, os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-pq-relay-profile" {
		if len(os.Args) != 5 {
			log.Fatal("compile-pq-relay-profile requires the captured mode, node and literal server")
		}
		if err := compilePQRelayProfile(os.Stdin, os.Stdout, os.Args[2], os.Args[3], os.Args[4]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "compile-native-relay-profile" {
		if len(os.Args) != 3 {
			log.Fatal("compile-native-relay-profile requires an exact native mode")
		}
		if err := compileNativeRelayProfile(os.Stdin, os.Stdout, os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "check-multihop-registry" {
		if len(os.Args) < 4 || len(os.Args) > 8 {
			log.Fatal("check-multihop-registry requires private registry and entry configuration paths, with optional staged Tor, ordered, prefix and catalog source directories")
		}
		sources, ordered, prefixes, catalogs := serverTorSourcesDirectory, serverNodeChainSourcesDirectory, serverNodeChainPrefixSourcesDirectory, serverNodeChainPrefixCatalogsDirectory
		if len(os.Args) >= 5 {
			sources = os.Args[4]
		}
		if len(os.Args) >= 6 {
			ordered = os.Args[5]
		}
		if len(os.Args) >= 7 {
			prefixes = os.Args[6]
		}
		if len(os.Args) == 8 {
			catalogs = os.Args[7]
		}
		count, err := checkRelayRegistryWithCatalogSources(os.Args[2], os.Args[3], sources, ordered, prefixes, catalogs)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Validated %d native relay configurations without starting a tunnel\n", count)
		return
	}
	path := getenv("ROUTER_VPN_CONFIG", getenv("HOMEVPN_ROUTER_CONFIG", "/etc/router-vpn/router-agent.json"))
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	var c cfg
	if err := json.Unmarshal(b, &c); err != nil {
		log.Fatal(err)
	}
	c = withReservedPorts(c, path)
	if c.Listen == "" {
		c.Listen = "0.0.0.0:8787"
	}
	if c.NftTable == "" {
		c.NftTable = "router_vpn"
	}
	if c.WANInterface == "" {
		log.Fatal("wan_interface is required")
	}
	if !validNodeID(c.NodeID) {
		log.Fatal("node_id is required and must be a lowercase SHA-256 hex value")
	}
	if c.DAITAListen == "" {
		c.DAITAListen = "0.0.0.0:45999"
	}
	s := &server{cfg: c}
	for _, raw := range c.TunnelCIDRs {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			log.Fatalf("bad cidr %s: %v", raw, err)
		}
		s.nets = append(s.nets, n)
	}
	if err := s.initializeMultihopRelay(); err != nil {
		log.Fatal(err)
	}
	if err := s.ensureBaseRules(); err != nil {
		log.Fatal(err)
	}
	// Listener reservations have been captured synchronously.
	// Pass one snapshot to every admin service so forwarding and Stop share the
	// same protected listeners as the tunnel API.
	if !strings.HasSuffix(os.Args[0], ".test") && os.Getenv("ROUTER_VPN_DISABLE_ADMIN_PLANE") != "1" {
		go startAdminPlane(c)
		go startAdminMutationPlane(c)
		go startAdminForwardingExtensionPlane(c)
		go startAdminServerControlPlane(c)
	}
	go s.runDAITASink()
	h := http.NewServeMux()
	h.HandleFunc("/health", s.health)
	h.HandleFunc("/api/forward", s.forward)
	h.HandleFunc("/api/forward/clear", s.clear)
	h.HandleFunc("/api/dns/benchmark", s.dnsBenchmark)
	registerBenchmarkRoutes(h, s)
	registerMultihopRelayRoute(h, s)
	log.Printf("router agent listening on %s", c.Listen)
	log.Fatal(http.ListenAndServe(c.Listen, h))
}

func getenv(k, v string) string {
	if x := os.Getenv(k); x != "" {
		return x
	}
	return v
}

func validNodeID(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *server) runDAITASink() {
	pc, err := net.ListenPacket("udp", s.cfg.DAITAListen)
	if err != nil {
		log.Printf("DAITA-like cover endpoint disabled: %v", err)
		return
	}
	defer pc.Close()
	s.servePrivateDatagrams(pc)
}
func (s *server) servePrivateDatagrams(pc net.PacketConn) {
	endpoint, err := newPrivateDatagramConn(pc)
	if err != nil {
		log.Printf("DAITA-like cover endpoint: %v", err)
		return
	}
	buf := make([]byte, maxPrivateDatagram+1)
	budget := &mtuprobe.Limiter{}
	for {
		n, addr, source, err := endpoint.readFrom(buf)
		if err != nil {
			log.Printf("DAITA-like cover endpoint: %v", err)
			return
		}
		if n <= 0 || n > maxPrivateDatagram {
			continue
		}
		if reply, handled := s.mtuDatagram(buf[:n], addr, budget); handled {
			if reply != nil {
				_, _ = endpoint.writeTo(reply, addr, source)
			}
			continue
		}
		// Generate a bounded reverse-direction packet. The reply is never larger
		// than the request (and capped at 1200 bytes), so this cannot amplify traffic.
		replyN := n
		if replyN > 1200 {
			replyN = 1200
		}
		reply := make([]byte, replyN)
		if _, err := rand.Read(reply); err != nil {
			continue
		}
		_, _ = endpoint.writeTo(reply, addr, source)
	}
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"node_id": s.cfg.NodeID,
		"proof":   "router-vpn-private-agent-v1",
	})
}

func (s *server) authorized(r *http.Request) (net.IP, error) {
	_, peer, err := s.clientRequestToken(r)
	return peer, err
}

func (s *server) tunnelPeer(r *http.Request) (net.IP, error) {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return nil, errors.New("bad source")
	}
	for _, n := range s.nets {
		if n.Contains(ip) {
			return ip, nil
		}
	}
	return nil, errors.New("source is not a tunnel peer")
}

func (s *server) forwardingPeer(r *http.Request) (net.IP, error) {
	ip, err := s.authorized(r)
	if err != nil {
		return nil, err
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, errors.New("could not verify forwarding peer ownership")
	}
	if err := validateForwardingPeer(ip, addresses); err != nil {
		return nil, err
	}
	return ip, nil
}

func validateForwardingPeer(ip net.IP, addresses []net.Addr) error {
	for _, address := range addresses {
		local, _, err := net.ParseCIDR(address.String())
		if err == nil && local.Equal(ip) {
			return errors.New("forwarding requires a routable tunnel peer; this path originates on the server itself")
		}
	}
	return nil
}

func (s *server) forward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	ip, err := s.forwardingPeer(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	var q common.ForwardRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&q); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	enrollmentApplyMu.Lock()
	defer enrollmentApplyMu.Unlock()
	// Enrollment revocation may have completed while this request waited.
	ip, err = s.forwardingPeer(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := validateForward(q, s.cfg.ReservedPorts); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.applyForward(ip, q); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("content-type", "application/json")
	fmt.Fprint(w, `{"ok":true}`)
}

func (s *server) clear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	ip, err := s.forwardingPeer(r)
	if err != nil {
		http.Error(w, err.Error(), 403)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.clearPeerForwarding(ip); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"ok":true}`)
}

var dnsCandidates = []dnsCandidate{
	{"Cloudflare IPv4", "1.1.1.1"},
	{"Cloudflare IPv4 secondary", "1.0.0.1"},
	{"Google IPv4", "8.8.8.8"},
	{"Google IPv4 secondary", "8.8.4.4"},
	{"Quad9 IPv4", "9.9.9.9"},
	{"Quad9 IPv4 secondary", "149.112.112.112"},
	{"AdGuard DNS IPv4", "94.140.14.14"},
	{"AdGuard DNS IPv4 secondary", "94.140.15.15"},
	{"Control D IPv4", "76.76.2.0"},
	{"Control D IPv4 secondary", "76.76.10.0"},
	{"OpenDNS IPv4", "208.67.222.222"},
	{"OpenDNS IPv4 secondary", "208.67.220.220"},
	{"Cloudflare IPv6", "2606:4700:4700::1111"},
	{"Cloudflare IPv6 secondary", "2606:4700:4700::1001"},
	{"Google IPv6", "2001:4860:4860::8888"},
	{"Google IPv6 secondary", "2001:4860:4860::8844"},
	{"Quad9 IPv6", "2620:fe::fe"},
	{"Quad9 IPv6 secondary", "2620:fe::9"},
	{"AdGuard DNS IPv6", "2a10:50c0::ad1:ff"},
	{"AdGuard DNS IPv6 secondary", "2a10:50c0::ad2:ff"},
}

func (s *server) dnsBenchmark(w http.ResponseWriter, r *http.Request) {
	s.serveDNSBenchmark(w, r, dnsCandidates, dnsProbeContext)
}

func mathRound3(v float64) float64 {
	if v < 0 {
		return -mathRound3(-v)
	}
	return float64(int(v*1000+0.5)) / 1000
}

func validateForward(q common.ForwardRequest, reserved []int) error {
	var err error
	reserved, err = withEnrollmentReservedPorts(reserved)
	if err != nil {
		return err
	}
	if q.Protocol != "tcp" && q.Protocol != "udp" && q.Protocol != "both" {
		return errors.New("protocol must be tcp, udp, or both")
	}
	if q.DMZ {
		return errors.New("Protected DMZ is an authenticated Setup Center admin action; tunnel peers may create only explicit owned forwarding rules")
	}
	if q.From < 1 || q.To < q.From || q.To > 65535 || q.To-q.From > 4096 {
		return errors.New("invalid or too-large range")
	}
	if q.TargetPort < 0 || q.TargetPort > 65535 {
		return errors.New("invalid target port")
	}
	for _, p := range reserved {
		if p >= q.From && p <= q.To {
			return fmt.Errorf("range includes reserved port %d", p)
		}
	}
	if q.TargetPort > 0 && q.From != q.To {
		return errors.New("custom target port is only supported for one external port; use 0 to preserve a range")
	}
	return nil
}

func (s *server) ensureBaseRules() error {
	if handled, err := ensureLegacyForwarding(s.cfg); handled {
		return err
	}
	script := fmt.Sprintf(`
add table inet %s
add chain inet %s prerouting { type nat hook prerouting priority dstnat; policy accept; }
`, s.cfg.NftTable, s.cfg.NftTable)
	_ = nftScript(fmt.Sprintf("delete table inet %s\n", s.cfg.NftTable))
	return nftScript(script)
}

func peerForwardScript(table, wan string, ip net.IP, q common.ForwardRequest) string {
	protos := []string{q.Protocol}
	if q.Protocol == "both" {
		protos = []string{"tcp", "udp"}
	}
	var b strings.Builder
	marker := peerForwardComment(ip)
	for _, proto := range protos {
		ports := strconv.Itoa(q.From)
		if q.To != q.From {
			ports = fmt.Sprintf("%d-%d", q.From, q.To)
		}
		// Explicit forwarding is more specific than broad Protected DMZ. Insert
		// it at the head so a newly-created peer rule wins immediately, even
		// before the periodic DMZ reassertion recomputes its unused ranges.
		fmt.Fprintf(&b, "insert rule inet %s prerouting iifname %q %s dport %s dnat to %s comment %q\n", table, wan, proto, ports, formatDNAT(ip, q.TargetPort), marker)
	}
	return b.String()
}

func (s *server) applyForward(ip net.IP, q common.ForwardRequest) error {
	if handled, err := applyLegacyPeerForward(s.cfg, ip, &q); handled {
		return err
	}
	return nftScript(peerForwardScript(s.cfg.NftTable, s.cfg.WANInterface, ip, q))
}

const peerForwardCommentPrefix = "router-vpn peer forward "

func peerForwardComment(ip net.IP) string {
	return peerForwardCommentPrefix + ip.String()
}

func peerForwardDeleteScript(chainListing, table string, ip net.IP) string {
	marker := fmt.Sprintf("comment %q", peerForwardComment(ip))
	var b strings.Builder
	for _, line := range strings.Split(chainListing, "\n") {
		if !strings.Contains(line, marker) || !strings.Contains(line, "# handle ") {
			continue
		}
		parts := strings.Split(line, "# handle ")
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) == 0 {
			continue
		}
		if _, err := strconv.Atoi(fields[0]); err == nil {
			fmt.Fprintf(&b, "delete rule inet %s prerouting handle %s\n", table, fields[0])
		}
	}
	return b.String()
}

func (s *server) clearPeerForwarding(ip net.IP) error {
	if handled, err := applyLegacyPeerForward(s.cfg, ip, nil); handled {
		return err
	}
	out, err := exec.Command("nft", "-a", "list", "chain", "inet", s.cfg.NftTable, "prerouting").CombinedOutput()
	if err != nil {
		return fmt.Errorf("list peer forwarding chain: %v: %s", err, strings.TrimSpace(string(out)))
	}
	script := peerForwardDeleteScript(string(out), s.cfg.NftTable, ip)
	if script == "" {
		return nil
	}
	return nftScript(script)
}

func portRange(a, b int) string {
	if a == b {
		return strconv.Itoa(a)
	}
	return fmt.Sprintf("%d-%d", a, b)
}

func formatDNAT(ip net.IP, port int) string {
	if ip.To4() == nil {
		if port > 0 {
			return fmt.Sprintf("[%s]:%d", ip, port)
		}
		return ip.String()
	}
	if port > 0 {
		return fmt.Sprintf("%s:%d", ip, port)
	}
	return ip.String()
}

func prioritizeExplicitForwarding(script string) string {
	lines := strings.Split(script, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "add rule ") && strings.Contains(trimmed, `comment "router-vpn admin rule `) {
			prefix := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = prefix + "insert rule " + strings.TrimPrefix(trimmed, "add rule ")
		}
	}
	return strings.Join(lines, "\n")
}

func nftScript(script string) error {
	// Explicit Setup Center rules are more specific than Protected DMZ and must
	// take precedence immediately. Protected DMZ itself uses a different tag and
	// remains appended as the fallback for otherwise-unused allowed ports.
	script = prioritizeExplicitForwarding(script)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = bytes.NewBufferString(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

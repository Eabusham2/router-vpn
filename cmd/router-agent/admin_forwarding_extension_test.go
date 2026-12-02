package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedForwardingRetainsPrivateTargetsAndReservedPorts(t *testing.T) {
	root := t.TempDir()
	for path, body := range map[string]string{
		"wireguard/wg0.conf":     "ListenPort = 23456\n",
		"transports/server.json": `{"inbounds":[{"listen_port":23457}]}`,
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
	for _, port := range []int{22, 8786, 8793, 11111, 23456, 23457, 23458, 23459, 26240, 26271} {
		if rangesContainPort(protectedDMZAllowedRanges(captured.ReservedPorts, nil), port) {
			t.Fatalf("startup configuration lost protected port %d", port)
		}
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

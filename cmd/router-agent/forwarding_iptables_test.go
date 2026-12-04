package main

import (
	"net"
	"reflect"
	"strings"
	"testing"
)

func TestLegacyForwardingKeepsTargetsAndPolicyBounded(t *testing.T) {
	c := cfg{WANInterface: "eth0", TunnelCIDRs: []string{"10.77.0.0/24", "fd77:77::/64"}}
	rule := legacyDNATRule{protocol: "tcp", from: 30443, to: 30443, target: net.ParseIP("fd77:77::16"), targetPort: 443}
	row := legacyDNATArgs("RV_FW_PEER_V1", c.WANInterface, rule)
	if parsed, err := parseLegacyDNAT(row, "RV_FW_PEER_V1", c, true); err != nil || !reflect.DeepEqual(legacyDNATArgs("RV_FW_PEER_V1", c.WANInterface, parsed), row) {
		t.Fatalf("IPv6 DNAT lost its target or custom port: %v", err)
	}
	for _, changed := range [][]string{
		append(append([]string{}, row...), "-j", "ACCEPT"),
		legacyDNATArgs("RV_FW_PEER_V1", "eth1", rule),
		legacyDNATArgs("RV_FW_PEER_V1", "eth0", legacyDNATRule{protocol: "tcp", from: 30443, to: 30443, target: net.ParseIP("2001:db8::1"), targetPort: 443}),
		legacyDNATArgs("RV_FW_PEER_V1", "eth0", legacyDNATRule{protocol: "tcp", from: 30443, to: 30444, target: net.ParseIP("fd77:77::16"), targetPort: 443}),
	} {
		if _, err := parseLegacyDNAT(changed, "RV_FW_PEER_V1", c, true); err == nil {
			t.Fatal("altered, foreign or ambiguous forwarding rule was adopted")
		}
	}
	state := defaultAdminState()
	state.ForwardingMaster, state.LANAccess = false, false
	state.BannedPeers = []adminPeerPolicy{{AllowedIPs: []string{"fd77:77::20"}}}
	for _, family := range []struct {
		ipv6 bool
		cidr string
	}{{false, "10.77.0.0/24"}, {true, "fd77:77::/64"}} {
		rules, err := legacyAdminPolicyRules(c, state, "192.168.50.0/24", "fd00::/8", family.ipv6)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"-A", legacyAdminFilterChain, "-d", family.cidr, "-i", c.WANInterface, "-j", "DROP"}
		found := false
		for _, rule := range rules[legacyAdminFilterChain] {
			found = found || reflect.DeepEqual(rule, want)
		}
		if phase, err := legacyPolicyRowPhase(want, legacyAdminFilterChain, c.WANInterface); !found || err != nil || phase != 1 {
			t.Fatal("forwarding master did not round-trip native address-before-interface order")
		}
	}
	policy, err := legacyAdminPolicyRules(c, state, "192.168.50.0/24", "fd00::/8", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range []string{legacyAdminInputChain, legacyAdminFilterChain} {
		banned, overlay, lan := -1, -1, -1
		for i, args := range policy[chain] {
			if args[len(args)-1] == "ACCEPT" {
				t.Fatal("LAN exception bypassed the later WAN guard")
			}
			if reflect.DeepEqual(args, []string{"-A", chain, "-s", "fd77:77::20/128", "-j", "DROP"}) {
				banned = i
			}
			if reflect.DeepEqual(args, []string{"-A", chain, "-s", "fd77:77::/64", "-d", "fd77:77::/64", "-j", "RETURN"}) {
				overlay = i
			}
			if reflect.DeepEqual(args, []string{"-A", chain, "-s", "fd77:77::/64", "-d", "fd00::/8", "-j", "DROP"}) {
				lan = i
			}
		}
		if banned < 0 || overlay <= banned || lan <= overlay {
			t.Fatal("ban, private overlay and LAN-off policy lost their ordering")
		}
	}
	chains := legacyNATChains(c.WANInterface)
	desired := legacyNATDesired(&iptOwnedSnapshot{bodies: map[string][][]string{}}, c.WANInterface)
	desired[legacyPeerForwardChain] = [][]string{row}
	listing := [][]string{{"-P", "PREROUTING", "ACCEPT"}}
	for _, chain := range chains {
		listing = append(listing, []string{"-N", chain.name}, []string{"-N", chain.marker})
		listing = append(listing, desired[chain.name]...)
		listing = append(listing, iptMarkerTail(chain), []string{"-A", chain.marker, "-j", "RETURN"})
	}
	listing = append(listing, chains[0].hook)
	nat, err := inspectIPTOwned(listing, chains)
	if err != nil || validateLegacyNAT(nat, c, true) != nil {
		t.Fatalf("complete native forwarding ownership was rejected: %v", err)
	}
	if !nat.owned[legacyDMZChain] {
		t.Fatal("complete graph did not identify the owned DMZ fallback")
	}
	foreign := append(append([][]string{}, listing...), []string{"-A", "PREROUTING", "-j", legacyDMZChain})
	if _, err := inspectIPTOwned(foreign, chains); err == nil {
		t.Fatal("a foreign DMZ reference bypassed port admission")
	}
	empty, err := inspectIPTOwned([][]string{{"-P", "PREROUTING", "ACCEPT"}}, chains)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := iptOwnedReplacement("nat", chains, empty, desired, false)
	if err != nil || strings.Count(batch, "-A "+legacyForwardChain+" -j "+legacyPeerForwardChain+"\n") != 1 || strings.Contains(batch, "-I PREROUTING") {
		t.Fatal("forwarding duplicated its owned hook or overrode foreign NAT priority")
	}
}

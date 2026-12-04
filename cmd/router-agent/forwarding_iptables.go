package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"router-vpn/internal/common"
)

const (
	legacyForwardChain      = "RV_FORWARD_V1"
	legacyPeerForwardChain  = "RV_FW_PEER_V1"
	legacyAdminForwardChain = "RV_FW_ADMIN_V1"
	legacyDMZChain          = "RV_FW_DMZ_V1"
	legacyAdminInputChain   = "RV_ADMIN_IN_V1"
	legacyAdminFilterChain  = "RV_ADMIN_FWD_V1"
)

type legacyDNATRule struct {
	protocol   string
	from, to   int
	target     net.IP
	targetPort int
}

func legacyDNATArgs(chain, wan string, rule legacyDNATRule) []string {
	ports := strconv.Itoa(rule.from)
	if rule.to != rule.from {
		ports += ":" + strconv.Itoa(rule.to)
	}
	return []string{"-A", chain, "-i", wan, "-p", rule.protocol, "-m", rule.protocol, "--dport", ports, "-j", "DNAT", "--to-destination", formatDNAT(rule.target, rule.targetPort)}
}

func legacyTunnelTarget(c cfg, ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
		return false
	}
	for _, raw := range c.TunnelCIDRs {
		if _, network, err := net.ParseCIDR(raw); err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseLegacyDNAT(row []string, chain string, c cfg, ipv6 bool) (legacyDNATRule, error) {
	var rule legacyDNATRule
	if len(row) != 14 {
		return rule, errors.New("invalid structural forwarding rule")
	}
	rule.protocol = row[5]
	bounds := strings.Split(row[9], ":")
	if len(bounds) < 1 || len(bounds) > 2 {
		return rule, errors.New("invalid structural forwarding range")
	}
	var err error
	rule.from, err = strconv.Atoi(bounds[0])
	if err != nil {
		return rule, err
	}
	rule.to = rule.from
	if len(bounds) == 2 {
		rule.to, err = strconv.Atoi(bounds[1])
		if err != nil {
			return rule, err
		}
	}
	rule.target = net.ParseIP(row[13])
	if rule.target == nil {
		host, port, err := net.SplitHostPort(row[13])
		if err != nil {
			return rule, errors.New("invalid structural forwarding destination")
		}
		rule.target = net.ParseIP(host)
		rule.targetPort, err = strconv.Atoi(port)
		if err != nil || rule.targetPort < 1 || rule.targetPort > 65535 {
			return rule, errors.New("invalid structural forwarding destination port")
		}
	}
	if rule.protocol != "tcp" && rule.protocol != "udp" || rule.from < 1 || rule.to < rule.from || rule.to > 65535 || rule.targetPort != 0 && rule.from != rule.to || rule.target == nil || (rule.target.To4() == nil) != ipv6 || !legacyTunnelTarget(c, rule.target) || !reflect.DeepEqual(row, legacyDNATArgs(chain, c.WANInterface, rule)) {
		return rule, errors.New("structural forwarding rule changed meaning")
	}
	return rule, nil
}

func legacyNATChains(wan string) []iptOwnedChain {
	return []iptOwnedChain{
		{name: legacyForwardChain, marker: "RV_FW_NAT_OWN_V1", parent: "PREROUTING", hook: []string{"-A", "PREROUTING", "-i", wan, "-j", legacyForwardChain}},
		{name: legacyPeerForwardChain, marker: "RV_FW_PEER_OWN_V1", parent: legacyForwardChain, hook: []string{"-A", legacyForwardChain, "-j", legacyPeerForwardChain}},
		{name: legacyAdminForwardChain, marker: "RV_FW_ADMIN_OWN_V1", parent: legacyForwardChain, hook: []string{"-A", legacyForwardChain, "-j", legacyAdminForwardChain}},
		{name: legacyDMZChain, marker: "RV_FW_DMZ_OWN_V1", parent: legacyForwardChain, hook: []string{"-A", legacyForwardChain, "-j", legacyDMZChain}},
	}
}

func legacyPolicyChains() []iptOwnedChain {
	return []iptOwnedChain{
		{name: legacyAdminInputChain, marker: "RV_AD_IN_OWN_V1", parent: "INPUT", hook: []string{"-A", "INPUT", "-j", legacyAdminInputChain}},
		{name: legacyAdminFilterChain, marker: "RV_AD_FWD_OWN_V1", parent: "FORWARD", hook: []string{"-A", "FORWARD", "-j", legacyAdminFilterChain}},
	}
}

func legacyNATRootBody(wan string) [][]string {
	chains := legacyNATChains(wan)
	return [][]string{chains[1].hook, chains[2].hook, chains[3].hook}
}

func canonicalLegacyNetwork(raw string) (*net.IPNet, bool) {
	ip, network, err := net.ParseCIDR(raw)
	return network, err == nil && ip.Equal(network.IP) && network.String() == raw
}

func legacyPolicyRowPhase(row []string, chain, wan string) (int, error) {
	if len(row) < 2 || row[0] != "-A" || row[1] != chain {
		return 0, errors.New("foreign administrative policy rule")
	}
	if len(row) == 6 && row[2] == "-s" && row[4] == "-j" && row[5] == "DROP" {
		network, ok := canonicalLegacyNetwork(row[3])
		if ok {
			ones, bits := network.Mask.Size()
			if ones == bits {
				return 0, nil
			}
		}
	}
	if len(row) == 8 && row[2] == "-d" && row[4] == "-i" && row[5] == wan && row[6] == "-j" && row[7] == "DROP" && chain == legacyAdminFilterChain {
		if _, ok := canonicalLegacyNetwork(row[3]); ok {
			return 1, nil
		}
	}
	if len(row) == 8 && row[2] == "-s" && row[4] == "-d" && row[6] == "-j" && (row[7] == "DROP" || row[7] == "RETURN") {
		src, sok := canonicalLegacyNetwork(row[3])
		dst, dok := canonicalLegacyNetwork(row[5])
		if sok && dok && (src.IP.To4() == nil) == (dst.IP.To4() == nil) {
			if row[7] == "RETURN" {
				return 2, nil
			}
			return 3, nil
		}
	}
	return 0, errors.New("administrative policy is not a canonical narrow denial")
}

func legacyPolicyRowsOrdered(rows [][]string, chain, wan string) bool {
	previousPhase, previous := -1, ""
	for _, row := range rows {
		phase, err := legacyPolicyRowPhase(row, chain, wan)
		key := strings.Join(row, "\x00")
		if err != nil || phase < previousPhase || phase == previousPhase && key <= previous {
			return false
		}
		previousPhase, previous = phase, key
	}
	return true
}

// Enrollment admits only this complete structural denial graph before the
// original WAN guard. No rule in either child can grant an ACCEPT verdict.
func verifyCompatIPTInputHook(all [][]string, wan string, hook []string) error {
	chains := legacyPolicyChains()
	if !reflect.DeepEqual(hook, chains[0].hook) && !reflect.DeepEqual(hook, chains[1].hook) {
		return errors.New("unknown administrative INPUT hook")
	}
	state, err := inspectIPTOwned(all, chains)
	if err != nil {
		return err
	}
	for _, chain := range chains {
		if !state.owned[chain.name] || !legacyPolicyRowsOrdered(state.bodies[chain.name], chain.name, wan) {
			return errors.New("administrative INPUT ownership or denial semantics changed")
		}
	}
	return nil
}

func legacyAdminPolicyRules(c cfg, state adminPersistentState, lan4, lan6 string, ipv6 bool) (map[string][][]string, error) {
	result := map[string][][]string{legacyAdminInputChain: {}, legacyAdminFilterChain: {}}
	var tunnels []*net.IPNet
	for _, raw := range c.TunnelCIDRs {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, errors.New("invalid legacy tunnel CIDR")
		}
		if (network.IP.To4() == nil) == ipv6 {
			tunnels = append(tunnels, network)
		}
	}
	for _, peer := range state.BannedPeers {
		for _, raw := range peer.AllowedIPs {
			ip := net.ParseIP(raw)
			if ip == nil || (ip.To4() == nil) != ipv6 {
				continue
			}
			if !legacyTunnelTarget(c, ip) {
				return nil, errors.New("legacy banned peer is outside tunnel subnets")
			}
			bits := 32
			if ipv6 {
				bits = 128
			}
			for chain := range result {
				result[chain] = append(result[chain], []string{"-A", chain, "-s", fmt.Sprintf("%s/%d", ip, bits), "-j", "DROP"})
			}
		}
	}
	if !state.ForwardingMaster {
		for _, network := range tunnels {
			result[legacyAdminFilterChain] = append(result[legacyAdminFilterChain], []string{"-A", legacyAdminFilterChain, "-d", network.String(), "-i", c.WANInterface, "-j", "DROP"})
		}
	}
	if !state.LANAccess {
		lan := lan4
		if ipv6 {
			lan = lan6
		}
		_, lanNetwork, err := net.ParseCIDR(lan)
		if err != nil || (lanNetwork.IP.To4() == nil) != ipv6 {
			return nil, errors.New("invalid legacy LAN CIDR")
		}
		lanOnes, lanBits := lanNetwork.Mask.Size()
		for _, src := range tunnels {
			for _, dst := range tunnels {
				ones, bits := dst.Mask.Size()
				if bits != lanBits || lanOnes > ones || !lanNetwork.Contains(dst.IP) {
					continue
				}
				for chain := range result {
					result[chain] = append(result[chain], []string{"-A", chain, "-s", src.String(), "-d", dst.String(), "-j", "RETURN"})
				}
			}
			for chain := range result {
				result[chain] = append(result[chain], []string{"-A", chain, "-s", src.String(), "-d", lanNetwork.String(), "-j", "DROP"})
			}
		}
	}
	for chain, rows := range result {
		sort.Slice(rows, func(i, j int) bool {
			pi, _ := legacyPolicyRowPhase(rows[i], chain, c.WANInterface)
			pj, _ := legacyPolicyRowPhase(rows[j], chain, c.WANInterface)
			return pi < pj || pi == pj && strings.Join(rows[i], "\x00") < strings.Join(rows[j], "\x00")
		})
		unique := [][]string{}
		for _, row := range rows {
			if len(unique) == 0 || !reflect.DeepEqual(unique[len(unique)-1], row) {
				unique = append(unique, row)
			}
		}
		result[chain] = unique
		if !legacyPolicyRowsOrdered(unique, chain, c.WANInterface) {
			return nil, errors.New("invalid legacy administrative policy")
		}
	}
	return result, nil
}

type legacyForwardingBackend struct {
	command string
	ipv6    bool
	nat     *iptOwnedSnapshot
	filter  *iptOwnedSnapshot
}

func legacyForwardingBackends(ctx context.Context, c cfg) ([]*legacyForwardingBackend, bool, error) {
	if exec.CommandContext(ctx, "nft", "-j", "list", "tables").Run() == nil {
		return nil, false, nil
	}
	ingress, err := selectEnrollmentIPTIngress(ctx, c.WANInterface)
	if err != nil {
		return nil, true, fmt.Errorf("legacy forwarding requires verified ingress: %w", err)
	}
	var backends []*legacyForwardingBackend
	for _, family := range ingress {
		backend := &legacyForwardingBackend{command: family.command, ipv6: strings.HasPrefix(family.command, "ip6")}
		rows, err := iptTableListing(ctx, backend.command, "nat")
		if err != nil {
			return nil, true, fmt.Errorf("legacy NAT readback unavailable: %w", err)
		}
		backend.nat, err = inspectIPTOwned(rows, legacyNATChains(c.WANInterface))
		if err != nil {
			return nil, true, err
		}
		if err := validateLegacyNAT(backend.nat, c, backend.ipv6); err != nil {
			return nil, true, err
		}
		rows, err = iptTableListing(ctx, backend.command, "filter")
		if err != nil {
			return nil, true, err
		}
		backend.filter, err = inspectIPTOwned(rows, legacyPolicyChains())
		if err != nil {
			return nil, true, err
		}
		ownedPolicy := 0
		for _, chain := range legacyPolicyChains() {
			if backend.filter.owned[chain.name] {
				ownedPolicy++
			}
			if backend.filter.owned[chain.name] && !legacyPolicyRowsOrdered(backend.filter.bodies[chain.name], chain.name, c.WANInterface) {
				return nil, true, errors.New("legacy administrative policy changed meaning")
			}
		}
		if ownedPolicy != 0 && ownedPolicy != len(legacyPolicyChains()) {
			return nil, true, errors.New("legacy administrative policy ownership is incomplete")
		}
		if ownedPolicy != 0 {
			denial, err := readEnrollmentIPTGuard(ctx, backend.command, c.WANInterface)
			if err != nil {
				return nil, true, err
			}
			for _, chain := range legacyPolicyChains() {
				if !legacyPolicyHookPrecedesAccepts(rows, chain, denial) {
					return nil, true, errors.New("legacy administrative policy no longer precedes permissive rules")
				}
			}
		}
		backends = append(backends, backend)
	}
	return backends, true, nil
}

func legacyPolicyHookPrecedesAccepts(rows [][]string, chain iptOwnedChain, denial *enrollmentIPTGuardState) bool {
	for _, row := range rows {
		if row[0] != "-A" || row[1] != chain.parent {
			continue
		}
		if reflect.DeepEqual(row, chain.hook) {
			return true
		}
		allowed := false
		for _, guard := range enrollmentIPTGuardChains {
			if guard.parent != chain.parent || !denial.owned[guard.name] || !denial.first[guard.name] {
				continue
			}
			want := enrollmentIPTGuardHook(guard.parent)
			if denial.compat {
				want = enrollmentCompatIPTGuardHook(guard.parent)
			}
			allowed = reflect.DeepEqual(row, want)
		}
		if !allowed {
			return false
		}
	}
	return false
}

func validateLegacyNAT(state *iptOwnedSnapshot, c cfg, ipv6 bool) error {
	chains := legacyNATChains(c.WANInterface)
	owned := 0
	for _, chain := range chains {
		if state.owned[chain.name] {
			owned++
		}
	}
	if owned == 0 {
		return nil
	}
	if owned != len(chains) || !reflect.DeepEqual(state.bodies[legacyForwardChain], legacyNATRootBody(c.WANInterface)) {
		return errors.New("legacy forwarding root ownership or priority changed")
	}
	for _, chain := range chains[1:] {
		seen := map[string]bool{}
		for _, row := range state.bodies[chain.name] {
			rule, err := parseLegacyDNAT(row, chain.name, c, ipv6)
			if err != nil {
				return err
			}
			if chain.name == legacyDMZChain {
				if rule.targetPort != 0 {
					return errors.New("legacy Protected DMZ changed destination-port meaning")
				}
			} else if rule.to-rule.from > 4096 {
				return errors.New("legacy explicit forwarding exceeds its admitted range")
			}
			for _, port := range c.ReservedPorts {
				if port >= rule.from && port <= rule.to {
					return errors.New("legacy forwarding overlaps a protected service")
				}
			}
			key := strings.Join(row, "\x00")
			if seen[key] {
				return errors.New("duplicate legacy forwarding rule")
			}
			seen[key] = true
		}
	}
	return nil
}

func legacyNATDesired(state *iptOwnedSnapshot, wan string) map[string][][]string {
	result := map[string][][]string{legacyForwardChain: legacyNATRootBody(wan)}
	for _, chain := range legacyNATChains(wan)[1:] {
		result[chain.name] = append([][]string{}, state.bodies[chain.name]...)
	}
	return result
}

func withLegacyForwarding(c cfg, change func(context.Context, []*legacyForwardingBackend) error) (bool, error) {
	iptMutationMu.Lock()
	defer iptMutationMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	backends, enabled, err := legacyForwardingBackends(ctx, c)
	if err != nil || !enabled {
		return enabled, err
	}
	return true, change(ctx, backends)
}

func ensureLegacyForwarding(c cfg) (bool, error) {
	return withLegacyForwarding(c, func(ctx context.Context, backends []*legacyForwardingBackend) error {
		wants := make([]map[string][][]string, len(backends))
		for index, backend := range backends {
			want := legacyNATDesired(backend.nat, c.WANInterface)
			// Match the nft startup contract: transient peer requests expire,
			// and durable admin/DMZ intent returns only after policy restoration.
			for _, chain := range legacyNATChains(c.WANInterface)[1:] {
				want[chain.name] = [][]string{}
			}
			wants[index] = want
		}
		return replaceLegacyForwarding(ctx, c, backends, "nat", wants, false)
	})
}

func applyLegacyPeerForward(c cfg, ip net.IP, request *common.ForwardRequest) (bool, error) {
	return withLegacyForwarding(c, func(ctx context.Context, backends []*legacyForwardingBackend) error {
		if !legacyTunnelTarget(c, ip) {
			return errors.New("legacy forwarding target is outside the tunnel")
		}
		for _, backend := range backends {
			if (ip.To4() == nil) != backend.ipv6 {
				continue
			}
			want := legacyNATDesired(backend.nat, c.WANInterface)
			rows := [][]string{}
			if request != nil {
				protocols := []string{request.Protocol}
				if request.Protocol == "both" {
					protocols = []string{"tcp", "udp"}
				}
				for _, protocol := range protocols {
					rows = append(rows, legacyDNATArgs(legacyPeerForwardChain, c.WANInterface, legacyDNATRule{protocol: protocol, from: request.From, to: request.To, target: ip, targetPort: request.TargetPort}))
				}
			}
			for _, row := range want[legacyPeerForwardChain] {
				rule, err := parseLegacyDNAT(row, legacyPeerForwardChain, c, backend.ipv6)
				if err != nil {
					return err
				}
				if request == nil && rule.target.Equal(ip) {
					continue
				}
				duplicate := false
				for _, existing := range rows {
					duplicate = duplicate || reflect.DeepEqual(existing, row)
				}
				if !duplicate {
					rows = append(rows, row)
				}
			}
			want[legacyPeerForwardChain] = rows
			return replaceLegacyForwarding(ctx, c, []*legacyForwardingBackend{backend}, "nat", []map[string][][]string{want}, false)
		}
		return errors.New("legacy forwarding address family is unavailable")
	})
}

func uniqueLegacyRows(rows [][]string) [][]string {
	result := [][]string{}
	seen := map[string]bool{}
	for _, row := range rows {
		key := strings.Join(row, "\x00")
		if !seen[key] {
			result, seen[key] = append(result, row), true
		}
	}
	return result
}

func applyLegacyAdminPolicy(c cfg, state adminPersistentState, lan4, lan6 string) (bool, error) {
	return withLegacyForwarding(c, func(ctx context.Context, backends []*legacyForwardingBackend) error {
		wants := make([]map[string][][]string, len(backends))
		for index, backend := range backends {
			var err error
			wants[index], err = legacyAdminPolicyRules(c, state, lan4, lan6, backend.ipv6)
			if err != nil {
				return err
			}
		}
		return replaceLegacyForwarding(ctx, c, backends, "filter", wants, true)
	})
}

func legacyAdminDNATRules(c cfg, state adminPersistentState, ipv6 bool) ([][]string, error) {
	rules := append([]adminForwardRule{}, state.ForwardRules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID > rules[j].ID })
	rows := [][]string{}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		ip := net.ParseIP(rule.TargetIP)
		if !validForwardingRuleID(rule.ID) || !legacyTunnelTarget(c, ip) {
			return nil, errors.New("invalid persistent legacy forwarding owner or target")
		}
		request := common.ForwardRequest{Protocol: rule.Protocol, From: rule.From, To: rule.To, TargetPort: rule.TargetPort}
		if err := validateForward(request, c.ReservedPorts); err != nil {
			return nil, err
		}
		if (ip.To4() == nil) != ipv6 {
			continue
		}
		protocols := []string{rule.Protocol}
		if rule.Protocol == "both" {
			protocols = []string{"udp", "tcp"}
		}
		for _, protocol := range protocols {
			rows = append(rows, legacyDNATArgs(legacyAdminForwardChain, c.WANInterface, legacyDNATRule{protocol: protocol, from: rule.From, to: rule.To, target: ip, targetPort: rule.TargetPort}))
		}
	}
	return uniqueLegacyRows(rows), nil
}

func applyLegacyAdminForwards(c cfg, state adminPersistentState) (bool, error) {
	return withLegacyForwarding(c, func(ctx context.Context, backends []*legacyForwardingBackend) error {
		wants := make([]map[string][][]string, len(backends))
		for index, backend := range backends {
			want := legacyNATDesired(backend.nat, c.WANInterface)
			rows, err := legacyAdminDNATRules(c, state, backend.ipv6)
			if err != nil {
				return err
			}
			want[legacyAdminForwardChain] = rows
			wants[index] = want
		}
		return replaceLegacyForwarding(ctx, c, backends, "nat", wants, false)
	})
}

func (s *adminForwardingExtensionServer) applyLegacyProtectedDMZ(dmz *adminProtectedDMZ) (bool, error) {
	return withLegacyForwarding(s.cfg, func(ctx context.Context, backends []*legacyForwardingBackend) error {
		var target net.IP
		var protocols, ranges []string
		if dmz != nil && dmz.Enabled {
			if err := s.validateTunnelTarget(dmz.TargetIP); err != nil {
				return err
			}
			state, err := s.readAdminState()
			if err != nil {
				return err
			}
			if state.ForwardingMaster {
				reserved, err := withEnrollmentReservedPorts(s.cfg.ReservedPorts)
				if err != nil {
					return err
				}
				target = net.ParseIP(dmz.TargetIP)
				if dmz.Protocol != "tcp" && dmz.Protocol != "udp" && dmz.Protocol != "both" {
					return errors.New("invalid legacy Protected DMZ protocol")
				}
				protocols = []string{dmz.Protocol}
				if dmz.Protocol == "both" {
					protocols = []string{"tcp", "udp"}
				}
				ranges = protectedDMZAllowedRanges(reserved, state.ForwardRules)
			}
		}
		wants := make([]map[string][][]string, len(backends))
		for index, backend := range backends {
			want := legacyNATDesired(backend.nat, s.cfg.WANInterface)
			rows := [][]string{}
			if target != nil && (target.To4() == nil) == backend.ipv6 {
				for _, protocol := range protocols {
					for _, interval := range ranges {
						bounds := strings.Split(interval, "-")
						first, _ := strconv.Atoi(bounds[0])
						last := first
						if len(bounds) == 2 {
							last, _ = strconv.Atoi(bounds[1])
						}
						rows = append(rows, legacyDNATArgs(legacyDMZChain, s.cfg.WANInterface, legacyDNATRule{protocol: protocol, from: first, to: last, target: target}))
					}
				}
			}
			want[legacyDMZChain], wants[index] = rows, want
		}
		return replaceLegacyForwarding(ctx, s.cfg, backends, "nat", wants, false)
	})
}

func legacyForwardingSnapshot(backend *legacyForwardingBackend, table string) *iptOwnedSnapshot {
	if table == "filter" {
		return backend.filter
	}
	return backend.nat
}

func replaceLegacyForwarding(ctx context.Context, c cfg, backends []*legacyForwardingBackend, table string, wants []map[string][][]string, first bool) error {
	chains := legacyNATChains(c.WANInterface)
	if table == "filter" {
		chains = legacyPolicyChains()
	}
	if len(wants) != len(backends) {
		return errors.New("legacy forwarding transaction is incomplete")
	}
	for index, backend := range backends {
		batch, err := iptOwnedReplacement(table, chains, legacyForwardingSnapshot(backend, table), wants[index], first)
		if err != nil {
			return err
		}
		if _, err := enrollmentFirewallCommand(ctx, backend.command+"-restore", batch, "-w", "2", "--test", "--noflush"); err != nil {
			return fmt.Errorf("legacy forwarding preflight: %w", err)
		}
	}
	for index, backend := range backends {
		if actionErr := replaceIPTOwned(ctx, backend.command, table, chains, legacyForwardingSnapshot(backend, table), wants[index], first); actionErr != nil {
			var rollbackErrors []string
			for previous := index; previous >= 0; previous-- {
				rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := restoreLegacyForwarding(rollbackCtx, backends[previous].command, table, chains, legacyForwardingSnapshot(backends[previous], table), wants[previous])
				cancel()
				if err != nil {
					rollbackErrors = append(rollbackErrors, err.Error())
				}
			}
			if len(rollbackErrors) != 0 {
				return fmt.Errorf("%w; legacy forwarding rollback incomplete: %s", actionErr, strings.Join(rollbackErrors, "; "))
			}
			return actionErr
		}
	}
	return nil
}

func restoreLegacyForwarding(ctx context.Context, command, table string, chains []iptOwnedChain, before *iptOwnedSnapshot, written map[string][][]string) error {
	rows, err := iptTableListing(ctx, command, table)
	if err != nil {
		return err
	}
	current, err := inspectIPTOwned(rows, chains)
	if err != nil || !bytes.Equal(current.legacy, before.legacy) {
		return errors.New("cannot restore changed legacy forwarding ownership")
	}
	unchanged := true
	for _, chain := range chains {
		unchanged = unchanged && current.owned[chain.name] == before.owned[chain.name] && reflect.DeepEqual(current.bodies[chain.name], before.bodies[chain.name]) && current.first[chain.name] == before.first[chain.name]
	}
	if unchanged {
		return nil
	}
	for _, chain := range chains {
		if !current.owned[chain.name] || !reflect.DeepEqual(current.bodies[chain.name], written[chain.name]) {
			return errors.New("refusing rollback over a foreign legacy forwarding change")
		}
	}
	internal := map[string]bool{}
	for _, chain := range chains {
		internal[chain.name] = true
	}
	var batch strings.Builder
	fmt.Fprintf(&batch, "*%s\n", table)
	for _, chain := range chains {
		if !internal[chain.parent] {
			iptWriteRow(&batch, append([]string{"-D", chain.parent}, chain.hook[2:]...))
		}
		fmt.Fprintf(&batch, "-F %s\n-F %s\n", chain.name, chain.marker)
	}
	for _, chain := range chains {
		if before.owned[chain.name] {
			iptWriteRow(&batch, []string{"-A", chain.marker, "-j", "RETURN"})
			for _, row := range before.bodies[chain.name] {
				iptWriteRow(&batch, row)
			}
			iptWriteRow(&batch, iptMarkerTail(chain))
		} else {
			fmt.Fprintf(&batch, "-X %s\n-X %s\n", chain.name, chain.marker)
		}
	}
	for _, chain := range chains {
		if !before.owned[chain.name] || internal[chain.parent] {
			continue
		}
		position := 0
		for _, row := range before.rows {
			if row[0] == "-A" && row[1] == chain.parent {
				position++
				if reflect.DeepEqual(row, chain.hook) {
					iptWriteRow(&batch, append([]string{"-I", chain.parent, strconv.Itoa(position)}, chain.hook[2:]...))
					break
				}
			}
		}
	}
	batch.WriteString("COMMIT\n")
	if _, err := enrollmentFirewallCommand(ctx, command+"-restore", batch.String(), "-w", "2", "--noflush"); err != nil {
		return err
	}
	rows, err = iptTableListing(ctx, command, table)
	if err != nil {
		return err
	}
	after, err := inspectIPTOwned(rows, chains)
	if err != nil || !bytes.Equal(after.legacy, before.legacy) {
		return errors.New("legacy forwarding rollback changed unrelated rules")
	}
	for _, chain := range chains {
		if after.owned[chain.name] != before.owned[chain.name] || !reflect.DeepEqual(after.bodies[chain.name], before.bodies[chain.name]) || after.first[chain.name] != before.first[chain.name] {
			return errors.New("legacy forwarding rollback readback differs")
		}
	}
	return nil
}

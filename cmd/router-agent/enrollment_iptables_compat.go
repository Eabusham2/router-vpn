package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
)

func enrollmentCompatIngressChain(wan string) iptOwnedChain {
	return iptOwnedChain{name: enrollmentIngressIPTChain, marker: enrollmentIPTMarker, parent: "ROUTER_VPN_GUARD", hook: []string{"-A", "ROUTER_VPN_GUARD", "-i", wan, "-j", enrollmentIngressIPTChain}}
}

func enrollmentCompatIPTPort(port enrollmentIngressPort) []string {
	return []string{"-A", enrollmentIngressIPTChain, "-p", port.network, "-m", port.network, "--dport", strconv.Itoa(port.port), "-j", "ACCEPT"}
}

func readEnrollmentCompatIPTIngress(all [][]string, command, wan string) (*enrollmentIPTIngress, error) {
	chain := enrollmentCompatIngressChain(wan)
	owned, err := inspectIPTOwned(all, []iptOwnedChain{chain})
	if err != nil || !owned.owned[chain.name] {
		return nil, errors.New("structural enrollment ingress ownership is unconfirmed")
	}
	var guard, input [][]string
	for _, row := range all {
		if row[1] == "ROUTER_VPN_GUARD" {
			guard = append(guard, row)
		}
		if row[1] == "INPUT" {
			input = append(input, row)
		}
	}
	wantInput := []string{"-A", "INPUT", "-i", wan, "-j", "ROUTER_VPN_GUARD"}
	if len(guard) < 3 || !reflect.DeepEqual(guard[0], []string{"-N", "ROUTER_VPN_GUARD"}) || !reflect.DeepEqual(guard[len(guard)-2], chain.hook) || !reflect.DeepEqual(guard[len(guard)-1], []string{"-A", "ROUTER_VPN_GUARD", "-j", "DROP"}) {
		return nil, errors.New("structural original WAN guard changed")
	}
	if len(input) < 2 || len(input[0]) != 3 || input[0][0] != "-P" {
		return nil, errors.New("structural original INPUT policy is absent")
	}
	seen, before := 0, true
	for _, row := range input[1:] {
		if reflect.DeepEqual(row, wantInput) {
			seen++
			before = false
			continue
		}
		if before {
			if !reflect.DeepEqual(row, enrollmentCompatIPTGuardHook("INPUT")) {
				if err := verifyCompatIPTInputHook(all, wan, row); err != nil {
					return nil, errors.New("unowned INPUT rule precedes the original WAN guard")
				}
				continue
			}
			denial, err := inspectIPTOwned(all, enrollmentCompatIPTGuardChains("filter"))
			if err != nil || !denial.owned["RV_ENROLL_DENY_IN"] || validateEnrollmentCompatDenials(denial, command, wan) != nil {
				return nil, errors.New("structural denial INPUT hook is unowned")
			}
		}
	}
	if seen != 1 {
		return nil, errors.New("structural original WAN hook is incomplete")
	}
	for _, row := range all {
		for index := 0; index+1 < len(row); index++ {
			if (row[index] == "-j" || row[index] == "-g") && row[index+1] == "ROUTER_VPN_GUARD" && !reflect.DeepEqual(row, wantInput) {
				return nil, errors.New("foreign structural WAN guard reference")
			}
		}
	}
	ports := []enrollmentIngressPort{}
	for _, row := range owned.bodies[chain.name] {
		if len(row) != 10 {
			return nil, errors.New("invalid structural enrollment listener")
		}
		port, err := strconv.Atoi(row[7])
		candidate := enrollmentIngressPort{row[3], port}
		if err != nil || port < 1024 || port > 65535 || candidate.network != "tcp" && candidate.network != "udp" || !reflect.DeepEqual(row, enrollmentCompatIPTPort(candidate)) {
			return nil, errors.New("structural enrollment listener changed meaning")
		}
		ports = append(ports, candidate)
	}
	if !ingressPortsOrdered(ports) {
		return nil, errors.New("structural enrollment listeners changed order")
	}
	return &enrollmentIPTIngress{command: command, legacy: owned.legacy, guard: guard, owned: true, hook: true, ports: ports, compat: true}, nil
}

type enrollmentCompatIPTUpdate struct {
	command, table string
	chains         []iptOwnedChain
	before         *iptOwnedSnapshot
	desired        map[string][][]string
	first          bool
}

func applyEnrollmentCompatIPTUpdates(ctx context.Context, updates []enrollmentCompatIPTUpdate) error {
	for _, update := range updates {
		batch, err := iptOwnedReplacement(update.table, update.chains, update.before, update.desired, update.first)
		if err != nil {
			return err
		}
		if _, err := enrollmentFirewallCommand(ctx, update.command+"-restore", batch, "-w", "2", "--test", "--noflush"); err != nil {
			return fmt.Errorf("structural enrollment firewall preflight: %w", err)
		}
	}
	for index, update := range updates {
		if actionErr := replaceIPTOwned(ctx, update.command, update.table, update.chains, update.before, update.desired, update.first); actionErr != nil {
			result := actionErr
			for previous := index; previous >= 0; previous-- {
				old := updates[previous]
				rollback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				err := restoreLegacyForwarding(rollback, old.command, old.table, old.chains, old.before, old.desired)
				cancel()
				if err != nil {
					result = errors.Join(result, fmt.Errorf("structural enrollment rollback incomplete: %w", err))
				}
			}
			return result
		}
	}
	return nil
}

func applyEnrollmentCompatIPTIngress(ctx context.Context, states []*enrollmentIPTIngress, ports []enrollmentIngressPort, wan string) error {
	chain := enrollmentCompatIngressChain(wan)
	var updates []enrollmentCompatIPTUpdate
	for _, state := range states {
		if !state.compat {
			continue
		}
		rows, err := iptTableListing(ctx, state.command, "filter")
		if err != nil {
			return err
		}
		before, err := inspectIPTOwned(rows, []iptOwnedChain{chain})
		if err != nil || !bytes.Equal(before.legacy, state.legacy) {
			return errors.New("structural enrollment source changed before update")
		}
		want := map[string][][]string{chain.name: {}}
		for _, port := range ports {
			want[chain.name] = append(want[chain.name], enrollmentCompatIPTPort(port))
		}
		updates = append(updates, enrollmentCompatIPTUpdate{command: state.command, table: "filter", chains: []iptOwnedChain{chain}, before: before, desired: want})
	}
	if err := applyEnrollmentCompatIPTUpdates(ctx, updates); err != nil {
		return err
	}
	for _, state := range states {
		if !state.compat {
			continue
		}
		after, err := readEnrollmentIPTIngress(ctx, state.command, wan)
		if err != nil || after == nil || !after.compat || !reflect.DeepEqual(after.ports, ports) || !bytes.Equal(after.legacy, state.legacy) {
			return errors.New("structural enrollment update changed its original guard or exact listeners")
		}
	}
	return nil
}

func enrollmentCompatIPTGuardChains(table string) []iptOwnedChain {
	var chains []iptOwnedChain
	markers := map[string]string{"PREROUTING": "RV_ED_PRE_OWN_V1", "INPUT": "RV_ED_IN_OWN_V1", "FORWARD": "RV_ED_FWD_OWN_V1"}
	for _, chain := range enrollmentIPTGuardChains {
		if chain.table == table {
			chains = append(chains, iptOwnedChain{name: chain.name, marker: markers[chain.parent], parent: chain.parent, hook: enrollmentCompatIPTGuardHook(chain.parent)})
		}
	}
	return chains
}

func enrollmentCompatIPTGuardHook(parent string) []string {
	for _, chain := range enrollmentIPTGuardChains {
		if chain.parent == parent {
			return []string{"-A", parent, "-j", chain.name}
		}
	}
	return nil
}

func withoutIPTComment(row []string) []string {
	for index := 0; index+3 < len(row); index++ {
		if row[index] == "-m" && row[index+1] == "comment" && row[index+2] == "--comment" {
			return append(append([]string(nil), row[:index]...), row[index+4:]...)
		}
	}
	return append([]string(nil), row...)
}

func enrollmentCompatIPTGuardRule(row []string, chain, wan string, ipv6 bool) (enrollmentGuardRule, error) {
	var rule enrollmentGuardRule
	for _, candidate := range enrollmentIPTGuardChains {
		if candidate.name == chain {
			rule.Chain = strings.ToLower(candidate.parent)
		}
	}
	if len(row) == 8 && row[2] == "-s" {
		ip, network, err := net.ParseCIDR(row[3])
		if err != nil || (ip.To4() == nil) != ipv6 || !network.IP.Equal(ip) {
			return rule, errors.New("invalid structural tunnel denial address")
		}
		rule.Address, rule.Tunnel = ip.String(), row[5]
	} else if len(row) == 12 {
		rule.Protocol = row[5]
		port, err := strconv.Atoi(row[9])
		if err != nil {
			return rule, err
		}
		rule.Port, rule.Original = port, rule.Chain == "forward"
	} else {
		return rule, errors.New("invalid structural enrollment denial")
	}
	want, err := enrollmentIPTGuardRuleArgs(chain, wan, rule)
	if err != nil || !reflect.DeepEqual(row, withoutIPTComment(want)) {
		return rule, errors.New("structural enrollment denial changed meaning")
	}
	return rule, nil
}

func readEnrollmentCompatIPTGuard(ctx context.Context, command, wan string) (*enrollmentIPTGuardState, error) {
	state := &enrollmentIPTGuardState{command: command, compat: true, legacy: map[string][]byte{}, owned: map[string]bool{}, first: map[string]bool{}, rules: map[string][][]string{}}
	for _, table := range []string{"raw", "filter"} {
		rows, err := iptTableListing(ctx, command, table)
		if err != nil {
			return nil, err
		}
		chains := enrollmentCompatIPTGuardChains(table)
		owned, err := inspectIPTOwned(rows, chains)
		if err != nil {
			return nil, err
		}
		if err := validateEnrollmentCompatDenials(owned, command, wan); err != nil {
			return nil, err
		}
		for _, chain := range chains {
			state.owned[chain.name] = owned.owned[chain.name]
			state.first[chain.name] = enrollmentIPTHookPrecedesAccepts(rows, chain.parent, chain.hook, wan)
			state.rules[chain.name] = owned.bodies[chain.name]
		}
		state.legacy[table] = owned.legacy
	}
	return state, nil
}

func enrollmentIPTHookPrecedesAccepts(rows [][]string, parent string, hook []string, wan string) bool {
	for _, row := range rows {
		if len(row) < 2 || row[0] != "-A" || row[1] != parent {
			continue
		}
		if reflect.DeepEqual(row, hook) {
			return true
		}
		if verifyCompatIPTInputHook(rows, wan, row) != nil {
			return false
		}
	}
	return false
}

func validateEnrollmentCompatDenials(state *iptOwnedSnapshot, command, wan string) error {
	for chain, rows := range state.bodies {
		var previous *enrollmentGuardRule
		for _, row := range rows {
			rule, err := enrollmentCompatIPTGuardRule(row, chain, wan, strings.HasPrefix(command, "ip6"))
			if err != nil || previous != nil && !enrollmentIPTGuardLess(*previous, rule) {
				return errors.New("structural denial rule ordering or meaning changed")
			}
			copyRule := rule
			previous = &copyRule
		}
	}
	return nil
}

func applyEnrollmentCompatIPTGuard(ctx context.Context, states []*enrollmentIPTGuardState, wan string, rules []enrollmentGuardRule) error {
	var updates []enrollmentCompatIPTUpdate
	for _, state := range states {
		if !state.compat {
			continue
		}
		desired, err := enrollmentIPTGuardDesired(state.command, wan, rules)
		if err != nil {
			return err
		}
		for name, rows := range desired {
			for index, row := range rows {
				desired[name][index] = withoutIPTComment(row)
			}
		}
		for _, table := range []string{"raw", "filter"} {
			rows, err := iptTableListing(ctx, state.command, table)
			if err != nil {
				return err
			}
			chains := enrollmentCompatIPTGuardChains(table)
			before, err := inspectIPTOwned(rows, chains)
			if err != nil || !bytes.Equal(before.legacy, state.legacy[table]) {
				return errors.New("structural denial ownership changed before update")
			}
			for _, chain := range chains {
				if !reflect.DeepEqual(before.bodies[chain.name], state.rules[chain.name]) {
					return errors.New("structural denial rules changed before update")
				}
			}
			updates = append(updates, enrollmentCompatIPTUpdate{command: state.command, table: table, chains: chains, before: before, desired: desired, first: true})
		}
	}
	if err := applyEnrollmentCompatIPTUpdates(ctx, updates); err != nil {
		return err
	}
	for _, state := range states {
		if state.compat {
			after, err := readEnrollmentCompatIPTGuard(ctx, state.command, wan)
			if err != nil {
				return err
			}
			if err := verifyEnrollmentIPTGuardState(after, wan, rules); err != nil {
				return err
			}
		}
	}
	return nil
}

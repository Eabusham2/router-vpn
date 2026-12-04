package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const enrollmentIPTGuardOwner = "router-vpn enrollment denial owner v1"

type enrollmentIPTGuardChain struct {
	table, parent, name string
}

var enrollmentIPTGuardChains = []enrollmentIPTGuardChain{
	{"raw", "PREROUTING", "RV_ENROLL_DENY_PRE"},
	{"filter", "INPUT", "RV_ENROLL_DENY_IN"},
	{"filter", "FORWARD", "RV_ENROLL_DENY_FWD"},
}

func enrollmentIPTGuardHook(parent string) []string {
	for _, chain := range enrollmentIPTGuardChains {
		if chain.parent == parent {
			return []string{"-A", parent, "-m", "comment", "--comment", enrollmentIPTGuardOwner + " " + parent, "-j", chain.name}
		}
	}
	return nil
}

func enrollmentIPTGuardReturn(chain string) []string {
	return []string{"-A", chain, "-m", "comment", "--comment", enrollmentIPTGuardOwner, "-j", "RETURN"}
}

func enrollmentIPTGuardComment(rule enrollmentGuardRule) string {
	if rule.Address != "" {
		return fmt.Sprintf("router-vpn enrollment deny %s %s %s v1", rule.Chain, rule.Tunnel, rule.Address)
	}
	return fmt.Sprintf("router-vpn enrollment deny %s %s %d v1", rule.Chain, rule.Protocol, rule.Port)
}

func enrollmentIPTGuardRuleArgs(chain, wan string, rule enrollmentGuardRule) ([]string, error) {
	args := []string{"-A", chain}
	if rule.Address != "" {
		ip := net.ParseIP(rule.Address)
		if ip == nil || ip.String() != rule.Address || rule.Chain != "input" && rule.Chain != "forward" || rule.Tunnel != "wg0" && rule.Tunnel != "awg0" || rule.Protocol != "" || rule.Port != 0 || rule.Original {
			return nil, errors.New("invalid enrollment tunnel denial")
		}
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		args = append(args, "-s", fmt.Sprintf("%s/%d", ip, bits), "-i", rule.Tunnel)
	} else {
		if rule.Protocol != "tcp" && rule.Protocol != "udp" || rule.Port < 1 || rule.Port > 65535 || rule.Tunnel != "" || rule.Chain != "prerouting" && rule.Chain != "forward" && rule.Chain != "input" || rule.Original != (rule.Chain == "forward") {
			return nil, errors.New("invalid enrollment listener denial")
		}
		args = append(args, "-i", wan, "-p", rule.Protocol)
		if rule.Original {
			args = append(args, "-m", "conntrack", "--ctorigdstport", strconv.Itoa(rule.Port))
		} else {
			args = append(args, "-m", rule.Protocol, "--dport", strconv.Itoa(rule.Port))
		}
	}
	return append(args, "-m", "comment", "--comment", enrollmentIPTGuardComment(rule), "-j", "DROP"), nil
}

func enrollmentIPTGuardRule(args []string, chain, wan string, ipv6 bool) (enrollmentGuardRule, error) {
	var rule enrollmentGuardRule
	comment := ""
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--comment" {
			if comment != "" {
				return rule, errors.New("duplicate enrollment denial comment")
			}
			comment = args[i+1]
		}
	}
	fields := strings.Fields(comment)
	if len(fields) != 7 || strings.Join(fields[:3], " ") != "router-vpn enrollment deny" || fields[6] != "v1" {
		return rule, errors.New("unowned enrollment denial rule")
	}
	rule.Chain = fields[3]
	if fields[4] == "tcp" || fields[4] == "udp" {
		rule.Protocol = fields[4]
		port, err := strconv.Atoi(fields[5])
		if err != nil {
			return rule, err
		}
		rule.Port, rule.Original = port, rule.Chain == "forward"
	} else {
		rule.Tunnel, rule.Address = fields[4], fields[5]
		ip := net.ParseIP(rule.Address)
		if ip == nil || (ip.To4() == nil) != ipv6 {
			return rule, errors.New("enrollment denial address family changed")
		}
	}
	want, err := enrollmentIPTGuardRuleArgs(chain, wan, rule)
	if err != nil || !reflect.DeepEqual(args, want) || comment != enrollmentIPTGuardComment(rule) {
		return rule, errors.New("enrollment denial meaning changed")
	}
	return rule, nil
}

func enrollmentIPTGuardLess(a, b enrollmentGuardRule) bool {
	if a.Chain != b.Chain {
		return a.Chain < b.Chain
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	if a.Tunnel != b.Tunnel {
		return a.Tunnel < b.Tunnel
	}
	if a.Address != b.Address {
		return a.Address < b.Address
	}
	return a.Port < b.Port
}

type enrollmentIPTGuardState struct {
	command string
	compat  bool
	legacy  map[string][]byte
	owned   map[string]bool
	first   map[string]bool
	rules   map[string][][]string
}

// Read only the selected original ingress backend. Every foreign table rule
// survives verbatim; an owned jump can be moved back ahead of a reapplied
// legacy WAN hook, but a foreign reference or altered child is never adopted.
func readEnrollmentIPTGuard(ctx context.Context, command, wan string) (*enrollmentIPTGuardState, error) {
	ingress, err := readEnrollmentIPTIngress(ctx, command, wan)
	if err != nil {
		return nil, err
	}
	if ingress != nil && ingress.compat {
		return readEnrollmentCompatIPTGuard(ctx, command, wan)
	}
	state := &enrollmentIPTGuardState{command: command, legacy: map[string][]byte{}, owned: map[string]bool{}, first: map[string]bool{}, rules: map[string][][]string{}}
	ipv6 := strings.HasPrefix(command, "ip6")
	for _, table := range []string{"raw", "filter"} {
		body, err := enrollmentFirewallCommand(ctx, command, "", "-w", "2", "-t", table, "-S")
		if err != nil {
			return nil, err
		}
		var rows [][]string
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			args, err := ingressIPTArgs(line)
			if err != nil || len(args) < 2 {
				return nil, errors.New("invalid native enrollment denial listing")
			}
			rows = append(rows, args)
		}
		var legacy [][]string
		for _, chain := range enrollmentIPTGuardChains {
			if chain.table != table {
				continue
			}
			defined, hooks, parentRules := false, 0, 0
			var child [][]string
			for _, row := range rows {
				if row[1] == chain.name {
					if reflect.DeepEqual(row, []string{"-N", chain.name}) && !defined {
						defined = true
					} else if row[0] == "-A" {
						child = append(child, row)
					} else {
						return nil, errors.New("enrollment denial child ownership changed")
					}
				}
				if row[0] == "-A" && row[1] == chain.parent {
					parentRules++
				}
				for i := 0; i+1 < len(row); i++ {
					if (row[i] == "-j" || row[i] == "-g") && row[i+1] == chain.name {
						if !reflect.DeepEqual(row, enrollmentIPTGuardHook(chain.parent)) {
							return nil, errors.New("foreign enrollment denial jump")
						}
						hooks++
						state.first[chain.name] = parentRules == 1
					}
				}
			}
			if !defined && len(child) == 0 && hooks == 0 {
				continue
			}
			if !defined || hooks != 1 || len(child) == 0 || !reflect.DeepEqual(child[len(child)-1], enrollmentIPTGuardReturn(chain.name)) {
				return nil, errors.New("enrollment denial owner is incomplete")
			}
			var previous *enrollmentGuardRule
			for _, row := range child[:len(child)-1] {
				rule, err := enrollmentIPTGuardRule(row, chain.name, wan, ipv6)
				if err != nil || strings.ToUpper(rule.Chain) != chain.parent || previous != nil && !enrollmentIPTGuardLess(*previous, rule) {
					return nil, errors.New("enrollment denial rules changed meaning or order")
				}
				copyRule := rule
				previous = &copyRule
			}
			state.owned[chain.name], state.rules[chain.name] = true, child[:len(child)-1]
			state.first[chain.name] = enrollmentIPTHookPrecedesAccepts(rows, chain.parent, enrollmentIPTGuardHook(chain.parent), wan)
		}
		for _, row := range rows {
			owned := false
			for _, chain := range enrollmentIPTGuardChains {
				owned = owned || chain.table == table && (row[1] == chain.name || reflect.DeepEqual(row, enrollmentIPTGuardHook(chain.parent)))
			}
			if !owned {
				legacy = append(legacy, row)
			}
		}
		state.legacy[table], _ = json.Marshal(legacy)
	}
	return state, nil
}

func enrollmentIPTGuardDesired(command, wan string, rules []enrollmentGuardRule) (map[string][][]string, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`).MatchString(wan) {
		return nil, errors.New("invalid enrollment denial WAN interface")
	}
	result := map[string][][]string{}
	ipv6 := strings.HasPrefix(command, "ip6")
	unique := map[enrollmentGuardRule]bool{}
	ordered := []enrollmentGuardRule{}
	for _, rule := range rules {
		if rule.Chain != "input" && rule.Chain != "forward" && rule.Chain != "prerouting" {
			return nil, errors.New("invalid enrollment denial chain")
		}
		if !unique[rule] {
			unique[rule] = true
			ordered = append(ordered, rule)
		}
	}
	sort.Slice(ordered, func(i, j int) bool { return enrollmentIPTGuardLess(ordered[i], ordered[j]) })
	for _, chain := range enrollmentIPTGuardChains {
		result[chain.name] = [][]string{}
		for _, rule := range ordered {
			if strings.ToUpper(rule.Chain) != chain.parent {
				continue
			}
			if rule.Address != "" {
				ip := net.ParseIP(rule.Address)
				if ip == nil {
					return nil, errors.New("invalid enrollment denial address")
				}
				if (ip.To4() == nil) != ipv6 {
					continue
				}
			}
			row, err := enrollmentIPTGuardRuleArgs(chain.name, wan, rule)
			if err != nil {
				return nil, err
			}
			result[chain.name] = append(result[chain.name], row)
		}
	}
	return result, nil
}

func verifyEnrollmentIPTGuardState(state *enrollmentIPTGuardState, wan string, rules []enrollmentGuardRule) error {
	want, err := enrollmentIPTGuardDesired(state.command, wan, rules)
	if err != nil {
		return err
	}
	if state.compat {
		for name, rows := range want {
			for index, row := range rows {
				want[name][index] = withoutIPTComment(row)
			}
		}
	}
	for _, chain := range enrollmentIPTGuardChains {
		if !state.owned[chain.name] || !state.first[chain.name] || !reflect.DeepEqual(state.rules[chain.name], want[chain.name]) {
			return errors.New("native enrollment denial hooks or exact rules are unconfirmed")
		}
	}
	return nil
}

func verifyEnrollmentIPTGuard(ctx context.Context, wan string, rules []enrollmentGuardRule) error {
	backends, err := selectEnrollmentIPTIngress(ctx, wan)
	if err != nil {
		return err
	}
	for _, backend := range backends {
		state, err := readEnrollmentIPTGuard(ctx, backend.command, wan)
		if err != nil {
			return err
		}
		if err := verifyEnrollmentIPTGuardState(state, wan, rules); err != nil {
			return err
		}
	}
	return nil
}

func applyEnrollmentIPTGuard(ctx context.Context, wan string, rules []enrollmentGuardRule) error {
	iptMutationMu.Lock()
	defer iptMutationMu.Unlock()
	backends, err := selectEnrollmentIPTIngress(ctx, wan)
	if err != nil {
		return err
	}
	states := []*enrollmentIPTGuardState{}
	for _, backend := range backends {
		state, err := readEnrollmentIPTGuard(ctx, backend.command, wan)
		if err != nil {
			return err
		}
		states = append(states, state)
	}
	if err := applyEnrollmentCompatIPTGuard(ctx, states, wan, rules); err != nil {
		return err
	}
	for _, state := range states {
		if state.compat {
			continue
		}
		want, err := enrollmentIPTGuardDesired(state.command, wan, rules)
		if err != nil {
			return err
		}
		var batch strings.Builder
		line := func(args []string) {
			for index, arg := range args {
				if index != 0 {
					batch.WriteByte(' ')
				}
				if strings.ContainsAny(arg, " \t\"\\") {
					batch.WriteString(strconv.Quote(arg))
				} else {
					batch.WriteString(arg)
				}
			}
			batch.WriteByte('\n')
		}
		for _, table := range []string{"raw", "filter"} {
			fmt.Fprintf(&batch, "*%s\n", table)
			for _, chain := range enrollmentIPTGuardChains {
				if chain.table != table {
					continue
				}
				fmt.Fprintf(&batch, ":%s - [0:0]\n-F %s\n", chain.name, chain.name)
				for _, row := range want[chain.name] {
					line(row)
				}
				line(enrollmentIPTGuardReturn(chain.name))
				if !state.owned[chain.name] || !state.first[chain.name] {
					hook := enrollmentIPTGuardHook(chain.parent)
					if state.owned[chain.name] {
						line(append([]string{"-D", chain.parent}, hook[2:]...))
					}
					line(append([]string{"-I", chain.parent, "1"}, hook[2:]...))
				}
			}
			batch.WriteString("COMMIT\n")
		}
		if _, err := enrollmentFirewallCommand(ctx, state.command+"-restore", batch.String(), "-w", "2", "--noflush"); err != nil {
			return err
		}
		after, err := readEnrollmentIPTGuard(ctx, state.command, wan)
		if err != nil {
			return err
		}
		if err := verifyEnrollmentIPTGuardState(after, wan, rules); err != nil {
			return err
		}
		for _, table := range []string{"raw", "filter"} {
			if !bytes.Equal(state.legacy[table], after.legacy[table]) {
				return errors.New("enrollment denial update changed an unrelated native rule")
			}
		}
	}
	return verifyEnrollmentIPTGuard(ctx, wan, rules)
}

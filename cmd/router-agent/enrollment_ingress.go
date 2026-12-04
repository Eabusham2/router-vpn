package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"router-vpn/internal/enrollment"
)

const (
	enrollmentLegacyTable     = "router_vpn_guard"
	enrollmentIngressChain    = "router_vpn_enrollment_ingress"
	enrollmentIngressIPTChain = "RV_ENROLL_INGRESS"
	enrollmentIngressOwner    = "router-vpn enrollment ingress owner v1"
	enrollmentIngressJump     = "router-vpn enrollment ingress jump v1"
)

type enrollmentIngressPort struct {
	network string
	port    int
}

func (p enrollmentIngressPort) comment() string {
	return fmt.Sprintf("router-vpn enrollment ingress %s %d v1", p.network, p.port)
}

func enrollmentPublicIngress(access enrollment.Access, paused bool, pending string) ([]enrollmentIngressPort, error) {
	controls := map[int]bool{}
	for _, port := range access.ControlPorts {
		controls[port.Port] = true
	}
	unique := map[enrollmentIngressPort]bool{}
	for _, device := range access.Devices {
		if paused || !device.Enabled || !device.Published || device.Revoked || device.ID == pending {
			continue
		}
		for _, port := range device.Ports {
			ip := net.ParseIP(port.Bind)
			if ip == nil || port.Port < 1024 || port.Port > 65535 || port.Network != "tcp" && port.Network != "udp" {
				return nil, errors.New("invalid enrolled public listener")
			}
			if !ip.IsUnspecified() {
				continue
			}
			if controls[port.Port] {
				return nil, errors.New("enrollment public listener overlaps a private controller")
			}
			unique[enrollmentIngressPort{port.Network, port.Port}] = true
		}
	}
	ports := make([]enrollmentIngressPort, 0, len(unique))
	for port := range unique {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].network != ports[j].network {
			return ports[i].network < ports[j].network
		}
		return ports[i].port < ports[j].port
	})
	return ports, nil
}

func ingressPortComment(comment string) (enrollmentIngressPort, error) {
	fields := strings.Fields(comment)
	if len(fields) != 6 || strings.Join(fields[:3], " ") != "router-vpn enrollment ingress" || fields[5] != "v1" || fields[3] != "tcp" && fields[3] != "udp" {
		return enrollmentIngressPort{}, errors.New("unowned enrollment ingress rule")
	}
	port, err := strconv.Atoi(fields[4])
	if err != nil || port < 1024 || port > 65535 {
		return enrollmentIngressPort{}, errors.New("invalid owned enrollment ingress port")
	}
	p := enrollmentIngressPort{fields[3], port}
	if p.comment() != comment {
		return p, errors.New("noncanonical enrollment ingress owner")
	}
	return p, nil
}

func enrollmentFirewallCommand(ctx context.Context, command string, input string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, command, args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	body, err := cmd.Output()
	if err != nil || len(body) > 4<<20 {
		return nil, errors.New("native enrollment ingress operation failed")
	}
	return body, nil
}

type enrollmentNFTIngress struct {
	legacy     []byte
	inputChain map[string]any
	ownedChain map[string]any
	ports      []enrollmentIngressPort
	hook       bool
	drop       uint64
}

func ingressNFTExpr(expr any) []any          { result, _ := expr.([]any); return result }
func ingressNFTMap(value any) map[string]any { result, _ := value.(map[string]any); return result }
func ingressNFTHandle(value any) uint64 {
	n, ok := value.(float64)
	if !ok || n <= 0 || n > 1<<53 || n != float64(uint64(n)) {
		return 0
	}
	return uint64(n)
}
func ingressNFTEqual(a, b any) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return bytes.Equal(aa, bb)
}

func ingressNFTInterface(wan string) any {
	return map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"meta": map[string]any{"key": "iifname"}}, "right": wan}}
}
func ingressNFTVerdict(name string) any { return map[string]any{name: nil} }

func ingressNFTPortMatches(expr []any, port enrollmentIngressPort) bool {
	payload, protocol, accept := false, false, false
	for _, raw := range expr {
		e := ingressNFTMap(raw)
		if len(e) != 1 {
			return false
		}
		if value, ok := e["accept"]; ok {
			if value != nil || accept {
				return false
			}
			accept = true
			continue
		}
		m := ingressNFTMap(e["match"])
		if len(m) != 3 || m["op"] != "==" {
			return false
		}
		left := ingressNFTMap(m["left"])
		if len(left) != 1 {
			return false
		}
		if meta := ingressNFTMap(left["meta"]); meta != nil {
			if len(meta) != 1 || meta["key"] != "l4proto" || protocol || m["right"] != port.network && m["right"] != float64(map[string]int{"tcp": 6, "udp": 17}[port.network]) {
				return false
			}
			protocol = true
		} else {
			p := ingressNFTMap(left["payload"])
			if len(p) != 2 || p["protocol"] != port.network || p["field"] != "dport" || m["right"] != float64(port.port) || payload {
				return false
			}
			payload = true
		}
	}
	return payload && accept // nft can omit the implicit protocol dependency in JSON.
}

func stripIngressCounters(value any) {
	switch v := value.(type) {
	case map[string]any:
		if counter := ingressNFTMap(v["counter"]); counter != nil {
			delete(counter, "packets")
			delete(counter, "bytes")
		}
		for _, child := range v {
			stripIngressCounters(child)
		}
	case []any:
		for _, child := range v {
			stripIngressCounters(child)
		}
	}
}

func foreignIngressNFTReference(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if (key == "jump" || key == "goto") && ingressNFTMap(child)["target"] == enrollmentIngressChain {
				return true
			}
			if foreignIngressNFTReference(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if foreignIngressNFTReference(child) {
				return true
			}
		}
	}
	return false
}

func readEnrollmentNFTIngress(ctx context.Context, wan string) (*enrollmentNFTIngress, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return nil, nil
	}
	command := exec.CommandContext(ctx, "nft", "-j", "-a", "-nn", "list", "table", "inet", enrollmentLegacyTable)
	command.Env = append(os.Environ(), "LC_ALL=C")
	body, err := command.Output()
	if err != nil {
		var native *exec.ExitError
		if errors.As(err, &native) && strings.Contains(string(native.Stderr), "No such file or directory") {
			return nil, nil
		}
		if errors.As(err, &native) && (strings.Contains(string(native.Stderr), "Protocol not supported") || strings.Contains(string(native.Stderr), "Operation not supported")) {
			// Some vendor kernels include legacy iptables but no nf_tables.
			// The fallback still has to prove the original native ingress graph.
			return nil, nil
		}
		return nil, errors.New("original native nft ingress ownership is unreadable")
	}
	if len(body) > 4<<20 {
		return nil, errors.New("original native nft ingress listing is oversized")
	}
	var listing struct {
		Entries []map[string]map[string]any `json:"nftables"`
	}
	if json.Unmarshal(body, &listing) != nil {
		return nil, errors.New("invalid native legacy ingress readback")
	}
	state := &enrollmentNFTIngress{ports: []enrollmentIngressPort{}}
	var legacy []any
	var input []map[string]any
	table := false
	for _, entry := range listing.Entries {
		if len(entry) != 1 {
			return nil, errors.New("ambiguous native legacy ingress object")
		}
		if entry["metainfo"] != nil {
			continue
		}
		if t := entry["table"]; t != nil {
			if table || t["family"] != "inet" || t["name"] != enrollmentLegacyTable || ingressNFTHandle(t["handle"]) == 0 || len(ingressNFTExpr(t["flags"])) != 0 {
				return nil, errors.New("legacy ingress table owner changed")
			}
			table = true
			legacy = append(legacy, entry)
			continue
		}
		if chain := entry["chain"]; chain != nil {
			if chain["family"] != "inet" || chain["table"] != enrollmentLegacyTable || ingressNFTHandle(chain["handle"]) == 0 {
				return nil, errors.New("legacy ingress chain owner changed")
			}
			switch chain["name"] {
			case "input":
				if state.inputChain != nil || chain["type"] != "filter" || chain["hook"] != "input" || chain["prio"] != float64(-100) || chain["policy"] != "accept" {
					return nil, errors.New("legacy ingress base hook changed")
				}
				state.inputChain = chain
				legacy = append(legacy, entry)
			case enrollmentIngressChain:
				if state.ownedChain != nil || chain["comment"] != enrollmentIngressOwner || chain["type"] != nil || chain["hook"] != nil || chain["prio"] != nil || chain["policy"] != nil {
					return nil, errors.New("enrollment ingress chain owner changed")
				}
				state.ownedChain = chain
			default:
				return nil, errors.New("unexpected chain in the original ingress guard")
			}
			continue
		}
		rule := entry["rule"]
		if rule == nil || rule["family"] != "inet" || rule["table"] != enrollmentLegacyTable || ingressNFTHandle(rule["handle"]) == 0 {
			return nil, errors.New("unexpected object in the original ingress guard")
		}
		if rule["chain"] == "input" {
			input = append(input, rule)
			continue
		}
		if rule["chain"] != enrollmentIngressChain {
			return nil, errors.New("unowned legacy ingress rule")
		}
		port, err := ingressPortComment(fmt.Sprint(rule["comment"]))
		if err != nil || !ingressNFTPortMatches(ingressNFTExpr(rule["expr"]), port) {
			return nil, errors.New("owned enrollment ingress meaning changed")
		}
		state.ports = append(state.ports, port)
	}
	if !table || state.inputChain == nil || len(input) == 0 {
		return nil, errors.New("original ingress guard is incomplete")
	}
	for index, rule := range input {
		expr := ingressNFTExpr(rule["expr"])
		if rule["comment"] == enrollmentIngressJump {
			want := []any{ingressNFTInterface(wan), map[string]any{"jump": map[string]any{"target": enrollmentIngressChain}}}
			if state.hook || index != len(input)-2 || !ingressNFTEqual(expr, want) {
				return nil, errors.New("enrollment ingress jump position or owner changed")
			}
			state.hook = true
			continue
		}
		if foreignIngressNFTReference(expr) {
			return nil, errors.New("unowned enrollment ingress jump")
		}
		if index == len(input)-1 {
			want := []any{ingressNFTInterface(wan), ingressNFTVerdict("drop")}
			if !ingressNFTEqual(expr, want) {
				return nil, errors.New("original terminal WAN drop changed")
			}
			state.drop = ingressNFTHandle(rule["handle"])
		}
		legacy = append(legacy, map[string]any{"rule": rule})
	}
	if state.hook != (state.ownedChain != nil) || state.ownedChain == nil && len(state.ports) != 0 {
		return nil, errors.New("enrollment ingress hook ownership is incomplete")
	}
	if !ingressPortsOrdered(state.ports) {
		return nil, errors.New("duplicate or reordered owned enrollment ports")
	}
	stripIngressCounters(legacy)
	state.legacy, _ = json.Marshal(legacy)
	return state, nil
}

func ingressPortsOrdered(ports []enrollmentIngressPort) bool {
	for i := 1; i < len(ports); i++ {
		a, b := ports[i-1], ports[i]
		if a.network > b.network || a.network == b.network && a.port >= b.port {
			return false
		}
	}
	return true
}

func applyEnrollmentNFTIngress(ctx context.Context, state *enrollmentNFTIngress, ports []enrollmentIngressPort, wan string) error {
	var script strings.Builder
	if state.ownedChain == nil {
		fmt.Fprintf(&script, "add chain inet %s %s { comment %q; }\n", enrollmentLegacyTable, enrollmentIngressChain, enrollmentIngressOwner)
		fmt.Fprintf(&script, "insert rule inet %s input handle %d iifname %q jump %s comment %q\n", enrollmentLegacyTable, state.drop, wan, enrollmentIngressChain, enrollmentIngressJump)
	} else {
		fmt.Fprintf(&script, "flush chain inet %s %s\n", enrollmentLegacyTable, enrollmentIngressChain)
	}
	for _, port := range ports {
		fmt.Fprintf(&script, "add rule inet %s %s meta l4proto %s %s dport %d accept comment %q\n", enrollmentLegacyTable, enrollmentIngressChain, port.network, port.network, port.port, port.comment())
	}
	if _, err := enrollmentFirewallCommand(ctx, "nft", script.String(), "-f", "-"); err != nil {
		return err
	}
	after, err := readEnrollmentNFTIngress(ctx, wan)
	if err != nil || after == nil || !after.hook || !reflect.DeepEqual(after.ports, ports) || !bytes.Equal(after.legacy, state.legacy) || state.ownedChain != nil && !ingressNFTEqual(state.ownedChain, after.ownedChain) {
		return errors.New("native enrollment ingress did not preserve the original guard and exact accepts")
	}
	return nil
}

// These two functions touch only the dedicated child chain and its tagged jump.
// Legacy established/LAN/service accepts and the final WAN drop are immutable.
func applyEnrollmentLegacyIngress(ctx context.Context, access enrollment.Access, wan string, paused bool, pending string) error {
	ports, err := enrollmentPublicIngress(access, paused, pending)
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`).MatchString(wan) {
		return errors.New("invalid legacy ingress WAN interface")
	}
	state, err := readEnrollmentNFTIngress(ctx, wan)
	if err != nil {
		return err
	}
	if state != nil {
		return applyEnrollmentNFTIngress(ctx, state, ports, wan)
	}
	return applyEnrollmentIPTIngress(ctx, ports, wan)
}

func verifyEnrollmentLegacyIngress(ctx context.Context, access enrollment.Access, wan string, paused bool, pending string) error {
	ports, err := enrollmentPublicIngress(access, paused, pending)
	if err != nil {
		return err
	}
	state, err := readEnrollmentNFTIngress(ctx, wan)
	if err != nil {
		return err
	}
	if state != nil {
		if !state.hook || !reflect.DeepEqual(state.ports, ports) {
			return errors.New("native public enrollment accepts are unconfirmed")
		}
		return nil
	}
	states, err := selectEnrollmentIPTIngress(ctx, wan)
	if err != nil {
		return err
	}
	for _, state := range states {
		if !state.hook || !reflect.DeepEqual(state.ports, ports) {
			return errors.New("native enrollment iptables accepts are unconfirmed")
		}
	}
	return nil
}

type enrollmentIPTIngress struct {
	command string
	legacy  []byte
	guard   [][]string
	owned   bool
	hook    bool
	ports   []enrollmentIngressPort
	compat  bool
}

// iptables -S quotes comments and escapes shell metacharacters. Parse those
// literals without evaluating a shell or allowing any caller-supplied argv.
func ingressIPTArgs(line string) ([]string, error) {
	var args []string
	var token strings.Builder
	quote := rune(0)
	escaped, started := false, false
	for _, c := range line {
		if escaped {
			token.WriteRune(c)
			escaped = false
			started = true
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			started = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				token.WriteRune(c)
			}
			started = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			started = true
			continue
		}
		if c == ' ' || c == '\t' {
			if started {
				args = append(args, token.String())
				token.Reset()
				started = false
			}
			continue
		}
		token.WriteRune(c)
		started = true
	}
	if quote != 0 || escaped {
		return nil, errors.New("invalid native iptables rule encoding")
	}
	if started {
		args = append(args, token.String())
	}
	return args, nil
}

func ingressIPTListing(ctx context.Context, command, chain string) ([][]string, error) {
	args := []string{"-w", "2", "-t", "filter", "-S"}
	if chain != "" {
		args = append(args, chain)
	}
	body, err := enrollmentFirewallCommand(ctx, command, "", args...)
	if err != nil {
		return nil, err
	}
	var rules [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		args, err := ingressIPTArgs(line)
		if err != nil || len(args) < 2 {
			return nil, errors.New("invalid native iptables ingress listing")
		}
		rules = append(rules, args)
	}
	return rules, nil
}

func ingressIPTHook(wan string) []string {
	return []string{"-A", "ROUTER_VPN_GUARD", "-i", wan, "-m", "comment", "--comment", enrollmentIngressJump, "-j", enrollmentIngressIPTChain}
}
func ingressIPTReturn() []string {
	return []string{"-A", enrollmentIngressIPTChain, "-m", "comment", "--comment", enrollmentIngressOwner, "-j", "RETURN"}
}
func ingressIPTPort(port enrollmentIngressPort) []string {
	return []string{"-A", enrollmentIngressIPTChain, "-p", port.network, "-m", port.network, "--dport", strconv.Itoa(port.port), "-m", "comment", "--comment", port.comment(), "-j", "ACCEPT"}
}

func readEnrollmentIPTIngress(ctx context.Context, command, wan string) (*enrollmentIPTIngress, error) {
	all, err := ingressIPTListing(ctx, command, "")
	if err != nil {
		return nil, nil
	}
	for _, row := range all {
		if row[1] == enrollmentIPTMarker {
			return readEnrollmentCompatIPTIngress(all, command, wan)
		}
	}
	var guard, input, owned [][]string
	for _, rule := range all {
		switch rule[1] {
		case "INPUT":
			input = append(input, rule)
		case "ROUTER_VPN_GUARD":
			guard = append(guard, rule)
		case enrollmentIngressIPTChain:
			owned = append(owned, rule)
		}
	}
	if len(guard) == 0 {
		return nil, nil
	}
	wantInput := []string{"-A", "INPUT", "-i", wan, "-j", "ROUTER_VPN_GUARD"}
	hooks := 0
	inputIndex, denialHooks := 0, 0
	for _, rule := range input {
		if reflect.DeepEqual(rule, enrollmentIPTGuardHook("INPUT")) {
			denialHooks++
			if denialHooks > 1 {
				return nil, errors.New("duplicate enrollment denial INPUT hook")
			}
			continue
		}
		if rule[0] == "-A" && verifyCompatIPTInputHook(all, wan, rule) == nil {
			// A separately proved DROP/RETURN-only policy cannot bypass this
			// WAN guard, even on the original commented ownership backend.
			continue
		}
		inputIndex++
		for i := 0; i+1 < len(rule); i++ {
			if (rule[i] == "-j" || rule[i] == "-g") && rule[i+1] == "ROUTER_VPN_GUARD" {
				hooks++
				if inputIndex != 2 || !reflect.DeepEqual(rule, wantInput) {
					return nil, errors.New("original iptables WAN hook changed")
				}
			}
		}
	}
	if hooks == 0 {
		return nil, nil
	}
	if hooks != 1 || len(input) < 2 || len(input[0]) != 3 || input[0][0] != "-P" || input[0][1] != "INPUT" || !reflect.DeepEqual(guard[0], []string{"-N", "ROUTER_VPN_GUARD"}) || !reflect.DeepEqual(guard[len(guard)-1], []string{"-A", "ROUTER_VPN_GUARD", "-j", "DROP"}) {
		return nil, errors.New("original iptables guard owner changed")
	}
	state := &enrollmentIPTIngress{command: command, guard: guard, ports: []enrollmentIngressPort{}}
	for index, rule := range guard {
		if reflect.DeepEqual(rule, ingressIPTHook(wan)) {
			if state.hook || index != len(guard)-2 {
				return nil, errors.New("enrollment iptables hook position changed")
			}
			state.hook = true
			continue
		}
		for _, arg := range rule {
			if arg == enrollmentIngressIPTChain || arg == enrollmentIngressJump {
				return nil, errors.New("unowned enrollment iptables jump")
			}
		}
	}
	if len(owned) != 0 {
		state.owned = true
		if len(owned) < 2 || !reflect.DeepEqual(owned[0], []string{"-N", enrollmentIngressIPTChain}) || !reflect.DeepEqual(owned[len(owned)-1], ingressIPTReturn()) {
			return nil, errors.New("enrollment iptables child chain owner changed")
		}
		for _, rule := range owned[1 : len(owned)-1] {
			comment := ""
			for i := 0; i+1 < len(rule); i++ {
				if rule[i] == "--comment" {
					comment = rule[i+1]
				}
			}
			port, err := ingressPortComment(comment)
			if err != nil || !reflect.DeepEqual(rule, ingressIPTPort(port)) {
				return nil, errors.New("enrollment iptables accept meaning changed")
			}
			state.ports = append(state.ports, port)
		}
	}
	if state.owned != state.hook || !ingressPortsOrdered(state.ports) {
		return nil, errors.New("enrollment iptables owner is incomplete")
	}
	var legacy []any
	for _, rule := range all {
		if rule[1] == enrollmentIngressIPTChain || reflect.DeepEqual(rule, ingressIPTHook(wan)) {
			continue
		}
		for i := 0; i+1 < len(rule); i++ {
			if (rule[i] == "-j" || rule[i] == "-g") && rule[i+1] == enrollmentIngressIPTChain {
				return nil, errors.New("foreign reference to enrollment iptables child chain")
			}
			if (rule[i] == "-j" || rule[i] == "-g") && rule[i+1] == "ROUTER_VPN_GUARD" && !reflect.DeepEqual(rule, wantInput) {
				return nil, errors.New("foreign reference to original iptables ingress guard")
			}
		}
		legacy = append(legacy, rule)
	}
	state.legacy, _ = json.Marshal(legacy)
	return state, nil
}

func selectEnrollmentIPTIngress(ctx context.Context, wan string) ([]*enrollmentIPTIngress, error) {
	var states []*enrollmentIPTIngress
	for _, family := range [][]string{{"iptables-legacy", "iptables-nft", "iptables"}, {"ip6tables-legacy", "ip6tables-nft", "ip6tables"}} {
		var selected *enrollmentIPTIngress
		for _, command := range family {
			state, err := readEnrollmentIPTIngress(ctx, command, wan)
			if err != nil {
				return nil, err
			}
			if state != nil {
				selected = state
				break
			}
		}
		if selected == nil {
			return nil, errors.New("original IPv4/IPv6 ingress firewall ownership is unavailable")
		}
		states = append(states, selected)
	}
	return states, nil
}

func applyEnrollmentIPTIngress(ctx context.Context, ports []enrollmentIngressPort, wan string) error {
	iptMutationMu.Lock()
	defer iptMutationMu.Unlock()
	states, err := selectEnrollmentIPTIngress(ctx, wan)
	if err != nil {
		return err
	}
	if err := applyEnrollmentCompatIPTIngress(ctx, states, ports, wan); err != nil {
		return err
	}
	for _, state := range states {
		if state.compat {
			continue
		}
		var batch strings.Builder
		fmt.Fprintf(&batch, "*filter\n:%s - [0:0]\n-F %s\n", enrollmentIngressIPTChain, enrollmentIngressIPTChain)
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
		for _, port := range ports {
			line(ingressIPTPort(port))
		}
		line(ingressIPTReturn())
		if !state.hook {
			args := ingressIPTHook(wan)
			args = append([]string{"-I", "ROUTER_VPN_GUARD", strconv.Itoa(len(state.guard) - 1)}, args[2:]...)
			line(args)
		}
		batch.WriteString("COMMIT\n")
		// --noflush leaves every legacy chain intact; only the validated own
		// child chain is declared/flushed in this atomic native transaction.
		if _, err := enrollmentFirewallCommand(ctx, state.command+"-restore", batch.String(), "-w", "2", "--noflush"); err != nil {
			return err
		}
		after, err := readEnrollmentIPTIngress(ctx, state.command, wan)
		if err != nil || after == nil || !after.hook || !reflect.DeepEqual(after.ports, ports) || !bytes.Equal(after.legacy, state.legacy) {
			return errors.New("native enrollment iptables update changed the original guard or accepts")
		}
	}
	return nil
}

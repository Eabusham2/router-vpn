package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"router-vpn/internal/enrollment"
)

const enrollmentGuardTable = "router_vpn_enrollments"

// Serialize projected reservations, forwarding writes and Stop's live+durable
// transaction. The projection carries no client private keys or engine config.
var enrollmentApplyMu sync.Mutex
var enrollmentForwardingOwner atomic.Pointer[adminForwardingExtensionServer]
var enrollmentServerPolicy atomic.Pointer[enrollmentStopPolicy]
var enrollmentStopServices atomic.Pointer[enrollmentStopPortSnapshot]

type enrollmentStopPortSnapshot struct{ ports []int }

func enrollmentNFTAvailable(ctx context.Context) bool {
	return exec.CommandContext(ctx, "nft", "-j", "list", "tables").Run() == nil
}

func enrollmentFallbackGuardRules(access enrollment.Access, paused bool, pending string) []enrollmentGuardRule {
	rules := enrollmentGuardRules(access, paused, pending)
	if paused {
		if service := enrollmentStopServices.Load(); service != nil {
			for _, port := range service.ports {
				for _, protocol := range []string{"tcp", "udp"} {
					rules = append(rules, enrollmentGuardRule{Chain: "input", Protocol: protocol, Port: port})
				}
			}
		}
	}
	return rules
}

func enrollmentExpectedGuardRules(ctx context.Context, access enrollment.Access, paused bool, pending string) []enrollmentGuardRule {
	if !enrollmentNFTAvailable(ctx) {
		return enrollmentFallbackGuardRules(access, paused, pending)
	}
	return enrollmentGuardRules(access, paused, pending)
}

type enrollmentStopPolicy struct {
	state    adminServerControlState
	verified bool
}

type enrollmentAccessSnapshot struct {
	access enrollment.Access
	body   []byte
}

func enrollmentAccessPath() string {
	return getenv("ROUTER_VPN_ENROLLMENT_ACCESS", "/var/lib/router-vpn-enrollment-access/access.json")
}

func enrollmentFileOwner(info os.FileInfo) (uint64, uint64, bool) {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return 0, 0, false
	}
	uid, links := value.FieldByName("Uid"), value.FieldByName("Nlink")
	if !uid.IsValid() || !links.IsValid() || !uid.CanUint() || !links.CanUint() {
		return 0, 0, false
	}
	return uid.Uint(), links.Uint(), true
}

func validateEnrollmentParents(path string) error {
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if err == nil {
			uid, _, valid := enrollmentFileOwner(info)
			sticky := info.Mode()&os.ModeSticky != 0 && uid == 0
			if !valid || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || (uid != 0 && uid != uint64(os.Geteuid())) || info.Mode().Perm()&0022 != 0 && !sticky {
				return errors.New("enrollment private parent ownership is unsafe")
			}
		}
		if filepath.Dir(current) == current {
			break
		}
	}
	return nil
}

func readOwnedEnrollmentState(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := validateEnrollmentParents(path); err != nil {
		return nil, err
	}
	uid, links, valid := enrollmentFileOwner(before)
	if !valid || uid != uint64(os.Geteuid()) || links != 1 {
		return nil, errors.New("enrollment private file ownership is unsafe")
	}
	body, err := readPrivilegedState(path, limit)
	if err != nil {
		return nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("enrollment private file changed during read")
	}
	if err := validateEnrollmentParents(path); err != nil {
		return nil, err
	}
	return body, nil
}

func readEnrollmentAccess() (enrollmentAccessSnapshot, error) {
	body, err := readOwnedEnrollmentState(enrollmentAccessPath(), 4<<20)
	if os.IsNotExist(err) {
		ledger, ledgerErr := readEnrollmentPeerLedger()
		if ledgerErr != nil || len(ledger.Devices) != 0 {
			return enrollmentAccessSnapshot{}, errors.New("enrollment projection is missing while durable ownership remains")
		}
		return enrollmentAccessSnapshot{access: enrollment.Access{Version: enrollment.Version}}, nil
	}
	if err != nil {
		return enrollmentAccessSnapshot{}, errors.New("private enrollment access projection unavailable")
	}
	var access enrollment.Access
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&access) != nil || d.Decode(new(any)) != io.EOF || enrollment.ValidateAccess(access) != nil || len(access.ControlPorts) > enrollment.MaxControlPorts {
		return enrollmentAccessSnapshot{}, errors.New("invalid enrollment access projection")
	}
	return enrollmentAccessSnapshot{access: access, body: body}, nil
}

func (snapshot enrollmentAccessSnapshot) current() bool {
	current, err := readEnrollmentAccess()
	return err == nil && bytes.Equal(current.body, snapshot.body)
}

func enrollmentReservationNumbers(access enrollment.Access) []int {
	ports := map[int]bool{}
	for _, port := range access.ControlPorts {
		ports[port.Port] = true
	}
	// Tombstones deliberately retain their ports. An old client must never
	// reach a later enrollment by reconnecting to a recycled listener.
	for _, device := range access.Devices {
		for _, port := range device.Ports {
			ports[port.Port] = true
		}
	}
	return sortedIntKeys(ports)
}

func withEnrollmentReservedPorts(base []int) ([]int, error) {
	snapshot, err := readEnrollmentAccess()
	if err != nil {
		return nil, err
	}
	admitted, err := admittedEnrollmentAccess(snapshot.access)
	if err != nil {
		return nil, err
	}
	ports := map[int]bool{}
	for _, port := range append(append([]int(nil), base...), enrollmentReservationNumbers(admitted)...) {
		ports[port] = true
	}
	return sortedIntKeys(ports), nil
}

// Unpublished proposals do not own somebody else's port merely by appearing
// in the manager's desired file. The agent durably claims an identity only
// after checking existing listeners/peers/forwarding under its mutation lock.
func admittedEnrollmentAccess(access enrollment.Access) (enrollment.Access, error) {
	ledger, err := readEnrollmentPeerLedger()
	if err != nil {
		return enrollment.Access{}, err
	}
	result := enrollment.Access{Version: access.Version, ControlPorts: access.ControlPorts}
	for _, device := range access.Devices {
		owned, ok := ledger.Devices[device.ID]
		if !ok {
			continue
		}
		if enrollmentPeerIdentity(device.Peers, device.Ports) != enrollmentPeerIdentity(owned.Peers, owned.Ports) {
			return enrollment.Access{}, errors.New("enrollment projection changed a durably owned endpoint")
		}
		if owned.Revoked {
			device.Enabled, device.Published, device.Revoked = false, false, true
		}
		result.Devices = append(result.Devices, device)
	}
	return result, nil
}

type enrollmentGuardRule struct {
	Chain, Protocol string
	Port            int
	Original        bool
	Tunnel, Address string
}

func enrollmentGuardRules(access enrollment.Access, paused bool, pending string) []enrollmentGuardRule {
	unique := map[enrollmentGuardRule]bool{}
	add := func(port enrollment.Port, blocked bool) {
		unique[enrollmentGuardRule{Chain: "forward", Protocol: port.Network, Port: port.Port, Original: true}] = true
		if blocked || net.ParseIP(port.Bind).IsLoopback() {
			unique[enrollmentGuardRule{Chain: "prerouting", Protocol: port.Network, Port: port.Port}] = true
		}
	}
	for _, port := range access.ControlPorts {
		add(port, true)
	}
	for _, device := range access.Devices {
		blocked := paused || !device.Enabled || !device.Published || device.Revoked || device.ID == pending
		for _, port := range device.Ports {
			add(port, blocked)
		}
		if blocked {
			for _, peer := range device.Peers {
				for _, raw := range peer.AllowedIPs {
					ip, _, _ := net.ParseCIDR(raw)
					for _, chain := range []string{"input", "forward"} {
						unique[enrollmentGuardRule{Chain: chain, Tunnel: peer.Interface, Address: ip.String()}] = true
					}
				}
			}
		}
	}
	rules := make([]enrollmentGuardRule, 0, len(unique))
	for rule := range unique {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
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
	})
	return rules
}

func renderEnrollmentGuard(wan string, rules []enrollmentGuardRule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\nadd table inet %s\n", enrollmentGuardTable, enrollmentGuardTable, enrollmentGuardTable)
	fmt.Fprintf(&b, "add chain inet %s prerouting { type filter hook prerouting priority -120; policy accept; }\n", enrollmentGuardTable)
	fmt.Fprintf(&b, "add chain inet %s forward { type filter hook forward priority -30; policy accept; }\n", enrollmentGuardTable)
	fmt.Fprintf(&b, "add chain inet %s input { type filter hook input priority -30; policy accept; }\n", enrollmentGuardTable)
	for index, rule := range rules {
		iface := wan
		port := fmt.Sprintf("%s dport %d", rule.Protocol, rule.Port)
		if rule.Original {
			port = fmt.Sprintf("meta l4proto %s ct original proto-dst %d", rule.Protocol, rule.Port)
		}
		if rule.Address != "" {
			family := "ip6"
			if net.ParseIP(rule.Address).To4() != nil {
				family = "ip"
			}
			iface, port = rule.Tunnel, fmt.Sprintf("%s saddr %s", family, rule.Address)
		}
		fmt.Fprintf(&b, "add rule inet %s %s iifname %q %s drop comment %q\n", enrollmentGuardTable, rule.Chain, iface, port, fmt.Sprintf("router-vpn enrollment guard %d", index))
	}
	return b.String()
}

// Read the actual native rules back. A successful command exit alone cannot
// certify a reservation, and comments alone cannot certify a rule's meaning.
func verifyEnrollmentGuard(ctx context.Context, wan string, expected []enrollmentGuardRule) error {
	if !enrollmentNFTAvailable(ctx) {
		return verifyEnrollmentIPTGuard(ctx, wan, expected)
	}
	body, err := exec.CommandContext(ctx, "nft", "-j", "-nn", "list", "table", "inet", enrollmentGuardTable).Output()
	if err != nil || len(body) > 4<<20 {
		return errors.New("enrollment ingress guard readback unavailable")
	}
	var listing struct {
		Entries []struct {
			Chain *struct {
				Family, Table, Name, Type, Hook, Policy string
				Priority                                int `json:"prio"`
			} `json:"chain"`
			Rule *struct {
				Family, Table, Chain, Comment string
				Expr                          []map[string]any
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(body, &listing) != nil {
		return errors.New("invalid enrollment ingress guard readback")
	}
	seen := map[int]bool{}
	chains := map[string]bool{}
	for _, entry := range listing.Entries {
		if entry.Chain != nil {
			chain := entry.Chain
			priority := -30
			if chain.Name == "prerouting" {
				priority = -120
			}
			if (chain.Name != "prerouting" && chain.Name != "input" && chain.Name != "forward") || chains[chain.Name] || chain.Family != "inet" || chain.Table != enrollmentGuardTable || chain.Type != "filter" || chain.Hook != chain.Name || chain.Priority != priority || chain.Policy != "accept" {
				return errors.New("enrollment ingress chain ownership changed")
			}
			chains[chain.Name] = true
		}
		if entry.Rule == nil {
			continue
		}
		rule := entry.Rule
		index, err := strconv.Atoi(strings.TrimPrefix(rule.Comment, "router-vpn enrollment guard "))
		if err != nil || index < 0 || index >= len(expected) || seen[index] || rule.Family != "inet" || rule.Table != enrollmentGuardTable || rule.Chain != expected[index].Chain {
			return errors.New("enrollment ingress guard ownership changed")
		}
		want := expected[index]
		wantedInterface := wan
		if want.Address != "" {
			wantedInterface = want.Tunnel
		}
		iface, protocol, port, drop := false, !want.Original, false, false
		parts := map[string]bool{}
		for _, expr := range rule.Expr {
			if len(expr) != 1 {
				return errors.New("ambiguous enrollment ingress expression")
			}
			if _, ok := expr["drop"]; ok {
				if drop || expr["drop"] != nil {
					return errors.New("invalid enrollment ingress verdict")
				}
				drop = true
				continue
			}
			match, ok := expr["match"].(map[string]any)
			if !ok || match["op"] != "==" {
				return errors.New("unexpected enrollment ingress expression")
			}
			left, ok := match["left"].(map[string]any)
			if !ok {
				return errors.New("invalid enrollment ingress match")
			}
			if meta, ok := left["meta"].(map[string]any); ok {
				key, _ := meta["key"].(string)
				if len(meta) != 1 || parts[key] {
					return errors.New("ambiguous enrollment ingress metadata")
				}
				parts[key] = true
				switch key {
				case "iifname":
					iface = match["right"] == wantedInterface
				case "l4proto":
					if want.Address != "" {
						return errors.New("unexpected protocol-scoped enrollment peer guard")
					}
					protocol = match["right"] == want.Protocol || match["right"] == float64(map[string]int{"tcp": 6, "udp": 17}[want.Protocol])
				case "nfproto":
					if want.Address == "" {
						return errors.New("unexpected family-scoped enrollment port guard")
					}
					family, number := "ipv6", float64(10)
					if net.ParseIP(want.Address).To4() != nil {
						family, number = "ipv4", float64(2)
					}
					if match["right"] != family && match["right"] != number {
						return errors.New("wrong enrollment peer address family")
					}
				default:
					return errors.New("unexpected enrollment ingress metadata")
				}
			} else if payload, ok := left["payload"].(map[string]any); ok {
				if len(payload) != 2 || parts["port-address"] {
					return errors.New("ambiguous enrollment ingress payload")
				}
				parts["port-address"] = true
				if want.Address != "" {
					family := "ip6"
					if net.ParseIP(want.Address).To4() != nil {
						family = "ip"
					}
					actual, _ := match["right"].(string)
					port = payload["protocol"] == family && payload["field"] == "saddr" && net.ParseIP(actual).Equal(net.ParseIP(want.Address))
				} else {
					port = !want.Original && payload["protocol"] == want.Protocol && payload["field"] == "dport" && match["right"] == float64(want.Port)
				}
			} else if ct, ok := left["ct"].(map[string]any); ok {
				if len(ct) != 2 || parts["port-address"] {
					return errors.New("ambiguous enrollment original-port guard")
				}
				parts["port-address"] = true
				port = want.Original && ct["key"] == "proto-dst" && (ct["dir"] == "original" || ct["dir"] == float64(0)) && match["right"] == float64(want.Port)
			} else {
				return errors.New("unknown enrollment ingress match")
			}
		}
		if !iface || !protocol || !port || !drop {
			return errors.New("enrollment ingress guard does not enforce the projected reservation")
		}
		seen[index] = true
	}
	if len(seen) != len(expected) || len(chains) != 3 {
		return errors.New("enrollment ingress guard is incomplete")
	}
	return nil
}

func applyEnrollmentGuard(ctx context.Context, wan string, access enrollment.Access, paused bool, pending string) error {
	rules := enrollmentGuardRules(access, paused, pending)
	if !enrollmentNFTAvailable(ctx) {
		return applyEnrollmentIPTGuard(ctx, wan, enrollmentFallbackGuardRules(access, paused, pending))
	}
	if err := nftScript(renderEnrollmentGuard(wan, rules)); err != nil {
		return err
	}
	return verifyEnrollmentGuard(ctx, wan, rules)
}

func enrollmentServerState() (adminServerControlState, error) {
	policy := enrollmentServerPolicy.Load()
	if policy == nil || !policy.verified {
		return adminServerControlState{}, errors.New("live server Stop policy is unavailable or unverified")
	}
	return policy.state, nil
}

type enrollmentPeerOwnership struct {
	Revision            uint64            `json:"revision"`
	Revoked             bool              `json:"revoked"`
	Peers               []enrollment.Peer `json:"peers"`
	Ports               []enrollment.Port `json:"ports"`
	AppliedSourceSHA256 string            `json:"applied_source_sha256,omitempty"`
}

type enrollmentPeerLedger struct {
	ControlPorts []enrollment.Port                  `json:"control_ports,omitempty"`
	Version      int                                `json:"version"`
	Devices      map[string]enrollmentPeerOwnership `json:"devices"`
}

func enrollmentPeerStatePath() string {
	return getenv("ROUTER_VPN_ENROLLMENT_PEERS_STATE", "/var/lib/router-vpn/enrollment-peers.json")
}

func readEnrollmentPeerLedger() (enrollmentPeerLedger, error) {
	value := enrollmentPeerLedger{Version: 1, Devices: map[string]enrollmentPeerOwnership{}}
	body, err := readOwnedEnrollmentState(enrollmentPeerStatePath(), 2<<20)
	if os.IsNotExist(err) {
		return value, nil
	}
	if err != nil || json.Unmarshal(body, &value) != nil || value.Version != 1 || value.Devices == nil {
		return value, errors.New("private enrollment peer ownership unavailable")
	}
	return value, nil
}

func enrollmentPeerIdentity(peers []enrollment.Peer, ports []enrollment.Port) string {
	rows := []string{}
	for _, peer := range peers {
		addresses := append([]string(nil), peer.AllowedIPs...)
		sort.Strings(addresses)
		rows = append(rows, fmt.Sprintf("%s/%s/%s/%s/%s/%t", peer.Source, peer.Interface, peer.PublicKey, strings.Join(addresses, ","), peer.PresharedKeySHA256, peer.PQ))
	}
	for _, port := range ports {
		rows = append(rows, fmt.Sprintf("%s/%s/%d", port.Network, port.Bind, port.Port))
	}
	sort.Strings(rows)
	digest := sha256.Sum256([]byte(strings.Join(rows, "\n")))
	return hex.EncodeToString(digest[:])
}

func collectEnrollmentForwardedPorts(ctx context.Context, table, wan string, configs ...cfg) ([]int, error) {
	body, err := exec.CommandContext(ctx, "nft", "-j", "-nn", "list", "chain", "inet", table, "prerouting").Output()
	if err != nil {
		if wan != "" {
			return collectEnrollmentIPTForwardedPorts(ctx, wan, configs...)
		}
		return nil, errors.New("live forwarding port ownership unavailable")
	}
	if len(body) > 4<<20 {
		return nil, errors.New("live forwarding port ownership unavailable")
	}
	var listing struct {
		Entries []struct {
			Rule *struct {
				Comment string
				Expr    []map[string]any
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(body, &listing) != nil {
		return nil, errors.New("invalid forwarding ownership readback")
	}
	ports := map[int]bool{}
	var add func(any, int) error
	add = func(value any, depth int) error {
		if depth > 4 {
			return errors.New("forwarding port expression is too deep")
		}
		if number, ok := value.(float64); ok {
			port := int(number)
			if number != float64(port) || port < 1 || port > 65535 {
				return errors.New("invalid forwarded port")
			}
			ports[port] = true
			return nil
		}
		object, ok := value.(map[string]any)
		if !ok || len(object) != 1 {
			return errors.New("unsupported forwarding port expression")
		}
		if interval, ok := object["range"].([]any); ok && len(interval) == 2 {
			first, fok := interval[0].(float64)
			last, lok := interval[1].(float64)
			if !fok || !lok || first < 1 || last > 65535 || last < first || first != float64(int(first)) || last != float64(int(last)) {
				return errors.New("invalid forwarded range")
			}
			for port := int(first); port <= int(last); port++ {
				ports[port] = true
			}
			return nil
		}
		if values, ok := object["set"].([]any); ok {
			for _, child := range values {
				if err := add(child, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		return errors.New("unknown forwarding port set")
	}
	for _, entry := range listing.Entries {
		if entry.Rule == nil || entry.Rule.Comment == adminProtectedDMZComment {
			continue
		}
		nat, matched := false, false
		for _, expr := range entry.Rule.Expr {
			if _, ok := expr["dnat"]; ok {
				nat = true
			}
			if _, ok := expr["redirect"]; ok {
				nat = true
			}
		}
		if !nat {
			continue
		}
		for _, expr := range entry.Rule.Expr {
			match, ok := expr["match"].(map[string]any)
			if !ok {
				continue
			}
			left, _ := match["left"].(map[string]any)
			payload, _ := left["payload"].(map[string]any)
			if payload["field"] != "dport" {
				continue
			}
			if match["op"] != "==" && match["op"] != "in" {
				return nil, errors.New("unsupported forwarding port predicate")
			}
			if err := add(match["right"], 0); err != nil {
				return nil, err
			}
			matched = true
		}
		if !matched {
			return nil, errors.New("unbounded existing forwarding rule prevents a new port claim")
		}
	}
	return sortedIntKeys(ports), nil
}

func collectEnrollmentIPTForwardedPorts(ctx context.Context, wan string, configs ...cfg) ([]int, error) {
	states, err := selectEnrollmentIPTIngress(ctx, wan)
	if err != nil {
		return nil, err
	}
	ports := map[int]bool{}
	for _, state := range states {
		body, err := enrollmentFirewallCommand(ctx, state.command, "", "-w", "2", "-t", "nat", "-S")
		if err != nil {
			return nil, errors.New("legacy NAT ownership readback unavailable")
		}
		var rows [][]string
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			args, err := ingressIPTArgs(line)
			if err != nil || len(args) < 2 {
				return nil, errors.New("invalid legacy NAT listing")
			}
			rows = append(rows, args)
		}
		var structuralDMZ bool
		if state.compat {
			if len(configs) != 1 || configs[0].WANInterface != wan {
				return nil, errors.New("structural forwarding requires the current node configuration")
			}
			owned, err := inspectIPTOwned(rows, legacyNATChains(wan))
			if err != nil {
				return nil, err
			}
			if err := validateLegacyNAT(owned, configs[0], strings.HasPrefix(state.command, "ip6")); err != nil {
				return nil, err
			}
			structuralDMZ = owned.owned[legacyDMZChain]
		}
		for _, args := range rows {
			if len(args) < 2 || args[0] != "-A" {
				continue
			}
			if structuralDMZ && args[1] == legacyDMZChain {
				// Only a fully validated, versioned DMZ graph is a fallback;
				// it cannot reserve every unused port against new enrollments.
				continue
			}
			nat, dmz := false, false
			for index := 0; index+1 < len(args); index++ {
				if (args[index] == "-j" || args[index] == "--jump") && (args[index+1] == "DNAT" || args[index+1] == "REDIRECT") {
					nat = true
				}
				if args[index] == "--comment" && args[index+1] == adminProtectedDMZComment {
					dmz = true
				}
			}
			if !nat || dmz {
				continue
			}
			found := false
			for index := 0; index+1 < len(args); index++ {
				if args[index] != "--dport" && args[index] != "--destination-port" && args[index] != "--dports" {
					continue
				}
				if index > 0 && args[index-1] == "!" {
					return nil, errors.New("inverted legacy NAT port ownership is unbounded")
				}
				for _, part := range strings.Split(args[index+1], ",") {
					bounds := strings.Split(part, ":")
					if len(bounds) > 2 {
						return nil, errors.New("invalid legacy NAT range")
					}
					first, err := strconv.Atoi(bounds[0])
					if err != nil || first < 1 || first > 65535 {
						return nil, errors.New("unknown legacy NAT service port")
					}
					last := first
					if len(bounds) == 2 {
						last, err = strconv.Atoi(bounds[1])
						if err != nil || last < first || last > 65535 {
							return nil, errors.New("invalid legacy NAT range")
						}
					}
					for port := first; port <= last; port++ {
						ports[port] = true
					}
				}
				found = true
			}
			if !found {
				return nil, errors.New("unbounded legacy forwarding rule prevents a new port claim")
			}
		}
	}
	return sortedIntKeys(ports), nil
}

func readEnrollmentLivePeers(ctx context.Context) (map[string][]string, error) {
	peers := map[string][]string{}
	for _, source := range []struct{ command, iface string }{{"wg", "wg0"}, {"awg", "awg0"}} {
		body, err := exec.CommandContext(ctx, source.command, "show", source.iface, "allowed-ips").Output()
		if err != nil || len(body) > 1<<20 {
			return nil, fmt.Errorf("%s enrollment peer source unavailable", source.command)
		}
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) < 2 {
				return nil, errors.New("invalid native enrollment peer readback")
			}
			key := source.command + "/" + fields[0]
			if _, exists := peers[key]; exists {
				return nil, errors.New("duplicate native enrollment peer readback")
			}
			addresses, err := parseNativeAllowedIPs(fields[1:])
			if err != nil {
				return nil, err
			}
			peers[key] = addresses
		}
	}
	return peers, nil
}

func sameEnrollmentIPs(first, second []string) bool {
	a, b := append([]string(nil), first...), append([]string(nil), second...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, ",") == strings.Join(b, ",")
}

func verifyEnrollmentPeerSnapshot(ctx context.Context, device enrollment.AccessDevice, live map[string][]string) error {
	for _, peer := range device.Peers {
		actual, present := live[peer.Source+"/"+peer.PublicKey]
		if device.Enabled && !device.Revoked {
			if !present || !sameEnrollmentIPs(actual, peer.AllowedIPs) {
				return errors.New("enrollment peer readback did not match")
			}
		} else if present {
			return errors.New("enrollment peer retirement is not complete")
		}
	}
	if device.Enabled && !device.Revoked {
		keys, err := readEnrollmentPSKDigests(ctx)
		if err != nil {
			return err
		}
		for _, peer := range device.Peers {
			actual := keys[peer.Source+"/"+peer.PublicKey]
			if actual == "" || !peer.PQ && actual != peer.PresharedKeySHA256 {
				return errors.New("enrollment peer key readback does not match its owner")
			}
		}
	}
	return nil
}

func enrollmentPSKFile(deviceID string, index int, peer enrollment.Peer) (string, func(), error) {
	path := filepath.Join(filepath.Dir(enrollmentAccessPath()), fmt.Sprintf("%s-%d.psk", deviceID, index))
	body, err := readOwnedEnrollmentState(path, 4096)
	if err != nil {
		return "", nil, errors.New("private enrollment peer key unavailable")
	}
	digest := sha256.Sum256(body)
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(body)))
	if err != nil || len(key) != 32 || hex.EncodeToString(digest[:]) != peer.PresharedKeySHA256 {
		return "", nil, errors.New("enrollment peer key differs from its captured source")
	}
	file, err := os.CreateTemp(filepath.Dir(enrollmentPeerStatePath()), ".enrollment-psk-")
	if err != nil {
		return "", nil, errors.New("private enrollment peer key staging failed")
	}
	cleanup := func() { _ = file.Close(); _ = os.Remove(file.Name()) }
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(body)
	}
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = file.Close()
	}
	if err != nil {
		cleanup()
		return "", nil, errors.New("private enrollment peer key staging failed")
	}
	return file.Name(), cleanup, nil
}

func readEnrollmentPSKDigests(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	for _, source := range []struct{ command, iface string }{{"wg", "wg0"}, {"awg", "awg0"}} {
		body, err := exec.CommandContext(ctx, source.command, "show", source.iface, "preshared-keys").Output()
		if err != nil || len(body) > 1<<20 {
			return nil, errors.New("native enrollment peer key readback unavailable")
		}
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) != 2 {
				return nil, errors.New("invalid native peer key readback")
			}
			if fields[1] == "(none)" {
				continue
			}
			key, err := base64.StdEncoding.Strict().DecodeString(fields[1])
			if err != nil || len(key) != 32 {
				return nil, errors.New("invalid native peer key readback")
			}
			digest := sha256.Sum256([]byte(fields[1] + "\n"))
			out[source.command+"/"+fields[0]] = hex.EncodeToString(digest[:])
		}
	}
	return out, nil
}

func (a *adminMutationServer) validateEnrollmentOwnership(device enrollment.AccessDevice, ledger enrollmentPeerLedger, live map[string][]string) error {
	owned, exists := ledger.Devices[device.ID]
	if exists && (device.Revision < owned.Revision || owned.Revoked && !device.Revoked || enrollmentPeerIdentity(device.Peers, device.Ports) != enrollmentPeerIdentity(owned.Peers, owned.Ports)) {
		return errors.New("enrollment cannot replace or resurrect its owned peer identities")
	}
	legacy := map[string]bool{}
	for _, relative := range []string{"wireguard/wg0.conf", "awg2/awg0.conf"} {
		body, err := readPrivilegedState(filepath.Join(proxyConfigRoot(), relative), 1<<20)
		if err != nil {
			return errors.New("legacy tunnel identity source unavailable")
		}
		for _, line := range strings.Split(string(body), "\n") {
			pair := strings.SplitN(line, "=", 2)
			if len(pair) == 2 && strings.EqualFold(strings.TrimSpace(pair[0]), "PublicKey") {
				legacy[strings.TrimSpace(pair[1])] = true
			}
		}
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return errors.New("local interface ownership unavailable")
	}
	for _, peer := range device.Peers {
		key := peer.Source + "/" + peer.PublicKey
		_, present := live[key]
		if legacy[peer.PublicKey] || !exists && present || peerPolicyIndex(a.state.BannedPeers, peer.PublicKey) >= 0 && device.Enabled || peerPolicyIndex(a.state.RevokedPeers, peer.PublicKey) >= 0 && device.Enabled {
			return errors.New("enrollment cannot take over an existing or administrator-blocked peer")
		}
		for _, raw := range peer.AllowedIPs {
			ip, _, _ := net.ParseCIDR(raw)
			allowed := false
			for _, network := range a.tunnelNets {
				allowed = allowed || network.Contains(ip)
			}
			if !allowed || validateForwardingPeer(ip, local) != nil {
				return errors.New("enrollment peer address is not an available tunnel host")
			}
			for other, addresses := range live {
				if other == key {
					continue
				}
				for _, address := range addresses {
					_, network, _ := net.ParseCIDR(address)
					if network.Contains(ip) {
						return errors.New("enrollment address belongs to another live peer")
					}
				}
			}
		}
	}
	if !exists {
		base := a.cfg.LegacyReservedPorts
		if base == nil {
			base = a.cfg.ReservedPorts
		}
		for _, port := range device.Ports {
			for _, reserved := range base {
				if port.Port == reserved {
					return errors.New("enrollment port belongs to an existing service")
				}
			}
			for _, rule := range a.state.ForwardRules {
				if rule.Enabled && port.Port >= rule.From && port.Port <= rule.To {
					return errors.New("enrollment port belongs to a forwarding rule")
				}
			}
		}
	}
	for id, other := range ledger.Devices {
		if id == device.ID {
			continue
		}
		for _, port := range device.Ports {
			for _, previous := range other.Ports {
				if port.Port == previous.Port {
					return errors.New("enrollment port is owned by another device or tombstone")
				}
			}
		}
	}
	return nil
}

func (a *adminMutationServer) reconcileEnrollment(w http.ResponseWriter, r *http.Request) {
	if !a.require(w, r, http.MethodPost) {
		return
	}
	var request struct {
		DeviceID     string `json:"device_id"`
		Revision     uint64 `json:"revision"`
		SourceSHA256 string `json:"source_sha256"`
	}
	if decodeAdminJSON(w, r, &request) != nil || !enrollment.ValidDeviceID(request.DeviceID) || request.Revision == 0 || len(request.SourceSHA256) != 64 {
		writeAdminJSON(w, 400, map[string]any{"ok": false, "error": "invalid enrollment reconciliation"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	a.mu.Lock()
	defer a.mu.Unlock()
	enrollmentApplyMu.Lock()
	defer enrollmentApplyMu.Unlock()
	fail := func(err error) {
		writeAdminJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
	}
	snapshot, err := readEnrollmentAccess()
	if err != nil {
		fail(err)
		return
	}
	var device *enrollment.AccessDevice
	for index := range snapshot.access.Devices {
		candidate := &snapshot.access.Devices[index]
		if candidate.ID == request.DeviceID {
			device = candidate
			break
		}
	}
	if device == nil || device.Revision != request.Revision || device.SourceSHA256 != request.SourceSHA256 {
		fail(errors.New("enrollment projection changed or does not match this request"))
		return
	}
	state, err := enrollmentServerState()
	if err != nil {
		fail(err)
		return
	}
	ledger, err := readEnrollmentPeerLedger()
	if err != nil {
		fail(err)
		return
	}
	live, err := readEnrollmentLivePeers(ctx)
	if err != nil {
		fail(err)
		return
	}
	if err = a.validateEnrollmentOwnership(*device, ledger, live); err != nil {
		fail(err)
		return
	}
	base := a.cfg.LegacyReservedPorts
	if base == nil {
		base = a.cfg.ReservedPorts
	}
	for _, port := range snapshot.access.ControlPorts {
		for _, reserved := range base {
			if port.Port == reserved {
				fail(errors.New("enrollment controller port belongs to an existing service"))
				return
			}
		}
	}
	claimedControls, claimedUDPControls := map[int]bool{}, map[int]bool{}
	for _, port := range ledger.ControlPorts {
		claimedControls[port.Port] = true
		if port.Network == "udp" {
			claimedUDPControls[port.Port] = true
		}
	}
	newControls, newUDPControls := map[int]bool{}, map[int]bool{}
	for _, port := range snapshot.access.ControlPorts {
		if port.Network == "udp" && claimedControls[port.Port] && !claimedUDPControls[port.Port] {
			fail(errors.New("new private UDP listener overlaps a controller"))
			return
		}
		if !claimedControls[port.Port] {
			newControls[port.Port] = true
			if port.Network == "udp" {
				newUDPControls[port.Port] = true
			}
		}
	}
	if len(newControls) != 0 {
		for _, other := range snapshot.access.Devices {
			for _, port := range other.Ports {
				if newControls[port.Port] {
					fail(errors.New("new enrollment control port belongs to a device or tombstone"))
					return
				}
			}
		}
		for _, other := range ledger.Devices {
			for _, port := range other.Ports {
				if newControls[port.Port] {
					fail(errors.New("new enrollment control port belongs to a device or tombstone"))
					return
				}
			}
		}
		for _, rule := range a.state.ForwardRules {
			for port := range newControls {
				if port >= rule.From && port <= rule.To {
					fail(errors.New("new enrollment control port belongs to a forwarding rule"))
					return
				}
			}
		}
		forwarded, readErr := collectEnrollmentForwardedPorts(ctx, a.cfg.NftTable, a.cfg.WANInterface, a.cfg)
		if readErr != nil {
			fail(readErr)
			return
		}
		for _, port := range forwarded {
			if newControls[port] {
				fail(errors.New("new enrollment control port is already forwarded by another owner"))
				return
			}
		}
		// RPC controllers already listen before the first enrollment claims them.
		// New wrapped listeners include UDP and must be unoccupied in both protocols.
		if len(newUDPControls) != 0 {
			listeners, readErr := collectListeners()
			if readErr != nil {
				fail(readErr)
				return
			}
			for _, listener := range listeners {
				if newUDPControls[listener.Port] {
					fail(errors.New("new enrollment control port has an existing listener"))
					return
				}
			}
		}
	}
	guardAccess, err := admittedEnrollmentAccess(snapshot.access)
	if err != nil {
		fail(err)
		return
	}
	if owned, exists := ledger.Devices[device.ID]; exists && owned.AppliedSourceSHA256 == device.SourceSHA256 && verifyEnrollmentPeerSnapshot(ctx, *device, live) == nil {
		if verifyEnrollmentGuard(ctx, a.cfg.WANInterface, enrollmentExpectedGuardRules(ctx, guardAccess, state.Paused, "")) == nil && verifyEnrollmentLegacyIngress(ctx, guardAccess, a.cfg.WANInterface, state.Paused, "") == nil && snapshot.current() {
			writeAdminJSON(w, 200, map[string]any{"ok": true, "device_id": device.ID, "revision": device.Revision, "source_sha256": device.SourceSHA256, "state": map[bool]string{true: "enabled", false: "stopped"}[device.Enabled && !device.Revoked], "peers_verified": true, "guards_verified": true, "server_paused": state.Paused})
			return
		}
	}
	if device.Enabled && (state.Paused || state.Emergency) {
		fail(errors.New("resume the stopped server before enabling an enrollment"))
		return
	}
	if _, exists := ledger.Devices[device.ID]; !exists {
		forwarded, readErr := collectEnrollmentForwardedPorts(ctx, a.cfg.NftTable, a.cfg.WANInterface, a.cfg)
		if readErr != nil {
			fail(readErr)
			return
		}
		for _, port := range device.Ports {
			for _, owned := range forwarded {
				if port.Port == owned {
					fail(errors.New("enrollment port is already forwarded by another owner"))
					return
				}
			}
		}
	}
	ledger.Devices[device.ID] = enrollmentPeerOwnership{Revision: device.Revision, Revoked: device.Revoked, Peers: device.Peers, Ports: device.Ports}
	ledger.ControlPorts = append([]enrollment.Port(nil), snapshot.access.ControlPorts...)
	if err = validateEnrollmentParents(enrollmentPeerStatePath()); err != nil {
		fail(err)
		return
	}
	body, err := json.Marshal(ledger)
	if err == nil {
		err = atomicWritePrivilegedState(enrollmentPeerStatePath(), append(body, '\n'))
	}
	if err != nil {
		fail(err)
		return
	}
	guardAccess, err = admittedEnrollmentAccess(snapshot.access)
	if err != nil {
		fail(err)
		return
	}
	if err = applyEnrollmentGuard(ctx, a.cfg.WANInterface, guardAccess, state.Paused, device.ID); err != nil {
		fail(err)
		return
	}
	if !snapshot.current() {
		fail(errors.New("enrollment changed before native peer application"))
		return
	}
	for index, peer := range device.Peers {
		args := []string{"set", peer.Interface, "peer", peer.PublicKey, "remove"}
		if device.Enabled && !device.Revoked {
			args = []string{"set", peer.Interface, "peer", peer.PublicKey, "allowed-ips", strings.Join(peer.AllowedIPs, ",")}
			if _, present := live[peer.Source+"/"+peer.PublicKey]; !present {
				path, cleanup, keyErr := enrollmentPSKFile(device.ID, index, peer)
				if keyErr != nil {
					fail(keyErr)
					return
				}
				defer cleanup()
				args = append(args, "preshared-key", path)
			}
		}
		if _, err = exec.CommandContext(ctx, peer.Source, args...).Output(); err != nil {
			fail(errors.New("native enrollment peer application failed"))
			return
		}
	}
	for _, peer := range device.Peers {
		for _, raw := range peer.AllowedIPs {
			ip, _, _ := net.ParseCIDR(raw)
			if err = updateEnrollmentLeaseAccess(ctx, ip, device.Enabled && !device.Revoked); err != nil {
				fail(err)
				return
			}
		}
	}
	live, err = readEnrollmentLivePeers(ctx)
	if err != nil {
		fail(err)
		return
	}
	if err = verifyEnrollmentPeerSnapshot(ctx, *device, live); err != nil {
		fail(err)
		return
	}
	if owner := enrollmentForwardingOwner.Load(); owner != nil {
		if err = owner.applyProtectedDMZ(); err != nil {
			fail(errors.New("protected forwarding could not exclude enrollment ports"))
			return
		}
	}
	if !snapshot.current() {
		fail(errors.New("enrollment changed during native reconciliation"))
		return
	}
	if err = applyEnrollmentLegacyIngress(ctx, guardAccess, a.cfg.WANInterface, state.Paused, ""); err != nil {
		fail(err)
		return
	}
	if err = applyEnrollmentGuard(ctx, a.cfg.WANInterface, guardAccess, state.Paused, ""); err != nil {
		rollback, stop := context.WithTimeout(context.Background(), 8*time.Second)
		rollbackErr := applyEnrollmentGuard(rollback, a.cfg.WANInterface, guardAccess, state.Paused, device.ID)
		stop()
		fail(errors.Join(err, rollbackErr))
		return
	}
	if !snapshot.current() {
		_ = applyEnrollmentGuard(ctx, a.cfg.WANInterface, guardAccess, true, device.ID)
		fail(errors.New("enrollment changed before guard acknowledgement"))
		return
	}
	owned := ledger.Devices[device.ID]
	owned.AppliedSourceSHA256 = device.SourceSHA256
	ledger.Devices[device.ID] = owned
	body, err = json.Marshal(ledger)
	if err == nil {
		err = atomicWritePrivilegedState(enrollmentPeerStatePath(), append(body, '\n'))
	}
	if err != nil || !snapshot.current() {
		rollback, stop := context.WithTimeout(context.Background(), 8*time.Second)
		rollbackErr := applyEnrollmentGuard(rollback, a.cfg.WANInterface, guardAccess, state.Paused, device.ID)
		stop()
		fail(errors.Join(errors.New("enrollment acknowledgement could not be committed"), err, rollbackErr))
		return
	}
	writeAdminJSON(w, 200, map[string]any{"ok": true, "device_id": device.ID, "revision": device.Revision, "source_sha256": device.SourceSHA256, "state": map[bool]string{true: "enabled", false: "stopped"}[device.Enabled && !device.Revoked], "peers_verified": true, "guards_verified": true})
}

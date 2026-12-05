package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"router-vpn/internal/enrollment"
)

const enrollmentWrappedRefresh = "wrapped-quic-v1"

var enrollmentNaiveSite = regexp.MustCompile(`(?m)^https://:([0-9]+) \{$`)

// Upgrade only the known issued layout. Copy its complete authenticated route,
// including the private-egress ACL, rather than generating new credentials.
func enrollmentWrappedCandidate(original enrollmentCompiled, port int) (enrollmentCompiled, bool, error) {
	var result enrollmentCompiled
	body, err := json.Marshal(original)
	if err != nil || json.Unmarshal(body, &result) != nil {
		return result, false, errors.New("cannot copy issued native source")
	}
	naive := result.Families["naive"]
	transports := result.Families["sing-box"]
	ni, si := -1, -1
	for i, job := range naive {
		if job.ID == "https" && job.Engine == "caddy" && job.Config == "Caddyfile" {
			if ni >= 0 {
				return result, false, errors.New("ambiguous issued Naive source")
			}
			ni = i
		}
	}
	for i, job := range transports {
		if job.ID == "transports" && job.Engine == "sing-box" {
			if si >= 0 {
				return result, false, errors.New("ambiguous issued transport source")
			}
			si = i
		}
	}
	if ni < 0 || si < 0 {
		return result, false, errors.New("issued wrapped transport source is unavailable")
	}
	caddyBytes, err := base64.StdEncoding.Strict().DecodeString(naive[ni].Files["Caddyfile"])
	if err != nil {
		return result, false, errors.New("issued Naive source is invalid")
	}
	caddy := string(caddyBytes)
	// New seventeen-port issuances already declare the private listener in the
	// immutable access source. Never allocate or publish another reservation.
	if strings.Contains(caddy, "quic_max_udp_payload") {
		for _, p := range naive[ni].Ports {
			if p.Network != "udp" || p.Bind != "127.0.0.1" {
				continue
			}
			option := fmt.Sprintf("servers 127.0.0.1:%d {", p.Port)
			if !strings.Contains(caddy, option) || !strings.Contains(caddy, "quic_max_udp_payload 1200\n") {
				continue
			}
			for _, claim := range original.Ports {
				if claim == p {
					return result, false, nil
				}
			}
		}
		return result, false, errors.New("issued wrapped listener has no immutable reservation")
	}
	if port < 32000 || port > 33999 {
		return result, false, errors.New("invalid private wrapped listener reservation")
	}
	prefix := "{\n admin off\n auto_https off\n order forward_proxy before file_server\n"
	if !strings.HasPrefix(caddy, prefix) {
		return result, false, errors.New("unsupported issued Naive header")
	}
	rest := caddy[len(prefix):]
	if strings.HasPrefix(rest, " \n") {
		rest = rest[2:]
	}
	if !strings.HasPrefix(rest, "}\n") {
		return result, false, errors.New("unsupported issued Naive options")
	}
	public := rest[2:]
	match := enrollmentNaiveSite.FindStringSubmatchIndex(public)
	if match == nil || match[0] != 0 {
		return result, false, errors.New("issued Naive listener is unavailable")
	}
	publicPort, err := strconv.Atoi(public[match[2]:match[3]])
	if err != nil || publicPort == port {
		return result, false, errors.New("invalid issued Naive listener")
	}
	start := fmt.Sprintf("https://:%d {\n tls cert.pem key.pem\n route {\n", publicPort)
	if !strings.HasPrefix(public, start) {
		return result, false, errors.New("unsupported issued Naive route")
	}
	endMarker := "\n  respond \"Not found\" 404\n }\n}\n"
	end := strings.Index(public[len(start):], endMarker)
	if end < 0 {
		return result, false, errors.New("issued Naive route is incomplete")
	}
	end += len(start) + len(endMarker)
	site := public[:end]
	if !strings.Contains(site, "forward_proxy") || strings.Contains(site, "\n bind ") {
		return result, false, errors.New("issued Naive authentication route is unsupported")
	}
	declared := map[string]bool{}
	for _, p := range naive[ni].Ports {
		if p.Port == publicPort && p.Bind == "::" {
			declared[p.Network] = true
		}
		if p.Port == port {
			return result, false, errors.New("private listener overlaps an issued listener")
		}
	}
	if !declared["tcp"] || !declared["udp"] {
		return result, false, errors.New("issued Naive listener reservations changed")
	}
	privateSite := strings.Replace(site, fmt.Sprintf("https://:%d {\n", publicPort), fmt.Sprintf("https://:%d {\n bind 127.0.0.1\n", port), 1)
	newCaddy := prefix + fmt.Sprintf(" servers 127.0.0.1:%d {\n  quic_max_udp_payload 1200\n }\n}\n", port) + public + "\n" + privateSite
	naive[ni].Files["Caddyfile"] = base64.StdEncoding.EncodeToString([]byte(newCaddy))
	for _, network := range []string{"tcp", "udp"} {
		naive[ni].Ports = append(naive[ni].Ports, enrollment.Port{Network: network, Bind: "127.0.0.1", Port: port})
	}
	configName := transports[si].Config
	config, err := base64.StdEncoding.Strict().DecodeString(transports[si].Files[configName])
	var server map[string]any
	if err != nil || json.Unmarshal(config, &server) != nil {
		return result, false, errors.New("issued SS source is invalid")
	}
	inbounds, _ := server["inbounds"].([]any)
	tag := ""
	for _, value := range inbounds {
		inbound, _ := value.(map[string]any)
		if inbound["type"] != "shadowsocks" {
			continue
		}
		if tag != "" || inbound["method"] != "2022-blake3-aes-256-gcm" {
			return result, false, errors.New("ambiguous issued SS2022 receiver")
		}
		tag, _ = inbound["tag"].(string)
		if tag == "" {
			return result, false, errors.New("issued SS2022 tag is unavailable")
		}
	}
	if tag == "" {
		return result, false, errors.New("issued SS2022 receiver is unavailable")
	}
	directs := 0
	for _, value := range valueArray(server["outbounds"]) {
		o, _ := value.(map[string]any)
		if o["type"] == "direct" && o["tag"] == "direct" {
			directs++
		}
	}
	if directs != 1 {
		return result, false, errors.New("issued direct egress changed")
	}
	route, ok := server["route"].(map[string]any)
	if !ok {
		if _, exists := server["route"]; exists {
			return result, false, errors.New("issued routing policy is invalid")
		}
		route = map[string]any{}
		server["route"] = route
	}
	rules := []any{}
	if value, exists := route["rules"]; exists {
		var valid bool
		rules, valid = value.([]any)
		if !valid {
			return result, false, errors.New("issued routing rules are invalid")
		}
	}
	for _, value := range rules {
		rule, _ := value.(map[string]any)
		inbound, _ := json.Marshal(rule["inbound"])
		cidr, _ := json.Marshal(rule["ip_cidr"])
		ports, _ := json.Marshal(rule["port"])
		wantedInbound, _ := json.Marshal([]string{tag})
		if string(inbound) == string(wantedInbound) && rule["network"] == "udp" && string(cidr) == `["127.0.0.1/32"]` && string(ports) == fmt.Sprintf("[%d]", publicPort) {
			return result, false, errors.New("issued loopback destination already has a routing rule")
		}
	}
	rule := map[string]any{"inbound": []string{tag}, "network": "udp", "ip_cidr": []string{"127.0.0.1/32"}, "port": []int{publicPort}, "action": "route", "outbound": "direct", "override_port": port}
	route["rules"] = append([]any{rule}, rules...)
	config, err = json.Marshal(server)
	if err != nil {
		return result, false, err
	}
	transports[si].Files[configName] = base64.StdEncoding.EncodeToString(append(config, '\n'))
	naive[ni].SourceSHA256 = enrollment.DigestJob(naive[ni])
	transports[si].SourceSHA256 = enrollment.DigestJob(transports[si])
	result.Families["naive"], result.Families["sing-box"] = naive, transports
	return result, true, nil
}

func valueArray(value any) []any { items, _ := value.([]any); return items }

// The existing hash-pinned native refresh journal owns the compiled-file swap.
// Publishing/ACKing the private reservation must precede that swap.
func (m *enrollmentManager) finishWrappedRefresh(ctx context.Context, record *enrollmentRecord) error {
	if record.NativeRefreshKind != enrollmentWrappedRefresh {
		return nil
	}
	if !m.loopbackUDPReservations {
		return errors.New("wrapped migration awaits the compatible network owner")
	}
	if err := m.persist(); err != nil {
		return err
	}
	if err := m.bridge(ctx, record); err != nil {
		return err
	}
	return m.commitNativeRefresh(record)
}

func (m *enrollmentManager) refreshWrappedQUIC(ctx context.Context) map[string]error {
	errorsByID := map[string]error{}
	needed := false
	for _, record := range m.registry.Devices {
		needed = needed || !record.Access.Revoked && !record.Retired && (!record.WrappedQUICApplied || record.NativeRefreshKind == enrollmentWrappedRefresh)
	}
	if !needed {
		return errorsByID
	}
	occupied, err := m.occupied(ctx)
	if err != nil || !m.loopbackUDPReservations {
		for _, record := range m.registry.Devices {
			if record.NativeRefreshKind == enrollmentWrappedRefresh {
				errorsByID[record.Access.ID] = errors.New("prepared native update awaits its compatible reserved network owner")
			}
		}
		return errorsByID
	}
	for i := range m.registry.Devices {
		record := &m.registry.Devices[i]
		if record.Access.Revoked || record.Retired {
			continue
		}
		if record.NativeRefreshKind == enrollmentWrappedRefresh {
			if err := m.finishWrappedRefresh(ctx, record); err != nil {
				errorsByID[record.Access.ID] = err
			}
			continue
		}
		if record.WrappedQUICApplied {
			continue
		}
		if record.TLSRefreshSHA256 != "" {
			if err := m.commitTLSRefresh(record); err != nil {
				errorsByID[record.Access.ID] = err
				continue
			}
		}
		compiled, err := m.compiled(record.Access.ID)
		if err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		candidate, changed, err := enrollmentWrappedCandidate(compiled, 32000)
		if err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		if !changed {
			record.WrappedQUICApplied = true
			if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
				record.WrappedQUICApplied = false
				errorsByID[record.Access.ID] = err
			}
			continue
		}
		port := record.NaiveWrappedPort
		if port == 0 {
			port, err = enrollmentFreePort(32000, 33999, occupied)
		}
		if err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		if port != 32000 {
			candidate, _, err = enrollmentWrappedCandidate(compiled, port)
		}
		if err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		revisions := copyEnrollmentRevisions(record.NativeRevisions)
		for _, family := range []string{"sing-box", "naive"} {
			if revisions[family] >= ^uint64(0)-record.Access.Revision {
				err = errors.New("native enrollment revision overflow")
				break
			}
			revisions[family]++
		}
		if err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		path := filepath.Join(m.state, "private/devices", record.Access.ID, "tls-refresh.json")
		if err = enrollmentWrite(path, candidate); err != nil {
			errorsByID[record.Access.ID] = err
			continue
		}
		body, readErr := enrollmentRead(path, 32<<20)
		if readErr != nil {
			errorsByID[record.Access.ID] = readErr
			continue
		}
		sum := sha256.Sum256(body)
		before := *record
		beforeVersion := m.registry.Version
		// A legacy manager must refuse this private schema, not silently discard
		// reservations while continuing to run the migrated native jobs.
		m.registry.Version = 2
		record.NaiveWrappedPort, record.NativeRefreshKind = port, enrollmentWrappedRefresh
		record.TLSRefreshSHA256, record.TLSRefreshRevisions = hex.EncodeToString(sum[:]), revisions
		if err = enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
			*record = before
			m.registry.Version = beforeVersion
			errorsByID[record.Access.ID] = err
			continue
		}
		occupied[port] = true
		if err = m.finishWrappedRefresh(ctx, record); err != nil {
			errorsByID[record.Access.ID] = err
		}
	}
	return errorsByID
}

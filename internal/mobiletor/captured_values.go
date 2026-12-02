package mobiletor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"router-vpn/internal/mobilemultihop"
)

// SelectedDNS is the immutable resolver selected by the common Tor policy.
// It grants neither a native route nor evidence that a DNS query succeeded.
type SelectedDNS struct {
	Mode       string `json:"mode"`
	Transport  string `json:"transport"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name,omitempty"`
	Path       string `json:"path,omitempty"`
}

// PredecessorProofKind distinguishes authenticated Router control from the
// selected ordinary provider's public-address proof. Neither grants the other
// kind's private DNS, server-execution or protection authority.
type PredecessorProofKind string

const (
	RouterPredecessorProofKind   PredecessorProofKind = "router-private-agent"
	ExternalPredecessorProofKind PredecessorProofKind = "external-public-ip"
)

// EntryProof is emitted after the native owner authenticates its captured
// entry. It contains no credential and is separate from the Tor exit proof.
type EntryProof struct {
	EntryID     string               `json:"entry_id"`
	EntrySHA256 string               `json:"entry_sha256"`
	CheckedAt   time.Time            `json:"checked_at"`
	EntryKind   PredecessorProofKind `json:"entry_kind,omitempty"`
}

func (p *PredecessorProof) Kind() PredecessorProofKind {
	if p == nil {
		return ""
	}
	return RouterPredecessorProofKind
}

// NodeID exposes only the public identity used by the private server registry.
func (p *PredecessorProof) NodeID() string {
	if p == nil {
		return ""
	}
	return p.node
}

func capturedHex(value string, bytes int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == bytes && hex.EncodeToString(decoded) == value
}

func capturedDigest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func selectedDNSMetadata(profile, selected map[string]any) (SelectedDNS, error) {
	encoded, err := json.Marshal(selected)
	if err != nil {
		return SelectedDNS{}, err
	}
	numbers, err := profileObject(string(encoded), 16<<10)
	if err != nil {
		return SelectedDNS{}, err
	}
	port, err := profileInteger(numbers, "server_port", 0)
	if err != nil || port < 1 || port > 65535 {
		return SelectedDNS{}, errors.New("Tor selected resolver lost its exact port")
	}
	dns := SelectedDNS{Mode: profileString(profile, "dns_mode"), Transport: profileString(selected, "type"), Address: profileString(selected, "server"), Port: port, Path: profileString(selected, "path")}
	if tls, ok := selected["tls"].(map[string]any); ok {
		dns.ServerName = profileString(tls, "server_name")
	}
	return dns, nil
}

// Only application DNS uses the group. The first explicitly chosen member
// remains the bootstrap transport, independently attached to the underlay.
func torParallelDNS(profile map[string]any) ([]mobilemultihop.DNSUpstream, error) {
	members, enabled, err := mobilemultihop.ParallelDNSUpstreams(profile)
	if err != nil || !enabled {
		return nil, err
	}
	first := members[0]
	port, err := profileInteger(profile, "dns_port", 0)
	if err != nil || profile["dns_mode"] != "custom" || profile["dns_host"] != first.Host ||
		profile["dns_protocol"] != first.Protocol || port != first.Port || profileString(profile, "dns_server_name") != first.ServerName ||
		profileString(profile, "dns_path") != first.Path || profile["dns_bootstrap"] != nil {
		return nil, errors.New("Tor parallel DNS requires the exact first Custom resolver for bootstrap")
	}
	for _, member := range members {
		ip, _ := netip.ParseAddr(member.Host)
		if profile["ipv6_mode"] == "off" && ip.Is6() {
			return nil, errors.New("Tor IPv6 resolver requires IPv6 enabled")
		}
		fields := map[string]any{"dns_mode": "custom", "dns_protocol": member.Protocol, "dns_host": member.Host,
			"dns_port": json.Number(strconv.Itoa(member.Port)), "dns_server_name": member.ServerName, "dns_path": member.Path}
		if _, _, err := torSelectedDNS(fields, nil, false); err != nil {
			return nil, err
		}
	}
	return members, nil
}

type torServerDNS struct {
	SelectedDNS
	Upstreams []mobilemultihop.DNSUpstream `json:"upstreams,omitempty"`
}

func captureTorServerDNS(profile map[string]any, primary SelectedDNS) (torServerDNS, error) {
	members, err := torParallelDNS(profile)
	return torServerDNS{primary, members}, err
}

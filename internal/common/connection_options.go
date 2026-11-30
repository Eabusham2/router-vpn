package common

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DNSUpstream is an explicit resolver, never an inferred fallback. Literal
// addresses keep bootstrap traffic on the same already captured VPN path.
type DNSUpstream struct {
	Protocol   string `json:"protocol"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name,omitempty"`
	Path       string `json:"path,omitempty"`
}

func ValidateDNSUpstreams(upstreams []DNSUpstream, enabled bool) error {
	if len(upstreams) > 4 || enabled && len(upstreams) < 2 {
		return errors.New("parallel DNS requires two to four explicit resolvers")
	}
	seen := make(map[string]bool)
	for _, upstream := range upstreams {
		address, err := netip.ParseAddr(upstream.Host)
		if err != nil || address.IsUnspecified() || address.IsMulticast() || address.IsLoopback() || address.Is4In6() || address.Zone() != "" || address.String() != upstream.Host {
			return errors.New("DNS resolver must be a literal unicast IPv4 or IPv6 address")
		}
		if upstream.Port < 1 || upstream.Port > 65535 {
			return errors.New("DNS resolver port must be 1–65535")
		}
		switch upstream.Protocol {
		case "udp", "tcp":
			if upstream.ServerName != "" || upstream.Path != "" {
				return errors.New("plain DNS has no TLS name or HTTP path")
			}
		case "tls", "https", "h3":
			if upstream.ServerName == "" || strings.ContainsAny(upstream.ServerName, ":/\\ \t\r\n") {
				return errors.New("encrypted DNS requires its TLS server name")
			}
			if upstream.Protocol == "tls" && upstream.Path != "" {
				return errors.New("DNS over TLS has no HTTP path")
			}
			if upstream.Protocol != "tls" && (!strings.HasPrefix(upstream.Path, "/") || strings.ContainsAny(upstream.Path, "\r\n#")) {
				return errors.New("encrypted HTTP DNS requires an absolute query path")
			}
		default:
			return errors.New("DNS protocol must be udp, tcp, tls, https or h3")
		}
		key := fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s", upstream.Protocol, upstream.Host, upstream.Port, upstream.ServerName, upstream.Path)
		if seen[key] {
			return errors.New("parallel DNS cannot contain duplicate resolvers")
		}
		seen[key] = true
	}
	return nil
}

func ModeHasQuantumResistance(mode string) bool {
	switch mode {
	case "wg-pq", "awg2-pq", "reality-pq-vision", "reality-xhttp", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg":
		return true
	}
	return false
}

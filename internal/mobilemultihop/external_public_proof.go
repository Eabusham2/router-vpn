package mobilemultihop

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// ProveExternalPublicIP verifies the selected ordinary external address through
// one caller-owned native route. The literal HTTPS service is an address proof,
// not a DNS resolver or permission to use the ordinary network. The caller must
// capture its route owner before this call and reject a retired owner afterward.
// The synchronous HTTP primitive retains dial, TLS, IO and close completion;
// cancellation cannot leave an abandoned socket or produce a successful proof.
func ProveExternalPublicIP(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, expected string) error {
	return proveExternalPublicIP(parent, dial, tag, expected, nil)
}

// A private TLS-root seam allows isolated encrypted peers in package tests.
// Shipping callers cannot supply alternate roots or skip certificate checks.
func proveExternalPublicIP(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, expected string, testTLS *tls.Config) error {
	if !externalPublicIP(expected) {
		return errors.New("external public proof has no captured route and selected address")
	}
	address, err := observePublicTrace(parent, dial, tag, "1.1.1.1", testTLS)
	if err != nil {
		return err
	}
	if address.String() != expected {
		return errors.New("the actual external public address differs from the selected exit")
	}
	return nil
}

// ObservePairedPublicIP runs after the paired private node is authenticated.
// A saved address pins the required family and result. An unpinned node may
// use either family, but still needs a public address from its owned route.
func ObservePairedPublicIP(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, expected string) (string, error) {
	return observePairedPublicIP(ctx, dial, tag, expected, nil)
}

func pairedExitPin(profile map[string]any) (string, error) {
	if profile == nil {
		return "", errors.New("paired final profile is missing")
	}
	value := profile["public_ip"]
	if value == nil {
		return "", nil
	}
	pin, ok := value.(string)
	if !ok {
		return "", errors.New("invalid paired public exit address")
	}
	return canonicalPairedExitPin(pin)
}

// PublicExitWitnessSocket limits privileged final-proof dials to the literal
// HTTPS witnesses for the two address families.
func PublicExitWitnessSocket(address string) bool {
	return address == "1.1.1.1:443" || address == "[2606:4700:4700::1111]:443"
}

func nodeExitPin(node *NodeProfile) (string, error) {
	if node == nil {
		return "", errors.New("paired final profile is missing")
	}
	return pairedExitPin(node.profile)
}

func canonicalPairedExitPin(pin string) (string, error) {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return "", nil
	}
	address, err := netip.ParseAddr(pin)
	if err != nil || !externalPublicIP(address.String()) {
		return "", errors.New("invalid paired public exit address")
	}
	return address.String(), nil
}

func observePairedPublicIP(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, expected string, testTLS *tls.Config) (string, error) {
	return observeComparisonPublicIP(ctx, dial, tag, "https://1.1.1.1/cdn-cgi/trace", expected, testTLS)
}

func observeComparisonPublicIP(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, target, expected string, testTLS *tls.Config) (string, error) {
	var origins []string
	switch target {
	case "https://1.1.1.1/cdn-cgi/trace":
		origins = []string{"1.1.1.1", "[2606:4700:4700::1111]"}
	case "https://1.0.0.1/cdn-cgi/trace":
		origins = []string{"1.0.0.1", "[2606:4700:4700::1001]"}
	default:
		return "", errors.New("unknown public exit witness")
	}
	expected, err := canonicalPairedExitPin(expected)
	if err != nil {
		return "", err
	}
	if expected != "" {
		if strings.Contains(expected, ":") {
			origins = origins[1:]
		} else {
			origins = origins[:1]
		}
	}
	if ctx == nil || dial == nil || !exactID.MatchString(tag) {
		return "", errors.New("paired public proof has no captured route")
	}
	var failure error
	for _, origin := range origins {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		address, err := observePublicTrace(probe, dial, tag, origin, testTLS)
		cancel()
		if err != nil {
			failure = err
			continue
		}
		if expected != "" && address.String() != expected {
			return "", errors.New("the public address observed through the tunnel differs from the paired exit")
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return address.String(), nil
	}
	return "", failure
}

func observePublicTrace(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), tag, origin string, testTLS *tls.Config) (netip.Addr, error) {
	if parent == nil || parent.Err() != nil || dial == nil || !exactID.MatchString(tag) {
		return netip.Addr{}, errors.New("public proof has no captured route")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return netip.Addr{}, errors.New("external proof nonce unavailable")
	}
	data, err := externalProofHTTP(parent, dial, tag, "https://"+origin+"/cdn-cgi/trace?routervpn_proof="+hex.EncodeToString(nonce[:]), "", testTLS)
	if err != nil {
		return netip.Addr{}, err
	}
	if parent.Err() != nil {
		return netip.Addr{}, errors.New("external public proof was canceled before adoption")
	}
	return publicTraceAddress(data)
}

package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"router-vpn/internal/enrollment"
	"router-vpn/internal/multihoprelay"
)

var enrollmentRelayOwner struct {
	sync.Mutex
	manager *multihoprelay.Manager
}

func updateEnrollmentLeaseAccess(ctx context.Context, peerIP net.IP, enabled bool) error {
	peer, ok := netip.AddrFromSlice(peerIP)
	if !ok {
		return errors.New("invalid enrolled lease peer")
	}
	enrollmentRelayOwner.Lock()
	manager := enrollmentRelayOwner.manager
	enrollmentRelayOwner.Unlock()
	if manager == nil {
		return nil
	}
	if enabled {
		return manager.PermitPeer(peer.Unmap())
	}
	return manager.RevokePeer(ctx, peer.Unmap())
}

func (s *server) clientTokensForIP(ip net.IP) []string {
	tokens := []string{s.cfg.Token} // Explicit compatibility for legacy bundles.
	body, err := enrollmentRead(getenv("ROUTER_VPN_ENROLLMENT_ACCESS", "/var/lib/router-vpn-enrollment-access/access.json"), 4<<20)
	var access enrollment.Access
	if err != nil || json.Unmarshal(body, &access) != nil || enrollment.ValidateAccess(access) != nil {
		return tokens
	}
	proxyOrigin := s.enrollmentProxyOrigin(ip)
	for _, device := range access.Devices {
		if !device.Enabled || !device.Published || device.Revoked {
			continue
		}
		if proxyOrigin {
			tokens = append(tokens, device.Token)
			continue
		}
		for _, peer := range device.Peers {
			for _, raw := range peer.AllowedIPs {
				address, _, err := net.ParseCIDR(raw)
				if err == nil && address.Equal(ip) {
					tokens = append(tokens, device.Token)
				}
			}
		}
	}
	return tokens
}

// A proxy terminates on this server before dialing its private node API. The
// origin must be a private or loopback address actually owned by the server,
// never a client-supplied X-Forwarded-For or an arbitrary private source.
func enrollmentOwnedProxyOrigin(ip net.IP, addresses []net.Addr) bool {
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return false
	}
	for _, address := range addresses {
		owned, _, err := net.ParseCIDR(address.String())
		if err == nil && owned.Equal(ip) {
			return true
		}
	}
	return false
}

func (s *server) enrollmentProxyOrigin(ip net.IP) bool {
	addresses, err := net.InterfaceAddrs()
	return err == nil && enrollmentOwnedProxyOrigin(ip, addresses)
}

func (s *server) clientPhysicalPeer(r *http.Request) (net.IP, error) {
	if ip, err := s.tunnelPeer(r); err == nil {
		return ip, nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if s.enrollmentProxyOrigin(ip) {
		return ip, nil
	}
	return nil, errors.New("source is neither a tunnel peer nor a server-owned proxy origin")
}

func (s *server) enrolledLogicalPeer(token string, physical net.IP) (net.IP, error) {
	if token == s.cfg.Token {
		return physical, nil
	}
	body, err := enrollmentRead(getenv("ROUTER_VPN_ENROLLMENT_ACCESS", "/var/lib/router-vpn-enrollment-access/access.json"), 4<<20)
	var access enrollment.Access
	if err != nil || json.Unmarshal(body, &access) != nil || enrollment.ValidateAccess(access) != nil {
		return nil, errors.New("enrollment access changed")
	}
	for _, device := range access.Devices {
		if device.Enabled && device.Published && !device.Revoked && subtle.ConstantTimeCompare([]byte(token), []byte(device.Token)) == 1 {
			if s.enrollmentProxyOrigin(physical) {
				logical, _, err := net.ParseCIDR(device.Peers[0].AllowedIPs[0])
				return logical, err
			}
			for _, peer := range device.Peers {
				for _, raw := range peer.AllowedIPs {
					address, _, _ := net.ParseCIDR(raw)
					if address.Equal(physical) {
						return physical, nil
					}
				}
			}
		}
	}
	return nil, errors.New("enrollment token has no current source owner")
}

func (s *server) clientRequestToken(r *http.Request) (string, net.IP, error) {
	ip, err := s.clientPhysicalPeer(r)
	if err != nil {
		return "", nil, err
	}
	for _, token := range s.clientTokensForIP(ip) {
		if token != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1 {
			logical, err := s.enrolledLogicalPeer(token, ip)
			return token, logical, err
		}
	}
	return "", nil, errors.New("bad or revoked enrollment token")
}

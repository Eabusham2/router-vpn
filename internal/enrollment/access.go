package enrollment

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
)

// MaxControlPorts includes the management listeners and one private TCP/UDP
// listener pair for each durable enrollment, including retired identities.
const MaxControlPorts = 32 + 2*256

// Access is the only enrollment projection visible to router-agent. It never
// contains a client private key or an engine's server configuration.
type Access struct {
	Version      int            `json:"version"`
	ControlPorts []Port         `json:"control_ports"`
	Devices      []AccessDevice `json:"devices"`
}

type AccessDevice struct {
	ID           string                       `json:"id"`
	Revision     uint64                       `json:"revision"`
	Enabled      bool                         `json:"enabled"`
	Published    bool                         `json:"published"`
	Revoked      bool                         `json:"revoked"`
	Token        string                       `json:"token"`
	Peers        []Peer                       `json:"peers"`
	Ports        []Port                       `json:"ports"`
	SourceSHA256 string                       `json:"source_sha256"`
	ProfileID    string                       `json:"profile_id,omitempty"`
	NodeID       string                       `json:"node_id,omitempty"`
	Endpoint     string                       `json:"endpoint,omitempty"`
	RouterAPI    string                       `json:"router_api,omitempty"`
	RawSources   map[string]map[string]string `json:"raw_sources,omitempty"`
}

type Peer struct {
	Source             string   `json:"source"`
	Interface          string   `json:"interface"`
	PublicKey          string   `json:"public_key"`
	AllowedIPs         []string `json:"allowed_ips"`
	PresharedKeySHA256 string   `json:"preshared_key_sha256"`
	PQ                 bool     `json:"pq"`
}

func DigestAccessDevice(device AccessDevice) string {
	device.SourceSHA256 = ""
	body, _ := json.Marshal(device)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func ValidateAccess(access Access) error {
	if access.Version != Version || len(access.Devices) > 256 || len(access.ControlPorts) > MaxControlPorts {
		return errors.New("unsupported enrollment access projection")
	}
	controls := map[struct {
		network string
		port    int
	}]bool{}
	for _, port := range access.ControlPorts {
		ip := net.ParseIP(port.Bind)
		key := struct {
			network string
			port    int
		}{port.Network, port.Port}
		if (port.Network != "tcp" && port.Network != "udp") || ip == nil || !ip.IsLoopback() || port.Port < 1024 || port.Port > 65535 || controls[key] {
			return errors.New("invalid enrollment control listener reservation")
		}
		controls[key] = true
	}
	ids, keys, addresses, tokens := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, device := range access.Devices {
		if !ValidDeviceID(device.ID) || ids[device.ID] || device.Revision == 0 || device.SourceSHA256 != DigestAccessDevice(device) || len(device.Token) < 32 || len(device.Token) > 256 || tokens[device.Token] || strings.IndexFunc(device.Token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 || len(device.Peers) != 4 || len(device.Ports) > 64 || len(device.Ports) == 0 || device.Published && !device.Enabled || device.Revoked && (device.Enabled || device.Published) {
			return errors.New("invalid enrollment access identity or lifecycle")
		}
		ids[device.ID] = true
		tokens[device.Token] = true
		if len(device.RawSources) != 0 || device.ProfileID != "" || device.NodeID != "" || device.Endpoint != "" || device.RouterAPI != "" {
			if device.ProfileID != "home-"+device.ID || len(device.NodeID) != 64 || device.Endpoint == "" || len(device.Endpoint) > 253 || device.RouterAPI == "" || len(device.RawSources) == 0 || len(device.RawSources) > 64 {
				return errors.New("invalid issued enrollment source metadata")
			}
			if decoded, err := hex.DecodeString(device.NodeID); err != nil || len(decoded) != 32 || device.NodeID != strings.ToLower(device.NodeID) {
				return errors.New("invalid enrollment node proof identity")
			}
			for mode, files := range device.RawSources {
				if !jobID.MatchString(mode) || len(files) == 0 || len(files) > 32 {
					return errors.New("invalid enrollment raw source family")
				}
				for name, digest := range files {
					decoded, err := hex.DecodeString(digest)
					if !filename.MatchString(name) || strings.Contains(name, "..") || err != nil || len(decoded) != 32 || digest != strings.ToLower(digest) {
						return errors.New("invalid enrollment captured source digest")
					}
				}
			}
		}
		for _, peer := range device.Peers {
			key, err := base64.StdEncoding.Strict().DecodeString(peer.PublicKey)
			if err != nil || len(key) != 32 || keys[peer.PublicKey] || len(peer.AllowedIPs) != 2 || len(peer.PresharedKeySHA256) != 64 || !(peer.Source == "wg" && peer.Interface == "wg0" || peer.Source == "awg" && peer.Interface == "awg0") {
				return errors.New("invalid enrollment peer")
			}
			keys[peer.PublicKey] = true
			families := map[int]bool{}
			for _, raw := range peer.AllowedIPs {
				ip, network, err := net.ParseCIDR(raw)
				if err != nil || !network.IP.Equal(ip) || ip.IsUnspecified() || ip.IsLoopback() || addresses[raw] {
					return errors.New("invalid or overlapping enrollment peer address")
				}
				ones, bits := network.Mask.Size()
				if ones != bits || bits != 32 && bits != 128 {
					return errors.New("enrollment peers require exact host routes")
				}
				if families[bits] {
					return errors.New("enrollment peer needs one IPv4 and one IPv6 host route")
				}
				families[bits] = true
				addresses[raw] = true
			}
		}
		for _, port := range device.Ports {
			if (port.Network != "tcp" && port.Network != "udp") || net.ParseIP(port.Bind) == nil || port.Port < 1024 || port.Port > 65535 {
				return errors.New("invalid enrollment listener reservation")
			}
		}
	}
	return nil
}

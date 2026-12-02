package mobilemultihop

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"

	"router-vpn/internal/multihoprelay"
	"router-vpn/internal/nativeopenvpn"
)

const registeredImportKind = "routervpn-node-chain-registered-external-v1"

var errRegisteredImport = errors.New("registered member requires its complete original external transport and selected policy")

type registeredImportRecord struct {
	Kind       string                         `json:"kind"`
	Config     string                         `json:"config"`
	Capture    string                         `json:"capture"`
	ServerPair *NodeChainOpenVPNServerPairing `json:"server_pair,omitempty"`
}
type registeredImportedCapture struct {
	input, mode, sourceSHA string
	selected               externalPolicyCapture
	policy                 *ExternalPolicy
	serverPair             *NodeChainOpenVPNServerPairing
}

func NodeChainExternalCandidateMode(mode string) bool { return externalOrdinaryProtocol(mode) }
func NodeChainRegisteredExternalMemberInput(config, capture string) (string, error) {
	return registeredExternalMemberInput(config, capture, nil)
}
func registeredExternalMemberInput(config, capture string, pair *NodeChainOpenVPNServerPairing) (string, error) {
	raw, e := json.Marshal(registeredImportRecord{registeredImportKind, config, capture, pair})
	if e != nil || len(raw) > NodeChainInputLimit {
		return "", errRegisteredImport
	}
	if _, e = parseRegisteredImport(string(raw)); e != nil {
		return "", e
	}
	return string(raw), nil
}
func parseRegisteredImport(input string) (*registeredImportedCapture, error) {
	var record registeredImportRecord
	var s externalPolicyCapture
	if exactJSON([]byte(input), &record, NodeChainInputLimit) != nil || record.Kind != registeredImportKind || exactJSON([]byte(record.Capture), &s, 8<<20) != nil ||
		s.Schema != 1 || !externalOrdinaryProtocol(s.Protocol) || s.Profile == nil || s.Profile["node_kind"] != "external" || s.Profile["id"] != s.ExitID ||
		s.Entry != nil || s.EntryTag != "" || s.PredecessorConfig != "" || s.Execution != nil || record.ServerPair != nil && s.Protocol != "openvpn" {
		return nil, errRegisteredImport
	}
	raw, e := json.Marshal(record)
	if e != nil || string(raw) != input {
		return nil, errRegisteredImport
	}
	for _, key := range []string{"node_proof_id", "router_api", "api_token"} {
		if v := s.Profile[key]; v != nil && v != "" {
			return nil, errRegisteredImport
		}
	}
	// Home belongs to the eventual original entry. The single-transport compiler receives a closed transport projection; final composition restores that exact selected policy.
	transport := s
	if dns := predecessorText(s.Profile, "dns_mode"); dns == "" || dns == "home" {
		transport.Profile = predecessorCopy(s.Profile)
		transport.Profile["dns_mode"] = "rescue"
		delete(transport.Profile, "dns_parallel")
		delete(transport.Profile, "dns_upstreams")
		transport.DNSBootstrap = nil
	}
	transportRaw, e := json.Marshal(transport)
	if e != nil {
		return nil, e
	}
	policy, e := NewExternalPolicy(record.Config, string(transportRaw))
	if e != nil {
		return nil, e
	}
	m := &registeredImportedCapture{input: input, sourceSHA: externalDigest(raw), mode: s.Protocol, selected: s, policy: policy, serverPair: record.ServerPair}
	return m, m.validate()
}
func (m *registeredImportedCapture) validate() error {
	if m == nil || m.policy == nil || m.policy.capture.Protocol != m.mode || m.selected.Protocol != m.mode || m.policy.capture.ExitID != m.selected.ExitID || externalDigest([]byte(m.input)) != m.sourceSHA {
		return errRegisteredImport
	}
	seal, _, e := m.policy.desktopCaptureSeal()
	if e != nil || seal != m.policy.desktopSeal {
		return errRegisteredImport
	}
	return nil
}

func (m *registeredImportedCapture) closure() (*externalPredecessor, error) {
	if e := m.validate(); e != nil {
		return nil, e
	}
	var g map[string]any
	if exactJSON([]byte(m.policy.Config()), &g, 4<<20) != nil {
		return nil, errRegisteredImport
	}
	c := &externalPredecessor{graph: g, nodes: map[string]map[string]any{}, resolvers: map[string]map[string]any{}, finalTag: ExternalFinalTag}
	for _, family := range []string{"endpoints", "outbounds"} {
		rows, _ := g[family].([]any)
		for _, row := range rows {
			v, _ := row.(map[string]any)
			tag := predecessorText(v, "tag")
			if tag == "" || c.nodes[tag] != nil {
				return nil, errRegisteredImport
			}
			c.nodes[tag] = v
		}
	}
	c.final = c.nodes[c.finalTag]
	in, _ := g["inbounds"].([]any)
	if len(in) != 1 || c.final == nil {
		return nil, errRegisteredImport
	}
	c.tun, _ = in[0].(map[string]any)
	if c.tun["type"] != "tun" {
		return nil, errRegisteredImport
	}
	dns, _ := g["dns"].(map[string]any)
	servers, _ := dns["servers"].([]any)
	for _, raw := range servers {
		v, _ := raw.(map[string]any)
		tag := predecessorText(v, "tag")
		if tag == "" || c.resolvers[tag] != nil {
			return nil, errRegisteredImport
		}
		c.resolvers[tag] = v
	}
	route, _ := g["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	for _, raw := range rules {
		v, _ := raw.(map[string]any)
		if v["action"] == "reject" {
			c.restrictions = append(c.restrictions, v)
		}
	}
	return c, nil
}

func graphTransportKeys(c *externalPredecessor) (string, string, error) {
	var client, server string
	endpoints, _ := c.graph["endpoints"].([]any)
	for _, raw := range endpoints {
		v, _ := raw.(map[string]any)
		private, ok := v["private_key"].(string)
		if !ok {
			continue
		}
		bytes, e := base64.StdEncoding.Strict().DecodeString(private)
		if e != nil {
			return "", "", nodeChainError
		}
		key, e := ecdh.X25519().NewPrivateKey(bytes)
		clear(bytes)
		peers, _ := v["peers"].([]any)
		if e != nil || client != "" || len(peers) != 1 {
			return "", "", nodeChainError
		}
		peer, _ := peers[0].(map[string]any)
		client = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		server = predecessorText(peer, "public_key")
		if !nodeChainCanonicalPeer(server) || server == client {
			return "", "", nodeChainError
		}
		// Local and registered workers own independent device identities. All remote policy, including the peer and cover transports, is committed below.
		delete(v, "private_key")
		delete(v, "address")
		delete(peer, "pre_shared_key")
		if v["type"] == PQType {
			pq, ok := v["pq"].(map[string]any)
			if !ok {
				return "", "", nodeChainError
			}
			delete(pq, "secret")
			delete(pq, "public")
		}
	}
	return client, server, nil
}
func graphTransportSHA(c *externalPredecessor, mode string) (string, string, string, error) {
	a, b, e := graphTransportKeys(c)
	if e != nil {
		return "", "", "", e
	}
	raw, e := json.Marshal([]any{"routervpn-registered-transport-v1", mode, c.graph["outbounds"], c.graph["endpoints"], c.graph["services"]})
	return externalDigest(raw), a, b, e
}

func registeredPairedMember(n *NodeProfile, identity string, position int) (multihoprelay.NodeChainPrefixMember, error) {
	m := multihoprelay.NodeChainPrefixMember{Position: position}
	if n == nil || n.validateNodeDesktopCapture() != nil || validateNodeChainIdentity(identity, n) != nil {
		return m, nodeChainError
	}
	transport := n
	if n.enrolledPeer != nil {
		var err error
		transport, err = n.enrolledPeer.model()
		if err != nil {
			return m, err
		}
	}
	closure, e := nodeMultihopPredecessor(transport)
	if e != nil {
		return m, e
	}
	m.ProfileID, m.NodeID, m.Mode, m.SourceSHA256 = predecessorText(n.profile, "id"), predecessorText(n.profile, "node_proof_id"), n.mode, n.enrolledSourceSHA()
	m.StartLayer = predecessorText(n.profile, "start_layer")
	if m.StartLayer == "" {
		m.StartLayer = "off"
	}
	m.TransportSHA256, m.ClientPublicKey, m.ServerPublicKey, e = graphTransportSHA(closure, m.Mode)
	if e != nil {
		return m, e
	}
	if IsPQMode(m.Mode) || MAXMode(m.Mode) {
		m.PQClientIdentity, e = n.PQClientIdentity()
		if e != nil {
			return m, e
		}
	}
	id, profile, e := n.boundCompanion(identity)
	if e != nil {
		return m, e
	}
	m.CompanionClientPublicKey, m.CompanionServerPublicKey, e = chainCompanionKeys(id, profile)
	if e != nil {
		return m, e
	}
	m.CompanionSHA256 = externalDigest([]byte(identity))
	if !m.ValidGraph(position) {
		return m, nodeChainError
	}
	return m, nil
}

func (m *registeredImportedCapture) localMember(position int) (multihoprelay.NodeChainPrefixMember, error) {
	return m.captureMember(position, true)
}

func (m *registeredImportedCapture) member(position int) (multihoprelay.NodeChainPrefixMember, error) {
	return m.captureMember(position, false)
}

func (m *registeredImportedCapture) captureMember(position int, localOnly bool) (multihoprelay.NodeChainPrefixMember, error) {
	p := multihoprelay.NodeChainPrefixMember{Position: position}
	c, e := m.closure()
	if e != nil {
		return p, e
	}
	p.ProfileID, p.ExpectedPublicIP, p.Mode, p.SourceSHA256 = m.selected.ExitID, m.selected.ExpectedPublicIP, m.mode, m.sourceSHA
	p.StartLayer = predecessorText(m.selected.Profile, "start_layer")
	if p.StartLayer == "" {
		p.StartLayer = "off"
	}
	external, _ := m.selected.Profile["external"].(map[string]any)
	_, paired := external["openvpn_pairing"]
	if m.mode == "openvpn" && localOnly && m.serverPair == nil && !paired {
		// The validated original provider source commits every Local transport
		// option. It supplies neither a Server peer nor a certificate pairing.
		p.TransportSHA256 = m.sourceSHA
	} else if m.mode == "openvpn" {
		var profile nativeopenvpn.Profile
		raw, _ := json.Marshal(external["openvpn"])
		if json.Unmarshal(raw, &profile) != nil {
			return p, errRegisteredImport
		}
		var local, server nativeopenvpn.PublicDescriptor
		if m.serverPair == nil {
			var pair nativeopenvpn.Pairing
			raw, _ = json.Marshal(external["openvpn_pairing"])
			if json.Unmarshal(raw, &pair) != nil {
				return p, errRegisteredImport
			}
			local, e = nativeopenvpn.ValidatePairing(profile, pair)
			if e != nil {
				return p, e
			}
			server = pair.Server
		} else {
			if _, has := external["openvpn_pairing"]; has {
				return p, errRegisteredImport
			}
			server, e = nativeopenvpn.DescribePeer(profile, m.serverPair.PrivateKey)
			if e != nil || !reflect.DeepEqual(server, m.serverPair.Server) {
				return p, errRegisteredImport
			}
			local = m.serverPair.Local
			secret, e := nativeopenvpn.PairingAgreement(m.serverPair.PrivateKey, local.PairingPublicKey)
			clear(secret)
			if e != nil {
				return p, e
			}
		}
		p.OpenVPNPairSHA256, e = multihoprelay.NodeChainOpenVPNPairDigest(local, server)
		if e != nil {
			return p, e
		}
		raw, _ = json.Marshal([]any{m.mode, local.Transport, p.StartLayer, c.nodes[NativeStartLayerTag]})
		p.TransportSHA256 = externalDigest(raw)
	} else {
		p.TransportSHA256, p.ClientPublicKey, p.ServerPublicKey, e = graphTransportSHA(c, m.mode)
		if e != nil {
			return p, e
		}
	}
	if !p.ValidLocalGraph(position) || !localOnly && !p.ValidGraph(position) {
		return p, errRegisteredImport
	}
	return p, nil
}

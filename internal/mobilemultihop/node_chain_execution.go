package mobilemultihop

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"router-vpn/internal/multihoprelay"
)

// NodeChainExecutionSource joins the original Local path with authenticated
// entry-agent discovery and an exact precompiled listener proposal. It is
// private native handoff data, not a persisted public profile or a client-
// supplied server configuration. Port bounds come from that same discovery.
type NodeChainExecutionSource struct {
	Schema      int                               `json:"schema"`
	Execution   string                            `json:"execution"`
	LocalSource string                            `json:"local_source"`
	Server      multihoprelay.NodeChainDescriptor `json:"server"`
	Request     multihoprelay.NodeChainRequest    `json:"request"`
	FirstPort   int                               `json:"first_port"`
	LastPort    int                               `json:"last_port"`
}

// A successful returned lease must match every front field before adoption.
// Host comes only from the original captured entry API, never a lease reply.
type NodeChainExecutionFront struct {
	Host              string                        `json:"host"`
	Peer              string                        `json:"peer"`
	Port              int                           `json:"port"`
	UDPOverTCPVersion int                           `json:"udp_over_tcp_version"`
	Users             []multihoprelay.NodeChainUser `json:"users"`
}

// DNS names and TLS/query policy stay original. Only the final encrypted
// detour follows the captured selector; SelectedTag must be read back on the
// same original native owner before and after an actual DNS proof.
type NodeChainExecutionDNSCapture struct {
	Execution       string              `json:"execution"`
	SelectorTag     string              `json:"selector_tag"`
	SelectedTag     string              `json:"selected_tag"`
	DNSPolicySHA256 string              `json:"dns_policy_sha256"`
	DNS             NodeChainDNSCapture `json:"dns"`
}

type NodeChainExecutionPolicy struct {
	sourceJSON, sourceSHA, config, configSHA, seal string
	source                                         NodeChainExecutionSource
	local                                          *NodeChain
	connect                                        *nodeChainCONNECTExecutionBinding
	socks                                          *nodeChainSOCKSExecutionBinding
	openvpn                                        *nodeChainOpenVPNExecutionBinding
	multiple                                       *nodeChainMultipleImportedExecutionBinding
	externalFinal                                  *nodeChainExternalFinalExecutionBinding
	originalSeal                                   *nodeChainExecutionPolicySeal
	front                                          NodeChainExecutionFront
	localProofs, serverProofs                      []NodeChainProof
	dns                                            NodeChainDNSCapture
	physical                                       []PhysicalEgress
}

var nodeChainExecutionError = errors.New("ordered execution lost its original path, discovery or listener proposal")

func NewNodeChainExecutionPolicy(sourceJSON string) (*NodeChainExecutionPolicy, error) {
	return newNodeChainExecutionPolicyCaptured(sourceJSON, nil)
}

func newNodeChainExecutionPolicyCaptured(sourceJSON string, connect *nodeChainCONNECTExecutionBinding) (*NodeChainExecutionPolicy, error) {
	return newNodeChainExecutionPolicyFamily(sourceJSON, connect, nil)
}

func newNodeChainExecutionPolicyFamily(sourceJSON string, connect *nodeChainCONNECTExecutionBinding, socks *nodeChainSOCKSExecutionBinding) (*NodeChainExecutionPolicy, error) {
	return newNodeChainExecutionPolicyFamilyOpenVPN(sourceJSON, connect, socks, nil)
}

func newNodeChainExecutionPolicyFamilyOpenVPN(sourceJSON string, connect *nodeChainCONNECTExecutionBinding, socks *nodeChainSOCKSExecutionBinding, openvpn *nodeChainOpenVPNExecutionBinding) (*NodeChainExecutionPolicy, error) {
	return newNodeChainExecutionPolicyFamilyMultiple(sourceJSON, connect, socks, openvpn, nil)
}

func newNodeChainExecutionPolicyFamilyMultiple(sourceJSON string, connect *nodeChainCONNECTExecutionBinding, socks *nodeChainSOCKSExecutionBinding, openvpn *nodeChainOpenVPNExecutionBinding, multiple *nodeChainMultipleImportedExecutionBinding) (*NodeChainExecutionPolicy, error) {
	return newNodeChainExecutionPolicyFamilyExternalFinal(sourceJSON, connect, socks, openvpn, multiple, nil)
}

func newNodeChainExecutionPolicyFamilyExternalFinal(sourceJSON string, connect *nodeChainCONNECTExecutionBinding, socks *nodeChainSOCKSExecutionBinding, openvpn *nodeChainOpenVPNExecutionBinding, multiple *nodeChainMultipleImportedExecutionBinding, public *nodeChainExternalFinalExecutionBinding) (*NodeChainExecutionPolicy, error) {
	if connect != nil && socks != nil || openvpn != nil && (connect != nil || socks != nil) || multiple != nil && (connect != nil || socks != nil || openvpn != nil) || public != nil && (connect != nil || socks != nil || openvpn != nil || multiple != nil) {
		return nil, nodeChainExecutionError
	}
	schema := 1
	if public != nil {
		schema = 8
	}
	if multiple != nil {
		schema = 6
	}
	if openvpn != nil {
		schema = 5
	}
	if socks != nil {
		schema = 3
	}
	if connect != nil {
		schema = 4
	}
	var source NodeChainExecutionSource
	if exactJSON([]byte(sourceJSON), &source, NodeChainInputLimit) != nil || (source.Schema != schema && !(schema == 1 && source.Schema == 9 && source.Server.Schema == 9)) ||
		source.Execution != "server" && source.Execution != "auto" || source.Request.Validate(source.Server) != nil ||
		source.FirstPort < 1024 || source.LastPort > 65535 || source.LastPort < source.FirstPort || source.LastPort-source.FirstPort > 63 ||
		source.Request.Port < source.FirstPort || source.Request.Port > source.LastPort {
		return nil, nodeChainExecutionError
	}
	var local *NodeChain
	var err error
	if public != nil {
		if !public.matches(source.Server) || public.preparation.validateCapture() != nil || source.LocalSource != public.preparation.LocalSource() || source.Execution != public.preparation.Execution() {
			return nil, nodeChainExecutionError
		}
		local = public.local
	} else if multiple != nil {
		if multiple.preparation == nil || multiple.preparation.validateCapture() != nil || source.LocalSource != multiple.preparation.LocalSource() || source.Execution != multiple.preparation.Execution() || source.Server.Schema != 6 {
			return nil, nodeChainExecutionError
		}
		local = multiple.local
	} else if openvpn != nil {
		if openvpn.preparation == nil || openvpn.preparation.validateCapture() != nil || openvpn.validate(openvpn.preparation, openvpn.local) != nil || source.LocalSource != openvpn.preparation.LocalSource() || source.Execution != openvpn.preparation.Execution() || source.Server.Schema != 5 {
			return nil, nodeChainExecutionError
		}
		local = openvpn.local
	} else if connect == nil && socks == nil {
		local, err = NewNodeChain(source.LocalSource)
	} else if socks != nil {
		if socks.preparation == nil || socks.preparation.validateCapture() != nil || socks.validate(socks.preparation, socks.local) != nil || source.LocalSource != socks.preparation.LocalSource() || source.Execution != socks.preparation.Execution() || source.Server.Schema != 3 {
			return nil, nodeChainExecutionError
		}
		local = socks.local
	} else {
		if connect.preparation == nil || connect.preparation.validateCapture() != nil ||
			connect.validate(connect.preparation, connect.local) != nil || source.LocalSource != connect.preparation.LocalSource() ||
			source.Execution != connect.preparation.Execution() || source.Server.Schema != 4 {
			return nil, nodeChainExecutionError
		}
		local = connect.local
	}
	if err != nil || local.validateCapture() != nil || local.importedNodes != nil && multiple == nil && public == nil || local.openVPNMiddle != nil && openvpn == nil || len(local.nodes) != len(source.Server.Members)+1 ||
		local.importedMiddle != nil && !nodeChainImportedExecutionMemberSupported(local.importedMiddle, len(local.nodes)) {
		return nil, nodeChainExecutionError
	}
	var original NodeChainSource
	if exactJSON([]byte(source.LocalSource), &original, NodeChainInputLimit) != nil || (original.Schema != source.Server.Schema && !(source.Schema == 9 && original.Schema == 1)) ||
		len(original.IdentitySources) != len(local.nodes) {
		return nil, nodeChainExecutionError
	}
	entry := local.nodes[0]
	if entry == nil || entry.mode != source.Server.EntryMode || predecessorText(entry.profile, "id") != source.Server.EntryID ||
		predecessorText(entry.profile, "node_proof_id") != source.Server.EntryNodeID {
		return nil, nodeChainExecutionError
	}
	api, err := privateAPI(predecessorText(entry.profile, "router_api"))
	if err != nil {
		return nil, nodeChainExecutionError
	}
	host, err := netip.ParseAddr(api.Hostname())
	if err != nil || host.Is4In6() || host.String() != api.Hostname() {
		return nil, nodeChainExecutionError
	}
	if source.Schema == 9 {
		if err := registeredExecutionMatches(local, source.Server); err != nil {
			return nil, err
		}
	} else if err := validateLegacyExecutionMembers(source, original, local, public, multiple, connect, socks, openvpn); err != nil {
		return nil, err
	}

	if public != nil || source.Schema == 9 {
		if err := multihoprelay.CheckNodeChainLeaseResponseCapacity(source.Server, source.Request, host.String()); err != nil {
			return nil, fmt.Errorf("%w: %w", errNodeChainControlCapacity, err)
		}
	}
	if multiple != nil && len(source.Server.Members) > multihoprelay.NodeChainMaximumMembers {
		// The nonce-bound POST is the largest request the original lease must
		// send. Its fresh 32-byte nonce always encodes to 64 hex characters.
		// Check actual encoded credentials and identities before admitting a
		// projection or allowing its first acquisition.
		rawStatus, err := nodeChainStatusRequest(source.Request, strings.Repeat("0", 64))
		if err != nil {
			return nil, err
		}
		size := len(rawStatus)
		clear(rawStatus)
		if size > multihoprelay.NodeChainLeaseRequestMaximumBytes {
			return nil, fmt.Errorf("%w: %d nodes need a %d-byte authenticated status request (limit %d bytes)", errNodeChainControlCapacity, len(local.nodes), size, multihoprelay.NodeChainLeaseRequestMaximumBytes)
		}
		if err := multihoprelay.CheckNodeChainLeaseResponseCapacity(source.Server, source.Request, host.String()); err != nil {
			return nil, fmt.Errorf("%w: %w", errNodeChainControlCapacity, err)
		}
	}
	// Canonicalize only the enclosing source. Every private original nested
	// source string remains byte-for-byte captured, including standard identity.
	raw, err := json.Marshal(source)
	if err != nil || len(raw) > NodeChainInputLimit {
		return nil, nodeChainExecutionError
	}
	p := &NodeChainExecutionPolicy{source: source, sourceJSON: string(raw), local: local, connect: connect, socks: socks, openvpn: openvpn, multiple: multiple, externalFinal: public}
	domain := "routervpn-node-chain-execution-source-v1"
	if source.Schema == 9 {
		domain = "routervpn-registered-graph-execution-source-v1"
	}
	if public != nil {
		domain = "routervpn-node-chain-external-final-execution-source-v1"
	}
	if multiple != nil {
		domain = "routervpn-node-chain-multiple-imported-execution-source-v1"
	}
	if openvpn != nil {
		domain = "routervpn-node-chain-openvpn-execution-source-v1"
	}
	if socks != nil {
		domain = "routervpn-node-chain-socks-execution-source-v1"
	}
	if connect != nil {
		domain = "routervpn-node-chain-connect-execution-source-v1"
	}
	digest, _ := json.Marshal([]string{domain, p.sourceJSON})
	p.sourceSHA = externalDigest(digest)
	clear(digest)
	p.front = NodeChainExecutionFront{Host: host.String(), Peer: source.Request.Peer, Port: source.Request.Port,
		UDPOverTCPVersion: 2, Users: append([]multihoprelay.NodeChainUser(nil), source.Request.Users...)}
	if err := p.compile(); err != nil {
		return nil, err
	}
	p.seal = p.captureSeal()
	if p.validateCapture() != nil {
		return nil, nodeChainExecutionError
	}
	p.rememberPolicySeal()
	return p, nil
}

func validateLegacyExecutionMembers(source NodeChainExecutionSource, original NodeChainSource, local *NodeChain, public *nodeChainExternalFinalExecutionBinding, multiple *nodeChainMultipleImportedExecutionBinding, connect *nodeChainCONNECTExecutionBinding, socks *nodeChainSOCKSExecutionBinding, openvpn *nodeChainOpenVPNExecutionBinding) error {
	packetIndex := 0
	for index, node := range local.nodes {
		if node == nil {
			if public != nil {
				// matches validated every suffix source and the independent final
				// transport against the registered descriptor.
				continue
			}
			if multiple == nil && (index != len(local.nodes)-2 || source.Server.Schema != 2 && source.Server.Schema != 3 && source.Server.Schema != 4 && source.Server.Schema != 5) {
				return nodeChainExecutionError
			}
			var middleSource, publicIP string
			if source.Server.Schema == 6 && multiple != nil && local.importedSSMemberAt(index) != nil {
				member := local.importedSSMemberAt(index)
				middleSource, publicIP = member.source, member.selection.ExpectedPublicIP
			} else if source.Server.Schema == 2 && local.importedMiddle != nil && connect == nil && socks == nil {
				middleSource, publicIP = local.importedMiddle.source, local.importedMiddle.selection.ExpectedPublicIP
			} else if source.Server.Schema == 3 && socks != nil && local.socksSource == socks.source {
				middleSource, publicIP = socks.source.middle.source, socks.source.middle.selection.ExpectedPublicIP
			} else if source.Server.Schema == 4 && connect != nil && local.connectSource == connect.source {
				middleSource, publicIP = connect.source.middle.source, connect.source.middle.selection.ExpectedPublicIP
			} else if source.Server.Schema == 5 && openvpn != nil && local.openVPNMiddle == openvpn.middle {
				middleSource, publicIP = local.openVPNMiddle.source, local.openVPNMiddle.selection.ExpectedPublicIP
			} else {
				return nodeChainExecutionError
			}
			member, proof := source.Server.Members[index-1], local.proofs[index]
			sourceMatches := member.SourceSHA256 == middleSource && member.SourceSHA256 == proof.SourceSHA256
			if openvpn != nil {
				sourceMatches = member.OpenVPNPairSHA256 == openvpn.pairSHA && proof.SourceSHA256 == middleSource && member.SourceSHA256 != middleSource
			}

			if member.Position != index || member.ProfileID != proof.ProfileID || member.NodeID != "" || member.Mode != proof.Mode ||
				member.StartLayer != proof.StartLayer || member.NodeKind != proof.NodeKind || member.ProofKind != proof.Kind ||
				!sourceMatches || member.ExpectedPublicIP != publicIP {
				return nodeChainExecutionError
			}
			continue
		}
		privateStream := multiple != nil && local.selectedPrivateStream(index) && source.Server.PrivateStreamAt(index)
		if privateStream {
			member := source.Server.Members[index-1]
			if member.SourceSHA256 != node.source {
				return nodeChainExecutionError
			}
			if !privateStreamCompanionUnique(member.StreamIdentitySHA256, local.nodes, original.IdentitySources, -1) {
				return nodeChainExecutionError
			}
		}
		if index < len(local.nodes)-1 && !privateStream {
			key, err := node.PacketClientPublicKey()
			if err != nil || packetIndex >= len(source.Request.LocalPacketPublicKeys) || key != source.Request.LocalPacketPublicKeys[packetIndex] ||
				source.Request.Schema != 1 && source.Request.LocalPacketPositions[packetIndex] != index {
				return nodeChainExecutionError
			}
			packetIndex++
		}
		if index == 0 {
			closure, err := nodeMultihopPredecessor(node)
			if err != nil {
				return nodeChainExecutionError
			}
			addresses, ok := closure.final["address"].([]any)
			matched := false
			for _, value := range addresses {
				text, ok := value.(string)
				prefix, err := netip.ParsePrefix(text)
				matched = matched || ok && err == nil && prefix.Addr().String() == source.Request.Peer
			}
			if !ok || !matched {
				return nodeChainExecutionError
			}
			continue
		}
		member := source.Server.Members[index-1]
		proof := local.proofs[index]
		if member.Position != index || member.ProfileID != proof.ProfileID || member.NodeID != proof.NodeID ||
			member.Mode != proof.Mode || member.StartLayer != proof.StartLayer {
			return nodeChainExecutionError
		}
		if index < len(local.nodes)-1 && !privateStream {
			closure, err := nodeMultihopPredecessor(node)
			if err != nil {
				return nodeChainExecutionError
			}
			peers, ok := closure.final["peers"].([]any)
			if !ok || len(peers) != 1 {
				return nodeChainExecutionError
			}
			peer, ok := peers[0].(map[string]any)
			if !ok || member.ServerPublicKey != predecessorText(peer, "public_key") {
				return nodeChainExecutionError
			}
		}
	}
	if packetIndex != len(source.Request.LocalPacketPublicKeys) {
		return nodeChainExecutionError
	}
	if public == nil {
		last := local.nodes[len(local.nodes)-1]
		var finalGraph map[string]any
		if exactJSON([]byte(last.config), &finalGraph, 4<<20) != nil {
			return nodeChainExecutionError
		}
		dnsRaw, err := json.Marshal(finalGraph["dns"])
		if err != nil || externalDigest(dnsRaw) != source.Server.DNSPolicySHA256 {
			return nodeChainExecutionError
		}
	}
	return nil
}

func (p *NodeChainExecutionPolicy) compile() error {
	var graph map[string]any
	if exactJSON([]byte(p.local.config), &graph, 4<<20) != nil {
		return nodeChainExecutionError
	}
	p.localProofs = p.local.ProofInventory()
	p.serverProofs = p.local.ProofInventory()
	localFinal := p.localProofs[len(p.localProofs)-1].Tag
	entryTag := p.localProofs[0].Tag
	outbounds := graph["outbounds"].([]any)
	var selector map[string]any
	for _, raw := range outbounds {
		row := raw.(map[string]any)
		if row["tag"] == SelectorTag {
			selector = row
		}
	}
	if selector == nil || selector["type"] != "selector" || selector["default"] != localFinal {
		return nodeChainExecutionError
	}
	for index, user := range p.source.Request.Users {
		position := index + 1
		tag := nodeChainExecutionServerTag(position, p.sourceSHA)
		out := map[string]any{"type": "socks", "tag": tag, "server": p.front.Host, "server_port": p.front.Port,
			"version": "5", "username": user.Username, "password": user.Password, "detour": entryTag, "network": "tcp"}
		if position == len(p.localProofs)-1 {
			out["network"] = []string{"tcp", "udp"}
			out["udp_over_tcp"] = map[string]any{"enabled": true, "version": 2}
		}
		outbounds = append(outbounds, out)
		p.serverProofs[position].Tag = tag
		if p.source.Schema == 9 || p.externalFinal != nil && position == len(p.localProofs)-1 || p.openvpn != nil && position == len(p.localProofs)-2 {
			p.serverProofs[position].SourceSHA256 = p.source.Server.Members[index].SourceSHA256
		}
	}
	serverFinal := p.serverProofs[len(p.serverProofs)-1].Tag
	selector["outbounds"] = []string{localFinal, serverFinal}
	selector["default"] = localFinal
	if p.source.Execution == "server" {
		selector["default"] = serverFinal
	}
	graph["outbounds"] = outbounds
	dns := graph["dns"].(map[string]any)
	var selected map[string]any
	for _, value := range dns["servers"].([]any) {
		row := value.(map[string]any)
		if row["detour"] == localFinal {
			// This includes the exact explicit bootstrap tree of final DNS.
			// Earlier endpoint resolver owners retain their original detours.
			row["detour"] = SelectorTag
		}
		if row["tag"] == p.local.dns.ResolverTag {
			selected = row
		}
	}
	if selectedDNSPrimary(dns["servers"].([]any), selected, p.local.executionResolverTag(p.externalFinal)) == nil {
		return nodeChainExecutionError
	}
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return nodeChainExecutionError
	}
	p.config, p.configSHA = string(raw), externalDigest(raw)
	resolver, _ := json.Marshal(selected)
	p.dns = p.local.dns
	p.dns.SourceSHA256, p.dns.ConfigSHA256, p.dns.FinalTag = p.sourceSHA, p.configSHA, SelectorTag
	p.dns.ResolverSHA256 = externalDigest(resolver)
	expected, err := p.local.PhysicalEgress()
	if err != nil {
		return nodeChainExecutionError
	}
	// Verify each explicit branch, including its selected DNS, against the
	// same original entry's physical tuple inventory. The private SOCKS front
	// and every final/prefix proof remain encrypted destinations, not grants.
	for _, final := range []string{localFinal, serverFinal} {
		branch := predecessorCopy(graph)
		branch["route"].(map[string]any)["final"] = final
		// The generic projection intentionally admits only its legacy exact
		// selector family. Resolve our independently validated two-choice DNS
		// detour to this explicit branch without widening that generic gate.
		for _, value := range branch["dns"].(map[string]any)["servers"].([]any) {
			row := value.(map[string]any)
			if row["detour"] == SelectorTag {
				row["detour"] = final
			}
		}
		encoded, _ := json.Marshal(branch)
		var physical []PhysicalEgress
		var err error
		if p.source.Schema == 9 {
			networks := []string{"tcp", "udp"}
			last := p.localProofs[len(p.localProofs)-1]
			if final == localFinal && (last.Mode == "http-connect" || last.Mode == "https-connect") {
				networks = []string{"tcp"}
			}
			physical, err = compiledPhysicalEgressWithDesktopProof(string(encoded), networks, nil, entryTag)
			if err != nil || len(physical) == 0 {
				return nodeChainExecutionError
			}
			for _, root := range physical {
				if !slices.Contains(expected, root) {
					return nodeChainExecutionError
				}
			}
			continue
		} else if p.socks != nil && p.socks.desktop != nil {
			physical, err = p.socks.desktop.physicalEgress(string(encoded), entryTag)
		} else if p.connect == nil {
			physical, err = compiledPhysicalEgressWithDesktopProof(string(encoded), []string{"tcp", "udp"}, nil, entryTag)
		} else {
			physical, err = p.connect.physicalEgress(string(encoded), entryTag)
		}
		if err != nil || !nodeChainSamePhysical(physical, expected) {
			return nodeChainExecutionError
		}
	}
	p.physical = append([]PhysicalEgress(nil), expected...)
	return nil
}

func (p *NodeChainExecutionPolicy) captureSeal() string {
	if p == nil {
		return ""
	}
	if p.originalSeal.matches(p) {
		return p.originalSeal.seal
	}
	raw, err := json.Marshal([]any{"routervpn-node-chain-execution-capture-v1", p.sourceJSON, p.sourceSHA, p.config, p.configSHA,
		p.source, p.front, p.localProofs, p.serverProofs, p.dns, p.physical})
	if err != nil {
		return ""
	}
	digest := externalDigest(raw)
	clear(raw)
	return digest
}

// Construction validates the exact request against its descriptor before
// recording both in the canonical observation. Changed inputs still require
// the original digest and full descriptor validation.
func (p *NodeChainExecutionPolicy) captureAndRequestCurrent() bool {
	if p == nil || p.seal == "" {
		return false
	}
	if p.originalSeal.matches(p) {
		return p.seal == p.originalSeal.seal
	}
	return p.seal == p.captureSeal() && p.source.Request.Validate(p.source.Server) == nil
}

func (p *NodeChainExecutionPolicy) validateCapture() error {
	if !p.captureAndRequestCurrent() || p.local == nil || p.local.importedNodes != nil && p.multiple == nil && p.externalFinal == nil || (p.connect == nil && p.socks == nil && p.openvpn == nil && p.multiple == nil && p.externalFinal == nil && !p.originalSeal.localPacketCurrent(p) && p.local.validateCapture() != nil) || p.local.openVPNMiddle != nil && p.openvpn == nil ||
		!sameTypedSlice(p.localProofs, p.local.proofs) {
		return nodeChainExecutionError
	}
	if p.externalFinal != nil {
		if p.source.Schema != 8 || p.externalFinal.local != p.local || p.externalFinal.preparation.validateCapture() != nil || !p.externalFinal.matchesOriginalDescriptor(p.source.Server) {
			return nodeChainExecutionError
		}
	} else if p.multiple != nil {
		if p.connect != nil || p.socks != nil || p.openvpn != nil || p.source.Schema != 6 || p.source.Server.Schema != 6 || p.multiple.preparation == nil || p.multiple.preparation.multiple != p.multiple || p.multiple.preparation.local != p.local || p.multiple.preparation.validateCapture() != nil {
			return nodeChainExecutionError
		}
	} else if p.openvpn != nil {
		if p.connect != nil || p.socks != nil || p.source.Schema != 5 || p.source.Server.Schema != 5 || p.openvpn.preparation == nil || p.openvpn.preparation.openvpn != p.openvpn || p.openvpn.preparation.local != p.local || p.openvpn.preparation.validateCapture() != nil {
			return nodeChainExecutionError
		}
	} else if p.socks != nil {
		if p.connect != nil || p.source.Schema != 3 || p.source.Server.Schema != 3 || p.socks.preparation == nil || p.socks.preparation.socks != p.socks || p.socks.preparation.local != p.local || p.socks.preparation.validateCapture() != nil {
			return nodeChainExecutionError
		}
	} else if p.connect == nil {
		if (p.source.Schema != 1 && !(p.source.Schema == 9 && p.source.Server.Schema == 9)) || p.local.connectSource != nil || p.local.socksSource != nil {
			return nodeChainExecutionError
		}
	} else if p.source.Schema != 4 || p.source.Server.Schema != 4 || p.connect.preparation == nil || p.connect.preparation.connect != p.connect || p.connect.preparation.local != p.local || p.connect.preparation.validateCapture() != nil {
		return nodeChainExecutionError
	}
	return nil
}

func nodeChainExecutionServerTag(position int, sourceSHA string) string {
	return fmt.Sprintf("routervpn-chain-server-%d-%s", position, sourceSHA[:16])
}

func (p *NodeChainExecutionPolicy) Source() string       { return p.sourceJSON }
func (p *NodeChainExecutionPolicy) SourceSHA256() string { return p.sourceSHA }
func (p *NodeChainExecutionPolicy) Config() string       { return p.config }
func (p *NodeChainExecutionPolicy) ConfigSHA256() string { return p.configSHA }
func (p *NodeChainExecutionPolicy) Execution() string    { return p.source.Execution }
func (p *NodeChainExecutionPolicy) Request() multihoprelay.NodeChainRequest {
	return p.source.Request.Clone()
}
func (p *NodeChainExecutionPolicy) Descriptor() multihoprelay.NodeChainDescriptor {
	return p.source.Server.Clone()
}
func (p *NodeChainExecutionPolicy) Front() NodeChainExecutionFront {
	result := p.front
	result.Users = append([]multihoprelay.NodeChainUser(nil), result.Users...)
	return result
}

// ValidateFront is the mandatory host/port part of lease adoption. It is not
// sufficient on its own: the runtime must also match the complete original
// request, owner, registry and fresh authenticated native proof receipt.
func (p *NodeChainExecutionPolicy) ValidateFront(host string, port int) error {
	if p.validateCapture() != nil || host != p.front.Host || port != p.front.Port {
		return nodeChainExecutionError
	}
	return nil
}
func (p *NodeChainExecutionPolicy) ProofInventory(execution string) ([]NodeChainProof, error) {
	if p.validateCapture() != nil {
		return nil, nodeChainExecutionError
	}
	return p.proofInventoryValidated(execution)
}

// Used only synchronously after this exact policy has passed validateCapture.
// The copy does not retain validation or grant live native authority.
func (p *NodeChainExecutionPolicy) proofInventoryValidated(execution string) ([]NodeChainProof, error) {
	switch execution {
	case "local":
		return append([]NodeChainProof(nil), p.localProofs...), nil
	case "server":
		return append([]NodeChainProof(nil), p.serverProofs...), nil
	default:
		return nil, nodeChainExecutionError
	}
}
func (p *NodeChainExecutionPolicy) DNSCapture(execution string) (NodeChainExecutionDNSCapture, error) {
	proofs, err := p.ProofInventory(execution)
	if err != nil {
		return NodeChainExecutionDNSCapture{}, err
	}
	return NodeChainExecutionDNSCapture{execution, SelectorTag, proofs[len(proofs)-1].Tag, p.source.Server.DNSPolicySHA256, p.dns}, nil
}
func (p *NodeChainExecutionPolicy) PhysicalEgress() ([]PhysicalEgress, error) {
	if p.validateCapture() != nil {
		return nil, nodeChainExecutionError
	}
	return append([]PhysicalEgress(nil), p.physical...), nil
}

type nodeChainExecutionLaunch struct {
	Kind string `json:"kind"`
	NodeChainExecutionSource
	SourceSHA256 string `json:"source_sha256"`
	ConfigSHA256 string `json:"config_sha256"`
}

func (p *NodeChainExecutionPolicy) LaunchInput() (string, error) {
	if p.validateCapture() != nil || p.connect != nil || p.socks != nil || p.openvpn != nil || p.multiple != nil || p.externalFinal != nil {
		return "", nodeChainExecutionError
	}
	raw, err := json.Marshal(nodeChainExecutionLaunch{"native-node-chain-execution", p.source, p.sourceSHA, p.configSHA})
	if err != nil || len(raw) > NodeChainInputLimit {
		return "", nodeChainExecutionError
	}
	return string(raw), nil
}
func ParseNodeChainExecutionLaunchInput(raw string) (*NodeChainExecutionPolicy, error) {
	var launch nodeChainExecutionLaunch
	if exactJSON([]byte(raw), &launch, NodeChainInputLimit) != nil || launch.Kind != "native-node-chain-execution" {
		return nil, nodeChainExecutionError
	}
	source, err := json.Marshal(launch.NodeChainExecutionSource)
	if err != nil {
		return nil, nodeChainExecutionError
	}
	p, err := NewNodeChainExecutionPolicy(string(source))
	if err != nil || p.sourceSHA != launch.SourceSHA256 || p.configSHA != launch.ConfigSHA256 {
		return nil, nodeChainExecutionError
	}
	canonical, err := p.LaunchInput()
	if err != nil || canonical != raw {
		return nil, nodeChainExecutionError
	}
	return p, nil
}

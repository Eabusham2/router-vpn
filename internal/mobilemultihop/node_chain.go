package mobilemultihop

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"router-vpn/internal/hopmeasure"
)

const NodeChainMaximumNodes = 8

// Extended routes share the native physical recursion budget. The compiler
// separately checks the original paired packet and imported stream families.
const NodeChainExtendedLocalMaximumNodes = hopmeasure.PhysicalTraversalDepth
const NodeChainInputLimit = 40 << 20

// NodeChainPrefixMode reports the exact captured packet modes supported before
// the final node of a Local ordered path. It does not normalize UI labels or
// authorize a mode without its matching captured endpoint and credentials.
func NodeChainPrefixMode(mode string) bool {
	return nodeChainPrefixType(mode) != ""
}

func nodeChainPrefixType(mode string) string {
	switch mode {
	case "wg":
		return "wireguard"
	case "awg2-fast", "awg2-strong":
		return AmneziaType
	default:
		return ""
	}
}

// NodeChainSource contains private, canonical NodeProfile launch captures in
// forwarding order. The aggregate limit applies before parsing any node; it is
// not a per-node allowance and an oversized chain is never truncated.
type NodeChainSource struct {
	Schema          int      `json:"schema"`
	Execution       string   `json:"execution"`
	Nodes           []string `json:"nodes"`
	IdentitySources []string `json:"identity_sources,omitempty"`
}

// NodeChainProof identifies a prefix without publishing its API or token.
type NodeChainProof struct {
	Position     int    `json:"position"`
	ProfileID    string `json:"profile_id"`
	NodeID       string `json:"node_id"`
	Mode         string `json:"mode"`
	StartLayer   string `json:"start_layer"`
	SourceSHA256 string `json:"source_sha256"`
	Tag          string `json:"tag"`
	NodeKind     string `json:"node_kind,omitempty"`
	Kind         string `json:"kind,omitempty"`
}

// NodeChainDNSCapture authorizes one existing native resolver path. An adapter
// must match this receipt against its retained graph before exercising DNS.
type NodeChainDNSCapture struct {
	SourceSHA256   string `json:"source_sha256"`
	ConfigSHA256   string `json:"config_sha256"`
	TUNTag         string `json:"tun_tag"`
	ResolverTag    string `json:"resolver_tag"`
	ResolverSHA256 string `json:"resolver_sha256"`
	FinalTag       string `json:"final_tag"`
}

type nodeChainLaunchRecord struct {
	Kind string `json:"kind"`
	NodeChainSource
	SourceSHA256         string `json:"source_sha256"`
	ConfigSHA256         string `json:"config_sha256"`
	MetadataSHA256       string `json:"metadata_sha256"`
	OriginalConfigSHA256 string `json:"original_config_sha256"`
	TargetOS             string `json:"target_os,omitempty"`
	RestoredMTU          int    `json:"restored_mtu,omitempty"`
	DeviceRevision       string `json:"device_mtu_revision,omitempty"`
	DeviceFixedMTU       int    `json:"device_fixed_mtu,omitempty"`
	ProjectionKind       string `json:"projection_kind,omitempty"`
	SessionID            string `json:"session_id,omitempty"`
}

// NodeChain is a complete Local path, not an array of independent VPNs. Its
// selected source, compiled graph and prefix inventory remain immutable.
// Existing pair constructors and their runtime ownership are unchanged.
type NodeChain struct {
	registered                                    *registeredLocalGraph
	sourceJSON, sourceSHA, config, metadata, seal string
	nodes                                         []*NodeProfile
	importedMiddle                                *nodeChainImportedMember
	importedOwners                                *nodeChainImportedOwners
	importedNodes                                 *nodeChainImportedNodes
	openVPNMiddle                                 *nodeChainOpenVPNMember
	openVPNOwners                                 *nodeChainOpenVPNOwners
	socksSource                                   *NodeChainSOCKSSource
	connectSource                                 *NodeChainCONNECTSource
	pairedHysteria                                *nodeChainPairedHysteriaLocal
	pairedProxyEntry                              *nodeChainPairedProxyEntryLocal
	extendedPairedOwner                           *NodeChain
	extendedPairedMembers                         []*NodeProfile
	typedOriginal                                 *nodeChainMultipleImportedLocalSeal
	proofs                                        []NodeChainProof
	dns                                           NodeChainDNSCapture
	physical                                      []PhysicalEgress
	runtime                                       nodeChainRuntime
	originalConfigSHA                             string
	projection                                    nodeChainProjection
}

var nodeChainError = errors.New("ordered node chain requires its complete bounded original Local capture")

func NewNodeChain(sourceJSON string) (*NodeChain, error) {
	original, err := newLegacyNodeChain(sourceJSON)
	if err == nil {
		return original, nil
	}
	var source NodeChainSource
	if exactJSON([]byte(sourceJSON), &source, NodeChainInputLimit) != nil || source.Schema != 9 && (source.Schema != 1 || len(source.IdentitySources) != len(source.Nodes)) {
		return nil, err
	}
	return newRegisteredLocalChain(source)
}
func newLegacyNodeChain(sourceJSON string) (*NodeChain, error) {
	var source NodeChainSource
	if exactJSON([]byte(sourceJSON), &source, NodeChainInputLimit) != nil ||
		(source.Schema != 1 && source.Schema != 2 && source.Schema != 5 && source.Schema != 6 && source.Schema != 7 && source.Schema != 8) || source.Execution != "local" ||
		len(source.Nodes) < 2 || len(source.Nodes) > NodeChainExtendedLocalMaximumNodes {
		return nil, nodeChainError
	}
	if len(source.Nodes) > NodeChainMaximumNodes {
		if source.Schema != 1 && source.Schema != 6 && source.Schema != 8 || len(source.IdentitySources) != len(source.Nodes) {
			return nil, nodeChainError
		}
		// Schema one requires a paired companion for every node. Schema six
		// parses empty companions as imports; its compiler validates the
		// complete packet-prefix and imported-suffix placement below.
		if source.Schema == 1 && slices.Contains(source.IdentitySources, "") {
			return nil, nodeChainError
		}
	}
	if source.Schema == 2 || source.Schema == 5 {
		if len(source.Nodes) < 3 || len(source.IdentitySources) != len(source.Nodes) {
			return nil, nodeChainError
		}
		for i, identity := range source.IdentitySources {
			if (identity == "") != (i == len(source.Nodes)-2) {
				return nil, nodeChainError
			}
		}
	}
	if len(source.IdentitySources) != 0 && len(source.IdentitySources) != len(source.Nodes) {
		return nil, nodeChainError
	}
	if source.Schema == 6 && (len(source.Nodes) < 3 || len(source.IdentitySources) != len(source.Nodes) ||
		source.IdentitySources[0] == "" || source.IdentitySources[len(source.Nodes)-1] == "") {
		return nil, nodeChainError
	}
	if source.Schema == 7 && (len(source.Nodes) != 3 || len(source.IdentitySources) != 3 ||
		source.IdentitySources[0] != "" || source.IdentitySources[1] != "" || source.IdentitySources[2] == "") {
		return nil, nodeChainError
	}
	if source.Schema == 8 {
		if len(source.Nodes) < 3 || len(source.IdentitySources) != len(source.Nodes) || source.IdentitySources[0] == "" {
			return nil, nodeChainError
		}
		for _, companion := range source.IdentitySources[1:] {
			if companion != "" {
				return nil, nodeChainError
			}
		}
	}
	canonical, err := json.Marshal(source)
	if err != nil || len(canonical) > NodeChainInputLimit {
		return nil, nodeChainError
	}
	c := &NodeChain{sourceJSON: string(canonical)}
	if source.Schema == 6 || source.Schema == 7 || source.Schema == 8 {
		c.importedNodes = &nodeChainImportedNodes{externalFinal: source.Schema == 8, customEntry: source.Schema == 7, members: make([]*nodeChainImportedMember, len(source.Nodes))}
	}
	digest, _ := json.Marshal([]string{"routervpn-node-chain-source-v1", c.sourceJSON})
	c.sourceSHA = externalDigest(digest)
	clear(digest)
	ids, peers, clients, servers := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	pairedHysteria, pairedProxyEntry := false, false
	for position, input := range source.Nodes {
		if source.Schema == 5 && position == len(source.Nodes)-2 {
			middle, err := parseNodeChainOpenVPNMember(input)
			if err != nil || ids[middle.id()] {
				return nil, nodeChainOpenVPNSourceError
			}
			ids[middle.id()] = true
			c.openVPNMiddle = middle
			c.nodes = append(c.nodes, nil)
			continue
		}
		if source.Schema == 2 && position == len(source.Nodes)-2 || c.importedNodes != nil && source.IdentitySources[position] == "" {
			var middle *nodeChainImportedMember
			var err error
			if source.Schema == 8 && position == len(source.Nodes)-1 {
				middle, err = parseNodeChainExternalFinal(input)
			} else {
				middle, err = parseNodeChainImportedMember(input)
			}
			if err != nil {
				return nil, err
			}
			if (source.Schema == 6 || source.Schema == 8) && c.importedNodes != nil && middle.hostname == nil {
				if err := middle.rememberMultipleImportedMember(); err != nil {
					return nil, err
				}
			}
			if ids[middle.id()] {
				return nil, nodeChainError
			}
			ids[middle.id()] = true
			if c.importedNodes != nil {
				if c.importedNodes.customEntry && middle.hostname != nil {
					return nil, nodeChainError
				}
				c.importedNodes.members[position] = middle
			} else {
				c.importedMiddle = middle
			}
			c.nodes = append(c.nodes, nil)
			continue
		}
		node, err := ParseNodeLaunchInput(input)
		if err != nil || node == nil {
			return nil, nodeChainError
		}
		if len(source.IdentitySources) != 0 {
			if err := validateNodeChainIdentity(source.IdentitySources[position], node); err != nil {
				return nil, err
			}
		}
		// The schema-six compiler validates the complete packet-to-stream order
		// and each paired SS identity, raw cipher and endpoint together.
		pairedStream := source.Schema == 6 && position > 0 && position < len(source.Nodes)-1 && node.mode == "shadowsocks"
		completeProxy := source.Schema == 1 && position > 0 && position < len(source.Nodes)-1 &&
			(node.mode == "shadowsocks" || node.mode == "hysteria2")
		firstProxy := source.Schema == 1 && position == 0 && nodeChainAppendProxyMode(node.mode)
		pairedProxyEntry = pairedProxyEntry || firstProxy
		pairedHysteria = pairedHysteria || completeProxy
		if position < len(source.Nodes)-1 && !NodeChainPrefixMode(node.mode) && !pairedStream && !completeProxy && !firstProxy ||
			position == len(source.Nodes)-1 && !nodeChainFinalCapture(node) {
			return nil, errors.New("ordered Local chains require captured WG or AWG2 Fast/Strong prefixes and an eligible original paired final")
		}
		id, peer := predecessorText(node.profile, "id"), predecessorText(node.profile, "node_proof_id")
		if ids[id] || peers[peer] {
			return nil, errors.New("ordered chain contains a duplicate selected node identity")
		}
		ids[id], peers[peer] = true, true
		if NodeChainPrefixMode(node.mode) {
			client, server, err := nodeChainPacketKeys(node)
			if err != nil || clients[client] || servers[server] {
				return nil, errors.New("ordered chain requires independent canonical WG/AWG client and server identities")
			}
			clients[client] = true
			servers[server] = true
		}
		c.nodes = append(c.nodes, node)
	}
	if final := c.nodes[len(c.nodes)-1]; final != nil && XrayEntryMode(final.mode) {
		if source.Schema != 1 || source.Execution != "local" || len(c.nodes) > NodeChainMaximumNodes || len(source.IdentitySources) != len(c.nodes) {
			return nil, nodeChainError
		}
		for _, prefix := range c.nodes[:len(c.nodes)-1] {
			if prefix == nil || !NodeChainPrefixMode(prefix.mode) {
				return nil, nodeChainError
			}
		}
	}
	if final := c.nodes[len(c.nodes)-1]; final != nil && NodeChainPrefixMode(final.mode) {
		if source.Schema != 1 || len(c.nodes) > NodeChainMaximumNodes {
			return nil, nodeChainError
		}
		for key := range clients {
			if servers[key] {
				return nil, errors.New("paired packet nodes cannot share a client and server identity")
			}
		}
		if !pairedProxyPacketFinalNodes(c.nodes) {
			for _, member := range c.nodes {
				if member == nil || !NodeChainPrefixMode(member.mode) || !nodeChainFinalCapture(member) {
					return nil, nodeChainError
				}
			}
		}
	}
	if pairedProxyEntry {
		if source.Schema != 1 || len(source.IdentitySources) != len(c.nodes) || slices.Contains(source.IdentitySources, "") {
			return nil, nodeChainError
		}
		c.config, c.proofs, c.dns, c.physical, err = compileNodeChainPairedProxyEntry(c)
	} else if pairedHysteria {
		if source.Schema != 1 || len(source.IdentitySources) != len(c.nodes) || slices.Contains(source.IdentitySources, "") {
			return nil, nodeChainError
		}
		c.config, c.proofs, c.dns, c.physical, err = compileNodeChainPairedHysteria(c)
	} else if c.importedNodes != nil {
		c.config, c.proofs, c.dns, c.physical, err = c.importedNodes.compile(c.nodes)
	} else if c.openVPNMiddle != nil {
		c.config, c.proofs, c.dns, c.physical, err = compileNodeChainOpenVPN(c.nodes, c.openVPNMiddle)
	} else if c.importedMiddle != nil {
		c.config, c.proofs, c.dns, c.physical, err = compileNodeChainImported(c.nodes, c.importedMiddle)
	} else {
		c.config, c.proofs, c.dns, c.physical, err = compileNodeChain(c.nodes)
		if err == nil && len(c.nodes) > NodeChainMaximumNodes {
			c.extendedPairedOwner = c
			c.extendedPairedMembers = append([]*NodeProfile(nil), c.nodes...)
		}
	}
	if err != nil {
		return nil, err
	}
	c.dns.SourceSHA256, c.dns.ConfigSHA256 = c.sourceSHA, externalDigest([]byte(c.config))
	c.originalConfigSHA = c.dns.ConfigSHA256
	if err := c.refreshMetadata(); err != nil {
		return nil, err
	}
	c.seal = c.captureSeal()
	if c.pairedProxyEntry != nil {
		if err := c.pairedProxyEntry.freeze(c); err != nil {
			return nil, err
		}
	}
	if c.pairedHysteria != nil {
		if err := c.pairedHysteria.freeze(c); err != nil {
			return nil, err
		}
	}
	if c.importedNodes != nil {
		if err := c.importedNodes.freeze(c); err != nil {
			return nil, err
		}
	}
	if c.importedMiddle != nil {
		c.importedOwners = &nodeChainImportedOwners{owner: c, sourceJSON: c.sourceJSON, middleInput: c.importedMiddle.input, count: len(c.nodes), middle: c.importedMiddle, policy: c.importedMiddle.policy, hostname: c.importedMiddle.hostname, nodes: append([]*NodeProfile(nil), c.nodes...)}
		c.importedOwners.self = c.importedOwners
		c.importedOwners.seal = c.importedOwners.captureSeal()
	}
	if c.openVPNMiddle != nil {
		c.openVPNOwners = &nodeChainOpenVPNOwners{owner: c, sourceJSON: c.sourceJSON, middleInput: c.openVPNMiddle.input, count: len(c.nodes), middle: c.openVPNMiddle, policy: c.openVPNMiddle.policy, nodes: append([]*NodeProfile(nil), c.nodes...)}
		c.openVPNOwners.self = c.openVPNOwners
		c.openVPNOwners.seal = c.openVPNOwners.captureSeal()
	}
	if err := c.freezeLaunchInput(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *NodeChain) refreshMetadata() error {
	plan, err := nodeChainProjectedMTUPlan(c.config, c.proofs, c.projection)
	if err != nil {
		return err
	}
	meta, err := json.Marshal(struct {
		Schema               int                 `json:"schema"`
		Execution            string              `json:"execution"`
		SourceSHA256         string              `json:"source_sha256"`
		ConfigSHA256         string              `json:"config_sha256"`
		Proofs               []NodeChainProof    `json:"proofs"`
		DNS                  NodeChainDNSCapture `json:"dns"`
		Physical             []PhysicalEgress    `json:"physical"`
		Measurement          string              `json:"measurement"`
		OriginalConfigSHA256 string              `json:"original_config_sha256"`
		Projection           nodeChainProjection `json:"projection"`
		MTU                  NodeChainMTUPlan    `json:"mtu"`
	}{1, "local", c.sourceSHA, c.dns.ConfigSHA256, c.proofs, c.dns, c.physical, "pending-live-proof",
		c.originalConfigSHA, c.projection, plan})
	if err != nil {
		return nodeChainError
	}
	c.metadata = string(meta)
	return nil
}

func nodeChainPacketKeys(node *NodeProfile) (string, string, error) {
	client, err := node.PacketClientPublicKey()
	if err != nil {
		return "", "", err
	}
	closure, err := nodeMultihopPredecessor(node)
	if err != nil {
		return "", "", err
	}
	rows, ok := closure.final["peers"].([]any)
	if !ok || len(rows) != 1 {
		return "", "", nodeChainError
	}
	peer, ok := rows[0].(map[string]any)
	server := predecessorText(peer, "public_key")
	if !ok || !nodeChainCanonicalPeer(server) {
		return "", "", nodeChainError
	}
	return client, server, nil
}

// Require the unique RFC 7748 u-coordinate representation. In particular a
// high-bit or field-modulus alias cannot create a second selected node proof.
func nodeChainCanonicalPeer(value string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != value || raw[31]&128 != 0 {
		return false
	}
	less := false
	for i := 31; i >= 0; i-- {
		limit := byte(255)
		if i == 31 {
			limit = 127
		} else if i == 0 {
			limit = 237
		}
		if raw[i] != limit {
			if raw[i] > limit {
				return false
			}
			less = true
			break
		}
	}
	if !less {
		return false
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	var scalar [32]byte
	scalar[0] = 9
	key, err := ecdh.X25519().NewPrivateKey(scalar[:])
	if err != nil {
		return false
	}
	shared, err := key.ECDH(peer)
	clear(shared)
	return err == nil
}

func (c *NodeChain) captureSeal() string {
	if c == nil {
		return ""
	}
	if c.openVPNMiddle != nil {
		return c.captureOpenVPNSeal()
	}
	if c.typedOriginal.matches(c) && (c.socksSource != nil || c.connectSource != nil) {
		return c.typedOriginal.seal
	}
	if c.importedNodes != nil && c.importedNodes.localSeal.matches(c) {
		return c.importedNodes.localSeal.seal
	}
	raw, err := json.Marshal([]any{"routervpn-node-chain-capture-v1", c.sourceJSON, c.sourceSHA,
		c.config, c.metadata, c.proofs, c.dns, c.physical, c.originalConfigSHA, c.projection})
	if err != nil {
		return ""
	}
	seal := externalDigest(raw)
	clear(raw)
	return seal
}

func (c *NodeChain) validateCapture() error {
	if c == nil || c.seal == "" || c.captureSeal() != c.seal || len(c.nodes) != len(c.proofs) {
		return nodeChainError
	}
	if c.registered != nil {
		if !c.registered.current(c) {
			return nodeChainError
		}
		return nil
	}
	if pairedProxyEntryLocalProofs(c.proofs) != (c.pairedProxyEntry != nil) || c.pairedProxyEntry != nil && !c.pairedProxyEntry.current(c) {
		return nodeChainError
	}
	if pairedHysteriaLocalProofs(c.proofs) != (c.pairedHysteria != nil) || c.pairedHysteria != nil && !c.pairedHysteria.current(c) {
		return nodeChainError
	}
	if c.extendedPairedOwner != nil && (c.extendedPairedOwner != c || !slices.Equal(c.extendedPairedMembers, c.nodes) || !extendedPairedLocalProofs(c.proofs)) {
		return nodeChainError
	}
	if c.importedNodes != nil && (c.importedMiddle != nil || c.importedOwners != nil || c.openVPNMiddle != nil ||
		c.openVPNOwners != nil || c.socksSource != nil || c.connectSource != nil || !c.importedNodes.originalOwnersCurrent(c)) {
		return nodeChainError
	}
	if c.connectSource != nil && c.validateCONNECTSource() != nil {
		return nodeChainError
	}
	if c.socksSource != nil && c.validateSOCKSSource() != nil {
		return nodeChainError
	}
	if c.openVPNMiddle != nil {
		if c.importedMiddle != nil || c.socksSource != nil || c.connectSource != nil || !c.openVPNOwners.current(c) {
			return nodeChainError
		}
	}
	if c.importedMiddle != nil {
		if c.openVPNMiddle != nil || c.socksSource != nil || c.connectSource != nil || !c.importedOwners.current(c) {
			return nodeChainError
		}
	}
	for position, node := range c.nodes {
		proof := c.proofs[position]
		if (c.socksSource != nil || c.connectSource != nil) && position == len(c.nodes)-2 {
			continue // The exact source, nil middle and complete proof inventory were validated above.
		}
		if position == len(c.nodes)-2 && c.openVPNMiddle != nil {
			m := c.openVPNMiddle
			if node != nil || m.validate() != nil || proof.Position != position || proof.ProfileID != m.id() || proof.SourceSHA256 != m.source || proof.NodeID != "" || proof.NodeKind != "external" || proof.Kind != "public-path" || proof.Mode != "openvpn" || proof.StartLayer != "off" {
				return nodeChainError
			}
			continue
		}
		if m := c.importedSSMemberAt(position); m != nil {
			if node != nil || m.validate() != nil || proof.Position != position || proof.ProfileID != m.id() || proof.SourceSHA256 != m.source || proof.NodeID != "" || proof.NodeKind != "external" || proof.Kind != "public-path" || proof.Mode != "shadowsocks" || proof.StartLayer != "off" {
				return nodeChainError
			}
			continue
		}
		if node == nil || c.validateOriginalPacket(position, node) != nil || proof.Position != position ||
			node.source != proof.SourceSHA256 || node.mode != proof.Mode ||
			predecessorText(node.profile, "id") != proof.ProfileID ||
			predecessorText(node.profile, "node_proof_id") != proof.NodeID {
			return nodeChainError
		}
	}
	return nil
}

func (c *NodeChain) Config() string               { return c.config }
func (c *NodeChain) SourceSHA256() string         { return c.sourceSHA }
func (c *NodeChain) ConfigSHA256() string         { return c.dns.ConfigSHA256 }
func (c *NodeChain) OriginalConfigSHA256() string { return c.originalConfigSHA }
func (c *NodeChain) TargetOS() string             { return c.projection.TargetOS }
func (c *NodeChain) RestoredMTU() int             { return c.projection.RestoredMTU }

// Metadata is private launch metadata, never a progress/status response.
func (c *NodeChain) Metadata() string    { return c.metadata }
func (c *NodeChain) FinalTag() string    { return c.proofs[len(c.proofs)-1].Tag }
func (c *NodeChain) SelectorTag() string { return SelectorTag }
func (c *NodeChain) ProofInventory() []NodeChainProof {
	return append([]NodeChainProof(nil), c.proofs...)
}
func (c *NodeChain) PrefixTags() []string {
	result := make([]string, len(c.proofs))
	for i, proof := range c.proofs {
		result[i] = proof.Tag
	}
	return result
}
func (c *NodeChain) DNSCapture() NodeChainDNSCapture { return c.dns }
func (c *NodeChain) PhysicalEgress() ([]PhysicalEgress, error) {
	if err := c.validateCapture(); err != nil {
		return nil, err
	}
	return append([]PhysicalEgress(nil), c.physical...), nil
}

// Constructors verify the complete wire representation before publishing a
// chain. Keep those exact bytes on the matching original imported snapshot.
// A projection receives a fresh snapshot before freezing its own envelope.
func (c *NodeChain) freezeLaunchInput() error {
	input, err := c.LaunchInput()
	if err != nil {
		return err
	}
	if r := c.importedNodes; r != nil && r.localSeal.matches(c) {
		r.localSeal.launchInput, r.localSeal.launchSHA = input, externalDigest([]byte(c.seal+input))
	}
	return nil
}

func (c *NodeChain) LaunchInput() (string, error) {
	if c.validateCapture() != nil || c.socksSource != nil || c.connectSource != nil {
		return "", nodeChainError
	}
	if r := c.importedNodes; r != nil && r.localSeal.matches(c) && r.localSeal.launchInput != "" {
		if externalDigest([]byte(c.seal+r.localSeal.launchInput)) != r.localSeal.launchSHA {
			return "", nodeChainError
		}
		return r.localSeal.launchInput, nil
	}
	var source NodeChainSource
	if exactJSON([]byte(c.sourceJSON), &source, NodeChainInputLimit) != nil {
		return "", nodeChainError
	}
	record := nodeChainLaunchRecord{Kind: "routervpn-node-chain-launch-input", NodeChainSource: source,
		SourceSHA256: c.sourceSHA, ConfigSHA256: c.dns.ConfigSHA256,
		MetadataSHA256: externalDigest([]byte(c.metadata)), OriginalConfigSHA256: c.originalConfigSHA,
		TargetOS: c.projection.TargetOS, RestoredMTU: c.projection.RestoredMTU, DeviceRevision: c.projection.DeviceRevision, DeviceFixedMTU: c.projection.DeviceFixedMTU,
		ProjectionKind: c.projection.Kind, SessionID: c.projection.SessionID}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > NodeChainInputLimit {
		clear(raw)
		return "", nodeChainError
	}
	result := string(raw)
	clear(raw)
	return result, nil
}

func ParseNodeChainLaunchInput(input string) (*NodeChain, error) {
	chain, _, err := parseNodeChainLaunchInput(input)
	return chain, err
}

// Return the physical constructor together with the chain it already owns.
// Both public parsers use the same canonical source and receipt checks; the
// typed desktop parser must not reconstruct that private owner a second time.
func parseNodeChainLaunchInput(input string) (*NodeChain, *DesktopNodeChainPolicy, error) {
	var record nodeChainLaunchRecord
	if exactJSON([]byte(input), &record, NodeChainInputLimit) != nil ||
		record.Kind != "routervpn-node-chain-launch-input" ||
		!proofID.MatchString(record.SourceSHA256) || !proofID.MatchString(record.ConfigSHA256) ||
		!proofID.MatchString(record.MetadataSHA256) || !proofID.MatchString(record.OriginalConfigSHA256) {
		return nil, nil, nodeChainError
	}
	canonical, err := json.Marshal(record)
	if err != nil || string(canonical) != input {
		return nil, nil, nodeChainError
	}
	clear(canonical)
	source, err := json.Marshal(record.NodeChainSource)
	if err != nil {
		return nil, nil, nodeChainError
	}
	chain, err := NewNodeChain(string(source))
	clear(source)
	var policy *DesktopNodeChainPolicy
	if err == nil && record.ProjectionKind == nodeChainDesktopPhysicalKind {
		policy, err = NewDesktopNodeChainPolicyWithDevicePreference(chain, record.SessionID, record.TargetOS, record.RestoredMTU, record.DeviceRevision, record.DeviceFixedMTU)
		if err == nil {
			chain = policy.chain
		}
	} else if record.ProjectionKind != "" || record.SessionID != "" {
		return nil, nil, nodeChainError
	} else if err == nil && record.TargetOS != "" {
		chain, err = projectNodeChainWithDevice(chain, desktopNodePolicyInputs{targetOS: record.TargetOS, restoredMTU: record.RestoredMTU, deviceRevision: record.DeviceRevision, deviceFixed: record.DeviceFixedMTU})
	} else if record.RestoredMTU != 0 || record.DeviceRevision != "" || record.DeviceFixedMTU != 0 {
		return nil, nil, nodeChainError
	}
	if err != nil || chain.sourceSHA != record.SourceSHA256 ||
		chain.dns.ConfigSHA256 != record.ConfigSHA256 ||
		externalDigest([]byte(chain.metadata)) != record.MetadataSHA256 ||
		chain.originalConfigSHA != record.OriginalConfigSHA256 {
		return nil, nil, nodeChainError
	}
	return chain, policy, nil
}

func nodeChainNamespace(position int, source, family, original string) string {
	return fmt.Sprintf("routervpn-chain-%d-%s-%s-%s", position, source[:12], family, externalDigest([]byte(original))[:12])
}

func nodeChainSamePhysical(actual, expected []PhysicalEgress) bool {
	return len(actual) != 0 && reflect.DeepEqual(actual, expected)
}

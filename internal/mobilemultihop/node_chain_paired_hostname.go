package mobilemultihop

import (
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"strings"

	"router-vpn/internal/applexray"
)

const enrolledPeerKind = "routervpn-enrolled-peer-hostname-v1"

type nodeChainEnrolledPeer struct {
	Kind string `json:"kind"`
	nodeProfileInputs
}

func (p *nodeChainEnrolledPeer) profile() (map[string]any, error) {
	var m map[string]any
	if p == nil || p.Kind != enrolledPeerKind || exactJSON([]byte(p.ProfileJSON), &m, 256<<10) != nil || !applexray.ValidNodeHostname(predecessorText(m, "endpoint")) {
		return nil, nodeLaunchInputError
	}
	return m, nil
}

func (p *nodeChainEnrolledPeer) compile(addr netip.Addr) (*NodeProfile, error) {
	profile, e := p.profile()
	if e != nil || !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return nil, nodeLaunchInputError
	}
	host := predecessorText(profile, "endpoint")
	freeze := func(raw string) (string, error) {
		files, e := nodeProfileAssets(raw)
		if e != nil {
			return "", e
		}
		defer clearNodeChainIdentityAssets(files)
		bound, e := FreezeNodeTransportAssets(files, host, addr.String())
		if e != nil {
			return "", e
		}
		defer clearNodeChainIdentityAssets(bound)
		data, e := json.Marshal(bound)
		return string(data), e
	}
	files, e := freeze(p.Files)
	if e != nil {
		return nil, e
	}
	start := p.Start
	if start != "" && start != "{}" {
		start, e = freeze(start)
		if e != nil {
			return nil, e
		}
	}
	profile["endpoint"] = addr.String()
	raw, e := json.Marshal(profile)
	if e != nil {
		return nil, e
	}
	node, e := NewNodeProfile(p.Mode, files, string(raw), start, p.DNSBootstrap)
	if e != nil {
		return nil, e
	}
	roots, e := node.PhysicalEgress()
	if e != nil || len(roots) == 0 {
		return nil, nodeLaunchInputError
	}
	for _, root := range roots {
		if root.Host != addr.String() {
			return nil, nodeLaunchInputError
		}
	}
	enrolled, e := json.Marshal(p)
	if e != nil {
		return nil, e
	}
	node.enrolledPeer = p
	node.enrolledSHA = externalDigest(enrolled)
	return node, nil
}

// model checks the entire transport without a DNS lookup. Only a predecessor-bound graph may consume this documentation-range address.
func (p *nodeChainEnrolledPeer) model() (*NodeProfile, error) {
	profile, e := p.profile()
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256([]byte(strings.TrimSuffix(strings.ToLower(predecessorText(profile, "endpoint")), ".")))
	addr := [16]byte{0x20, 0x01, 0x0d, 0xb8}
	copy(addr[4:], sum[:12])
	return p.compile(netip.AddrFrom16(addr))
}

func CaptureEnrolledPeerInput(mode, files, profile, start, bootstrap string) (string, error) {
	p := &nodeChainEnrolledPeer{enrolledPeerKind, nodeProfileInputs{mode, files, profile, start, bootstrap}}
	node, e := p.model()
	if e != nil {
		return "", e
	}
	return node.LaunchInput()
}

func parseEnrolledNodeInput(raw string) (*NodeProfile, error) {
	var p nodeChainEnrolledPeer
	if exactJSON([]byte(raw), &p, NodeLaunchInputLimit) != nil || p.Kind != enrolledPeerKind {
		return ParseNodeLaunchInput(raw)
	}
	canonical, e := json.Marshal(&p)
	if e != nil || string(canonical) != raw {
		return nil, nodeLaunchInputError
	}
	return p.model()
}

func (p *NodeProfile) enrolledSourceSHA() string {
	if p.enrolledPeer != nil {
		return p.enrolledSHA
	}
	return p.source
}

func (n *NodeProfile) boundCompanion(identity string) (string, map[string]any, error) {
	if n.enrolledPeer == nil {
		return identity, n.profile, nil
	}
	p, e := n.enrolledPeer.profile()
	if e != nil {
		return "", nil, e
	}
	files, e := nodeProfileAssets(identity)
	if e != nil {
		return "", nil, e
	}
	defer clearNodeChainIdentityAssets(files)
	host := predecessorText(p, "endpoint")
	if _, e = NativeBaseSourceForEndpoint("wg", files, host); e != nil {
		return "", nil, e
	}
	frozen, e := FreezeNodeTransportAssets(files, host, predecessorText(n.profile, "endpoint"))
	if e != nil {
		return "", nil, e
	}
	defer clearNodeChainIdentityAssets(frozen)
	data, e := json.Marshal(frozen)
	return string(data), n.profile, e
}

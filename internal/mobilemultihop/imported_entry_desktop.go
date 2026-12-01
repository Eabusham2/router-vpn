package mobilemultihop

import (
	"encoding/json"
	"errors"
)

// ImportedPhysicalEgress projects only a constructor-owned imported graph onto
// its actual outer sockets. An ordinary SOCKS UDP relay remains dynamic: its
// control address never grants an unrelated datagram destination permission.
func (c *Controller) ImportedPhysicalEgress() ([]PhysicalEgress, error) {
	return c.importedPhysicalEgress(nil)
}

func (c *Controller) importedPhysicalEgress(desktop *externalDesktopRecorder) ([]PhysicalEgress, error) {
	if c == nil || c.validateImportedDesktopCapture() != nil || c.meta.EntryKind != "external" || c.meta.Execution != "local" || c.generation.Load() != 1 {
		return nil, errors.New("desktop imported path has no captured Local graph")
	}
	var graph map[string]any
	if exactJSON([]byte(c.config), &graph, 4<<20) != nil {
		return nil, nodePhysicalEgressError
	}
	// The imported compiler emits one immutable Local selector. Collapse that
	// alias only in the private projection; the executable graph stays exact.
	rows, ok := graph["outbounds"].([]any)
	if !ok {
		return nil, nodePhysicalEgressError
	}
	kept := make([]any, 0, len(rows))
	found := false
	var final map[string]any
	for _, raw := range rows {
		node, ok := raw.(map[string]any)
		if !ok {
			return nil, nodePhysicalEgressError
		}
		if node["tag"] == "proxy" {
			children, ok := node["outbounds"].([]any)
			if found || node["type"] != "selector" || len(node) != 5 || !ok || len(children) != 1 || children[0] != LocalTag || node["default"] != LocalTag || node["interrupt_exist_connections"] != true {
				return nil, nodePhysicalEgressError
			}
			found = true
			continue
		}
		if node["tag"] == LocalTag {
			node["tag"] = "proxy"
			final = node
		}
		kept = append(kept, node)
	}
	if !found {
		return nil, nodePhysicalEgressError
	}
	endpoints, _ := graph["endpoints"].([]any)
	for _, raw := range endpoints {
		node, ok := raw.(map[string]any)
		if !ok {
			return nil, nodePhysicalEgressError
		}
		if node["tag"] == LocalTag {
			node["tag"] = "proxy"
		}
	}
	graph["outbounds"] = kept
	encoded, err := json.Marshal(graph)
	if err != nil {
		return nil, err
	}
	networks := []string{"tcp", "udp"}
	if c.meta.TransportCapability == "tcp-only" {
		networks = []string{"tcp"}
	}
	dormantNaiveDNS := c.meta.ExitMode == "naive-h2" && c.meta.TransportCapability == "naive-h2-stream" &&
		(c.meta.ExitStartLayer == "" || c.meta.ExitStartLayer == "off" || c.meta.ExitStartLayer == "aes-256-gcm" || c.meta.ExitStartLayer == "aes-256-gcm+xor-whitening")
	var proof nodeChainCapturedTransportProof
	if c.meta.TransportCapability == "uot-v2" {
		body, err := json.Marshal(final)
		if err != nil || final == nil {
			return nil, nodePhysicalEgressError
		}
		proof = &importedSSPhysicalProof{owner: c, config: string(encoded), final: string(body)}
	}
	return compiledPhysicalEgressWithCapturedTransports(string(encoded), networks, desktop, c.meta.EntryTag, dormantNaiveDNS, proof)
}

// Ordinary CONNECT owns its original authenticated SS service asset and the
// exact projected outbound. Inline UoT options alone cannot change egress.
type importedSSPhysicalProof struct {
	owner         *Controller
	config, final string
}

func (p *importedSSPhysicalProof) validate(config string) error {
	c := p.owner
	if config != p.config || c == nil || c.validateImportedDesktopCapture() != nil || c.meta.EntryMode != "http-connect" && c.meta.EntryMode != "https-connect" || c.meta.ExitMode != "shadowsocks" || c.meta.TransportCapability != "uot-v2" {
		return nodePhysicalEgressError
	}
	return ValidateCapturedSSService(c.imported.inputs.ExitFiles, c.meta.ExitNodeID)
}

func (p *importedSSPhysicalProof) udpOverTCP(tag string, row map[string]any) (bool, error) {
	return capturedSSUDPOverTCP(tag, "proxy", p.final, row)
}

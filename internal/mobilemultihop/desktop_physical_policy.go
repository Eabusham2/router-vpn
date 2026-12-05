package mobilemultihop

import "errors"

// A SOCKS relay is negotiated by the original native client. The static graph
// grants its captured TCP control only; the per-operation native owner retains
// the authenticated UDP association and its retirement.
func desktopNodeSOCKSRoot(root ExternalDesktopPhysicalRoot, value map[string]any) bool {
	return root.Family == "outbounds" && root.Type == "socks" && root.DynamicSOCKSUDP &&
		root.SOCKSVersion == "5" && root.SOCKSControl != nil && root.SOCKSControl.Network == "tcp" &&
		len(root.Destinations) == 1 && root.Destinations[0] == *root.SOCKSControl &&
		value["type"] == "socks" && value["version"] == "5" && value["tag"] == root.Tag &&
		predecessorText(value, "server") == root.SOCKSControl.Host && value["server_port"] == float64(root.SOCKSControl.Port) &&
		predecessorText(value, "network") == "" && value["udp_over_tcp"] == nil &&
		(predecessorText(value, "username") == "") == (predecessorText(value, "password") == "") &&
		len(predecessorText(value, "username")) <= 255 && len(predecessorText(value, "password")) <= 255
}

// DesktopPhysicalPolicy is the sealed native lower-transport boundary shared
// by the independently compiled Router-node, imported-entry and ordered-chain
// policy types. Its private method prevents caller-created metadata adapters.
// Native paths retain their exact concrete policy pointer through admission,
// activation and retirement; a fresh identical policy is a different owner.
type DesktopPhysicalPolicy interface {
	Validate() error
	Config() string
	PhysicalReadValidated() (string, DesktopPhysicalMetadata, DesktopPhysicalCapture, error)
	desktopPhysicalPolicy()
}

type DesktopPhysicalMetadata struct {
	Kind, SessionID, TargetOS, SourceSHA256, ConfigSHA256 string
	ProfileID, NodeID, Mode, StartLayer                   string
	KillSwitchPolicy, IPv6Mode                            string
	HomeLANAccess, AppTCP                                 bool
	RestoredMTU                                           int
	DeviceFixedMTU                                        int
	DeviceRevision                                        string `json:"device_mtu_revision,omitempty"`
}

type DesktopPhysicalCapture struct {
	TUNTag, IPv6Mode    string
	SOCKSUtility        bool
	ConfiguredMTU       int
	SelectedDNS         ExternalDesktopDNS
	BootstrapDNS        []ExternalDesktopDNS
	PhysicalRoots       []ExternalDesktopPhysicalRoot
	PrivateDestinations []PhysicalEgress
}

// ReadDesktopPhysicalPolicy additionally checks the concrete constructor type.
// Embedding this interface in a caller-defined wrapper cannot substitute its
// own validation or projected fields for an original sealed authority.
func ReadDesktopPhysicalPolicy(policy DesktopPhysicalPolicy) (string, DesktopPhysicalMetadata, DesktopPhysicalCapture, error) {
	switch policy := policy.(type) {
	case *DesktopNodePolicy:
		return policy.PhysicalReadValidated()
	case *DesktopImportedPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainSOCKSPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainCONNECTPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainCONNECTExecutionPhysicalPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainSOCKSExecutionPhysicalPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainOpenVPNExecutionPhysicalPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainMultipleImportedExecutionPhysicalPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeChainExecutionPhysicalPolicy:
		return policy.PhysicalReadValidated()
	case *DesktopNodeCandidatePreparationPolicy:
		return policy.PhysicalReadValidated()
	default:
		return "", DesktopPhysicalMetadata{}, DesktopPhysicalCapture{}, errors.New("native physical policy has no admitted sealed constructor")
	}
}

// ReadDesktopProtectionProfileID keeps durable protection attribution separate
// from a prefix's native proof identity. Only a validated concrete policy can
// supply this identity; caller-provided metadata or interface wrappers cannot.
func ReadDesktopProtectionProfileID(policy DesktopPhysicalPolicy) (string, error) {
	_, metadata, _, err := ReadDesktopPhysicalPolicy(policy)
	if err != nil {
		return "", err
	}
	if prefix, ok := policy.(*DesktopNodeCandidatePreparationPolicy); ok {
		return prefix.Metadata().PolicyProfileID, nil
	}
	return metadata.ProfileID, nil
}

func (*DesktopNodePolicy) desktopPhysicalPolicy() {}

func (p *DesktopNodePolicy) PhysicalReadValidated() (string, DesktopPhysicalMetadata, DesktopPhysicalCapture, error) {
	config, meta, capture, err := p.ReadValidated()
	if err != nil {
		return "", DesktopPhysicalMetadata{}, DesktopPhysicalCapture{}, err
	}
	return config, DesktopPhysicalMetadata{
			Kind: "node", SessionID: meta.SessionID, TargetOS: meta.TargetOS,
			SourceSHA256: meta.SourceSHA256, ConfigSHA256: meta.ConfigSHA256, ProfileID: meta.ProfileID,
			NodeID: meta.NodeID, Mode: meta.Mode, StartLayer: meta.StartLayer,
			KillSwitchPolicy: meta.KillSwitchPolicy, IPv6Mode: meta.IPv6Mode, HomeLANAccess: meta.HomeLANAccess, AppTCP: meta.AppTCP,
			RestoredMTU: meta.RestoredMTU, DeviceFixedMTU: meta.DeviceFixedMTU, DeviceRevision: meta.DeviceRevision,
		}, DesktopPhysicalCapture{
			TUNTag: capture.TUNTag, IPv6Mode: capture.IPv6Mode, ConfiguredMTU: capture.ConfiguredMTU,
			SOCKSUtility: capture.SOCKSUtility,
			SelectedDNS:  capture.SelectedDNS, BootstrapDNS: capture.BootstrapDNS, PhysicalRoots: capture.PhysicalRoots,
			PrivateDestinations: capture.PrivateDestinations,
		}, nil
}

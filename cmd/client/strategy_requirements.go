package main

import (
	"fmt"
	"runtime"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
)

// Candidate filtering follows the same complete-engine selection as Connect.
// The launch still verifies every bundled payload and proves the captured path;
// a capability check never creates a Connected result.
func desktopStartLayerSupportsRawMode(mode string) bool {
	return common.StartLayerSupportsRawMode(mode) || desktopNodeNativeSelected(mode)
}

// modeMeetsAutoRequirements is intentionally used only by AUTO/SMART AUTO.
// Manual logical modes and CUSTOM remain explicit user choices and are not
// silently rewritten by these convenience filters.
func modeMeetsAutoRequirements(mode common.Mode, profile common.RouterProfile) (bool, string) {
	return modeMeetsAutoRequirementsWithStartLayer(mode, profile, desktopStartLayerSupportsRawMode(mode.ID))
}

func (a *app) modeMeetsAutoRequirements(mode common.Mode, profile common.RouterProfile) (bool, string) {
	// The owned Windows controller captures App and Data separately. Its
	// candidate selection must agree with Connect rather than search Data for
	// an unrelated package marker. Actual preparation still verifies package,
	// supported graph, credentials and policy before stopping a proved path.
	return modeMeetsAutoRequirementsWithStartLayer(mode, profile,
		desktopStartLayerSupportsRawMode(mode.ID) || a.desktopNodeConnectionSelected(mode.ID))
}

func modeMeetsAutoRequirementsWithStartLayer(mode common.Mode, profile common.RouterProfile, startLayerSupported bool) (bool, string) {
	if err := desktopRequiredTransport(profile, mode.ID); err != nil {
		return false, fmt.Sprintf("%s filtered: %v", mode.ID, err)
	}
	startLayer, err := common.NormalizeStartLayerMode(profile.StartLayer)
	if err != nil {
		return false, fmt.Sprintf("%s filtered: invalid Start Layer preference: %v", mode.ID, err)
	}
	if startLayer != common.StartLayerOff && !startLayerSupported {
		return false, fmt.Sprintf("%s filtered: Start Layer %s is enabled and this runtime has no proved AES pre-tunnel composition path", mode.ID, startLayer)
	}
	if profile.AutoRequireEncrypted && !modeHasEncryptedTransport(mode) {
		return false, fmt.Sprintf("%s filtered: Require encrypted is enabled and this runtime has no recognized encrypted tunnel/transport layer", mode.ID)
	}
	if profile.AutoRequireObfuscation && !modeHasObfuscation(mode) && !common.StartLayerHasXORWhitening(startLayer) {
		return false, fmt.Sprintf("%s filtered: Require obfuscation is enabled and this runtime has no recognized camouflage/obfuscation layer", mode.ID)
	}
	return true, ""
}

func desktopRequiredTransport(profile common.RouterProfile, mode string) error {
	if profile.SplitTunnelMode != "" && profile.SplitTunnelMode != "off" {
		supported := mobilemultihop.DesktopLinuxNodePhysicalGraphSupported(mode, profile.StartLayer)
		if runtime.GOOS == "windows" {
			supported = mobilemultihop.DesktopNodePhysicalGraphSupported(mode, profile.StartLayer)
		}
		if !desktopAppPolicySupported(profile) || !supported {
			return fmt.Errorf("per-app TCP routing requires a supported single native Router node with the kill switch off")
		}
		if err := mobilemultihop.ValidateDesktopAppChoices(runtime.GOOS, profile.SplitTunnelMode, profile.SplitTunnelApps); err != nil {
			return err
		}
	}
	if profile.AutoRequirePQ && !common.ModeHasQuantumResistance(mode) {
		return fmt.Errorf("profile %q requires quantum resistance on every traffic lane of mode %q", profile.ID, mode)
	}
	return nil
}

func desktopAppPolicySupported(p common.RouterProfile) bool {
	return (runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "linux") && (p.KillSwitchPolicy == "off" || p.KillSwitchPolicy == "" && !p.KillSwitch) &&
		p.External == nil && p.NodeKind != "external" && !p.MultihopEnabled && len(p.MultihopNodes) < 2
}

func validateDesktopMultihopTransport(s multihopSelection, err error) (multihopSelection, error) {
	if err != nil {
		return multihopSelection{}, err
	}
	members := s.Nodes
	if len(members) == 0 {
		members = []desktopNodeChainMember{{Profile: s.Entry, Mode: s.EntryMode}, {Profile: s.Exit, Mode: s.ExitMode}}
	}
	if s.Control.SplitTunnelMode != "" && s.Control.SplitTunnelMode != "off" {
		return multihopSelection{}, fmt.Errorf("desktop per-app routing has no process-routing owner for control profile %q", s.Control.ID)
	}
	if s.Control.DNSParallel && s.Control.ID != s.Exit.ID {
		return multihopSelection{}, fmt.Errorf("configure parallel DNS on the final node that owns application DNS")
	}
	for index, member := range members {
		if member.Profile.SplitTunnelMode != "" && member.Profile.SplitTunnelMode != "off" {
			return multihopSelection{}, fmt.Errorf("per-app routing requires a single paired native Router node")
		}
		if err := desktopRequiredTransport(member.Profile, member.Mode); err != nil {
			return multihopSelection{}, err
		}
		if member.Profile.DNSParallel && index != len(members)-1 {
			return multihopSelection{}, fmt.Errorf("configure parallel DNS on the final node that owns application DNS")
		}
	}
	return s, nil
}

func normalizedModeLayers(mode common.Mode) map[string]bool {
	out := make(map[string]bool, len(mode.Layers))
	for _, raw := range mode.Layers {
		if value := strings.ToLower(strings.TrimSpace(raw)); value != "" {
			out[value] = true
		}
	}
	return out
}

func modeHasEncryptedTransport(mode common.Mode) bool {
	layers := normalizedModeLayers(mode)
	for _, value := range []string{
		"wireguard", "amneziawg", "amneziawg2", "shadowsocks2022",
		"reality", "hysteria2", "tls", "https", "xtls-vision",
		"naive", "vless-pq", "rosenpass-pq",
	} {
		if layers[value] {
			return true
		}
	}
	return false
}

func modeHasObfuscation(mode common.Mode) bool {
	layers := normalizedModeLayers(mode)
	for _, value := range []string{
		"light-obfuscation", "strong-obfuscation", "reality", "salamander",
		"v2ray-plugin", "websocket", "utls-chrome", "finalmask", "xhttp",
		"naive", "https", "protocol-split",
	} {
		if layers[value] {
			return true
		}
	}
	return false
}

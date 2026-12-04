package main

import (
	"encoding/json"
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
	mode = a.selectedHysteriaMask(mode, profile)
	encrypted, obfuscated := modeHasEncryptedTransport(mode), modeHasObfuscation(mode)
	if mode.ID == "custom" {
		if err := common.ValidateCustomTransports(profile.CustomTransports); err != nil || len(profile.CustomTransports) == 0 {
			return false, "ordered CUSTOM requires a valid captured transport sequence"
		}
		encrypted = false
		for position, id := range profile.CustomTransports {
			found := false
			for _, unit := range a.modes {
				if unit.ID != id {
					continue
				}
				found = true
				unit = a.selectedHysteriaMask(unit, profile)
				encrypted = encrypted || modeHasEncryptedTransport(unit)
				if position == len(profile.CustomTransports)-1 {
					// Inner camouflage is carried inside the outermost protocol.
					obfuscated = modeHasObfuscation(unit)
				}
				break
			}
			if !found {
				return false, fmt.Sprintf("CUSTOM transport %q is absent from this node's catalog", id)
			}
		}
	}
	return modeMeetsAutoRequirementsWithProperties(mode, profile,
		desktopStartLayerSupportsRawMode(mode.ID) || a.desktopNodeConnectionSelected(mode.ID), encrypted, obfuscated)
}

// Salamander is optional node state, so a global catalog cannot grant it to
// AUTO/CUSTOM after an administrator disables it on the paired listener.
func (a *app) selectedHysteriaMask(mode common.Mode, profile common.RouterProfile) common.Mode {
	if mode.ID != "hysteria2" {
		return mode
	}
	mode.Layers = []string{"hysteria2", "quic"}
	files, err := readDesktopNodeAssets(clientRoot(a), profile.ID, mode.ID)
	if err != nil {
		return mode
	}
	var config struct {
		Outbounds []struct {
			Type string `json:"type"`
			Tag  string `json:"tag"`
			Obfs *struct {
				Type     string `json:"type"`
				Password string `json:"password"`
			} `json:"obfs"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(files["sing-box.json"], &config) == nil {
		for _, proxy := range config.Outbounds {
			if proxy.Type == "hysteria2" && proxy.Tag == "proxy" && proxy.Obfs != nil && proxy.Obfs.Type == "salamander" && proxy.Obfs.Password != "" {
				mode.Layers = append(mode.Layers, "salamander")
			}
		}
	}
	return mode
}

func modeMeetsAutoRequirementsWithStartLayer(mode common.Mode, profile common.RouterProfile, startLayerSupported bool) (bool, string) {
	return modeMeetsAutoRequirementsWithProperties(mode, profile, startLayerSupported, modeHasEncryptedTransport(mode), modeHasObfuscation(mode))
}

func modeMeetsAutoRequirementsWithProperties(mode common.Mode, profile common.RouterProfile, startLayerSupported, encrypted, obfuscated bool) (bool, string) {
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
	if profile.AutoRequireEncrypted && !encrypted {
		return false, fmt.Sprintf("%s filtered: Require encrypted is enabled and this runtime has no recognized encrypted tunnel/transport layer", mode.ID)
	}
	if profile.AutoRequireObfuscation && !obfuscated && !common.StartLayerHasXORWhitening(startLayer) {
		return false, fmt.Sprintf("%s filtered: Require obfuscation is enabled and this runtime has no recognized camouflage/obfuscation layer", mode.ID)
	}
	return true, ""
}

func desktopRequiredTransport(profile common.RouterProfile, mode string) error {
	ordered := mode == "custom" && len(profile.CustomTransports) != 0
	if mode == "custom" {
		if !ordered {
			return fmt.Errorf("ordered CUSTOM requires complete transport units")
		}
		if err := common.ValidateCustomTransports(profile.CustomTransports); err != nil {
			return err
		}
	}
	if desktopHasAppRouting(profile) {
		if !desktopAppPolicySupported(profile) {
			return fmt.Errorf("profile %q requires a supported native desktop application routing policy", profile.ID)
		}
		if mode != "external" && profile.External == nil && !mobilemultihop.NodeProfileMode(mode) && !ordered {
			return fmt.Errorf("mode %q has no captured application routing owner", mode)
		}
		if err := mobilemultihop.ValidateDesktopAppChoices(runtime.GOOS, profile.SplitTunnelMode, profile.SplitTunnelApps); err != nil {
			return err
		}
	}
	pq := common.ModeHasQuantumResistance(mode)
	if ordered {
		for _, unit := range profile.CustomTransports {
			pq = pq || common.ModeHasQuantumResistance(unit)
		}
	}
	if profile.AutoRequirePQ && !pq {
		return fmt.Errorf("profile %q requires quantum resistance on every traffic lane of mode %q", profile.ID, mode)
	}
	return nil
}

func desktopHasAppRouting(p common.RouterProfile) bool {
	return p.SplitTunnelMode != "" && p.SplitTunnelMode != "off"
}

func desktopAppPolicySupported(p common.RouterProfile) bool {
	return (runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "linux") && (p.KillSwitchPolicy == "" || mobilemultihop.DesktopAppProtectionSupported(p.KillSwitchPolicy)) &&
		(p.External == nil || desktopTorProtocol(p.External.Protocol) || mobilemultihop.NodeChainExternalCandidateMode(p.External.Protocol))
}

func validateDesktopMultihopTransport(s multihopSelection, err error) (multihopSelection, error) {
	if err != nil {
		return multihopSelection{}, err
	}
	members := s.Nodes
	if len(members) == 0 {
		members = []desktopNodeChainMember{{Profile: s.Entry, Mode: s.EntryMode}, {Profile: s.Exit, Mode: s.ExitMode}}
	}
	if desktopHasAppRouting(s.Control) {
		owned := false
		for _, member := range members {
			if member.Profile.ID == s.Control.ID {
				owned = true
				break
			}
		}
		if !owned {
			return multihopSelection{}, fmt.Errorf("application selection belongs to control profile %q outside the ordered path", s.Control.ID)
		}
	}
	if s.Control.DNSParallel && s.Control.ID != s.Exit.ID {
		return multihopSelection{}, fmt.Errorf("configure parallel DNS on the final node that owns application DNS")
	}
	for index, member := range members {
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

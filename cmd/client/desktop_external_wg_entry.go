package main

import (
	"encoding/json"
	"errors"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
)

// This shape selects only the captured Local ordinary WG/AWG entry -> SS, HTTP(S) CONNECT, Hysteria2 with its captured exit layer, SOCKS5, WireGuard, AmneziaWG or bounded OpenVPN exit.
// It supplies no source, socket or native admission authority by itself.
func desktopExternalPacketEntryExitProtocol(protocol string) bool {
	return protocol == "openvpn" || protocol == "wireguard" || protocol == "amneziawg" || protocol == "shadowsocks" || protocol == "http-connect" || protocol == "https-connect" || protocol == "hysteria2" || protocol == "socks5"
}

func desktopExternalPacketEntryFinalLayer(profile common.RouterProfile) bool {
	if profile.StartLayer == "" || profile.StartLayer == common.StartLayerOff {
		return true
	}
	return profile.External != nil && profile.External.Protocol == "hysteria2" &&
		(profile.StartLayer == common.StartLayerAES256GCM || profile.StartLayer == common.StartLayerAES256GCMXOR) &&
		profile.External.StartLayer != nil && profile.External.StartLayer.Mode == profile.StartLayer
}

func desktopExternalPacketEntryOwner(owner *desktopExternalRuntime) bool {
	if owner == nil || owner.direct || owner.predecessor != "" || owner.selection != "local" ||
		owner.profile.NodeKind != "external" || owner.profile.External == nil || !desktopExternalPacketEntryExitProtocol(owner.profile.External.Protocol) ||
		owner.entry.NodeKind != "external" || owner.entry.External == nil || (owner.entry.External.Protocol != "wireguard" && owner.entry.External.Protocol != "amneziawg") ||
		owner.entry.ID == "" || owner.entry.ID == owner.profile.ID ||
		!desktopExternalPacketEntryFinalLayer(owner.profile) || owner.entry.StartLayer != "" && owner.entry.StartLayer != "off" ||
		owner.profile.MultihopExecution != "" && owner.profile.MultihopExecution != "local" || owner.profile.MultihopEntryMode != "" {
		return false
	}
	policy := desktopExternalProtectionPolicy(owner.profile, owner.entry, false)
	return policy == "off" || policy == "on-connect" || policy == "always"
}

func validateDesktopMacOSExternalSources(profile, entry common.RouterProfile, launch *desktopNodeLaunch) error {
	if launch == nil || launch.external == nil {
		return errors.New("macOS external source lost its original launch")
	}
	if launch.external.direct {
		return validateDesktopWindowsExternalSource(profile, launch)
	}
	owner := launch.external
	linuxEntry := owner.physical != nil && owner.physical.Metadata().TargetOS == "linux" && desktopExternalLinuxEntryOwner(owner)
	if !desktopExternalRetainedEntryOwner(owner) && !linuxEntry || profile.ID != launch.policyProfileID || entry.ID != launch.profileID ||
		profile.ID != owner.profile.ID || entry.ID != owner.entry.ID {
		return errors.New("macOS entry source lost its two original saved profiles")
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return validateDesktopRetainedExternalSourcesLocked(profile, entry, launch)
}

// Caller retains the source lock; saved-source callers also retain app.mu.
func validateDesktopRetainedExternalSourcesLocked(profile, entry common.RouterProfile, launch *desktopNodeLaunch) error {
	if launch == nil || launch.external == nil {
		return errors.New("retained external entry lost its captured launch")
	}
	owner := launch.external
	if owner.physical == nil || !desktopExternalRetainedEntryForOS(owner, owner.physical.Metadata().TargetOS) || profile.ID != launch.policyProfileID || entry.ID != launch.profileID || profile.ID != owner.profile.ID || entry.ID != owner.entry.ID {
		return errors.New("retained external entry changed its two original saved identities")
	}
	if desktopExternalOpenVPNEntryOwner(owner) && profile.MultihopExecution != "" && profile.MultihopExecution != "local" {
		return errors.New("retained OpenVPN entry changed its captured Local execution")
	}
	selected, err := externalRuntimePolicy(profile)
	if err == nil {
		selected, err = externalDNSPolicyForPath(selected, entry, false)
	}
	if err != nil {
		return err
	}
	selected.MultihopEnabled, selected.MultihopEntryID, selected.MultihopExitID = true, entry.ID, profile.ID
	selected.MultihopExecution, selected.MultihopEntryMode = "local", ""
	server := desktopWindowsExternalRouterPairedOwner(owner)
	linuxRouter := owner.physical.Metadata().TargetOS == "linux" && owner.predecessor != "" && desktopExternalLinuxEntryOwner(owner)
	if server && (profile.MultihopExecution != owner.profile.MultihopExecution || !desktopWindowsExternalRouterPairedGraph(profile, entry, owner.selection)) {
		return errors.New("retained Router source changed its captured execution or entry")
	}
	if server {
		selected.MultihopExecution, selected.MultihopEntryMode = owner.profile.MultihopExecution, "wg"
	}
	if linuxRouter {
		selected.MultihopEntryMode = "wg"
	}
	selected, err = freezeDesktopExternalProfile(selected, owner.profile.Endpoint)
	if err != nil || desktopOwnedNodeProfileToken(selected) != desktopOwnedNodeProfileToken(owner.profile) ||
		[3]bool{selected.DAITAEnabled, selected.JumboTUN, selected.SocksEnabled} != [3]bool{owner.profile.DAITAEnabled, owner.profile.JumboTUN, owner.profile.SocksEnabled} {
		return errors.Join(err, errors.New("retained external entry path replaced its captured final policy"))
	}
	var frozen common.RouterProfile
	if server || linuxRouter {
		frozen = cloneRouterProfile(entry)
		if frozen.NodeKind == "" {
			frozen.NodeKind = "router-vpn"
		}
		frozen.Endpoint = launch.endpoint
	} else {
		frozen, err = freezeDesktopExternalProfile(entry, launch.endpoint)
	}
	if err != nil || desktopOwnedNodeProfileToken(frozen) != desktopOwnedNodeProfileToken(owner.entry) ||
		[3]bool{frozen.DAITAEnabled, frozen.JumboTUN, frozen.SocksEnabled} != [3]bool{owner.entry.DAITAEnabled, owner.entry.JumboTUN, owner.entry.SocksEnabled} {
		return errors.Join(err, errors.New("retained external entry path replaced its original entry source"))
	}
	original, err := mobilemultihop.NewExternalPolicy(string(owner.source), string(owner.capture))
	if err != nil || owner.physical == nil || owner.physical.Validate() != nil ||
		original.SourceSHA256() != owner.physical.OriginalPolicy().SourceSHA256() || original.Config() != owner.physical.OriginalPolicy().Config() || original.Metadata() != owner.physical.OriginalPolicy().Metadata() {
		return errors.Join(err, errors.New("retained external entry path lost its independently sealed full graph"))
	}
	var captured struct {
		Profile common.RouterProfile `json:"profile"`
		Entry   common.RouterProfile `json:"entry"`
	}
	if json.Unmarshal(owner.capture, &captured) != nil || desktopOwnedNodeProfileToken(captured.Profile) != desktopOwnedNodeProfileToken(owner.profile) || desktopOwnedNodeProfileToken(captured.Entry) != desktopOwnedNodeProfileToken(owner.entry) {
		return errors.New("retained external entry path changed its captured private sources")
	}
	return nil
}

// The physical profile identifies the first hop. UI, saved policy, measurements
// and restoration identify the final external node for a composed ordinary path.
func desktopExternalPathProfileID(launch *desktopNodeLaunch) string {
	if launch == nil {
		return ""
	}
	if launch.external != nil && launch.external.standard != nil {
		return launch.external.standard.control.ID
	}
	if launch.external != nil || launch.candidatePrefix != nil {
		return launch.policyProfileID
	}
	return launch.profileID
}

// Linux admits the original Local graph to its complete native validator.
// Shape eligibility supplies no lower-socket or predecessor authority.
func desktopExternalLinuxEntryOwner(owner *desktopExternalRuntime) bool {
	if owner == nil || owner.direct || owner.selection != "local" || owner.profile.NodeKind != "external" || owner.profile.External == nil ||
		!desktopExternalPacketEntryExitProtocol(owner.profile.External.Protocol) || owner.entry.ID == "" || owner.entry.ID == owner.profile.ID ||
		owner.profile.MultihopExecution != "" && owner.profile.MultihopExecution != "local" {
		return false
	}
	if owner.entry.NodeKind == "" || owner.entry.NodeKind == "router-vpn" {
		return owner.entry.External == nil && owner.predecessor != "" && owner.profile.MultihopEntryMode == "wg"
	}
	return owner.entry.NodeKind == "external" && owner.entry.External != nil && owner.predecessor == "" && owner.profile.MultihopEntryMode == "" &&
		desktopExternalPacketEntryExitProtocol(owner.entry.External.Protocol)
}

func desktopExternalRetainedEntryForOS(owner *desktopExternalRuntime, target string) bool {
	if desktopExternalCapturedProtectionPolicy(owner) == "" {
		return false
	}
	return target == "darwin" && (desktopExternalPacketEntryOwner(owner) || desktopExternalSSEntryOwner(owner) || desktopExternalOpenVPNEntryOwner(owner)) || target == "linux" && desktopExternalLinuxEntryOwner(owner) || target == "windows" && (desktopWindowsExternalSSEntryOwner(owner) || desktopWindowsExternalRouterPairedOwner(owner) || desktopExternalOpenVPNEntryOwner(owner))
}

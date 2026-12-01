package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
)

type profileSettingsRequest struct {
	AutoRequirePQ          *bool                 `json:"auto_require_pq,omitempty"`
	DNSParallel            *bool                 `json:"dns_parallel,omitempty"`
	DNSUpstreams           *[]common.DNSUpstream `json:"dns_upstreams,omitempty"`
	SplitTunnelMode        *string               `json:"split_tunnel_mode,omitempty"`
	SplitTunnelApps        *[]string             `json:"split_tunnel_apps,omitempty"`
	ProfileID              *string               `json:"profile_id,omitempty"`
	ProfileToken           *string               `json:"profile_token,omitempty"`
	HomeLANAccess          *bool                 `json:"home_lan_access,omitempty"`
	KillSwitchPolicy       *string               `json:"kill_switch_policy,omitempty"`
	IPv6Mode               *string               `json:"ipv6_mode,omitempty"`
	StartupMode            *string               `json:"startup_mode,omitempty"`
	AutoConnect            *bool                 `json:"auto_connect,omitempty"`
	AutoRequireEncrypted   *bool                 `json:"auto_require_encrypted,omitempty"`
	AutoRequireObfuscation *bool                 `json:"auto_require_obfuscation,omitempty"`
	BaseTunnel             *string               `json:"base_tunnel,omitempty"`
	BaseFallback           *bool                 `json:"base_fallback,omitempty"`
	StartLayer             *string               `json:"start_layer,omitempty"`
	MTUPolicy              *string               `json:"mtu_policy,omitempty"`
	ManualMTU              *int                  `json:"manual_mtu,omitempty"`
	DAITAEnabled           *bool                 `json:"daita_enabled,omitempty"`
	JumboTUN               *bool                 `json:"jumbo_tun,omitempty"`
	SocksEnabled           *bool                 `json:"socks_enabled,omitempty"`
}

type profileSettingsResponse struct {
	AutoRequirePQ          bool                 `json:"auto_require_pq"`
	DNSParallel            bool                 `json:"dns_parallel"`
	DNSUpstreams           []common.DNSUpstream `json:"dns_upstreams"`
	DNSParallelSupported   bool                 `json:"dns_parallel_supported"`
	DNSParallelReason      string               `json:"dns_parallel_reason,omitempty"`
	SplitTunnelMode        string               `json:"split_tunnel_mode"`
	SplitTunnelApps        []string             `json:"split_tunnel_apps"`
	SplitTunnelSupported   bool                 `json:"split_tunnel_supported"`
	SplitTunnelReason      string               `json:"split_tunnel_reason,omitempty"`
	ProfileToken           string               `json:"profile_token"`
	ProfileID              string               `json:"profile_id"`
	HomeLANAccess          bool                 `json:"home_lan_access"`
	KillSwitchPolicy       string               `json:"kill_switch_policy"`
	IPv6Mode               string               `json:"ipv6_mode"`
	StartupMode            string               `json:"startup_mode"`
	AutoConnect            bool                 `json:"auto_connect"`
	AutoRequireEncrypted   bool                 `json:"auto_require_encrypted"`
	AutoRequireObfuscation bool                 `json:"auto_require_obfuscation"`
	BaseTunnel             string               `json:"base_tunnel"`
	BaseFallback           bool                 `json:"base_fallback"`
	StartLayer             string               `json:"start_layer"`
	MTUPolicy              string               `json:"mtu_policy"`
	ManualMTU              int                  `json:"manual_mtu,omitempty"`
	EffectiveMTU           int                  `json:"effective_mtu,omitempty"`
	EffectiveMTUSource     string               `json:"effective_mtu_source,omitempty"`
	DAITAEnabled           bool                 `json:"daita_enabled"`
	JumboTUN               bool                 `json:"jumbo_tun"`
	SocksEnabled           bool                 `json:"socks_enabled"`
	Note                   string               `json:"note"`
}

func profileSettingsBusy(connected bool, phase string) bool {
	if connected {
		return true
	}
	phase = strings.ToLower(strings.TrimSpace(phase))
	// Fail closed for every transition/proof phase and every unknown future
	// phase. Only explicit, stable disconnected states permit mutation.
	switch phase {
	case "", "off", "failed":
		return false
	default:
		return true
	}
}

func registerProfileSettingsRoute(h *http.ServeMux, a *app) {
	a.mu.Lock()
	if p, ok := a.profileByIDLocked(a.profiles.SelectedID); ok && !profileSettingsBusy(a.state.Connected, a.state.Phase) {
		a.syncProfileOptionStateLocked(p)
	}
	a.mu.Unlock()
	h.HandleFunc("/api/profile/settings", a.profileSettings)
	h.HandleFunc("/api/profile/startup", a.profileStartupSettings)
	h.HandleFunc("/api/profile/protection", a.profileProtectionSettings)
	h.HandleFunc("/api/profile/device", a.profileDeviceSettings)
	h.HandleFunc("/api/device/mtu", a.deviceMTUSettings)
}

func (a *app) syncProfileOptionStateLocked(p common.RouterProfile) {
	a.state.DAITA = p.DAITAEnabled
	a.state.Jumbo = p.JumboTUN
	a.state.Socks = p.SocksEnabled
}

func (a *app) profileSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		release, err := a.beginMutationOperation(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		defer release()
	}
	a.mu.Lock()
	selected := a.profiles.SelectedID
	profile, ok := a.profileByIDLocked(selected)
	profile = cloneRouterProfile(profile)
	busy := profileSettingsBusy(a.state.Connected, a.state.Phase)
	if ok && !busy {
		a.syncProfileOptionStateLocked(profile)
	}
	a.mu.Unlock()
	if !ok {
		http.Error(w, "add and select your home router first", http.StatusBadRequest)
		return
	}
	if strings.EqualFold(strings.TrimSpace(profile.NodeKind), "external") || profile.External != nil {
		http.Error(w, "Router VPN profile settings apply only to Router VPN home nodes; external exits own their protocol settings", http.StatusConflict)
		return
	}
	if r.Method == http.MethodGet {
		writeProfileSettings(w, profile)
		return
	}
	if busy {
		http.Error(w, "disconnect or let the active AUTO/SMART/CUSTOM transition finish before changing Router VPN profile settings", http.StatusConflict)
		return
	}
	var request profileSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&request); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	source := publicProfileToken(profile)
	if request.ProfileID != nil || request.ProfileToken != nil {
		if request.ProfileID == nil || request.ProfileToken == nil || *request.ProfileID != selected || *request.ProfileToken != source {
			http.Error(w, "selected node or settings changed; reopen Settings", http.StatusConflict)
			return
		}
	}
	if request.KillSwitchPolicy != nil {
		desired, err := applyProfileSettings(profile, request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := a.guardDesktopProtectionPreference(desired.KillSwitchPolicy); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}

	a.mu.Lock()
	if a.controllerClosingLocked() || profileSettingsBusy(a.state.Connected, a.state.Phase) {
		a.mu.Unlock()
		http.Error(w, "disconnect or let the active AUTO/SMART/CUSTOM transition finish before changing Router VPN profile settings", http.StatusConflict)
		return
	}
	current, exists := a.profileByIDLocked(selected)
	if !exists || a.profiles.SelectedID != selected || publicProfileToken(current) != source {
		a.mu.Unlock()
		http.Error(w, "selected node or settings changed; reopen Settings", http.StatusConflict)
		return
	}
	// Measurements and display metadata can refresh independently of an edit.
	// Apply the requested preferences to the current record under its lock.
	updated, err := applyProfileSettings(cloneRouterProfile(current), request)
	if err != nil {
		a.mu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	oldState := a.state
	for i := range a.profiles.Profiles {
		if a.profiles.Profiles[i].ID == selected {
			a.profiles.Profiles[i] = updated
			break
		}
	}
	a.syncProfileOptionStateLocked(updated)
	err = a.persistProfilesLocked()
	if err != nil {
		for i := range a.profiles.Profiles {
			if a.profiles.Profiles[i].ID == selected {
				a.profiles.Profiles[i] = current
				break
			}
		}
		a.state = oldState
	}
	a.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeProfileSettings(w, updated)
}

func applyProfileSettings(profile common.RouterProfile, q profileSettingsRequest) (common.RouterProfile, error) {
	updated := profile
	if q.AutoRequirePQ != nil {
		updated.AutoRequirePQ = *q.AutoRequirePQ
	}
	if q.DNSParallel != nil {
		updated.DNSParallel = *q.DNSParallel
	}
	if q.DNSUpstreams != nil {
		updated.DNSUpstreams = append([]common.DNSUpstream(nil), (*q.DNSUpstreams)...)
	}
	if q.SplitTunnelMode != nil {
		updated.SplitTunnelMode = *q.SplitTunnelMode
	}
	if q.SplitTunnelApps != nil {
		updated.SplitTunnelApps = append([]string(nil), (*q.SplitTunnelApps)...)
	}
	if q.HomeLANAccess != nil {
		updated.HomeLANAccess = *q.HomeLANAccess
	}
	if q.KillSwitchPolicy != nil {
		updated.KillSwitchPolicy = strings.ToLower(strings.TrimSpace(*q.KillSwitchPolicy))
		updated.KillSwitch = updated.KillSwitchPolicy != "off"
	}
	if q.IPv6Mode != nil {
		updated.IPv6Mode = strings.ToLower(strings.TrimSpace(*q.IPv6Mode))
	}
	if q.StartupMode != nil {
		updated.StartupMode = strings.ToLower(strings.TrimSpace(*q.StartupMode))
	}
	if q.AutoConnect != nil {
		updated.AutoConnect = *q.AutoConnect
	}
	if q.AutoRequireEncrypted != nil {
		updated.AutoRequireEncrypted = *q.AutoRequireEncrypted
	}
	if q.AutoRequireObfuscation != nil {
		updated.AutoRequireObfuscation = *q.AutoRequireObfuscation
	}
	if q.BaseTunnel != nil {
		value := strings.ToLower(strings.TrimSpace(*q.BaseTunnel))
		switch value {
		case "", "auto":
			updated.BaseTunnel = "auto"
		case "wg", "awg":
			updated.BaseTunnel = value
		default:
			return profile, errors.New("base_tunnel must be auto, wg, or awg")
		}
	}
	if q.BaseFallback != nil {
		updated.BaseFallback = *q.BaseFallback
	}
	if q.StartLayer != nil {
		value, err := common.NormalizeStartLayerMode(*q.StartLayer)
		if err != nil {
			return profile, err
		}
		updated.StartLayer = value
	}
	if q.MTUPolicy != nil {
		updated.MTUPolicy = strings.ToLower(strings.TrimSpace(*q.MTUPolicy))
	}
	if q.ManualMTU != nil {
		updated.ManualMTU = *q.ManualMTU
	}
	if updated.MTUPolicy != "manual" {
		updated.ManualMTU = 0
	}
	if q.DAITAEnabled != nil {
		updated.DAITAEnabled = *q.DAITAEnabled
	}
	if q.JumboTUN != nil {
		updated.JumboTUN = *q.JumboTUN
	}
	if q.SocksEnabled != nil {
		updated.SocksEnabled = *q.SocksEnabled
	}
	if err := common.NormalizeRouterProfile(&updated); err != nil {
		return profile, err
	}
	if updated.SplitTunnelMode != "off" {
		if !desktopAppPolicySupported(updated) {
			return profile, errors.New("per-app TCP routing requires a supported single paired node and kill switch Off")
		}
		if err := mobilemultihop.ValidateDesktopAppChoices(runtime.GOOS, updated.SplitTunnelMode, updated.SplitTunnelApps); err != nil {
			return profile, err
		}
	}
	if updated.AutoConnect && updated.StartupMode == "manual" {
		return profile, errors.New("auto_connect requires startup_mode auto, smart-auto, or last; Manual intentionally leaves Router VPN disconnected")
	}
	return updated, nil
}

func writeProfileSettings(w http.ResponseWriter, p common.RouterProfile) {
	startLayer, err := common.NormalizeStartLayerMode(p.StartLayer)
	if err != nil {
		startLayer = common.StartLayerOff
	}
	splitReason := "Desktop app selection is unavailable on this platform."
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		splitReason = "On a supported single Router node with the kill switch off, app selection applies to public TCP connections. System DNS, UDP and unidentified apps use the VPN; LAN destinations keep the saved LAN policy."
	}
	response := profileSettingsResponse{
		AutoRequirePQ: p.AutoRequirePQ, DNSParallel: p.DNSParallel,
		DNSUpstreams:         append([]common.DNSUpstream{}, p.DNSUpstreams...),
		DNSParallelSupported: true,
		DNSParallelReason:    "All selected resolvers use the final node's native VPN path.",
		SplitTunnelMode:      p.SplitTunnelMode, SplitTunnelApps: append([]string{}, p.SplitTunnelApps...),
		SplitTunnelSupported: desktopAppPolicySupported(p), SplitTunnelReason: splitReason,
		ProfileID: p.ID, ProfileToken: publicProfileToken(p),
		HomeLANAccess: p.HomeLANAccess, KillSwitchPolicy: p.KillSwitchPolicy,
		IPv6Mode: p.IPv6Mode, StartupMode: p.StartupMode, AutoConnect: p.AutoConnect,
		AutoRequireEncrypted: p.AutoRequireEncrypted, AutoRequireObfuscation: p.AutoRequireObfuscation,
		BaseTunnel: p.BaseTunnel, BaseFallback: p.BaseFallback, StartLayer: startLayer,
		MTUPolicy: p.MTUPolicy, ManualMTU: p.ManualMTU,
		EffectiveMTU: p.EffectiveMTU, EffectiveMTUSource: p.EffectiveMTUSource,
		DAITAEnabled: p.DAITAEnabled, JumboTUN: p.JumboTUN, SocksEnabled: p.SocksEnabled,
		Note: "Settings are stored only on the selected Router VPN profile. Disconnect and wait for any AUTO/SMART/CUSTOM transition to finish before editing. SMART AUTO, IPv6 On, Auto MTU and Start layer Off are the normalized defaults for new profiles. AES start layer means authenticated Shadowsocks 2022 AES-256-GCM. AES+XOR adds reversible whitening only after authenticated encryption; XOR never counts as encryption. Unsupported runtime graphs fail closed instead of silently dropping the requested layer.",
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}

package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"router-vpn/internal/common"
)

type publicExternalNode struct {
	OrderedRegisteredMember          bool   `json:"ordered_registered_member_supported"`
	HTTPSComparisonSupported         bool   `json:"https_comparison_supported"`
	OrderedHostnameExecutionMiddle   bool   `json:"ordered_hostname_execution_middle_supported"`
	OrderedCONNECTExecutionMiddle    bool   `json:"ordered_connect_execution_middle_supported"`
	OrderedOpenVPNExecutionMiddle    bool   `json:"ordered_openvpn_execution_middle_supported"`
	OrderedSOCKSExecutionMiddle      bool   `json:"ordered_socks_execution_middle_supported"`
	OrderedExecutionMiddle           bool   `json:"ordered_execution_middle_supported"`
	OrderedMiddle                    bool   `json:"ordered_middle_supported"`
	OrderedLocalImportedNodes        bool   `json:"ordered_local_imported_nodes_supported"`
	OrderedExternalFinal             bool   `json:"ordered_external_final"`
	OrderedMultipleImportedExecution bool   `json:"ordered_multiple_imported_execution_supported"`
	Protocol                         string `json:"protocol"`
	ExpectedPublicIP                 string `json:"expected_public_ip,omitempty"`
	HasResponseProbe                 bool   `json:"has_response_probe"`
	HasServerPeer                    bool   `json:"has_server_peer"`
	HasOpenVPNPairing                bool   `json:"has_openvpn_pairing"`
}

type publicProfile struct {
	AutoRequirePQ            bool                           `json:"auto_require_pq"`
	DNSParallel              bool                           `json:"dns_parallel"`
	DNSUpstreams             []common.DNSUpstream           `json:"dns_upstreams,omitempty"`
	SplitTunnelMode          string                         `json:"split_tunnel_mode,omitempty"`
	SplitTunnelApps          []string                       `json:"split_tunnel_apps,omitempty"`
	SchemaVersion            int                            `json:"schema_version"`
	ID                       string                         `json:"id"`
	ProfileToken             string                         `json:"profile_token"`
	Name                     string                         `json:"name"`
	DisplayName              string                         `json:"display_name"`
	NodeKind                 string                         `json:"node_kind"`
	External                 *publicExternalNode            `json:"external,omitempty"`
	Endpoint                 string                         `json:"endpoint,omitempty"`
	RouterAPI                string                         `json:"router_api,omitempty"`
	AdGuardIPv4              string                         `json:"adguard_ipv4,omitempty"`
	AdGuardIPv6              string                         `json:"adguard_ipv6,omitempty"`
	SocksHost                string                         `json:"socks_host,omitempty"`
	SocksPort                int                            `json:"socks_port,omitempty"`
	BaseTunnel               string                         `json:"base_tunnel,omitempty"`
	BaseFallback             bool                           `json:"base_fallback,omitempty"`
	CustomLayers             []string                       `json:"custom_layers,omitempty"`
	CustomTransports         []string                       `json:"custom_transports,omitempty"`
	HomeLANAccess            bool                           `json:"home_lan_access"`
	HomeLANCIDRs             []string                       `json:"home_lan_cidrs,omitempty"`
	KillSwitchPolicy         string                         `json:"kill_switch_policy,omitempty"`
	IPv6Mode                 string                         `json:"ipv6_mode,omitempty"`
	StartupMode              string                         `json:"startup_mode,omitempty"`
	AutoConnect              bool                           `json:"auto_connect,omitempty"`
	AutoRequireEncrypted     bool                           `json:"auto_require_encrypted"`
	AutoRequireObfuscation   bool                           `json:"auto_require_obfuscation"`
	MultihopEnabled          bool                           `json:"multihop_enabled,omitempty"`
	MultihopEntryID          string                         `json:"multihop_entry_id,omitempty"`
	MultihopExitID           string                         `json:"multihop_exit_id,omitempty"`
	MultihopExecution        string                         `json:"multihop_execution,omitempty"`
	MultihopEntryMode        string                         `json:"multihop_entry_mode,omitempty"`
	MultihopNodes            []common.MultihopNodeSelection `json:"multihop_nodes,omitempty"`
	StartLayer               string                         `json:"start_layer,omitempty"`
	MTUPolicy                string                         `json:"mtu_policy,omitempty"`
	ManualMTU                int                            `json:"manual_mtu,omitempty"`
	EffectiveMTU             int                            `json:"effective_mtu,omitempty"`
	EffectiveMTUSource       string                         `json:"effective_mtu_source,omitempty"`
	EffectiveMTUPathKey      string                         `json:"effective_mtu_path_key,omitempty"`
	EffectiveUnderlayPMTU    int                            `json:"effective_underlay_pmtu,omitempty"`
	EffectiveMTUTestedAt     string                         `json:"effective_mtu_tested_at,omitempty"`
	EffectiveMTUMbps         float64                        `json:"effective_mtu_mbps,omitempty"`
	EffectiveMTUMedianRTTMs  float64                        `json:"effective_mtu_median_rtt_ms,omitempty"`
	EffectiveMTUSuccessRatio float64                        `json:"effective_mtu_success_ratio,omitempty"`
	DiagnosticsEnabled       bool                           `json:"diagnostics_enabled,omitempty"`
	DiagnosticsRetentionDays int                            `json:"diagnostics_retention_days,omitempty"`
	ShareDiagnostics         bool                           `json:"share_diagnostics,omitempty"`
	TelemetryEnabled         bool                           `json:"telemetry_enabled,omitempty"`
	Location                 string                         `json:"location,omitempty"`
	Latitude                 float64                        `json:"latitude,omitempty"`
	Longitude                float64                        `json:"longitude,omitempty"`
	UseCount                 int                            `json:"use_count,omitempty"`
	LastUsedAt               string                         `json:"last_used_at,omitempty"`
	LatencyEligible          bool                           `json:"latency_eligible"`
	LatencyMeasurement       string                         `json:"latency_measurement,omitempty"`
	LatencySamples           int                            `json:"latency_samples,omitempty"`
	LatencyMinMs             float64                        `json:"latency_min_ms,omitempty"`
	LatencyMedianMs          float64                        `json:"latency_median_ms,omitempty"`
	LatencyTrimmedMeanMs     float64                        `json:"latency_trimmed_mean_ms,omitempty"`
	LatencyAverageMs         float64                        `json:"latency_average_ms,omitempty"`
	LatencyP90Ms             float64                        `json:"latency_p90_ms,omitempty"`
	LatencyMaxMs             float64                        `json:"latency_max_ms,omitempty"`
	LatencyLastTest          string                         `json:"latency_last_test,omitempty"`
	PublicIP                 string                         `json:"public_ip,omitempty"`
	DNSMode                  string                         `json:"dns_mode,omitempty"`
	DNSProtocol              string                         `json:"dns_protocol,omitempty"`
	DNSHost                  string                         `json:"dns_host,omitempty"`
	DNSPort                  int                            `json:"dns_port,omitempty"`
	DNSServerName            string                         `json:"dns_server_name,omitempty"`
	DNSPath                  string                         `json:"dns_path,omitempty"`
	FastestDNSHost           string                         `json:"fastest_dns_host,omitempty"`
	FastestDNSName           string                         `json:"fastest_dns_name,omitempty"`
	FastestDNSLatencyMs      float64                        `json:"fastest_dns_latency_ms,omitempty"`
	DNSResults               []common.DNSBenchmarkResult    `json:"dns_results,omitempty"`
	RuntimeImplemented       bool                           `json:"runtime_implemented"`
	RuntimeSupported         bool                           `json:"runtime_supported"`
	RuntimeReason            string                         `json:"runtime_reason,omitempty"`
	Editable                 bool                           `json:"editable"`
}

type publicProfileStore struct {
	SchemaVersion   int             `json:"schema_version"`
	SelectedID      string          `json:"selected_id"`
	CatalogRevision string          `json:"catalog_revision,omitempty"`
	Profiles        []publicProfile `json:"profiles"`
}

func publicCapabilityForProtocol(caps []standardExitCapability, protocol string) (standardExitCapability, bool) {
	protocol = normalizeStandardExitProtocol(protocol)
	for _, cap := range caps {
		if normalizeStandardExitProtocol(cap.Protocol) == protocol {
			return cap, true
		}
	}
	return standardExitCapability{}, false
}

func publicNodeBaseName(p common.RouterProfile) string {
	name := strings.TrimSpace(p.Name)
	if name != "" {
		return name
	}
	if id := strings.TrimSpace(p.ID); id != "" {
		return id
	}
	return "AI-Board-VPN node"
}

func publicProfileForCapabilities(p common.RouterProfile, caps []standardExitCapability) publicProfile {
	kind := strings.ToLower(strings.TrimSpace(p.NodeKind))
	if kind == "" {
		kind = "router-vpn"
	}
	baseName := publicNodeBaseName(p)
	out := publicProfile{
		SchemaVersion: p.SchemaVersion, ID: p.ID, ProfileToken: publicProfileToken(p), Name: p.Name, DisplayName: baseName, NodeKind: kind,
		Endpoint: p.Endpoint, RouterAPI: p.RouterAPI, AdGuardIPv4: p.AdGuardIPv4, AdGuardIPv6: p.AdGuardIPv6,
		SocksHost: p.SocksHost, SocksPort: p.SocksPort, BaseTunnel: p.BaseTunnel, BaseFallback: p.BaseFallback,
		CustomLayers: append([]string(nil), p.CustomLayers...), CustomTransports: cloneStrings(p.CustomTransports), HomeLANAccess: p.HomeLANAccess, HomeLANCIDRs: append([]string(nil), p.HomeLANCIDRs...),
		KillSwitchPolicy: p.KillSwitchPolicy, IPv6Mode: p.IPv6Mode, StartupMode: p.StartupMode, AutoConnect: p.AutoConnect,
		AutoRequirePQ: p.AutoRequirePQ, DNSParallel: p.DNSParallel, DNSUpstreams: append([]common.DNSUpstream(nil), p.DNSUpstreams...),
		SplitTunnelMode: p.SplitTunnelMode, SplitTunnelApps: cloneStrings(p.SplitTunnelApps),
		AutoRequireEncrypted: p.AutoRequireEncrypted, AutoRequireObfuscation: p.AutoRequireObfuscation,
		MultihopEnabled: p.MultihopEnabled, MultihopEntryID: p.MultihopEntryID, MultihopExitID: p.MultihopExitID,
		MultihopExecution: p.MultihopExecution, MultihopEntryMode: p.MultihopEntryMode, StartLayer: p.StartLayer,
		MultihopNodes: append([]common.MultihopNodeSelection(nil), p.MultihopNodes...),
		MTUPolicy:     p.MTUPolicy, ManualMTU: p.ManualMTU, EffectiveMTU: p.EffectiveMTU, EffectiveMTUSource: p.EffectiveMTUSource,
		EffectiveMTUPathKey: p.EffectiveMTUPathKey, EffectiveUnderlayPMTU: p.EffectiveUnderlayPMTU, EffectiveMTUTestedAt: p.EffectiveMTUTestedAt,
		EffectiveMTUMbps: p.EffectiveMTUMbps, EffectiveMTUMedianRTTMs: p.EffectiveMTUMedianRTTMs, EffectiveMTUSuccessRatio: p.EffectiveMTUSuccessRatio,
		DiagnosticsEnabled: p.DiagnosticsEnabled, DiagnosticsRetentionDays: p.DiagnosticsRetentionDays, ShareDiagnostics: p.ShareDiagnostics, TelemetryEnabled: p.TelemetryEnabled,
		Location: p.Location, Latitude: p.Latitude, Longitude: p.Longitude, UseCount: p.UseCount, LastUsedAt: p.LastUsedAt,
		LatencyEligible: savedNodeLatencyEligible(p), LatencyMeasurement: savedNodeLatencyKind(p),
		LatencySamples: p.LatencySamples, LatencyMinMs: p.LatencyMinMs, LatencyMedianMs: p.LatencyMedianMs,
		LatencyTrimmedMeanMs: p.LatencyTrimmedMeanMs, LatencyAverageMs: p.LatencyAverageMs, LatencyP90Ms: p.LatencyP90Ms, LatencyMaxMs: p.LatencyMaxMs, LatencyLastTest: p.LatencyLastTest,
		PublicIP: p.PublicIP, DNSMode: p.DNSMode, DNSProtocol: p.DNSProtocol, DNSHost: p.DNSHost, DNSPort: p.DNSPort, DNSServerName: p.DNSServerName, DNSPath: p.DNSPath,
		FastestDNSHost: p.FastestDNSHost, FastestDNSName: p.FastestDNSName, FastestDNSLatencyMs: p.FastestDNSLatencyMs, DNSResults: append([]common.DNSBenchmarkResult(nil), p.DNSResults...),
		RuntimeImplemented: true, RuntimeSupported: true, Editable: kind == "router-vpn",
	}
	if kind == "external" && p.External != nil {
		out.External = &publicExternalNode{OrderedRegisteredMember: desktopRegisteredImportedMember(p, p.External.Protocol), OrderedOpenVPNExecutionMiddle: nativeDesktopImportedTrioExecutionPlatformSupported() && nativeNodeChainOpenVPNPlatformSupported() && desktopNodeChainOpenVPNExecutionMiddle(p), OrderedSOCKSExecutionMiddle: nativeDesktopImportedTrioExecutionPlatformSupported() && nativeNodeChainSOCKSHostSupported() && desktopNodeChainSOCKSMiddle(p, "socks5"), OrderedCONNECTExecutionMiddle: nativeDesktopImportedTrioExecutionPlatformSupported() && (desktopNodeChainCONNECTMiddle(p, "http-connect") || desktopNodeChainCONNECTMiddle(p, "https-connect")), OrderedExecutionMiddle: nativeDesktopImportedTrioExecutionPlatformSupported() && desktopNodeChainImportedExecutionMiddle(p), OrderedHostnameExecutionMiddle: nativeDesktopImportedTrioExecutionPlatformSupported() && desktopNodeChainImportedHostnameExecutionMiddle(p), OrderedMiddle: nativeNodeChainOpenVPNPlatformSupported() && desktopNodeChainOpenVPNMiddle(p, "openvpn") || desktopNodeChainImported(p, "shadowsocks") || nativeNodeChainSOCKSPlatformSupported() && desktopNodeChainSOCKSMiddle(p, "socks5") || nativeNodeChainCONNECTPlatformSupported() && (desktopNodeChainCONNECTMiddle(p, "http-connect") || desktopNodeChainCONNECTMiddle(p, "https-connect")), Protocol: p.External.Protocol, ExpectedPublicIP: p.External.ExpectedPublicIP, HasResponseProbe: p.External.ResponseProbe != nil || len(p.External.OpenVPNResponseProbes) != 0, HasServerPeer: p.External.ServerPeer != nil, HasOpenVPNPairing: p.External.OpenVPNPairing != nil}
		out.External.OrderedLocalImportedNodes = desktopNodeChainImportedExecutionMiddle(p)
		out.External.OrderedExternalFinal = desktopNodeChainImportedExecutionMiddle(p)
		out.External.OrderedMultipleImportedExecution = nativeDesktopImportedTrioExecutionPlatformSupported() && desktopNodeChainImportedExecutionMiddle(p)
		out.RouterAPI = ""
		out.AdGuardIPv4 = ""
		out.AdGuardIPv6 = ""
		out.SocksHost = ""
		out.SocksPort = 0
		out.BaseTunnel = ""
		out.BaseFallback = false
		out.CustomLayers = nil
		out.CustomTransports = nil
		cap, ok := publicCapabilityForProfile(p, caps)
		if !ok {
			out.RuntimeImplemented = false
			out.RuntimeSupported = false
			out.RuntimeReason = "this external protocol has no registered native runtime capability"
		} else {
			out.RuntimeImplemented = cap.Implemented
			out.RuntimeSupported = cap.Supported
			out.RuntimeReason = strings.TrimSpace(cap.Reason)
			if !out.RuntimeSupported && out.RuntimeReason == "" {
				out.RuntimeReason = "this external protocol is unavailable on the current platform/runtime"
			}
		}
		if !out.RuntimeSupported {
			out.DisplayName = baseName + " — unavailable: " + out.RuntimeReason
		}
		if desktopTorProtocol(strings.ToLower(strings.TrimSpace(p.External.Protocol))) {
			out.Endpoint = ""
		}
	}
	return out
}

func publicProfileFor(p common.RouterProfile) publicProfile {
	var caps []standardExitCapability
	if strings.ToLower(strings.TrimSpace(p.NodeKind)) == "external" && p.External != nil {
		caps = externalProfileProtocolCapabilities()
	}
	return publicProfileForCapabilities(p, caps)
}

func publicProfileStoreForOrder(store common.RouterProfileStore, order string) publicProfileStore {
	store = sortPublicProfileStore(store, order)
	var caps []standardExitCapability
	for _, p := range store.Profiles {
		if strings.ToLower(strings.TrimSpace(p.NodeKind)) == "external" && p.External != nil {
			caps = externalProfileProtocolCapabilities()
			break
		}
	}
	out := publicProfileStore{SchemaVersion: store.SchemaVersion, SelectedID: store.SelectedID, Profiles: make([]publicProfile, 0, len(store.Profiles))}
	for _, p := range store.Profiles {
		row := publicProfileForCapabilities(p, caps)
		if row.External != nil && row.RuntimeSupported && (desktopTorProtocol(p.External.Protocol) || desktopExternalNativeProtocol(p.External.Protocol)) {
			q := speedLabRequest{Execution: p.MultihopExecution}
			if p.MultihopEnabled {
				q.EntryID, q.EntryMode = p.MultihopEntryID, p.MultihopEntryMode
			}
			_, _, direct, entryErr := speedLabExternalEntry(store.Profiles, p, q)
			_, executionErr := externalExecutionChoice(p, p.MultihopExecution, direct)
			row.External.HTTPSComparisonSupported = entryErr == nil && executionErr == nil
		}
		out.Profiles = append(out.Profiles, row)
	}
	return out
}

func publicProfileStoreFor(store common.RouterProfileStore) publicProfileStore {
	return publicProfileStoreForOrder(store, "current")
}

func (a *app) listPublicNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	a.mu.Lock()
	revision, err := a.candidateCatalogRevisionLocked()
	store := cloneRouterProfileStore(a.profiles)
	a.mu.Unlock()
	if err != nil {
		http.Error(w, "the original node catalog is unavailable", http.StatusConflict)
		return
	}
	public := publicProfileStoreForOrder(store, r.URL.Query().Get("sort"))
	public.CatalogRevision = revision
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(public)
}

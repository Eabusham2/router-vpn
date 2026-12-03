package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"router-vpn/internal/common"
)

const connectionProfileStoreVersion = 4
const connectionProfileStoreMaxBytes = 1 << 20
const connectionProfileStoreMaxEntries = 64

// Older connection profiles did not capture these options. A new snapshot
// records empty lists and disabled switches explicitly so Load can restore them.
type savedConnectionOptions struct {
	AutoRequirePQ   *bool                 `json:"auto_require_pq,omitempty"`
	DNSParallel     *bool                 `json:"dns_parallel,omitempty"`
	DNSUpstreams    *[]common.DNSUpstream `json:"dns_upstreams,omitempty"`
	SplitTunnelMode *string               `json:"split_tunnel_mode,omitempty"`
	SplitTunnelApps *[]string             `json:"split_tunnel_apps,omitempty"`
}

func captureConnectionOptions(p common.RouterProfile) savedConnectionOptions {
	upstreams := append([]common.DNSUpstream{}, p.DNSUpstreams...)
	apps := append([]string{}, p.SplitTunnelApps...)
	mode := p.SplitTunnelMode
	if mode == "" {
		mode = "off"
	}
	return savedConnectionOptions{&p.AutoRequirePQ, &p.DNSParallel, &upstreams, &mode, &apps}
}

func (o savedConnectionOptions) restore(profile *common.RouterProfile) {
	if o.AutoRequirePQ != nil {
		profile.AutoRequirePQ = *o.AutoRequirePQ
	}
	if o.DNSParallel != nil {
		profile.DNSParallel = *o.DNSParallel
	}
	if o.DNSUpstreams != nil {
		profile.DNSUpstreams = append([]common.DNSUpstream(nil), (*o.DNSUpstreams)...)
	}
	if o.SplitTunnelMode != nil {
		profile.SplitTunnelMode = *o.SplitTunnelMode
	}
	if o.SplitTunnelApps != nil {
		profile.SplitTunnelApps = append([]string(nil), (*o.SplitTunnelApps)...)
	}
}

type connectionProfilePreferences struct {
	savedConnectionOptions
	HomeLANAccess          bool                           `json:"home_lan_access"`
	HomeLANCIDRs           *[]string                      `json:"home_lan_cidrs,omitempty"`
	KillSwitchPolicy       string                         `json:"kill_switch_policy"`
	IPv6Mode               string                         `json:"ipv6_mode"`
	StartupMode            *string                        `json:"startup_mode,omitempty"`
	AutoConnect            *bool                          `json:"auto_connect,omitempty"`
	AutoRequireEncrypted   bool                           `json:"auto_require_encrypted"`
	AutoRequireObfuscation bool                           `json:"auto_require_obfuscation"`
	BaseTunnel             string                         `json:"base_tunnel"`
	BaseFallback           bool                           `json:"base_fallback"`
	StartLayer             string                         `json:"start_layer"`
	MTUPolicy              string                         `json:"mtu_policy"`
	ManualMTU              int                            `json:"manual_mtu,omitempty"`
	DAITAEnabled           bool                           `json:"daita_enabled"`
	DAITARateKbps          *int                           `json:"daita_rate_kbps,omitempty"`
	JumboTUN               bool                           `json:"jumbo_tun"`
	SocksEnabled           bool                           `json:"socks_enabled"`
	DNSMode                string                         `json:"dns_mode"`
	DNSProtocol            string                         `json:"dns_protocol,omitempty"`
	DNSHost                string                         `json:"dns_host,omitempty"`
	DNSPort                int                            `json:"dns_port,omitempty"`
	DNSServerName          string                         `json:"dns_server_name,omitempty"`
	DNSPath                string                         `json:"dns_path,omitempty"`
	HomeDNSCaptured        bool                           `json:"home_dns_captured,omitempty"`
	MultihopEnabled        bool                           `json:"multihop_enabled"`
	MultihopEntryID        string                         `json:"multihop_entry_id,omitempty"`
	MultihopExitID         string                         `json:"multihop_exit_id,omitempty"`
	MultihopEntryMode      string                         `json:"multihop_entry_mode,omitempty"`
	MultihopExecution      string                         `json:"multihop_execution,omitempty"`
	MultihopNodes          []common.MultihopNodeSelection `json:"multihop_nodes,omitempty"`
	CustomLayers           []string                       `json:"custom_layers,omitempty"`
	CustomTransports       []string                       `json:"custom_transports,omitempty"`
}

type connectionProfileRecord struct {
	ID          string                              `json:"id"`
	Name        string                              `json:"name"`
	NodeID      string                              `json:"node_id"`
	NodeProofID string                              `json:"node_proof_id,omitempty"`
	Mode        string                              `json:"mode"`
	Prefs       *connectionProfilePreferences       `json:"preferences,omitempty"`
	External    *connectionProfileExternalCapture   `json:"external_policy,omitempty"`
	Hops        []connectionProfileHopCapture       `json:"hop_preferences,omitempty"`
	NodeChain   []connectionProfileNodeChainCapture `json:"node_chain,omitempty"`
	CreatedAt   string                              `json:"created_at"`
	UpdatedAt   string                              `json:"updated_at"`
}

type connectionProfileStore struct {
	Version  int                       `json:"version"`
	Profiles []connectionProfileRecord `json:"profiles"`
}

type connectionProfileSaveRequest struct {
	ID               string   `json:"id,omitempty"`
	Name             string   `json:"name"`
	Mode             string   `json:"mode,omitempty"`
	CustomLayers     []string `json:"custom_layers,omitempty"`
	CustomTransports []string `json:"custom_transports,omitempty"`
}

type connectionProfileRefRequest struct {
	ID string `json:"id"`
}

// Load callers can bind the preset name they checked against their local catalog.
type connectionProfileLoadRequest struct {
	ID           string  `json:"id"`
	ExpectedMode *string `json:"expected_mode,omitempty"`
}

func registerConnectionProfileRoutes(h *http.ServeMux, a *app) {
	h.HandleFunc("/api/connection-profiles", a.listConnectionProfiles)
	h.HandleFunc("/api/connection-profile/save", a.saveConnectionProfile)
	h.HandleFunc("/api/connection-profile/update", a.updateConnectionProfile)
	h.HandleFunc("/api/connection-profile/load", a.loadConnectionProfile)
	h.HandleFunc("/api/connection-profile/delete", a.deleteConnectionProfile)
}

func connectionProfileStorePath(a *app) string {
	return filepath.Join(filepath.Dir(filepath.Clean(a.cfg.ProfilesFile)), "connection-profiles.json")
}

func loadConnectionProfileStore(a *app) (connectionProfileStore, error) {
	return readConnectionProfileStore(a, true)
}

func readConnectionProfileStore(a *app, migrate bool) (connectionProfileStore, error) {
	path := connectionProfileStorePath(a)
	raw, err := readPrivateRegular(path, connectionProfileStoreMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return connectionProfileStore{Version: connectionProfileStoreVersion, Profiles: []connectionProfileRecord{}}, nil
	}
	if err != nil {
		return connectionProfileStore{}, err
	}
	if len(raw) > connectionProfileStoreMaxBytes {
		return connectionProfileStore{}, errors.New("connection profile store is too large")
	}
	var store connectionProfileStore
	if err := json.Unmarshal(raw, &store); err != nil {
		return connectionProfileStore{}, fmt.Errorf("invalid connection profile store: %w", err)
	}
	storedVersion := store.Version
	if storedVersion == 0 {
		storedVersion = 1
	}
	if storedVersion < 1 || storedVersion > connectionProfileStoreVersion {
		return connectionProfileStore{}, fmt.Errorf("unsupported connection profile store version %d", store.Version)
	}
	store.Version = connectionProfileStoreVersion
	if len(store.Profiles) > connectionProfileStoreMaxEntries {
		return connectionProfileStore{}, errors.New("connection profile store contains too many entries")
	}
	seen := map[string]bool{}
	for i := range store.Profiles {
		p := &store.Profiles[i]
		if !validProfileID(p.ID) || seen[p.ID] {
			return connectionProfileStore{}, errors.New("connection profile store contains an invalid or duplicate id")
		}
		seen[p.ID] = true
		if err := validateConnectionProfileName(p.Name); err != nil {
			return connectionProfileStore{}, err
		}
		if p.NodeID == "" || !validProfileID(p.NodeID) {
			return connectionProfileStore{}, errors.New("connection profile references an invalid node id")
		}
		mode, err := normalizeConnectionProfileMode(p.Mode)
		if err != nil {
			return connectionProfileStore{}, err
		}
		p.Mode = mode
		if p.Prefs != nil {
			layers, err := normalizeConnectionProfileLayers(p.Prefs.CustomLayers)
			if err != nil {
				return connectionProfileStore{}, err
			}
			p.Prefs.CustomLayers = layers
		}
	}
	if migrate && storedVersion < connectionProfileStoreVersion {
		if err := persistConnectionProfileStore(a, store); err != nil {
			return connectionProfileStore{}, fmt.Errorf("migrate connection profile store to schema v%d: %w", connectionProfileStoreVersion, err)
		}
	}
	return store, nil
}

func loadConnectionProfileStoreForRequest(a *app, r *http.Request) (connectionProfileStore, error) {
	preview, _ := r.Context().Value(profileLoadPreviewContextKey{}).(bool)
	_, committing := r.Context().Value(profileLoadWriteContextKey{}).(*profileLoadPublication)
	return readConnectionProfileStore(a, !preview && !committing)
}

func persistConnectionProfileStore(a *app, store connectionProfileStore) error {
	store.Version = connectionProfileStoreVersion
	if len(store.Profiles) > connectionProfileStoreMaxEntries {
		return errors.New("too many saved connection profiles")
	}
	path := connectionProfileStorePath(a)
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > connectionProfileStoreMaxBytes {
		return errors.New("connection profile store is too large")
	}
	return atomicWritePrivate(path, append(raw, '\n'))
}

func validateConnectionProfileName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return errors.New("connection profile name must be 1-64 characters")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("connection profile name contains a control character")
		}
	}
	return nil
}

func normalizeConnectionProfileMode(mode string) (string, error) {
	mode = strings.TrimSpace(mode)
	if len(mode) >= len("custom:") && strings.EqualFold(mode[:len("custom:")], "custom:") {
		// The suffix is the GUI's saved display name, not a protocol ID.
		// Preserve its case and Unicode so Load addresses the same preset.
		name := strings.TrimSpace(mode[len("custom:"):])
		if strings.TrimSpace(name) == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > 64 {
			return "", errors.New("CUSTOM preset name must be 1-64 printable characters")
		}
		for _, r := range name {
			if unicode.IsControl(r) {
				return "", errors.New("CUSTOM preset name contains a control character")
			}
		}
		return "custom:" + name, nil
	}
	mode = strings.ToLower(mode)
	if mode == "" {
		mode = "smart-auto"
	}
	if len(mode) > 80 {
		return "", errors.New("connection profile mode is too long")
	}
	for _, r := range mode {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == ':' || r == '.') {
			return "", errors.New("connection profile mode contains unsupported characters")
		}
	}
	return mode, nil
}

func normalizeConnectionProfileLayers(values []string) ([]string, error) {
	if len(values) > 32 {
		return nil, errors.New("too many CUSTOM layers in connection profile")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value == "" {
			continue
		}
		if len(value) > 64 {
			return nil, errors.New("CUSTOM layer name is too long")
		}
		for _, r := range value {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
				return nil, errors.New("CUSTOM layer contains unsupported characters")
			}
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out, nil
}

func snapshotConnectionPreferences(p common.RouterProfile, customLayers []string, customTransports ...[]string) (*connectionProfilePreferences, error) {
	if strings.EqualFold(strings.TrimSpace(p.NodeKind), "external") || p.External != nil {
		return nil, nil
	}
	transports := p.CustomTransports
	if len(customTransports) > 1 {
		return nil, errors.New("CUSTOM snapshot has multiple ordered selections")
	}
	if len(customTransports) == 1 {
		transports = customTransports[0]
	}
	if err := common.ValidateCustomTransports(transports); err != nil {
		return nil, err
	}
	if len(customLayers) != 0 && len(transports) != 0 {
		return nil, errors.New("CUSTOM layers and ordered transports are mutually exclusive")
	}
	layers, err := normalizeConnectionProfileLayers(customLayers)
	if err != nil {
		return nil, err
	}
	startLayer, err := common.NormalizeStartLayerMode(p.StartLayer)
	if err != nil {
		return nil, err
	}
	entryMode, err := normalizeConnectionProfileEntryMode(p.MultihopEntryMode)
	if err != nil {
		return nil, err
	}
	if !p.MultihopEnabled {
		entryMode = ""
	}
	// Optional pointers keep older snapshots from overwriting settings that
	// they never captured. A new empty LAN list is still an explicit choice.
	lan := append([]string{}, p.HomeLANCIDRs...)
	startup := p.StartupMode
	if startup == "" {
		startup = "smart-auto"
	}
	autoConnect := p.AutoConnect
	// Older Home snapshots described a node-derived UDP preset and may contain
	// stale custom fields. New explicit Home captures retain their transport;
	// the marker prevents legacy migration from silently rewriting that choice.
	homeDNSCaptured := false
	if strings.EqualFold(strings.TrimSpace(p.DNSMode), "home") && (p.DNSProtocol != "" || p.DNSHost != "" || p.DNSPort != 0 || p.DNSServerName != "" || p.DNSPath != "") {
		updated, err := applyRouterHomeDNSPolicy(p, dnsPolicyRequest{Mode: "home", Protocol: p.DNSProtocol, Host: p.DNSHost, Port: p.DNSPort, ServerName: p.DNSServerName, Path: p.DNSPath})
		if err != nil {
			return nil, err
		}
		copyDNSPolicy(&p, updated)
		homeDNSCaptured = true
	}
	var nodes []common.MultihopNodeSelection
	execution := ""
	if p.MultihopEnabled && len(p.MultihopNodes) != 0 {
		nodes = append([]common.MultihopNodeSelection(nil), p.MultihopNodes...)
		execution = p.MultihopExecution
	}
	preferences := &connectionProfilePreferences{
		savedConnectionOptions: captureConnectionOptions(p),
		HomeLANAccess:          p.HomeLANAccess, KillSwitchPolicy: p.KillSwitchPolicy, IPv6Mode: p.IPv6Mode,
		HomeLANCIDRs: &lan, StartupMode: &startup, AutoConnect: &autoConnect,
		AutoRequireEncrypted: p.AutoRequireEncrypted, AutoRequireObfuscation: p.AutoRequireObfuscation,
		BaseTunnel: p.BaseTunnel, BaseFallback: p.BaseFallback, StartLayer: startLayer, MTUPolicy: p.MTUPolicy, ManualMTU: p.ManualMTU,
		DAITAEnabled: p.DAITAEnabled, DAITARateKbps: &p.DAITARateKbps, JumboTUN: p.JumboTUN, SocksEnabled: p.SocksEnabled,
		DNSMode: p.DNSMode, DNSProtocol: p.DNSProtocol, DNSHost: p.DNSHost, DNSPort: p.DNSPort,
		DNSServerName: p.DNSServerName, DNSPath: p.DNSPath, HomeDNSCaptured: homeDNSCaptured,
		MultihopEnabled: p.MultihopEnabled, MultihopEntryID: p.MultihopEntryID, MultihopExitID: p.MultihopExitID,
		MultihopEntryMode: entryMode,
		MultihopNodes:     nodes, MultihopExecution: execution,
		CustomLayers: layers, CustomTransports: cloneStrings(transports),
	}
	// Bind the policy that its actual saved decoder will restore. In particular,
	// legacy Home/Fastest presets become UDP/53 before an ordered member token
	// is captured; explicit Home transport choices retain their captured marker.
	if err := normalizeSavedConnectionDNS(preferences); err != nil {
		return nil, err
	}
	return preferences, nil
}

func (a *app) listConnectionProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	a.mu.Lock()
	store, err := loadConnectionProfileStore(a)
	a.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(store)
}

func decodeConnectionProfileSave(w http.ResponseWriter, r *http.Request) (connectionProfileSaveRequest, error) {
	var q connectionProfileSaveRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&q); err != nil {
		return q, errors.New("bad json")
	}
	q.Name = strings.TrimSpace(q.Name)
	if err := validateConnectionProfileName(q.Name); err != nil {
		return q, err
	}
	mode, err := normalizeConnectionProfileMode(q.Mode)
	if err != nil {
		return q, err
	}
	q.Mode = mode
	q.CustomLayers, err = normalizeConnectionProfileLayers(q.CustomLayers)
	if err == nil {
		err = common.ValidateCustomTransports(q.CustomTransports)
	}
	return q, err
}

func (a *app) saveConnectionProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	release, guardErr := a.beginMutationOperation(r)
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer release()
	q, err := decodeConnectionProfileSave(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(q.ID) != "" {
		http.Error(w, "new connection profiles must not provide id; use update for an existing profile", http.StatusBadRequest)
		return
	}
	a.writeConnectionProfile(w, q, false)
}

func (a *app) updateConnectionProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	release, guardErr := a.beginMutationOperation(r)
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer release()
	q, err := decodeConnectionProfileSave(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	q.ID = strings.TrimSpace(q.ID)
	if !validProfileID(q.ID) {
		http.Error(w, "update requires a valid connection profile id", http.StatusBadRequest)
		return
	}
	a.writeConnectionProfile(w, q, true)
}

func (a *app) writeConnectionProfile(w http.ResponseWriter, q connectionProfileSaveRequest, updating bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if profileSettingsBusy(a.state.Connected, a.state.Phase) {
		http.Error(w, "disconnect or let the active transition finish before saving a connection profile", http.StatusConflict)
		return
	}
	node, ok := a.profileByIDLocked(a.profiles.SelectedID)
	if !ok {
		http.Error(w, "select a AI-Board-VPN or external node first", http.StatusBadRequest)
		return
	}
	if strings.EqualFold(strings.TrimSpace(node.NodeKind), "external") || node.External != nil {
		q.Mode = "external"
		q.CustomLayers = nil
		q.CustomTransports = nil
	}
	prefs, err := snapshotConnectionPreferences(node, q.CustomLayers, q.CustomTransports)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	external, hops, err := a.snapshotConnectionPathLocked(node)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	nodeChain, err := a.snapshotConnectionNodeChainLocked(node, prefs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	store, err := loadConnectionProfileStore(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if updating {
		found := false
		for i := range store.Profiles {
			if store.Profiles[i].ID != q.ID {
				continue
			}
			created := store.Profiles[i].CreatedAt
			store.Profiles[i] = connectionProfileRecord{ID: q.ID, Name: q.Name, NodeID: node.ID, NodeProofID: node.NodeProofID, Mode: q.Mode, Prefs: prefs, External: external, Hops: hops, NodeChain: nodeChain, CreatedAt: created, UpdatedAt: now}
			found = true
			break
		}
		if !found {
			http.Error(w, "unknown connection profile", http.StatusNotFound)
			return
		}
	} else {
		if len(store.Profiles) >= connectionProfileStoreMaxEntries {
			http.Error(w, "connection profile limit reached", http.StatusConflict)
			return
		}
		q.ID = newID()
		store.Profiles = append(store.Profiles, connectionProfileRecord{ID: q.ID, Name: q.Name, NodeID: node.ID, NodeProofID: node.NodeProofID, Mode: q.Mode, Prefs: prefs, External: external, Hops: hops, NodeChain: nodeChain, CreatedAt: now, UpdatedAt: now})
	}
	if err := persistConnectionProfileStore(a, store); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, profile := range store.Profiles {
		if profile.ID == q.ID {
			w.Header().Set("content-type", "application/json")
			w.Header().Set("cache-control", "no-store")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "profile": profile})
			return
		}
	}
	http.Error(w, "connection profile write could not be verified", http.StatusInternalServerError)
}

func (a *app) loadConnectionProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	release, guardErr := a.beginMutationOperation(r)
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer release()
	var q connectionProfileLoadRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || !validProfileID(strings.TrimSpace(q.ID)) {
		http.Error(w, "load requires a valid connection profile id", http.StatusBadRequest)
		return
	}
	q.ID = strings.TrimSpace(q.ID)

	a.mu.Lock()
	defer a.mu.Unlock()
	if profileSettingsBusy(a.state.Connected, a.state.Phase) {
		http.Error(w, "disconnect or let the active transition finish before loading a connection profile", http.StatusConflict)
		return
	}
	store, err := loadConnectionProfileStoreForRequest(a, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var saved *connectionProfileRecord
	for i := range store.Profiles {
		if store.Profiles[i].ID == q.ID {
			copy := store.Profiles[i]
			saved = &copy
			break
		}
	}
	if saved == nil {
		http.Error(w, "unknown connection profile", http.StatusNotFound)
		return
	}
	if q.ExpectedMode != nil && saved.Mode != *q.ExpectedMode {
		http.Error(w, "saved connection mode changed; refresh the profile list", http.StatusConflict)
		return
	}
	node, ok := a.profileByIDLocked(saved.NodeID)
	if !ok {
		http.Error(w, "saved connection profile references a node that is no longer linked", http.StatusConflict)
		return
	}
	updated := cloneRouterProfile(node)
	if saved.NodeProofID != "" && saved.NodeProofID != node.NodeProofID {
		http.Error(w, "linked Router identity changed; update the saved connection profile", http.StatusConflict)
		return
	}
	if saved.Mode == "external" && (node.NodeKind != "external" || node.External == nil) {
		http.Error(w, "saved external profile no longer references an external node", http.StatusConflict)
		return
	}
	if saved.External != nil {
		updated, err = saved.External.apply(node)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if saved.Prefs != nil {
		if strings.EqualFold(strings.TrimSpace(node.NodeKind), "external") || node.External != nil {
			http.Error(w, "saved AI-Board-VPN preferences cannot be applied to an external node", http.StatusConflict)
			return
		}
		p := saved.Prefs
		if p.MultihopEnabled && len(p.MultihopNodes) == 0 {
			if p.MultihopEntryID == "" || p.MultihopExitID == "" || p.MultihopEntryID == p.MultihopExitID {
				http.Error(w, "saved multihop profile is invalid", http.StatusConflict)
				return
			}
			for _, id := range []string{p.MultihopEntryID, p.MultihopExitID} {
				hop, exists := a.profileByIDLocked(id)
				importedEntry := exists && id == p.MultihopEntryID && p.MultihopExitID == node.ID && retainedNativeMultihopSelected() &&
					hop.NodeKind == "external" && hop.External != nil && desktopImportedEntryProtocol(hop.External.Protocol) &&
					(p.MultihopEntryMode == "" || p.MultihopEntryMode == hop.External.Protocol)
				if !exists || !importedEntry && (strings.EqualFold(strings.TrimSpace(hop.NodeKind), "external") || hop.External != nil) {
					http.Error(w, "saved multihop profile references a missing or non-AI-Board-VPN hop", http.StatusConflict)
					return
				}
			}
		}
		updated, err = applySavedRouterConnectionPolicy(node, p)
		if err != nil {
			http.Error(w, "saved connection preferences are no longer valid: "+err.Error(), http.StatusConflict)
			return
		}
	}

	hopUpdates, err := a.restoreConnectionHopPoliciesLocked(*saved, updated)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if entry, exists := a.profileByIDLocked(updated.MultihopEntryID); updated.MultihopEnabled && exists && entry.NodeKind == "external" {
		if _, captured := hopUpdates[entry.ID]; !captured {
			http.Error(w, "saved imported path lost its independently captured entry policy", http.StatusConflict)
			return
		}
	}
	old := cloneRouterProfileStore(a.profiles)
	oldState := a.state
	preview, _ := r.Context().Value(profileLoadPreviewContextKey{}).(bool)
	if preview {
		// Preparation validates the same complete restoration as the legacy
		// loader, while the original selected state stays authoritative.
		defer func() { a.profiles, a.state = old, oldState }()
	}
	for i := range a.profiles.Profiles {
		if hop, exists := hopUpdates[a.profiles.Profiles[i].ID]; exists {
			a.profiles.Profiles[i] = hop
		}
		if a.profiles.Profiles[i].ID == updated.ID {
			a.profiles.Profiles[i] = updated
		}
	}
	a.profiles.SelectedID = updated.ID
	a.state.RouterID = updated.ID
	if saved.Prefs != nil || saved.External != nil {
		a.syncProfileOptionStateLocked(updated)
	}
	profileTokens, err := a.connectionProfileTokensLocked(updated)
	if err != nil {
		a.rollbackProfilesLocked(old)
		a.state = oldState
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var persistErr error
	if !preview {
		if publication, ok := r.Context().Value(profileLoadWriteContextKey{}).(*profileLoadPublication); ok {
			if publication == nil || publication.prepared != a.profileLoad || publication.committed == nil {
				persistErr = errors.New("profile Load lost its original prepared publication")
			} else {
				a.profileLoad = publication.committed
				persistErr = a.persistProfileLoadLocked(r.Context(), publication.capture)
				if persistErr != nil {
					a.profileLoad = publication.prepared
				} else {
					publication.published = true
				}
			}
		} else {
			persistErr = a.persistProfilesLocked()
		}
	}
	if persistErr != nil {
		a.rollbackProfilesLocked(old)
		a.state = oldState
		http.Error(w, persistErr.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "profile": saved, "selected_node_id": updated.ID, "mode": saved.Mode, "profile_tokens": profileTokens,
		"custom_transports": func() []string {
			if saved.Prefs == nil {
				return nil
			}
			return cloneStrings(saved.Prefs.CustomTransports)
		}(),
		"custom_layers": func() []string {
			if saved.Prefs == nil {
				return nil
			}
			return append([]string(nil), saved.Prefs.CustomLayers...)
		}(),
		"note": "connection choices loaded while disconnected; connect separately so the selected platform can establish and prove the requested dataplane",
	})
}

func (a *app) deleteConnectionProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	release, guardErr := a.beginMutationOperation(r)
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer release()
	var q connectionProfileRefRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || !validProfileID(strings.TrimSpace(q.ID)) {
		http.Error(w, "delete requires a valid connection profile id", http.StatusBadRequest)
		return
	}
	q.ID = strings.TrimSpace(q.ID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if profileSettingsBusy(a.state.Connected, a.state.Phase) {
		http.Error(w, "disconnect or let the active transition finish before deleting a connection profile", http.StatusConflict)
		return
	}
	store, err := loadConnectionProfileStore(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]connectionProfileRecord, 0, len(store.Profiles))
	found := false
	for _, profile := range store.Profiles {
		if profile.ID == q.ID {
			found = true
			continue
		}
		out = append(out, profile)
	}
	if !found {
		http.Error(w, "unknown connection profile", http.StatusNotFound)
		return
	}
	store.Profiles = out
	if err := persistConnectionProfileStore(a, store); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

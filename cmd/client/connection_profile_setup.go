package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
)

const connectionProfileSetupMetaVersion = 1

type connectionProfileSetupRequest struct {
	ID                string                         `json:"id,omitempty"`
	Name              string                         `json:"name"`
	Mode              string                         `json:"mode,omitempty"`
	CustomLayers      []string                       `json:"custom_layers,omitempty"`
	CustomTransports  []string                       `json:"custom_transports,omitempty"`
	MultihopEnabled   bool                           `json:"multihop_enabled"`
	MultihopEntryID   string                         `json:"multihop_entry_id,omitempty"`
	MultihopExitID    string                         `json:"multihop_exit_id,omitempty"`
	MultihopEntryMode string                         `json:"multihop_entry_mode,omitempty"`
	MultihopExitMode  string                         `json:"multihop_exit_mode,omitempty"`
	MultihopExecution string                         `json:"multihop_execution,omitempty"`
	MultihopNodes     []common.MultihopNodeSelection `json:"multihop_nodes,omitempty"`
	expectations      desktopProfileExpectations
}

type connectionProfileSetupMeta struct {
	MultihopEntryMode string `json:"multihop_entry_mode,omitempty"`
	MultihopExitMode  string `json:"multihop_exit_mode,omitempty"`
	MultihopExecution string `json:"multihop_execution,omitempty"`
}

type connectionProfileSetupMetaStore struct {
	Version int                                   `json:"version"`
	Entries map[string]connectionProfileSetupMeta `json:"entries"`
}

func cloneConnectionProfileSetupMetaStore(store connectionProfileSetupMetaStore) connectionProfileSetupMetaStore {
	cloned := connectionProfileSetupMetaStore{Version: store.Version, Entries: make(map[string]connectionProfileSetupMeta, len(store.Entries))}
	for id, meta := range store.Entries {
		cloned.Entries[id] = meta
	}
	return cloned
}

type capturedResponse struct {
	*httptest.ResponseRecorder
}

func registerConnectionProfileSetupRoutes(h *http.ServeMux, a *app) {
	registerConnectionProfileLoadTransactionRoutes(h, a)
	h.HandleFunc("/api/connection-profile/setup/save", a.saveConnectionProfileSetup)
	h.HandleFunc("/api/connection-profile/setup/update", a.updateConnectionProfileSetup)
	h.HandleFunc("/api/connection-profile/setup/load", a.loadConnectionProfileSetup)
	h.HandleFunc("/api/connection-profile/setup/delete", a.deleteConnectionProfileSetup)
	h.HandleFunc("/api/connection-profile/setup/complete-prefix", a.previewConnectionProfileCompletion)
	h.HandleFunc("/api/connection-profile/setup/save-completed-prefix", a.saveCompletedConnectionProfile)
}

func connectionProfileSetupMetaPath(a *app) string {
	return filepath.Join(filepath.Dir(filepath.Clean(a.cfg.ProfilesFile)), "connection-profile-setup-meta.json")
}

func loadConnectionProfileSetupMeta(a *app) (connectionProfileSetupMetaStore, error) {
	path := connectionProfileSetupMetaPath(a)
	raw, err := readPrivateRegular(path, 128<<10)
	if errors.Is(err, os.ErrNotExist) {
		return connectionProfileSetupMetaStore{Version: connectionProfileSetupMetaVersion, Entries: map[string]connectionProfileSetupMeta{}}, nil
	}
	if err != nil {
		return connectionProfileSetupMetaStore{}, err
	}
	if len(raw) > 128<<10 {
		return connectionProfileSetupMetaStore{}, errors.New("connection profile setup metadata is too large")
	}
	var store connectionProfileSetupMetaStore
	if err := json.Unmarshal(raw, &store); err != nil {
		return connectionProfileSetupMetaStore{}, errors.New("invalid connection profile setup metadata")
	}
	if store.Version == 0 {
		store.Version = connectionProfileSetupMetaVersion
	}
	if store.Version != connectionProfileSetupMetaVersion {
		return connectionProfileSetupMetaStore{}, errors.New("unsupported connection profile setup metadata version")
	}
	if store.Entries == nil {
		store.Entries = map[string]connectionProfileSetupMeta{}
	}
	for id, meta := range store.Entries {
		if !validProfileID(id) {
			return connectionProfileSetupMetaStore{}, errors.New("connection profile setup metadata contains an invalid id")
		}
		if _, err := routeExecution(multihopConnectRequest{Execution: meta.MultihopExecution}); err != nil {
			return connectionProfileSetupMetaStore{}, err
		}
		if _, err := normalizeConnectionProfileExitMode(meta.MultihopExitMode); err != nil {
			return connectionProfileSetupMetaStore{}, err
		}
		if _, err := normalizeConnectionProfileSetupEntryMode(meta.MultihopEntryMode); err != nil {
			return connectionProfileSetupMetaStore{}, err
		}
	}
	return store, nil
}

func persistConnectionProfileSetupMeta(a *app, store connectionProfileSetupMetaStore) error {
	store.Version = connectionProfileSetupMetaVersion
	if store.Entries == nil {
		store.Entries = map[string]connectionProfileSetupMeta{}
	}
	path := connectionProfileSetupMetaPath(a)
	raw, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > 128<<10 {
		return errors.New("connection profile setup metadata is too large")
	}
	return atomicWritePrivate(path, append(raw, '\n'))
}

func normalizeConnectionProfileExitMode(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	if mobilemultihop.NodeMultihopExitMode(value) {
		return value, nil
	}
	return "", errors.New("multihop_exit_mode must identify a supported complete native exit transport")
}

// This metadata mirrors an already validated complete profile. Tor can retain
// an ordinary imported entry's exact raw protocol here; the Router request and
// preference decoders keep their separate Router-only mode contract. Load also
// checks this mirror against the captured record before applying any policy.
func normalizeConnectionProfileSetupEntryMode(value string) (string, error) {
	if desktopExternalNativeProtocol(value) {
		return value, nil
	}
	return normalizeConnectionProfileEntryMode(value)
}

func decodeConnectionProfileSetup(w http.ResponseWriter, r *http.Request, updating bool) (connectionProfileSetupRequest, error) {
	var q connectionProfileSetupRequest
	raw, err := readBoundedBody(r, 32<<10)
	if err != nil {
		return q, errors.New("bad json")
	}
	q.expectations, err = decodeConnectionProfileSetupExpectations(raw, &q)
	if err != nil {
		return q, errors.New("bad json")
	}
	q.ID = strings.TrimSpace(q.ID)
	q.Name = strings.TrimSpace(q.Name)
	if err := validateConnectionProfileName(q.Name); err != nil {
		return q, err
	}
	mode, err := normalizeConnectionProfileMode(q.Mode)
	if err != nil {
		return q, err
	}
	q.Mode = mode
	if err := common.ValidateCustomTransports(q.CustomTransports); err != nil {
		return q, err
	}
	if len(q.CustomLayers) != 0 && len(q.CustomTransports) != 0 {
		return q, errors.New("CUSTOM layers and ordered transports are mutually exclusive")
	}
	q.CustomLayers, err = normalizeConnectionProfileLayers(q.CustomLayers)
	if err != nil {
		return q, err
	}
	q.MultihopEntryID = strings.TrimSpace(q.MultihopEntryID)
	q.MultihopExitID = strings.TrimSpace(q.MultihopExitID)
	q.MultihopEntryMode, err = normalizeConnectionProfileEntryMode(q.MultihopEntryMode)
	if err != nil {
		return q, err
	}
	requestedExecution := q.MultihopExecution
	execution, err := routeExecution(multihopConnectRequest{Execution: q.MultihopExecution})
	q.MultihopExecution = string(execution)
	if err != nil {
		return q, err
	}
	q.MultihopExitMode, err = normalizeConnectionProfileExitMode(q.MultihopExitMode)
	if err != nil {
		return q, err
	}
	if updating && !validProfileID(q.ID) {
		return q, errors.New("update requires a valid connection profile id")
	}
	if !updating && q.ID != "" {
		return q, errors.New("new connection profiles must not provide id")
	}
	if len(q.MultihopNodes) != 0 {
		if !q.MultihopEnabled || !validDesktopOrderedExecution(requestedExecution) || q.MultihopEntryID != "" || q.MultihopExitID != "" || q.MultihopEntryMode != "" || q.MultihopExitMode != "" {
			return q, errors.New("ordered setup requires explicit execution and no legacy pair fields")
		}
		if err := common.ValidateMultihopNodes(q.MultihopNodes); err != nil {
			return q, err
		}
		return q, nil
	}
	if q.MultihopEnabled {
		if !validProfileID(q.MultihopEntryID) || !validProfileID(q.MultihopExitID) || q.MultihopEntryID == q.MultihopExitID {
			return q, errors.New("multihop setup requires different valid entry and exit node ids")
		}
		if q.MultihopExitMode == "" {
			return q, errors.New("multihop setup requires an explicit supported exit transport")
		}
	} else {
		q.MultihopEntryID = ""
		q.MultihopExitID = ""
		q.MultihopEntryMode = ""
		q.MultihopExitMode = ""
		q.MultihopExecution = ""
	}
	return q, nil
}

func validateConnectionProfileSetupGraphLocked(a *app, q connectionProfileSetupRequest) error {
	if !q.MultihopEnabled {
		return nil
	}
	if len(q.MultihopNodes) != 0 {
		control, found := a.profileByIDLocked(a.profiles.SelectedID)
		if !found {
			return errors.New("ordered setup lost its selected control")
		}
		if _, err := resolveDesktopNodeChainSelection(control, a.profiles.Profiles, q.MultihopNodes, q.MultihopExecution); err != nil {
			return err
		}
		return nil
	}
	entry, entryOK := a.profileByIDLocked(q.MultihopEntryID)
	if entryOK && entry.NodeKind == "external" {
		control, ok := a.profileByIDLocked(a.profiles.SelectedID)
		if !ok || !retainedNativeMultihopSelected() {
			return errors.New("imported entry profile requires the selected paired final and retained native desktop runtime")
		}
		_, err := resolveNativeMultihopSelection(control, a.profiles.Profiles, multihopConnectRequest{EntryID: q.MultihopEntryID, ExitID: q.MultihopExitID,
			EntryMode: q.MultihopEntryMode, ExitMode: q.MultihopExitMode, Execution: q.MultihopExecution})
		return err
	}
	if q.MultihopEntryMode != "" && !mobilemultihop.NodeMultihopEntryMode(q.MultihopEntryMode) {
		return errPairedMultihopEntryMode
	}
	for _, id := range []string{q.MultihopEntryID, q.MultihopExitID} {
		hop, ok := a.profileByIDLocked(id)
		if !ok || strings.EqualFold(strings.TrimSpace(hop.NodeKind), "external") || hop.External != nil {
			return errors.New("multihop setup references a missing or non-AI-Board-VPN hop")
		}
	}
	return nil
}

func writeCaptured(w http.ResponseWriter, recorder *httptest.ResponseRecorder) {
	for key, values := range recorder.Header() {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(recorder.Code)
	_, _ = w.Write(recorder.Body.Bytes())
}

func (a *app) saveConnectionProfileSetup(w http.ResponseWriter, r *http.Request) {
	a.writeConnectionProfileSetup(w, r, false)
}

func (a *app) updateConnectionProfileSetup(w http.ResponseWriter, r *http.Request) {
	a.writeConnectionProfileSetup(w, r, true)
}

func (a *app) writeConnectionProfileSetup(w http.ResponseWriter, r *http.Request, updating bool) {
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
	q, err := decodeConnectionProfileSetup(w, r, updating)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	a.mu.Lock()
	if profileSettingsBusy(a.state.Connected, a.state.Phase) {
		a.mu.Unlock()
		http.Error(w, "disconnect or let the active transition finish before saving a connection profile", http.StatusConflict)
		return
	}
	selected, selectedOK := a.profileByIDLocked(a.profiles.SelectedID)
	externalSelected := selectedOK && selected.NodeKind == "external" && selected.External != nil
	// The Router-hop controls are separate from the selected external node's
	// captured path. Saving an external connection must not copy an unrelated
	// Router selector or erase the path that its primary Connect button uses.
	if externalSelected {
		q.Mode, q.CustomLayers, q.CustomTransports = "external", nil, nil
		q.MultihopEnabled, q.MultihopEntryID, q.MultihopExitID = selected.MultihopEnabled, selected.MultihopEntryID, selected.MultihopExitID
		q.MultihopEntryMode = selected.MultihopEntryMode
		q.MultihopExitMode, q.MultihopExecution = "", selected.MultihopExecution
		if q.MultihopExecution == "" {
			q.MultihopExecution = "local"
		}
	} else if q.MultihopEnabled && len(q.MultihopNodes) == 0 && q.MultihopEntryMode == "" && selectedOK {
		q.MultihopEntryMode, err = normalizeConnectionProfileEntryMode(selected.MultihopEntryMode)
		if err != nil {
			a.mu.Unlock()
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	if !q.MultihopEnabled {
		q.MultihopEntryMode = ""
	}
	if err := validateConnectionProfileSetupGraphLocked(a, q); err != nil && !externalSelected {
		a.mu.Unlock()
		status := http.StatusConflict
		if errors.Is(err, errPairedMultihopEntryMode) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	selectedGraph := connectionProfileSetupSelectedGraph(selected, q)
	if err := a.validateConnectionProfileSetupExpectationsLocked(q.expectations, selectedGraph); err != nil {
		a.mu.Unlock()
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	oldProfiles, err := loadConnectionProfileStore(a)
	if err != nil {
		a.mu.Unlock()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	oldMeta, err := loadConnectionProfileSetupMeta(a)
	oldMeta = cloneConnectionProfileSetupMetaStore(oldMeta)
	a.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	innerBody := map[string]any{"name": q.Name, "mode": q.Mode, "custom_layers": q.CustomLayers, "custom_transports": q.CustomTransports}
	if updating {
		innerBody["id"] = q.ID
	}
	raw, _ := json.Marshal(innerBody)
	innerReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/", bytes.NewReader(raw))
	innerReq.Header.Set("content-type", "application/json")
	innerReq = withInternalMutationContext(innerReq)
	recorder := httptest.NewRecorder()
	if updating {
		a.updateConnectionProfile(recorder, innerReq)
	} else {
		a.saveConnectionProfile(recorder, innerReq)
	}
	if recorder.Code < 200 || recorder.Code >= 300 {
		writeCaptured(w, recorder)
		return
	}
	var base map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &base); err != nil {
		http.Error(w, "connection profile write returned invalid json", http.StatusInternalServerError)
		return
	}
	profileMap, _ := base["profile"].(map[string]any)
	id, _ := profileMap["id"].(string)
	if !validProfileID(id) {
		http.Error(w, "connection profile write did not return a valid id", http.StatusInternalServerError)
		return
	}

	a.mu.Lock()
	store, err := loadConnectionProfileStore(a)
	if err == nil {
		err = a.validateConnectionProfileSetupExpectationsLocked(q.expectations, selectedGraph)
	}
	var responseTokens map[string]string
	if err == nil {
		found := false
		for i := range store.Profiles {
			if store.Profiles[i].ID != id {
				continue
			}
			if store.Profiles[i].Prefs != nil {
				store.Profiles[i].Prefs.MultihopEnabled = q.MultihopEnabled
				store.Profiles[i].Prefs.MultihopEntryID = q.MultihopEntryID
				store.Profiles[i].Prefs.MultihopExitID = q.MultihopExitID
				store.Profiles[i].Prefs.MultihopEntryMode = q.MultihopEntryMode
				store.Profiles[i].Prefs.MultihopNodes = append([]common.MultihopNodeSelection(nil), q.MultihopNodes...)
				store.Profiles[i].Prefs.MultihopExecution = ""
				if len(q.MultihopNodes) != 0 {
					store.Profiles[i].Prefs.MultihopExecution = q.MultihopExecution
				}
				node, exists := a.profileByIDLocked(store.Profiles[i].NodeID)
				if !exists {
					err = errors.New("selected node disappeared before saving its graph")
					break
				}
				node.MultihopEnabled, node.MultihopEntryID, node.MultihopExitID = q.MultihopEnabled, q.MultihopEntryID, q.MultihopExitID
				node.MultihopEntryMode = q.MultihopEntryMode
				node.MultihopNodes = append([]common.MultihopNodeSelection(nil), q.MultihopNodes...)
				node.MultihopExecution = q.MultihopExecution
				_, store.Profiles[i].Hops, err = a.snapshotConnectionPathLocked(node)
				if err != nil {
					break
				}
				store.Profiles[i].NodeChain, err = a.snapshotConnectionNodeChainLocked(node, store.Profiles[i].Prefs)
				if err != nil {
					break
				}
			}
			found = true
			break
		}
		if !found && err == nil {
			err = errors.New("connection profile disappeared before setup snapshot was finalized")
		}
	}
	if err == nil {
		responseTokens, err = a.connectionProfileTokensLocked(selectedGraph)
	}
	if err == nil {
		err = persistConnectionProfileStore(a, store)
	}
	meta := cloneConnectionProfileSetupMetaStore(oldMeta)
	if meta.Entries == nil {
		meta.Entries = map[string]connectionProfileSetupMeta{}
	}
	if err == nil {
		meta.Entries[id] = connectionProfileSetupMeta{MultihopEntryMode: q.MultihopEntryMode, MultihopExitMode: q.MultihopExitMode, MultihopExecution: q.MultihopExecution}
		err = persistConnectionProfileSetupMeta(a, meta)
	}
	var rollbackErr error
	if err != nil {
		if restoreErr := persistConnectionProfileStore(a, oldProfiles); restoreErr != nil {
			rollbackErr = fmt.Errorf("restore profile store: %w", restoreErr)
		}
		if restoreMetaErr := persistConnectionProfileSetupMeta(a, oldMeta); restoreMetaErr != nil {
			if rollbackErr == nil {
				rollbackErr = fmt.Errorf("restore setup metadata: %w", restoreMetaErr)
			} else {
				rollbackErr = fmt.Errorf("%v; restore setup metadata: %w", rollbackErr, restoreMetaErr)
			}
		}
	}
	a.mu.Unlock()
	if err != nil {
		if rollbackErr != nil {
			http.Error(w, "connection setup snapshot failed and rollback was incomplete: "+err.Error()+"; "+rollbackErr.Error(), http.StatusInternalServerError)
			return
		}
		http.Error(w, "connection setup snapshot failed and was rolled back: "+err.Error(), http.StatusInternalServerError)
		return
	}

	base["multihop_enabled"] = q.MultihopEnabled
	base["multihop_entry_id"] = q.MultihopEntryID
	base["multihop_exit_id"] = q.MultihopExitID
	base["multihop_entry_mode"] = q.MultihopEntryMode
	base["multihop_exit_mode"] = q.MultihopExitMode
	base["multihop_execution"] = q.MultihopExecution
	base["multihop_nodes"] = q.MultihopNodes
	base["selected_node_id"] = selectedGraph.ID
	base["profile_tokens"] = responseTokens
	for _, saved := range store.Profiles {
		if saved.ID == id {
			// Return the same finalized graph that was committed, rather than
			// the inner Save's earlier snapshot of the visible node settings.
			base["profile"] = saved
			break
		}
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(base)
}

func (a *app) loadConnectionProfileSetup(w http.ResponseWriter, r *http.Request) {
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
	raw, err := readBoundedBody(r, 16<<10)
	if err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	var ref connectionProfileLoadRequest
	expected, err := decodeConnectionProfileSetupExpectations(raw, &ref)
	if err != nil || !validProfileID(strings.TrimSpace(ref.ID)) {
		http.Error(w, "load requires a valid connection profile id", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	selected, selectedOK := a.profileByIDLocked(a.profiles.SelectedID)
	if expected.present() {
		if !selectedOK && a.profiles.SelectedID != "" {
			a.mu.Unlock()
			http.Error(w, "the current setup selection is no longer linked", http.StatusConflict)
			return
		}
		var expectationErr error
		if selectedOK {
			expectationErr = a.validateConnectionProfileSetupExpectationsLocked(expected, selected)
		} else {
			expectationErr = a.validateDesktopProfileExpectationsLocked(expected, nil, true)
		}
		if expectationErr != nil {
			a.mu.Unlock()
			http.Error(w, expectationErr.Error(), http.StatusConflict)
			return
		}
	}
	meta, metaErr := loadConnectionProfileSetupMeta(a)
	if metaErr == nil {
		store, err := loadConnectionProfileStoreForRequest(a, r)
		metaErr = err
		if err == nil {
			for _, saved := range store.Profiles {
				if saved.ID != strings.TrimSpace(ref.ID) || len(saved.NodeChain) == 0 {
					continue
				}
				if item, found := meta.Entries[saved.ID]; found && ((saved.Prefs == nil || item.MultihopExecution != saved.Prefs.MultihopExecution) || item.MultihopEntryMode != "" || item.MultihopExitMode != "") {
					metaErr = errors.New("ordered setup metadata contradicts its saved execution choice")
				}
			}
		}
	}
	if metaErr == nil && meta.Entries[strings.TrimSpace(ref.ID)].MultihopEntryMode != "" {
		var store connectionProfileStore
		store, metaErr = loadConnectionProfileStoreForRequest(a, r)
		if metaErr == nil {
			metaErr = validateConnectionProfileSetupEntryMeta(store, strings.TrimSpace(ref.ID), meta.Entries[strings.TrimSpace(ref.ID)].MultihopEntryMode)
		}
	}
	a.mu.Unlock()
	if metaErr != nil {
		http.Error(w, metaErr.Error(), http.StatusInternalServerError)
		return
	}
	innerBody, _ := json.Marshal(ref)
	innerReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/", bytes.NewReader(innerBody))
	innerReq.Header.Set("content-type", "application/json")
	innerReq = innerReq.WithContext(r.Context())
	innerReq = withInternalMutationContext(innerReq)
	recorder := httptest.NewRecorder()
	a.loadConnectionProfile(recorder, innerReq)
	if recorder.Code < 200 || recorder.Code >= 300 {
		writeCaptured(w, recorder)
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		http.Error(w, "connection profile load returned invalid json", http.StatusInternalServerError)
		return
	}
	profileMap, _ := payload["profile"].(map[string]any)
	id, _ := profileMap["id"].(string)
	payload["multihop_execution"] = "local" // legacy profiles never silently grant entry-side execution
	if item, ok := meta.Entries[id]; ok {
		execution, _ := routeExecution(multihopConnectRequest{Execution: item.MultihopExecution})
		payload["multihop_execution"] = execution
		payload["multihop_exit_mode"] = item.MultihopExitMode
	}
	if prefs, ok := profileMap["preferences"].(map[string]any); ok {
		payload["multihop_nodes"] = prefs["multihop_nodes"]
		if nodes, ok := prefs["multihop_nodes"].([]any); ok && len(nodes) != 0 {
			execution, ok := prefs["multihop_execution"].(string)
			if !ok || !validDesktopOrderedExecution(execution) {
				http.Error(w, "saved ordered profile lost its exact execution choice", http.StatusInternalServerError)
				return
			}
			payload["multihop_execution"] = execution
		}
		payload["multihop_enabled"] = prefs["multihop_enabled"]
		payload["multihop_entry_id"] = prefs["multihop_entry_id"]
		payload["multihop_exit_id"] = prefs["multihop_exit_id"]
		payload["multihop_entry_mode"] = ""
		if mode, ok := prefs["multihop_entry_mode"].(string); ok {
			payload["multihop_entry_mode"] = mode
		}
	}
	if external, ok := profileMap["external_policy"].(map[string]any); ok {
		payload["multihop_enabled"] = external["multihop_enabled"]
		payload["multihop_entry_id"] = external["multihop_entry_id"]
		payload["multihop_exit_id"] = external["multihop_exit_id"]
		payload["multihop_exit_mode"] = external["protocol"]
		payload["multihop_execution"] = "local"
		if execution, ok := external["multihop_execution"].(string); ok && execution != "" {
			payload["multihop_execution"] = execution
		}
		payload["multihop_entry_mode"] = ""
		if mode, ok := external["multihop_entry_mode"].(string); ok {
			payload["multihop_entry_mode"] = mode
		}
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(payload)
}

func (a *app) deleteConnectionProfileSetup(w http.ResponseWriter, r *http.Request) {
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
	raw, err := readBoundedBody(r, 8<<10)
	if err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	var ref connectionProfileRefRequest
	if json.Unmarshal(raw, &ref) != nil || !validProfileID(strings.TrimSpace(ref.ID)) {
		http.Error(w, "delete requires a valid connection profile id", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	oldProfiles, snapshotErr := loadConnectionProfileStore(a)
	oldMeta, metaSnapshotErr := loadConnectionProfileSetupMeta(a)
	oldMeta = cloneConnectionProfileSetupMetaStore(oldMeta)
	a.mu.Unlock()
	if snapshotErr != nil {
		http.Error(w, snapshotErr.Error(), http.StatusInternalServerError)
		return
	}
	if metaSnapshotErr != nil {
		http.Error(w, metaSnapshotErr.Error(), http.StatusInternalServerError)
		return
	}
	innerReq, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1/", bytes.NewReader(raw))
	innerReq.Header.Set("content-type", "application/json")
	innerReq = withInternalMutationContext(innerReq)
	recorder := httptest.NewRecorder()
	a.deleteConnectionProfile(recorder, innerReq)
	if recorder.Code < 200 || recorder.Code >= 300 {
		writeCaptured(w, recorder)
		return
	}
	a.mu.Lock()
	meta := cloneConnectionProfileSetupMetaStore(oldMeta)
	delete(meta.Entries, strings.TrimSpace(ref.ID))
	metaErr := persistConnectionProfileSetupMeta(a, meta)
	var rollbackErr error
	if metaErr != nil {
		rollbackErr = persistConnectionProfileStore(a, oldProfiles)
		if restoreMetaErr := persistConnectionProfileSetupMeta(a, oldMeta); restoreMetaErr != nil && rollbackErr == nil {
			rollbackErr = restoreMetaErr
		}
	}
	a.mu.Unlock()
	if metaErr != nil {
		if rollbackErr != nil {
			http.Error(w, "connection profile delete failed and rollback was incomplete: "+metaErr.Error()+"; "+rollbackErr.Error(), http.StatusInternalServerError)
			return
		}
		http.Error(w, "connection profile delete failed and was rolled back: "+metaErr.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("empty body")
	}
	var body struct{ Raw json.RawMessage }
	_ = body
	reader := http.MaxBytesReader(nil, r.Body, limit)
	defer reader.Close()
	buf := new(bytes.Buffer)
	if _, err := buf.ReadFrom(reader); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// A completion owns immutable sources only. It never changes a selected node,
// starts a runtime, or borrows a prior measurement's authority.
type connectionProfileCompletionCapture struct {
	request         connectionProfileCompletionRequest
	catalog         common.RouterProfileStore
	catalogRevision string
	state           state
	device          common.RouterProfile
	deviceInput     string
	deviceAssets    []viaEntryAsset
	future          common.RouterProfile
	profiles        []common.RouterProfile
	compiled        *desktopNodeChainCapture
	mtu             *deviceMTUCapture
	digest          string
}

func connectionProfileCompletionSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (a *app) captureConnectionProfileCompletion(ctx context.Context, q connectionProfileCompletionRequest) (*connectionProfileCompletionCapture, error) {
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return nil, err
	}
	if err := a.validateConnectionProfileCompletionLocked(q); err != nil {
		a.mu.Unlock()
		return nil, err
	}
	catalog, originalState := cloneRouterProfileStore(a.profiles), a.state
	revision, err := a.candidateCatalogRevisionLocked()
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	device, _ := profileByID(catalog.Profiles, q.DeviceID)
	controlID := q.FinalID
	if q.Purpose == connectionProfileImportedCompletionPurpose {
		controlID = q.Nodes[0].ID
	}
	future, _ := profileByID(catalog.Profiles, controlID)
	future = cloneRouterProfile(future)
	future.MultihopEnabled, future.MultihopExecution = true, "local"
	future.MultihopNodes = append([]common.MultihopNodeSelection(nil), q.Nodes...)
	future.MultihopEntryID, future.MultihopExitID, future.MultihopEntryMode = "", "", ""
	profiles := cloneRouterProfileStore(catalog).Profiles
	for i := range profiles {
		if profiles[i].ID == future.ID {
			profiles[i] = future
		}
	}
	mtu, err := captureDeviceMTUPolicy(a)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, deviceMTUContextKey{}, mtu)
	root, err := canonicalBundleRoot(clientRoot(a))
	if err != nil {
		return nil, err
	}
	deviceCapture := &desktopNodeChainCapture{root: root}
	total := 0
	deviceInput, _, _, err := deviceCapture.compileMember(ctx, desktopNodeChainMember{Profile: device, Mode: "wg"}, &total, nil)
	if err != nil {
		return nil, err
	}
	proposal, err := captureOrderedCandidateProposal(ctx, root, future, profiles, q.Nodes)
	if err != nil {
		return nil, err
	}
	compiled, ok := proposal.(*desktopNodeChainCapture)
	if !ok || compiled.chain == nil || compiled.append != nil || compiled.socks != nil || compiled.connect != nil {
		return nil, errors.New("completion did not compile its normal complete Local path")
	}
	if err := mtu.current(); err != nil {
		return nil, err
	}
	if mtu.policy.FixedMTU != 0 {
		// The original ordered chain owns its selector and every prefix bound.
		// Validate the future TUN size through that capture, without changing it.
		bound, err := compiled.chain.MTUPlan()
		if err != nil {
			return nil, err
		}
		plan, err := compiled.chain.PlanForMTU(compiled.chain.Config(), bound.Original)
		if err != nil {
			return nil, err
		}
		if _, err := plan.Config(mtu.policy.FixedMTU); err != nil {
			return nil, err
		}
	}
	if err := mtu.current(); err != nil {
		return nil, err
	}
	capture := &connectionProfileCompletionCapture{request: q, catalog: catalog, catalogRevision: revision, state: originalState,
		device: cloneRouterProfile(device), deviceInput: deviceInput, deviceAssets: append([]viaEntryAsset(nil), deviceCapture.assets...),
		future: future, profiles: profiles, compiled: compiled, mtu: mtu}
	binding, err := json.Marshal([]any{json.RawMessage(q.identity()), revision, compiled.seal,
		connectionProfileCompletionSHA([]byte(deviceInput)), mtu.token})
	if err != nil {
		return nil, err
	}
	capture.digest = connectionProfileCompletionSHA(binding)
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return nil, err
	}
	err = capture.currentLocked(ctx, a)
	a.mu.Unlock()
	return capture, err
}

// The original operation lock remains held through this complete readback and
// any atomic named-profile append. Source bytes never enter the public result.
func (capture *connectionProfileCompletionCapture) currentLocked(ctx context.Context, a *app) error {
	if ctx == nil || ctx.Err() != nil || capture == nil || capture.compiled == nil || capture.mtu == nil {
		return errors.New("completion source owner is unavailable")
	}
	if err := a.validateConnectionProfileCompletionLocked(capture.request); err != nil {
		return err
	}
	revision, err := a.candidateCatalogRevisionLocked()
	if err != nil || revision != capture.catalogRevision || a.state != capture.state || !reflect.DeepEqual(a.profiles, capture.catalog) {
		return errors.New("the original completion catalog or idle state changed")
	}
	if err := capture.mtu.current(); err != nil {
		return err
	}
	if err := capture.compiled.validate(ctx, capture.future, capture.profiles); err != nil {
		return err
	}
	for _, asset := range capture.deviceAssets {
		files, err := readDesktopNodeAssets(capture.compiled.root, asset.id, asset.mode)
		if err != nil {
			return err
		}
		same := viaEntryAssetDigest(files) == asset.digest
		clearViaEntryAssets(files)
		if !same {
			return errors.New("the independent original device source changed")
		}
	}
	return ctx.Err()
}

func (capture *connectionProfileCompletionCapture) response() map[string]any {
	q := capture.request
	return map[string]any{"schema": 1, "purpose": q.Purpose, "compiled": true,
		"draft_revision": q.DraftRevision, "device_id": q.DeviceID, "device_revision": q.DeviceRevision,
		"final_id": q.FinalID, "nodes": q.Nodes, "source_sha256": connectionProfileCompletionSHA([]byte(capture.compiled.input)),
		"device_source_sha256": connectionProfileCompletionSHA([]byte(capture.deviceInput)), "device_mtu_revision": capture.mtu.token,
		"completion_sha256": capture.digest, "active_path_changed": false}
}

func (a *app) previewConnectionProfileCompletion(w http.ResponseWriter, r *http.Request) {
	a.writeConnectionProfileCompletion(w, r, false)
}

func (a *app) saveCompletedConnectionProfile(w http.ResponseWriter, r *http.Request) {
	a.writeConnectionProfileCompletion(w, r, true)
}

func (a *app) writeConnectionProfileCompletion(w http.ResponseWriter, r *http.Request, saving bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	release, err := a.beginMutationOperation(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer release()
	raw, err := readBoundedBody(r, 32<<10)
	if err != nil {
		http.Error(w, "completion request exceeds its bounded JSON source", http.StatusBadRequest)
		return
	}
	q, err := decodeConnectionProfileCompletion(raw, saving)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	capture, err := a.captureConnectionProfileCompletion(r.Context(), q)
	if err != nil {
		http.Error(w, "complete path did not retain its original sources: "+err.Error(), http.StatusConflict)
		return
	}
	if saving && q.ExpectedCompletionSHA256 != capture.digest {
		http.Error(w, "the original completion preview changed; review the current complete path again", http.StatusConflict)
		return
	}
	if err := desktopnetwork.LockContext(r.Context(), &a.mu); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer a.mu.Unlock()
	if err := capture.currentLocked(r.Context(), a); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	response := capture.response()
	if saving {
		record, err := a.orderedCandidateProfileRecordLocked(capture.future, q.Name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		store, err := loadConnectionProfileStore(a)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if len(store.Profiles) >= connectionProfileStoreMaxEntries {
			http.Error(w, "connection profile limit reached", http.StatusConflict)
			return
		}
		if err := capture.currentLocked(r.Context(), a); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		store.Profiles = append(store.Profiles, record)
		if err := persistConnectionProfileStore(a, store); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		response["profile_id"], response["profile_name"] = record.ID, record.Name
	}
	viaEntryJSON(w, response)
}

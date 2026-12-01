package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"router-vpn/internal/common"
)

const multihopProofProxy = "http://127.0.0.1:1099"

type multihopConnectRequest struct {
	EntryID       string                         `json:"entry_id,omitempty"`
	ExitID        string                         `json:"exit_id,omitempty"`
	Base          string                         `json:"base,omitempty"`
	EntryMode     string                         `json:"entry_mode,omitempty"`
	ExitMode      string                         `json:"exit_mode,omitempty"`
	Execution     string                         `json:"execution,omitempty"`
	Nodes         []common.MultihopNodeSelection `json:"nodes,omitempty"`
	ExternalFinal bool                           `json:"external_final,omitempty"`
	desktopProfileExpectations
	nodesPresent bool
}

type multihopSelection struct {
	Control   common.RouterProfile
	Entry     common.RouterProfile
	Exit      common.RouterProfile
	Base      string
	EntryMode string
	ExitMode  string
	Native    *nativeMultihopCapture
	Nodes     []desktopNodeChainMember
	// A live system-TUN readback captured before a temporary test. This is
	// applied only to a newly owned restore graph, never to the entry endpoint.
	restoreMTU     int
	deviceRevision string
	deviceFixed    int
	// Only a previously proved Server restoration supplies this public pin.
	// Fresh connections capture it through the authenticated entry lane.
	serverPacketPublic string
	serverPQIdentity   string
}

type multihopNodeSummary struct {
	ID              string  `json:"id"`
	ProfileToken    string  `json:"profile_token"`
	Name            string  `json:"name"`
	Location        string  `json:"location,omitempty"`
	Endpoint        string  `json:"endpoint,omitempty"`
	BaseTunnel      string  `json:"base_tunnel,omitempty"`
	NodeKind        string  `json:"node_kind,omitempty"`
	Protocol        string  `json:"protocol,omitempty"`
	Latitude        float64 `json:"latitude,omitempty"`
	Longitude       float64 `json:"longitude,omitempty"`
	LatencyMedianMs float64 `json:"latency_median_ms,omitempty"`
	LatencyTrimmed  float64 `json:"latency_trimmed_mean_ms,omitempty"`
	LatencyP90Ms    float64 `json:"latency_p90_ms,omitempty"`
}

type activeMultihopGraph struct {
	// Copied when the proved graph is published. A later edit to a saved
	// connection profile cannot change the route shown by a map observer.
	orderedIDs     [common.MultihopPhysicalTraversalDepth]string
	selectedPublic *desktopNodeChainExecutionProof
	Execution      string
	// A sealed external-final source keeps its paired entry as
	// control while the actual final has its own public exit identity.
	ControlID     string
	EntryID       string
	ExitID        string
	Base          string
	EntryMode     string
	SourceSHA     string
	ImportedEntry bool
	ChainNodes    int
	ExitMode      string
	Started       time.Time
}

func (g *activeMultihopGraph) captureMapNodes(nodes []desktopNodeChainMember) {
	if len(nodes) != g.ChainNodes || len(nodes) > len(g.orderedIDs) {
		return
	}
	for i, member := range nodes {
		g.orderedIDs[i] = member.Profile.ID
	}
}

func (g activeMultihopGraph) mapNodeIDs() []string {
	ids := []string{g.EntryID, g.ExitID}
	if g.ChainNodes != 0 {
		if g.ChainNodes < 2 || g.ChainNodes > len(g.orderedIDs) {
			return nil
		}
		ids = g.orderedIDs[:g.ChainNodes]
	}
	if ids[0] != g.EntryID || ids[len(ids)-1] != g.ExitID {
		return nil
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return nil
		}
		seen[id] = true
	}
	return ids
}

func (g activeMultihopGraph) mapRouteID() string {
	// The graph is immutable after publication. Started distinguishes two
	// connections with the same nodes, transport and source.
	ids := g.mapNodeIDs()
	if len(ids) < 2 {
		return ""
	}
	g.Started = g.Started.UTC()
	data, err := json.Marshal(struct {
		Graph activeMultihopGraph
		Nodes []string
	}{g, ids})
	if err != nil || g.Started.IsZero() {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (g activeMultihopGraph) addMapRoute(payload map[string]any) {
	if connected, _ := payload["connected"].(bool); !connected {
		return
	}
	ids, routeID := g.mapNodeIDs(), g.mapRouteID()
	if len(ids) >= 2 && routeID != "" {
		payload["active_node_ids"], payload["active_route_id"] = ids, routeID
	}
}

var activeMultihopGraphs sync.Map

func setActiveMultihopGraph(a *app, sel multihopSelection) activeMultihopGraph {
	graph := activeMultihopGraph{
		Execution: "local", EntryID: sel.Entry.ID, ExitID: sel.Exit.ID, Base: sel.Base, EntryMode: sel.EntryMode, ExitMode: sel.ExitMode, Started: time.Now().UTC(),
	}
	if sel.Native != nil {
		graph.EntryMode, graph.SourceSHA = sel.Native.entryMode, sel.Native.source
		graph.ImportedEntry = sel.Native.imported
		if sel.Native.chain != nil {
			graph.ChainNodes = len(sel.Nodes)
			graph.captureMapNodes(sel.Nodes)
			if sel.Native.chain.chain != nil && (sel.Native.chain.chain.HasExternalFinal() || sel.Native.chain.chain.HasRegisteredPublicFinal()) &&
				desktopNodeChainHasExternalFinal(sel.Nodes) && desktopNodeChainControlCurrent(sel.Control, sel.Nodes) {
				graph.ControlID = sel.Control.ID
			}
		}
	}
	activeMultihopGraphs.Store(a, graph)
	homeExitProofs.Delete(a)
	return graph
}

func clearActiveMultihopGraph(a *app) {
	activeMultihopGraphs.Delete(a)
	nativeMultihopOwners.Delete(a)
	homeExitProofs.Delete(a)
}

func getActiveMultihopGraph(a *app) (activeMultihopGraph, bool) {
	value, ok := activeMultihopGraphs.Load(a)
	if !ok {
		return activeMultihopGraph{}, false
	}
	graph, ok := value.(activeMultihopGraph)
	return graph, ok && graph.EntryID != "" && graph.ExitID != "" && graph.EntryID != graph.ExitID
}

func (a *app) multihopStopFailure(cmd *exec.Cmd, cause string) (string, bool) {
	if cleanupErr := a.stopOwnedConnectionRuntime(cmd); cleanupErr != nil {
		return cause + "; runtime cleanup failed: " + cleanupErr.Error(), true
	}
	return cause, false
}

func registerMultihopRoutes(h *http.ServeMux, a *app) {
	h.HandleFunc("/api/multihop/status", a.multihopStatus)
	h.HandleFunc("/api/multihop/connect", a.multihopConnect)
}

func profileByID(profiles []common.RouterProfile, id string) (common.RouterProfile, bool) {
	for _, p := range profiles {
		if p.ID == id {
			return p, true
		}
	}
	return common.RouterProfile{}, false
}

func multihopNodeSummaries(profiles []common.RouterProfile) []multihopNodeSummary {
	out := make([]multihopNodeSummary, 0, len(profiles))
	for _, p := range profiles {
		protocol := ""
		if p.External != nil {
			protocol = p.External.Protocol
		}
		out = append(out, multihopNodeSummary{
			ID: p.ID, ProfileToken: publicProfileToken(p), Name: p.Name, Location: p.Location, Endpoint: p.Endpoint,
			BaseTunnel: p.BaseTunnel, Latitude: p.Latitude, Longitude: p.Longitude,
			NodeKind: p.NodeKind, Protocol: protocol,
			LatencyMedianMs: p.LatencyMedianMs, LatencyTrimmed: p.LatencyTrimmedMeanMs,
			LatencyP90Ms: p.LatencyP90Ms,
		})
	}
	return out
}

func validateMultihopStartLayer(control common.RouterProfile) error {
	mode, err := common.NormalizeStartLayerMode(control.StartLayer)
	if err != nil {
		return fmt.Errorf("multihop control profile has an invalid Start Layer preference: %w", err)
	}
	if mode == common.StartLayerOff {
		return nil
	}
	return fmt.Errorf("multihop refuses Start Layer %s because the current node-to-node graph has no proved entry-side Start Layer composition path; disable Start Layer or use a direct compatible mode rather than silently weakening the requested layer", mode)
}

// Shared by actual multihop launch and pre-connect candidate measurements.
// A captured explicit base wins, then entry preference, then control preference.
func resolveMultihopEntryBase(control, entry common.RouterProfile, requested string) string {
	base := normalizeBase(requested)
	if base == "auto" {
		base = normalizeBase(entry.BaseTunnel)
	}
	if base == "auto" {
		base = normalizeBase(control.BaseTunnel)
	}
	if base == "auto" {
		base = "wg"
	}
	return base
}

func resolveMultihopSelection(control common.RouterProfile, profiles []common.RouterProfile, q multihopConnectRequest) (multihopSelection, error) {
	if q.ordered() {
		return multihopSelection{}, errors.New("ordered nodes require the protected native controller")
	}
	if err := guardLegacyOrderedNodeDispatch(control); err != nil {
		return multihopSelection{}, err
	}
	if err := validateMultihopStartLayer(control); err != nil {
		return multihopSelection{}, err
	}
	entryMode := q.EntryMode
	if entryMode == "" {
		entryMode = control.MultihopEntryMode
	}
	if entryMode != "" && entryMode != "wg" {
		return multihopSelection{}, errors.New("this legacy kernel path cannot retain the selected raw entry; use the complete native runtime")
	}
	if entryMode == "wg" {
		q.Base = "wg"
	}
	entryID := strings.TrimSpace(q.EntryID)
	exitID := strings.TrimSpace(q.ExitID)
	if entryID == "" {
		entryID = strings.TrimSpace(control.MultihopEntryID)
	}
	if exitID == "" {
		exitID = strings.TrimSpace(control.MultihopExitID)
	}
	if entryID == "" || exitID == "" {
		return multihopSelection{}, errors.New("choose both an entry and an exit node")
	}
	if entryID == exitID {
		return multihopSelection{}, errors.New("multihop entry and exit nodes must be different")
	}
	entry, ok := profileByID(profiles, entryID)
	if !ok {
		return multihopSelection{}, fmt.Errorf("entry node %q is not linked", entryID)
	}
	exit, ok := profileByID(profiles, exitID)
	if !ok {
		return multihopSelection{}, fmt.Errorf("exit node %q is not linked", exitID)
	}
	if strings.TrimSpace(entry.Endpoint) == "" || strings.TrimSpace(exit.Endpoint) == "" {
		return multihopSelection{}, errors.New("both multihop nodes need public endpoints")
	}
	if strings.TrimSpace(entry.SocksHost) == "" || entry.SocksPort <= 0 {
		return multihopSelection{}, errors.New("entry node is missing its private SOCKS5 endpoint")
	}
	base := resolveMultihopEntryBase(control, entry, q.Base)
	if base != "wg" && base != "awg" {
		return multihopSelection{}, errors.New("multihop entry base must be WireGuard or AmneziaWG")
	}
	exitMode := strings.TrimSpace(q.ExitMode)
	if exitMode == "auto" && q.Execution == "auto" {
		exitMode = "shadowsocks"
	}
	if exitMode == "" {
		exitMode = "shadowsocks"
	}
	if exitMode != "shadowsocks" && exitMode != "hysteria2" {
		return multihopSelection{}, errors.New("first native multihop runtime supports only Shadowsocks or Hysteria2 as the exit transport")
	}
	if control.DNSParallel || entry.DNSParallel || exit.DNSParallel {
		return multihopSelection{}, errors.New("parallel DNS requires the native multihop connection")
	}
	return validateDesktopMultihopTransport(multihopSelection{Control: control, Entry: entry, Exit: exit, Base: base, EntryMode: entryMode, ExitMode: exitMode}, nil)
}

func (a *app) multihopStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	a.mu.Lock()
	control, _ := a.profileByIDLocked(a.profiles.SelectedID)
	profiles := cloneRouterProfileStore(a.profiles).Profiles
	state := a.state
	a.mu.Unlock()
	graph, graphOK := getActiveMultihopGraph(a)
	actualEntry, actualExit := "", ""
	entryID, exitID := control.MultihopEntryID, control.MultihopExitID
	if state.Mode == "multihop" && graphOK {
		actualEntry, actualExit = graph.EntryID, graph.ExitID
		entryID, exitID = graph.EntryID, graph.ExitID
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	payload := map[string]any{
		"platform":              runtime.GOOS,
		"platform_supported":    runtime.GOOS == "linux",
		"entry_id":              entryID,
		"exit_id":               exitID,
		"configured_entry_id":   control.MultihopEntryID,
		"configured_entry_mode": control.MultihopEntryMode,
		"configured_exit_id":    control.MultihopExitID,
		"actual_entry_id":       actualEntry,
		"actual_exit_id":        actualExit,
		"enabled":               control.MultihopEnabled,
		"comparison":            comparisonProgress(a),
		"execution":             graph.Execution,
		"supported_executions":  []string{"local", "server", "auto"},
		"supported_entry_bases": []string{"wg", "awg"},
		"supported_entry_modes": []string{"wg"},
		"supported_exit_modes":  []string{"shadowsocks", "hysteria2"},
		"connected":             state.Connected && state.Mode == "multihop",
		"runtime_entry_base": func() string {
			if state.Mode == "multihop" && graphOK {
				return graph.Base
			}
			return ""
		}(),
		"runtime_exit_mode": func() string {
			if state.Mode == "multihop" && graphOK {
				return graph.ExitMode
			}
			return ""
		}(),
		"nodes": multihopNodeSummaries(profiles),
	}
	if state.Connected && state.Mode == "multihop" && graph.ChainNodes != 0 {
		identity, capture, count, err := captureOrderedThroughputContext(r.Context(), a)
		if err != nil || identity.Graph != graph {
			http.Error(w, "ordered native route changed or is not ready for measurement", http.StatusConflict)
			return
		}
		payload["ordered_capture"], payload["ordered_nodes"] = capture, count
		identity.addOrderedPerformanceSource(payload)
	}
	graph.addMapRoute(payload)
	_ = json.NewEncoder(w).Encode(payload)
}

func multihopCommand(a *app, sel multihopSelection) *exec.Cmd {
	cmd := exec.Command("bash", "run-multihop.sh", sel.Entry.ID, sel.Exit.ID, sel.Base, sel.ExitMode, sel.Control.ID)
	cmd.Dir = a.cfg.ScriptsDir
	root := filepath.Clean(getenv("HOMEVPN_ROOT", "/opt/router-vpn-client"))
	cmd.Env = append(os.Environ(), "HOMEVPN_ROOT="+root)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd
}

func (a *app) multihopConnect(w http.ResponseWriter, r *http.Request) {
	_, finish, guardErr := a.beginConnectionOperation()
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer finish()
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if runtime.GOOS != "linux" {
		http.Error(w, "real multihop is currently implemented on the Linux desktop dataplane only; this platform remains unavailable instead of faking a chain", http.StatusNotImplemented)
		return
	}
	q, err := decodeMultihopConnectRequest(http.MaxBytesReader(w, r.Body, multihopConnectRequestLimit))
	if err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	sel, err := a.resolveLegacyMultihopRequestLocked(q)
	a.mu.Unlock()
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errDesktopProfileSelectionChanged) {
			status = http.StatusConflict
		}
		http.Error(w, err.Error(), status)
		return
	}

	if execution, err := routeExecution(q); err != nil {
		http.Error(w, err.Error(), 400)
		return
	} else if execution != "local" {
		a.runMultihopExecution(w, r, sel, q)
		return
	}

	// Preserve any existing active graph until its owning runtime has actually
	// stopped. A failed teardown must retain exact graph identity for retry.
	sessionTrackerFor(a).declareRequest("multihop", sel.Base)
	if err := a.stopMode(); err != nil {
		sessionTrackerFor(a).markRequestFailure(err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cmd := multihopCommand(a, sel)
	if err := a.checkConnectionOperation(); err != nil {
		sessionTrackerFor(a).markRequestFailure(err.Error())
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err := cmd.Start(); err != nil {
		a.mu.Lock()
		a.state.Phase = "failed"
		a.state.LastError = err.Error()
		a.state.Connected = false
		a.mu.Unlock()
		sessionTrackerFor(a).markRequestFailure(err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.mu.Lock()
	a.cmd = cmd
	a.state.Mode = "multihop"
	a.state.LogicalMode = "multihop"
	a.state.RuntimeMode = sel.ExitMode
	a.state.Base = sel.Base
	a.state.RouterID = sel.Exit.ID
	a.state.Connected = false
	a.state.Phase = "multihop:proving-exit"
	a.state.LastError = ""
	a.mu.Unlock()
	setActiveMultihopGraph(a, sel)
	if err := a.checkConnectionOperation(); err != nil {
		message, cleanupFailed := a.multihopStopFailure(cmd, err.Error())
		sessionTrackerFor(a).markRequestFailure(message)
		status := http.StatusConflict
		if cleanupFailed {
			status = http.StatusInternalServerError
		}
		http.Error(w, message, status)
		return
	}

	proofErr := a.proveMultihopExit(sel.Exit)
	if cancelErr := a.checkConnectionOperation(); cancelErr != nil {
		message, cleanupFailed := a.multihopStopFailure(cmd, cancelErr.Error())
		sessionTrackerFor(a).markRequestFailure(message)
		status := http.StatusConflict
		if cleanupFailed {
			status = http.StatusInternalServerError
		}
		http.Error(w, message, status)
		return
	}
	if proofErr != nil {
		msg, cleanupFailed := a.multihopStopFailure(cmd, "multihop exit proof failed: "+proofErr.Error())
		a.mu.Lock()
		a.state.Mode = "multihop"
		a.state.LogicalMode = "multihop"
		a.state.RuntimeMode = sel.ExitMode
		a.state.Base = sel.Base
		a.state.RouterID = sel.Exit.ID
		a.state.Phase = "failed"
		a.state.LastError = msg
		a.state.Connected = false
		a.mu.Unlock()
		sessionTrackerFor(a).markRequestFailure(msg)
		status := http.StatusBadGateway
		if cleanupFailed {
			status = http.StatusInternalServerError
		}
		http.Error(w, msg, status)
		return
	}

	a.mu.Lock()
	if a.cmd != cmd {
		a.mu.Unlock()
		clearActiveMultihopGraph(a)
		sessionTrackerFor(a).markRequestFailure("multihop runtime changed during exit proof")
		http.Error(w, "multihop runtime changed during exit proof", http.StatusConflict)
		return
	}
	previousStore := cloneRouterProfileStore(a.profiles)
	a.state.Connected = true
	a.state.Phase = "connected"
	a.state.LastError = ""
	usedAt := time.Now().UTC().Format(time.RFC3339)
	for i := range a.profiles.Profiles {
		if a.profiles.Profiles[i].ID == sel.Entry.ID || a.profiles.Profiles[i].ID == sel.Exit.ID {
			a.profiles.Profiles[i].UseCount++
			a.profiles.Profiles[i].LastUsedAt = usedAt
		}
	}
	persistErr := a.persistProfilesLocked()
	if persistErr != nil {
		a.rollbackProfilesLocked(previousStore)
	}
	a.mu.Unlock()
	if persistErr != nil {
		message, cleanupFailed := a.multihopStopFailure(cmd, "multihop usage persistence failed: "+persistErr.Error())
		if !cleanupFailed {
			message += "; runtime was torn down"
		}
		sessionTrackerFor(a).markRequestFailure(message)
		http.Error(w, message, http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":              true,
		"mode":            "multihop",
		"entry_id":        sel.Entry.ID,
		"entry_name":      sel.Entry.Name,
		"exit_id":         sel.Exit.ID,
		"exit_name":       sel.Exit.Name,
		"entry_base":      sel.Base,
		"exit_mode":       sel.ExitMode,
		"exit_path_proof": "passed-through-exit-only-local-proxy",
		"route":           "client -> entry tunnel -> entry private SOCKS5 -> exit transport -> exit node -> Internet",
	})
}

func (a *app) proveMultihopExit(exit common.RouterProfile) error {
	proofURL := strings.TrimSpace(exit.PathProbeURL)
	if proofURL == "" {
		proofURL = a.cfg.HealthURL
	}
	if !trustedPathProbeURL(proofURL) {
		return errors.New("exit path proof URL is not private/local")
	}
	client, closeIdle, err := newMultihopLaneHTTPClient(multihopProofProxy, 1200*time.Millisecond)
	if err != nil {
		return err
	}
	defer closeIdle()
	ctx := a.connectionOperationContextOrBackground()
	var last error
	deadline := time.Now().Add(9 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return errConnectionOperationCancelled
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, proofURL, nil)
		if reqErr != nil {
			return reqErr
		}
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Accept-Encoding", "identity")
		resp, requestErr := client.Do(req)
		if requestErr == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
			_ = resp.Body.Close()
			if ctx.Err() != nil {
				return errConnectionOperationCancelled
			}
			if len(body) > 4096 {
				last = errors.New("exit proof response is oversized")
			} else if readErr == nil && resp.StatusCode/100 == 2 {
				if proofErr := validateSelectedNodeProof(exit, body); proofErr == nil {
					return nil
				} else {
					last = proofErr
				}
			} else if readErr != nil {
				last = readErr
			} else {
				last = fmt.Errorf("exit proof returned HTTP %d", resp.StatusCode)
			}
		} else {
			if ctx.Err() != nil {
				return errConnectionOperationCancelled
			}
			last = requestErr
		}
		select {
		case <-ctx.Done():
			return errConnectionOperationCancelled
		case <-time.After(200 * time.Millisecond):
		}
	}
	if last == nil {
		last = errors.New("exit proof timed out")
	}
	return last
}

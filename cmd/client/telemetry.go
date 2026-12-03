package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
)

type liveLatencyRequest struct {
	ConnectFastest  bool     `json:"connect_fastest,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	Layers          []string `json:"layers,omitempty"`
	Transports      []string `json:"transports,omitempty"`
	ID              string   `json:"id"`
	EntryID         string   `json:"entry_id"`
	ExitID          string   `json:"exit_id"`
	Samples         int      `json:"samples"`
	Select          *bool    `json:"select,omitempty"`
	IncludeExternal bool     `json:"include_external,omitempty"`
}

func validateOrderedRequestField(data []byte, orderedKey, layersKey string, units []string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for field := range fields {
		if field != orderedKey && strings.EqualFold(field, orderedKey) || field != layersKey && strings.EqualFold(field, layersKey) {
			return errors.New("CUSTOM selection fields must use their canonical JSON names")
		}
	}
	if _, present := fields[orderedKey]; !present {
		return nil
	}
	if _, mixed := fields[layersKey]; mixed || len(units) == 0 {
		return errors.New("ordered CUSTOM requires a nonempty transport array without a required-layers field")
	}
	return common.ValidateCustomTransports(units)
}

func (q *liveLatencyRequest) UnmarshalJSON(data []byte) error {
	type wire liveLatencyRequest
	var value wire
	if err := decodeExactJSONObjectBounded(data, &value, 16<<10); err != nil {
		return err
	}
	if err := validateOrderedRequestField(data, "transports", "layers", value.Transports); err != nil {
		return err
	}
	*q = liveLatencyRequest(value)
	return nil
}

type connectionSpeedRequest struct {
	Bytes int64 `json:"bytes,omitempty"`
}

type liveLatencyResult struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	NodeKind    string    `json:"node_kind"`
	Endpoint    string    `json:"endpoint"`
	Port        int       `json:"port"`
	Samples     int       `json:"samples"`
	Failed      int       `json:"failed"`
	MinMs       float64   `json:"min_ms"`
	MedianMs    float64   `json:"median_ms"`
	AverageMs   float64   `json:"average_ms"`
	TrimmedMs   float64   `json:"trimmed_mean_ms"`
	P90Ms       float64   `json:"p90_ms"`
	MaxMs       float64   `json:"max_ms"`
	MeasuredAt  time.Time `json:"measured_at"`
	Description string    `json:"description"`
}

type connectionLatencyResult struct {
	Connected  bool      `json:"connected"`
	Mode       string    `json:"mode"`
	RouterID   string    `json:"router_id"`
	Name       string    `json:"name"`
	Samples    int       `json:"samples"`
	Failed     int       `json:"failed"`
	MinMs      float64   `json:"min_ms"`
	MedianMs   float64   `json:"median_ms"`
	AverageMs  float64   `json:"average_ms"`
	P90Ms      float64   `json:"p90_ms"`
	MaxMs      float64   `json:"max_ms"`
	MeasuredAt time.Time `json:"measured_at"`
	Proof      string    `json:"proof"`
}

type connectionSpeedResult struct {
	Connected       bool      `json:"connected"`
	Mode            string    `json:"mode"`
	LogicalMode     string    `json:"logical_mode"`
	RouterID        string    `json:"router_id"`
	Name            string    `json:"name"`
	Bytes           int64     `json:"bytes"`
	DownloadMbps    float64   `json:"download_mbps"`
	UploadMbps      float64   `json:"upload_mbps"`
	DownloadMs      float64   `json:"download_ms"`
	UploadMs        float64   `json:"upload_ms"`
	ServerReceiveMs float64   `json:"server_receive_ms,omitempty"`
	MeasuredAt      time.Time `json:"measured_at"`
	Proof           string    `json:"proof"`
}

func registerTelemetryRoutes(h *http.ServeMux, a *app) {
	registerOrderedCandidateRoutes(h, a)
	h.HandleFunc("/api/profile/live-latency", a.liveProfileLatency)
	h.HandleFunc("/api/profile/fastest", a.fastestProfile)
	h.HandleFunc("/api/connection/live-latency", a.connectionLiveLatency)
	h.HandleFunc("/api/connection/speed-test", a.connectionSpeedTest)
	h.HandleFunc("/api/multihop/live-latency", a.multihopLiveLatency)
	h.HandleFunc("/api/multihop/candidates", a.viaEntryCandidates)
	h.HandleFunc("/api/multihop/candidates/cancel", a.viaEntryCandidatesCancel)
	h.HandleFunc("/api/multihop/candidates/validate", a.viaEntryCandidatesValidate)
}

func clampLiveSamples(value, fallback int) int {
	if value <= 0 {
		value = fallback
	}
	if value < 1 {
		value = 1
	}
	if value > 10 {
		value = 10
	}
	return value
}

func liveProbePortContext(ctx context.Context, endpoint string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ports := []int{443, 8388, 10443, 11443, 12443, 13443, 14443, 15443}
	var last error
	dialer := &net.Dialer{Timeout: 450 * time.Millisecond}
	for _, port := range ports {
		c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(endpoint, fmt.Sprintf("%d", port)))
		if err == nil {
			_ = c.Close()
			return port, nil
		}
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		last = err
	}
	if last == nil {
		last = errors.New("no live probe port")
	}
	return 0, last
}

func quickProfileLatencyContext(ctx context.Context, p common.RouterProfile, samples int) (liveLatencyResult, error) {
	if err := ctx.Err(); err != nil {
		return liveLatencyResult{}, err
	}
	if strings.TrimSpace(p.Endpoint) == "" {
		return liveLatencyResult{}, errors.New("node has no endpoint")
	}
	port, err := liveProbePortContext(ctx, p.Endpoint)
	if err != nil {
		return liveLatencyResult{}, err
	}
	return profileLatencyAtPort(ctx, p, port, samples)
}

// Port discovery is not one of the measured samples. Both live reachability
// and Fastest use this actual TCP dial loop, with their own sample contracts.
func profileLatencyAtPort(ctx context.Context, p common.RouterProfile, port, samples int) (liveLatencyResult, error) {
	return profileLatencyAtPortWithClock(ctx, p, port, samples, startClientMeasurementInterval)
}

func profileLatencyAtPortWithClock(ctx context.Context, p common.RouterProfile, port, samples int, startClock clientMeasurementClock) (liveLatencyResult, error) {
	if samples < 1 || samples > 200 || port < 1 || port > 65535 {
		return liveLatencyResult{}, errors.New("invalid node measurement bounds")
	}
	values := make([]float64, 0, samples)
	failed := 0
	dialer := &net.Dialer{Timeout: 850 * time.Millisecond}
	for i := 0; i < samples; i++ {
		if current, ok := ctx.Value(fastestNetworkKey{}).(func(context.Context) error); ok {
			if err := current(ctx); err != nil {
				return liveLatencyResult{}, err
			}
		}
		if err := context.Cause(ctx); err != nil {
			return liveLatencyResult{}, err
		}
		interval, err := startClock()
		if err != nil {
			return liveLatencyResult{}, err
		}
		c, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(p.Endpoint, fmt.Sprintf("%d", port)))
		if dialErr != nil {
			if ctx.Err() != nil {
				return liveLatencyResult{}, ctx.Err()
			}
			failed++
			continue
		}
		_ = c.Close()
		elapsed, err := clientMeasurementMilliseconds(ctx, interval)
		if err != nil {
			return liveLatencyResult{}, err
		}
		values = append(values, elapsed)
		if i+1 < samples {
			select {
			case <-ctx.Done():
				return liveLatencyResult{}, ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return liveLatencyResult{}, err
	}
	if len(values) == 0 {
		return liveLatencyResult{}, errors.New("all live latency samples failed")
	}
	return profileLatencySummary(p, port, values, failed), nil
}

func profileLatencySummary(p common.RouterProfile, port int, measured []float64, failed int) liveLatencyResult {
	values := append([]float64(nil), measured...)
	sort.Float64s(values)
	trim := len(values) / 10
	return liveLatencyResult{
		ID: p.ID, Name: p.Name, NodeKind: p.NodeKind, Endpoint: p.Endpoint, Port: port,
		Samples: len(values), Failed: failed, MinMs: roundMeasuredMilliseconds(values[0]), MedianMs: roundMeasuredMilliseconds(percentile(values, 0.50)),
		AverageMs: roundMeasuredMilliseconds(averageMeasuredMilliseconds(values)), P90Ms: roundMeasuredMilliseconds(percentile(values, 0.90)), MaxMs: roundMeasuredMilliseconds(values[len(values)-1]),
		TrimmedMs:  roundMeasuredMilliseconds(averageMeasuredMilliseconds(values[trim : len(values)-trim])),
		MeasuredAt: time.Now().UTC(), Description: "TCP-handshake RTT to the node; not ICMP or a tunnel-path measurement",
	}
}

func (a *app) liveProfileLatency(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var q liveLatencyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	q.Samples = clampLiveSamples(q.Samples, 3)
	a.mu.Lock()
	p, ok := a.profileByIDLocked(strings.TrimSpace(q.ID))
	a.mu.Unlock()
	if !ok {
		http.Error(w, "unknown router profile", http.StatusNotFound)
		return
	}
	result, err := quickProfileLatencyContext(r.Context(), p, q.Samples)
	if err != nil {
		if r.Context().Err() != nil {
			http.Error(w, "live latency request was cancelled", http.StatusRequestTimeout)
		} else {
			http.Error(w, err.Error(), http.StatusBadGateway)
		}
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func fastestProfileSnapshotToken(profiles []common.RouterProfile) string {
	var b strings.Builder
	for _, p := range profiles {
		b.WriteString(liveMeasurementProfileToken(p))
		b.WriteByte('\n')
	}
	return b.String()
}

const fastestProfileSamples = 50

type fastestNetworkKey struct{}

// Incomplete, stale or malformed measurements have no score. The HTTP route
// constructs these statistics from the actual captured node's TCP dials.
func validFastestProfileResult(p common.RouterProfile, value liveLatencyResult, started time.Time) bool {
	if value.ID != p.ID || value.Endpoint != p.Endpoint || value.Port < 1 || value.Port > 65535 ||
		value.Samples != fastestProfileSamples || value.Failed != 0 || value.MeasuredAt.Before(started) || value.MeasuredAt.After(time.Now()) {
		return false
	}
	for _, ms := range []float64{value.MinMs, value.MedianMs, value.AverageMs, value.TrimmedMs, value.P90Ms, value.MaxMs} {
		if ms <= 0 || math.IsNaN(ms) || math.IsInf(ms, 0) || ms < value.MinMs || ms > value.MaxMs {
			return false
		}
	}
	return value.MinMs <= value.MedianMs && value.MedianMs <= value.P90Ms && value.P90Ms <= value.MaxMs
}

func (a *app) fastestProfile(w http.ResponseWriter, r *http.Request) {
	a.fastestProfileWithProbe(w, r, quickProfileLatencyContext)
}

// The injected probe is a test seam; the HTTP route always uses the real TCP
// measurement above. Keep networking outside the terminal adoption locks.
func (a *app) fastestProfileWithProbe(w http.ResponseWriter, r *http.Request, probe func(context.Context, common.RouterProfile, int) (liveLatencyResult, error)) {
	a.fastestProfileWithSources(w, r, probe, physicalNetworkIdentityContext)
}

func (a *app) fastestProfileWithSources(w http.ResponseWriter, r *http.Request, probe func(context.Context, common.RouterProfile, int) (liveLatencyResult, error), networkIdentity func(context.Context) (string, error)) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var q liveLatencyRequest
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
	}
	if q.Samples != 0 && q.Samples != fastestProfileSamples {
		http.Error(w, "Fastest requires 50 complete samples per AI-Board-VPN node", http.StatusBadRequest)
		return
	}
	if q.IncludeExternal {
		http.Error(w, "use the external-path comparison for measured external candidates", http.StatusBadRequest)
		return
	}
	if q.ConnectFastest && q.Select != nil && !*q.Select {
		http.Error(w, "Fastest Connect must select its measured winner", http.StatusBadRequest)
		return
	}
	if len(q.Transports) != 0 {
		if !q.ConnectFastest || q.Mode != "custom" || len(q.Layers) != 0 {
			http.Error(w, "ordered transports require Fastest CUSTOM Connect without required layers", http.StatusBadRequest)
			return
		}
		if err := common.ValidateCustomTransports(q.Transports); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	if q.ConnectFastest {
		switch q.Mode {
		case "", "smart-auto", "auto":
		case "custom":
			if len(q.Layers) == 0 && len(q.Transports) == 0 {
				http.Error(w, "Fastest CUSTOM needs required layers or an ordered transport preset", http.StatusBadRequest)
				return
			}
		default:
			if _, ok := a.logicalModeByID(q.Mode); !ok {
				http.Error(w, "unknown Fastest logical mode", http.StatusBadRequest)
				return
			}
		}
		if q.Mode != "custom" && len(q.Layers) != 0 {
			http.Error(w, "only CUSTOM accepts layers", http.StatusBadRequest)
			return
		}
	}
	caller := r.Context()
	q.Samples = fastestProfileSamples
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	if ctx.Err() != nil {
		http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
		return
	}
	started := time.Now()
	networkAtStart, networkErr := networkIdentity(ctx)
	if ctx.Err() != nil {
		http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
		return
	}
	if networkErr != nil || networkAtStart == "" {
		http.Error(w, "cannot capture the physical network for node measurement", http.StatusConflict)
		return
	}
	var networkLost atomic.Bool
	networkCurrent := func(caller context.Context) error {
		if err := caller.Err(); err != nil {
			return err
		}
		if networkLost.Load() {
			return errors.New("physical network changed during fastest-node measurement")
		}
		observed, err := networkIdentity(caller)
		if err != nil || observed != networkAtStart {
			networkLost.Store(true)
			return errors.Join(err, errors.New("physical network changed during fastest-node measurement"))
		}
		if networkLost.Load() {
			return errors.New("physical network changed during fastest-node measurement")
		}
		return caller.Err()
	}
	rejectObservation := func(err error) {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
		} else {
			http.Error(w, err.Error(), http.StatusConflict)
		}
	}
	r = r.WithContext(context.WithValue(ctx, fastestNetworkKey{}, networkCurrent))
	selectWinner := true
	if q.Select != nil {
		selectWinner = *q.Select
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		rejectObservation(err)
		return
	}
	if a.state.Connected || profileSettingsBusy(a.state.Connected, a.state.Phase) {
		a.mu.Unlock()
		http.Error(w, "disconnect before switching to the fastest node", http.StatusConflict)
		return
	}
	selectionAtStart := a.profiles.SelectedID
	pathAtStart := activeTelemetryPathToken(a.state)
	profiles := cloneRouterProfileStore(a.profiles).Profiles
	profilesAtStart := fastestProfileSnapshotToken(profiles)
	a.mu.Unlock()
	tracker := sessionTrackerFor(a)
	if err := desktopnetwork.LockContext(ctx, &tracker.mu); err != nil {
		rejectObservation(err)
		return
	}
	sessionAtStart := ""
	if tracker.session != nil {
		sessionAtStart = tracker.session.ID
	}
	registered, exists := sessionTrackers.Load(a)
	tracker.mu.Unlock()
	if !exists || registered != tracker || tracker.a != a {
		rejectObservation(errors.New("VPN session tracker changed during fastest-node measurement"))
		return
	}
	results := make([]liveLatencyResult, 0, len(profiles))
	disqualified := make([]map[string]any, 0)
	for _, p := range profiles {
		kind := strings.ToLower(strings.TrimSpace(p.NodeKind))
		if kind == "" {
			kind = "router-vpn"
		}
		if kind != "router-vpn" {
			continue
		}
		if err := networkCurrent(ctx); err != nil {
			rejectObservation(err)
			return
		}
		value, err := probe(r.Context(), p, q.Samples)
		if err == nil && validFastestProfileResult(p, value, started) {
			results = append(results, value)
		} else if r.Context().Err() != nil {
			http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
			return
		} else {
			disqualified = append(disqualified, map[string]any{"id": p.ID, "name": p.Name, "samples": value.Samples, "failed": value.Failed, "reason": "50 complete valid TCP samples were not obtained"})
		}
	}
	if err := r.Context().Err(); err != nil {
		http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
		return
	}
	if len(results) == 0 {
		http.Error(w, "no AI-Board-VPN node completed 50 valid TCP samples; no winner selected", http.StatusBadGateway)
		return
	}
	if err := networkCurrent(ctx); err != nil {
		rejectObservation(err)
		return
	}
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].TrimmedMs == results[j].TrimmedMs {
			return results[i].ID < results[j].ID
		}
		return results[i].TrimmedMs < results[j].TrimmedMs
	})
	winner := results[0]

	// This complete 50-sample round does not overwrite separately saved benchmark
	// history. Only an explicit winner selection is durable here. Terminal selection
	// owns operation -> tracker -> app, matching session observation and proof
	// adoption. Inverting app -> tracker can deadlock against the observer.
	// Measurements remain outside these locks. Read-only results need the same
	// atomic session/app freshness check, but never acquire mutation ownership.
	var releaseMutation func()
	defer func() {
		if releaseMutation != nil {
			releaseMutation()
		}
	}()
	if selectWinner {
		release, err := a.beginMutationOperation(r)
		if err != nil {
			rejectObservation(err)
			return
		}
		releaseMutation = release
	}
	if err := networkCurrent(ctx); err != nil {
		rejectObservation(err)
		return
	}
	if err := desktopnetwork.LockContext(ctx, &tracker.mu); err != nil {
		rejectObservation(err)
		return
	}
	trackerLocked := true
	defer func() {
		if trackerLocked {
			tracker.mu.Unlock()
		}
	}()
	currentSessionID := ""
	if tracker.session != nil {
		currentSessionID = tracker.session.ID
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		rejectObservation(err)
		return
	}
	selectedID := a.profiles.SelectedID
	var persistErr error
	if r.Context().Err() != nil {
		a.mu.Unlock()
		http.Error(w, "fastest-node measurement was cancelled before selection", http.StatusRequestTimeout)
		return
	}
	registered, exists = sessionTrackers.Load(a)
	if !exists || registered != tracker || tracker.a != a || currentSessionID != sessionAtStart {
		a.mu.Unlock()
		http.Error(w, "VPN session changed while fastest-node measurement was running", http.StatusConflict)
		return
	}
	if a.profiles.SelectedID != selectionAtStart {
		a.mu.Unlock()
		http.Error(w, "selected node changed while fastest-node measurement was running", http.StatusConflict)
		return
	}
	if fastestProfileSnapshotToken(a.profiles.Profiles) != profilesAtStart {
		a.mu.Unlock()
		http.Error(w, "linked node catalog changed while fastest-node measurement was running", http.StatusConflict)
		return
	}
	if activeTelemetryPathToken(a.state) != pathAtStart || a.state.Connected || profileSettingsBusy(a.state.Connected, a.state.Phase) {
		a.mu.Unlock()
		http.Error(w, "VPN state changed while fastest-node measurement was running", http.StatusConflict)
		return
	}
	if selectWinner {
		previousStore := cloneRouterProfileStore(a.profiles)
		previousRouterID := a.state.RouterID
		a.profiles.SelectedID = winner.ID
		a.state.RouterID = winner.ID
		selectedID = winner.ID
		persistErr = a.persistProfilesLocked()
		if persistErr != nil {
			a.rollbackProfilesLocked(previousStore)
			a.state.RouterID = previousRouterID
			selectedID = previousStore.SelectedID
		}
	}
	a.mu.Unlock()
	if persistErr != nil {
		http.Error(w, persistErr.Error(), http.StatusInternalServerError)
		return
	}
	tracker.mu.Unlock()
	trackerLocked = false
	connected := false
	if q.ConnectFastest {
		// Transfer the existing mutation lock directly to normal connection
		// admission. No other selection or settings edit can slip between them.
		connectCtx, stopConnect := context.WithTimeout(caller, 240*time.Second)
		defer stopConnect()
		cancelPendingStartupPolicy(a)
		releaseMutation = nil
		_, finish, err := a.beginOwnedConnectionTransaction(connectCtx)
		if err != nil {
			rejectObservation(err)
			return
		}
		defer finish()
		if err := networkCurrent(connectCtx); err != nil {
			rejectObservation(err)
			return
		}
		switch q.Mode {
		case "", "smart-auto":
			_, err = a.runSmartStrategy()
		case "auto":
			_, err = a.runAutoStrategy("auto")
		case "custom":
			if len(q.Transports) != 0 {
				_, err = a.runOrderedCustomStrategy(q.Transports)
			} else {
				_, err = a.runCustomStrategy(q.Layers)
			}
		default:
			// Keep the measured node's configured base and normal logical fallbacks.
			tracker.declareRequest(q.Mode, "auto")
			var used runtimeCandidate
			used, err = a.startLogicalMode(q.Mode, "auto")
			if err == nil {
				a.mu.Lock()
				a.state.LogicalMode, a.state.RuntimeMode, a.state.Base = q.Mode, used.RuntimeID, used.Base
				a.mu.Unlock()
			} else {
				tracker.markRequestFailure(err.Error())
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		// The ordinary tracker refreshes every 100 ms. Observe the actual running
		// owner now so the HTTP result cannot race that first connected tick.
		observed, proofErr := tracker.captureContext(connectCtx)
		if proofErr != nil {
			stopErr := a.stopMode()
			http.Error(w, errors.Join(proofErr, stopErr).Error(), http.StatusConflict)
			return
		}
		tracker.observe(observed)
		session := tracker.snapshot(0)
		a.mu.Lock()
		connected = a.state.Connected && a.state.Phase == "connected" && a.state.RouterID == winner.ID
		a.mu.Unlock()
		connected = connected && session.Connected && session.Phase == "connected" && session.PathProof == "passed" && session.RouterID == winner.ID
		if !connected || connectCtx.Err() != nil {
			// We still own operationMu; only this attempt's launch can be retired.
			stopErr := a.stopMode()
			http.Error(w, errors.Join(errors.New("Fastest connection lost the measured Router's path proof"), connectCtx.Err(), stopErr).Error(), http.StatusConflict)
			return
		}
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"winner": winner, "results": results, "disqualified": disqualified, "selected_id": selectedID, "selected": selectWinner, "connected": connected, "note": "Fastest ranks complete 50-sample TCP-handshake measurements by their 10% trimmed mean. Fastest Connect uses the selected mode and the ordinary verified connection path."})
}

func activeLatencyTarget(a *app) (common.RouterProfile, state, error) {
	a.mu.Lock()
	st := a.state
	if !st.Connected || strings.TrimSpace(st.Phase) != "connected" {
		a.mu.Unlock()
		return common.RouterProfile{}, st, errors.New("VPN is not connected on a stable path")
	}
	target := strings.TrimSpace(st.RouterID)
	if target == "" {
		a.mu.Unlock()
		return common.RouterProfile{}, st, errors.New("active VPN node identity is unavailable; refusing to substitute the mutable selected node")
	}
	p, ok := a.profileByIDLocked(target)
	a.mu.Unlock()
	if !ok {
		return common.RouterProfile{}, st, errors.New("active node is missing")
	}
	if strings.TrimSpace(p.RouterAPI) == "" {
		return common.RouterProfile{}, st, errors.New("active node has no private Router API")
	}
	session := sessionTrackerFor(a).snapshot(0)
	if session.ID == "" || !session.Connected || session.Phase != "connected" || session.PathProof != "passed" {
		return common.RouterProfile{}, st, errors.New("active VPN session has not proved the current path")
	}
	if session.RouterID != p.ID {
		return common.RouterProfile{}, st, errors.New("active VPN session identity does not match the running node")
	}
	return p, st, nil
}

func activeTelemetryPathToken(st state) string {
	return fmt.Sprintf("%t\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", st.Connected, st.Phase, st.Mode, st.LogicalMode, st.RuntimeMode, st.Base, st.RouterID)
}

func validateActiveTelemetryPath(a *app, p common.RouterProfile, st state, sessionID string) error {
	currentSession := sessionTrackerFor(a).snapshot(0)
	if !st.Connected || strings.TrimSpace(st.Phase) != "connected" || sessionID == "" || currentSession.ID != sessionID || !currentSession.Connected || currentSession.Phase != "connected" || currentSession.PathProof != "passed" {
		return errors.New("VPN session changed while live path telemetry was running; stale result was discarded")
	}
	a.mu.Lock()
	currentState := a.state
	currentProfile, ok := a.profileByIDLocked(strings.TrimSpace(currentState.RouterID))
	a.mu.Unlock()
	if !ok || currentProfile.ID != p.ID || activeTelemetryPathToken(currentState) != activeTelemetryPathToken(st) {
		return errors.New("active VPN node/mode/base/path changed while live path telemetry was running; stale result was discarded")
	}
	if strings.TrimSpace(p.ID) == "" || currentSession.RouterID != p.ID {
		return errors.New("active VPN session node changed while live path telemetry was running; stale result was discarded")
	}
	if asyncMeasurementProfileToken(currentProfile) != asyncMeasurementProfileToken(p) || currentProfile.APIToken != p.APIToken {
		return errors.New("active VPN profile or policy changed while live path telemetry was running; stale result was discarded")
	}
	return nil
}

func privatePathLatencyContext(ctx context.Context, p common.RouterProfile, st state, samples int) (connectionLatencyResult, error) {
	return privatePathLatencyWithClock(ctx, p, st, samples, startClientMeasurementInterval)
}

func privatePathLatencyWithClock(ctx context.Context, p common.RouterProfile, st state, samples int, startClock clientMeasurementClock) (connectionLatencyResult, error) {
	if err := ctx.Err(); err != nil {
		return connectionLatencyResult{}, err
	}
	if p.External != nil || strings.EqualFold(strings.TrimSpace(p.NodeKind), "external") {
		return connectionLatencyResult{}, errors.New("private AI-Board-VPN node latency is unavailable for an external-only node")
	}
	base, err := validatedPrivateRouterAPI(p.RouterAPI)
	if err != nil {
		return connectionLatencyResult{}, err
	}
	// Validate the paired identity before constructing any authenticated request.
	if _, err := expectedNodeProofID(p); err != nil {
		return connectionLatencyResult{}, err
	}
	samples = clampLiveSamples(samples, 2)
	values := make([]float64, 0, samples)
	failed := 0
	client, err := newAsyncMeasurementHTTPClientContext(ctx, st, 1800*time.Millisecond)
	if err != nil {
		return connectionLatencyResult{}, err
	}
	defer client.CloseIdleConnections()
	url := base + "/health"
	for i := 0; i < samples; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return connectionLatencyResult{}, err
		}
		if strings.TrimSpace(p.APIToken) != "" {
			req.Header.Set("Authorization", "Bearer "+p.APIToken)
		}
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Accept-Encoding", "identity")
		interval, err := startClock()
		if err != nil {
			return connectionLatencyResult{}, err
		}
		req, interval = captureClientHTTPRequestInterval(req, interval)
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return connectionLatencyResult{}, ctx.Err()
			}
			failed++
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
		_ = resp.Body.Close()
		elapsedMs, clockErr := clientMeasurementMilliseconds(ctx, interval)
		if clockErr != nil {
			return connectionLatencyResult{}, clockErr
		}
		if err := ctx.Err(); err != nil {
			return connectionLatencyResult{}, err
		}
		if readErr != nil || len(body) > 16<<10 || resp.StatusCode/100 != 2 {
			failed++
			continue
		}
		// A reachable private address can belong to a different AI-Board-VPN node.
		// Never salvage an earlier sample after an identity mismatch in this set.
		if err := validateSelectedNodeProof(p, body); err != nil {
			return connectionLatencyResult{}, fmt.Errorf("private latency node proof failed: %w", err)
		}
		values = append(values, elapsedMs)
		if i+1 < samples {
			select {
			case <-ctx.Done():
				return connectionLatencyResult{}, ctx.Err()
			case <-time.After(35 * time.Millisecond):
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return connectionLatencyResult{}, err
	}
	if len(values) == 0 {
		return connectionLatencyResult{}, errors.New("current private tunnel path did not answer with a proved node identity")
	}
	sort.Float64s(values)
	return connectionLatencyResult{Connected: true, Mode: st.Mode, RouterID: p.ID, Name: p.Name, Samples: len(values), Failed: failed, MinMs: roundMeasuredMilliseconds(values[0]), MedianMs: roundMeasuredMilliseconds(percentile(values, .50)), AverageMs: roundMeasuredMilliseconds(averageMeasuredMilliseconds(values)), P90Ms: roundMeasuredMilliseconds(percentile(values, .90)), MaxMs: roundMeasuredMilliseconds(values[len(values)-1]), MeasuredAt: time.Now().UTC(), Proof: "HTTP RTT to the active node private Router API through the current tunnel; paired node identity proved for every sample"}, nil
}

func (a *app) connectionLiveLatency(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		return
	}
	if desktopExternalResponseSelected(a) {
		a.connectionExternalLiveResponse(w, r)
		return
	}
	samples := 2
	if r.Method == http.MethodPost {
		var q liveLatencyRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err == nil {
			samples = clampLiveSamples(q.Samples, 2)
		}
	}
	p, st, err := activeLatencyTarget(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	sessionAtStart := sessionTrackerFor(a).snapshot(0).ID
	measured, stop, validate, err := connectionTelemetryPathContext(r.Context(), a, p, st, sessionAtStart)
	if err != nil {
		if !asyncMeasurementRequestError(w, r.Context(), r.Context(), "connection latency") {
			http.Error(w, err.Error(), http.StatusConflict)
		}
		return
	}
	defer stop()
	var value connectionLatencyResult
	var measureErr error
	if err := validate(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if graph := measured.graph; st.Mode == "multihop" && graph.ChainNodes > 0 {
		a.mu.Lock()
		entry, found := a.profileByIDLocked(graph.EntryID)
		exit := p
		if graph.ControlID != "" {
			var exitFound bool
			exit, exitFound = a.profileByIDLocked(graph.ExitID)
			found = found && exitFound && p.ID == graph.ControlID
		}
		a.mu.Unlock()
		if !found || exit.ID != graph.ExitID {
			http.Error(w, "The original ordered endpoints are unavailable.", http.StatusConflict)
			return
		}
		endpoints, err := a.orderedLiveResponse(measured, graph, entry, exit, samples)
		measureErr = err
		if err == nil {
			value = endpoints[len(endpoints)-1]
		}
	} else {
		value, measureErr = privatePathLatencyContext(measured, p, st, samples)
	}
	if asyncMeasurementRequestError(w, r.Context(), measured, "connection latency") {
		return
	}
	if err := validate(); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if measureErr != nil {
		http.Error(w, measureErr.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(value)
}

func clampSpeedBytes(value int64) int64 {
	if value == 0 {
		return 8 << 20
	}
	if value < 1<<20 {
		return 1 << 20
	}
	if value > 16<<20 {
		return 16 << 20
	}
	return value
}

func privateBenchmarkRequest(method, url, token string, body io.Reader) (*http.Request, error) {
	if err := validatePrivateBenchmarkTarget(method, url); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept-Encoding", "identity")
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return req, nil
}

func (a *app) connectionSpeedTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var q connectionSpeedRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	q.Bytes = clampSpeedBytes(q.Bytes)
	p, st, err := activeLatencyTarget(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	sessionAtStart := sessionTrackerFor(a).snapshot(0).ID
	if strings.EqualFold(strings.TrimSpace(p.NodeKind), "external") || p.External != nil {
		http.Error(w, "private AI-Board-VPN throughput benchmark is unavailable for an external-only exit", http.StatusConflict)
		return
	}
	if strings.TrimSpace(p.APIToken) == "" {
		http.Error(w, "active node has no private benchmark token", http.StatusConflict)
		return
	}

	finishMeasurement, err := a.beginStandaloneThroughput(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer finishMeasurement()

	measured, stop, validate, err := connectionTelemetryPathContext(r.Context(), a, p, st, sessionAtStart)
	if err != nil {
		if !asyncMeasurementRequestError(w, r.Context(), r.Context(), "connection speed test") {
			http.Error(w, err.Error(), http.StatusConflict)
		}
		return
	}
	defer stop()
	// Share the bounded download/upload implementation and acknowledgement
	// validation with per-node speed tests; do not maintain a second HTTP path.
	var value routedSpeedResult
	if graph := measured.graph; st.Mode == "multihop" && graph.ControlID != "" {
		if q.Bytes != 8<<20 {
			http.Error(w, "ordered external exit throughput requires 8 MiB per direction", http.StatusBadRequest)
			return
		}
		identity, _, captureErr := captureSpeedLabIdentityContext(measured, a)
		if captureErr != nil || identity.Ordered == nil || !sameActiveMultihopGraph(identity.Graph, graph) ||
			!desktopOrderedPublicFinalSource(identity.Ordered.launch) {
			http.Error(w, "ordered external exit lost its original native source", http.StatusConflict)
			return
		}
		var rows []speedLabHopMeasurement
		rows, err = measureSpeedLabOrderedHops(measured, a, identity)
		if err == nil && len(rows) == graph.ChainNodes && rows[len(rows)-1].RouterID == graph.ExitID && rows[len(rows)-1].Speed != nil {
			value = *rows[len(rows)-1].Speed
		} else if err == nil {
			err = errors.New("ordered throughput lost its independently measured external exit")
		}
	} else if st.Mode == "multihop" {
		value, err = measureRoutedProfileSpeedViaProxyContext(measured, p, q.Bytes, multihopProofProxy)
	} else {
		value, err = measureRoutedProfileSpeedContext(measured, p, q.Bytes)
	}
	if asyncMeasurementRequestError(w, r.Context(), measured, "connection speed test") {
		return
	}
	if freshnessErr := validate(); freshnessErr != nil {
		http.Error(w, freshnessErr.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	// Preserve the flat response consumed by all three native desktop shells.
	result := connectionSpeedResult{
		Connected: true, Mode: st.Mode, LogicalMode: st.LogicalMode, RouterID: value.RouterID, Name: value.Name, Bytes: value.Bytes,
		DownloadMbps: value.DownloadMbps, UploadMbps: value.UploadMbps,
		DownloadMs: value.DownloadMs, UploadMs: value.UploadMs,
		ServerReceiveMs: value.ServerReceiveMs, MeasuredAt: value.MeasuredAt, Proof: value.Proof,
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (a *app) multihopLiveLatency(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var q liveLatencyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&q); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	q.Samples = clampLiveSamples(q.Samples, 3)
	a.mu.Lock()
	entry, entryOK := a.profileByIDLocked(strings.TrimSpace(q.EntryID))
	exit, exitOK := a.profileByIDLocked(strings.TrimSpace(q.ExitID))
	st := a.state
	a.mu.Unlock()
	if !entryOK || !exitOK {
		http.Error(w, "unknown multihop entry or exit node", http.StatusNotFound)
		return
	}
	if entry.ID == exit.ID {
		http.Error(w, "multihop entry and exit must be different", http.StatusBadRequest)
		return
	}
	if asyncMeasurementRequestError(w, r.Context(), r.Context(), "multihop node latency request") {
		return
	}
	if st.Mode == "multihop" {
		a.connectedMultihopLiveLatency(w, r, entry, exit, st, q.Samples)
		return
	}
	entryValue, entryErr := quickProfileLatencyContext(r.Context(), entry, q.Samples)
	if r.Context().Err() != nil {
		http.Error(w, "multihop node latency request was cancelled", http.StatusRequestTimeout)
		return
	}
	exitValue, exitErr := quickProfileLatencyContext(r.Context(), exit, q.Samples)
	if r.Context().Err() != nil {
		http.Error(w, "multihop node latency request was cancelled", http.StatusRequestTimeout)
		return
	}
	payload := map[string]any{"entry_id": entry.ID, "exit_id": exit.ID, "measured_at": time.Now().UTC(), "note": "entry_ms and exit_ms are live client-to-node RTTs. current_path is included only when an actual multihop tunnel is connected; AI-Board-VPN does not fake an entry-to-exit hop measurement from arithmetic."}
	if entryErr == nil {
		payload["entry"] = entryValue
	} else {
		payload["entry_error"] = entryErr.Error()
	}
	if exitErr == nil {
		payload["exit"] = exitValue
	} else {
		payload["exit_error"] = exitErr.Error()
	}
	if entryErr != nil && exitErr != nil {
		http.Error(w, "both multihop node latency probes failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	_ = json.NewEncoder(w).Encode(payload)
}

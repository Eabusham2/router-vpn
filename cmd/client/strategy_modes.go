package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"router-vpn/internal/common"
)

type strategyAttempt struct {
	Mode    string `json:"mode"`
	Action  string `json:"action,omitempty"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type strategyResult struct {
	OK                      bool              `json:"ok"`
	Strategy                string            `json:"strategy"`
	RuntimeMode             string            `json:"runtime_mode,omitempty"`
	LogicalMode             string            `json:"logical_mode,omitempty"`
	RequestedTransports     []string          `json:"requested_transports,omitempty"`
	Requested               []string          `json:"requested_layers,omitempty"`
	Attempts                []strategyAttempt `json:"attempts"`
	RestoredMode            string            `json:"restored_mode,omitempty"`
	Optimizing              bool              `json:"optimizing,omitempty"`
	OptimizationUnavailable bool              `json:"optimization_unavailable,omitempty"`
}

type startupSelection struct {
	RouterID     string                     `json:"router_id"`
	RuntimeMode  string                     `json:"runtime_mode"`
	LogicalMode  string                     `json:"logical_mode,omitempty"`
	Base         string                     `json:"base,omitempty"`
	ProfileToken string                     `json:"profile_token"`
	UpdatedAt    time.Time                  `json:"updated_at"`
	External     *startupExternalSelection  `json:"external,omitempty"`
	NodeChain    *startupNodeChainSelection `json:"node_chain,omitempty"`
	PathKind     string                     `json:"path_kind,omitempty"`
}

var strategyLocks sync.Map
var startupPolicyCancels sync.Map // map[*app]context.CancelFunc

func strategyLockFor(a *app) *sync.Mutex {
	lock, _ := strategyLocks.LoadOrStore(a, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

func scheduleStartupPolicy(a *app) {
	ctx, cancel := context.WithCancel(context.Background())
	if previous, loaded := startupPolicyCancels.Swap(a, context.CancelFunc(cancel)); loaded {
		previous.(context.CancelFunc)()
	}
	capture, err := a.captureStartupPolicy()
	if err != nil || capture == nil {
		cancel()
		if err != nil {
			log.Printf("AI-Board-VPN startup capture failed closed: %v", err)
		}
		return
	}
	go func() {
		// A CancelFunc is intentionally retained in the per-app map until an
		// explicit disconnect or replacement. Function values are not comparable,
		// so CompareAndDelete would panic while unwinding this goroutine.
		timer := time.NewTimer(1200 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		a.applyCapturedStartupPolicy(ctx, capture, externalConnectRuntime{})
	}()
}

func cancelPendingStartupPolicy(a *app) {
	if value, loaded := startupPolicyCancels.LoadAndDelete(a); loaded {
		value.(context.CancelFunc)()
	}
}

func registerStrategyRoutes(h *http.ServeMux, a *app) {
	h.HandleFunc("/api/strategy/auto", a.strategyAuto)
	h.HandleFunc("/api/strategy/smart-auto", a.strategySmartAuto)
	h.HandleFunc("/api/strategy/custom", a.strategyCustom)
}

func (t *sessionTracker) strategyEvent(kind, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil || t.session.EndedAt != nil {
		return
	}
	t.eventLocked(kind, t.session.Phase, message, t.session.Connected, t.session.ActualMode, t.session.ActualBase)
}

func (a *app) strategyAuto(w http.ResponseWriter, r *http.Request) {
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
	result, err := a.runAutoStrategy("auto")
	writeStrategyResult(w, result, err)
}

func (a *app) strategySmartAuto(w http.ResponseWriter, r *http.Request) {
	_, finish, guardErr := a.beginConnectionOperation()
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	if r.Method != http.MethodPost {
		finish()
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	// The worker takes the existing transaction lifetime. Returning the first
	// proven connection must not defer-cancel its subsequent optimization.
	result, err := a.runSmartStrategyBackground(finish)
	writeStrategyResult(w, result, err)
}

func (a *app) strategyCustom(w http.ResponseWriter, r *http.Request) {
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
	var request struct {
		Layers                 []string        `json:"layers"`
		Transports             json.RawMessage `json:"transports"`
		ExpectedSelectedNodeID json.RawMessage `json:"expected_selected_node_id"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		http.Error(w, "CUSTOM requires one request object", http.StatusBadRequest)
		return
	}
	var transports []string
	if request.Transports != nil {
		if bytes.Equal(bytes.TrimSpace(request.Transports), []byte("null")) || json.Unmarshal(request.Transports, &transports) != nil {
			http.Error(w, "ordered CUSTOM transports require an explicit array", http.StatusBadRequest)
			return
		}
	}
	// The connection transaction also excludes profile selection and edits.
	// Validate the displayed node before the solver can use any saved layers.
	if request.ExpectedSelectedNodeID != nil {
		var id string
		if err := json.Unmarshal(request.ExpectedSelectedNodeID, &id); err != nil || !validProfileID(id) {
			http.Error(w, "invalid selected AI-Board-VPN node", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		matches := a.profiles.SelectedID == id
		a.mu.Unlock()
		if !matches {
			http.Error(w, "selected AI-Board-VPN node changed; refresh before connecting the CUSTOM preset", http.StatusConflict)
			return
		}
	}
	if len(request.Layers) != 0 && len(transports) != 0 {
		http.Error(w, "CUSTOM layers and ordered transports are mutually exclusive", http.StatusBadRequest)
		return
	}
	if err := common.ValidateCustomTransports(transports); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var result strategyResult
	var err error
	if request.Transports != nil {
		result, err = a.runOrderedCustomStrategy(transports)
	} else {
		result, err = a.runCustomStrategy(request.Layers)
	}
	writeStrategyResult(w, result, err)
}

func writeStrategyResult(w http.ResponseWriter, result strategyResult, err error) {
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "no-store")
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, errConnectionOperationCancelled) {
			status = http.StatusConflict
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error(), "strategy": result.Strategy, "requested_layers": result.Requested, "requested_transports": result.RequestedTransports, "attempts": result.Attempts, "restored_mode": result.RestoredMode})
		return
	}
	_ = json.NewEncoder(w).Encode(result)
}

func (a *app) strategyProfile() (common.RouterProfile, error) {
	p, err := a.activeProfile()
	if err != nil {
		return common.RouterProfile{}, err
	}
	if strings.EqualFold(strings.TrimSpace(p.NodeKind), "external") || p.External != nil {
		return common.RouterProfile{}, errors.New("AUTO/SMART/CUSTOM AI-Board-VPN mode strategies require a AI-Board-VPN node; use the external direct/hop controls for external nodes")
	}
	return p, nil
}

func (a *app) declareStrategy(strategy string, p common.RouterProfile) {
	sessionTrackerFor(a).declareRequest(strategy, p.BaseTunnel)
	sessionTrackerFor(a).strategyEvent("strategy-start", strings.ToUpper(strategy)+" requested")
}

func (a *app) setStrategyWinner(strategy string, mode common.Mode) error {
	return a.setStrategyWinnerFor(strategy, mode, a.connectionOperationContextOrBackground())
}

func (a *app) setStrategyWinnerFor(strategy string, mode common.Mode, operation context.Context, legacy ...*desktopSmartLegacyCapture) error {
	if len(legacy) > 1 {
		return errors.New("SMART winner has more than one original legacy witness")
	}
	if err := a.checkCapturedConnectionOperation(operation); err != nil {
		if len(legacy) == 1 && legacy[0] != nil {
			return err
		}
		if a.sameConnectionOperation(operation) {
			raw, exists := desktopNodeOwners.Load(a)
			launch, _ := raw.(*desktopNodeLaunch)
			if !exists || launch == nil || launch.ownedNode == nil {
				_ = a.stopMode()
			}
		}
		return a.finalizeCancelledFallbackFor(strings.ToUpper(strategy), operation)
	}
	if raw, exists := desktopNodeOwners.Load(a); exists && !(len(legacy) == 1 && legacy[0] != nil) {
		if launch, ok := raw.(*desktopNodeLaunch); ok && launch != nil && launch.ownedNode != nil {
			if desktopOwnedNodeOperation(launch) != operation || launch.mode != mode.ID {
				return errors.Join(errConnectionOperationCancelled, errDesktopNodeOperationReplaced)
			}
			if _, err := a.readDesktopOwnedNodeReady(launch, false); err != nil {
				_, stopErr := a.stopDesktopNodeForOperation(operation)
				return errors.Join(err, stopErr)
			}
		}
	}
	a.mu.Lock()
	if a.connectionContext != operation && !(a.connectionContext == nil && operation == context.Background()) {
		a.mu.Unlock()
		return errConnectionOperationCancelled
	}
	if len(legacy) == 1 && legacy[0] != nil {
		if err := legacy[0].currentLocked("connected"); err != nil {
			a.mu.Unlock()
			return err
		}
	}
	a.state.Mode = mode.ID
	a.state.LogicalMode = strategy
	a.state.RuntimeMode = mode.ID
	a.state.Phase = "connected"
	a.state.LastError = ""
	a.mu.Unlock()
	sessionTrackerFor(a).strategyEvent("strategy-winner", fmt.Sprintf("%s selected proven runtime %s", strings.ToUpper(strategy), mode.ID))
	return nil
}

func (a *app) failStrategy(strategy string, failures []string) error {
	if err := a.checkConnectionOperation(); errors.Is(err, errConnectionOperationCancelled) {
		return a.finalizeCancelledFallback(strings.ToUpper(strategy))
	}
	if err := a.releaseFallbackKillSwitch(a.connectionOperationContextOrBackground()); err != nil {
		failures = append(failures, "kill-switch transition release: "+err.Error())
	}
	message := strings.Join(failures, " • ")
	if message == "" {
		message = strategy + " found no working candidate"
	}
	a.mu.Lock()
	a.state.Connected = false
	a.state.Phase = "failed"
	a.state.LastError = message
	a.mu.Unlock()
	sessionTrackerFor(a).strategyEvent("strategy-failed", message)
	sessionTrackerFor(a).markRequestFailure(message)
	return errors.New(message)
}

func (a *app) firstWorkingAuto(strategy string, p common.RouterProfile, result *strategyResult) (common.Mode, error) {
	var failures []string
	for _, mode := range a.modes {
		if err := a.checkConnectionOperation(); errors.Is(err, errConnectionOperationCancelled) {
			return common.Mode{}, a.finalizeCancelledFallback(strings.ToUpper(strategy))
		}
		if !mode.AutoEligible {
			continue
		}
		if allowed, reason := a.modeMeetsAutoRequirements(mode, p); !allowed {
			result.Attempts = append(result.Attempts, strategyAttempt{Mode: mode.ID, Action: "filtered", Success: false, Error: reason})
			sessionTrackerFor(a).strategyEvent("strategy-filtered", reason)
			continue
		}
		sessionTrackerFor(a).strategyEvent("strategy-attempt", fmt.Sprintf("%s trying %s", strings.ToUpper(strategy), mode.ID))
		a.mu.Lock()
		a.state.Phase = strategy + ":trying:" + mode.ID
		a.mu.Unlock()
		err := a.startModeAttempt(mode.ID, true)
		attempt := strategyAttempt{Mode: mode.ID, Action: "candidate", Success: err == nil}
		if err != nil {
			attempt.Error = err.Error()
			result.Attempts = append(result.Attempts, attempt)
			if errors.Is(err, errConnectionOperationCancelled) {
				return common.Mode{}, a.finalizeCancelledFallback(strings.ToUpper(strategy))
			}
			failures = append(failures, mode.ID+": "+err.Error())
			continue
		}
		result.Attempts = append(result.Attempts, attempt)
		return mode, nil
	}
	if len(result.Attempts) > 0 && len(failures) == 0 {
		failures = append(failures, strategy+" found no candidate that satisfied the selected AUTO requirements")
	}
	return common.Mode{}, a.failStrategy(strategy, failures)
}

func (a *app) runAutoStrategy(strategy string) (strategyResult, error) {
	result := strategyResult{Strategy: strategy, LogicalMode: strategy, Attempts: []strategyAttempt{}}
	lock := strategyLockFor(a)
	lock.Lock()
	defer lock.Unlock()
	p, err := a.strategyProfile()
	if err != nil {
		return result, err
	}
	a.declareStrategy(strategy, p)
	winner, err := a.firstWorkingAuto(strategy, p, &result)
	if err != nil {
		return result, err
	}
	if err = a.setStrategyWinner(strategy, winner); err != nil {
		return result, err
	}
	result.OK = true
	result.RuntimeMode = winner.ID
	return result, nil
}

func (a *app) runSmartStrategy() (strategyResult, error) {
	return a.runSmartStrategyWith(smartStrategyRuntime{performance: true})
}

func (a *app) runSmartStrategyWith(runtime smartStrategyRuntime) (strategyResult, error) {
	const strategy = "smart-auto"
	result := strategyResult{Strategy: strategy, LogicalMode: strategy, Attempts: []strategyAttempt{}}
	lock := strategyLockFor(a)
	lock.Lock()
	defer lock.Unlock()
	operation := a.connectionOperationContextOrBackground()
	p, err := a.strategyProfile()
	if err != nil {
		return result, err
	}
	a.declareStrategy(strategy, p)
	best, err := runtime.firstWorking(a, p, &result)
	if err != nil {
		return result, err
	}
	var performance *desktopSmartPerformance
	if runtime.performance {
		performance = newDesktopSmartPerformance(a, p)
		if performance == nil || !performance.observe(best) {
			// Missing native measurement authority cannot authorize an unmeasured
			// reduction after the first working connection was already reported.
			if err := a.setStrategyWinnerFor(strategy, best, operation); err != nil {
				return result, err
			}
			result.OK, result.RuntimeMode, result.OptimizationUnavailable = true, best.ID, true
			sessionTrackerFor(a).strategyEvent("smart-performance-unavailable", "SMART retained proven runtime "+best.ID+"; measured comparison is unavailable on the captured path")
			return result, nil
		}
	}
	visited := map[string]bool{best.ID: true}
	var retainedLegacy *desktopSmartLegacyCapture
	for {
		changed := false
		candidateIDs := best.SmartSimplify
		if performance != nil {
			candidateIDs = performance.candidates(best, visited)
		}
		for _, candidateID := range candidateIDs {
			if err := a.checkCapturedConnectionOperation(operation); errors.Is(err, errConnectionOperationCancelled) {
				if retainedLegacy != nil {
					return result, err
				}
				return result, a.finalizeCancelledFallbackFor("SMART AUTO", operation)
			}
			candidateID = strings.TrimSpace(candidateID)
			if candidateID == "" || visited[candidateID] {
				continue
			}
			visited[candidateID] = true
			candidate, modeErr := a.mode(candidateID)
			if modeErr != nil {
				result.Attempts = append(result.Attempts, strategyAttempt{Mode: candidateID, Action: "simplify", Success: false, Error: "unknown simplification runtime"})
				continue
			}
			if allowed, reason := a.modeMeetsAutoRequirements(candidate, p); !allowed {
				result.Attempts = append(result.Attempts, strategyAttempt{Mode: candidateID, Action: "simplify-filtered", Success: false, Error: reason})
				sessionTrackerFor(a).strategyEvent("strategy-filtered", reason)
				continue
			}
			if ok, reason := runtime.checkMode(a, candidate); !ok {
				result.Attempts = append(result.Attempts, strategyAttempt{Mode: candidateID, Action: "simplify", Success: false, Error: reason})
				continue
			}
			if err := a.checkCapturedConnectionOperation(operation); errors.Is(err, errConnectionOperationCancelled) {
				if retainedLegacy != nil {
					return result, err
				}
				return result, a.finalizeCancelledFallbackFor("SMART AUTO", operation)
			}
			lastGood := best
			var saved *desktopSmartNodeCapture
			var captureErr error
			legacy := retainedLegacy
			if legacy == nil {
				saved, captureErr = a.captureSmartDesktopNode(operation, p)
			}
			if captureErr == nil && saved == nil && legacy == nil {
				legacy, captureErr = a.captureSmartLegacyPredecessor(operation, p, lastGood.ID)
				if captureErr != nil {
					return result, captureErr
				}
			}
			if captureErr != nil {
				result.Attempts = append(result.Attempts, strategyAttempt{Mode: candidate.ID, Action: "simplify", Success: false, Error: "could not capture the proved predecessor: " + captureErr.Error()})
				continue
			}
			// An unused capture is erased now; a restored active launch takes
			// ownership of these buffers until its checked native retirement.
			if saved != nil {
				defer clearSpeedLabRestorePlan(saved.plan)
			}
			sessionTrackerFor(a).strategyEvent("strategy-simplify", fmt.Sprintf("SMART trying %s -> %s", lastGood.ID, candidate.ID))
			trialPhase := "smart:simplify:" + candidate.ID
			a.mu.Lock()
			if legacy != nil {
				if err := legacy.currentLocked("connected"); err != nil {
					a.mu.Unlock()
					return result, err
				}
			}
			a.state.Phase = trialPhase
			a.mu.Unlock()
			transition := &modeAttemptTransition{legacy: legacy}
			tryErr := runtime.startMode(a, candidate.ID, true, transition)
			if transition.wrapperPlan != nil {
				defer clearSpeedLabRestorePlan(*transition.wrapperPlan)
			}
			performanceRejected := false
			if tryErr == nil && performance != nil {
				// Explore every original simplification edge even when this
				// intermediate branch is slower than the retained winner.
				performance.pending = append(performance.pending, candidate.SmartSimplify...)
				if !performance.observe(candidate) || performance.preferred() != candidate.ID {
					tryErr, performanceRejected = errSmartPerformanceRetain, true
				}
			}
			attempt := strategyAttempt{Mode: candidate.ID, Action: "simplify", Success: tryErr == nil}
			if performanceRejected {
				attempt.Action = "performance-retain"
			}
			if tryErr == nil {
				retainedLegacy = nil
				if saved != nil {
					clearSpeedLabRestorePlan(saved.plan)
				}
				result.Attempts = append(result.Attempts, attempt)
				sessionTrackerFor(a).strategyEvent("strategy-simplified", fmt.Sprintf("SMART validated %s -> %s", lastGood.ID, candidate.ID))
				best = candidate
				changed = true
				break
			}
			if performance != nil && !performanceRejected {
				delete(performance.measured, candidate.ID)
				delete(performance.history, candidate.ID)
			}
			attempt.Error = tryErr.Error()
			result.Attempts = append(result.Attempts, attempt)
			if errors.Is(tryErr, errConnectionOperationCancelled) {
				if legacy != nil && !transition.StopBegun {
					return result, tryErr
				}
				return result, a.finalizeCancelledFallbackFor("SMART AUTO", operation)
			}
			if err := a.checkCapturedConnectionOperation(operation); err != nil {
				if legacy != nil && !transition.StopBegun {
					return result, errors.Join(tryErr, err)
				}
				return result, a.finalizeCancelledFallbackFor("SMART AUTO", operation)
			}
			if !transition.StopBegun && (saved != nil || legacy != nil) {
				var retainErr error
				if saved != nil {
					retainErr = a.retainSmartDesktopNode(saved)
				} else {
					retainErr = legacy.retain(a, trialPhase)
					if retainErr != nil {
						// Losing this witness cannot authorize Stop, restart or
						// final winner publication over a replacement runtime.
						return result, errors.Join(tryErr, retainErr)
					}
					retainedLegacy = legacy
				}
				if retainErr == nil {
					if saved != nil {
						clearSpeedLabRestorePlan(saved.plan)
					}
					result.Attempts = append(result.Attempts, strategyAttempt{Mode: lastGood.ID, Action: "retain", Success: true})
					sessionTrackerFor(a).strategyEvent("strategy-retained", fmt.Sprintf("SMART retained proved %s after %s failed before transition", lastGood.ID, candidate.ID))
					continue
				}
			}
			sessionTrackerFor(a).strategyEvent("strategy-restore", fmt.Sprintf("SMART simplification %s failed; restoring %s", candidate.ID, lastGood.ID))
			var restoreErr error
			retainedLegacy = nil
			if transition.restoreWrapper != nil {
				restoreErr = transition.restoreWrapper()
				if restoreErr == nil {
					retainedLegacy, restoreErr = a.captureSmartLegacyPredecessor(operation, p, lastGood.ID)
					if restoreErr == nil && (retainedLegacy == nil || retainedLegacy.wrapper != transition.wrapperPlan.native) {
						restoreErr = errors.New("SMART lost its freshly restored wrapper")
					}
				}
			} else if saved != nil {
				restoreErr = a.restoreSmartDesktopNode(saved, runtime)
			} else {
				restoreErr = runtime.startMode(a, lastGood.ID, true, nil)
			}
			if restoreErr != nil {
				result.Attempts = append(result.Attempts, strategyAttempt{Mode: lastGood.ID, Action: "restore", Success: false, Error: restoreErr.Error()})
				if transition.restoreWrapper != nil {
					return result, errors.Join(tryErr, restoreErr)
				}
				if errors.Is(restoreErr, errConnectionOperationCancelled) {
					return result, a.finalizeCancelledFallbackFor("SMART AUTO", operation)
				}
				if !a.sameConnectionOperation(operation) {
					return result, errConnectionOperationCancelled
				}
				message := fmt.Sprintf("SMART could not restore last-known-good runtime %s after %s failed: %v", lastGood.ID, candidate.ID, restoreErr)
				return result, a.failStrategy(strategy, []string{message})
			}
			result.Attempts = append(result.Attempts, strategyAttempt{Mode: lastGood.ID, Action: "restore", Success: true})
			result.RestoredMode = lastGood.ID
			best = lastGood
		}
		if !changed && (performance == nil || !performance.hasMore(best, visited)) {
			break
		}
	}
	if err = a.setStrategyWinnerFor(strategy, best, operation, retainedLegacy); err != nil {
		return result, err
	}
	result.OK = true
	result.RuntimeMode = best.ID
	return result, nil
}

type rankedCustomMode struct {
	Mode        common.Mode
	ExtraLayers int
	BasePenalty int
}

func normalizeRequestedLayers(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		value := strings.ToLower(strings.TrimSpace(raw))
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func hasEveryLayer(mode common.Mode, requested []string) bool {
	if len(mode.Layers) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, layer := range mode.Layers {
		set[strings.ToLower(strings.TrimSpace(layer))] = true
	}
	for _, layer := range requested {
		if !set[layer] {
			return false
		}
	}
	return true
}

func customBasePenalty(mode common.Mode, preferred string) int {
	hasWG, hasAWG := false, false
	for _, layer := range mode.Layers {
		switch strings.ToLower(strings.TrimSpace(layer)) {
		case "wireguard":
			hasWG = true
		case "amneziawg2", "amneziawg":
			hasAWG = true
		}
	}
	wantAWG := strings.HasPrefix(strings.ToLower(strings.TrimSpace(preferred)), "awg") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(preferred)), "amnezia")
	if wantAWG {
		if hasAWG {
			return 0
		}
		if hasWG {
			return 1
		}
		return 0
	}
	if hasWG {
		return 0
	}
	if hasAWG {
		return 1
	}
	return 0
}

func (a *app) rankCustomModes(requested []string, preferred string) ([]rankedCustomMode, error) {
	profile, err := a.strategyProfile()
	if err != nil {
		return nil, err
	}
	candidates := []rankedCustomMode{}
	for _, mode := range a.modes {
		mode = a.selectedHysteriaMask(mode, profile)
		if err := a.checkConnectionOperation(); errors.Is(err, errConnectionOperationCancelled) {
			return nil, errConnectionOperationCancelled
		}
		if mode.ID == "smart-auto" || mode.ID == "custom" || mode.ID == "all" {
			continue
		}
		if !hasEveryLayer(mode, requested) {
			continue
		}
		if ok, _ := a.checkMode(mode); !ok {
			continue
		}
		if err := a.checkConnectionOperation(); errors.Is(err, errConnectionOperationCancelled) {
			return nil, errConnectionOperationCancelled
		}
		candidates = append(candidates, rankedCustomMode{Mode: mode, ExtraLayers: len(mode.Layers) - len(requested), BasePenalty: customBasePenalty(mode, preferred)})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.ExtraLayers != b.ExtraLayers {
			return a.ExtraLayers < b.ExtraLayers
		}
		if a.BasePenalty != b.BasePenalty {
			return a.BasePenalty < b.BasePenalty
		}
		if a.Mode.TrafficMinPct != b.Mode.TrafficMinPct {
			return a.Mode.TrafficMinPct < b.Mode.TrafficMinPct
		}
		if a.Mode.PingMinMs != b.Mode.PingMinMs {
			return a.Mode.PingMinMs < b.Mode.PingMinMs
		}
		return a.Mode.ID < b.Mode.ID
	})
	return candidates, nil
}

func (a *app) runCustomStrategy(requested []string) (strategyResult, error) {
	if len(requested) == 0 {
		profile, err := a.strategyProfile()
		if err != nil {
			return strategyResult{Strategy: "custom", LogicalMode: "custom"}, err
		}
		if len(profile.CustomTransports) != 0 {
			return a.runOrderedCustomStrategy(profile.CustomTransports)
		}
	}
	const strategy = "custom"
	result := strategyResult{Strategy: strategy, LogicalMode: strategy, Attempts: []strategyAttempt{}}
	lock := strategyLockFor(a)
	lock.Lock()
	defer lock.Unlock()
	p, err := a.strategyProfile()
	if err != nil {
		return result, err
	}
	requested = normalizeRequestedLayers(requested)
	if len(requested) == 0 {
		requested = normalizeRequestedLayers(p.CustomLayers)
	}
	result.Requested = requested
	if len(requested) == 0 {
		return result, errors.New("CUSTOM requires at least one requested layer")
	}
	a.declareStrategy(strategy, p)
	candidates, rankErr := a.rankCustomModes(requested, p.BaseTunnel)
	if errors.Is(rankErr, errConnectionOperationCancelled) {
		return result, a.finalizeCancelledFallback("CUSTOM")
	}
	if rankErr != nil {
		return result, rankErr
	}
	if len(candidates) == 0 {
		message := "CUSTOM found no validated compatible stack containing every requested layer: " + strings.Join(requested, ", ")
		return result, a.failStrategy(strategy, []string{message})
	}
	failures := []string{}
	for _, ranked := range candidates {
		if err := a.checkConnectionOperation(); errors.Is(err, errConnectionOperationCancelled) {
			return result, a.finalizeCancelledFallback("CUSTOM")
		}
		mode := ranked.Mode
		sessionTrackerFor(a).strategyEvent("strategy-attempt", fmt.Sprintf("CUSTOM trying %s for layers %s", mode.ID, strings.Join(requested, ", ")))
		a.mu.Lock()
		a.state.Phase = "custom:trying:" + mode.ID
		a.mu.Unlock()
		tryErr := a.startModeAttempt(mode.ID, true)
		attempt := strategyAttempt{Mode: mode.ID, Action: "compatible-stack", Success: tryErr == nil}
		if tryErr != nil {
			attempt.Error = tryErr.Error()
			result.Attempts = append(result.Attempts, attempt)
			if errors.Is(tryErr, errConnectionOperationCancelled) {
				return result, a.finalizeCancelledFallback("CUSTOM")
			}
			failures = append(failures, mode.ID+": "+tryErr.Error())
			continue
		}
		result.Attempts = append(result.Attempts, attempt)
		if err = a.setStrategyWinner(strategy, mode); err != nil {
			return result, err
		}
		result.OK = true
		result.RuntimeMode = mode.ID
		return result, nil
	}
	return result, a.failStrategy(strategy, append([]string{"CUSTOM matching stacks existed but none passed selected-node path proof"}, failures...))
}

// An ordered request has one concrete native graph. It never searches a raw
// catalog for a superset or silently retries a different order.
func (a *app) runOrderedCustomStrategy(transports []string) (strategyResult, error) {
	result := strategyResult{Strategy: "custom", LogicalMode: "custom", RequestedTransports: cloneStrings(transports), Attempts: []strategyAttempt{}}
	if err := common.ValidateCustomTransports(transports); err != nil {
		return result, err
	}
	if len(transports) == 0 {
		return result, errors.New("ordered CUSTOM requires one to eight complete native transports")
	}
	lock := strategyLockFor(a)
	lock.Lock()
	defer lock.Unlock()
	profile, err := a.strategyProfile()
	if err != nil {
		return result, err
	}
	if profile.MultihopEnabled {
		return result, errors.New("ordered CUSTOM requires the selected single AI-Board-VPN node; turn Multihop off")
	}
	if err := a.checkConnectionOperation(); err != nil {
		return result, err
	}
	a.mu.Lock()
	current, found := a.profileByIDLocked(profile.ID)
	if !found || a.profiles.SelectedID != profile.ID {
		a.mu.Unlock()
		return result, errors.New("selected CUSTOM node changed")
	}
	changed := !slices.Equal(current.CustomTransports, transports) || len(current.CustomLayers) != 0
	if changed && (a.state.Connected || a.cmd != nil) {
		a.mu.Unlock()
		return result, errors.New("save a changed ordered CUSTOM stack while disconnected before connecting it")
	}
	if changed {
		previous := cloneRouterProfileStore(a.profiles)
		for i := range a.profiles.Profiles {
			if a.profiles.Profiles[i].ID == profile.ID {
				a.profiles.Profiles[i].CustomTransports = cloneStrings(transports)
				a.profiles.Profiles[i].CustomLayers = nil
				profile = a.profiles.Profiles[i]
			}
		}
		if err := a.persistProfilesLocked(); err != nil {
			a.rollbackProfilesLocked(previous)
			a.mu.Unlock()
			return result, err
		}
	} else {
		profile = current
	}
	a.mu.Unlock()
	a.declareStrategy("custom", profile)
	mode, err := a.mode("custom")
	if err != nil {
		return result, err
	}
	sessionTrackerFor(a).strategyEvent("strategy-attempt", "CUSTOM ordered native transports: "+strings.Join(transports, " -> "))
	err = a.startModeAttempt("custom", true)
	attempt := strategyAttempt{Mode: "custom", Action: "ordered-native", Success: err == nil}
	if err != nil {
		attempt.Error = err.Error()
	}
	result.Attempts = append(result.Attempts, attempt)
	if err != nil {
		if errors.Is(err, errConnectionOperationCancelled) {
			return result, a.finalizeCancelledFallback("CUSTOM")
		}
		return result, a.failStrategy("custom", []string{err.Error()})
	}
	if err := a.setStrategyWinner("custom", mode); err != nil {
		return result, err
	}
	result.OK, result.RuntimeMode = true, "custom"
	return result, nil
}

func (a *app) startupStatePath() string {
	path := strings.TrimSpace(a.cfg.StateFile)
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

func startupProfileToken(p common.RouterProfile) string {
	sum := sha256.Sum256([]byte(asyncMeasurementProfileToken(p)))
	return fmt.Sprintf("%x", sum)
}

func validStartupProfileToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func (a *app) saveStartupSelection(selection startupSelection) error {
	return a.saveStartupSelectionCurrent(selection, nil)
}

func (a *app) saveStartupSelectionCurrent(selection startupSelection, current func() error) error {
	path := a.startupStatePath()
	if path == "" {
		return nil
	}
	if !validStartupProfileToken(selection.ProfileToken) {
		return errors.New("last-good startup state requires one exact profile/path-policy token")
	}
	if err := validateStartupNodeChainSelection(selection); err != nil {
		return err
	}
	body, err := json.MarshalIndent(selection, "", "  ")
	if err != nil {
		return err
	}
	if selection.NodeChain != nil && len(body)+1 > 64<<10 {
		return errors.New("ordered Last exceeds its private startup receipt byte limit")
	}
	_, err = atomicWritePrivateChecked(path, append(body, '\n'), current)
	return err
}

func (a *app) loadStartupSelection() (startupSelection, error) {
	path := a.startupStatePath()
	if path == "" {
		return startupSelection{}, errors.New("startup state path is not configured")
	}
	body, err := readPrivateRegular(path, 64<<10)
	if err != nil {
		return startupSelection{}, err
	}
	var selection startupSelection
	if err = json.Unmarshal(body, &selection); err != nil {
		return startupSelection{}, err
	}
	if !validProfileID(strings.TrimSpace(selection.RouterID)) {
		return startupSelection{}, errors.New("startup state contains an invalid router id")
	}
	if strings.TrimSpace(selection.RuntimeMode) == "" {
		return startupSelection{}, errors.New("startup state contains no runtime mode")
	}
	if !validStartupProfileToken(selection.ProfileToken) {
		return startupSelection{}, errors.New("startup state predates exact profile/path-policy proof; AUTO must re-prove the current node")
	}
	return selection, nil
}

func (a *app) recordLastSuccessfulRuntime(ctx context.Context) {
	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()
	lastKey := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		a.mu.Lock()
		st := a.state
		profile, profileOK := a.profileByIDLocked(st.RouterID)
		profileToken := ""
		if profileOK {
			profileToken = startupProfileToken(profile)
		}
		ordinaryAllowed := ordinaryStartupRecordAllowed(a, profile, st)
		a.mu.Unlock()
		if !st.Connected || st.Phase != "connected" || strings.TrimSpace(st.RuntimeMode) == "" || strings.TrimSpace(st.RouterID) == "" || !profileOK {
			continue
		}
		if !ordinaryAllowed {
			continue
		}
		if _, err := a.mode(st.RuntimeMode); err != nil {
			continue
		}
		session := sessionTrackerFor(a).snapshot(0)
		if session.ID == "" || !session.Connected || session.Phase != "connected" || session.PathProof != "passed" ||
			session.RouterID != st.RouterID || session.ActualMode != st.RuntimeMode || session.ActualBase != st.Base {
			continue
		}
		key := st.RouterID + "\x00" + st.RuntimeMode + "\x00" + st.LogicalMode + "\x00" + st.Base + "\x00" + profileToken
		if key == lastKey {
			continue
		}

		// Serialize the durable last-good write against connection/disconnect and
		// settings transactions, then re-prove both the exact typed session and the
		// non-secret profile/path-policy identity sampled above.
		a.operationMu.Lock()
		currentSession := sessionTrackerFor(a).snapshot(0)
		a.mu.Lock()
		current := a.state
		currentProfile, currentProfileOK := a.profileByIDLocked(st.RouterID)
		fresh := current.Connected && current.Phase == "connected" &&
			current.RouterID == st.RouterID && current.RuntimeMode == st.RuntimeMode &&
			current.LogicalMode == st.LogicalMode && current.Base == st.Base &&
			currentProfileOK && startupProfileToken(currentProfile) == profileToken &&
			ordinaryStartupRecordAllowed(a, currentProfile, current) &&
			sameAsyncMeasurementSession(session, currentSession)
		a.mu.Unlock()
		if !fresh {
			a.operationMu.Unlock()
			continue
		}
		selection := startupSelection{RouterID: st.RouterID, RuntimeMode: st.RuntimeMode, LogicalMode: st.LogicalMode, Base: st.Base, ProfileToken: profileToken, UpdatedAt: time.Now().UTC()}
		err := a.saveStartupSelection(selection)
		a.operationMu.Unlock()
		if err != nil {
			log.Printf("AI-Board-VPN could not persist last successful runtime: %v", err)
			continue
		}
		lastKey = key
	}
}

func (a *app) applyStartupPolicy() {
	a.applyStartupPolicyWithContext(context.Background())
}

func (a *app) applyStartupPolicyWithContext(scheduleCtx context.Context) {
	capture, err := a.captureStartupPolicy()
	if err != nil {
		log.Printf("AI-Board-VPN startup capture failed closed: %v", err)
		return
	}
	a.applyCapturedStartupPolicy(scheduleCtx, capture, externalConnectRuntime{})
}

func (a *app) applyCapturedStartupPolicy(scheduleCtx context.Context, capture *startupPolicyCapture, native externalConnectRuntime) {
	a.applyCapturedStartupPolicyOwned(scheduleCtx, capture, native, startupNodeChainRuntime())
}

func (a *app) applyCapturedStartupPolicyOwned(scheduleCtx context.Context, capture *startupPolicyCapture, native externalConnectRuntime, ordered nativeMultihopConnectRuntime) {
	if scheduleCtx == nil {
		scheduleCtx = context.Background()
	}
	if scheduleCtx.Err() != nil || capture == nil {
		return
	}
	if err := capture.current(a); err != nil {
		return
	}
	operation, finish, guardErr := a.beginConnectionTransactionContext(scheduleCtx)
	if guardErr != nil {
		log.Printf("AI-Board-VPN startup auto-connect skipped while another transaction is active: %v", guardErr)
		return
	}
	defer finish()
	if scheduleCtx.Err() != nil {
		return
	}
	if err := capture.current(a); err != nil {
		return
	}
	profile := cloneRouterProfile(capture.profile)
	mode := strings.ToLower(strings.TrimSpace(profile.StartupMode))
	if mode == "" || mode == "manual" {
		log.Printf("AI-Board-VPN auto-connect is enabled but startup mode is Manual; leaving the app disconnected")
		return
	}
	if capture.nodeChain != nil {
		if err := a.startNodeChainStartupOwned(operation, capture, ordered); err != nil {
			log.Printf("AI-Board-VPN ordered startup auto-connect failed closed: %v", err)
		}
		return
	}
	if profile.NodeKind == "external" || profile.External != nil {
		if err := a.startExternalStartupOwned(capture, native); err != nil {
			log.Printf("AI-Board-VPN external startup auto-connect failed closed: %v", err)
		}
		return
	}
	var err error
	switch mode {
	case "auto":
		_, err = a.runAutoStrategy("auto")
	case "smart-auto":
		_, err = a.runSmartStrategy()
	case "last":
		selection, loadErr := a.loadStartupSelection()
		if loadErr == nil && selection.RouterID == profile.ID && selection.RuntimeMode != "" && selection.ProfileToken == startupProfileToken(profile) {
			sessionTrackerFor(a).declareRequest("last", selection.Base)
			sessionTrackerFor(a).strategyEvent("startup-last", "restoring last proven runtime "+selection.RuntimeMode)
			startErr := a.startModeAttempt(selection.RuntimeMode, false)
			if startErr == nil {
				if cancelErr := a.checkConnectionOperation(); cancelErr != nil {
					_ = a.stopMode()
					return
				}
				a.mu.Lock()
				a.state.LogicalMode = selection.LogicalMode
				a.state.RuntimeMode = selection.RuntimeMode
				a.state.Base = selection.Base
				a.mu.Unlock()
				return
			}
			if errors.Is(startErr, errConnectionOperationCancelled) {
				return
			}
		}
		if scheduleCtx.Err() != nil || errors.Is(a.checkConnectionOperation(), errConnectionOperationCancelled) {
			return
		}
		log.Printf("AI-Board-VPN last-mode auto-connect had no restorable proven runtime for the current profile/path policy; falling back to AUTO")
		_, err = a.runAutoStrategy("auto")
	default:
		err = fmt.Errorf("unsupported startup mode %q", mode)
	}
	if err != nil {
		log.Printf("AI-Board-VPN startup auto-connect failed closed: %v", err)
	}
}

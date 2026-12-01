package mobilemultihop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"sync"

	"router-vpn/internal/hopmeasure"
)

// NodeChainExecutionLatency borrows the original execution measurement owner.
// It keeps the selected trial and its activity/IO cleanup; it cannot create a
// new route, rerun Compare, or expose the underlying hopmeasure.Service.
type NodeChainExecutionLatency struct {
	self        *NodeChainExecutionLatency
	measurement *NodeChainExecutionMeasurement
	service     *hopmeasure.OrderedLatencyService
	capture     string
	identity    string
	validate    func(context.Context) error
	mu          sync.Mutex
	closed      bool
	closeJoined bool
	invalidated bool
	request     string
	scope       *nodeChainExecutionMeasurementScope
}

type nodeChainExecutionLatencyHop struct {
	NodeID   string `json:"node_id"`
	Position int    `json:"position"`
	Role     string `json:"role"`
	Kind     string `json:"kind"`
}

// This typed extension is issued only by the original schema-six projection.
// Public tags belong to the selected Local/Server proof inventory; its source
// digest retains the complete original Local capture and selected generation.
type nodeChainExecutionLatencyMultipleImported struct {
	Schema               int                               `json:"schema"`
	OriginalSourceSHA256 string                            `json:"original_source_sha256"`
	Public               []nodeChainExecutionLatencyPublic `json:"public"`
}
type nodeChainExecutionLatencyPublic struct {
	Position     int    `json:"position"`
	Tag          string `json:"tag"`
	SourceSHA256 string `json:"source_sha256"`
}

type nodeChainExecutionLatencyCapture struct {
	Schema           int                                        `json:"schema"`
	SourceSHA256     string                                     `json:"source_sha256"`
	ConfigSHA256     string                                     `json:"config_sha256"`
	GenerationSHA256 string                                     `json:"generation_sha256"`
	Execution        string                                     `json:"selected_execution"`
	Nodes            []nodeChainExecutionLatencyHop             `json:"nodes"`
	MultipleImported *nodeChainExecutionLatencyMultipleImported `json:"multiple_imported,omitempty"`
	ExternalFinal    *nodeChainExecutionLatencyExternalFinal    `json:"external_final,omitempty"`
	RegisteredGraph  *nodeChainExecutionLatencyMultipleImported `json:"registered_graph,omitempty"`
}

// NewLatencyBenchmarkContext attaches a facade only after the actual selected
// execution and the host's original measurement association both validate.
// Source/config belong to that projection, never caller-supplied physical or
// preparation digests. The generation includes the selected trial and epoch.
func (s *NodeChainExecutionMeasurement) NewLatencyBenchmarkContext(ctx context.Context, validate func(context.Context) error) (*NodeChainExecutionLatency, error) {
	if s == nil || s.self != s || s.service == nil || s.engine == nil || validate == nil || ctx == nil {
		return nil, nodeChainExecutionError
	}
	capture, identity, err := s.selectedMeasurementCapture(ctx)
	if err != nil {
		return nil, err
	}
	p := s.engine.runtime.projection
	service, err := hopmeasure.NewOrderedLatencyValidatedContext(ctx, s.service, p.SourceSHA256(), p.ConfigSHA256(), func(call context.Context) error {
		if s.self != s || s.engine.current(call) != nil {
			return nodeChainExecutionError
		}
		return validate(call)
	})
	if err != nil {
		return nil, err
	}
	value := &NodeChainExecutionLatency{measurement: s, service: service, capture: capture, identity: identity, validate: validate}
	value.self = value
	return value, nil
}

// selectedMeasurementCapture serializes the original trial, ordered proof inventory
// and epoch identically for every operation retained by this execution.
func (s *NodeChainExecutionMeasurement) selectedMeasurementCapture(ctx context.Context) (string, string, error) {
	if s == nil || s.self != s || s.engine == nil || ctx == nil {
		return "", "", nodeChainExecutionError
	}
	if err := s.engine.current(ctx); err != nil {
		return "", "", err
	}
	p := s.engine.runtime.projection
	proofs, err := p.ProofInventory(s.engine.trial.execution)
	if err != nil {
		return "", "", err
	}
	identity, err := s.engine.IdentityContext(ctx)
	if err != nil {
		return "", "", err
	}
	hops := make([]nodeChainExecutionLatencyHop, len(proofs))
	for position, proof := range proofs {
		role, kind := "intermediate", "private-node"
		if position == 0 {
			role = "entry"
		} else if position == len(proofs)-1 {
			role = "exit"
		}
		if p.policy.importedPublicAt(position) {
			kind = "public-path"
		}
		hops[position] = nodeChainExecutionLatencyHop{proof.ProfileID, position, role, kind}
	}
	var multiple *nodeChainExecutionLatencyMultipleImported
	if p.policy.multiple != nil {
		captured, _, captureErr := p.ImportedPublicMeasurementCaptures(s.engine.trial.execution)
		if captureErr != nil || len(captured) == 0 {
			return "", "", nodeChainExecutionError
		}
		original, originalErr := p.preparation.OriginalMultipleImportedSource()
		if originalErr != nil {
			return "", "", originalErr
		}
		multiple = &nodeChainExecutionLatencyMultipleImported{Schema: 6, OriginalSourceSHA256: original.SourceSHA256()}
		for _, value := range captured {
			if value.Position <= 0 || value.Position >= len(hops)-1 || hops[value.Position].Kind != "public-path" {
				return "", "", nodeChainExecutionError
			}
			multiple.Public = append(multiple.Public, nodeChainExecutionLatencyPublic{value.Position, value.Tag, value.SourceSHA256})
		}
	}
	digest := sha256.Sum256([]byte(identity))
	frame := nodeChainExecutionLatencyCapture{
		Schema: 1, SourceSHA256: p.SourceSHA256(), ConfigSHA256: p.ConfigSHA256(),
		GenerationSHA256: hex.EncodeToString(digest[:]), Execution: s.engine.trial.execution,
		Nodes: hops, MultipleImported: multiple,
	}
	if p.policy.source.Schema == 9 {
		frame.RegisteredGraph = p.registeredLatencyMembers(proofs)
	}
	if p.policy.externalFinal != nil {
		if err := p.bindExternalFinalLatencyCapture(&frame); err != nil {
			return "", "", err
		}
	}
	capture, err := json.Marshal(frame)
	if err != nil {
		return "", "", err
	}
	return string(capture), identity, nil
}

// SelectedCaptureContext reads this measurement's original projection, trial
// and ordered inventory before a caller starts work on the retained service.
func (s *NodeChainExecutionMeasurement) SelectedCaptureContext(ctx context.Context) (string, error) {
	capture, _, err := s.selectedMeasurementCapture(ctx)
	return capture, err
}

// VerifySelectedCaptureContext checks the exact original selection and a fresh
// authenticated execution proof. A temporary throughput service and its
// retained host call this on their own native owners on either side of Close.
func (s *NodeChainExecutionMeasurement) VerifySelectedCaptureContext(ctx context.Context, expected string) error {
	capture, _, err := s.selectedMeasurementCapture(ctx)
	if err != nil || capture == "" || expected != capture {
		return errors.Join(err, nodeChainExecutionError)
	}
	if err := s.engine.VerifyMeasurement(ctx); err != nil {
		return err
	}
	return s.engine.current(ctx)
}

func (s *NodeChainExecutionLatency) original() bool {
	return s != nil && s.self == s && s.measurement != nil && s.measurement.self == s.measurement && s.service != nil
}

func (s *NodeChainExecutionLatency) CaptureJSON() string {
	if !s.original() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return ""
	}
	defer s.mu.Unlock()
	if s.closed || s.measurement.engine.current(ctx) != nil {
		return ""
	}
	return s.capture
}

// ValidateClosedCapture permits the host to validate history after joining this
// borrowed facade, while its original measurement is still retained. It grants
// no new measurement or connection authority and never reconstructs a facade.
// The host must also retain its own operation/profile/MTU publication guards.
func (s *NodeChainExecutionLatency) ValidateClosedCapture(request, capture string) error {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	return s.ValidateClosedCaptureContext(ctx, request, capture)
}

func (s *NodeChainExecutionLatency) ValidateClosedCaptureContext(ctx context.Context, request, capture string) error {
	if !s.original() || ctx == nil || s.measurement.engine == nil || s.validate == nil {
		return nodeChainExecutionError
	}
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if !s.closed || !s.closeJoined || s.invalidated || capture == "" || capture != s.capture ||
		s.identity == "" || request == "" || request != s.request || s.scope == nil || s.scope.id != request ||
		!executionLatencyScopeJoined(s.scope) {
		return errors.New("execution history lost its original joined latency capture")
	}
	if err := s.validate(ctx); err != nil {
		return err
	}
	identity, err := s.measurement.engine.IdentityContext(ctx)
	if err != nil || identity != s.identity {
		return errors.Join(err, nodeChainExecutionError)
	}
	if err := s.measurement.engine.VerifyMeasurement(ctx); err != nil {
		return err
	}
	// The native association may be revoked while the selected-path proof runs.
	// Recheck it before allowing the host's own atomic history publication.
	return errors.Join(s.validate(ctx), ctx.Err())
}

func (s *NodeChainExecutionLatency) Start(request, nodeID string) error {
	return s.StartContext(context.Background(), request, nodeID)
}

func (s *NodeChainExecutionLatency) StartContext(ctx context.Context, request, nodeID string) error {
	if !s.original() || ctx == nil {
		return nodeChainExecutionError
	}
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if s.closed {
		return nodeChainExecutionError
	}
	return s.measurement.start(ctx, request, func() error {
		s.request, s.scope = request, nil
		err := s.service.StartContext(ctx, request, nodeID)
		e := s.measurement.engine
		e.mu.Lock()
		if e.scope != nil && e.scope.id == request {
			s.scope = e.scope
		}
		e.mu.Unlock()
		return err
	})
}

func (s *NodeChainExecutionLatency) Cancel(request string) {
	if s.original() {
		s.service.Cancel(request)
	}
}

func (s *NodeChainExecutionLatency) Drain(request string) error {
	if !s.original() {
		return nodeChainExecutionError
	}
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.DrainTimeout)
	defer cancel()
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if request != s.request {
		return errors.New("execution latency drain belongs to another request")
	}
	if err := s.service.DrainContext(ctx, request); err != nil {
		return err
	}
	return s.measurement.engine.drainCapturedScope(ctx, s.scope)
}

func executionLatencyScopeJoined(scope *nodeChainExecutionMeasurementScope) bool {
	if scope == nil {
		return true
	}
	select {
	case <-scope.joined:
		return true
	default:
		return false
	}
}

func (s *NodeChainExecutionLatency) StatusJSON() string {
	if !s.original() {
		return "{}"
	}
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return "{}"
	}
	defer s.mu.Unlock()
	if !executionLatencyScopeJoined(s.scope) {
		// Calling the facade here could commit its pending result before the
		// stronger original execution activity has finished releasing. This
		// also applies after a cancelled or failed facade close: worker-only
		// retirement is not proof that the retained native activity joined.
		var state hopmeasure.Status
		_ = json.Unmarshal([]byte(s.measurement.StatusContextJSON(ctx)), &state)
		if state.Request != s.request {
			state = hopmeasure.Status{Request: s.request}
		}
		state.Stage, state.Complete, state.Drained = "draining", false, false
		state.Results = []hopmeasure.Result{}
		raw, _ := json.Marshal(state)
		return string(raw)
	}
	raw := s.service.StatusJSON()
	var state hopmeasure.Status
	if !s.closed && json.Unmarshal([]byte(raw), &state) == nil && state.Complete && state.Drained && state.Stage == "complete" && state.Failure == "" && len(state.Results) == 1 && state.Results[0].Ready {
		// The generic facade can retain a completed worker after a later
		// adoption proof fails. Execution must not expose that row as current:
		// require its committed receipt and a fresh selected-path proof.
		var saved hopmeasure.OrderedLatencyReceipt
		p := s.measurement.engine.runtime.projection
		if json.Unmarshal([]byte(s.service.CommittedJSON(state.Results[0].ID)), &saved) != nil || saved.Request != state.Request ||
			saved.NodeID != state.Results[0].ID || saved.SourceSHA256 != p.SourceSHA256() || saved.ConfigSHA256 != p.ConfigSHA256() ||
			!reflect.DeepEqual(saved.Result, state.Results[0]) || s.measurement.engine.VerifyMeasurement(ctx) != nil {
			state.Stage, state.Failure = "invalidated", "Original selected execution proof is unavailable"
			state.Results = []hopmeasure.Result{}
			result, _ := json.Marshal(state)
			return string(result)
		}
	}
	return raw
}

func (s *NodeChainExecutionLatency) SavedJSON(nodeID string) string {
	if !s.original() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return ""
	}
	defer s.mu.Unlock()
	if s.closed || !executionLatencyScopeJoined(s.scope) {
		return s.service.CommittedJSON(nodeID)
	}
	return s.service.SavedJSON(nodeID)
}

func (s *NodeChainExecutionLatency) Invalidate() {
	if !s.original() {
		return
	}
	s.mu.Lock()
	s.closed = true
	s.invalidated = true
	s.service.Invalidate()
	s.mu.Unlock()
}

func (s *NodeChainExecutionLatency) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.DrainTimeout)
	defer cancel()
	return s.CloseContext(ctx)
}

func (s *NodeChainExecutionLatency) CloseContext(ctx context.Context) error {
	if !s.original() || ctx == nil {
		return nodeChainExecutionError
	}
	if err := externalObservationLock(ctx, &s.mu); err != nil {
		return err
	}
	defer s.mu.Unlock()
	s.closed = true
	if err := s.service.CloseContext(ctx); err != nil {
		return err
	}
	// The service is borrowed. Close joins only this facade's retained scope;
	// a later throughput worker may already have acquired the host service.
	if err := s.measurement.engine.drainCapturedScope(ctx, s.scope); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.closeJoined = true
	return nil
}

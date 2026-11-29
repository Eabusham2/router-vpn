package mobilemultihop

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/hopmeasure"
)

// This owner observes the already-selected complete execution and the original
// catalog. It cannot rerun Compare or substitute an ordinary Local owner.
type NodeChainExecutionRemoteCandidateOwner interface {
	NodeChainExecutionMeasurementOwner
	CandidateInventoryCurrentContext(context.Context, string) error
}

type NodeChainExecutionRemoteCandidatePlan struct {
	firstPacket   bool
	self          *NodeChainExecutionRemoteCandidatePlan
	runtime       *NodeChainExecutionRuntime
	projection    *NodeChainExecutionProjection
	trial         *nodeChainExecutionTrial
	identity      NodeChainIdentity
	engine        NodeChainExecutionEngine
	packet        *NodeChainCandidatePlan
	capture, seal string
}

func (r *NodeChainExecutionRuntime) NewRemoteCandidatePlanContext(ctx context.Context, position int, inventory string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanContext(ctx, position, inventory, false, hopmeasure.CandidateTCPMeasurement)
}

// NewRemoteResponseCandidatePlanContext can acquire only the selected original
// Server trial's provisioned stream challenge operation.
func (r *NodeChainExecutionRuntime) NewRemoteResponseCandidatePlanContext(ctx context.Context, position int, inventory string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanContext(ctx, position, inventory, false, hopmeasure.CandidatePrivateResponseMeasurement)
}
func (r *NodeChainExecutionRuntime) NewRemotePublicResponseCandidatePlanContext(ctx context.Context, position int, inventory string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanContext(ctx, position, inventory, false, hopmeasure.CandidatePublicResponseMeasurement)
}

func (r *NodeChainExecutionRuntime) remoteCandidatePlanContext(ctx context.Context, position int, inventory string, packetResponse bool, measurement string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanPurposeContext(ctx, position, inventory, packetResponse, false, measurement)
}

func (r *NodeChainExecutionRuntime) remoteCandidatePlanPurposeContext(ctx context.Context, position int, inventory string, packetResponse, firstPacket bool, measurement string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	mode, modeErr := candidateInventoryResponseMode(inventory)
	if modeErr != nil || packetResponse && !NodeChainPrefixMode(mode) || !packetResponse && mode != "" {
		return nil, nodeChainExecutionError
	}
	if ctx == nil || r == nil || firstPacket && (!packetResponse || position != 0) || !firstPacket && position < 1 || r.engine == nil || !reflect.TypeOf(r.engine).Comparable() {
		return nil, nodeChainExecutionError
	}
	if err := r.HealthyContext(ctx); err != nil {
		return nil, err
	}
	r.mu.Lock()
	trial, identity := r.active, r.identity
	r.mu.Unlock()
	if trial == nil || trial.execution != "server" {
		return nil, nodeChainExecutionError
	}
	if _, ok := r.engine.(NodeChainExecutionCandidateStopEngine); !ok {
		return nil, nodeChainExecutionError
	}
	// The original family compiler retains every source member and private
	// identity. Only an actual paired WG/AWG prefix can acquire TCP timing.
	descriptor := r.projection.policy.Descriptor()
	var packet *NodeChainCandidatePlan
	var err error
	if packetResponse {
		supported := descriptor.PacketCandidateResponsePrefix(position, mode)
		if firstPacket {
			supported = descriptor.FirstPacketCandidateResponse(mode)
		}
		if !r.projection.preparation.SupportsServerPacketResponseCandidate(position) || !supported || r.projection.preparation.SelectedPacketCandidateMode(position) != mode {
			return nil, nodeChainExecutionError
		}
		packet, err = r.projection.selectedPacketCandidatePlan(position, inventory)
	} else if measurement == hopmeasure.CandidatePublicResponseMeasurement {
		original := r.projection.policy.local
		if !descriptor.PublicCandidateResponsePrefix(position) || !r.projection.preparation.SupportsServerPublicResponseCandidate(position) || r.projection.policy.externalFinal != r.projection.preparation.externalFinal {
			return nil, nodeChainExecutionError
		}
		packet, err = original.NewMultipleImportedCandidatePlan(position, inventory)
	} else if measurement == hopmeasure.CandidatePrivateResponseMeasurement {
		if !r.projection.preparation.SupportsServerResponseCandidate(position) || !descriptor.CandidateResponsePrefix(position) {
			return nil, nodeChainExecutionError
		}
		original := r.projection.policy.local
		if b := r.projection.policy.multiple; b != nil {
			if b != r.projection.preparation.multiple || b.local != original || b.owners != original.importedNodes {
				return nil, nodeChainExecutionError
			}
			packet, err = original.NewMultipleImportedCandidatePlan(position, inventory)
		} else if r.projection.preparation.selectedFinalResponsePrefix(position) {
			packet, err = original.NewCandidatePlan(position, inventory)
		} else {
			packet, err = original.newPacketCandidatePlan(position, inventory)
		}
	} else {
		if position >= len(descriptor.Members) || descriptor.Members[position-1].NodeKind != "" || !NodeChainPrefixMode(descriptor.Members[position-1].Mode) {
			return nil, nodeChainExecutionError
		}
		packet, err = r.projection.newPacketCandidatePlan(position, inventory)
	}
	if err != nil {
		return nil, err
	}
	if measurement != hopmeasure.CandidateTCPMeasurement && packet.measurement != measurement || measurement == hopmeasure.CandidateTCPMeasurement && packet.measurement != "" {
		return nil, nodeChainExecutionError
	}
	p := &NodeChainExecutionRemoteCandidatePlan{firstPacket: firstPacket, runtime: r, projection: r.projection, trial: trial, identity: identity, engine: r.engine, packet: packet}
	p.self = p
	domain := "routervpn-node-chain-remote-candidate-v1"
	if packetResponse {
		domain = "routervpn-selected-server-packet-response-candidate-v4"
	}
	if firstPacket {
		domain = "routervpn-selected-server-first-packet-response-candidate-v5"
	}
	raw, _ := json.Marshal([]any{domain, identity, trial.id, trial.execution, trial.tag, trial.selectionEpoch, packet.capture})
	p.capture = externalDigest(raw)
	clear(raw)
	p.seal = p.digest()
	return p, p.current(ctx)
}
func (p *NodeChainExecutionRemoteCandidatePlan) digest() string {
	if p == nil || p.packet == nil || p.projection == nil {
		return ""
	}
	raw, _ := json.Marshal([]any{p.projection.SourceSHA256(), p.projection.ConfigSHA256(), p.identity, p.trial.id, p.trial.execution, p.trial.tag, p.trial.selectionEpoch, p.packet.capture, p.packet.digest(), p.capture, p.firstPacket})
	defer clear(raw)
	return externalDigest(raw)
}
func (p *NodeChainExecutionRemoteCandidatePlan) current(ctx context.Context) error {
	if p == nil || p.self != p || ctx == nil || p.runtime == nil || p.projection == nil || p.projection.policy == nil || p.trial == nil || p.packet == nil || p.packet.chain != p.projection.policy.local || p.firstPacket && (p.packet.prefix.Position != 0 || !NodeChainPrefixMode(p.packet.responseMode)) || !p.firstPacket && p.packet.prefix.Position < 1 || p.packet.validate() != nil || p.seal == "" || p.seal != p.digest() || p.runtime.projection != p.projection || p.engine == nil || p.runtime.engine == nil || !reflect.TypeOf(p.engine).Comparable() || !reflect.TypeOf(p.runtime.engine).Comparable() || p.runtime.engine != p.engine || p.trial.execution != "server" {
		return nodeChainExecutionError
	}
	p.runtime.mu.Lock()
	same := p.runtime.active == p.trial && p.runtime.identity == p.identity
	p.runtime.mu.Unlock()
	if !same {
		return nodeChainExecutionError
	}
	return p.runtime.current(ctx, p.trial, true)
}
func (p *NodeChainExecutionRemoteCandidatePlan) CaptureSHA256() string {
	if p == nil || p.self != p || p.seal != p.digest() {
		return ""
	}
	return p.capture
}
func (p *NodeChainExecutionRemoteCandidatePlan) Metadata() string {
	if p.CaptureSHA256() == "" {
		return ""
	}
	var meta map[string]any
	if json.Unmarshal([]byte(p.packet.Metadata()), &meta) != nil {
		return ""
	}
	meta["capture_sha256"] = p.capture
	meta["source_sha256"] = p.projection.SourceSHA256()
	meta["config_sha256"] = p.projection.ConfigSHA256()
	meta["preparation_source_sha256"] = p.projection.preparation.SourceSHA256()
	meta["preparation_config_sha256"] = p.projection.preparation.ConfigSHA256()
	meta["requested_execution"] = p.projection.policy.source.Execution
	meta["execution"] = p.trial.execution
	meta["selection_epoch"] = p.trial.selectionEpoch
	raw, _ := json.Marshal(meta)
	return string(raw)
}
func (p *NodeChainExecutionRemoteCandidatePlan) NewMeasurementContext(ctx context.Context, owner NodeChainExecutionRemoteCandidateOwner) (*NodeChainExecutionRemoteCandidateMeasurement, error) {
	if owner == nil || p.current(ctx) != nil {
		return nil, nodeChainExecutionError
	}
	base := &nodeChainExecutionMeasurementEngine{runtime: p.runtime, projection: p.projection, owner: owner, identity: p.identity, trial: p.trial}
	e := &nodeChainExecutionRemoteCandidateEngine{plan: p, owner: owner, base: base}
	prefix := hopmeasure.CandidatePrefix{Position: p.packet.prefix.Position, ID: p.packet.prefix.ProfileID, Tag: p.packet.prefix.Tag, CaptureSHA256: p.capture}
	var service *hopmeasure.CandidateService
	var err error
	if p.packet.measurement == hopmeasure.CandidatePublicResponseMeasurement {
		service, err = hopmeasure.NewRegisteredPublicResponseCandidatesContext(ctx, e, prefix, p.packet.targets, NodeChainInputLimit, p.packet, e.publicResponse)
	} else if p.packet.measurement != hopmeasure.CandidatePrivateResponseMeasurement {
		service, err = hopmeasure.NewCapturedPrefixCandidatesContext(ctx, e, prefix, p.packet.targets, NodeChainInputLimit)
	} else if prefix.Position >= NodeChainMaximumNodes-1 {
		service, err = hopmeasure.NewExtendedResponseCandidatesContext(ctx, e, prefix, p.packet.targets, NodeChainInputLimit, p.packet, e.response)
	} else {
		service, err = hopmeasure.NewCapturedResponseCandidatesContext(ctx, e, prefix, p.packet.targets, NodeChainInputLimit, e.response)
	}
	if err != nil {
		return nil, err
	}
	result := &NodeChainExecutionRemoteCandidateMeasurement{service: service, engine: e}
	result.self = result
	return result, nil
}

type nodeChainExecutionRemoteCandidateEngine struct {
	plan      *NodeChainExecutionRemoteCandidatePlan
	owner     NodeChainExecutionRemoteCandidateOwner
	base      *nodeChainExecutionMeasurementEngine
	mu        sync.Mutex
	target    hopmeasure.CandidateTarget
	operation *nodeChainExecutionRemoteOperation
	invalid   atomic.Bool
}

func (e *nodeChainExecutionRemoteCandidateEngine) current(ctx context.Context) error {
	if e == nil || ctx == nil || e.invalid.Load() {
		return hopmeasure.ErrStale
	}
	err := e.plan.current(ctx)
	if err == nil {
		err = e.owner.CandidateInventoryCurrentContext(ctx, e.plan.capture)
	}
	if err == nil {
		err = e.base.current(ctx)
	}
	if err != nil && ctx.Err() == nil {
		e.invalid.Store(true)
	}
	return err
}
func (e *nodeChainExecutionRemoteCandidateEngine) Identity() string {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	value, _ := e.IdentityContext(ctx)
	return value
}
func (e *nodeChainExecutionRemoteCandidateEngine) IdentityContext(ctx context.Context) (string, error) {
	if err := e.current(ctx); err != nil {
		return "", err
	}
	return e.plan.capture, nil
}
func (e *nodeChainExecutionRemoteCandidateEngine) BeginMeasurementContext(ctx context.Context) (func(), error) {
	if err := e.current(ctx); err != nil {
		return nil, err
	}
	e.mu.Lock()
	target := e.target
	e.mu.Unlock()
	if target.ID == "" {
		return nil, nodeChainExecutionError
	}
	op := newNodeChainExecutionRemoteOperation(ctx, e, target)
	release, err := e.base.beginMeasurementContext(ctx, op.close)
	if err != nil {
		op.cancel()
		close(op.ready)
		return release, err
	}
	e.mu.Lock()
	e.operation = op
	e.mu.Unlock()
	err = op.initialize(ctx)
	return release, err
}
func (e *nodeChainExecutionRemoteCandidateEngine) VerifyMeasurement(ctx context.Context) error {
	if err := e.current(ctx); err != nil {
		return err
	}
	e.mu.Lock()
	op := e.operation
	e.mu.Unlock()
	// Constructor verification precedes any active request. Start installs its
	// exact operation before the fifty-sample service performs the first check.
	if op == nil {
		return nil
	}
	return op.verify(ctx)
}
func (e *nodeChainExecutionRemoteCandidateEngine) Dial(ctx context.Context, tag, address string) (net.Conn, error) {
	e.mu.Lock()
	op := e.operation
	e.mu.Unlock()
	if op == nil || tag != e.plan.packet.prefix.Tag || address != op.target.Address {
		return nil, nodeChainExecutionError
	}
	return op.dial(ctx, address)
}

type NodeChainExecutionRemoteCandidateMeasurement struct {
	self    *NodeChainExecutionRemoteCandidateMeasurement
	service *hopmeasure.CandidateService
	engine  *nodeChainExecutionRemoteCandidateEngine
}

func (m *NodeChainExecutionRemoteCandidateMeasurement) Start(request, candidate string) error {
	return m.StartContext(context.Background(), request, candidate)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) StartContext(ctx context.Context, request, candidate string) error {
	if m == nil || m.self != m || ctx == nil {
		return nodeChainExecutionError
	}
	e := m.engine
	e.base.mu.Lock()
	if e.base.starting || e.base.scope != nil || e.base.closed.Load() {
		e.base.mu.Unlock()
		return errors.New("original remote candidate cleanup remains owned")
	}
	var target hopmeasure.CandidateTarget
	for _, row := range e.plan.packet.targets {
		if row.ID == candidate {
			target = row
			break
		}
	}
	if target.ID == "" {
		e.base.mu.Unlock()
		return nodeChainExecutionError
	}
	e.base.starting = true
	e.base.nextID = request
	e.base.mu.Unlock()
	defer func() { e.base.mu.Lock(); e.base.starting = false; e.base.nextID = ""; e.base.mu.Unlock() }()
	e.mu.Lock()
	e.target = target
	e.operation = nil
	e.mu.Unlock()
	return m.service.StartContext(ctx, request, candidate)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) Cancel(id string) {
	if m != nil && m.self == m {
		m.service.Cancel(id)
	}
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) Drain(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.DrainTimeout)
	defer cancel()
	return m.DrainContext(ctx, id)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) DrainContext(ctx context.Context, id string) error {
	if m == nil || m.self != m || ctx == nil {
		return nodeChainExecutionError
	}
	if err := m.service.Drain(id); err != nil {
		return err
	}
	return m.engine.base.drainScope(ctx, id)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) Invalidate() {
	if m != nil && m.self == m {
		m.engine.invalid.Store(true)
		m.engine.base.closed.Store(true)
		m.service.Invalidate()
		m.engine.base.retireScope()
	}
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.DrainTimeout)
	defer cancel()
	return m.CloseContext(ctx)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) CloseContext(ctx context.Context) error {
	if m == nil || m.self != m || ctx == nil {
		return nodeChainExecutionError
	}
	m.Invalidate()
	return errors.Join(m.service.CloseContext(ctx), m.engine.base.drainScope(ctx, ""))
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) StatusJSON() string {
	ctx, cancel := context.WithTimeout(context.Background(), hopmeasure.ObservationTimeout)
	defer cancel()
	return m.StatusContextJSON(ctx)
}
func (m *NodeChainExecutionRemoteCandidateMeasurement) StatusContextJSON(ctx context.Context) string {
	if m == nil || m.self != m {
		return "{}"
	}
	var state hopmeasure.CandidateStatus
	if json.Unmarshal([]byte(m.service.StatusContextJSON(ctx)), &state) != nil {
		return "{}"
	}
	m.engine.base.mu.Lock()
	pending := m.engine.base.scope != nil || m.engine.base.starting
	m.engine.base.mu.Unlock()
	if pending {
		state.Drained = false
		if state.Complete && state.Failure == "" {
			state.Complete = false
			state.Stage = "draining"
		}
		if state.Complete || state.Stage == "draining" {
			state.Results = []hopmeasure.Result{}
		}
	}
	raw, _ := json.Marshal(state)
	return string(raw)
}

// Keep the original service request deadline; neither a new status call nor a
// new sample is allowed to extend the server's ninety-second authority.
func remoteCandidateDeadline(ctx context.Context, lease time.Time) time.Time {
	deadline := time.Now().Add(hopmeasure.RequestTimeout)
	if value, ok := ctx.Deadline(); ok && value.Before(deadline) {
		deadline = value
	}
	if lease.Before(deadline) {
		deadline = lease
	}
	return deadline
}

// SupportsServerResponseCandidate describes the original selected route. A live
// remote plan still requires the original winning Server trial and lease.
func (p *NodeChainExecutionPreparation) SupportsServerResponseCandidate(position int) bool {
	if p == nil || p.validateCapture() != nil || (p.Execution() != "server" && p.Execution() != "auto") {
		return false
	}
	if p.selectedFinalResponsePrefix(position) {
		return true
	}
	if p.multiple == nil {
		return p.local.compareLocalResponsePrefix(position)
	}
	_, valid := p.local.selectedStreamLayout()
	last := len(p.local.proofs) - 2
	return valid && p.multiple.local == p.local && p.multiple.owners == p.local.importedNodes &&
		position > 0 && position <= last && (position == last || len(p.local.proofs) < NodeChainExtendedLocalMaximumNodes) &&
		p.local.CandidatePrefixMeasurement(position) == hopmeasure.CandidatePrivateResponseMeasurement
}

func (e *nodeChainExecutionRemoteCandidateEngine) response(ctx context.Context, target hopmeasure.CandidateTarget, complete func() error) (result error) {
	e.mu.Lock()
	op := e.operation
	e.mu.Unlock()
	if op == nil || op.target != target {
		return nodeChainExecutionError
	}
	if err := op.lock(ctx); err != nil {
		return err
	}
	absent := op.absent && !op.prepared && !op.closed && op.ctx.Err() == nil
	op.gate <- struct{}{}
	if absent {
		if err := e.current(ctx); err != nil {
			return err
		}
		return hopmeasure.ErrCandidateNotRegistered
	}
	for _, s := range e.plan.packet.responses {
		if target != s.Target {
			continue
		}
		nonce, err := randomHex(16)
		if err != nil {
			return err
		}
		request := hopmeasure.CandidateChallengeMAC(s.Token, s.NodeID, nonce, false)
		expected := hopmeasure.CandidateChallengeMAC(s.Token, s.NodeID, nonce, true)
		conn, err := e.Dial(ctx, e.plan.packet.prefix.Tag, target.Address)
		if conn == nil || err != nil {
			if conn != nil {
				err = errors.Join(err, conn.Close())
			}
			return errors.Join(err, nodeChainExecutionError)
		}
		defer func() {
			closeErr := conn.Close()
			// Read, authentication, callback and EOF failures retain both errors.
			// A live completed response may acknowledge only closed leaves;
			// the original transport still owns its unchanged first close result.
			if result == nil && common.SocketClosedOnly(closeErr, false) && ctx.Err() == nil {
				closeErr = nil
			}
			result = errors.Join(result, closeErr)
		}()
		deadline, ok := ctx.Deadline()
		if !ok {
			return nodeChainExecutionError
		}
		if err = conn.SetDeadline(deadline); err != nil {
			return err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stop()
		frame := nonce + request
		if n, err := io.WriteString(conn, frame); err != nil || n != len(frame) {
			return errors.Join(err, io.ErrShortWrite)
		}
		reply := make([]byte, len(expected))
		if _, err = io.ReadFull(conn, reply); err != nil {
			return err
		}
		if !hmac.Equal(reply, []byte(expected)) {
			return nodeChainExecutionError
		}
		if err := complete(); err != nil {
			return err
		}
		var tail [1]byte
		if n, err := conn.Read(tail[:]); n != 0 || err != io.EOF {
			return nodeChainExecutionError
		}
		return nil
	}
	return nodeChainExecutionError
}

func (p *NodeChainExecutionPreparation) SupportsServerPublicResponseCandidate(position int) bool {
	return p != nil && p.externalFinal != nil && p.validateCapture() == nil && (p.Execution() == "server" || p.Execution() == "auto") &&
		p.local.candidatePrefixMeasurementValidated(position) == hopmeasure.CandidatePublicResponseMeasurement
}

func (e *nodeChainExecutionRemoteCandidateEngine) publicResponse(ctx context.Context, target hopmeasure.CandidateTarget) (elapsed time.Duration, result error) {
	e.mu.Lock()
	op := e.operation
	e.mu.Unlock()
	if op == nil || op.target != target || e.plan.packet.measurement != hopmeasure.CandidatePublicResponseMeasurement {
		return 0, nodeChainExecutionError
	}
	if err := op.lock(ctx); err != nil {
		return 0, err
	}
	absent := op.absent && !op.prepared && !op.closed && op.ctx.Err() == nil
	capture := op.native.Clone()
	op.gate <- struct{}{}
	if absent {
		if err := e.current(ctx); err != nil {
			return 0, err
		}
		return 0, hopmeasure.ErrCandidateNotRegistered
	}
	nonce, err := randomHex(16)
	if err != nil {
		return 0, err
	}
	challenge, err := externalFinalPublicChallenge(capture, nonce)
	if err != nil {
		return 0, err
	}
	conn, err := e.Dial(ctx, e.plan.packet.prefix.Tag, target.Address)
	if conn != nil {
		defer func() { result = errors.Join(result, conn.Close()) }()
	}
	if err != nil || conn == nil {
		return 0, errors.Join(err, nodeChainExecutionError)
	}
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return 0, nodeChainExecutionError
	}
	interrupt := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer interrupt()
	frame := nonce + challenge
	if n, err := io.WriteString(conn, frame); err != nil || n != len(frame) {
		return 0, errors.Join(err, io.ErrShortWrite)
	}
	var reply [80]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return 0, err
	}
	elapsed, err = readExternalFinalPublicResponse(capture, nonce, string(reply[:]))
	if err != nil {
		return 0, err
	}
	var tail [1]byte
	if n, err := conn.Read(tail[:]); n != 0 || err != io.EOF {
		return 0, nodeChainExecutionError
	}
	return elapsed, ctx.Err()
}

// NewRemotePacketResponseCandidatePlanContext holds the already selected Server
// trial. The agent must resolve the referenced independent operator pair.
func (r *NodeChainExecutionRuntime) NewRemotePacketResponseCandidatePlanContext(ctx context.Context, position int, inventory string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanContext(ctx, position, inventory, true, hopmeasure.CandidatePrivateResponseMeasurement)
}

// This separate operation keeps the original entry and acquires the registered
// candidate physical carrier. Existing suffix constructors reject position zero.
func (r *NodeChainExecutionRuntime) NewRemoteFirstPacketResponseCandidatePlanContext(ctx context.Context, position int, inventory string) (*NodeChainExecutionRemoteCandidatePlan, error) {
	return r.remoteCandidatePlanPurposeContext(ctx, position, inventory, true, true, hopmeasure.CandidatePrivateResponseMeasurement)
}

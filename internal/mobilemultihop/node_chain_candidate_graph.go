package mobilemultihop

import (
	"context"
	"errors"
	"net"

	"router-vpn/internal/hopmeasure"
)

type NodeChainNativeGraphEndpoint interface {
	CurrentContext(context.Context) error
	DialContext(context.Context, string) (net.Conn, error)
	Close() error
}

type nodeChainGraphNative interface {
	OpenCandidateGraphContext(context.Context, *NodeChainCandidatePreparation, string) (NodeChainNativeGraphEndpoint, error)
}

func (p *NodeChainCandidatePlan) GraphResponseCandidateDepth(pos int, id, tag string, public bool) int {
	if p.validateAppend() != nil || len(p.graphCandidates) == 0 || p.prefix.Position != pos || p.prefix.Tag != tag || p.prefix.ProfileID != id || public != (p.appendSource.record.NextKind == "external") {
		return 0
	}
	return len(p.appendSource.nodes)
}

func (p *NodeChainCandidatePreparation) CandidateNativeGraph(profileID string) (NodeChainCandidateNativeGraph, error) {
	if p.validateAppend() != nil {
		return NodeChainCandidateNativeGraph{}, hopmeasure.ErrStale
	}
	for _, c := range p.candidates.graphCandidates {
		if c.proof.Target.ID == profileID && c.graph.Valid() {
			return c.graph, nil
		}
	}
	return NodeChainCandidateNativeGraph{}, hopmeasure.ErrStale
}

type candidateGraphResponseRun struct {
	original  *NodeChainCandidatePreparationRuntime
	candidate registeredCandidate
	endpoint  NodeChainNativeGraphEndpoint
}

func (r *candidateGraphResponseRun) dial(ctx context.Context, tag, destination string) (net.Conn, error) {
	if r == nil || r.endpoint == nil || tag != r.candidate.graph.FinalTag || destination != r.candidate.graph.AllowAddress {
		return nil, hopmeasure.ErrStale
	}
	return r.endpoint.DialContext(ctx, destination)
}
func (r *candidateGraphResponseRun) Respond(ctx context.Context, complete func() error) error {
	if r.candidate.expectedIP != "" {
		return hopmeasure.ErrStale
	}
	nonce, e := randomHex(16)
	if e != nil {
		return e
	}
	return r.candidate.proof.exchangeChallenge(ctx, r.dial, r.candidate.graph.FinalTag, nonce, func(string) error {
		if e := r.endpoint.CurrentContext(ctx); e != nil {
			return e
		}
		return complete()
	})
}
func (r *candidateGraphResponseRun) RespondPublic(ctx context.Context, begin, complete func() error) error {
	if !externalPublicIP(r.candidate.expectedIP) {
		return hopmeasure.ErrStale
	}
	nonce, e := randomHex(16)
	if e != nil {
		return e
	}
	_, e = externalProofHTTPMeasured(ctx, r.dial, r.candidate.graph.FinalTag, hopmeasure.CandidatePublicResponseEndpoint+"?routervpn_candidate="+nonce, "", "", r.original.testTLS, begin, func(data []byte) error {
		if e := externalTraceAddress(data, r.candidate.expectedIP); e != nil {
			return e
		}
		if err := r.endpoint.CurrentContext(ctx); err != nil {
			return err
		}
		return complete()
	})
	return e
}
func (r *candidateGraphResponseRun) Close() error { return r.endpoint.Close() }

func (p *NodeChainCandidatePlan) registeredGraphService(ctx context.Context, engine hopmeasure.CandidateEngine, prefix hopmeasure.CandidatePrefix) (*hopmeasure.CandidateService, error) {
	runtime, ok := engine.(*NodeChainCandidatePreparationRuntime)
	if !ok || runtime.preparation == nil || runtime.preparation.candidates != p || prefix.CaptureSHA256 != runtime.preparation.capture {
		return nil, hopmeasure.ErrStale
	}
	owner, ok := runtime.owner.(nodeChainPreparedPacketOwner)
	if !ok {
		return nil, hopmeasure.ErrStale
	}
	return hopmeasure.NewCapturedGraphResponseRunContext(ctx, engine, prefix, p.targets, NodeChainInputLimit, p.appendSource.record.NextKind == "external", p, func(call context.Context, target hopmeasure.CandidateTarget) (hopmeasure.CandidateResponseRun, error) {
		if e := runtime.VerifyMeasurement(call); e != nil {
			return nil, e
		}
		original, e := owner.PreparedPacketEngineContext(call, runtime.preparation)
		if e != nil {
			return nil, e
		}
		host, ok := original.(nodeChainGraphNative)
		if !ok {
			return nil, hopmeasure.ErrStale
		}
		for _, c := range p.graphCandidates {
			if c.proof.Target == target && c.graph.Valid() {
				ep, e := host.OpenCandidateGraphContext(call, runtime.preparation, target.ID)
				if e != nil || ep == nil {
					return nil, errors.Join(e, hopmeasure.ErrStale)
				}
				if e = runtime.VerifyMeasurement(call); e != nil {
					return nil, errors.Join(e, ep.Close())
				}
				return &candidateGraphResponseRun{runtime, c, ep}, nil
			}
		}
		return nil, hopmeasure.ErrStale
	})
}

// The opaque grant belongs to one actual Compare trial. A generic append plan
// cannot select extra destinations or attach another candidate/prefix.
type NodeChainGraphCompareGrant struct {
	trial *nodeChainAppendExecutionTrial
}

func (g NodeChainGraphCompareGrant) GraphContext(ctx context.Context, p *NodeChainCandidatePreparation) (NodeChainCandidateNativeGraph, error) {
	t := g.trial
	if t == nil || t.self != t || t.run == nil || t.run.runtime == nil || t.run.runtime.preparation.original != p || t.current(ctx) != nil || !nodeChainExecutionTarget(t.target) || t.candidate.Execution != "local" {
		return NodeChainCandidateNativeGraph{}, hopmeasure.ErrStale
	}
	graph, err := p.CandidateNativeGraph(t.run.source.Target.ID)
	if err != nil {
		return graph, err
	}
	graph.ExtraAddress = "1.1.1.1:443"
	if t.target == "https://1.0.0.1/cdn-cgi/trace" {
		graph.ExtraAddress = "1.0.0.1:443"
	}
	graph.seal = graph.digest()
	return graph, nil
}

func (s *nodeChainAppendExecutionRun) openLocalGraph(ctx context.Context, t *nodeChainAppendExecutionTrial) (NodeChainNativeGraphEndpoint, error) {
	r := s.runtime.local
	owner, ok := r.owner.(nodeChainPreparedPacketOwner)
	if !ok {
		return nil, hopmeasure.ErrStale
	}
	engine, err := owner.PreparedPacketEngineContext(ctx, r.preparation)
	if err != nil {
		return nil, err
	}
	if t == nil {
		native, ok := engine.(nodeChainGraphNative)
		if !ok {
			return nil, hopmeasure.ErrStale
		}
		return native.OpenCandidateGraphContext(ctx, r.preparation, s.source.Target.ID)
	}
	native, ok := engine.(interface {
		OpenCandidateGraphCompareContext(context.Context, *NodeChainCandidatePreparation, NodeChainGraphCompareGrant) (NodeChainNativeGraphEndpoint, error)
	})
	if !ok {
		return nil, hopmeasure.ErrStale
	}
	return native.OpenCandidateGraphCompareContext(ctx, r.preparation, NodeChainGraphCompareGrant{t})
}

func (r *NodeChainCandidateAppendExecutionRuntime) GraphResponseCandidateDepth(position int, id, tag string, public bool) int {
	if r == nil || r.preparation == nil || r.preparation.validate() != nil || r.preparation.original == nil {
		return 0
	}
	return r.preparation.original.candidates.GraphResponseCandidateDepth(position, id, tag, public)
}

func (s *nodeChainAppendExecutionRun) ioIdentity() (string, string) {
	if s.candidate != nil && s.candidate.expectedIP != "" {
		entry := s.runtime.preparation.original.prefixNode(0)
		return predecessorText(entry.profile, "router_api"), predecessorText(entry.profile, "api_token")
	}
	return s.source.API, s.source.Token
}

func (s *nodeChainAppendExecutionRun) RespondPublic(ctx context.Context, begin, complete func() error) error {
	if s.candidate == nil || !externalPublicIP(s.candidate.expectedIP) || s.current(ctx) != nil || begin == nil || complete == nil {
		return errNodeChainAppendExecution
	}
	s.mu.Lock()
	ordinal, ready, remote, local, graph := s.ordinal, s.initialized, s.remote, s.localIO, s.graph
	s.mu.Unlock()
	if !ready || ordinal < 0 || ordinal >= hopmeasure.LatencyBenchmarkSamples {
		return errNodeChainAppendExecution
	}
	nonce, err := randomHex(16)
	if err != nil {
		return err
	}
	request := func(call context.Context, dial func(context.Context, string, string) (net.Conn, error)) error {
		_, err := externalProofHTTPMeasured(call, dial, s.candidate.graph.FinalTag, hopmeasure.CandidatePublicResponseEndpoint+"?routervpn_candidate="+nonce, "", "", s.runtime.local.testTLS, begin, func(data []byte) error {
			if err := externalTraceAddress(data, s.candidate.expectedIP); err != nil {
				return err
			}
			if graph != nil {
				if err := graph.CurrentContext(call); err != nil {
					return err
				}
			}
			return complete()
		})
		return err
	}
	if remote != nil && graph == nil {
		err = request(ctx, func(call context.Context, _ string, address string) (net.Conn, error) {
			if address != s.candidate.graph.AllowAddress {
				return nil, errNodeChainAppendExecution
			}
			return remote.dial(call, ordinal)
		})
	} else if local != nil && graph != nil && remote == nil {
		_, err = local.run(ctx, func(call context.Context, op *leaseStopIO) ([]byte, error) {
			return nil, request(call, func(parent context.Context, _ string, address string) (net.Conn, error) {
				conn, e := graph.DialContext(parent, address)
				if conn != nil {
					owned, keep := op.keep(conn)
					return owned, errors.Join(e, keep)
				}
				return nil, e
			})
		})
	} else {
		return errNodeChainAppendExecution
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ordinal != ordinal {
		return errNodeChainAppendExecution
	}
	s.ordinal++
	return nil
}

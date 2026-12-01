package mobilemultihop

import (
	"context"
	"errors"
	"net"

	"router-vpn/internal/hopmeasure"
)

type NodeChainNativeGraphEndpoint interface {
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
	return r.candidate.proof.exchangeChallenge(ctx, r.dial, r.candidate.graph.FinalTag, nonce, func(string) error { return complete() })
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

package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"reflect"
	"slices"
	"time"

	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/multihoprelay"
)

type registeredServerPrefixCandidate struct {
	graph NodeChainCandidateNativeGraph
	proof NodeChainServerProof
}

func newRegisteredServerPrefixSession(ctx, lifetime context.Context, s *NodeChainServerPrefixSession) (*NodeChainServerPrefixSession, error) {
	p := s.policy
	if len(p.nodes) > 0 {
		var err error
		home := p.record.EntryHomeDNS
		if p.registered.home != nil {
			home, _, err = net.SplitHostPort(p.registered.home.Address)
			if err != nil {
				return s, err
			}
		}
		s.graphCarrier, err = newRegisteredWorkerCarrierContext(ctx, lifetime, p.source, p.sourceSHA, s.captureSHA, p.config, p.proofs[0].Proof.SourceSHA256,
			p.nodes, p.registered.imports, s.capture.Host, home, func() bool { return p.validate() == nil && !s.closed.Load() })
		if err != nil {
			return s, err
		}
		s.config = s.graphCarrier.config
	}
	s.seal = s.digest()
	return s, s.CurrentContext(ctx)
}

func (t *NodeChainServerPrefixCandidateTarget) registeredCandidateGraph(ctx, lifetime context.Context) (*registeredServerPrefixCandidate, error) {
	p, c := t.session.policy, t.capture
	if p == nil || p.registered == nil || p.BindCapture(c.Lease) != nil || c.Validate() != nil {
		return nil, errNodeChainAppendExecution
	}
	pair, err := c.GraphPair()
	if err != nil {
		return nil, err
	}
	index := -1
	for i, actual := range p.descriptor.GraphCandidatePairs {
		if actual == pair {
			index = i
			break
		}
	}
	if index < 0 {
		return nil, errNodeChainAppendExecution
	}
	node, imported := p.candidates[index], p.registered.candidateImports[index]
	nodes := append(slices.Clone(p.nodes), node)
	imports := append(slices.Clone(p.registered.imports), imported)
	if len(p.nodes) > 0 && nodes[0] != nil {
		nodes[0] = t.session.graphCarrier.first
	}
	home, err := registeredSelectedHome(imported, p.record.EntryHomeDNSAddresses)
	if err != nil {
		return nil, err
	}
	w, err := compileRegisteredWorkerPath(nodes, imports, p.sourceSHA, home)
	if err != nil {
		return nil, err
	}
	position := len(p.nodes)
	if position > 0 {
		proofs := make([]NodeChainProof, position)
		for i, target := range p.proofs {
			proofs[i] = target.Proof
			proofs[i].Position = i
		}
		before, err := registeredPrefixClosure(t.session.graphCarrier.baseConfig, proofs)
		after, other := registeredPrefixClosure(w.config, w.proofs[:position])
		if err != nil || other != nil || !reflect.DeepEqual(before, after) || validateRegisteredPhysicalMTU(w.config, t.session.graphCarrier.minimumMTU) != nil {
			return nil, errNodeChainAppendExecution
		}
	} else {
		bootstrap := home
		if bootstrap == "" {
			bootstrap = p.record.EntryHomeDNS
		}
		t.graphCarrier, err = newRegisteredWorkerCarrierContext(ctx, lifetime, p.source, p.sourceSHA, t.captureSHA, w.config, pair.Server.SourceSHA256,
			nodes, imports, t.session.capture.Host, bootstrap, func() bool { return t.session.validate() == nil && !t.closed.Load() })
		if err != nil {
			return nil, err
		}
		w.config = t.graphCarrier.baseConfig
	}
	proofs, err := registeredServerProofs(nodes, imports, w.proofs)
	if err != nil {
		return nil, err
	}
	result := &registeredServerPrefixCandidate{proof: proofs[position]}
	var full map[string]any
	if exactJSON([]byte(w.config), &full, 4<<20) != nil {
		return nil, errNodeChainAppendExecution
	}
	selected, err := candidateGraphRows(full, position, pair.Server.SourceSHA256)
	if err != nil {
		return nil, err
	}
	result.graph = NodeChainCandidateNativeGraph{FinalTag: w.proofs[position].Tag, AllowAddress: result.proof.Address, SourceSHA256: pair.Server.SourceSHA256}
	if position > 0 {
		result.graph.PrefixTag = w.proofs[position-1].Tag
	} else {
		result.graph.PrefixTag = "routervpn-candidate-lower"
		if err := bindRegisteredPhysicalRoots(selected, t.graphCarrier.roots, pair.Server.SourceSHA256, result.graph.PrefixTag); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(selected)
	if err != nil {
		return nil, err
	}
	result.graph.Config = string(raw)
	result.graph.seal = result.graph.digest()
	return result, nil
}

func registeredPrefixClosure(config string, proofs []NodeChainProof) ([]map[string]any, error) {
	var graph map[string]any
	if exactJSON([]byte(config), &graph, 4<<20) != nil {
		return nil, errNodeChainAppendExecution
	}
	rows := make([]map[string]any, len(proofs))
	for i, proof := range proofs {
		var err error
		rows[i], err = candidateGraphRows(graph, i, proof.SourceSHA256)
		if err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func newRegisteredServerPrefixTarget(ctx, lifetime context.Context, session *NodeChainServerPrefixSession, capture multihoprelay.NodeChainPrefixCandidateCapture) (*NodeChainServerPrefixCandidateTarget, error) {
	lease, err := capture.Lease.Digest()
	if err != nil || lease != session.captureSHA || !time.Now().Before(capture.Deadline) {
		return nil, errNodeChainAppendExecution
	}
	digest, err := capture.Digest()
	if err != nil {
		return nil, err
	}
	t := &NodeChainServerPrefixCandidateTarget{session: session, capture: capture.Clone(), captureSHA: digest}
	t.self = t
	t.graph, err = t.registeredCandidateGraph(ctx, lifetime)
	if err != nil {
		return t, err
	}
	t.seal = t.digest()
	return t, t.CurrentContext(ctx)
}

func (t *NodeChainServerPrefixCandidateTarget) graphCurrentContext(ctx context.Context) error {
	if t.graph == nil || !t.capture.Request.IsGraph() || t.session.policy.registered == nil || t.carrier != nil || t.dialOptions != "" {
		return errNodeChainAppendExecution
	}
	pair, err := t.capture.GraphPair()
	if err != nil || t.graph.graph.SourceSHA256 != pair.Server.SourceSHA256 || t.graph.proof.Proof.SourceSHA256 != pair.Server.SourceSHA256 ||
		t.graph.proof.Proof.Position != t.capture.Request.AppendPosition {
		return errNodeChainAppendExecution
	}
	if len(t.session.policy.nodes) == 0 {
		if t.graphCarrier == nil {
			return errNodeChainAppendExecution
		}
		return t.graphCarrier.CurrentContext(ctx)
	}
	if t.graphCarrier != nil {
		return errNodeChainAppendExecution
	}
	return ctx.Err()
}

func (s *NodeChainServerPrefixSession) GraphCarrierContext(ctx context.Context) (*NodeChainServerGraphCarrier, error) {
	if s.CurrentContext(ctx) != nil || s.policy.registered == nil {
		return nil, errNodeChainAppendExecution
	}
	return s.graphCarrier, nil
}
func (t *NodeChainServerPrefixCandidateTarget) GraphCarrierContext(ctx context.Context) (*NodeChainServerGraphCarrier, error) {
	if t.CurrentContext(ctx) != nil || t.graph == nil {
		return nil, errNodeChainAppendExecution
	}
	if t.graphCarrier != nil {
		return t.graphCarrier, nil
	}
	return t.session.GraphCarrierContext(ctx)
}
func (s *NodeChainServerPrefixSession) EntryHomeDNSContext(ctx context.Context) (*NodeChainServerHomeDNS, error) {
	if s.CurrentContext(ctx) != nil || s.policy.registered == nil {
		return nil, errNodeChainAppendExecution
	}
	if s.policy.registered.home == nil {
		return nil, nil
	}
	home := *s.policy.registered.home
	return &home, nil
}
func (t *NodeChainServerPrefixCandidateTarget) DialOptionsContext(ctx context.Context, network, address string) (string, error) {
	carrier, err := t.GraphCarrierContext(ctx)
	if err != nil || carrier == nil {
		return "", errNodeChainAppendExecution
	}
	return carrier.DialOptionsContext(ctx, network, address)
}

func (t *NodeChainServerPrefixCandidateTarget) NativeGraphContext(ctx context.Context, session *NodeChainServerPrefixSession, capture multihoprelay.NodeChainPrefixCandidateCapture, ordinal int, address string) (NodeChainCandidateNativeGraph, NodeChainServerProof, error) {
	var empty NodeChainCandidateNativeGraph
	var proof NodeChainServerProof
	if t == nil || t.session != session || t.CurrentContext(ctx) != nil || t.graph == nil {
		return empty, proof, errNodeChainAppendExecution
	}
	digest, err := capture.Digest()
	grant, other := capture.FrontGrant(t.graph.proof.Address, ordinal)
	if err != nil || other != nil || digest != t.captureSHA || grant.Address != address || grant.Network != "tcp" {
		return empty, proof, errNodeChainAppendExecution
	}
	graph := t.graph.graph
	graph.AllowAddress = address
	if capture.Request.ChildPurpose == multihoprelay.NodeChainPrefixComparePair {
		first, a := capture.FrontGrant(t.graph.proof.Address, 0)
		second, b := capture.FrontGrant(t.graph.proof.Address, 1)
		if a != nil || b != nil {
			return empty, proof, errNodeChainAppendExecution
		}
		graph.AllowAddress, graph.ExtraAddress = first.Address, second.Address
	}
	graph.seal = graph.digest()
	return graph, t.graph.proof, nil
}

func (t *NodeChainServerPrefixCandidateTarget) ReplyGraph(ctx context.Context, original net.Conn, nonce, request string) (string, error) {
	if t.CurrentContext(ctx) != nil || t.graph == nil || t.capture.Request.ChildPurpose != multihoprelay.NodeChainPrefixPrivateResponse || original == nil {
		return "", errNodeChainAppendExecution
	}
	p := t.graph.proof
	source := candidateResponseSource{Target: hopmeasure.CandidateTarget{ID: p.Proof.ProfileID, SourceSHA256: p.Proof.SourceSHA256, Address: p.Address}, NodeID: p.Proof.NodeID, API: p.API, Token: p.Token}
	if !hopmeasure.ValidCandidateNonce(nonce) || !constantCandidateChallenge(source, nonce, request) {
		return "", errNodeChainAppendExecution
	}
	used, reply := false, ""
	const tag = "original-server-prefix-graph-candidate"
	err := source.exchangeChallenge(ctx, func(call context.Context, actual, address string) (net.Conn, error) {
		if used || actual != tag || address != p.Address || t.CurrentContext(call) != nil {
			return nil, errNodeChainAppendExecution
		}
		used = true
		return original, nil
	}, tag, nonce, func(authenticated string) error {
		if t.CurrentContext(ctx) != nil {
			return errNodeChainAppendExecution
		}
		reply = authenticated
		return ctx.Err()
	})
	if err != nil || !used || reply == "" {
		return "", errors.Join(err, errNodeChainAppendExecution)
	}
	return reply, nil
}

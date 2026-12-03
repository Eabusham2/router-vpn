package multihoprelay

import (
	"context"
	"slices"
)

type NodeChainGraphSelectionSource interface {
	NodeChainPrefixSelectionSource
	CompleteDescriptor() (NodeChainDescriptor, error)
}

type NodeChainGraphSelectionRunner interface {
	NodeChainRunner
	StartSelectedGraph(context.Context, NodeChainCapture, NodeChainGraphSelectionSource) (NodeChainProcess, error)
}

func selectedCompleteGraph(source NodeChainPrefixSelectionSource, q NodeChainPrefixSelectionRequest, prefix NodeChainPrefixDescriptor) (NodeChainDescriptor, error) {
	if q.Schema != 3 || len(q.Candidates) != 1 {
		return NodeChainDescriptor{}, nil
	}
	registered, ok := source.(NodeChainGraphSelectionSource)
	if !ok {
		return NodeChainDescriptor{}, ErrUnavailable
	}
	complete, err := registered.CompleteDescriptor()
	if err != nil || complete.Schema != 9 || complete.Validate() != nil || prefix.Schema != 8 || len(prefix.GraphCandidatePairs) != 1 ||
		complete.EntryNodeID != prefix.EntryNodeID || len(complete.Graph.Pairs) != len(prefix.LocalPrefix) ||
		complete.Graph.Entry != prefix.LocalPrefix[0] || !slices.Equal(complete.Graph.EntryPeerAddresses, prefix.EntryPeerAddresses) {
		return NodeChainDescriptor{}, ErrOwnership
	}
	for i, pair := range complete.Graph.Pairs {
		if i == len(complete.Graph.Pairs)-1 {
			if pair != prefix.GraphCandidatePairs[0] {
				return NodeChainDescriptor{}, ErrOwnership
			}
		} else if pair.Local != prefix.LocalPrefix[i+1] || pair.Server != prefix.Members[i] {
			return NodeChainDescriptor{}, ErrOwnership
		}
	}
	return complete.Clone(), nil
}

func (m *Manager) selectedGraphLocked(peer string) *nodeChainPrefixSelectionAttempt {
	a := m.prefixSelections[peer]
	if a == nil || a.retired || a.drained || !a.published || a.source == nil || a.completeDescriptor.Schema != 9 {
		return nil
	}
	if _, ok := m.runner.(NodeChainGraphSelectionRunner); !ok {
		return nil
	}
	return a
}

func (m *Manager) graphSelectionOverlapsLocked(peer string, complete NodeChainDescriptor) bool {
	if complete.Schema != 9 {
		return false
	}
	for _, source := range m.chainSourcesLocked(peer) {
		if source.SourceSHA256 == complete.SourceSHA256 {
			return true
		}
	}
	return false
}

type selectedNodeChainGraphRunner struct {
	runner     NodeChainGraphSelectionRunner
	source     NodeChainGraphSelectionSource
	request    NodeChainRequest
	descriptor NodeChainDescriptor
}

func (r selectedNodeChainGraphRunner) StartChain(ctx context.Context, capture NodeChainCapture) (NodeChainProcess, error) {
	if r.runner == nil || r.source == nil || !sameNodeChainRequest(capture.Request, r.request) ||
		!sameNodeChainSource(capture.Source, r.descriptor) || r.source.CurrentContext(ctx) != nil {
		return nil, ErrOwnership
	}
	return r.runner.StartSelectedGraph(ctx, capture, r.source)
}

func (m *Manager) graphRunnerLocked(q NodeChainRequest, original NodeChainRunner) (NodeChainRunner, error) {
	if a := m.selectedGraphLocked(q.Peer); a != nil && a.completeDescriptor.SourceSHA256 == q.SourceSHA256 {
		source, ok := a.source.(NodeChainGraphSelectionSource)
		runner, capable := m.runner.(NodeChainGraphSelectionRunner)
		if !ok || !capable || q.Validate(a.completeDescriptor) != nil {
			return nil, ErrOwnership
		}
		return selectedNodeChainGraphRunner{runner, source, q.Clone(), a.completeDescriptor.Clone()}, nil
	}
	if source := m.peerSources[q.Peer]; source != nil {
		return source, nil
	}
	return original, nil
}

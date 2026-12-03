package multihoprelay

import (
	"context"
	"net/netip"
)

// Peer sources are compiled by the server from issuer-verified entry captures
// and its original independent suffix registrations. They share the Manager's
// existing listener pool, key ledger, retirement and replay guards.
type NodeChainPeerSources interface {
	NodeChainRunner
	NodeChainPrefixRunner
	IdentitySHA256() string
	ChainSources() []NodeChainDescriptor
	PrefixSources() []NodeChainPrefixDescriptor
	SelectionCatalog() NodeChainPrefixSelectionCatalog
	CurrentContext(context.Context) error
	CloseContext(context.Context) error
}

func (m *Manager) EnrolledSourceRunner() Runner { return m.runner }

// Called after revocation has joined the peer's workers and selections. Keep a
// failed data-owner close reachable so the next revocation can finish it.
func (m *Manager) retirePeerSources(ctx context.Context, peer string) error {
	m.mu.Lock()
	if !m.revokedPeers[peer] || m.leases[peer] != nil || m.prefixSelections[peer] != nil || m.prefixSelectionPending[peer] != nil {
		m.mu.Unlock()
		return ErrOwnership
	}
	source := m.peerSources[peer]
	m.mu.Unlock()
	if source == nil {
		return ctx.Err()
	}
	if err := source.CloseContext(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.revokedPeers[peer] || m.peerSources[peer] != source || m.leases[peer] != nil || m.prefixSelections[peer] != nil || m.prefixSelectionPending[peer] != nil {
		return ErrOwnership
	}
	delete(m.peerSources, peer)
	return ctx.Err()
}

func (m *Manager) RegisterPeerSources(ctx context.Context, peer netip.Addr, source NodeChainPeerSources) error {
	if ctx == nil || ctx.Err() != nil || source == nil || !proofID.MatchString(source.IdentitySHA256()) || source.CurrentContext(ctx) != nil || peer.Zone() != "" || !nodeChainPrivateAddress(PeerKey(peer)) {
		return ErrOwnership
	}
	chains, prefixes, catalog := source.ChainSources(), source.PrefixSources(), source.SelectionCatalog()
	if len(chains)+len(prefixes) > MaxPairedExits || len(chains)+len(prefixes) == 0 && catalog == nil {
		return ErrUnavailable
	}
	seen := map[string]bool{}
	for _, descriptor := range chains {
		if descriptor.Validate() != nil || descriptor.EntryNodeID != m.node || seen[descriptor.SourceSHA256] {
			return ErrOwnership
		}
		seen[descriptor.SourceSHA256] = true
	}
	for _, descriptor := range prefixes {
		if descriptor.Validate() != nil || descriptor.EntryNodeID != m.node || seen[descriptor.SourceSHA256] {
			return ErrOwnership
		}
		seen[descriptor.SourceSHA256] = true
	}
	if catalog != nil && (catalog.Reference().Validate() != nil || catalog.Reference().EntryNodeID != m.node || !proofID.MatchString(catalog.GenerationSHA256())) {
		return ErrOwnership
	}
	key := PeerKey(peer)
	m.mu.Lock()
	if m.closed || m.revokedPeers[key] {
		m.mu.Unlock()
		return ErrUnavailable
	}
	if previous := m.peerSources[key]; previous != nil && previous.IdentitySHA256() == source.IdentitySHA256() {
		m.mu.Unlock()
		return source.CloseContext(ctx)
	}
	if m.leases[key] != nil || m.prefixSelections[key] != nil || m.prefixSelectionPending[key] != nil {
		m.mu.Unlock()
		return ErrBusy
	}
	if m.peerSources == nil {
		m.peerSources = make(map[string]NodeChainPeerSources)
	}
	if len(m.peerSources) >= 256 && m.peerSources[key] == nil {
		m.mu.Unlock()
		return ErrUnavailable
	}
	previous := m.peerSources[key]
	if catalog != nil {
		runner, ok := m.runner.(NodeChainPrefixSelectionRunner)
		if !ok {
			m.mu.Unlock()
			return ErrUnavailable
		}
		m.prefixSelectionRunner = runner
	}
	m.peerSources[key] = source
	m.mu.Unlock()
	if previous != nil {
		return previous.CloseContext(ctx)
	}
	return ctx.Err()
}

func (m *Manager) closePeerSources(ctx context.Context) error {
	m.mu.Lock()
	if len(m.leases) != 0 || len(m.prefixSelectionPending) != 0 || len(m.prefixSelections) != 0 {
		m.mu.Unlock()
		return ErrBusy
	}
	sources := make([]NodeChainPeerSources, 0, len(m.peerSources))
	for _, source := range m.peerSources {
		sources = append(sources, source)
	}
	m.mu.Unlock()
	for _, source := range sources {
		if err := source.CloseContext(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (m *Manager) chainSourcesLocked(peer string) []NodeChainDescriptor {
	if source := m.peerSources[peer]; source != nil {
		return source.ChainSources()
	}
	return m.cfg.NodeChains
}
func (m *Manager) prefixSourcesLocked(peer string) []NodeChainPrefixDescriptor {
	if source := m.peerSources[peer]; source != nil {
		return source.PrefixSources()
	}
	return m.cfg.NodeChainPrefixes
}
func (m *Manager) prefixCatalogLocked(peer string) NodeChainPrefixSelectionCatalog {
	if source := m.peerSources[peer]; source != nil {
		return source.SelectionCatalog()
	}
	return m.prefixSelectionCatalog
}

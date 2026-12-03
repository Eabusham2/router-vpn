package multihoprelay

import (
	"context"
	"errors"
	"net/netip"
)

// PermitPeer is called only after the private enrollment network owner has
// restored this exact peer. Retired requests remain retired; new acquisitions
// still require the ordinary signed challenge and their own fresh identity.
func (m *Manager) PermitPeer(peer netip.Addr) error {
	if !peer.IsValid() || !peer.IsPrivate() || peer.Zone() != "" {
		return ErrOwnership
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.revokedPeers, PeerKey(peer.Unmap()))
	return nil
}

// RevokePeer cancels every owned lease/selection for one enrolled tunnel IP.
// Its tombstone precedes joining so an already-authorized queued PUT cannot
// recreate a child. Failed teardown retains ownership for a later retry.
func (m *Manager) RevokePeer(ctx context.Context, peer netip.Addr) error {
	if ctx == nil || !peer.IsValid() || !peer.IsPrivate() || peer.Zone() != "" {
		return ErrOwnership
	}
	key := PeerKey(peer.Unmap())
	m.mu.Lock()
	if m.revokedPeers == nil {
		m.revokedPeers = map[string]bool{}
	}
	m.revokedPeers[key] = true
	selections := []*nodeChainPrefixSelectionAttempt{}
	seen := map[*nodeChainPrefixSelectionAttempt]bool{}
	for _, entries := range []map[string]*nodeChainPrefixSelectionAttempt{m.prefixSelections, m.prefixSelectionPending, m.prefixSelectionAttempts} {
		for _, attempt := range entries {
			if attempt.peer == key && !seen[attempt] && !attempt.drained {
				attempt.retired = true
				attempt.cancel()
				selections = append(selections, attempt)
				seen[attempt] = true
			}
		}
	}
	err := m.stopLocked(ctx, key)
	m.mu.Unlock()
	for _, attempt := range selections {
		err = errors.Join(err, m.finishPrefixSelection(ctx, attempt))
	}
	m.mu.Lock()
	if m.leases[key] != nil || m.prefixSelections[key] != nil || m.prefixSelectionPending[key] != nil {
		err = errors.Join(err, ErrOwnership)
	}
	m.mu.Unlock()
	if err == nil && ctx.Err() == nil {
		err = m.retirePeerSources(ctx, key)
	}
	return errors.Join(err, ctx.Err())
}

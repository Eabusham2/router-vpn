package main

import (
	"context"
	"errors"
	"sync"

	"router-vpn/internal/mobilemultihop"
	"router-vpn/internal/mobiletor"
	"router-vpn/internal/windowsprotection"
)

type desktopNodeProtectionRelease interface{ Close(context.Context) error }

// This backend is selected by the native host, never by imported metadata.
// Tests model the kernel explicitly; production uses the exact BFE readers and
// target-bound release constructor. No callback may adopt a current baseline.
type desktopNodeProtectionBackend struct {
	bootstrap          func(context.Context, string) (desktopNodeRecoveryBackend, error)
	read               func(context.Context, *mobiletor.DesktopWindowsProtectionTarget) error
	prepared           func(context.Context, mobiletor.DesktopWindowsProtectionTarget) error
	running            func(context.Context, mobiletor.DesktopWindowsProtectionTarget) error
	release            func(context.Context, mobiletor.DesktopWindowsProtectionTarget) (desktopNodeProtectionRelease, error)
	recover            func(context.Context, mobiletor.DesktopWindowsProtectionTarget) (desktopNodeProtectionRelease, error)
	releaseWithBarrier func(context.Context, mobiletor.DesktopWindowsProtectionTarget, mobiletor.DesktopWindowsProtectionCommitBarrier) (desktopNodeProtectionRelease, error)
	recoverWithBarrier func(context.Context, mobiletor.DesktopWindowsProtectionTarget, mobiletor.DesktopWindowsProtectionCommitBarrier) (desktopNodeProtectionRelease, error)
}

type desktopNodeProtectionAttempt struct {
	launch          *desktopNodeLaunch
	policy          *mobilemultihop.DesktopNodePolicy
	external        *mobilemultihop.DesktopExternalPolicy
	imported        *mobilemultihop.DesktopImportedPolicy
	chain           *mobilemultihop.DesktopNodeChainPolicy
	socksChain      *mobilemultihop.DesktopNodeChainSOCKSPolicy
	connectChain    *mobilemultihop.DesktopNodeChainCONNECTPolicy
	execution       *desktopNodeChainExecutionLaunch
	candidatePrefix *mobilemultihop.DesktopNodeCandidatePreparationPolicy
	transfer        mobiletor.DesktopProtectionTransferRecord
	digest          string
	prepared        *mobiletor.DesktopWindowsProtectionTarget
	settlement      *windowsprotection.JournalRecord
	initialJournal  *windowsprotection.JournalRecord // Exact settled head before an external child is entered.
	profileRevision string
}

// The succession slot outlives each runtime directory. A restored original
// graph consumes the most recent joined trial target (A -> B -> A'), not A's
// already replaced baseline. Only exact independent readback changes the slot.
type desktopNodeProtectionSlot struct {
	mu                 sync.Mutex
	backend            desktopNodeProtectionBackend
	known              bool
	target             *mobiletor.DesktopWindowsProtectionTarget
	active             *desktopNodeProtectionAttempt
	retirement         desktopNodeProtectionRelease
	retirementPrepared bool
	generation         uint64
	binding            desktopNodeProtectionBinding
	off                *desktopNodeProtectionOff
	journal            desktopNodeProtectionJournal
	journalClosing     bool
	profileRevision    string // Exact private profile revision captured by the joined successor.
	recovery           *desktopNodeRecoveryState
}

func copyDesktopNodeProtectionTarget(target *mobiletor.DesktopWindowsProtectionTarget) *mobiletor.DesktopWindowsProtectionTarget {
	if target == nil {
		return nil
	}
	copy := *target
	return &copy
}

func (s *desktopNodeProtectionSlot) begin(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopNodePolicy) (*desktopNodeProtectionAttempt, error) {
	revision := ""
	if launch != nil && launch.ownedNode != nil {
		revision = launch.ownedNode.profileToken
	}
	return s.beginCaptured(ctx, launch, policy, nil, revision)
}

func (s *desktopNodeProtectionSlot) beginExternal(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopExternalPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	if launch == nil || launch.ownedNode != nil || launch.external == nil || launch.external.windows == nil || launch.external.windows.policy != policy || revision == "" {
		return nil, errors.New("native external protection lost its original typed host")
	}
	return s.beginCaptured(ctx, launch, nil, policy, revision)
}

func (s *desktopNodeProtectionSlot) beginCaptured(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy, external *mobilemultihop.DesktopExternalPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	return s.beginPolicyCaptured(ctx, launch, node, external, nil, revision)
}

func (s *desktopNodeProtectionSlot) beginImported(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopImportedPolicy) (*desktopNodeProtectionAttempt, error) {
	if launch == nil || launch.external != nil || launch.ownedNode == nil || launch.ownedNode.policy != nil || launch.ownedNode.imported == nil ||
		launch.ownedNode.imported.policy != policy || launch.ownedNode.profileToken == "" {
		return nil, errors.New("native imported protection lost its original typed owner")
	}
	return s.beginPolicyCaptured(ctx, launch, nil, nil, policy, launch.ownedNode.profileToken)
}

func (s *desktopNodeProtectionSlot) beginPolicyCaptured(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy,
	external *mobilemultihop.DesktopExternalPolicy, imported *mobilemultihop.DesktopImportedPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	return s.beginAllPoliciesCaptured(ctx, launch, node, external, imported, nil, revision)
}

func (s *desktopNodeProtectionSlot) beginNodeChain(ctx context.Context, launch *desktopNodeLaunch, chain *mobilemultihop.DesktopNodeChainPolicy) (*desktopNodeProtectionAttempt, error) {
	if launch == nil || launch.chain == nil || launch.chain.policy != chain || !launch.chain.hasPolicy() || !launch.chain.originalPolicyCurrent() || launch.ownedNode == nil || launch.ownedNode.chain != launch.chain ||
		launch.ownedNode.policy != nil || launch.ownedNode.imported != nil || launch.external != nil || launch.ownedNode.profileToken == "" {
		return nil, errors.New("ordered protection lost its concrete captured launch")
	}
	return s.beginAllPoliciesCaptured(ctx, launch, nil, nil, nil, chain, launch.ownedNode.profileToken)
}

func (s *desktopNodeProtectionSlot) beginAllPoliciesCaptured(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy,
	external *mobilemultihop.DesktopExternalPolicy, imported *mobilemultihop.DesktopImportedPolicy, chain *mobilemultihop.DesktopNodeChainPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	return s.beginAllPurposesCaptured(ctx, launch, node, external, imported, chain, nil, revision)
}

func (s *desktopNodeProtectionSlot) beginCandidatePrefix(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopNodeCandidatePreparationPolicy) (*desktopNodeProtectionAttempt, error) {
	if launch == nil || launch.candidatePrefix == nil || launch.candidatePrefix.policy != policy || launch.ownedNode == nil ||
		launch.ownedNode.candidatePrefix != launch.candidatePrefix || launch.ownedNode.policy != nil || launch.ownedNode.imported != nil ||
		launch.ownedNode.chain != nil || launch.chain != nil || launch.external != nil || launch.ownedNode.profileToken == "" ||
		policy == nil || launch.policyProfileID != policy.Metadata().PolicyProfileID ||
		launch.policyProfileID != launch.candidatePrefix.selection.Control.ID {
		return nil, errors.New("prefix protection lost its concrete closed launch")
	}
	return s.beginAllPurposesCaptured(ctx, launch, nil, nil, nil, nil, policy, launch.ownedNode.profileToken)
}

func (s *desktopNodeProtectionSlot) beginAllPurposesCaptured(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy,
	external *mobilemultihop.DesktopExternalPolicy, imported *mobilemultihop.DesktopImportedPolicy, chain *mobilemultihop.DesktopNodeChainPolicy,
	prefix *mobilemultihop.DesktopNodeCandidatePreparationPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	return s.beginConcretePurposesCaptured(ctx, launch, node, external, imported, chain, nil, prefix, revision)
}
func (s *desktopNodeProtectionSlot) beginNodeChainSOCKS(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopNodeChainSOCKSPolicy) (*desktopNodeProtectionAttempt, error) {
	if launch == nil || launch.chain == nil || !launch.chain.hasPolicy() || launch.chain.socksPolicy != policy || !launch.chain.originalPolicyCurrent() ||
		launch.ownedNode == nil || launch.ownedNode.chain != launch.chain || launch.external != nil || launch.candidatePrefix != nil || launch.ownedNode.profileToken == "" {
		return nil, errors.New("typed ordered protection lost its original retained launch")
	}
	return s.beginConcretePurposesCaptured(ctx, launch, nil, nil, nil, nil, policy, nil, launch.ownedNode.profileToken)
}
func (s *desktopNodeProtectionSlot) beginConcretePurposesCaptured(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy,
	external *mobilemultihop.DesktopExternalPolicy, imported *mobilemultihop.DesktopImportedPolicy, chain *mobilemultihop.DesktopNodeChainPolicy,
	socksChain *mobilemultihop.DesktopNodeChainSOCKSPolicy, prefix *mobilemultihop.DesktopNodeCandidatePreparationPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	return s.beginConcretePurposesCapturedWithCONNECT(ctx, launch, node, external, imported, chain, socksChain, nil, prefix, revision)
}

func (s *desktopNodeProtectionSlot) beginNodeChainCONNECT(ctx context.Context, launch *desktopNodeLaunch, policy *mobilemultihop.DesktopNodeChainCONNECTPolicy) (*desktopNodeProtectionAttempt, error) {
	if policy == nil || launch == nil || launch.chain == nil || !launch.chain.hasPolicy() || launch.chain.connectPolicy != policy || !launch.chain.originalPolicyCurrent() ||
		launch.ownedNode == nil || launch.ownedNode.chain != launch.chain || launch.ownedNode.policy != nil || launch.ownedNode.imported != nil ||
		launch.ownedNode.candidatePrefix != nil || launch.external != nil || launch.candidatePrefix != nil || launch.ownedNode.profileToken == "" {
		return nil, errors.New("CONNECT protection lost its original retained launch")
	}
	return s.beginConcretePurposesCapturedWithCONNECT(ctx, launch, nil, nil, nil, nil, nil, policy, nil, launch.ownedNode.profileToken)
}

func (s *desktopNodeProtectionSlot) beginConcretePurposesCapturedWithCONNECT(ctx context.Context, launch *desktopNodeLaunch, node *mobilemultihop.DesktopNodePolicy,
	external *mobilemultihop.DesktopExternalPolicy, imported *mobilemultihop.DesktopImportedPolicy, chain *mobilemultihop.DesktopNodeChainPolicy,
	socksChain *mobilemultihop.DesktopNodeChainSOCKSPolicy, connectChain *mobilemultihop.DesktopNodeChainCONNECTPolicy,
	prefix *mobilemultihop.DesktopNodeCandidatePreparationPolicy, revision string) (*desktopNodeProtectionAttempt, error) {
	if socksChain != nil && (launch == nil || launch.chain == nil || !launch.chain.hasPolicy() || launch.chain.socksPolicy != socksChain || !launch.chain.originalPolicyCurrent()) {
		return nil, errors.New("typed protection transfer replaced its original launch policy")
	}
	if connectChain != nil && (launch == nil || launch.chain == nil || !launch.chain.hasPolicy() || launch.chain.connectPolicy != connectChain || !launch.chain.originalPolicyCurrent()) {
		return nil, errors.New("CONNECT protection transfer replaced its original launch policy")
	}
	selection, err := desktopProtectionSelectionForConcretePurposesWithCONNECT(node, external, imported, chain, socksChain, connectChain, prefix)
	var execution *desktopNodeChainExecutionLaunch
	if launch != nil && launch.chain != nil && launch.chain.execution != nil {
		execution = launch.chain.execution
		if desktopNodeChainConcretePolicyCount(chain, socksChain, connectChain) != 1 || chain != launch.chain.policy || connectChain != launch.chain.connectPolicy || socksChain != launch.chain.socksPolicy || node != nil || external != nil || imported != nil || prefix != nil || execution.bound(launch) != nil {
			return nil, errors.New("execution protection lost its exclusive original source and preparation")
		}
		selection, err = desktopNodeChainExecutionProtectionSelection(execution)
	}
	if s == nil || ctx == nil || ctx.Err() != nil || launch == nil || err != nil || (chain != nil || socksChain != nil || connectChain != nil) != (launch.chain != nil) ||
		(prefix != nil) != (launch.candidatePrefix != nil) {
		return nil, errors.Join(err, errors.New("native protection transfer has no captured launch"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil || s.retirement != nil || s.off != nil || s.journalClosing ||
		s.backend.bootstrap != nil && (s.recovery == nil || !s.recovery.ready || s.journal == nil) || s.backend.read == nil || s.backend.prepared == nil || s.backend.release == nil {
		return nil, errors.New("native protection still belongs to an active or retiring attempt")
	}
	expected := copyDesktopNodeProtectionTarget(s.target)
	// For a newly allocated slot, nil is an explicit expectation, never a
	// request to discover or adopt whatever a previous controller left behind.
	if err := s.backend.read(ctx, expected); err != nil || ctx.Err() != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	transfer := mobiletor.DesktopProtectionTransferRecord{Schema: 1, Kind: "routervpn-windows-protection-transfer-v1",
		SessionID: selection.session, SourceSHA256: selection.source, ConfigSHA256: selection.config, Policy: selection.policy, Predecessor: expected}
	digest, err := mobiletor.DesktopProtectionTransferRecordSHA256(transfer)
	if err != nil {
		return nil, err
	}
	attempt := &desktopNodeProtectionAttempt{launch: launch, policy: node, external: external, imported: imported, chain: chain, socksChain: socksChain, connectChain: connectChain, execution: execution, candidatePrefix: prefix, transfer: transfer, digest: digest, profileRevision: revision}
	if external != nil && s.journal != nil {
		selection, err := s.journal.Snapshot(ctx)
		head := selection.Record
		if err != nil || selection.Incomplete || head.Validate() != nil || head.Phase != "settled" || head.Committed.Engine != nil ||
			(head.Committed.Target == nil) != (expected == nil) || expected != nil && *head.Committed.Target != *expected {
			return nil, errors.Join(err, errors.New("native external transfer lost its exact joined journal predecessor"))
		}
		copy, err := copyDesktopNodeJournalRecord(head)
		if err != nil {
			return nil, err
		}
		attempt.initialJournal = &copy
	}
	if err := s.advanceGenerationLocked(); err != nil {
		return nil, err
	}
	s.known, s.active = true, attempt
	return attempt, nil
}

func (s *desktopNodeProtectionSlot) provePrepared(ctx context.Context, attempt *desktopNodeProtectionAttempt, target mobiletor.DesktopWindowsProtectionTarget, current func() bool) error {
	if s == nil || ctx == nil || ctx.Err() != nil || attempt == nil || current == nil || !current() || target.Validate() != nil {
		return errors.New("native protection handoff lost its current process or capture")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.provePreparedLocked(ctx, attempt, target, current)
}

func (s *desktopNodeProtectionSlot) provePreparedLocked(ctx context.Context, attempt *desktopNodeProtectionAttempt, target mobiletor.DesktopWindowsProtectionTarget, current func() bool) error {
	selection, err := attempt.selection()
	if s.active != attempt || err != nil {
		return errors.Join(err, errors.New("native protection handoff belongs to another attempt"))
	}
	if target.Capture.SessionID != selection.session || target.Capture.SourceSHA256 != selection.source || target.Policy != selection.policy ||
		attempt.prepared != nil && *attempt.prepared != target {
		return errors.New("native protection handoff substituted its exact target")
	}
	if err := s.backend.prepared(ctx, target); err != nil || ctx.Err() != nil || !current() {
		return errors.Join(err, ctx.Err(), errors.New("native protection handoff did not retain its proved owner"))
	}
	attempt.prepared = copyDesktopNodeProtectionTarget(&target)
	return nil
}

// finish joins the exact child and its Job before consulting the retired BFE
// expectation. A private receipt or process-exit observation alone is never
// sufficient. On any error the same attempt and workspace remain owned.
func (s *desktopNodeProtectionSlot) finish(ctx context.Context, attempt *desktopNodeProtectionAttempt, record mobiletor.DesktopProtectionRetirementRecord, join func(context.Context) error) error {
	if s == nil || ctx == nil || ctx.Err() != nil || attempt == nil || join == nil {
		return errors.New("native protection retirement lost its captured child")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	selection, selectionErr := attempt.selection()
	if s.active != attempt || selectionErr != nil || record.Validate(attempt.transfer) != nil {
		return errors.Join(selectionErr, errors.New("native protection retirement belongs to another attempt"))
	}
	target := copyDesktopNodeProtectionTarget(record.Target)
	if attempt.prepared != nil && (target == nil || *target != *attempt.prepared) {
		return errors.New("admitted native protection did not retain its proved successor")
	}
	if err := join(ctx); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	if err := s.backend.read(ctx, target); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	if err := s.settleJournalLocked(ctx, attempt, target); err != nil {
		return err
	}
	if err := s.advanceGenerationLocked(); err != nil {
		return err
	}
	if target == nil {
		s.binding = desktopNodeProtectionBinding{}
		s.profileRevision = ""
	} else if target.Capture.SessionID == selection.session && target.Capture.SourceSHA256 == selection.source {
		// A failed trial may return its unchanged predecessor. Only a proved
		// successor acquires the new profile/source binding.
		s.binding = desktopNodeProtectionBinding{ProfileID: selection.profileID, SourceSHA256: selection.source}
		s.profileRevision = attempt.profileRevision
	}
	s.target, s.active, s.known = target, nil, true
	return nil
}

// A failed process creation can be discarded only after exact child/Job join
// and proof that the original expected baseline is unchanged. A committed or
// unknown successor cannot be disguised as an unstarted launch.
func (s *desktopNodeProtectionSlot) abandonUnchanged(ctx context.Context, attempt *desktopNodeProtectionAttempt, join func(context.Context) error) error {
	if s == nil || ctx == nil || ctx.Err() != nil || attempt == nil || join == nil {
		return errors.New("native protection has no captured failed launch")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != attempt || attempt.prepared != nil {
		return errors.New("native protection cannot discard an admitted or foreign attempt")
	}
	if err := join(ctx); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	expected := copyDesktopNodeProtectionTarget(attempt.transfer.Predecessor)
	if err := s.backend.read(ctx, expected); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	if err := s.settleJournalLocked(ctx, attempt, expected); err != nil {
		return err
	}
	if err := s.advanceGenerationLocked(); err != nil {
		return err
	}
	s.target, s.active, s.known = expected, nil, true
	return nil
}

func (s *desktopNodeProtectionSlot) release(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("native protection release has no current capture")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseLocked(ctx)
}

// Caller retains the original slot lock across its capture check and release.
func (s *desktopNodeProtectionSlot) releaseLocked(ctx context.Context) error {
	if !s.known || s.active != nil || s.off != nil || s.backend.read == nil || s.backend.release == nil {
		return errors.New("native protection is still active or unknown")
	}
	if _, durable := s.retirement.(*desktopNodeJournalRelease); durable || s.journal != nil && s.target != nil {
		return s.releaseJournalLocked(ctx)
	}
	if s.target == nil {
		if s.retirement != nil {
			return errors.New("native protection retirement lost its exact target")
		}
		if err := s.backend.read(ctx, nil); err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		return s.closeEmptyJournalLocked(ctx)
	}
	target := *s.target
	if s.retirement != nil && !s.retirementPrepared {
		// A constructor can return an unarmed partial native owner. Its Close
		// joins entered work but deliberately preserves the original baseline.
		// Retain that exact owner until both join and unchanged-target proof
		// succeed; only then may this retry prepare a fresh exact release.
		if err := s.retirement.Close(ctx); err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if err := s.backend.read(ctx, &target); err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		s.retirement, s.retirementPrepared = nil, false
	}
	if s.retirement == nil {
		owner, err := s.backend.release(ctx, target)
		if owner != nil {
			s.retirement = owner
			// The constructor's result is authoritative. Cancellation after a
			// successful return does not turn its armed owner into a partial one.
			s.retirementPrepared = err == nil
		}
		if err != nil || ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		if owner == nil {
			return errors.New("native protection release did not retain its operation")
		}
	}
	if err := s.retirement.Close(ctx); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	var expected *mobiletor.DesktopWindowsProtectionTarget
	if target.Policy == "always" {
		expected = copyDesktopNodeProtectionTarget(&target)
	}
	if err := s.backend.read(ctx, expected); err != nil || ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}
	if err := s.advanceGenerationLocked(); err != nil {
		return err
	}
	if expected == nil {
		s.binding = desktopNodeProtectionBinding{}
		s.profileRevision = ""
	}
	s.target, s.retirement, s.retirementPrepared = expected, nil, false
	return nil
}

func (s *desktopNodeProtectionSlot) retained() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active != nil || s.retirement != nil || s.target != nil || s.off != nil || s.journal != nil
}

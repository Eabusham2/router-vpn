package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobiletor"
)

// Running health cannot reuse the prepared handoff reader: that reader must
// reject every dynamic permit before the native TUN is activated. Keep the
// accepted target and generation locked while the running observer reads BFE.
func (s *desktopNodeProtectionSlot) observeRunning(ctx context.Context, attempt *desktopNodeProtectionAttempt, generation uint64, target mobiletor.DesktopWindowsProtectionTarget) error {
	if s == nil || attempt == nil || ctx == nil || target.Validate() != nil {
		return errors.New("native Router proof has no captured running protection")
	}
	if err := desktopnetwork.LockContext(ctx, &s.mu); err != nil {
		return err
	}
	defer s.mu.Unlock()
	if s.generation != generation || s.active != attempt || s.retirement != nil || s.off != nil ||
		attempt.prepared == nil || *attempt.prepared != target || s.backend.running == nil {
		return errors.New("native Router proof changed its active protection generation")
	}
	return errors.Join(s.backend.running(ctx, target), ctx.Err())
}

// Each boundary waits for a newly observed heartbeat from the original native
// process. Native publication checks its retained TUN, physical broker and WFP
// policy owner; a stopped owner or an old ready/status file cannot refresh it.
func (a *app) observeDesktopOwnedNodeHealthHeartbeat(parent context.Context, launch *desktopNodeLaunch) error {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	after := time.Now().UnixMilli()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := a.readDesktopOwnedNodeReadyContext(ctx, launch, false); err != nil {
			return err
		}
		live, err := readDesktopNodeMTUContext(ctx, launch)
		if err != nil {
			return err
		}
		if live.Heartbeat > time.Now().UnixMilli() {
			return errors.New("native Router health heartbeat is ahead of its observation")
		}
		if live.Heartbeat > after {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// The owned graph already captured and validated its private node, credentials
// and selected DNS. Its HTTP proof must not reopen today's saved WG bundle or
// borrow another node's global fallback URL during SMART/Speed Lab restoration.
// The native DNS/TUN receipt and the same active protection generation bracket
// the real HTTP exchange; neither a source ID nor a historical receipt is proof.
func (a *app) testDesktopOwnedNodeHealth(parent, operation context.Context, profile common.RouterProfile, launch *desktopNodeLaunch) (time.Duration, error) {
	if a == nil || parent == nil || parent.Err() != nil || launch == nil || launch.ownedNode == nil {
		return 0, errors.New("native Router proof has no captured connection")
	}
	owned := launch.ownedNode
	if owned.policy == nil || owned.policy.Validate() != nil || owned.slot == nil || owned.attempt == nil ||
		desktopOwnedNodeProfileToken(profile) != owned.profileToken {
		return 0, errors.New("native Router proof changed its captured profile")
	}
	original := owned.policy.OriginalProfile()
	if original == nil {
		return 0, errors.New("native Router proof lost its sealed original graph")
	}
	source, err := original.LaunchInput()
	if err != nil || validateDesktopOwnedNodeSourceProfile(profile, launch.endpoint, source) != nil {
		return 0, errors.Join(err, errors.New("native Router proof belongs to another sealed source"))
	}
	var envelope struct {
		ProfileJSON string `json:"profile_json"`
	}
	var captured common.RouterProfile
	if json.Unmarshal([]byte(source), &envelope) != nil || json.Unmarshal([]byte(envelope.ProfileJSON), &captured) != nil {
		return 0, errors.New("native Router proof cannot recover its original private profile")
	}
	node := owned.policy.Metadata().NodeID
	if !common.ValidNodeProofID(node) || node != captured.NodeProofID || captured.ID != launch.profileID {
		return 0, errors.New("native Router proof changed its original node identity")
	}
	if strings.TrimSpace(captured.PathProbeURL) == "" {
		captured.PathProbeURL = strings.TrimRight(captured.RouterAPI, "/") + "/health"
	}
	slot := owned.slot
	slot.mu.Lock()
	generation := slot.generation
	target := copyDesktopNodeProtectionTarget(owned.attempt.prepared)
	slot.mu.Unlock()
	if target == nil {
		return 0, errors.New("native Router proof preceded its accepted protection target")
	}
	current := func() error {
		if err := a.checkCapturedConnectionOperation(operation); err != nil {
			return err
		}
		if err := parent.Err(); err != nil {
			return err
		}
		if err := a.observeDesktopOwnedNodeHealthHeartbeat(parent, launch); err != nil {
			return err
		}
		if err := slot.observeRunning(parent, owned.attempt, generation, *target); err != nil {
			return err
		}
		if _, err := a.readDesktopOwnedNodeReadyContext(parent, launch, false); err != nil {
			return err
		}
		return a.checkCapturedConnectionOperation(operation)
	}
	if err := current(); err != nil {
		return 0, err
	}
	elapsed, err := a.testHealthContextWithProof(parent, captured, func(body []byte) error { return validateCapturedNodeProof(node, body) })
	if ownershipErr := current(); ownershipErr != nil {
		return 0, errors.Join(err, ownershipErr)
	}
	return elapsed, err
}

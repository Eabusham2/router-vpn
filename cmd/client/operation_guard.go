package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
)

type internalMutationContextKey struct{}

var errConnectionOperationCancelled = errors.New("connection request was cancelled before it could adopt a runtime")

func withInternalMutationContext(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), internalMutationContextKey{}, true))
}

func hasInternalMutationContext(r *http.Request) bool {
	value, _ := r.Context().Value(internalMutationContextKey{}).(bool)
	return value
}

func (a *app) beginNodeBoundOperation() (func(), error) {
	if !a.operationMu.TryLock() {
		return nil, errors.New("another AI-Board-VPN connection or settings transaction is already in progress")
	}
	if a.controllerClosing() {
		a.operationMu.Unlock()
		return nil, errControllerClosing
	}
	if err := a.guardProfileLoadPendingContext(context.Background()); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	if err := a.guardDesktopProtectionOffPending(); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	if err := guardViaEntryDecision(a); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	return a.operationMu.Unlock, nil
}

func (a *app) beginMutationOperation(r *http.Request) (func(), error) {
	return a.beginProtectionAwareMutationOperation(r, false)
}

func (a *app) beginProtectionAwareMutationOperation(r *http.Request, allowOffRetry bool) (func(), error) {
	if err := desktopnetwork.LockContext(r.Context(), &a.mu); err != nil {
		return nil, err
	}
	closing := a.controllerClosingLocked()
	a.mu.Unlock()
	if closing {
		return nil, errControllerClosing
	}
	// Internal callers inherit no general exemption from a durable UI Load.
	// Only the coordinator's exact private permit may validate its own plan.
	if err := a.guardProfileLoadPendingContext(r.Context()); err != nil {
		return nil, err
	}
	if hasInternalMutationContext(r) && !allowOffRetry {
		if err := a.guardSessionDNSStopPending(r.Context()); err != nil {
			return nil, err
		}
		if err := a.guardDesktopProtectionOffPending(r.Context()); err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	if !a.operationMu.TryLock() {
		return nil, errors.New("another AI-Board-VPN connection or settings transaction is already in progress")
	}
	if err := desktopnetwork.LockContext(r.Context(), &a.mu); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	closing = a.controllerClosingLocked()
	busy := profileSettingsBusy(a.state.Connected, a.state.Phase)
	a.mu.Unlock()
	if closing {
		a.operationMu.Unlock()
		return nil, errControllerClosing
	}
	if busy {
		a.operationMu.Unlock()
		return nil, errors.New("disconnect and wait for AI-Board-VPN to become fully idle before changing session or profile state")
	}
	if !allowOffRetry {
		if err := a.guardSessionDNSStopPending(r.Context()); err != nil {
			a.operationMu.Unlock()
			return nil, err
		}
		if err := a.guardDesktopProtectionOffPending(r.Context()); err != nil {
			a.operationMu.Unlock()
			return nil, err
		}
	}
	if err := guardViaEntryDecisionContext(r.Context(), a); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	if err := a.guardProfileLoadPendingContext(r.Context()); err != nil {
		a.operationMu.Unlock()
		return nil, err
	}
	return a.operationMu.Unlock, nil
}

func preflightPrivateConnectionRuntime() error {
	return preflightPrivateConnectionRuntimeContext(context.Background())
}

func preflightPrivateConnectionRuntimeContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("private connection preparation requires its original caller")
	}
	root := filepath.Clean(getenv("HOMEVPN_ROOT", "/opt/router-vpn-client"))
	for _, category := range []string{
		"native-node",
		"native-standard-exit",
		"native-multihop",
		"openvpn-standard-exit",
		"tor-bridge",
	} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := privateRuntimeBase(root, category); err != nil {
			return fmt.Errorf("private connection runtime %s is unsafe: %w", category, err)
		}
	}
	return ctx.Err()
}

func (a *app) beginConnectionOperation() (context.Context, func(), error) {
	return a.beginConnectionOperationContext(context.Background())
}

func (a *app) beginConnectionOperationContext(caller context.Context) (context.Context, func(), error) {
	if caller == nil || caller.Err() != nil {
		return nil, nil, errors.New("connection admission requires its original live caller")
	}
	// An explicit Connect supersedes delayed startup even when its own
	// preflight fails. Startup enters the shared transaction directly so it
	// does not cancel the intent that it is about to execute.
	cancelPendingStartupPolicy(a)
	return a.beginConnectionTransactionContext(caller)
}

func (a *app) beginConnectionTransaction() (context.Context, func(), error) {
	return a.beginConnectionTransactionContext(context.Background())
}

func (a *app) beginConnectionTransactionContext(caller context.Context) (context.Context, func(), error) {
	if a == nil || caller == nil || caller.Err() != nil {
		return nil, nil, errors.New("connection transaction requires its original live caller")
	}
	if !a.operationMu.TryLock() {
		return nil, nil, errors.New("another AI-Board-VPN connection or settings transaction is already in progress")
	}
	return a.beginOwnedConnectionTransaction(caller)
}

// The caller transfers operationMu ownership; every failure releases it and
// success returns the ordinary connection finish function.
func (a *app) beginOwnedConnectionTransaction(caller context.Context) (context.Context, func(), error) {
	if err := a.guardProfileLoadPendingContext(caller); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	if err := desktopnetwork.LockContext(caller, &a.mu); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	closing := a.controllerClosingLocked()
	busy := profileSettingsBusy(a.state.Connected, a.state.Phase)
	a.mu.Unlock()
	if closing {
		a.operationMu.Unlock()
		return nil, nil, errControllerClosing
	}
	if busy {
		a.operationMu.Unlock()
		return nil, nil, errors.New("AI-Board-VPN is connected or transitioning; disconnect before starting another connection")
	}
	if err := a.guardSessionDNSStopPending(caller); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	if err := a.guardDesktopProtectionOffPending(caller); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	if err := guardViaEntryDecisionContext(caller, a); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	deviceMTU, err := captureDeviceMTUPolicy(a)
	if err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}

	// Validate/create every secret-bearing desktop runtime root before recording
	// Phase=requested or starting any helper. A poisoned run/ tree therefore
	// fails closed without changing connection state or touching the network.
	if err := preflightPrivateConnectionRuntimeContext(caller); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}

	// Public Stop may reserve its DNS fence without operationMu. Recheck that
	// fence atomically with app state after preflight and before publishing the
	// new connection context, under the established tracker -> app lock order.
	if err := invalidateDesktopDNSResultsContext(caller, a); err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	releasePublication, err := a.lockConnectionPublicationContext(caller)
	if err != nil {
		a.operationMu.Unlock()
		return nil, nil, err
	}
	if a.controllerClosingLocked() || profileSettingsBusy(a.state.Connected, a.state.Phase) {
		releasePublication()
		a.operationMu.Unlock()
		return nil, nil, errors.New("AI-Board-VPN state changed while validating private connection runtime")
	}
	if err := deviceMTU.current(); err != nil {
		releasePublication()
		a.operationMu.Unlock()
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.WithValue(caller, deviceMTUContextKey{}, deviceMTU))
	a.connectionContext = ctx
	a.deviceMTU = deviceMTU
	a.connectionCancel = cancel
	a.connectionCancelIntent = nil
	a.state.Phase = "requested"
	releasePublication()
	finish := func() {
		cancel()
		a.mu.Lock()
		if a.connectionContext == ctx {
			a.connectionContext = nil
			a.connectionCancel = nil
			if a.connectionCancelIntent == ctx {
				a.connectionCancelIntent = nil
			}
			if !a.state.Connected && a.state.Phase == "requested" {
				a.state.Phase = "off"
			}
		}
		a.mu.Unlock()
		a.operationMu.Unlock()
	}
	return ctx, finish, nil
}

func (a *app) connectionOperationContextOrBackground() context.Context {
	a.mu.Lock()
	ctx := a.connectionContext
	a.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (a *app) checkConnectionOperation() error {
	if a.controllerClosing() {
		return errConnectionOperationCancelled
	}
	if err := a.connectionOperationContextOrBackground().Err(); err != nil {
		return errConnectionOperationCancelled
	}
	return nil
}

func (a *app) cancelConnectionOperation() {
	// Disconnect also means “do not auto-connect a moment later.” Cancel the
	// delayed startup policy before cancelling any transaction that has already
	// begun, closing both sides of the startup-timer race.
	cancelPendingStartupPolicy(a)
	cancelViaEntryOperation(a)
	a.cancelDesktopNodeRecovery()
	a.mu.Lock()
	cancel := a.connectionCancel
	if cancel != nil && a.connectionContext != nil {
		// Record intent before releasing the app lock. Final native adoption
		// must not win the interval before the original cancel function runs.
		a.connectionCancelIntent = a.connectionContext
	}
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func cloneStrings(values []string) []string {
	return append([]string(nil), values...)
}

func cloneRouterProfile(source common.RouterProfile) common.RouterProfile {
	return common.CloneRouterProfile(source)
}

func cloneRouterProfileStore(store common.RouterProfileStore) common.RouterProfileStore {
	cloned := store
	if store.Profiles == nil {
		cloned.Profiles = nil
		return cloned
	}
	cloned.Profiles = make([]common.RouterProfile, len(store.Profiles))
	for i := range store.Profiles {
		cloned.Profiles[i] = cloneRouterProfile(store.Profiles[i])
	}
	return cloned
}

func (a *app) rollbackProfilesLocked(previous common.RouterProfileStore) {
	a.profiles = cloneRouterProfileStore(previous)
}

func (a *app) ownsConnectionRuntime(cmd *exec.Cmd) bool {
	a.mu.Lock()
	owned := cmd != nil && a.cmd == cmd
	a.mu.Unlock()
	return owned
}

// Claim only while this exact child remains current. A separate owner read and
// TryLock lets an old monitor acquire the transaction after Disconnect, briefly
// rejecting the replacement's Startup Last or profile action. TryLock cannot
// block while holding a.mu, preserving the transaction lock order.
func (a *app) claimRuntimeMonitorOperation(command *exec.Cmd) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if command == nil || a.cmd != command {
		return nil, false
	}
	if !a.operationMu.TryLock() {
		return nil, true
	}
	return a.operationMu.Unlock, true
}

func (a *app) stopOwnedConnectionRuntime(cmd *exec.Cmd) error {
	if a.ownsConnectionRuntime(cmd) {
		return a.stopMode()
	}
	return nil
}

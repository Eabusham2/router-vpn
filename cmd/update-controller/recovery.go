package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (c *controller) rollbackComposePath() string {
	return c.statePath + ".rollback-compose"
}

func (c *controller) saveRollbackCompose(previous, from string) error {
	from = strings.TrimSpace(from)
	if !shaRE.MatchString(from) {
		return fmt.Errorf("previous Portainer stack does not resolve to one exact SHA: %q", from)
	}
	if len(previous) == 0 || len(previous) > maxCompose {
		return errors.New("previous Portainer compose is empty or oversized")
	}
	if actual := composeSHA(previous); actual != from {
		return fmt.Errorf("previous compose identity changed while snapshotting: got %s want %s", actual, from)
	}
	// The stale-snapshot slot is cleared before the transaction enters applying.
	// Once applying has started, an unexpected snapshot is ambiguous recovery
	// evidence and must never be overwritten by a later save attempt.
	if _, err := os.Lstat(c.rollbackComposePath()); err == nil {
		return errors.New("rollback snapshot unexpectedly exists after update transaction started")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect rollback snapshot slot: %w", err)
	}
	if err := atomicWriteUpdaterPrivate(c.rollbackComposePath(), []byte(previous)); err != nil {
		return fmt.Errorf("persist previous exact compose snapshot: %w", err)
	}
	return nil
}

func (c *controller) loadRollbackCompose(expected string) (string, error) {
	expected = strings.TrimSpace(expected)
	if !shaRE.MatchString(expected) {
		return "", fmt.Errorf("rollback requires an exact previous SHA, got %q", expected)
	}
	body, err := readUpdaterPrivate(c.rollbackComposePath(), maxCompose)
	if err != nil {
		return "", fmt.Errorf("read previous exact compose snapshot: %w", err)
	}
	previous := string(body)
	if len(previous) == 0 || len(previous) > maxCompose {
		return "", errors.New("previous exact compose snapshot is empty or oversized")
	}
	if actual := composeSHA(previous); actual != expected {
		return "", fmt.Errorf("rollback snapshot exact-SHA mismatch: got %s want %s", actual, expected)
	}
	return previous, nil
}

func (c *controller) clearRollbackCompose() error {
	path := c.rollbackComposePath()
	before, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := validateUpdaterPrivateFile(path, maxCompose); err != nil {
		return err
	}
	if err := atomicWriteUpdaterPrivateTargetUnchanged(path, before); err != nil {
		return fmt.Errorf("rollback snapshot changed before cleanup: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func (c *controller) clearTerminalRollbackSnapshot(state updateState) error {
	path := c.rollbackComposePath()
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect terminal rollback snapshot: %w", err)
	}
	if state.Status != "complete" && state.Status != "failed" {
		return fmt.Errorf("rollback snapshot exists while update state is %q; refusing unattributed cleanup", state.Status)
	}
	if !shaRE.MatchString(strings.TrimSpace(state.FromSHA)) {
		return errors.New("terminal update retained a rollback snapshot without an exact from_sha")
	}
	if _, err := c.loadRollbackCompose(state.FromSHA); err != nil {
		return fmt.Errorf("terminal rollback snapshot is not attributable to state from_sha %s: %w", state.FromSHA, err)
	}
	return c.clearRollbackCompose()
}

func (c *controller) persistRecoveryState(status, from, target, message string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.persistStateLocked(status, from, target, message)
}

func exactComposeIdentity(content, expected string) bool {
	expected = strings.TrimSpace(expected)
	return shaRE.MatchString(expected) && composeSHA(content) == expected
}

// restorePreviousStack is the only path that may declare rollback complete. It
// reloads the private exact compose snapshot, first recognizes an already
// restored+healthy stack (important after a terminal-state persistence failure),
// otherwise asks Portainer to restore the snapshot, waits for the full core
// health contract, and finally proves the exact prior SHA again.
func (c *controller) restorePreviousStack(stack stackInfo, from string, timeout time.Duration) error {
	previous, err := c.loadRollbackCompose(from)
	if err != nil {
		return err
	}

	// A previous recovery attempt may already have restored Portainer before the
	// controller failed to persist terminal state. Do not redeploy a healthy
	// exact prior stack merely to rediscover that fact on restart.
	if current, currentErr := c.stackFile(stack); currentErr == nil && exactComposeIdentity(current, from) {
		if healthErr := c.waitCoreHealthy(stack, timeout); healthErr == nil {
			return nil
		}
	}

	if err := c.putStack(stack, previous); err != nil {
		return fmt.Errorf("restore previous Portainer stack: %w", err)
	}
	if err := c.waitCoreHealthy(stack, timeout); err != nil {
		return fmt.Errorf("restored stack failed health verification: %w", err)
	}
	current, err := c.stackFile(stack)
	if err != nil {
		return fmt.Errorf("read restored Portainer stack identity: %w", err)
	}
	if !exactComposeIdentity(current, from) {
		return fmt.Errorf("rollback health passed but Portainer compose is %s, expected %s", composeSHA(current), from)
	}
	return nil
}

// rollbackAfterDeploymentFailure is used after a Portainer mutation may have
// started. Terminal failed is written only after the exact prior stack is back,
// healthy, and identity-proved. If restoration fails, durable status remains
// rolling-back so a restarted controller retries recovery.
func (c *controller) rollbackAfterDeploymentFailure(stack stackInfo, from, target string, cause error) error {
	message := cause.Error()
	stateErr := c.persistRecoveryState("rolling-back", from, target, message)
	rollbackErr := c.restorePreviousStack(stack, from, 120*time.Second)
	if rollbackErr != nil {
		recoveryMessage := fmt.Sprintf("target failed (%v); rollback remains incomplete (%v)", cause, rollbackErr)
		if stateErr != nil {
			recoveryMessage += fmt.Sprintf("; rolling-back state persistence failed (%v)", stateErr)
		}
		if err := c.persistRecoveryState("rolling-back", from, target, recoveryMessage); err != nil {
			recoveryMessage += fmt.Sprintf("; recovery-state refresh failed (%v)", err)
		}
		return errors.New(recoveryMessage)
	}
	terminal := fmt.Errorf("target failed and prior exact stack %s was restored and health-verified: %w", from, cause)
	if stateErr != nil {
		terminal = fmt.Errorf("%v; initial rolling-back state persistence failed (%v)", terminal, stateErr)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.persistStateLocked("failed", from, target, terminal.Error()); err != nil {
		return fmt.Errorf("%v; prior stack is restored but terminal failed state could not be persisted: %w", terminal, err)
	}
	if err := c.clearRollbackCompose(); err != nil {
		// A stale validated private snapshot is safe to retain. Do not turn a
		// proven rollback into a false failure merely because cleanup failed.
		return fmt.Errorf("%v; rollback snapshot cleanup deferred: %w", terminal, err)
	}
	return terminal
}

func (c *controller) completeRecoveredUpdate(state updateState, message string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.persistStateLocked("complete", state.FromSHA, state.TargetSHA, message); err != nil {
		return err
	}
	if err := c.clearRollbackCompose(); err != nil {
		return fmt.Errorf("update is complete but rollback snapshot cleanup failed: %w", err)
	}
	return nil
}

// reconcileRecovery is intentionally conservative. Any interrupted applying
// state with a captured prior SHA is restored unconditionally; an interrupted
// finalizing state is accepted only when Portainer is already one exact target
// SHA and the full health contract succeeds. Otherwise it rolls back.
func (c *controller) reconcileRecovery() error {
	c.mu.Lock()
	state := c.state
	if state.Status == "idle" || state.Status == "complete" || state.Status == "failed" {
		// Terminal cleanup is retryable after restart, but only when any retained
		// rollback snapshot is provably the snapshot named by terminal from_sha.
		// Idle state has no attributable prior SHA, so an unexpected snapshot
		// blocks rather than being silently discarded.
		defer c.mu.Unlock()
		return c.clearTerminalRollbackSnapshot(state)
	}
	c.mu.Unlock()

	if state.Status == "applying" && state.FromSHA == "" {
		// The first applying checkpoint is written before stack discovery or any
		// Portainer PUT. An empty from_sha therefore proves deployment had not
		// reached the mutation boundary, so Portainer configuration is not needed
		// to close this interrupted transaction truthfully.
		return c.persistRecoveryState("failed", "", state.TargetSHA, "update controller restarted before Portainer deployment began")
	}

	configured, reason := c.configured()
	if !configured {
		return fmt.Errorf("cannot reconcile %s update: %s", state.Status, reason)
	}
	if !shaRE.MatchString(state.FromSHA) || !shaRE.MatchString(state.TargetSHA) {
		return errors.New("interrupted update state lacks exact rollback/target identity")
	}
	stack, err := c.findStack()
	if err != nil {
		return err
	}

	if state.Status == "finalizing" {
		current, err := c.stackFile(stack)
		if err == nil && exactComposeIdentity(current, state.TargetSHA) {
			if healthErr := c.waitCoreHealthy(stack, 60*time.Second); healthErr == nil {
				return c.completeRecoveredUpdate(state, "exact-SHA update completed after update-controller restart")
			}
		}
		return c.rollbackAfterDeploymentFailure(stack, state.FromSHA, state.TargetSHA, errors.New("finalizing update could not prove one healthy exact target after restart"))
	}

	if state.Status == "applying" || state.Status == "rolling-back" {
		return c.rollbackAfterDeploymentFailure(stack, state.FromSHA, state.TargetSHA, fmt.Errorf("update controller restarted during %s", state.Status))
	}
	return fmt.Errorf("unsupported interrupted update status %q", state.Status)
}

//go:build windows

package mobiletor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

// DesktopWindowsProtectionSnapshot describes only the managed BFE objects.
// Active means a native owner or a durable baseline exists, not that a tunnel
// has passed its connection proofs. No PID, selected profile or state file is
// accepted as authority for this readback.
type DesktopWindowsProtectionSnapshot struct {
	Schema int    `json:"schema"`
	Active bool   `json:"active"`
	Policy string `json:"policy"`
	Phase  string `json:"phase"`
}

// A cancelled reader retains its one entered RPC and engine until they join.
// Repeated callers cannot accumulate unbounded native sessions while BFE is
// unavailable. Read operations never add or remove firewall objects.
var desktopWindowsProtectionReadGate = make(chan struct{}, 1)

func ReadDesktopWindowsProtection(ctx context.Context) (DesktopWindowsProtectionSnapshot, error) {
	return readDesktopWindowsProtection(ctx, nil)
}

func readDesktopWindowsProtection(ctx context.Context, fixtureScope []byte) (DesktopWindowsProtectionSnapshot, error) {
	return readDesktopWindowsProtectionRequest(ctx, fixtureScope, nil)
}

func readDesktopWindowsProtectionRequest(ctx context.Context, fixtureScope []byte, prepared *desktopWindowsPreparedCapture) (DesktopWindowsProtectionSnapshot, error) {
	var zero DesktopWindowsProtectionSnapshot
	if ctx == nil || ctx.Err() != nil {
		return zero, errors.New("Windows protection readback requires a live caller")
	}
	if err := desktopWindowsRequireElevation(); err != nil {
		return zero, err
	}
	if len(fixtureScope) > 65536 || len(fixtureScope)%2 != 0 {
		return zero, errors.New("Windows protection readback has an invalid scope")
	}
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case desktopWindowsProtectionReadGate <- struct{}{}:
	}
	scope := append([]byte(nil), fixtureScope...)
	type result struct {
		snapshot DesktopWindowsProtectionSnapshot
		err      error
	}
	finished := make(chan result, 1)
	go func() {
		defer func() { <-desktopWindowsProtectionReadGate }()
		snapshot, err := desktopWindowsProtectionReadRequest(ctx, scope, prepared)
		finished <- result{snapshot, err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case completed := <-finished:
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		return completed.snapshot, completed.err
	}
}

func desktopWindowsProtectionReadRequest(ctx context.Context, scope []byte, prepared *desktopWindowsPreparedCapture) (snapshot DesktopWindowsProtectionSnapshot, result error) {
	engine, err := desktopWFPOpen(false)
	if engine != nil {
		defer func() { result = errors.Join(result, engine.Close()) }()
	}
	if err != nil {
		return snapshot, err
	}
	if err := ctx.Err(); err != nil {
		return snapshot, err
	}
	// FWPM_TXN_READ_ONLY takes one consistent BFE snapshot without acquiring
	// authority to mutate it. Close aborts that read transaction on every path.
	// https://learn.microsoft.com/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0
	status, _, _ := engine.api.begin.Call(uintptr(engine.handle), 1)
	if err := desktopWFPError("begin protection read transaction", status); err != nil {
		return snapshot, err
	}
	engine.transaction = true
	lockKey := desktopWindowsManagedKey("session-lock", scope)
	lock, err := engine.readSublayer(lockKey, false)
	if err != nil {
		return snapshot, err
	}
	var activeCapture DesktopSocketCapture
	if lock != nil {
		parts := strings.Split(string(lock.Metadata), "|")
		if len(parts) != 4 || parts[0] != "RouterVPN-WFP-session-lock/1" {
			return snapshot, errors.New("Windows protection session lock has an unknown owner")
		}
		activeCapture = DesktopSocketCapture{SessionID: parts[1], SourceSHA256: parts[2], NetworkID: parts[3]}
		if !activeCapture.valid() {
			return snapshot, errors.New("Windows protection session lock has an invalid captured identity")
		}
		if prepared == nil {
			if err := engine.AssertComplete(lockKey, nil); err != nil {
				return snapshot, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return snapshot, err
	}
	baseline, err := desktopWindowsReadBaseline(engine, desktopWindowsManagedKey("baseline", scope), scope)
	if err != nil {
		return snapshot, err
	}
	if prepared != nil {
		// Both observations require the exact accepted target and its live
		// session lock. Ordinary status or a matching policy name alone must
		// never authorize either the handoff or a running health proof.
		if lock == nil || baseline == nil || activeCapture != prepared.capture || baseline.capture != prepared.capture ||
			baseline.options.KillSwitchPolicy != prepared.policy {
			return snapshot, errors.New("Windows protection differs from the captured native owner")
		}
		digest := sha256.Sum256(baseline.metadata)
		if hex.EncodeToString(digest[:]) != prepared.baselineSHA256 {
			return snapshot, errors.New("Windows protection changed its complete captured baseline")
		}
		if prepared.running {
			// The native owner retains every dynamic socket/TUN rule under
			// its gate and checks that complete inventory. This independent
			// read proves the unchanged persistent rules and empty lock; it
			// must not mistake legitimate live permits for a closed handoff.
			if err := engine.AssertComplete(lockKey, nil); err != nil {
				return snapshot, err
			}
			for _, rule := range baseline.baseline {
				if err := engine.Assert(rule); err != nil {
					return snapshot, err
				}
			}
		} else {
			// Handoff still requires the complete baseline-only set: no
			// TUN or socket permit may exist before old protection retires.
			if err := engine.assertCompleteWithEmptySublayer(baseline.sublayer, baseline.baseline, &lockKey); err != nil {
				return snapshot, err
			}
		}
	}
	snapshot = DesktopWindowsProtectionSnapshot{Schema: 1, Policy: "off", Phase: "off"}
	if baseline == nil {
		if lock != nil {
			snapshot.Active, snapshot.Policy, snapshot.Phase = true, "", "preparing"
		}
		return snapshot, nil
	}
	snapshot.Active, snapshot.Policy = true, baseline.options.KillSwitchPolicy
	if lock == nil {
		if err := engine.AssertComplete(baseline.sublayer, baseline.baseline); err != nil {
			return DesktopWindowsProtectionSnapshot{}, err
		}
		snapshot.Phase = "retained"
	} else if activeCapture == baseline.capture {
		snapshot.Phase = "owned"
	} else {
		snapshot.Phase = "transition"
	}
	return snapshot, nil
}

//go:build linux

package standardengine

import (
	"context"
	"errors"
	"time"
)

// RetireUnadmitted is used only before the original parent handshake admits
// native construction. It closes process-local descriptions once and exits;
// an expired startup cannot strand a child waiting for a nonexistent owner.
func RetireUnadmitted(file *CleanupFile, expected string, retire func(context.Context) (string, error)) error {
	if file == nil || retire == nil || !digest(expected, 32) {
		return errors.New("unadmitted cleanup lost its original process descriptions")
	}
	began := time.Now()
	end := began.Add(4 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()
	ledger, failure := retire(ctx)
	failure = errors.Join(failure, ctx.Err())
	result := CleanupResult{Schema: 1, CaptureSHA256: expected, DeadlineNS: end.UnixNano(), StartedNS: began.UnixNano(),
		Authority: "unadmitted", StartupFailed: true, Unadmitted: true, Complete: failure == nil, Ledger: ledger}
	if failure != nil {
		result.Error = "unadmitted process descriptions did not close cleanly"
	}
	return errors.Join(failure, file.WriteResult(result))
}

// RetireOriginal serializes cleanup of the already captured native owner. A
// failed attempt remains in this exact child and waits for a fresh request on
// its inherited object. It never creates a replacement owner or extends an
// issued request deadline. The caller must keep its original signal handler
// installed until this function returns.
func RetireOriginal(file *CleanupFile, expected string, deadline time.Time, startupFailed bool, retire func(context.Context) (string, error)) error {
	if file == nil || retire == nil || deadline.IsZero() || !digest(expected, 32) {
		return errors.New("original cleanup has no captured owner or budget")
	}
	attempt := CleanupRequest{Schema: 1, CaptureSHA256: expected, DeadlineNS: deadline.UnixNano()}
	var sequence uint64
	first := true
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := file.Current(); err != nil {
			return err
		}
		request, err := file.ReadRequest(expected)
		fresh := err == nil && request.Sequence > sequence
		if fresh {
			sequence, attempt = request.Sequence, request
		}
		if !first && !fresh {
			<-tick.C
			continue
		}
		first = false
		bound := time.Unix(0, attempt.DeadlineNS)
		limit := 15 * time.Second
		if attempt.Sequence == 0 {
			limit = 4 * time.Second
		}
		if time.Until(bound) > limit {
			return errors.New("original cleanup request exceeds its native bound")
		}
		began := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), bound)
		var ledger string
		failure := ctx.Err()
		if failure == nil {
			ledger, failure = retire(ctx)
			failure = errors.Join(failure, ctx.Err())
		}
		cancel()
		result := CleanupResult{Schema: 1, CaptureSHA256: expected, Sequence: attempt.Sequence,
			DeadlineNS: attempt.DeadlineNS, StartedNS: began.UnixNano(), Authority: "request", StartupFailed: startupFailed, Complete: failure == nil, Ledger: ledger}
		if attempt.Sequence == 0 {
			result.Authority = "signal"
			if startupFailed {
				result.Authority = "startup"
			}
		}
		if failure != nil {
			result.Error = "original native cleanup remains pending"
		}
		if err := file.WriteResult(result); err != nil {
			return err
		}
		if result.Complete {
			return nil
		}
	}
}

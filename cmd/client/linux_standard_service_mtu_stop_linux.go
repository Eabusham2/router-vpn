//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"router-vpn/internal/standardengine"
	"time"
)

// The caller authenticates the retained original request/client frame. This
// separate branch reads the original stopped child's FD11; it never rebuilds a
// live session, observer, worker or run from saved metadata.
func linuxStandardRestartMTUResponse(ctx context.Context, original linuxStandardServiceRequest, engine linuxStandardEngineRestart, files []*os.File, request linuxStandardServiceRequest) (response *linuxStandardServiceMTUResponse, failure error) {
	q := request.MTU
	if original.Session == "" || original.Session != request.Session || q == nil || !q.Retiring ||
		request.Action != "mtu-status" && request.Action != "mtu-cancel" && request.Action != "mtu-evidence" && request.Action != "mtu-cleanup" {
		return nil, errors.New("restart MTU evidence requires its original retiring caller")
	}
	if err := validateLinuxStandardMTUFollowup(request.Action, q); err != nil {
		return nil, err
	}
	if err := readLinuxStandardRetiredEngine(ctx, engine, files); err != nil {
		return nil, err
	}
	raw, err := standardengine.ReadSealed(files[1], 2048)
	if err != nil {
		return nil, err
	}
	capture, err := standardengine.DecodeCapture(raw, engine.CaptureSHA256)
	if err != nil || capture.Session != original.Session || capture.ConfigSHA256 != original.ConfigSHA256 || capture.Mode != original.RuntimeMode {
		return nil, errors.New("restart MTU evidence changed its original native launch")
	}
	fd, err := duplicateLinuxStandardRestartFile(files[3])
	if err != nil {
		return nil, err
	}
	operations, err := standardengine.CaptureOperationFile(fd, capture.OperationDevice, capture.OperationInode, capture.OperationSize, capture.OperationLayout, engine.CaptureSHA256)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		failure = errors.Join(failure, operations.Close(closeCtx))
	}()
	if err != nil {
		return nil, err
	}
	id, deadline := q.ID, q.DeadlineNS
	var expected standardengine.ReaderBinding
	if q.Reservation != nil {
		if q.ID != "" || q.Expected != nil || q.DeadlineNS != 0 || q.Reservation.Key.CaptureSHA256 != engine.CaptureSHA256 {
			return nil, errors.New("restart MTU request changed its original reservation")
		}
		id, deadline, expected = q.Reservation.Key.ID, q.Reservation.Key.DeadlineNS, q.Reservation.Key.Original
	} else if q.Expected != nil {
		expected = *q.Expected
	} else {
		return nil, errors.New("restart MTU request omitted its original intent")
	}
	command, report, runSHA, readErr := operations.RetiredOperation(ctx, id, deadline, expected)
	if readErr != nil && !errors.Is(readErr, standardengine.ErrNoOperation) {
		return nil, readErr
	}
	if q.Reservation != nil && command.Reservation != *q.Reservation {
		return nil, errors.New("restart MTU response substituted its original reservation")
	}
	if runSHA != "" {
		if q.Run == nil {
			return nil, errors.New("restart MTU request omitted its original run")
		}
		digest, err := q.Run.SHA256()
		if err != nil || digest != runSHA {
			return nil, errors.New("restart MTU request changed its original run")
		}
	}
	response = &linuxStandardServiceMTUResponse{CaptureSHA256: engine.CaptureSHA256, Current: expected,
		ObservationError: "original service retired; retained evidence authorizes only its owned Stop"}
	if errors.Is(readErr, standardengine.ErrNoOperation) {
		if request.Action == "mtu-evidence" {
			return nil, errors.New("unaccepted original command has no native evidence page")
		}
		response.Rejected = &linuxStandardServiceMTURejected{ID: id, DeadlineNS: deadline, Expected: expected,
			Reason: "original child retired without accepting this command", Unaccepted: true}
		return response, ctx.Err()
	}
	if report == nil || report.Readers[standardengine.OriginalReader] == nil || report.Result.RunSHA256 != runSHA {
		return nil, errors.New("restart MTU response omitted original reader history")
	}
	if q.Run != nil && runSHA == "" {
		return nil, errors.New("restart MTU response supplied an unrelated run")
	}
	originalReady := string(report.Readers[standardengine.OriginalReader].Ready)
	if _, err := validateLinuxStandardServiceMTUReport(*report, originalReady); err != nil {
		return nil, err
	}
	response.Command, response.Result, response.Ready = &command, &report.Result, originalReady
	if request.Action == "mtu-evidence" {
		if q.Digest != report.Result.Digest || report.Readers[q.Role] == nil {
			return nil, errors.New("restart MTU page changed original result or reader")
		}
		entry := report.Readers[q.Role]
		page := entry.Ready
		if q.Phase == standardengine.RetirementEvidence {
			page = entry.Retirement
		}
		if q.Offset < 0 || q.Offset >= len(page) || q.Offset%linuxStandardServiceMTUEvidencePart != 0 {
			return nil, errors.New("restart MTU evidence offset left its original page")
		}
		end := min(q.Offset+linuxStandardServiceMTUEvidencePart, len(page))
		binding := entry.Binding
		response.Ready, response.Binding = "", &binding
		response.Evidence, response.EvidenceSize, response.NextOffset = append([]byte(nil), page[q.Offset:end]...), len(page), end
	}
	return response, ctx.Err()
}

func (m *linuxStandardServiceMTU) readOperationReport(ctx context.Context, op *linuxStandardServiceMTUOperation) (standardengine.OperationReport, error) {
	result, err := m.native.operations.ReadResult(ctx, op.command.Reservation)
	if err != nil {
		return standardengine.OperationReport{}, err
	}
	report := standardengine.OperationReport{Command: op.command, Result: result}
	if op.run == nil {
		return standardengine.OperationReport{}, errors.New("standard MTU native result lost original shared run")
	}
	sum, e := op.run.SHA256()
	if e != nil || result.RunSHA256 != sum || result.CleanupOnly != op.cleanupOnly {
		return standardengine.OperationReport{}, errors.New("standard MTU native result changed original shared run")
	}

	for role := standardengine.OperationRole(0); role < standardengine.OperationReaders; role++ {
		binding, bindErr := m.native.operations.ReadBinding(ctx, op.command.Reservation, role)
		if bindErr != nil {
			return standardengine.OperationReport{}, bindErr
		}
		if binding == (standardengine.ReaderBinding{}) {
			continue
		}
		entry := &standardengine.OperationReaderEvidence{Binding: binding}
		if result.ReadyMask&(1<<role) != 0 {
			entry.Ready, err = m.native.operations.ReadEvidence(ctx, op.command.Reservation, role, standardengine.ReadyEvidence)
			if err != nil {
				return standardengine.OperationReport{}, err
			}
		}
		if result.RetirementMask&(1<<role) != 0 {
			entry.Retirement, err = m.native.operations.ReadEvidence(ctx, op.command.Reservation, role, standardengine.RetirementEvidence)
			if err != nil {
				return standardengine.OperationReport{}, err
			}
		}
		report.Readers[role] = entry
	}
	digest, err := standardengine.OperationResultDigest(report)
	if err != nil || digest != result.Digest {
		return standardengine.OperationReport{}, errors.Join(err, errors.New("standard MTU native evidence changed while being observed"))
	}

	return report, ctx.Err()
}

// Called only after the creating goroutine joined a successful original child
// and FD10 proved complete cleanup. The original observer is already closed;
// retaining cleanup evidence does not call Complete or adopt a healthy path.
func (m *linuxStandardServiceMTU) retainStoppedHistory(ctx context.Context) error {
	if m == nil || m.native == nil || m.session == nil || m.session.mtu != m || m.session.owner == nil || m.session.owner != m.native.owner || m.session.owner.native != m.native || m.native.mtuStopOwner != m {
		return errors.New("standard MTU Stop history lost its original session or native owner")
	}
	op := m.active
	if op == nil || op.noSubmission {
		return ctx.Err()
	}
	report, err := m.readOperationReport(ctx, op)
	if err != nil {
		return err
	}
	if !report.Result.WorkerJoined || report.Result.Pending || op.report != nil && op.report.Result.Revision > report.Result.Revision {
		return errors.New("standard MTU Stop has no complete joined original history")
	}
	current, err := validateLinuxStandardServiceMTUReport(report, op.original)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = m.native.retainMTURetirements(report); err != nil {
		return err
	}
	if current != nil {
		m.native.retainRoutingReceipt(*current)
	} else {
		m.native.routingReceipt = nil
	}
	op.report = &report
	op.historyValid = true
	return ctx.Err()
}

// Caller retains launch.mu; the original connection intent is checked around
// the service Stop. A received Stop acknowledgement is never itself native
// evidence: the exact cached FD11 history must still retire this controller's
// original token before its epoch/copies can be released.
func (s *linuxStandardServiceStop) stopPendingMTULocked(ctx context.Context, release bool) (bool, error) {
	o := s.owner
	owner := o.mtuOwner
	if owner == nil || owner.pending == nil {
		return false, nil
	}
	if !o.attempted || owner.launch != o {
		return false, errors.New("standard MTU Stop lost its original admitted owner")
	}
	pending := owner.pending
	if err := o.currentIntentContext(ctx, s.operation, s.command); err != nil {
		return false, err
	}
	request := linuxStandardServiceRequest{Schema: 1, Action: "stop", Session: o.request.Session, Release: release}
	if err := o.call(ctx, request, nil); err != nil {
		return false, err
	}
	if err := o.currentIntentContext(ctx, s.operation, s.command); err != nil {
		return true, err
	}
	if o.mtuOwner != owner || owner.pending != pending {
		return true, errors.New("standard MTU Stop replaced its captured pending reservation")
	}
	_, err := owner.finishStopLocked(ctx)
	if owner.pending != nil {
		return true, errors.Join(err, errors.New("standard MTU Stop has not consumed its original joined history"))
	}
	return true, err
}

// Only the network epoch read changes during an admitted transition. Callers
// retain their original process, policy, source and DNS receipt checks.
func (s *linuxStandardService) observationNetworkCurrent(ctx context.Context, session *linuxStandardServiceSession, required bool) error {
	if session != nil && session.mtu != nil && session.mtu.active != nil && !session.mtu.active.ended {
		return s.watchNetworkCurrent(ctx, session)
	}
	return s.networkCurrent(ctx, session, required)
}

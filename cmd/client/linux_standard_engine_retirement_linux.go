//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/standardengine"
)

// These five original descriptions are transferred before finishStart can
// authenticate the child and admit any TUN work. They grant cleanup only after
// creator loss, never a reconstructed engine, parent channel or Wait result.
const linuxStandardEngineRestartFDCount = 5

type linuxStandardEngineRestart struct {
	CaptureSHA256                   string
	PID                             int
	PIDFDInode                      uint64
	NamespaceDevice, NamespaceInode uint64
	TUNName                         string
}

func (n *linuxStandardEngine) restartCapsule(ctx context.Context) (linuxStandardEngineRestart, []*os.File, error) {
	return n.restartCapsuleState(ctx, true)
}

func (n *linuxStandardEngine) prestartCapsule(ctx context.Context) (linuxStandardEngineRestart, []*os.File, error) {
	return n.restartCapsuleState(ctx, false)
}

func (n *linuxStandardEngine) restartCapsuleState(ctx context.Context, started bool) (linuxStandardEngineRestart, []*os.File, error) {
	var record linuxStandardEngineRestart
	if n == nil || n.owner == nil || n.capture == nil || n.cleanup == nil || n.operations == nil || ctx == nil {
		return record, nil, errors.New("standard restart has no original native launch")
	}
	o := n.owner
	if err := desktopnetwork.LockContext(ctx, &o.mu); err != nil {
		return record, nil, err
	}
	defer o.mu.Unlock()
	return n.restartCapsuleLocked(ctx, started)
}

// The original native retirement path already holds owner.mu through its
// successful absence proof and durable completion publication.
func (n *linuxStandardEngine) restartCapsuleLocked(ctx context.Context, started bool) (linuxStandardEngineRestart, []*os.File, error) {
	var record linuxStandardEngineRestart
	o := n.owner
	if o.started != started || o.command == nil || o.namespace == nil || n.shape.Name == "" ||
		started && (o.command.Process == nil || o.originalPIDFD == nil || o.pidFile != o.originalPIDFD || o.pidInfo == nil) ||
		!started && (o.command.Process != nil || o.originalPIDFD != nil) {
		return record, nil, errors.New("standard restart lost its created native process")
	}
	raw, err := standardengine.ReadSealed(n.capture, 2048)
	if err != nil {
		return record, nil, err
	}
	capture, err := standardengine.DecodeCapture(raw, n.captureSHA)
	if err != nil || capture.Session != o.session || capture.ConfigSHA256 != o.digest || capture.Mode != o.runtimeMode {
		return record, nil, errors.New("standard restart changed its original sealed launch")
	}
	if err := n.cleanup.Current(); err != nil {
		return record, nil, err
	}
	if err := n.operations.Current(); err != nil {
		return record, nil, err
	}
	namespace, err := o.namespace.Stat()
	if err != nil || !os.SameFile(namespace, o.namespaceInfo) {
		return record, nil, errors.New("standard restart replaced its original namespace")
	}
	nsStat, validNS := namespace.Sys().(*syscall.Stat_t)
	if !validNS || nsStat.Ino == 0 {
		return record, nil, errors.New("standard restart omitted original kernel identities")
	}
	record = linuxStandardEngineRestart{CaptureSHA256: n.captureSHA, NamespaceDevice: uint64(nsStat.Dev), NamespaceInode: nsStat.Ino, TUNName: n.shape.Name}
	files := []*os.File{n.capture, n.cleanup.File(), n.operations.File(), o.namespace}
	if !started {
		return record, files, ctx.Err()
	}
	pidInfo, err := o.originalPIDFD.Stat()
	if err != nil || !os.SameFile(pidInfo, o.pidInfo) {
		return record, nil, errors.New("standard restart replaced its clone-created pidfd")
	}
	pidStat, validPID := pidInfo.Sys().(*syscall.Stat_t)
	if !validPID || pidStat.Ino == 0 {
		return record, nil, errors.New("standard restart omitted original process identity")
	}
	record.PID, record.PIDFDInode = o.command.Process.Pid, pidStat.Ino
	if _, err := record.processRetired(o.originalPIDFD); err != nil {
		return record, nil, err
	}
	return record, append([]*os.File{o.originalPIDFD}, files...), ctx.Err()
}

func (r linuxStandardEngineRestart) namespaceCurrent(ctx context.Context, file *os.File) error {
	info, err := file.Stat()
	current, currentErr := os.Stat("/proc/thread-self/ns/net")
	if err != nil || currentErr != nil || !os.SameFile(info, current) {
		return errors.New("standard cleanup recovery left its captured namespace")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Dev) != r.NamespaceDevice || st.Ino != r.NamespaceInode {
		return errors.New("standard cleanup recovery replaced its original namespace")
	}
	return ctx.Err()
}

func (r linuxStandardEngineRestart) processRetired(file *os.File) (bool, error) {
	if file == nil || r.PID < 1 || r.PIDFDInode == 0 || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return false, errors.New("standard cleanup lost its original pidfd identity")
	}
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Ino != r.PIDFDInode {
		return false, errors.New("standard cleanup pidfd was replaced")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return false, err
	}
	var native syscall.Errno
	err = raw.Control(func(fd uintptr) {
		// Signal zero authenticates a pidfd without sending a process signal.
		_, _, native = syscall.Syscall6(424, fd, 0, 0, 0, 0, 0)
	})
	if err != nil {
		return false, err
	}
	if native != 0 && native != syscall.ESRCH {
		return false, native
	}
	retired, err := legacyExitPIDFDState(file)
	if err != nil || !retired && native == syscall.ESRCH {
		return false, errors.Join(err, errors.New("standard cleanup has inconsistent original process death"))
	}
	if !retired {
		if _, err := linuxStandardPeerProcID(file, r.PID); err != nil {
			return false, err
		}
	}
	return retired, nil
}

func duplicateLinuxStandardRestartFile(file *os.File) (*os.File, error) {
	if file == nil {
		return nil, errors.New("standard cleanup omitted an original descriptor")
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var result *os.File
	var native error
	err = raw.Control(func(fd uintptr) {
		copy, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, 1030, 0)
		if errno != 0 {
			native = errno
		} else {
			result = os.NewFile(copy, "original-standard-recovery-description")
		}
	})
	return result, errors.Join(err, native)
}

// Only the durable service sequence may select this branch: its original
// prestart record must have no later created-child record. Native admission
// starts only after that later record is retained. An unadmitted child exits
// after bounded process-only cleanup when its original parent disappears;
// neither a fabricated process join nor a replacement parent is needed here.
func retireLinuxStandardPrestartEngine(ctx context.Context, record linuxStandardEngineRestart, files []*os.File) error {
	return linuxStandardPrestartEngineCleanup(ctx, record, files, false)
}

func linuxStandardPrestartEngineCleanup(ctx context.Context, record linuxStandardEngineRestart, files []*os.File, completed bool) (failure error) {
	if ctx == nil || ctx.Err() != nil || len(files) != linuxStandardEngineRestartFDCount-1 || record.PID != 0 || record.PIDFDInode != 0 || !nativeDigest(record.CaptureSHA256) || record.TUNName != "router-vpn" {
		return errors.New("standard prestart recovery lost its unadmitted original scope")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("standard prestart recovery requires a bounded attempt")
	}
	for _, file := range files {
		if file == nil {
			return errors.New("standard prestart recovery omitted an original description")
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := record.namespaceCurrent(ctx, files[3]); err != nil {
		return err
	}
	raw, err := standardengine.ReadSealed(files[0], 2048)
	if err != nil {
		return err
	}
	capture, err := standardengine.DecodeCapture(raw, record.CaptureSHA256)
	if err != nil {
		return err
	}
	cleanupFD, err := duplicateLinuxStandardRestartFile(files[1])
	if err != nil {
		return err
	}
	cleanup, err := standardengine.CaptureCleanupFile(cleanupFD, capture.CleanupDevice, capture.CleanupInode)
	defer func() { failure = errors.Join(failure, cleanup.Close()) }()
	if err != nil {
		return err
	}
	operationsFD, err := duplicateLinuxStandardRestartFile(files[2])
	if err != nil {
		return err
	}
	operations, err := standardengine.CaptureOperationFile(operationsFD, capture.OperationDevice, capture.OperationInode, capture.OperationSize, capture.OperationLayout, record.CaptureSHA256)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		failure = errors.Join(failure, operations.Close(closeCtx))
	}()
	if err != nil {
		return err
	}
	empty, err := desktopnetwork.CanonicalDesktopNetworkRetirementReceipt(desktopnetwork.DesktopNetworkRetirementReceipt{Schema: 1, TargetOS: "linux", Objects: []desktopnetwork.DesktopNetworkObject{}})
	if err != nil {
		return err
	}
	if result, err := cleanup.ReadResult(record.CaptureSHA256); err == nil {
		if !result.Unadmitted || result.Ledger != "" && result.Ledger != empty || result.Complete && result.Ledger == "" {
			return errors.New("standard prestart recovery found native admission evidence")
		}
	} else {
		// No child may have been cloned. A nonzero malformed result is not
		// absence; retain the same objects for readback after an in-flight write.
		body := make([]byte, (64<<10)-4096)
		if n, readErr := cleanup.File().ReadAt(body, 4096); readErr != nil || n != len(body) || !bytes.Equal(body, make([]byte, len(body))) {
			return errors.New("standard prestart recovery has an incomplete original disposition")
		}
	}
	startup, history, err := operations.RetiredHistory(ctx, empty)
	if err != nil || startup != "" || len(history) != 1 {
		return errors.Join(err, errors.New("standard prestart recovery acquired native reader evidence"))
	}
	if !completed {
		if err := legacyExitTUNAbsent(); err != nil {
			return err
		}
		if err := desktopnetwork.ReadLinuxRetiredHistoryAbsent(ctx, history); err != nil {
			return err
		}
	}
	return record.namespaceCurrent(ctx, files[3])
}

// The original child remains the only native cleanup author. The new service
// uses its retained control object for a fresh bounded attempt, then checks
// actual pidfd death, every original reader's retirement and complete kernel
// absence. It does not infer successful cleanup from process disappearance.
// All supplied descriptors remain owned by the caller on every outcome.
func retireLinuxStandardRestartEngine(ctx context.Context, record linuxStandardEngineRestart, files []*os.File) (failure error) {
	return linuxStandardRestartEngineCleanup(ctx, record, files, false)
}

// This read-only branch requires a durable original engine-retired record (or
// the caller's already completed recovery). Its original absence proof predates
// an authenticated successor, which may now legitimately use the same TUN name.
func readLinuxStandardRetiredEngine(ctx context.Context, record linuxStandardEngineRestart, files []*os.File) error {
	return linuxStandardRestartEngineCleanup(ctx, record, files, true)
}

func linuxStandardRestartEngineCleanup(ctx context.Context, record linuxStandardEngineRestart, files []*os.File, completed bool) (failure error) {
	if ctx == nil || ctx.Err() != nil || len(files) != linuxStandardEngineRestartFDCount || !nativeDigest(record.CaptureSHA256) || record.TUNName != "router-vpn" {
		return errors.New("standard cleanup capsule lost its captured native scope")
	}
	deadline, bounded := ctx.Deadline()
	if !bounded {
		return errors.New("standard cleanup recovery requires a bounded attempt")
	}
	for _, file := range files {
		if file == nil {
			return errors.New("standard cleanup capsule omitted an original descriptor")
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	checkNamespace := func() error {
		return record.namespaceCurrent(ctx, files[4])
	}
	if err := checkNamespace(); err != nil {
		return err
	}
	if retired, err := record.processRetired(files[0]); err != nil || completed && !retired {
		return errors.Join(err, errors.New("standard completed cleanup lost original process retirement"))
	}
	raw, err := standardengine.ReadSealed(files[1], 2048)
	if err != nil {
		return err
	}
	capture, err := standardengine.DecodeCapture(raw, record.CaptureSHA256)
	if err != nil {
		return err
	}
	cleanupFD, err := duplicateLinuxStandardRestartFile(files[2])
	if err != nil {
		return err
	}
	cleanup, err := standardengine.CaptureCleanupFile(cleanupFD, capture.CleanupDevice, capture.CleanupInode)
	defer func() { failure = errors.Join(failure, cleanup.Close()) }()
	if err != nil {
		return err
	}
	operationsFD, err := duplicateLinuxStandardRestartFile(files[3])
	if err != nil {
		return err
	}
	operations, err := standardengine.CaptureOperationFile(operationsFD, capture.OperationDevice, capture.OperationInode, capture.OperationSize, capture.OperationLayout, record.CaptureSHA256)
	defer func() {
		// This closes only our duplicate description. It must still run after
		// a timed-out attempt, without extending the child's native budget.
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		failure = errors.Join(failure, operations.Close(closeCtx))
	}()
	if err != nil {
		return err
	}
	readUnadmitted := func() error {
		unadmitted := record
		unadmitted.PID, unadmitted.PIDFDInode = 0, 0
		return linuxStandardPrestartEngineCleanup(ctx, unadmitted, files[1:], completed)
	}
	result, resultErr := cleanup.ReadResult(record.CaptureSHA256)
	if resultErr != nil || !result.Complete {
		retired, err := record.processRetired(files[0])
		if err != nil {
			return err
		}
		if retired {
			if resultErr != nil || result.Unadmitted {
				// Schema two writes a durable marker before any native
				// construction. The prestart reader accepts only an entirely
				// zero or explicit unadmitted result plus empty FD11, and still
				// checks native absence. A construction marker cannot enter it.
				return readUnadmitted()
			}
			return errors.New("original native child exited without complete cleanup evidence")
		}
		request, err := cleanup.ReadRequest(record.CaptureSHA256)
		if err != nil {
			var empty [4096]byte
			body := make([]byte, len(empty))
			if n, readErr := cleanup.File().ReadAt(body, 0); readErr != nil || n != len(body) || !bytes.Equal(body, empty[:]) {
				return errors.New("standard recovery found a malformed original cleanup request")
			}
		}
		sequence := request.Sequence
		if resultErr == nil && result.Sequence > sequence {
			sequence = result.Sequence
		}
		if sequence == ^uint64(0) {
			return errors.New("standard native cleanup sequence exhausted")
		}
		if maximum := time.Now().Add(15 * time.Second); deadline.After(maximum) {
			deadline = maximum
		}
		if err := cleanup.WriteRequest(standardengine.CleanupRequest{Schema: 1, CaptureSHA256: record.CaptureSHA256, Sequence: sequence + 1, DeadlineNS: deadline.UnixNano()}); err != nil {
			return err
		}
		if err := resolvedSignalOriginal(files[0]); err != nil && !errors.Is(err, syscall.ESRCH) {
			return err
		}
	}
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		retired, err := record.processRetired(files[0])
		if err != nil {
			return err
		}
		if retired {
			result, err = cleanup.ReadResult(record.CaptureSHA256)
			if err != nil || !result.Complete {
				if err != nil || result.Unadmitted {
					return readUnadmitted()
				}
				return errors.Join(err, errors.New("original native child did not finish its retained cleanup"))
			}
			if result.Sequence == 0 && result.StartupFailed && !result.Unadmitted && result.DeadlineNS > capture.DeadlineNS {
				return errors.New("standard cleanup extended original startup authority")
			}
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	startup, history, err := operations.RetiredHistory(ctx, result.Ledger)
	if err != nil {
		return err
	}
	final, err := desktopnetwork.ParseDesktopNetworkRetirementReceipt(result.Ledger)
	if err != nil || final.Created && final.Name != record.TUNName || startup != "" && !final.Created || result.Unadmitted && (final.Created || startup != "") {
		return errors.New("standard recovery cleanup changed its original TUN")
	}
	if !completed {
		if err := desktopnetwork.ReadLinuxRetiredHistoryAbsent(ctx, history); err != nil {
			return err
		}
	}
	return checkNamespace()
}

// The original child result and complete native readback are both required.
// A signal/nonzero exit, TUN disappearance or engine process join alone never
// authorizes guard release. These failures retain the original owner for a
// later explicit recovery; no deletion authority is inferred from the dump.
func (n *linuxStandardEngine) routingRetired(ctx context.Context) error {
	if n == nil || n.owner == nil || n.tracker == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("standard native retirement lost original evidence")
	}
	o := n.owner
	completion := o.completion
	if !o.started || !o.processRetired || completion == nil || completion.command != o.command || completion.done != o.done || o.done == nil {
		return errors.New("standard native retirement has no original child completion")
	}
	select {
	case <-completion.done:
	default:
		return errors.New("standard native retirement has not joined its original completion")
	}
	if completion.failure != nil {
		return errors.Join(errors.New("original standard engine did not complete native cleanup successfully"), completion.failure)
	}
	if completion.state == nil || completion.state != o.command.ProcessState || o.command.Process == nil || completion.state.Pid() != o.command.Process.Pid || !completion.state.Exited() || !completion.state.Success() {
		return errors.New("original standard engine has no successful created-child exit state")
	}
	if n.cleanup == nil {
		return errors.New("standard native retirement lost original inherited result object")
	}
	result, err := n.cleanup.ReadResult(n.captureSHA)
	if err != nil {
		return err
	}
	if !result.Complete {
		return errors.New("original native cleanup result remains pending")
	}
	if result.Sequence == 0 && result.StartupFailed && !result.Unadmitted {
		raw, err := standardengine.ReadSealed(n.capture, 2048)
		if err != nil {
			return err
		}
		capture, err := standardengine.DecodeCapture(raw, n.captureSHA)
		if err != nil {
			return err
		}
		if result.DeadlineNS > capture.DeadlineNS {
			return errors.New("self cleanup extended the original startup deadline")
		}
	}
	if result.Sequence != 0 {
		deadline, issued := n.cleanupRequests[result.Sequence]
		if !issued || deadline != result.DeadlineNS {
			return errors.New("native cleanup result has no original issued attempt")
		}
	}
	if n.mtuStopOwner != nil {
		if err := n.mtuStopOwner.retainStoppedHistory(ctx); err != nil {
			return err
		}
	}
	retirement, err := desktopnetwork.ParseDesktopNetworkRetirementReceipt(result.Ledger)
	if err != nil {
		return err
	}
	if prior := n.routingReceipt; prior != nil {
		if !retirement.Created || retirement.Unindexed || retirement.Index != prior.Index || retirement.Name != prior.Name || retirement.Incarnation != prior.Incarnation {
			return errors.New("native cleanup result changed its original ready TUN")
		}
		owned := make(map[string]bool, len(retirement.Objects))
		for _, object := range retirement.Objects {
			owned[object.Key()] = true
		}
		for _, object := range prior.Objects {
			if !owned[object.Key()] {
				return errors.New("native cleanup result omitted original acknowledged routing")
			}
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := o.namespaceCurrent(); err != nil {
		return err
	}
	if len(n.mtuRetirements) != 0 {
		reader, ok := n.tracker.(interface {
			RoutingHistoryAbsent(context.Context, []desktopnetwork.DesktopNetworkRetirementReceipt) error
		})
		if !ok {
			return errors.New("standard native MTU retirement omitted its original history observer")
		}
		history := append([]desktopnetwork.DesktopNetworkRetirementReceipt(nil), n.mtuRetirements...)
		history = append(history, retirement)
		if err := reader.RoutingHistoryAbsent(ctx, history); err != nil {
			return err
		}
	} else {
		reader, ok := n.tracker.(interface {
			RoutingAbsent(context.Context, *desktopnetwork.DesktopNetworkRetirementReceipt) error
		})
		if !ok {
			return errors.New("standard native retirement omitted its original routing observer")
		}
		if err := reader.RoutingAbsent(ctx, &retirement); err != nil {
			return err
		}
	}
	if err := o.namespaceCurrent(); err != nil {
		return err
	}
	if service, _ := ctx.Value(linuxStandardRestartContextKey{}).(*linuxStandardService); service != nil {
		if err := service.publishRestartEngineRetired(ctx, n); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (n *linuxStandardEngine) retainMTURetirements(report standardengine.OperationReport) error {
	for _, evidence := range report.Readers {
		if evidence == nil || len(evidence.Retirement) == 0 {
			continue
		}
		receipt, err := desktopnetwork.ParseDesktopNetworkRetirementReceipt(string(evidence.Retirement))
		if err != nil {
			return err
		}
		found := false
		for _, prior := range n.mtuRetirements {
			if prior.Incarnation != receipt.Incarnation {
				continue
			}
			raw, err := desktopnetwork.CanonicalDesktopNetworkRetirementReceipt(prior)
			if err != nil || raw != string(evidence.Retirement) {
				return errors.New("standard MTU changed retained native retirement")
			}
			found = true
			break
		}
		if !found {
			if len(n.mtuRetirements) >= standardengine.OperationTransactions*standardengine.OperationReaders {
				return errors.New("standard MTU retirement history exceeded original capacity")
			}
			n.mtuRetirements = append(n.mtuRetirements, receipt)
		}
	}
	return nil
}

func (n *linuxStandardEngine) retainRoutingReceipt(receipt desktopnetwork.DesktopNetworkReceipt) {
	copy := receipt
	copy.Addresses = append([]string(nil), receipt.Addresses...)
	copy.Objects = append([]desktopnetwork.DesktopNetworkObject(nil), receipt.Objects...)
	n.routingReceipt = &copy
}

// The original service writes a bounded attempt before signaling its original
// child. A timeout leaves the same process/control object retained; no SIGKILL
// escalation can replace the child's actual cleanup acknowledgement.
func (n *linuxStandardEngine) requestCleanup(ctx context.Context) error {
	if n == nil || n.cleanup == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("native cleanup request lost its original caller")
	}
	if err := n.cleanup.Current(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return errors.New("native cleanup request has no original deadline")
	}
	if maximum := time.Now().Add(15 * time.Second); deadline.After(maximum) {
		deadline = maximum
	}
	// A serial failed result settles that attempt and every older attempt.
	// Complete, unknown or torn results never permit discarding prior success.
	if result, err := n.cleanup.ReadResult(n.captureSHA); err == nil && !result.Complete && result.Sequence != 0 {
		if deadline, issued := n.cleanupRequests[result.Sequence]; issued && deadline == result.DeadlineNS {
			for sequence := range n.cleanupRequests {
				if sequence <= result.Sequence {
					delete(n.cleanupRequests, sequence)
				}
			}
		}
	}
	if len(n.cleanupRequests) >= 32 {
		return errors.New("original native cleanup has too many unsettled attempts")
	}
	if n.cleanupSequence == ^uint64(0) {
		return errors.New("native cleanup sequence exhausted")
	}
	n.cleanupSequence++
	n.cleanupDeadline = deadline.UnixNano()
	if n.cleanupRequests == nil {
		n.cleanupRequests = make(map[uint64]int64)
	}
	n.cleanupRequests[n.cleanupSequence] = n.cleanupDeadline
	request := standardengine.CleanupRequest{Schema: 1, CaptureSHA256: n.captureSHA, Sequence: n.cleanupSequence, DeadlineNS: n.cleanupDeadline}
	if err := n.cleanup.WriteRequest(request); err != nil {
		return err
	}
	return ctx.Err()
}

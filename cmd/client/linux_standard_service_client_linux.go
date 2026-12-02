//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/standardengine"
)

var linuxStandardServiceOwners sync.Map // map[*app]*linuxStandardServiceLaunch

func linuxStandardServiceRecoveryAction(request linuxStandardServiceRequest) bool {
	switch request.Action {
	case "stop", "recovery-finish", "transfer-resolve", "transfer-ack", "reverse-abort", "reverse-commit", "reverse-ack":
		return true
	case "mtu-cancel", "mtu-status", "mtu-cleanup", "mtu-evidence":
		return request.MTU != nil && request.MTU.Retiring
	case "boot-bootstrap-cleanup", "boot-bootstrap-ack":
		return request.Bootstrap != nil
	case "protection-release", "protection-complete", "protection-finish", "protection-ack":
		return true
	case "protection-view":
		return validControllerOwnerToken(request.Session) && validProfileID(request.ProfileID) && nativeDigest(request.ProfileRevision) && nativeDigest(request.ResultRevision)
	case "image-reservation", "image-status", "image-cleanup", "image-abort", "image-code-restored", "image-commit", "image-activation-published", "image-settle", "image-ack":
		return request.ImageUpgrade != nil
	default:
		return false
	}
}

func linuxStandardServiceRecoverySession(peer *linuxStandardServicePeer, request linuxStandardServiceRequest) bool {
	if peer == nil || peer.recovery == nil {
		return false
	}
	if request.Session == peer.recovery.Session {
		return true
	}
	if envelope, q := peer.recoveryImage, request.ImageUpgrade; envelope != nil && q != nil && request.Action == "image-reservation" &&
		q.Generation != nil && *q.Generation == envelope.NewGeneration && q.DeadlineNS == envelope.DeadlineNS && q.Envelope == nil && q.Source == nil && q.Destination == nil {
		return request.Session == envelope.NewGeneration.Generation[:32]
	}
	// A lost image-prepare reply used the generation prefix as its lookup ID.
	// Its authenticated original envelope may supply the later cleanup ID;
	// retain both exact scopes so a lost lookup reply can still be retried.
	return peer.recoveryImage != nil && request.ImageUpgrade != nil && request.ImageUpgrade.Envelope != nil &&
		request.Session == peer.recoveryImage.ID && reflectImageEnvelope(*request.ImageUpgrade.Envelope, *peer.recoveryImage)
}

func validateLinuxStandardServiceRecovery(prior *linuxStandardServicePeer, replacing bool, request linuxStandardServiceRequest, response linuxStandardServiceResponse) error {
	if replacing || prior != nil && prior.recovery != nil {
		if prior == nil || !linuxStandardServiceRecoveryAction(request) {
			return errors.New("standard recovery response has no retained cleanup scope")
		}
		proof := response.Recovery
		expected := prior.record
		if prior.recovery != nil {
			expected = prior.recovery.PreviousService
			if !linuxStandardServiceRecoverySession(prior, request) {
				return errors.New("standard recovery response changed its retained session")
			}
		}
		raw, encodeErr := json.Marshal(request)
		if encodeErr != nil || proof == nil || proof.Schema != 1 || proof.Session != request.Session || proof.PreviousService != expected || proof.PreviousService.Validate() != nil || proof.RequestSHA256 != standardengine.SHA256(raw) || !response.Complete {
			return errors.New("standard recovery response lost its exact original session evidence")
		}
		if request.ImageUpgrade != nil {
			result := response.ImageUpgrade
			terminal := result != nil && (result.Phase == "aborted" || result.Phase == "settled")
			rollback := result != nil && result.Phase == "aborting" && result.RollbackAllowed && !result.SourceRemoved &&
				(request.Action == "image-reservation" || request.Action == "image-status" || request.Action == "image-cleanup" || request.Action == "image-abort")
			activation := result != nil && (result.Phase == "source-removed" || result.Phase == "successor-published" || result.Phase == "successor-ready" && result.Ready) && result.SourceRemoved && result.ActivationAllowed && result.Destination != nil &&
				(request.Action == "image-reservation" || request.Action == "image-status" || request.Action == "image-cleanup" || request.Action == "image-commit" || request.Action == "image-activation-published" || request.Action == "image-settle")
			if !terminal && !rollback && !activation {
				return errors.New("recovered image response attempted new handoff work")
			}
			unlatchedStatus := (request.Action == "image-status" || request.Action == "image-reservation") && request.ImageUpgrade.CleanupDeadlineNS == 0 && result.CleanupDeadlineNS == 0
			if !terminal && !unlatchedStatus && (result.CleanupDeadlineNS <= time.Now().UnixNano() || request.ImageUpgrade.CleanupDeadlineNS != 0 && result.CleanupDeadlineNS != request.ImageUpgrade.CleanupDeadlineNS) {
				return errors.New("recovered image cleanup lost its original retained clock")
			}
		}
	} else if response.Recovery != nil {
		return errors.New("ordinary standard response supplied unrequested recovery authority")
	}
	return nil
}

type linuxStandardServiceLaunch struct {
	reverse                                     *linuxStandardNodeReverseTransfer
	exchange                                    func(context.Context, linuxStandardServiceRequest, *os.File, func()) (linuxStandardServiceResponse, error) // explicit native test channel; nil uses fixed installed RPC
	mu                                          sync.Mutex
	app                                         *app
	prepared                                    *linuxLegacyStandardExitOwner
	request                                     linuxStandardServiceRequest
	image                                       os.FileInfo
	peer                                        *linuxStandardServicePeer
	registered, attempted, joined, copiesClosed bool
	retirementReady, retirementRelease          bool // Completed Stop/local copies awaiting final local closure.
	dnsProved                                   bool
	mtuExit                                     *standardExit
	mtuExitRaw                                  string
	transfer                                    *linuxStandardServiceNodeTransfer
	mtuOwner                                    *linuxStandardServiceMTUOwner
	speedLabPolicy                              *linuxStandardServicePolicy
}

func prepareLinuxStandardServiceLaunch(a *app, local *linuxLegacyStandardExitOwner) (legacyStandardExitLaunch, error) {
	if a.localController == nil {
		return local, nil
	}
	if local == nil || local.protectionRoot != linuxOwnedControllerRoot {
		return nil, errors.New("standard service requires the original installed runtime")
	}
	image, err := os.Stat("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	profile, ok := a.profileByIDLocked(local.protectionProfileID)
	a.mu.Unlock()
	digest, err := linuxStandardProfileDigest(profile)
	if err != nil || !ok || local.requestEpoch == nil || digest != local.requestEpoch.profileDigest {
		return nil, errors.Join(err, errors.New("standard service lost the original selected profile"))
	}
	request := linuxStandardServiceRequest{Schema: 1, Action: "start", Session: local.session,
		Directory: local.launch.directory, ConfigSHA256: local.digest, ProfileID: local.protectionProfileID, ProfileSHA256: digest,
		Endpoint: local.protectionEndpoint, RuntimeMode: local.runtimeMode, Base: local.base, RouterID: local.routerID, NetworkID: local.dns.networkID}
	return &linuxStandardServiceLaunch{app: a, prepared: local, request: request, image: image}, nil
}

// Capture the exact exit that compiled the original native graph, before start.
func (o *linuxStandardServiceLaunch) CaptureMTUExit(exit standardExit) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.attempted || o.mtuExit != nil || o.prepared == nil || o.prepared.routerID != "standard:"+exit.ID || o.prepared.runtimeMode != "standard-"+exit.Protocol {
		return errors.New("standard MTU exit does not belong to original launch")
	}
	raw, err := json.Marshal(exit)
	if err != nil {
		return err
	}
	var frozen standardExit
	if err := json.Unmarshal(raw, &frozen); err != nil {
		return err
	}
	o.mtuExit, o.mtuExitRaw = &frozen, string(raw)
	return nil
}

// Command is only the original launch request identity in the controller.
// Its Process remains nil: the service creates and joins the actual engine,
// and this retained adapter supplies every process/protection lifecycle check.
func (o *linuxStandardServiceLaunch) Command() *exec.Cmd { return o.prepared.command }

func (o *linuxStandardServiceLaunch) currentIntent(operation context.Context, command *exec.Cmd) error {
	o.app.mu.Lock()
	defer o.app.mu.Unlock()
	return o.currentIntentLocked(operation, command)
}

// The observer budget and the exact connection-operation identity are distinct.
// Stop may legitimately retain a nil operation after Connect has completed.
func (o *linuxStandardServiceLaunch) currentIntentContext(ctx, operation context.Context, command *exec.Cmd) error {
	if err := desktopnetwork.LockContext(ctx, &o.app.mu); err != nil {
		return err
	}
	defer o.app.mu.Unlock()
	return errors.Join(o.currentIntentLocked(operation, command), ctx.Err())
}
func (o *linuxStandardServiceLaunch) currentIntentLocked(operation context.Context, command *exec.Cmd) error {
	actual, ok := linuxStandardServiceOwners.Load(o.app)
	if !ok || actual != o || o.app.cmd != command || (command != nil && command != o.Command()) || o.app.connectionContext != operation {
		return errors.New("standard service request belongs to a replaced controller operation")
	}
	return nil
}

func (o *linuxStandardServiceLaunch) call(ctx context.Context, request linuxStandardServiceRequest, directory *os.File) error {
	return o.callIntent(ctx, ctx, request, directory)
}

func (o *linuxStandardServiceLaunch) callIntent(ctx, operation context.Context, request linuxStandardServiceRequest, directory *os.File) error {
	cleanup := request.Action == "stop" || request.Action == "recovery-finish"
	if request.Action != "start" && !cleanup {
		if err := o.prepared.requestEpoch.current(ctx, true); err != nil {
			return err
		}
	}
	exchange := o.exchange
	if exchange == nil {
		exchange = func(ctx context.Context, request linuxStandardServiceRequest, directory *os.File, beforeWrite func()) (linuxStandardServiceResponse, error) {
			return linuxStandardServiceRPC(ctx, o.image, o.prepared.namespaceInfo, &o.peer, request, directory, beforeWrite)
		}
	}
	response, err := exchange(ctx, request, directory, func() {
		if request.Action == "start" {
			o.attempted = true
		}
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if response.authenticatedPeer == nil || response.authenticatedPeer != o.peer {
		return errors.New("standard service completion lost its original authenticated peer")
	}
	if err := o.peer.Current(ctx); err != nil {
		return err
	}
	if response.Protection != nil || response.Reverse != nil {
		return errors.New("standard runtime response supplied unrelated protection view")
	}
	if request.Action == "start" {
		if err := o.currentIntentContext(ctx, operation, o.Command()); err != nil {
			return err
		}
		if err := o.prepared.requestEpoch.admit(ctx, response.Startup, response.transmittedDeadline); err != nil {
			return err
		}
		return o.peer.Current(ctx)
	}
	if !cleanup {
		return o.prepared.requestEpoch.current(ctx, true)
	}
	return nil
}

func linuxStandardServiceRPC(ctx context.Context, image, namespace os.FileInfo, originalPeer **linuxStandardServicePeer, request linuxStandardServiceRequest, directory *os.File, beforeWrite func()) (response linuxStandardServiceResponse, failure error) {
	if ctx == nil || ctx.Err() != nil {
		return response, errors.New("standard service call was cancelled before admission")
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	budget := time.Until(deadline)
	if budget <= 0 {
		return response, context.DeadlineExceeded
	}
	if budget > 120*time.Second {
		budget = 120 * time.Second
	}
	request.BudgetMS = budget.Milliseconds()
	request.DeadlineNS = deadline.UnixNano()
	if request.BudgetMS < 1 {
		return response, context.DeadlineExceeded
	}
	if originalPeer == nil {
		return response, errors.New("standard service call omitted its retained peer slot")
	}
	prior := *originalPeer
	if prior != nil && prior.recovery != nil && (!linuxStandardServiceRecoveryAction(request) || !linuxStandardServiceRecoverySession(prior, request)) {
		return response, errors.New("recovered standard session permits only its original cleanup")
	}
	destinationPeer := prior
	if prior != nil && linuxStandardServiceRecoveryAction(request) {
		retired, err := prior.Retired()
		if err != nil {
			return response, err
		}
		if retired {
			// Authenticate the current installed service afresh. The old peer
			// remains retained until its exact recovery proof is returned.
			destinationPeer = nil
		}
	}
	image, arguments, socket, generation, err := linuxStandardServiceDestination(ctx, linuxOwnedControllerRoot, linuxStandardServiceDirectory, image, destinationPeer)
	if err != nil {
		return response, err
	}
	if generation != nil {
		defer func() {
			if *originalPeer == nil || (*originalPeer).generation != generation {
				_ = generation.Close()
			}
		}()
	}
	dialer := net.Dialer{Deadline: deadline}
	connection, err := dialer.DialContext(ctx, "unixpacket", socket)
	if err != nil {
		response.unconnectedSocket = socket
		return response, err
	}
	defer connection.Close()
	channel, ok := connection.(*net.UnixConn)
	if !ok {
		return response, errors.New("standard service did not return its native Unix channel")
	}
	return linuxStandardServiceExchangeGeneration(ctx, channel, image, namespace, originalPeer, request, directory, arguments, beforeWrite, generation)
}

func linuxStandardServiceExchangeGeneration(ctx context.Context, channel *net.UnixConn, image, namespace os.FileInfo, originalPeer **linuxStandardServicePeer, request linuxStandardServiceRequest, directory *os.File, arguments []string, beforeWrite func(), generation *linuxStandardServiceGeneration) (response linuxStandardServiceResponse, failure error) {
	if originalPeer == nil {
		return response, errors.New("standard service exchange lost its original peer slot")
	}
	prior := *originalPeer
	if prior != nil && prior.recovery != nil && (!linuxStandardServiceRecoveryAction(request) || !linuxStandardServiceRecoverySession(prior, request)) {
		return response, errors.New("recovered standard session cannot admit new work")
	}
	finish, err := linuxStandardServiceDeadline(ctx, channel)
	if err != nil {
		return response, err
	}
	defer finish()
	peer, err := captureLinuxStandardServicePeer(ctx, channel, image, arguments, namespace)
	if err != nil {
		return response, err
	}
	peer.generation = generation
	if generation != nil {
		if err := peer.Current(ctx); err != nil {
			_ = peer.Close()
			return response, err
		}
	}
	replacing := false
	if prior == nil {
		(*originalPeer) = peer
	} else {
		defer func() {
			if *originalPeer != peer {
				_ = peer.Close()
			}
		}()
		replacing = peer.record != prior.record
		if replacing {
			retired, retiredErr := prior.Retired()
			if retiredErr != nil || !retired || !linuxStandardServiceRecoveryAction(request) || directory != nil || peer.record.BootID != prior.record.BootID || peer.record.NetworkNamespace != prior.record.NetworkNamespace {
				return response, errors.Join(retiredErr, errors.New("standard service replacement lacks original cleanup scope"))
			}
		} else if err = prior.Current(ctx); err != nil {
			return response, err
		}
	}
	if beforeWrite != nil {
		beforeWrite()
	}
	if err = linuxStandardServiceWrite(channel, request, directory); err != nil {
		return response, err
	}
	body, files, err := linuxStandardServiceRead(channel)
	for _, file := range files {
		_ = file.Close()
	}
	if err != nil {
		return response, err
	}
	if len(files) != 0 {
		return response, errors.New("standard service response supplied unexpected native authority")
	}
	if err = linuxStandardServiceDecode(body, &response); err != nil {
		return response, err
	}
	if response.Schema != 1 || response.Session != request.Session || response.Action != request.Action || response.Complete == (response.Error != "") || len(response.Error) > 2048 {
		return response, errors.New("standard service returned another request's completion")
	}
	if err = peer.Current(ctx); err != nil {
		return response, err
	}
	if !replacing && prior != nil {
		if err := prior.Current(ctx); err != nil {
			return response, err
		}
	}
	if err := validateLinuxStandardServiceRecovery(prior, replacing, request, response); err != nil {
		return response, err
	}
	if response.Startup != nil && (request.Action != "start" || !response.Complete) || response.Complete && request.Action == "start" && response.Startup == nil {
		return response, errors.New("standard service response changed original startup ledger scope")
	}
	transferAction := standardTransferAction(request.Action)
	if response.Transfer != nil && !transferAction || transferAction && (response.MTU != nil || response.Startup != nil || response.Protection != nil || response.Complete && response.Transfer == nil) {
		return response, errors.New("standard response changed original transfer scope")
	}
	mtuAction := strings.HasPrefix(request.Action, "mtu-")
	if response.MTU != nil && !mtuAction || mtuAction && (response.Startup != nil || response.Protection != nil || response.Complete && response.MTU == nil) {
		return response, errors.New("standard service response changed original MTU scope")
	}
	bootstrapAction := request.Action == "boot-bootstrap" || request.Action == "boot-bootstrap-cleanup" || request.Action == "boot-bootstrap-ack"
	if response.Bootstrap != nil && !bootstrapAction || bootstrapAction && (response.ImageUpgrade != nil || response.Startup != nil || response.MTU != nil || response.Transfer != nil || response.Reverse != nil || response.Protection != nil || response.Complete && response.Bootstrap == nil) {
		return response, errors.New("service response changed original bootstrap scope")
	}
	if replacing {
		// The replacement is permanently scoped to cleanup of this session.
		// A lost close retains the previous descriptions for the next retry.
		proof := *response.Recovery
		peer.recovery, peer.predecessor = &proof, prior
		peer.recoveryImage = prior.recoveryImage
		*originalPeer = peer
	}
	response.transmittedDeadline = request.DeadlineNS
	response.authenticatedPeer = *originalPeer
	if pending := (*originalPeer).predecessor; pending != nil {
		if err := pending.CloseContext(ctx); err != nil {
			return response, err
		}
		(*originalPeer).predecessor = nil
	}
	if !response.Complete {
		return response, errors.New(response.Error)
	}
	return response, ctx.Err()
}

func (o *linuxStandardServiceLaunch) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("standard Start omitted original context")
	}
	work := ctx
	if o.reverse != nil {
		bounded, cancel := context.WithDeadline(ctx, o.reverse.deadline)
		defer cancel()
		work = bounded
	}
	if err := desktopnetwork.LockContext(work, &o.mu); err != nil {
		return err
	}
	defer o.mu.Unlock()
	if o.registered || ctx == nil || ctx.Err() != nil {
		return errors.New("standard service launch was cancelled or reused")
	}
	if err := desktopExternalDirectoryCurrent(o.prepared.launch); err != nil {
		return err
	}
	// Capture the prior pointer before publication, then take its owner lock
	// outside app.mu. Stop holds prior.mu before app.mu; preserve that order.
	if err := desktopnetwork.LockContext(work, &o.app.mu); err != nil {
		return err
	}
	rawPrior, hasPrior := linuxStandardServiceOwners.Load(o.app)
	o.app.mu.Unlock()
	var prior *linuxStandardServiceLaunch
	if hasPrior {
		var ok bool
		prior, ok = rawPrior.(*linuxStandardServiceLaunch)
		if !ok || prior == nil || prior == o {
			return errors.New("standard service already has another original owner")
		}
		if err := desktopnetwork.LockContext(work, &prior.mu); err != nil {
			return err
		}
	}
	unlockPrior := func() {
		if prior != nil {
			prior.mu.Unlock()
		}
	}
	if err := desktopnetwork.LockContext(work, &o.app.mu); err != nil {
		unlockPrior()
		return err
	}
	if o.app.cmd != nil || o.app.checkCapturedConnectionOperationLocked(ctx) != nil || o.app.connectionCancelIntent == ctx {
		o.app.mu.Unlock()
		unlockPrior()
		return errors.New("standard service cannot replace another captured operation")
	}
	if prior != nil {
		if !prior.joined || !linuxStandardServiceOwners.CompareAndSwap(o.app, prior, o) {
			o.app.mu.Unlock()
			unlockPrior()
			return errors.New("standard service already has a retained unjoined owner")
		}
	} else if _, loaded := linuxStandardServiceOwners.LoadOrStore(o.app, o); loaded {
		o.app.mu.Unlock()
		return errors.New("standard service owner changed before admission")
	}
	o.app.cmd = o.Command()
	o.app.state.Mode, o.app.state.LogicalMode, o.app.state.RuntimeMode, o.app.state.Base, o.app.state.RouterID = "standard-exit", "standard-exit", o.prepared.runtimeMode, o.prepared.base, o.prepared.routerID
	o.app.state.Connected, o.app.state.Phase, o.app.state.LastError = false, "standard-exit:starting", ""
	o.registered = true
	if prior != nil {
		// Publish only while the exact prior peer remains locked and reachable.
		o.peer, prior.peer = prior.peer, nil
	}
	o.app.mu.Unlock()
	unlockPrior()
	if o.reverse != nil {
		if err := o.reverse.startLocked(work); err != nil {
			return err
		}
	}
	if err := o.prepared.requestEpoch.begin(work); err != nil {
		return err
	}
	if err := o.callIntent(work, ctx, o.request, o.prepared.directory); err != nil {
		return err
	}
	cancelled, err := o.finishStartContext(work, ctx)
	if err != nil {
		return err
	}
	if cancelled {
		return errConnectionOperationCancelled
	}
	return errors.Join(work.Err(), ctx.Err())
}

// The final reply does not renew the original admission budget. This read keeps
// the same application mutex and exact connection-operation identity.
func (o *linuxStandardServiceLaunch) finishStartContext(work, operation context.Context) (bool, error) {
	if err := desktopnetwork.LockContext(work, &o.app.mu); err != nil {
		return false, err
	}
	defer o.app.mu.Unlock()
	return o.app.connectionCancelIntent == operation, errors.Join(o.currentIntentLocked(operation, o.Command()), work.Err())
}

func (o *linuxStandardServiceLaunch) Current(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.joined || ctx == nil || ctx.Err() != nil {
		return errors.New("standard service engine is not current")
	}
	if err := o.currentIntent(ctx, o.Command()); err != nil {
		return err
	}
	if err := desktopExternalDirectoryCurrent(o.prepared.launch); err != nil {
		return err
	}
	request := linuxStandardServiceRequest{Schema: 1, Action: "current", Session: o.request.Session}
	if err := o.call(ctx, request, nil); err != nil {
		return err
	}
	return o.currentIntent(ctx, o.Command())
}

func (o *linuxStandardServiceLaunch) closeCopies() error {
	if o.copiesClosed {
		return nil
	}
	if o.prepared.requestEpoch != nil && !o.prepared.requestEpoch.closed {
		return errors.New("standard controller copies retain an unjoined original observer")
	}
	if o.prepared.closedFiles == nil {
		o.prepared.closedFiles = make(map[*os.File]bool)
	}
	for _, file := range []*os.File{o.prepared.image, o.prepared.config, o.prepared.sourceImage, o.prepared.sourceConfig, o.prepared.directory, o.prepared.namespace} {
		if file == nil || o.prepared.closedFiles[file] {
			continue
		}
		if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			return err
		}
		o.prepared.closedFiles[file] = true
	}
	if o.prepared.launch.directoryRoot != nil {
		if err := o.prepared.launch.directoryRoot.Close(); err != nil {
			return err
		}
		o.prepared.launch.directoryRoot = nil
	}
	o.copiesClosed = true
	return nil
}

func (o *linuxStandardServiceLaunch) Discard() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.registered {
		return nil
	}
	return o.prepared.Discard()
}

type linuxStandardServiceStop struct {
	owner     *linuxStandardServiceLaunch
	command   *exec.Cmd
	operation context.Context
}

func captureLinuxStandardServiceStop(a *app) (desktopRetainedStopCapture, error) {
	raw, ok := linuxStandardServiceOwners.Load(a)
	if !ok {
		return nil, nil
	}
	owner, ok := raw.(*linuxStandardServiceLaunch)
	if !ok || owner == nil {
		return nil, errors.New("standard service lost its retained launch owner")
	}
	a.mu.Lock()
	capture := &linuxStandardServiceStop{owner: owner, command: a.cmd, operation: a.connectionContext}
	a.mu.Unlock()
	return capture, owner.currentIntent(capture.operation, capture.command)
}

func (s *linuxStandardServiceStop) Retire(ctx context.Context, command *exec.Cmd, release bool) error {
	o := s.owner
	if command != s.command || ctx == nil || ctx.Err() != nil {
		return errors.New("standard service Stop lost its original deadline or command")
	}
	if err := o.currentIntentContext(ctx, s.operation, s.command); err != nil {
		return err
	}
	// The optimizer's original rollback needs the live activation and owner
	// mutex, so join it before cancelling the monitor or acquiring that mutex.
	if err := stopLinuxStandardServiceMTUUI(ctx, o); err != nil {
		return err
	}
	if err := o.stopMonitor(ctx); err != nil {
		return err
	}
	if err := desktopnetwork.LockContext(ctx, &o.mu); err != nil {
		return err
	}
	defer o.mu.Unlock()
	if command != s.command || ctx == nil || ctx.Err() != nil {
		return errors.New("standard service Stop lost its original deadline or command")
	}
	if err := o.currentIntentContext(ctx, s.operation, s.command); err != nil {
		return err
	}
	if o.reverse != nil && !o.reverse.resolved.Load() {
		if err := o.reverse.resolveLocked(ctx); err != nil {
			return err
		}
	}
	// The original service must receive FD10 Stop before waiting for a held
	// native call. Retain the controller token until actual joined history is
	// returned by that same service's retirement-only evidence path.
	serviceStopped := o.retirementReady && (o.retirementRelease || !release || o.prepared.protectionPolicy != "on-connect")
	if !serviceStopped {
		var err error
		serviceStopped, err = s.stopPendingMTULocked(ctx, release)
		if err != nil {
			return err
		}
	}
	if err := o.prepared.requestEpoch.close(ctx); err != nil {
		return err
	}
	if o.attempted && !serviceStopped {
		request := linuxStandardServiceRequest{Schema: 1, Action: "stop", Session: o.request.Session, Release: release}
		if err := o.call(ctx, request, nil); err != nil {
			return err
		}
	} else if !o.attempted {
		if err := o.prepared.discardContext(ctx); err != nil {
			return err
		}
		o.copiesClosed = true
	}
	if err := o.closeCopies(); err != nil {
		return err
	}
	if err := o.currentIntentContext(ctx, s.operation, s.command); err != nil {
		return err
	}
	// A failed optional announcement or local descriptor close must not ask
	// the service to reconstruct already-compacted cleanup on the next retry.
	o.retirementReady, o.retirementRelease = true, o.retirementRelease || release
	if o.attempted && o.peer != nil {
		// The service retains original FD11 and request descriptions through
		// Stop. Only this acknowledgement follows actual local token/copy
		// retirement and lets it compact the durable cleanup history. Losing
		// its reply cannot undo that completed cleanup: the service may have
		// already durably accepted and compacted it. If acceptance failed,
		// the original caller's actual death remains the later release proof.
		request := linuxStandardServiceRequest{Schema: 1, Action: "recovery-finish", Session: o.request.Session}
		ack, done := context.WithTimeout(ctx, time.Second)
		_ = o.call(ack, request, nil)
		done()
	}
	held := o.attempted && (o.reverse == nil || o.reverse.committed.Load()) && (o.prepared.protectionPolicy == "always" || !release && o.prepared.protectionPolicy == "on-connect")
	if !held && o.peer != nil {
		if err := o.peer.Close(); err != nil {
			return err
		}
		o.peer = nil
	}
	if err := desktopnetwork.LockContext(ctx, &o.app.mu); err != nil {
		return err
	}
	defer o.app.mu.Unlock()
	if o.app.cmd != s.command || o.app.connectionContext != s.operation {
		return errors.New("standard service completion belongs to a replaced controller")
	}
	if !held && !linuxStandardServiceOwners.CompareAndDelete(o.app, o) {
		return errors.New("standard service cleanup cannot remove a replacement owner")
	}
	o.joined = true
	o.retirementReady, o.retirementRelease = false, false
	o.app.cmd = nil
	o.app.state.Connected = false
	o.app.state.Mode, o.app.state.RuntimeMode, o.app.state.LogicalMode, o.app.state.Base, o.app.state.Phase, o.app.state.LastError = "off", "off", "off", "", "off", ""
	return nil
}

func linuxStandardServiceFailureOwned(a *app, expected legacyStandardExitLaunch, retired bool) (bool, bool) {
	owner, ok := expected.(*linuxStandardServiceLaunch)
	if !ok {
		return false, false
	}
	actual, exists := linuxStandardServiceOwners.Load(a)
	// The shipping route holds a.mu across this guard and the state update.
	// Re-locking here would deadlock every remote Connect after Start.
	if retired {
		return (!exists || actual == owner && owner.joined) && a.cmd == nil, true
	}
	return exists && actual == owner && a.cmd == owner.Command(), true
}

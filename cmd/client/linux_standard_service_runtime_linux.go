//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobiletor"
	"router-vpn/internal/standardengine"
)

type linuxStandardServiceSession struct {
	request                linuxStandardServiceRequest
	peer                   *linuxStandardServicePeer
	owner                  *linuxLegacyStandardExitOwner
	joined                 bool
	cleanupPending         bool
	cleanupError           string
	retirementAcknowledged bool
	network                *linuxStandardServiceNetwork
	mtu                    *linuxStandardServiceMTU
}

// Recovered launches retain only original cleanup descriptions. They never
// become live sessions or acquire a replacement engine or network observer.
type linuxStandardRestartSession struct {
	requestFrame *linuxStandardRestartFrame
	engineFrame  *linuxStandardRestartFrame
	acknowledged bool
	protection   *legacyExitProtectionSlot
}

// The app here is the service's actual process/state owner. Its commands are
// created, started and waited by this process, never reconstructed from a
// client's PID or represented by a controller-side exec.Cmd.Process.
type linuxStandardService struct {
	restart              *linuxStandardRestart
	bootstrap            *linuxStandardServiceBootBootstrap
	bootstrapHistory     map[string]linuxStandardBootBootstrapHistory
	imageAuthority       *linuxStandardImageAuthority
	imageUpgrade         *linuxStandardImageUpgrade
	gate                 chan struct{}
	app                  *app
	root                 string
	image, namespace     os.FileInfo
	session              *linuxStandardServiceSession
	boot                 *legacyExitProtectionSlot
	legacyBoot           *linuxStandardServiceLegacyBoot
	retired              map[string]struct{}
	prepare              func(*app, *exec.Cmd, string, string, string) (legacyStandardExitLaunch, error)
	workers              sync.WaitGroup
	quiescing            bool
	shutdown             chan struct{}
	shutdownOnce         sync.Once
	bootFailure          error
	readiness            string
	bootRetryAfter       time.Time
	reverse              *linuxStandardServiceReverse
	reverseHistory       map[string]*linuxStandardServiceReverse
	reverseSourceOnly    func(context.Context, mobiletor.DesktopLinuxClosedTransferSnapshot) error
	reverseSourcePresent func(context.Context, mobiletor.DesktopLinuxClosedTransferSnapshot) error
	reversePin           func(context.Context, *linuxLegacyStandardExitOwner, string) (linuxStandardReversePin, error)
	transferHistory      map[string]linuxStandardServiceTransferResponse
	transfer             *linuxStandardServiceTransfer
	protectionView       *linuxStandardServiceProtection
	protectionAbsence    func(context.Context) error
	tunAbsent            func() error
	openNetwork          func(context.Context, context.Context) (linuxStandardNetworkObserver, error) // explicit native-observer fixture boundary; nil uses the kernel
}

func newLinuxStandardService(root string, image, namespace os.FileInfo) *linuxStandardService {
	s := &linuxStandardService{gate: make(chan struct{}, 1), root: root, image: image, namespace: namespace,
		app:     &app{cfg: common.ClientConfig{ProfilesFile: filepath.Join(root, "routers.json"), ScriptsDir: filepath.Join(root, "modes"), StateFile: filepath.Join(root, "state.json")}},
		prepare: prepareLegacyStandardExitOwnerWithLocalRuntime, retired: make(map[string]struct{}), shutdown: make(chan struct{})}
	s.gate <- struct{}{}
	return s
}

// This private constructor always keeps the engine inside the service. The
// public preparation dispatcher may select a remote owner in a GUI controller.
func prepareLegacyStandardExitOwnerWithLocalRuntime(a *app, command *exec.Cmd, mode, base, id string) (legacyStandardExitLaunch, error) {
	return prepareLegacyStandardExitOwnerWithEngine(a, command, mode, base, id, legacyExitTUNAbsent, physicalNetworkIdentity, true)
}

func linuxStandardProfileDigest(profile common.RouterProfile) (string, error) {
	body, err := json.Marshal(profile)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func (s *linuxStandardService) loadProfiles() error {
	return s.loadProfilesContext(context.Background())
}

func (s *linuxStandardService) loadProfilesContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	body, err := readPrivateRegular(filepath.Join(s.root, "routers.json"), maxPrivateStoreBytes)
	if err != nil {
		return err
	}
	store, load, err := decodePrivateProfiles(body)
	if err != nil {
		return err
	}
	for i := range store.Profiles {
		if !validProfileID(store.Profiles[i].ID) {
			return errors.New("standard service profile store has an invalid identity")
		}
		applyProfileDefaults(&store.Profiles[i])
	}
	if err := desktopnetwork.LockContext(ctx, &s.app.mu); err != nil {
		return err
	}
	s.app.profiles = store
	s.app.profileLoad = load
	s.app.mu.Unlock()
	return ctx.Err()
}

func (s *linuxStandardService) operation(ctx context.Context) func() {
	// The service gate is held for this entire real authenticated operation.
	// A fresh bounded request never borrows another request's cancellation.
	s.app.mu.Lock()
	s.app.connectionContext = ctx
	s.app.connectionCancelIntent = nil
	s.app.mu.Unlock()
	return func() {
		s.app.mu.Lock()
		if s.app.connectionContext == ctx {
			s.app.connectionContext = nil
			s.app.connectionCancelIntent = nil
		}
		s.app.mu.Unlock()
	}
}

func (s *linuxStandardService) retire(ctx context.Context, release bool) (failure error) {
	if s.session == nil {
		return nil
	}
	defer func() {
		s.session.cleanupPending = failure != nil
		if failure != nil {
			s.session.cleanupError = failure.Error()
		} else {
			s.session.cleanupError = ""
		}
	}()
	finish := s.operation(ctx)
	defer finish()
	if err := s.session.mtu.drainForStop(ctx); err != nil {
		return err
	}
	if err := s.closeNetwork(ctx, s.session); err != nil {
		return err
	}
	if s.session.joined {
		// A previous hold-protection Stop joined the engine but can still own
		// On-connect policy. A later ordinary Stop must use that same retained
		// detached creator; it cannot report release just from joined=true.
		stop, err := captureLegacyExitDetachedProtectionStop(s.app)
		if err != nil || stop == nil {
			return err
		}
		return stop.Retire(ctx, nil, release)
	}
	owner := s.session.owner
	if owner == nil {
		return errors.New("standard service retained an incomplete original engine preparation")
	}
	if !owner.registered {
		if err := owner.discardContext(ctx); err != nil {
			return err
		}
		s.session.joined = true
		s.retired[s.session.request.Session] = struct{}{}
		return nil
	}
	stop, err := captureLegacyStandardExitStop(s.app)
	if err != nil || stop == nil {
		return errors.Join(err, errors.New("standard service lost its original engine Stop owner"))
	}
	if err = stop.Retire(ctx, owner.command, release); err != nil {
		return err
	}
	s.session.joined = true
	s.retired[s.session.request.Session] = struct{}{}
	return nil
}

func (s *linuxStandardService) previous(ctx context.Context, peer *linuxStandardServicePeer, session string) error {
	if s.session == nil {
		return nil
	}
	old := s.session
	if old.request.Session == session && old.peer.record == peer.record {
		return nil
	}
	if old.peer.record != peer.record {
		dead, err := old.peer.Retired()
		if err != nil {
			return err
		}
		if !dead {
			return errors.New("standard service cannot transfer a live original controller's ownership")
		}
	}
	if !old.joined {
		dead, err := old.peer.Retired()
		if err != nil {
			return err
		}
		if !dead {
			return errors.New("standard service still owns another live controller's engine")
		}
		// Losing the original controller is not an explicit Disconnect. Hold
		// its protection until the successor creator has been established.
		if err = s.retire(ctx, false); err != nil {
			return err
		}
	}
	if s.restart != nil && !old.retirementAcknowledged {
		dead, err := old.peer.Retired()
		if err != nil {
			return err
		}
		if !dead {
			return errors.New("finish the original controller's cleanup acknowledgement before replacement")
		}
		old.retirementAcknowledged = true
	}
	if (s.protectionView == nil || s.protectionView.peer != old.peer) && old.peer != peer {
		if err := old.peer.Close(); err != nil {
			return err
		}
	}
	if old.peer.record != peer.record {
		s.retired = make(map[string]struct{})
	}
	s.session = nil
	return nil
}

func (s *linuxStandardService) start(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest, directory *os.File) error {
	return s.startPreparedMode(ctx, peer, request, directory, false)
}

func (s *linuxStandardService) startPreparedMode(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest, directory *os.File, guardOnly bool) error {
	if s.protectionView != nil && s.protectionView.data.Pending {
		return errors.New("finish the accepted original standard protection Off change before connecting")
	}
	if _, retired := s.retired[request.Session]; retired {
		return errors.New("standard service Start was cancelled or already retired")
	}
	if len(s.retired) >= 4096 {
		return errors.New("standard service controller request inventory is full; restart the idle controller")
	}
	if directory == nil || filepath.Clean(request.Directory) != request.Directory ||
		!strings.HasPrefix(request.Directory, filepath.Join(s.root, "run", "native-standard-exit")+string(os.PathSeparator)) ||
		!validProfileID(request.ProfileID) || request.Base != "external" || !strings.HasPrefix(request.RuntimeMode, "standard-") || !strings.HasPrefix(request.RouterID, "standard:") || !validProfileID(strings.TrimPrefix(request.RouterID, "standard:")) || request.NetworkID == "" ||
		len(request.RuntimeMode) > 64 || strings.ContainsAny(request.RuntimeMode, "/\\\x00") {
		return errors.New("standard service launch escaped its captured direct runtime")
	}
	if err := s.previous(ctx, peer, request.Session); err != nil {
		return err
	}
	if s.session != nil {
		original := s.session.request
		original.BudgetMS = request.BudgetMS
		original.DeadlineNS = request.DeadlineNS
		if !reflect.DeepEqual(original, request) || s.session.joined {
			return errors.New("standard service launch identity was reused for different work")
		}
		if s.reverse != nil && s.reverse.session == s.session && !s.session.owner.started {
			if guardOnly {
				return errors.New("reverse guard preparation is already retained")
			}
			if !s.reverse.committed || s.reverse.phase != "committed" || time.Now().UnixNano() >= s.reverse.request.Intent.DeadlineNS {
				return errors.New("reverse Start has no unexpired source-absence acknowledgement")
			}
			work, cancel := context.WithDeadline(ctx, time.Unix(0, s.reverse.request.Intent.DeadlineNS))
			defer cancel()
			finish, err := s.operationContext(work)
			if err != nil {
				return err
			}
			defer finish()
			return s.startPreparedOwner(work, peer, s.session.owner)
		}
		finish, err := s.operationContext(ctx)
		if err != nil {
			return err
		}
		defer finish()
		if err := s.session.owner.Current(ctx); err != nil {
			return err
		}
		return s.networkCurrent(ctx, s.session, false)
	}
	if s.bootFailure != nil {
		if err := s.repairBoot(ctx); err != nil {
			return err
		}
	}
	if err := s.loadProfilesContext(ctx); err != nil {
		return err
	}
	if err := s.app.guardProfileLoadPendingContext(ctx); err != nil {
		return err
	}
	if err := desktopnetwork.LockContext(ctx, &s.app.mu); err != nil {
		return err
	}
	profile, ok := s.app.profileByIDLocked(request.ProfileID)
	s.app.mu.Unlock()
	digest, err := linuxStandardProfileDigest(profile)
	if err != nil || !ok || digest != request.ProfileSHA256 {
		return errors.Join(err, errors.New("standard service selected profile changed before original launch"))
	}
	actual, err := directory.Stat()
	named, namedErr := os.Lstat(request.Directory)
	if err != nil || namedErr != nil || !actual.IsDir() || !os.SameFile(actual, named) || !ownedDesktopInfo(actual) {
		return errors.Join(err, namedErr, errors.New("standard service lost the original transferred workspace"))
	}
	command := exec.Command("bash", filepath.Join(s.root, "modes", "native-standard-exit-linux.sh"), "up", request.Directory, request.Endpoint, request.ProfileID)
	command.Dir = s.root
	command.Env = []string{"HOME=/root", "LANG=C.UTF-8", "PATH=" + filepath.Join(s.root, "bin") + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOMEVPN_ROOT=" + s.root, "HOMEVPN_PROFILE_ID=" + request.ProfileID, "HOMEVPN_POLICY_PROFILE_ID=" + request.ProfileID, "HOMEVPN_STANDARD_ENGINE=stock", "HOMEVPN_ENDPOINT=" + request.Endpoint}
	finish, err := s.operationContext(ctx)
	if err != nil {
		return err
	}
	defer finish()
	prepared, err := s.prepare(s.app, command, request.RuntimeMode, request.Base, request.RouterID)
	if err != nil {
		if original, ok := prepared.(*linuxLegacyStandardExitOwner); ok && original != nil {
			original.session = request.Session
			s.session = &linuxStandardServiceSession{request: request, peer: peer, owner: original}
		}
		return err
	}
	owner, ok := prepared.(*linuxLegacyStandardExitOwner)
	if !ok || owner == nil {
		if prepared != nil {
			_ = prepared.Discard()
		}
		return errors.New("standard service preparation did not retain its actual engine")
	}
	// Retain the original prepared observer/files before any later source
	// validation can fail. Cleanup uses this same owner and peer on retry.
	owner.session = request.Session
	s.session = &linuxStandardServiceSession{request: request, peer: peer, owner: owner}
	if owner.digest != request.ConfigSHA256 {
		return errors.New("standard service captured another configuration")
	}
	if owner.dns == nil || owner.dns.networkID != request.NetworkID {
		return errors.New("standard service physical network changed since controller preparation")
	}
	if err = desktopExternalDirectoryCurrent(owner.launch); err != nil {
		return err
	}
	captured, err := owner.directory.Stat()
	if err != nil || !os.SameFile(captured, actual) {
		return errors.Join(err, errors.New("standard service workspace changed while sealing original engine"))
	}
	if owner.native != nil {
		native := owner.native
		s.session.network = &linuxStandardServiceNetwork{session: s.session, owner: owner, observer: native.tracker, lifetime: native.lifetime, cancel: native.cancel}
		native.adopted = true
	}
	if guardOnly {
		return s.prepareReverseGuard(ctx, owner)
	}
	return s.startPreparedOwner(ctx, peer, owner)
}

func (s *linuxStandardService) startPreparedOwner(ctx context.Context, peer *linuxStandardServicePeer, owner *linuxLegacyStandardExitOwner) error {
	if owner.native != nil {
		if err := owner.native.prepareStart(ctx); err != nil {
			return err
		}
	}
	if err := peer.Current(ctx); err != nil {
		return err
	}
	if owner.native != nil {
		if err := s.publishRestartPrestart(ctx, owner.native); err != nil {
			return err
		}
	}
	started := owner.Start(ctx)
	if owner.native != nil && owner.started && owner.originalPIDFD != nil {
		if err := s.publishRestartEngine(ctx, owner.native); err != nil {
			return errors.Join(started, err)
		}
	}
	if started != nil {
		return started
	}
	if owner.native != nil {
		if err := owner.native.finishStart(ctx); err != nil {
			return err
		}
	}
	if s.boot != nil && s.boot.closed {
		s.boot = nil
	}
	return errors.Join(ctx.Err(), peer.Current(ctx))
}

func (s *linuxStandardService) handle(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest, files []*os.File) (failure error) {
	return s.handleWithStartup(ctx, peer, request, files, nil)
}

func (s *linuxStandardService) handleWithStartup(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest, files []*os.File, startup **linuxStandardServiceStartup) (failure error) {
	if request.Bootstrap != nil || request.ProfileRevision != "" || request.ResultRevision != "" || request.MTU != nil || request.Transfer != nil || request.Reverse != nil {
		return errors.New("runtime request supplied unrelated protection source")
	}
	if request.Schema != 1 || !validControllerOwnerToken(request.Session) || request.BudgetMS < 1 || request.BudgetMS > 120000 || request.DeadlineNS <= time.Now().UnixNano() {
		return errors.New("standard service request has invalid bounded identity")
	}
	if err := peer.Current(ctx); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.gate:
	}
	defer func() { s.gate <- struct{}{} }()
	if request.Action != "recovery-finish" {
		if err := s.publishRestartRequest(ctx, peer, request); err != nil {
			return err
		}
	}
	if s.quiescing || s.bootstrapPending() || s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
		return errors.New("standard service is retiring its original idle lifetime")
	}
	defer func() {
		if failure != nil && request.Action == "start" && s.session != nil && s.session.request.Session == request.Session && s.session.peer.record == peer.record {
			s.session.cleanupPending = true
			s.session.cleanupError = failure.Error()
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	current, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || !os.SameFile(current, s.namespace) {
		return errors.Join(err, errors.New("standard service left its original network namespace"))
	}
	if s.reversePending() && (request.Action == "start" || request.Action == "stop") {
		return errors.New("reverse guard transfer must resolve before ordinary engine actions")
	}
	if s.transferPending() && (request.Action == "start" || request.Action == "stop" && request.Release) {
		return errors.New("original cross-adapter transfer must settle before release or replacement")
	}
	if request.Action == "start" {
		if len(files) != 1 {
			return errors.New("standard service Start requires its original workspace descriptor")
		}
		if err := s.start(ctx, peer, request, files[0]); err != nil {
			return err
		}
		if startup != nil {
			var err error
			*startup, err = s.startupResponse(ctx, peer, request)
			return err
		}
		return nil
	}
	if len(files) != 0 {
		return errors.New("standard service action supplied unexpected native authority")
	}
	if request.Directory != "" || request.ConfigSHA256 != "" || request.ProfileID != "" || request.ProfileSHA256 != "" || request.Endpoint != "" || request.RuntimeMode != "" || request.Base != "" || request.NetworkID != "" || request.RouterID != "" {
		return errors.New("standard service action changed its original launch parameters")
	}
	if request.Action == "stop" && s.session == nil {
		// Stop can overtake Start after a lost response. Retain its exact
		// cancellation so a late Start cannot execute after the absent ack.
		s.session = &linuxStandardServiceSession{request: request, peer: peer, joined: true}
		s.retired[request.Session] = struct{}{}
		return nil
	}
	if s.session == nil || s.session.request.Session != request.Session || s.session.peer.record != peer.record {
		return errors.New("standard service request does not own its original engine")
	}
	switch request.Action {
	case "stop":
		return s.retire(ctx, request.Release)
	case "recovery-finish":
		if request.Release || !s.session.joined || s.session.cleanupPending {
			return errors.New("cleanup acknowledgement requires the original completed Stop")
		}
		if err := s.publishRestartRequest(ctx, peer, request); err != nil {
			return err
		}
		s.session.retirementAcknowledged = true
		return nil
	case "current":
		if s.session.cleanupPending {
			return fmt.Errorf("standard service retains incomplete original cleanup: %s", s.session.cleanupError)
		}
		if request.Release || s.session.joined {
			return errors.New("standard service engine is already retired")
		}
		finish := s.operation(ctx)
		defer finish()
		if err := s.session.owner.Current(ctx); err != nil {
			return err
		}
		return s.observationNetworkCurrent(ctx, s.session, false)
	case "observe":
		if request.Release || s.session.joined || s.session.cleanupPending {
			return errors.New("standard service original runtime is retired or needs cleanup")
		}
		if err := s.loadProfiles(); err != nil {
			return err
		}
		if err := s.observationNetworkCurrent(ctx, s.session, true); err != nil {
			return err
		}
		if err := s.session.owner.legacyDNSCurrent(ctx); err != nil {
			return err
		}
		return s.observationNetworkCurrent(ctx, s.session, true)
	case "prove-dns", "dns-current":
		if request.Release || s.session.joined || s.session.cleanupPending {
			return errors.New("standard service DNS has no original live engine")
		}
		finish := s.operation(ctx)
		defer finish()
		if err := s.loadProfiles(); err != nil {
			return err
		}
		if request.Action == "prove-dns" {
			return s.proveDNSWithNetwork(ctx)
		}
		if err := s.observationNetworkCurrent(ctx, s.session, true); err != nil {
			return err
		}
		if err := linuxStandardServiceDNSReceiptCurrent(ctx, s.session.owner); err != nil {
			return err
		}
		return s.observationNetworkCurrent(ctx, s.session, true)
	default:
		return errors.New("standard service action is unavailable")
	}
}

func (s *linuxStandardService) connection(connection *net.UnixConn) {
	if err := s.restart.begin(); err != nil {
		connection.Close()
		s.workers.Done()
		return
	}
	defer s.restart.end()
	if s.imageConnection(connection) {
		return
	}
	s.connectionWithRoles(connection, []string{filepath.Join(s.root, "router-vpn-client"), linuxOwnedControllerArgument}, []string{filepath.Join(s.root, "router-vpn-client"), linuxStandardServiceUpgradeArgument})
}

// Native recovery has already proved retirement before these retained caller
// capabilities become queryable. An old request can only collect its cleanup.
func (s *linuxStandardService) recoverRestartSessions(ctx context.Context, frames []linuxStandardRestartFrame) error {
	if s.restart == nil {
		return nil
	}
	base := 0
	for i := range frames {
		if frames[i].record.Kind == "idle" || frames[i].record.Kind == "empty" {
			base = i + 1
		}
	}
	sessions := make(map[string]*linuxStandardRestartSession)
	if base > 0 {
		idle := &frames[base-1]
		if idle.record.Kind == "idle" && idle.record.Request != nil {
			if len(idle.files) != 9 || idle.record.Peer == nil || idle.record.Creator == nil {
				return errors.New("restart idle protection lost its original caller")
			}
			// The single checkpoint already proves native retirement and the
			// caller's FD11 acknowledgement. Keep just its future explicit Stop
			// authority while the original detached guard remains selected.
			record := idle.record
			if record.Creator.Validate() != nil || record.Peer.Validate() != nil || !validControllerOwnerToken(record.Request.Session) {
				return errors.New("restart idle protection changed its original caller identity")
			}
			sessions[record.Request.Session] = &linuxStandardRestartSession{requestFrame: idle, acknowledged: true}
		}
	}
	for i := base; i < len(frames); i++ {
		f := &frames[i]
		q := f.record.Request
		if f.record.Kind != "request" || q == nil || q.Action != "start" && q.Action != "stop" && q.Action != "reverse-prepare" {
			continue
		}
		if f.record.Creator == nil || f.record.Creator.Validate() != nil || f.record.Peer == nil || f.record.Peer.Validate() != nil || len(f.files) != 6 || !validControllerOwnerToken(q.Session) {
			return errors.New("restart launch lost its original caller capability")
		}
		old := sessions[q.Session]
		if old == nil {
			sessions[q.Session] = &linuxStandardRestartSession{requestFrame: f}
			continue
		}
		if *old.requestFrame.record.Peer != *f.record.Peer || !bytes.Equal(old.requestFrame.record.PeerArguments, f.record.PeerArguments) || !linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(old.requestFrame), linuxStandardRestartCallerFiles(f)) {
			return errors.New("restart launch substituted its original controller")
		}
		prior := *old.requestFrame.record.Request
		if q.Action == "start" && prior.Action == "start" {
			prior.BudgetMS, prior.DeadlineNS = q.BudgetMS, q.DeadlineNS
			if !reflect.DeepEqual(prior, *q) {
				return errors.New("restart launch reused its original session for another configuration")
			}
		} else if q.Action == "start" {
			old.requestFrame = f
		}
	}
	for i := base; i < len(frames); i++ {
		f := &frames[i]
		switch f.record.Kind {
		case "engine", "prestart", "engine-retired":
			if f.record.Engine == nil {
				return errors.New("restart engine omitted its original capture")
			}
			index := 4
			if f.record.Kind == "prestart" {
				index = 3
			}
			if len(f.files) <= index {
				return errors.New("restart engine omitted its sealed original launch")
			}
			raw, err := standardengine.ReadSealed(f.files[index], 2048)
			if err != nil {
				return err
			}
			capture, err := standardengine.DecodeCapture(raw, f.record.Engine.CaptureSHA256)
			if err != nil {
				return err
			}
			entry := sessions[capture.Session]
			if entry == nil || entry.requestFrame.record.Request.Action != "start" && entry.requestFrame.record.Request.Action != "reverse-prepare" {
				return errors.New("restart engine has no retained original Start request")
			}
			q := entry.requestFrame.record.Request
			if capture.ConfigSHA256 != q.ConfigSHA256 || capture.Mode != q.RuntimeMode {
				return errors.New("restart engine changed its accepted original launch")
			}
			if entry.engineFrame != nil && entry.engineFrame.record.Engine.CaptureSHA256 != f.record.Engine.CaptureSHA256 {
				return errors.New("restart session captured two different native launches")
			}
			if entry.engineFrame == nil || entry.engineFrame.record.Kind == "prestart" || f.record.Kind == "engine" {
				entry.engineFrame = f
			}
		case "request":
			q := f.record.Request
			if q == nil || q.Action != "recovery-finish" {
				continue
			}
			entry := sessions[q.Session]
			if entry == nil || f.record.Peer == nil || *entry.requestFrame.record.Peer != *f.record.Peer || !linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(entry.requestFrame), linuxStandardRestartCallerFiles(f)) {
				return errors.New("restart acknowledgement changed its original caller")
			}
			entry.acknowledged = true
		}
	}
	// A reverse preparation that never launched an engine has no FD11 readers
	// to retain. Its authenticated terminal acknowledgement retires that exact
	// preparation; an admitted engine still needs the ordinary Stop acknowledgement.
	for i := base; i < len(frames); i++ {
		f := &frames[i]
		q := f.record.Request
		if f.record.Kind != "request" || q == nil || q.Action != "reverse-ack" || q.Reverse == nil {
			continue
		}
		entry := sessions[q.Session]
		if entry == nil || entry.engineFrame != nil || entry.requestFrame.record.Request.Action != "reverse-prepare" {
			continue
		}
		if f.record.Peer == nil || *entry.requestFrame.record.Peer != *f.record.Peer || !reflect.DeepEqual(entry.requestFrame.record.Request.Reverse, q.Reverse) || !linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(entry.requestFrame), linuxStandardRestartCallerFiles(f)) {
			return errors.New("restart reverse acknowledgement changed its original preparation")
		}
		entry.acknowledged = true
	}
	if raw, ok := legacyStandardProtectionOwners.Load(s.app); ok {
		p, ok := raw.(*legacyExitProtectionSlot)
		if !ok || p == nil {
			return errors.New("restart session lost its retained protection creator")
		}
		if entry := sessions[p.receipt.Session]; entry != nil {
			q := entry.requestFrame.record.Request
			if q.ConfigSHA256 != "" && q.ConfigSHA256 != p.receipt.ConfigSHA256 {
				return errors.New("restart protection changed the original engine configuration")
			}
			entry.protection = p
		}
	}
	s.restart.sessions = sessions
	return s.settleRetiredRestartClients(ctx)
}

func linuxStandardRestartCallerFiles(frame *linuxStandardRestartFrame) []*os.File {
	if frame == nil {
		return nil
	}
	if frame.record.Kind == "idle" && len(frame.files) == 9 {
		return frame.files[6:]
	}
	if frame.record.Kind == "request" && len(frame.files) == 6 {
		return frame.files[3:]
	}
	return nil
}

func linuxStandardRestartCallerRetired(frame *linuxStandardRestartFrame) (bool, error) {
	files := linuxStandardRestartCallerFiles(frame)
	if frame == nil || frame.record.Peer == nil || len(files) != 3 || files[0] == nil {
		return false, errors.New("restart request lost its original caller pidfd")
	}
	var identity syscall.Stat_t
	if err := syscall.Fstat(int(files[0].Fd()), &identity); err != nil {
		return false, err
	}
	if identity.Ino != frame.record.PeerPIDFDInode || identity.Ino == 0 {
		return false, errors.New("restart request replaced its original caller pidfd")
	}
	return legacyExitPIDFDState(files[0])
}

// The service gate is held. Actual death of the original caller proves that
// none of its local cleanup readers remain; a saved PID does not suffice.
func (s *linuxStandardService) settleRetiredRestartClients(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return errors.New("restart cleanup acknowledgement lost its bounded operation")
	}
	if s.restart == nil {
		return nil
	}
	for _, entry := range s.restart.sessions {
		if entry.acknowledged {
			continue
		}
		dead, err := linuxStandardRestartCallerRetired(entry.requestFrame)
		if err != nil {
			return err
		}
		entry.acknowledged = dead
	}
	if current := s.session; current != nil && current.joined && !current.cleanupPending && !current.retirementAcknowledged {
		dead, err := current.peer.Retired()
		if err != nil {
			return err
		}
		current.retirementAcknowledged = dead
	}
	return ctx.Err()
}

// Admission can fail before a live session or a transition object exists.
// Those published requests still belong to their surviving caller until its
// terminal acknowledgement or actual pidfd death permits queue compaction.
func (s *linuxStandardService) restartRequestsRetained(ctx context.Context) (bool, error) {
	if s.restart == nil {
		return false, nil
	}
	frames := s.restart.recovery
	base := 0
	for i := range frames {
		if frames[i].record.Kind == "idle" || frames[i].record.Kind == "empty" {
			base = i + 1
		}
	}
	for i := base; i < len(frames); i++ {
		f := &frames[i]
		q := f.record.Request
		if f.record.Kind != "request" || q == nil {
			continue
		}
		switch q.Action {
		case "recovery-finish", "transfer-ack", "reverse-ack", "image-ack", "boot-bootstrap-ack", "protection-ack":
			continue
		}
		dead, err := linuxStandardRestartCallerRetired(f)
		if err != nil {
			return true, err
		}
		if dead {
			continue
		}
		acknowledged := false
		for j := i + 1; j < len(frames); j++ {
			a := &frames[j]
			ack := a.record.Request
			if a.record.Kind != "request" || ack == nil || a.record.Peer == nil || f.record.Peer == nil || *a.record.Peer != *f.record.Peer || !linuxStandardRestartRequestAcknowledges(*q, *ack) {
				continue
			}
			if !bytes.Equal(a.record.PeerArguments, f.record.PeerArguments) || !linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(f), linuxStandardRestartCallerFiles(a)) {
				return true, errors.New("restart acknowledgement substituted original caller capabilities")
			}
			acknowledged = true
			break
		}
		if !acknowledged {
			return true, ctx.Err()
		}
	}
	return false, ctx.Err()
}

func linuxStandardRestartRequestAcknowledges(q, ack linuxStandardServiceRequest) bool {
	if q.Bootstrap != nil {
		if ack.Action == "boot-bootstrap-ack" && ack.Session == q.Session && ack.Bootstrap != nil && *q.Bootstrap == *ack.Bootstrap {
			return true
		}
		return ack.Action == "transfer-ack" && ack.Transfer != nil && ack.Transfer.Boot && ack.Transfer.Bootstrap != nil && ack.Transfer.Bootstrap.ID == q.Bootstrap.ID && ack.Transfer.ProfileID == q.Bootstrap.ProfileID && ack.Transfer.ProfileRevision == q.Bootstrap.ProfileRevision
	}
	if strings.HasPrefix(q.Action, "protection-") {
		return ack.Action == "protection-ack" && ack.Session == q.Session && ack.ProfileID == q.ProfileID && ack.ProfileRevision == q.ProfileRevision && ack.ResultRevision == q.ResultRevision
	}
	if q.Action == "start" || q.Action == "stop" {
		return ack.Action == "recovery-finish" && ack.Session == q.Session
	}
	if q.Transfer != nil {
		return ack.Action == "transfer-ack" && ack.Session == q.Session && ack.Transfer != nil && q.Transfer.ID == ack.Transfer.ID
	}
	if q.Reverse != nil {
		return ack.Action == "reverse-ack" && ack.Session == q.Session && ack.Reverse != nil && reflect.DeepEqual(*q.Reverse, *ack.Reverse)
	}
	if q.ImageUpgrade != nil && ack.Action == "image-ack" && ack.ImageUpgrade != nil && ack.ImageUpgrade.Envelope != nil {
		if q.ImageUpgrade.Envelope != nil {
			return reflect.DeepEqual(*q.ImageUpgrade.Envelope, *ack.ImageUpgrade.Envelope)
		}
		return q.ImageUpgrade.Generation != nil && reflect.DeepEqual(*q.ImageUpgrade.Generation, ack.ImageUpgrade.Envelope.NewGeneration)
	}
	return false
}

func (s *linuxStandardService) recoveredRestartRequest(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	select {
	case <-ctx.Done():
		return nil, true, ctx.Err()
	case <-s.gate:
	}
	defer func() { s.gate <- struct{}{} }()
	if response, handled, err := s.recoveredRestartSessionRequest(ctx, peer, q); handled {
		return response, true, err
	}
	if response, handled, err := s.recoveredRestartProtection(ctx, peer, q); handled {
		return response, true, err
	}
	return s.recoveredRestartTransition(ctx, peer, q)
}

func (s *linuxStandardService) recoveredRestartSessionRequest(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	if s.restart == nil || q.Transfer != nil || q.Reverse != nil || q.ImageUpgrade != nil {
		return nil, false, nil
	}
	entry := s.restart.sessions[q.Session]
	if entry == nil {
		return nil, false, nil
	}
	frame := entry.requestFrame
	if peer == nil || frame.record.Peer == nil || *frame.record.Peer != peer.record || !bytes.Equal(frame.record.PeerArguments, peer.arguments) {
		return nil, true, errors.New("recovered cleanup cannot accept a replacement controller")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, true, err
	}
	dead, err := linuxStandardRestartCallerRetired(frame)
	if err != nil || dead {
		return nil, true, errors.Join(err, errors.New("recovered cleanup original controller retired"))
	}
	directory, err := peer.task.DuplicateDirectory(ctx)
	if err != nil {
		return nil, true, err
	}
	same := linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(frame), []*os.File{peer.pidfd, directory, peer.command})
	err = directory.Close()
	if err != nil || !same {
		return nil, true, errors.Join(err, errors.New("recovered cleanup replaced original caller descriptions"))
	}
	if q.Schema != 1 || !validControllerOwnerToken(q.Session) || q.BudgetMS < 1 || q.BudgetMS > 120000 || q.DeadlineNS <= time.Now().UnixNano() || !linuxStandardServiceRecoveryAction(q) {
		return nil, true, errors.New("recovered session permits bounded original cleanup only")
	}
	plain := q
	plain.Schema, plain.Action, plain.Session, plain.BudgetMS, plain.DeadlineNS, plain.Release, plain.MTU = 0, "", "", 0, 0, false, nil
	if !reflect.DeepEqual(plain, linuxStandardServiceRequest{}) || q.Release && q.Action != "stop" {
		return nil, true, errors.New("recovered cleanup changed its fixed request scope")
	}
	response := &linuxStandardServiceResponse{Schema: 1, Session: q.Session, Action: q.Action, Complete: true}
	switch q.Action {
	case "stop":
		if q.MTU != nil {
			return nil, true, errors.New("recovered Stop supplied unrelated MTU scope")
		}
		if err = s.publishRestartRequest(ctx, peer, q); err != nil {
			return nil, true, err
		}
		if p := entry.protection; p != nil && !p.closed {
			runtime.LockOSThread()
			lease, failure := acquireLegacyExitMutationLease(ctx, s.root)
			if failure == nil {
				if q.Release && p.policy == "on-connect" {
					failure = p.release(ctx, lease)
				} else {
					failure = p.current(ctx, lease)
				}
				lease.Close()
			}
			runtime.UnlockOSThread()
			if failure != nil {
				return nil, true, failure
			}
		}
	case "recovery-finish":
		if q.MTU != nil || q.Release {
			return nil, true, errors.New("cleanup acknowledgement changed its original scope")
		}
		if err = s.publishRestartRequest(ctx, peer, q); err != nil {
			return nil, true, err
		}
		entry.acknowledged = true
	case "mtu-status", "mtu-cancel", "mtu-cleanup", "mtu-evidence":
		if entry.acknowledged || entry.engineFrame == nil || entry.engineFrame.record.Kind == "prestart" {
			return nil, true, errors.New("recovered session never admitted a native MTU engine")
		}
		engine := entry.engineFrame
		response.MTU, err = linuxStandardRestartMTUResponse(ctx, *frame.record.Request, *engine.record.Engine, engine.files[3:], q)
		if err != nil {
			return nil, true, err
		}
	default:
		return nil, true, errors.New("recovered session has no live runtime authority")
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return nil, true, err
	}
	response.Recovery = &linuxStandardServiceRecoveryProof{Schema: 1, Session: q.Session, PreviousService: *frame.record.Creator, RequestSHA256: standardengine.SHA256(raw)}
	return response, true, errors.Join(ctx.Err(), peer.Current(ctx))
}

func (s *linuxStandardService) connectionWithRoles(connection *net.UnixConn, arguments, upgradeArguments []string) {
	defer s.workers.Done()
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return
	}
	peer, err := captureLinuxStandardServicePeer(ctx, connection, s.image, arguments, s.namespace)
	upgrade := false
	if err != nil && len(upgradeArguments) != 0 {
		peer, err = captureLinuxStandardServicePeer(ctx, connection, s.image, upgradeArguments, s.namespace)
		upgrade = err == nil
	}
	if err != nil {
		return
	}
	defer func() {
		<-s.gate
		retained := s.session != nil && s.session.peer == peer || s.protectionView != nil && s.protectionView.peer == peer || s.reverse != nil && s.reverse.peer == peer || s.transfer != nil && !s.transfer.terminal() && s.transfer.peer == peer || s.bootstrap != nil && s.bootstrap.peer == peer
		s.gate <- struct{}{}
		if !retained {
			_ = peer.Close()
		}
	}()
	body, files, err := linuxStandardServiceRead(connection)
	defer func() {
		for _, file := range files {
			_ = file.Close()
		}
	}()
	if err != nil {
		return
	}
	var request linuxStandardServiceRequest
	if linuxStandardServiceDecode(body, &request) != nil || request.BudgetMS < 1 || request.BudgetMS > 120000 {
		return
	}
	deadline := time.Unix(0, request.DeadlineNS)
	if maximum := time.Now().Add(time.Duration(request.BudgetMS) * time.Millisecond); maximum.Before(deadline) {
		deadline = maximum
	}
	if !time.Now().Before(deadline) {
		return
	}
	// Keep the transmitted absolute bound. Recomputing WithTimeout from a
	// previous time.Until would silently add elapsed admission time.
	operation, stop := context.WithDeadline(context.Background(), deadline)
	defer stop()
	if connection.SetDeadline(deadline) != nil {
		return
	}
	live, join := linuxStandardServiceChannelLifetime(operation, connection)
	live = s.restartContext(live)
	shutdownAccepted := false
	var protection *linuxStandardServiceProtectionData
	var startup *linuxStandardServiceStartup
	var mtu *linuxStandardServiceMTUResponse
	var transfer *linuxStandardServiceTransferResponse
	var reverse *linuxStandardServiceReverseResponse
	var bootstrap *linuxStandardBootBootstrapResponse
	var recovery *linuxStandardServiceRecoveryProof
	recovered, recoveryHandled, err := s.recoveredRestartRequest(live, peer, request)
	if recoveryHandled && len(files) != 0 {
		err = errors.New("recovered cleanup supplied replacement native authority")
	}
	if !recoveryHandled && err == nil {
		select {
		case <-live.Done():
			err = live.Err()
		case <-s.gate:
			if s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
				err = errors.New("original image handoff freezes ordinary service requests")
			} else {
				err = s.retainRestartProtection(live)
			}
			s.gate <- struct{}{}
		}
	}
	if request.ImageUpgrade != nil {
		err = errors.New("ordinary request supplied image handoff scope")
	}
	if err != nil {
	} else if recoveryHandled {
		if recovered == nil {
			err = errors.New("recovered cleanup omitted its original completion")
		} else {
			bootstrap, startup, mtu, transfer, reverse, protection, recovery = recovered.Bootstrap, recovered.Startup, recovered.MTU, recovered.Transfer, recovered.Reverse, recovered.Protection, recovered.Recovery
		}
	} else if upgrade {
		err = s.handleIdleUpgrade(live, peer, request, files)
		shutdownAccepted = err == nil
	} else if request.Action == "boot-bootstrap" || request.Action == "boot-bootstrap-cleanup" || request.Action == "boot-bootstrap-ack" {
		if len(files) != 0 {
			err = errors.New("bootstrap supplied unrelated descriptors")
		} else {
			bootstrap, err = s.bootBootstrapRequest(live, peer, request)
		}
	} else if strings.HasPrefix(request.Action, "reverse-") {
		reverse, err = s.reverseRequest(live, peer, request, files)
	} else if standardTransferAction(request.Action) {
		if len(files) != 0 {
			err = errors.New("transfer request supplied unexpected descriptors")
		} else {
			transfer, err = s.transferRequest(live, peer, request)
		}
	} else if strings.HasPrefix(request.Action, "protection-") {
		if len(files) != 0 {
			err = errors.New("standard protection request supplied unrelated native authority")
		} else {
			protection, err = s.protectionRequest(live, peer, request)
		}
	} else if strings.HasPrefix(request.Action, "mtu-") {
		if len(files) != 0 {
			err = errors.New("standard MTU request supplied unrelated native authority")
		} else {
			mtu, err = s.mtuRequest(live, peer, request)
		}
	} else {
		err = s.handleWithStartup(live, peer, request, files, &startup)
	}
	err = errors.Join(err, live.Err(), join(), operation.Err())
	if err != nil && request.Action == "start" && !recoveryHandled {
		// Cancellation can happen after native execution but before delivery of
		// its completion. Use only the original remaining request deadline for
		// this immediate retirement. An incomplete cleanup remains retained and
		// queryable; a later service retry is a separate bounded operation.
		// A lost or failed Start response supplies no authority to release the
		// original guard. Only an authenticated explicit Stop may do that.
		cleanup, stopCleanup := context.WithDeadline(s.restartContext(context.Background()), deadline)
		select {
		case <-cleanup.Done():
		case <-s.gate:
			if s.session != nil && s.session.request.Session == request.Session && s.session.peer.record == peer.record {
				s.session.cleanupPending = true
				s.session.cleanupError = err.Error()
				err = errors.Join(err, s.retire(cleanup, false))
			}
			s.gate <- struct{}{}
		}
		stopCleanup()
	}
	if err != nil {
		startup = nil
		mtu = nil
		recovery = nil
	}
	response := linuxStandardServiceResponse{Recovery: recovery, Bootstrap: bootstrap, Startup: startup, MTU: mtu, Transfer: transfer, Reverse: reverse, Schema: 1, Session: request.Session, Action: request.Action, Complete: err == nil, Protection: protection}
	if err != nil {
		response.Error = err.Error()
		if len(response.Error) > 2048 {
			response.Error = "standard owner service retained incomplete original cleanup"
		}
	}
	_ = linuxStandardServiceWrite(connection, response, nil)
	if shutdownAccepted {
		s.requestShutdown()
	}
}

func (s *linuxStandardService) handleIdleUpgrade(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest, files []*os.File) error {
	if request.Schema != 1 || request.Action != "shutdown-idle" || request.Bootstrap != nil || request.MTU != nil || request.Transfer != nil || request.Reverse != nil || request.Release || !validControllerOwnerToken(request.Session) || request.BudgetMS < 1 || request.BudgetMS > 120000 || request.DeadlineNS <= time.Now().UnixNano() || len(files) != 0 ||
		request.Directory != "" || request.ConfigSHA256 != "" || request.ProfileID != "" || request.ProfileSHA256 != "" || request.Endpoint != "" || request.RuntimeMode != "" || request.Base != "" || request.NetworkID != "" || request.RouterID != "" || request.ProfileRevision != "" || request.ResultRevision != "" {
		return errors.New("standard service idle-upgrade request changed its fixed scope")
	}
	if err := peer.Current(ctx); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.gate:
	}
	defer func() { s.gate <- struct{}{} }()
	if s.quiescing || s.bootstrapPending() || s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
		return errors.New("standard service already retired admission")
	}
	if s.transferPending() || s.reversePending() {
		return errors.New("finish original service-to-Node transfer before upgrade")
	}
	if err := s.prepareIdleShutdown(ctx); err != nil {
		return err
	}
	if err := peer.Current(ctx); err != nil {
		s.quiescing = false
		return err
	}
	return nil
}

func (s *linuxStandardService) requestShutdown() { s.shutdownOnce.Do(func() { close(s.shutdown) }) }

func (s *linuxStandardService) watch(ctx context.Context) {
	ctx = s.restartContext(ctx)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		select {
		case <-ctx.Done():
			return
		case <-s.gate:
		}
		if s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
			s.gate <- struct{}{}
			continue
		}
		_ = s.settleRetiredRestartClients(ctx)
		if !s.bootstrapPending() && s.bootFailure == nil && (s.session == nil || s.session.joined && !s.session.cleanupPending) {
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			_ = s.checkpointRestart(attempt)
			cancel()
			s.gate <- struct{}{}
			continue
		}
		if err := s.restart.begin(); err != nil {
			s.gate <- struct{}{}
			continue
		}
		s.retireBootBootstrap(ctx)
		s.retryBoot(ctx)
		if s.session != nil && (!s.session.joined || s.session.cleanupPending) {
			dead, err := s.session.peer.Retired()
			if err != nil {
				s.session.cleanupPending = true
				s.session.cleanupError = err.Error()
			}
			if !dead && !s.session.cleanupPending && s.session.owner != nil && s.session.owner.started {
				observation, cancel := context.WithTimeout(ctx, 4*time.Second)
				runtime.LockOSThread()
				err = s.session.peer.Current(observation)
				if err == nil {
					err = s.loadProfiles()
				}
				if err == nil {
					err = s.session.owner.legacyDNSCurrent(observation)
				}
				if err == nil {
					err = s.watchNetworkCurrent(observation, s.session)
				}
				runtime.UnlockOSThread()
				// Classify before canceling this observation ourselves. Pure read
				// expiry cannot retire an otherwise retained, proved engine; real
				// failure joined with expiry still requires original retirement.
				expired := common.ObservationContextExpired(observation, err)
				cancel()
				if err != nil && !expired {
					s.session.cleanupPending = true
					s.session.cleanupError = err.Error()
				}
			}
			if s.session.cleanupPending || err == nil && dead {
				retirement, cancel := context.WithTimeout(ctx, 30*time.Second)
				runtime.LockOSThread()
				// Engine, source, network or controller loss must fail closed.
				// Keep the original protection for an explicit Stop/Off or a
				// proved successor; retain any cleanup error for the next retry.
				_ = s.retire(retirement, false)
				runtime.UnlockOSThread()
				cancel()
			}
		}
		s.restart.end()
		s.gate <- struct{}{}
	}
}

func (s *linuxStandardService) serve(ctx context.Context, listener *net.UnixListener) error {
	if ctx == nil || listener == nil {
		return errors.New("standard service requires its original installed listener")
	}
	ctx, cancel := context.WithCancel(ctx)
	listenerJoined := make(chan struct{})
	go func() {
		defer close(listenerJoined)
		select {
		case <-ctx.Done():
		case <-s.shutdown:
		}
		_ = listener.Close()
	}()
	defer func() { cancel(); <-listenerJoined }()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			s.workers.Wait()
			select {
			case <-s.shutdown:
				return nil
			default:
			}
			return fmt.Errorf("standard owner service listener stopped: %w", err)
		}
		s.workers.Add(1)
		go s.connection(connection)
	}
}

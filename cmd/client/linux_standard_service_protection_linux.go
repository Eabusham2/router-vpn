//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobiletor"
	"router-vpn/internal/standardengine"
)

type linuxStandardServiceProtectionData struct {
	Token               string                   `json:"token"`
	ProfileID           string                   `json:"profile_id"`
	ProfileRevision     string                   `json:"profile_revision"`
	ResultRevision      string                   `json:"result_revision"`
	Policy              string                   `json:"policy"`
	Owned               bool                     `json:"owned"`
	Active              bool                     `json:"active"`
	Pending             bool                     `json:"pending"`
	Removed             bool                     `json:"removed"`
	AbsenceProved       bool                     `json:"absence_proved"`
	StandardScopeAbsent bool                     `json:"standard_scope_absent"`
	ProfileSaved        bool                     `json:"profile_saved"`
	Failure             string                   `json:"failure,omitempty"`
	OwnerSession        string                   `json:"owner_session,omitempty"`
	OwnerConfigSHA256   string                   `json:"owner_config_sha256,omitempty"`
	BootPolicy          *linuxStandardBootPolicy `json:"boot_policy,omitempty"`
}

// A view token compares a request with this live service object. Neither its
// wire representation nor saved settings can reconstruct slot/kernel authority.
type linuxStandardServiceProtection struct {
	data                 linuxStandardServiceProtectionData
	slot                 *legacyExitProtectionSlot
	peer                 *linuxStandardServicePeer
	recovery             *linuxStandardRestartFrame
	recoveryCapture      mobiletor.DesktopSocketCapture
	recoveryAcknowledged bool
	recoveryAdopted      bool
}

type linuxStandardRestartProtection struct {
	Data    linuxStandardServiceProtectionData
	Capture mobiletor.DesktopSocketCapture
}

func (s *linuxStandardService) recoverRestartProtections(ctx context.Context) error {
	if s.restart == nil {
		return nil
	}
	frames := s.restart.recovery[:s.restart.replayed]
	base := 0
	for i := range frames {
		if frames[i].record.Kind == "idle" || frames[i].record.Kind == "empty" {
			base = i + 1
		}
	}
	frames = frames[base:]
	var source *linuxStandardRestartFrame
	for i := range frames {
		f := &frames[i]
		q, p := f.record.Request, f.record.Protection
		if f.record.Kind != "request" || q == nil || p == nil || q.Action == "protection-ack" {
			continue
		}
		if q.Session != p.Data.Token || q.ProfileID != p.Data.ProfileID || q.ProfileRevision != p.Data.ProfileRevision || q.ResultRevision != p.Data.ResultRevision || !validControllerOwnerToken(q.Session) || p.Capture.SessionID == "" || p.Capture.NetworkID != p.Capture.SessionID || p.Data.Policy != "always" && p.Data.Policy != "on-connect" || f.record.Peer == nil || f.record.Creator == nil {
			return errors.New("restart Off lost its original source selection")
		}
		acked := false
		for j := i + 1; j < len(frames); j++ {
			a := &frames[j]
			if a.record.Request != nil && linuxStandardRestartRequestAcknowledges(*q, *a.record.Request) && a.record.Peer != nil && *a.record.Peer == *f.record.Peer && linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(f), linuxStandardRestartCallerFiles(a)) {
				acked = true
				break
			}
		}
		if acked {
			continue
		}
		if source != nil && source.record.Request.Session != q.Session {
			return errors.New("restart Off found two unresolved original changes")
		}
		source = f
	}
	if source == nil {
		return nil
	}
	meta := source.record.Protection
	var guard *linuxStandardRestartGuard
	for i := range s.restart.guards {
		if s.restart.guards[i].capture == meta.Capture {
			guard = &s.restart.guards[i]
			break
		}
	}
	if guard == nil || guard.native == nil {
		return errors.New("restart Off lost its original native creator")
	}
	v := &linuxStandardServiceProtection{data: meta.Data, recovery: source, recoveryCapture: meta.Capture}
	v.data.OwnerSession, v.data.OwnerConfigSHA256 = meta.Capture.SessionID, meta.Capture.SourceSHA256
	v.data.Pending, v.data.Active, v.data.Owned, v.data.Removed = true, false, true, guard.removed
	v.data.AbsenceProved, v.data.ProfileSaved, v.data.StandardScopeAbsent, v.data.Failure = false, false, false, ""
	if !guard.removed {
		raw, ok := legacyStandardProtectionOwners.Load(s.app)
		if ok {
			v.slot, _ = raw.(*legacyExitProtectionSlot)
		}
		if v.slot == nil || v.slot.receipt.Session != meta.Capture.SessionID || v.slot.receipt.ConfigSHA256 != meta.Capture.SourceSHA256 {
			return errors.New("restart Off cannot select a replacement guard")
		}
		native, ok := v.slot.kernel.(*legacyExitNativeProtection)
		if !ok || native.DesktopLinuxStandardProtection != guard.native {
			return errors.New("restart Off lost its actual original native creator")
		}
	}
	files := linuxStandardRestartCallerFiles(source)
	if len(files) != 3 {
		return errors.New("restart Off omitted original controller descriptors")
	}
	info, err := files[0].Stat()
	if err != nil {
		return err
	}
	fd, err := syscall.Dup(int(files[0].Fd()))
	if err != nil {
		return err
	}
	syscall.CloseOnExec(fd)
	v.peer = &linuxStandardServicePeer{pidfd: os.NewFile(uintptr(fd), "original-Off-controller"), pidfdInfo: info, record: *source.record.Peer}
	s.protectionView = v
	return ctx.Err()
}

// This branch continues only the accepted Off change. Its native creator is
// recovered independently before the saved view can be exposed to a caller.
func (s *linuxStandardService) recoveredRestartProtection(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	v := s.protectionView
	if v == nil || v.recovery == nil || !strings.HasPrefix(q.Action, "protection-") {
		return nil, false, nil
	}
	if peer == nil || q.Schema != 1 || !validControllerOwnerToken(q.Session) {
		return nil, true, errors.New("recovered Off omitted its authenticated caller")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, true, err
	}
	fresh := q.Action == "protection-view" && q.ProfileID == "" && q.ProfileRevision == "" && q.ResultRevision == ""
	if !fresh && (q.Session != v.data.Token || q.ProfileID != v.data.ProfileID || q.ProfileRevision != v.data.ProfileRevision || q.ResultRevision != v.data.ResultRevision) {
		return nil, true, errors.New("recovered Off changed its original selection")
	}
	plain := q
	plain.Schema, plain.Action, plain.Session, plain.BudgetMS, plain.DeadlineNS, plain.ProfileID, plain.ProfileRevision, plain.ResultRevision = 0, "", "", 0, 0, "", "", ""
	if !reflect.DeepEqual(plain, linuxStandardServiceRequest{}) {
		return nil, true, errors.New("recovered Off supplied unrelated work")
	}
	if v.peer.record != peer.record {
		dead, err := v.peer.Retired()
		if err != nil || !dead || !fresh {
			return nil, true, errors.Join(err, errors.New("recovered Off still belongs to its original controller"))
		}
	} else if v.recovery.record.Peer != nil && *v.recovery.record.Peer == peer.record {
		directory, err := peer.task.DuplicateDirectory(ctx)
		if err != nil {
			return nil, true, err
		}
		same := linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(v.recovery), []*os.File{peer.pidfd, directory, peer.command})
		err = directory.Close()
		if err != nil || !same {
			return nil, true, errors.Join(err, errors.New("recovered Off replaced its original controller descriptions"))
		}
	}
	if v.peer != peer {
		if err := v.peer.Close(); err != nil {
			return nil, true, err
		}
		v.peer = peer
	}
	if fresh {
		v.recoveryAdopted = true
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.loadProfilesContext(ctx); err != nil {
		return nil, true, err
	}
	profile, exists := s.app.profileByIDLocked(v.data.ProfileID)
	if !exists || s.app.profiles.SelectedID != v.data.ProfileID {
		return nil, true, errors.New("recovered Off changed its selected original profile")
	}
	revision := profileStartupSettingsToken(profile)
	if revision != v.data.ProfileRevision && revision != v.data.ResultRevision {
		return nil, true, errors.New("recovered Off source settings changed")
	}
	if err := v.data.BootPolicy.releaseSelection(s.app.profiles, v.data.ProfileID); err != nil {
		return nil, true, err
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return nil, true, err
	}
	defer lease.Close()
	if q.Action != "protection-view" && q.Action != "protection-ack" {
		if err = s.publishRestartRequest(ctx, peer, q); err != nil {
			return nil, true, err
		}
	}
	switch q.Action {
	case "protection-view":
		if v.slot != nil && !v.slot.closed {
			err = v.slot.current(ctx, lease)
		}
	case "protection-release":
		if v.slot != nil && !v.slot.closed {
			err = v.slot.release(ctx, lease)
			for i := range s.restart.guards {
				guard := &s.restart.guards[i]
				if native, ok := v.slot.kernel.(*legacyExitNativeProtection); ok && guard.capture == v.recoveryCapture && guard.native == native.DesktopLinuxStandardProtection {
					guard.removed = v.slot.removed
				}
			}
		}
		if err == nil {
			v.data.Removed = true
			if s.boot == v.slot {
				s.boot = nil
			}
		}
	case "protection-complete", "protection-finish", "protection-ack":
		if !v.data.Removed || revision != v.data.ResultRevision || profile.KillSwitchPolicy != "off" || profile.KillSwitch {
			return nil, true, errDesktopProtectionOffUnsaved
		}
	default:
		return nil, true, errors.New("recovered Off permits original cleanup only")
	}
	if err != nil {
		return nil, true, err
	}
	if v.data.Removed {
		if err = s.protectionAbsent(ctx, lease); err != nil {
			return nil, true, err
		}
		v.data.AbsenceProved = true
		v.data.ProfileSaved = revision == v.data.ResultRevision && profile.KillSwitchPolicy == "off" && !profile.KillSwitch
	}
	if q.Action == "protection-finish" || q.Action == "protection-ack" {
		if !v.data.ProfileSaved {
			return nil, true, errDesktopProtectionOffUnsaved
		}
		v.data.Pending, v.data.Owned = false, false
	}
	if q.Action == "protection-ack" {
		if err = s.publishRestartRequest(ctx, peer, q); err != nil {
			return nil, true, err
		}
		v.recoveryAcknowledged = true
	}
	data := v.data
	response := &linuxStandardServiceResponse{Schema: 1, Session: q.Session, Action: q.Action, Complete: true, Protection: &data}
	if !v.recoveryAdopted {
		raw, err := json.Marshal(q)
		if err != nil {
			return nil, true, err
		}
		response.Recovery = &linuxStandardServiceRecoveryProof{Schema: 1, Session: q.Session, PreviousService: *v.recovery.record.Creator, RequestSHA256: standardengine.SHA256(raw)}
	}
	return response, true, ctx.Err()
}

func (s *linuxStandardService) protectionAbsent(ctx context.Context, lease *legacyExitMutationLease) error {
	if err := legacyExitStateAbsent(lease); err != nil {
		return err
	}
	tun := s.tunAbsent
	if tun == nil {
		tun = legacyExitTUNAbsent
	}
	if err := tun(); err != nil {
		return err
	}
	absent := s.protectionAbsence
	if absent == nil {
		absent = mobiletor.ReadDesktopLinuxProtectionAbsence
	}
	if err := absent(ctx); err != nil {
		return err
	}
	if err := legacyExitStateAbsent(lease); err != nil {
		return err
	}
	return lease.Current()
}

func (s *linuxStandardService) protectionRequest(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest) (*linuxStandardServiceProtectionData, error) {
	if ctx == nil || ctx.Err() != nil || peer == nil || request.Bootstrap != nil || request.MTU != nil || request.Reverse != nil || request.Transfer != nil || request.Schema != 1 || !validControllerOwnerToken(request.Session) || request.Release || request.Directory != "" || request.ConfigSHA256 != "" || request.ProfileSHA256 != "" || request.Endpoint != "" || request.RuntimeMode != "" || request.Base != "" || request.NetworkID != "" || request.RouterID != "" {
		return nil, errors.New("standard protection request changed its captured scope")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.gate:
	}
	defer func() { s.gate <- struct{}{} }()
	if s.bootstrapPending() || s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
		return nil, errors.New("original image handoff freezes ordinary service requests")
	}
	if s.transferPending() {
		return nil, errors.New("standard protection remains reserved for its original Node transfer")
	}
	if s.quiescing {
		return nil, errors.New("standard protection owner is retiring")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ns, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || !os.SameFile(ns, s.namespace) {
		return nil, errors.Join(err, errors.New("standard protection left its original namespace"))
	}
	if s.reversePending() {
		return nil, errors.New("reverse guard transfer must resolve before protection changes")
	}
	if err = s.loadProfiles(); err != nil {
		return nil, err
	}
	var slot *legacyExitProtectionSlot
	if raw, exists := legacyStandardProtectionOwners.Load(s.app); exists {
		var valid bool
		slot, valid = raw.(*legacyExitProtectionSlot)
		if !valid || slot == nil {
			return nil, errors.New("standard protection has another live owner")
		}
	} else if s.boot != nil && !s.boot.closed {
		slot = s.boot
	}
	view := s.protectionView
	if request.Action == "protection-view" {
		scoped := request.ProfileID != "" || request.ProfileRevision != "" || request.ResultRevision != ""
		if scoped && (view == nil || view.data.Token != request.Session || view.data.ProfileID != request.ProfileID || view.data.ProfileRevision != request.ProfileRevision || view.data.ResultRevision != request.ResultRevision || view.peer.record != peer.record) {
			return nil, errors.New("standard protection view cannot select another source")
		}
		profileID := s.app.profiles.SelectedID
		if slot != nil {
			profileID = slot.profileID
		}
		if view != nil && view.data.Pending {
			profileID = view.data.ProfileID
		}
		profile, exists := s.app.profileByIDLocked(profileID)
		if !exists {
			return nil, errors.New("standard protection lost original profile selection")
		}
		revision := profileStartupSettingsToken(profile)
		completed := view != nil && view.data.ProfileSaved && slot == nil && view.data.ResultRevision == revision
		if view == nil || !view.data.Pending && !completed && (view.slot != slot || view.data.ProfileRevision != revision) {
			if view != nil && view.peer.record != peer.record {
				retired, err := view.peer.Retired()
				if err != nil || !retired {
					return nil, errors.Join(err, errors.New("standard protection cannot replace a live original controller view"))
				}
			}
			token, err := randomHex(16)
			if err != nil {
				return nil, err
			}
			result, err := profileProtectionOffResult(profile)
			if err != nil {
				return nil, err
			}
			if view != nil && view.peer != peer && (s.session == nil || s.session.peer != view.peer) {
				if err = view.peer.Close(); err != nil {
					return nil, err
				}
			}
			view = &linuxStandardServiceProtection{slot: slot, peer: peer, data: linuxStandardServiceProtectionData{Token: token, ProfileID: profileID, ProfileRevision: revision, ResultRevision: profileStartupSettingsToken(result)}}
			s.protectionView = view
		} else if view.peer.record != peer.record {
			retired, err := view.peer.Retired()
			if err != nil || !retired {
				return nil, errors.Join(err, errors.New("standard protection is still bound to another original controller"))
			}
			if err = view.peer.Close(); err != nil {
				return nil, err
			}
			view.peer = peer
		}
		view.data.Owned = view.slot != nil && (!view.slot.closed || view.data.Pending)
		view.data.Active = s.session != nil && !s.session.joined
		view.data.Failure = ""
		view.data.StandardScopeAbsent = false
		if view.slot != nil {
			view.data.Policy = view.slot.policy
			view.data.BootPolicy = view.slot.bootPolicy.clone()
			view.data.Removed = view.slot.removed
			view.data.OwnerSession, view.data.OwnerConfigSHA256 = view.slot.receipt.Session, view.slot.receipt.ConfigSHA256
		} else {
			view.data.Policy = "off"
		}
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err == nil {
			if view.slot != nil && view.slot.bootPolicy != nil {
				policy, lan, policyErr := view.slot.bootPolicy.selection(s.app.profiles, view.slot.profileID)
				if policyErr != nil || policy != view.slot.policy || lan != view.slot.homeLAN {
					err = errors.Join(policyErr, errors.New("boot protection changed its original aggregate selection"))
				}
			}
			if err != nil {
				lease.Close()
				view.data.Failure = err.Error()
				result := view.data
				return &result, nil
			}
			if view.data.Pending {
				if slot != nil && slot != view.slot {
					err = errors.New("accepted standard Off cannot replace another creator")
				}
				if err == nil && view.slot.closed {
					err = s.protectionAbsent(ctx, lease)
					view.data.AbsenceProved = err == nil
				}
			} else if view.slot != nil && !completed {
				err = view.slot.current(ctx, lease)
			} else {
				err = s.protectionAbsent(ctx, lease)
				view.data.AbsenceProved = err == nil
				if err == nil {
					view.data.StandardScopeAbsent = true
				} else if stateErr := legacyExitStateAbsent(lease); stateErr == nil {
					// This narrower read says nothing about the independent Node
					// family or TUN. Only a controller retaining that actual Node
					// parent may use it to compose the two read-only views.
					scopeErr := mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx)
					view.data.StandardScopeAbsent = scopeErr == nil && legacyExitStateAbsent(lease) == nil
				}
			}
			lease.Close()
		}
		if err != nil {
			view.data.Failure = err.Error()
		}
		result := view.data
		return &result, nil
	}
	if request.Action != "protection-release" && request.Action != "protection-complete" && request.Action != "protection-finish" && request.Action != "protection-ack" {
		return nil, errors.New("standard protection action unavailable")
	}
	if view == nil || view.slot == nil || view.data.Token != request.Session || view.peer.record != peer.record || view.data.ProfileID != request.ProfileID || view.data.ProfileRevision != request.ProfileRevision || view.data.ResultRevision != request.ResultRevision {
		return nil, errors.New("standard Off request lost its original creator or source revision")
	}
	if s.session != nil && (!s.session.joined || s.session.cleanupPending) {
		return nil, errors.New("disconnect the original standard engine before releasing protection")
	}
	if slot != nil && slot != view.slot {
		return nil, errors.New("standard Off cannot release a newer protection owner")
	}
	profile, exists := s.app.profileByIDLocked(view.data.ProfileID)
	if !exists || s.app.profiles.SelectedID != view.data.ProfileID {
		return nil, errors.New("standard Off changed its original selected profile")
	}
	revision := profileStartupSettingsToken(profile)
	if revision != view.data.ProfileRevision && (!view.data.Pending || revision != view.data.ResultRevision) {
		return nil, errors.New("standard Off source settings changed before native release")
	}
	if err := view.slot.bootPolicy.releaseSelection(s.app.profiles, view.data.ProfileID); err != nil {
		return nil, err
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	if request.Action == "protection-ack" {
		if !view.data.ProfileSaved || view.data.Pending || view.data.Owned {
			return nil, errors.New("standard Off acknowledgement precedes original completion")
		}
		if err = s.protectionAbsent(ctx, lease); err != nil {
			return nil, err
		}
		if err = s.publishRestartRequest(ctx, peer, request); err != nil {
			return nil, err
		}
		view.recoveryAcknowledged = true
		result := view.data
		return &result, nil
	}
	if err = s.publishRestartRequest(ctx, peer, request); err != nil {
		return nil, err
	}
	if request.Action == "protection-release" {
		view.data.Pending = true
		if err = view.slot.release(ctx, lease); err != nil {
			view.data.Removed = view.slot.removed
			view.data.Failure = err.Error()
			return nil, err
		}
		view.data.Removed = view.slot.removed
		if err = s.protectionAbsent(ctx, lease); err != nil {
			view.data.Failure = err.Error()
			return nil, err
		}
		view.data.AbsenceProved = true
		if s.boot == view.slot {
			s.boot = nil
		}
	} else {
		if request.Action == "protection-finish" && !view.data.ProfileSaved {
			return nil, errors.New("standard Off must verify its saved result before final completion")
		}
		if !view.data.Pending && !view.data.ProfileSaved || !view.data.Removed || !view.data.AbsenceProved || revision != view.data.ResultRevision || profile.KillSwitchPolicy != "off" || profile.KillSwitch {
			return nil, errDesktopProtectionOffUnsaved
		}
		if err = s.protectionAbsent(ctx, lease); err != nil {
			return nil, err
		}
		view.data.ProfileSaved = true
		if request.Action == "protection-finish" {
			view.data.Pending = false
			view.data.Owned = false
		}
	}
	view.data.Failure = ""
	result := view.data
	return &result, ctx.Err()
}

var linuxStandardServiceProtectionClients sync.Map // map[*app]*linuxStandardServiceProtectionClient
type linuxStandardServiceProtectionClient struct {
	mu               sync.Mutex
	app              *app
	controller       *ownedDesktopController
	image, namespace os.FileInfo
	peer             *linuxStandardServicePeer
	pending          *linuxStandardServiceProtectionData
	exchange         func(context.Context, linuxStandardServiceRequest) (*linuxStandardServiceProtectionData, error)
}

type linuxStandardServiceProtectionCapture struct {
	linuxStandardServiceProtectionData
	Available     bool
	Absent        bool // Independently observed full absence; never an authenticated service reply.
	ScopedAbsent  bool // Standard/shared legacy absence beside the captured native Node parent only.
	Failure       error
	client        *linuxStandardServiceProtectionClient
	launch        *linuxStandardServiceLaunch
	launchSession string
	launchCleared bool
	finished      bool
	finishedPeer  *linuxStandardServicePeer
}

func (a *app) captureLinuxStandardServiceProtectionForParent(ctx context.Context, parent *desktopPlatformProtectionCapture) *linuxStandardServiceProtectionCapture {
	if a == nil {
		return nil
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return &linuxStandardServiceProtectionCapture{Failure: err}
	}
	controller := a.localController
	a.mu.Unlock()
	raw, exists := linuxStandardServiceProtectionClients.Load(a)
	var client *linuxStandardServiceProtectionClient
	if exists {
		client, _ = raw.(*linuxStandardServiceProtectionClient)
	} else {
		if controller == nil {
			return nil
		}
		image, err := os.Stat("/proc/self/exe")
		if err != nil {
			return &linuxStandardServiceProtectionCapture{Failure: err}
		}
		runtime.LockOSThread()
		namespace, err := os.Stat("/proc/thread-self/ns/net")
		runtime.UnlockOSThread()
		if err != nil {
			return &linuxStandardServiceProtectionCapture{Failure: err}
		}
		client = &linuxStandardServiceProtectionClient{app: a, controller: controller, image: image, namespace: namespace}
		actual, _ := linuxStandardServiceProtectionClients.LoadOrStore(a, client)
		client = actual.(*linuxStandardServiceProtectionClient)
	}
	if client == nil || client.app != a || client.controller != controller {
		return &linuxStandardServiceProtectionCapture{Failure: errors.New("standard protection lost original controller")}
	}
	if err := desktopnetwork.LockContext(ctx, &client.mu); err != nil {
		return &linuxStandardServiceProtectionCapture{client: client, Failure: err}
	}
	defer client.mu.Unlock()
	session, err := randomHex(16)
	if err != nil {
		return &linuxStandardServiceProtectionCapture{client: client, Failure: err}
	}
	data, err := client.request(ctx, linuxStandardServiceRequest{Schema: 1, Action: "protection-view", Session: session})
	view := &linuxStandardServiceProtectionCapture{client: client, Failure: err, Available: err == nil}
	if err != nil && client.exchange == nil && errors.Is(err, os.ErrNotExist) {
		if absenceErr := client.observeAbsent(ctx, parent); absenceErr == nil {
			view.Failure = nil
			view.Absent, view.ScopedAbsent = parent == nil, parent != nil
		} else {
			view.Failure = errors.Join(err, absenceErr)
		}
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		view.Failure, view.Available = errors.Join(view.Failure, err), false
		return view
	}
	if raw, exists := linuxStandardServiceOwners.Load(a); exists {
		view.launch, _ = raw.(*linuxStandardServiceLaunch)
		if view.launch == nil {
			view.Available = false
			view.Failure = errors.New("standard protection view found another controller runtime")
		} else {
			view.launchSession = view.launch.request.Session
		}
	}
	a.mu.Unlock()
	if data != nil {
		view.linuxStandardServiceProtectionData = *data
		if data.Failure != "" {
			view.Failure = errors.New(data.Failure)
		}
		if client.exchange == nil && parent != nil && view.Available && !data.Owned && !data.Active && !data.Pending && data.StandardScopeAbsent {
			if parent.failure == nil && parent.controller == controller && parent.session != nil && parent.session.parent != nil {
				if err := parent.session.parent.Current(ctx); err == nil {
					view.ScopedAbsent, view.Failure = true, nil
				} else {
					view.Failure = err
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		view.Failure, view.Available = errors.Join(view.Failure, err), false
	}
	return view
}

func (c *linuxStandardServiceProtectionClient) request(ctx context.Context, request linuxStandardServiceRequest) (*linuxStandardServiceProtectionData, error) {
	if c.exchange != nil {
		return c.exchange(ctx, request)
	} // Explicit test fixture; production always authenticates the native channel.
	if request.Action == "protection-release" {
		if c.pending != nil && c.pending.Token != request.Session {
			return nil, errors.New("finish the original accepted Off change first")
		}
		if c.pending == nil {
			c.pending = &linuxStandardServiceProtectionData{Token: request.Session, ProfileID: request.ProfileID, ProfileRevision: request.ProfileRevision, ResultRevision: request.ResultRevision}
		}
	}
	if request.Action == "protection-view" {
		if c.pending != nil {
			request.Session, request.ProfileID, request.ProfileRevision, request.ResultRevision = c.pending.Token, c.pending.ProfileID, c.pending.ProfileRevision, c.pending.ResultRevision
		} else if c.peer != nil {
			dead, err := c.peer.Retired()
			if err != nil {
				return nil, err
			}
			if dead {
				if err = c.peer.Close(); err != nil {
					return nil, err
				}
				c.peer = nil
			}
		}
	}
	response, err := linuxStandardServiceRPC(ctx, c.image, c.namespace, &c.peer, request, nil, nil)
	if err != nil {
		return nil, err
	}
	if response.Reverse != nil || response.Protection == nil || !validControllerOwnerToken(response.Protection.Token) {
		return nil, errors.New("standard protection response lost its original view")
	}
	if request.Action == "protection-view" && c.pending != nil && response.Protection.Token == c.pending.Token && !response.Protection.Pending && !response.Protection.Removed {
		c.pending = nil
	}
	return response.Protection, nil
}

func (c *linuxStandardServiceProtectionCapture) same(other *linuxStandardServiceProtectionCapture) bool {
	if c == nil || other == nil {
		return c == other
	}
	return c.Available && other.Available && c.Failure == nil && other.Failure == nil && c.client == other.client && c.launch == other.launch && c.launchSession == other.launchSession && c.Token == other.Token && c.ProfileID == other.ProfileID && c.ProfileRevision == other.ProfileRevision && c.ResultRevision == other.ResultRevision && c.Policy == other.Policy && reflect.DeepEqual(c.BootPolicy, other.BootPolicy)
}
func (c *linuxStandardServiceProtectionCapture) currentAppLocked(a *app) bool {
	if c == nil {
		return true
	}
	raw, exists := linuxStandardServiceProtectionClients.Load(a)
	launch, present := linuxStandardServiceOwners.Load(a)
	sameLaunch := !present && c.launch == nil || present && launch == c.launch && c.launch != nil && c.launch.request.Session == c.launchSession
	return c.Available && c.Failure == nil && c.client != nil && c.client.app == a && c.client.controller == a.localController && exists && raw == c.client && a.nodeProtection == nil && sameLaunch
}
func (c *linuxStandardServiceProtectionCapture) Release(ctx context.Context) error {
	return c.change(ctx, "protection-release")
}
func (c *linuxStandardServiceProtectionCapture) Complete(ctx context.Context) error {
	return c.change(ctx, "protection-complete")
}
func (c *linuxStandardServiceProtectionCapture) change(ctx context.Context, action string) error {
	if c == nil || !c.Available || c.client == nil || !c.Owned && !c.Pending && !(action == "protection-complete" && c.ProfileSaved) {
		return errors.New("standard protection has no captured original Off owner")
	}
	client := c.client
	client.mu.Lock()
	defer client.mu.Unlock()
	if c.finished {
		if client.pending != nil && client.pending.Token == c.Token {
			client.pending = nil
		}
		if client.peer != nil && client.peer == c.finishedPeer && client.peer.recovery != nil {
			if err := client.peer.Close(); err != nil {
				return err
			}
			client.peer = nil
		}
		return nil
	}
	data, err := client.request(ctx, linuxStandardServiceRequest{Schema: 1, Action: action, Session: c.Token, ProfileID: c.ProfileID, ProfileRevision: c.ProfileRevision, ResultRevision: c.ResultRevision})
	if err != nil {
		return err
	}
	if data == nil || data.Token != c.Token || data.ProfileID != c.ProfileID || data.ProfileRevision != c.ProfileRevision || data.ResultRevision != c.ResultRevision {
		return errors.New("standard Off response changed its original source")
	}
	c.linuxStandardServiceProtectionData = *data
	c.Failure = nil
	if action == "protection-complete" {
		if err := c.clearJoined(); err != nil {
			return err
		}
		finished, err := client.request(ctx, linuxStandardServiceRequest{Schema: 1, Action: "protection-finish", Session: c.Token, ProfileID: c.ProfileID, ProfileRevision: c.ProfileRevision, ResultRevision: c.ResultRevision})
		if err != nil {
			return err
		}
		if finished == nil || finished.Token != c.Token || finished.ProfileID != c.ProfileID || !finished.ProfileSaved || finished.Pending || finished.Owned {
			return errors.New("standard Off did not finish its original saved release")
		}
		c.linuxStandardServiceProtectionData = *finished
		c.finished = true
		ack, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		_, _ = client.request(ack, linuxStandardServiceRequest{Schema: 1, Action: "protection-ack", Session: c.Token, ProfileID: c.ProfileID, ProfileRevision: c.ProfileRevision, ResultRevision: c.ResultRevision})
		cancel()
		client.pending = nil
		c.finishedPeer = client.peer
		if client.peer != nil && client.peer.recovery != nil {
			if err := client.peer.Close(); err != nil {
				return err
			}
			client.peer = nil
		}
	}
	return nil
}

func (c *linuxStandardServiceProtectionCapture) clearJoined() error {
	client := c.client
	if raw, exists := linuxStandardServiceOwners.Load(client.app); exists {
		owner, ok := raw.(*linuxStandardServiceLaunch)
		if !ok || owner != c.launch || owner.request.Session != c.launchSession {
			return errors.New("standard Off found another controller owner")
		}
		owner.mu.Lock()
		defer owner.mu.Unlock()
		client.app.mu.Lock()
		defer client.app.mu.Unlock()
		if !owner.joined || client.app.cmd != nil || owner.prepared.protectionProfileID != c.ProfileID {
			return errors.New("standard Off cannot clear a newer controller runtime")
		}
		if owner.peer != nil {
			if client.peer != nil && owner.peer.record != client.peer.record {
				proof := client.peer.recovery
				matches := proof != nil && (proof.PreviousService == owner.peer.record || owner.peer.recovery != nil && proof.PreviousService == owner.peer.recovery.PreviousService)
				matches = matches || c.Removed && c.AbsenceProved && c.ProfileSaved && c.OwnerSession == owner.request.Session && c.OwnerConfigSHA256 == owner.request.ConfigSHA256
				dead, err := owner.peer.Retired()
				if !matches || err != nil || !dead {
					return errors.Join(err, errors.New("standard Off completion came from another service"))
				}
			}
			if err := owner.peer.Close(); err != nil {
				return err
			}
			owner.peer = nil
		}
		if !linuxStandardServiceOwners.CompareAndDelete(client.app, owner) {
			return errors.New("standard Off lost its original joined controller owner")
		}
		c.launchCleared = true
	} else if c.launch != nil && !c.launchCleared {
		return errors.New("standard Off lost its captured controller runtime before completion")
	}
	return nil
}

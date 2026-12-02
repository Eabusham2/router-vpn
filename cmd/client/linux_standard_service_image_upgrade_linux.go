//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/linuxprocess"
	"router-vpn/internal/linuxprotection"
	"router-vpn/internal/mobiletor"
)

func (s *linuxStandardService) recoverRestartImage(ctx context.Context, frame *linuxStandardRestartFrame, guards []linuxStandardRestartGuard) error {
	r := frame.record.Transition
	view := r.Image
	if s.imageUpgrade != nil && s.imageUpgrade.recovery != nil && s.imageUpgrade.envelope.ID != view.Envelope.ID {
		return errors.New("restart retained overlapping original image transitions")
	}
	if s.imageAuthority == nil || view.Source == nil || view.Envelope.validate() != nil || !view.Envelope.matchesNativePolicy(*view.Source) || linuxStandardImageDigest(*view.Source) != view.Envelope.SourceSHA256 || view.Destination != nil && !view.Envelope.matchesNativePolicy(*view.Destination) {
		return errors.New("image recovery lost original code authority or source")
	}
	start := 3 + len(r.Peers)
	for i, want := range r.Code {
		info, err := frame.files[start+i].Stat()
		if err != nil {
			return err
		}
		actual, err := desktopLinuxNodeObjectOf(info)
		if err != nil || linuxprocess.Object(actual) != want {
			return errors.New("image recovery replaced original pinned code boundary")
		}
	}
	for i, file := range []*os.File{s.imageAuthority.sourceIdentity, s.imageAuthority.owner} {
		if file == nil {
			return errors.New("image recovery omitted reacquired fixed lock")
		}
		a, err := file.Stat()
		b, e := frame.files[start+i].Stat()
		if err != nil || e != nil || !os.SameFile(a, b) {
			return errors.Join(err, e, errors.New("image recovery changed original code lock inode"))
		}
	}
	old, err := captureLinuxStandardServiceGenerationSelection(ctx, s.root, view.Envelope.OldGeneration)
	if err != nil {
		return err
	}
	next, err := captureLinuxStandardServiceGenerationSelection(ctx, s.root, view.Envelope.NewGeneration)
	if err != nil {
		old.Close()
		return err
	}
	keep := false
	defer func() {
		if !keep {
			old.Close()
			next.Close()
		}
	}()
	for i, file := range []*os.File{old.directory, old.image, old.manifest, next.directory, next.image, next.manifest} {
		a, err := file.Stat()
		b, e := frame.files[start+4+i].Stat()
		if err != nil || e != nil || !os.SameFile(a, b) {
			return errors.Join(err, e, errors.New("image recovery replaced immutable captured generation"))
		}
	}
	t := &linuxStandardImageUpgrade{envelope: view.Envelope, phase: "aborting", reservationPublished: true, cleanupDeadline: view.CleanupDeadlineNS, oldGeneration: old, newGeneration: next, source: *view.Source, destination: view.Destination, candidate: r.Candidate, recovery: frame, expectedCoordinator: r.ExpectedCoordinator}
	defer func() {
		if !keep {
			for _, p := range []*linuxStandardServicePeer{t.coordinator, t.successor, t.oldPeer} {
				if p != nil {
					p.Close()
				}
			}
			for _, f := range []*os.File{t.rootPin, t.runPin} {
				if f != nil {
					f.Close()
				}
			}
		}
	}()
	for i, observation := range r.Peers {
		p, err := linuxStandardTransitionPeer(frame, i)
		if err != nil {
			return err
		}
		switch {
		case view.CoordinatorPeer != nil && observation == *view.CoordinatorPeer:
			t.coordinator = p
		case view.NewPeer != nil && observation == *view.NewPeer:
			t.successor = p
		case view.OldPeer != nil && observation == *view.OldPeer:
			t.oldPeer = p
		default:
			p.Close()
			return errors.New("image recovery participant changed original role")
		}
	}
	for i := range guards {
		candidate := guards[i].capture
		if !t.candidate && candidate == t.source.Capture || t.candidate && candidate.SessionID == t.envelope.DestinationSession && candidate.SourceSHA256 == t.envelope.DestinationSHA256 {
			t.recoveryGuard = &guards[i]
			break
		}
	}
	guard := t.recoveryGuard
	if guard != nil && (guard.slot == nil || guard.slot.Policy != "always" || guard.slot.ProfileID != t.envelope.ProfileID || guard.slot.HomeLAN != t.envelope.HomeLAN || !reflect.DeepEqual(guard.slot.BootPolicy, t.envelope.BootPolicy)) {
		return errors.New("image recovery changed its original selected boot policy")
	}
	t.removed = view.SourceRemoved
	if !t.candidate {
		if guard == nil || guard.native == nil {
			return errors.New("image recovery lost original source creator")
		}
		actual, err := guard.native.RecoverySnapshot(ctx)
		if err != nil || !reflect.DeepEqual(actual, t.source) {
			return errors.Join(err, errors.New("image recovery changed original source inventory"))
		}
		t.removed = guard.removed
		if t.removed && view.Phase != "settled" {
			if t.destination == nil || t.successor == nil {
				return errors.New("removed image source omitted original successor")
			}
			if dead, err := t.successor.Retired(); err != nil || dead {
				return errors.Join(err, errors.New("removed image source lost original successor participant"))
			}
			if err := mobiletor.ReadDesktopLinuxClosedTransferExclusive(ctx, *t.destination); err != nil {
				return err
			}
		}
		if t.removed {
			t.phase = "source-removed"
		}
	} else if guard != nil && guard.native != nil && !guard.removed {
		actual, err := guard.native.RecoverySnapshot(ctx)
		if err != nil {
			return err
		}
		if t.destination != nil && !reflect.DeepEqual(actual, *t.destination) {
			return errors.New("image recovery changed original candidate inventory")
		}
		t.destination = &actual
		t.removed = view.SourceRemoved
		if t.removed {
			t.phase = "source-removed"
		}
	}
	if view.Phase == "aborted" && !t.removed {
		t.phase = "aborted"
	}
	if view.Phase == "settled" && t.removed {
		t.phase = "settled"
	}
	if t.removed {
		t.ready = view.Ready
		t.joined = view.OldJoined
		if t.candidate && (view.Phase == "successor-published" || view.Phase == "successor-ready") {
			t.phase = view.Phase
		}
	}
	if err := s.imageBoundary(ctx, t); err != nil {
		return err
	}
	s.imageUpgrade = t
	keep = true
	return ctx.Err()
}

func (s *linuxStandardService) recoveredRestartImage(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	t := s.imageUpgrade
	r := q.ImageUpgrade
	if t == nil || t.recovery == nil {
		return nil, false, nil
	}
	if q.Action == "image-reservation" {
		if r == nil || r.Generation == nil || *r.Generation != t.envelope.NewGeneration || r.DeadlineNS != t.envelope.DeadlineNS || q.Session != t.envelope.NewGeneration.Generation[:32] || r.Envelope != nil || r.Source != nil || r.Destination != nil || r.CleanupDeadlineNS != 0 || t.coordinator == nil || peer == nil || peer.record != t.coordinator.record {
			return nil, true, errors.New("image reservation lookup changed its original accepted request")
		}
		response, err := linuxStandardRecoveredTransitionReply(ctx, peer, q, t.recovery)
		if err != nil {
			return nil, true, err
		}
		response.ImageUpgrade = t.view()
		return response, true, nil
	}
	if r == nil || r.Envelope == nil || q.Session != t.envelope.ID || !reflect.DeepEqual(*r.Envelope, t.envelope) || r.Generation != nil || r.DeadlineNS != 0 || r.Source != nil || r.Destination != nil {
		return nil, true, errors.New("recovered image cleanup changed original envelope")
	}
	switch q.Action {
	case "image-status", "image-cleanup", "image-abort", "image-code-restored", "image-commit", "image-activation-published", "image-settle":
	default:
		return nil, true, errors.New("recovered image cannot restart forward work")
	}
	if t.candidate && t.coordinator == nil && peer != nil && peer.record == t.expectedCoordinator {
		// The original live-source join admitted this exact coordinator before
		// the candidate's first connection. Finish only that initial peer bind,
		// using the actual authenticated socket; never admit forward work.
		if err := peer.Current(ctx); err != nil {
			return nil, true, err
		}
		info, err := peer.pidfd.Stat()
		if err != nil {
			return nil, true, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, true, errors.New("image cleanup coordinator lost actual pidfd")
		}
		frame := *t.recovery
		record := *frame.record.Transition
		at := 3 + len(record.Peers)
		record.Peers = append(append([]linuxprocess.Observation(nil), record.Peers...), peer.record)
		record.PIDFDInodes = append(append([]uint64(nil), record.PIDFDInodes...), st.Ino)
		frame.files = append(append(append([]*os.File(nil), frame.files[:at]...), peer.pidfd), frame.files[at:]...)
		frame.record.Transition = &record
		t.coordinator = peer
		t.recovery = &frame
		if err = s.publishRestartImage(ctx, t); err != nil {
			return nil, true, err
		}
	}
	response, err := linuxStandardRecoveredTransitionReply(ctx, peer, q, t.recovery)
	if err != nil {
		return nil, true, err
	}
	if t.coordinator == nil || peer.record != t.coordinator.record {
		return nil, true, errors.New("recovered image cleanup requires original coordinator")
	}
	if q.Action == "image-status" {
		response.ImageUpgrade = t.view()
		return response, true, nil
	}
	// Activate once if cleanup had not begun. Every later call uses the exact
	// accepted clock; a restart never renews an already-latched interval.
	call, cancel, err := t.context(ctx, true, r.CleanupDeadlineNS)
	if err != nil {
		return nil, true, err
	}
	defer cancel()
	if err = s.publishRestartImage(call, t); err != nil {
		return nil, true, err
	}
	guard := t.recoveryGuard
	switch q.Action {
	case "image-cleanup":
	case "image-abort":
		if t.removed {
			break
		}
		if t.candidate && guard != nil && guard.native != nil && !guard.removed {
			lease, e := acquireLegacyExitMutationLease(call, s.root)
			if e != nil {
				return nil, true, e
			}
			err = guard.native.RecoveryResolveSuccessor(call, t.source, false, true, lease.lock)
			lease.Close()
			if err != nil {
				return nil, true, err
			}
			guard.removed = true
		}
		if err = s.imageReleaseSource(call); err != nil {
			return nil, true, err
		}
		t.phase = "aborting"
	case "image-code-restored":
		if t.removed {
			return nil, true, errors.New("removed source cannot be restored by recovered metadata")
		}
		if t.candidate && guard != nil && !guard.removed {
			return nil, true, errors.New("candidate must retire before original code restoration")
		}
		if err = s.imageAcquireSource(call, t.oldGeneration); err != nil {
			return nil, true, err
		}
		if err = mobiletor.ReadDesktopLinuxClosedTransferExclusive(call, t.source); err != nil {
			return nil, true, err
		}
		t.phase = "aborted"
		if err = s.publishRestartImage(call, t); err != nil {
			return nil, true, err
		}
		if err = s.finishRestartProtection(call); err != nil {
			return nil, true, err
		}
		if t.candidate {
			s.quiescing = true
		} else {
			t.slot = s.boot
		}
	case "image-commit":
		if !t.candidate {
			if !t.removed {
				return nil, true, errors.New("recovered source cannot perform a new image removal")
			}
			break
		}
		if guard == nil || guard.native == nil || guard.removed || t.destination == nil {
			return nil, true, errors.New("image cleanup lost original candidate creator")
		}
		if err = verifyLinuxStandardGenerationCode(call, s.root, t.newGeneration); err != nil {
			return nil, true, err
		}
		lease, e := acquireLegacyExitMutationLease(call, s.root)
		if e != nil {
			return nil, true, e
		}
		err = guard.native.RecoveryResolveSuccessor(call, t.source, true, false, lease.lock)
		lease.Close()
		if err != nil {
			return nil, true, err
		}
		t.removed = true
		t.phase = "successor-published"
		if err = s.publishRestartImage(call, t); err != nil {
			return nil, true, err
		}
		if err = s.finishRestartProtection(call); err != nil {
			return nil, true, err
		}
		t.slot = s.boot
	case "image-activation-published":
		if !t.removed || t.destination == nil {
			return nil, true, errors.New("image activation cleanup lacks original committed destination")
		}
		if err = verifyLinuxStandardGenerationCode(call, s.root, t.newGeneration); err != nil {
			return nil, true, err
		}
		f, _, e := linuxStandardGenerationOpen(filepath.Join(s.root, linuxStandardGenerationActivation), false)
		if e != nil {
			return nil, true, e
		}
		raw, e := linuxStandardGenerationRead(call, f, 4096)
		f.Close()
		var selected linuxStandardGenerationSelection
		if e != nil || linuxStandardGenerationDecode(raw, &selected) != nil || selected != t.envelope.NewGeneration {
			return nil, true, errors.Join(e, errors.New("image cleanup activation differs from original successor"))
		}
		if err = mobiletor.ReadDesktopLinuxClosedTransferExclusive(call, *t.destination); err != nil {
			return nil, true, err
		}
		if t.slot == nil || s.boot != t.slot {
			return nil, true, errors.New("recovered image readiness lost published original slot")
		}
		image, e := os.Lstat(filepath.Join(s.root, "router-vpn-client"))
		if e != nil {
			return nil, true, e
		}
		s.image = image
		if err = s.notifyBoot(call, nil); err != nil {
			return nil, true, err
		}
		t.ready = true
		t.phase = "successor-ready"
	case "image-settle":
		if !t.removed || t.destination == nil {
			return nil, true, errors.New("image settlement has no acknowledged original source removal")
		}
		if err = func() error {
			if t.phase == "settled" {
				return nil
			}
			return mobiletor.ReadDesktopLinuxClosedTransferExclusive(call, *t.destination)
		}(); err != nil {
			return nil, true, err
		}
		if t.candidate {
			if !t.ready || t.oldPeer == nil {
				return nil, true, errors.New("candidate settlement omitted activation and original source peer")
			}
			dead, e := t.oldPeer.Retired()
			if e != nil || !dead {
				return nil, true, errors.Join(e, errors.New("candidate settlement retains original source process"))
			}
			if _, e := os.Lstat(t.oldGeneration.socket(linuxStandardServiceDirectory)); !errors.Is(e, os.ErrNotExist) {
				return nil, true, errors.Join(e, errors.New("candidate settlement retains original source listener"))
			}
			t.joined = true
		}
		t.phase = "settled"
		if err = s.publishRestartImage(call, t); err != nil {
			return nil, true, err
		}
		if err = s.finishRestartProtection(call); err != nil {
			return nil, true, err
		}
		if t.candidate {
			t.slot = s.boot
		} else {
			s.quiescing = true
		}
	}
	if err = s.publishRestartImage(call, t); err != nil {
		return nil, true, err
	}
	response.ImageUpgrade = t.view()
	return response, true, ctx.Err()
}

// Before the first accepted envelope is published, image preparation performs
// no native/code mutation. Keep that explicit no-reservation result separate
// from an accepted envelope, whose generated identities cannot be recreated.
func (s *linuxStandardService) recoveredUnenteredImage(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	if s.restart == nil || s.imageUpgrade != nil {
		return nil, false, nil
	}
	base := 0
	for i := 0; i < s.restart.replayed; i++ {
		if kind := s.restart.recovery[i].record.Kind; kind == "idle" || kind == "empty" {
			base = i + 1
		}
	}
	for i := base; i < s.restart.replayed; i++ {
		f := &s.restart.recovery[i]
		original := f.record.Request
		if f.record.Kind != "request" || original == nil || original.Action != "image-prepare" || original.Session != q.Session || !reflect.DeepEqual(original.ImageUpgrade, q.ImageUpgrade) || f.record.Creator != nil && s.restart.creator != nil && *f.record.Creator == *s.restart.creator {
			continue
		}
		response, err := linuxStandardRecoveredRequestReply(ctx, peer, q, f)
		if err != nil {
			return nil, true, err
		}
		var guard *linuxStandardRestartGuard
		for n := range s.restart.guards {
			g := &s.restart.guards[n]
			if g.native != nil && !g.removed {
				if guard != nil || g.frame > i || g.slot == nil || g.slot.Policy != "always" {
					return nil, true, errors.New("unentered image request changed its original retained source")
				}
				guard = g
			}
		}
		if guard == nil || s.imageAuthority == nil || s.imageAuthority.generation == nil {
			return nil, true, errors.New("unentered image request lost original source/code")
		}
		source, err := guard.native.RecoverySnapshot(ctx)
		if err != nil {
			return nil, true, err
		}
		if err = mobiletor.ReadDesktopLinuxClosedTransferExclusive(ctx, source); err != nil {
			return nil, true, err
		}
		if err = verifyLinuxStandardGenerationCode(ctx, s.root, s.imageAuthority.generation); err != nil {
			return nil, true, err
		}
		response.ImageUpgrade = &linuxStandardServiceImageUpgradeResponse{Phase: "aborted", Unreserved: true}
		return response, true, ctx.Err()
	}
	return nil, false, nil
}

// The original service gate owns these fields. Source leases may yield only
// while ordinary dispatch and watchers are fenced and canonical helpers joined.
type linuxStandardImageAuthority struct {
	sourceIdentity *os.File
	sourcePath     string
	generation     *linuxStandardServiceGeneration
	source, owner  *os.File
	sourceInfo     os.FileInfo
}
type linuxStandardImageUpgrade struct {
	recovery                                     *linuxStandardRestartFrame
	recoveryGuard                                *linuxStandardRestartGuard
	recoveryAcknowledged                         bool
	reservationPublished                         bool
	oldTransferFinished                          bool
	rootPin, runPin                              *os.File
	terminalPeersJoined                          bool
	abortPinResolved, abortReleased, abortClosed bool
	envelope                                     linuxStandardImageUpgradeEnvelope
	phase                                        string
	cleanupDeadline                              int64
	coordinator, successor, oldPeer              *linuxStandardServicePeer
	oldGeneration, newGeneration                 *linuxStandardServiceGeneration
	source                                       mobiletor.DesktopLinuxClosedTransferSnapshot
	destination                                  *mobiletor.DesktopLinuxClosedTransferSnapshot
	transfer                                     *mobiletor.DesktopLinuxStandardImageTransfer
	pin                                          *mobiletor.DesktopLinuxStandardImageSuccessorPin
	slot                                         *legacyExitProtectionSlot
	expectedCoordinator                          linuxprocess.Observation
	candidate                                    bool
	removed, ready, joined                       bool
}

func linuxStandardImageDigest(value any) string {
	b, _ := json.Marshal(value)
	return linuxStandardImageBytesDigest(b)
}
func linuxStandardImageBytesDigest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (t *linuxStandardImageUpgrade) view() *linuxStandardServiceImageUpgradeResponse {
	r := &linuxStandardServiceImageUpgradeResponse{Envelope: t.envelope, Phase: t.phase, CleanupDeadlineNS: t.cleanupDeadline, Source: &t.source, Destination: t.destination, SourceRemoved: t.removed, Ready: t.ready, OldJoined: t.joined}
	if t.coordinator != nil {
		v := t.coordinator.record
		r.CoordinatorPeer = &v
	}
	if t.oldPeer != nil {
		v := t.oldPeer.record
		r.OldPeer = &v
	}
	if t.successor != nil {
		v := t.successor.record
		r.NewPeer = &v
	}
	r.Frozen = t.phase == "frozen" || t.phase == "aborting"
	r.RollbackAllowed = t.phase == "aborting" && !t.removed
	r.ActivationAllowed = t.removed && t.phase != "settled"
	return r
}
func (t *linuxStandardImageUpgrade) context(ctx context.Context, cleanup bool, proposed int64) (context.Context, context.CancelFunc, error) {
	if ctx == nil {
		return nil, nil, errors.New("image operation omitted original caller")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	stamp := t.envelope.DeadlineNS
	if cleanup {
		first := t.cleanupDeadline == 0
		if first && t.candidate {
			if proposed <= time.Now().UnixNano() || time.Unix(0, proposed).After(time.Now().Add(linuxStandardImageUpgradeCleanupLimit)) {
				return nil, nil, errors.New("candidate omitted original accepted cleanup clock")
			}
			t.cleanupDeadline = proposed
		}
		if first && !t.candidate {
			d := time.Now().Add(linuxStandardImageUpgradeCleanupLimit)
			if proposed > 0 && time.Unix(0, proposed).Before(d) {
				d = time.Unix(0, proposed)
			}
			if caller, ok := ctx.Deadline(); ok && caller.Before(d) {
				d = caller
			}
			t.cleanupDeadline = d.UnixNano()
		}
		if proposed > 0 && (!first && proposed != t.cleanupDeadline || first && proposed < t.cleanupDeadline) {
			return nil, nil, errors.New("image cleanup changed original accepted clock")
		}
		stamp = t.cleanupDeadline
	} else if t.cleanupDeadline != 0 {
		return nil, nil, errors.New("image work ended at original cleanup activation")
	}
	work, cancel := context.WithDeadline(ctx, time.Unix(0, stamp))
	if err := work.Err(); err != nil {
		cancel()
		return nil, nil, err
	}
	return work, cancel, nil
}
func (s *linuxStandardService) reserveImage(ctx context.Context, peer *linuxStandardServicePeer, q *linuxStandardServiceImageUpgradeRequest) (*linuxStandardImageUpgrade, error) {
	if q == nil || q.Generation == nil || q.Envelope != nil || q.Source != nil || q.Destination != nil || q.CleanupDeadlineNS != 0 || !linuxStandardImageSelectionValid(*q.Generation) || q.DeadlineNS <= time.Now().UnixNano() || time.Until(time.Unix(0, q.DeadlineNS)) > linuxStandardImageUpgradeWorkLimit {
		return nil, errors.New("image prepare changed fixed admission")
	}
	if s.imageUpgrade != nil && (s.imageUpgrade.coordinator == nil || s.imageUpgrade.candidate && s.imageUpgrade.phase != "settled" && s.imageUpgrade.phase != "aborted") {
		return nil, errors.New("candidate cannot replace its original pending admission")
	}
	if s.imageUpgrade != nil && (s.imageUpgrade.phase == "settled" || s.imageUpgrade.phase == "aborted") && s.imageUpgrade.coordinator.record != peer.record {
		if err := s.retireImageTerminal(ctx); err != nil {
			return nil, err
		}
	}
	if s.imageUpgrade != nil {
		t := s.imageUpgrade
		if t.coordinator.record != peer.record || t.envelope.NewGeneration != *q.Generation || t.envelope.DeadlineNS != q.DeadlineNS {
			return nil, errors.New("image prepare replaced original retained operation")
		}
		return t, s.resumeImageReservation(ctx, t)
	}
	a := s.imageAuthority
	if a == nil || a.generation == nil || a.source == nil || a.owner == nil || a.generation.selection == *q.Generation {
		return nil, errors.New("image prepare has no original immutable generation authority")
	}
	if s.quiescing || s.bootstrapPending() || s.transferPending() || s.reversePending() || s.legacyBoot != nil || s.protectionView != nil && s.protectionView.data.Pending || s.session != nil && (!s.session.joined || s.session.cleanupPending) {
		return nil, errors.New("image prepare requires joined engine and settled original policy")
	}
	if _, ok := legacyStandardExitOwners.Load(s.app); ok {
		return nil, errors.New("image prepare retains an original engine")
	}
	value, ok := legacyStandardProtectionOwners.Load(s.app)
	slot, valid := value.(*legacyExitProtectionSlot)
	if !ok || !valid || slot == nil || slot.policy != "always" || !slot.detached || slot.closed {
		return nil, errors.New("image prepare needs actual retained Always creator")
	}
	native, ok := slot.kernel.(*legacyExitNativeProtection)
	if !ok || native == nil {
		return nil, errors.New("image prepare requires actual native creator")
	}
	next, err := captureLinuxStandardServiceGenerationSelection(ctx, s.root, *q.Generation)
	if err != nil {
		return nil, err
	}
	retained := false
	defer func() {
		if !retained {
			_ = next.Close()
		}
	}()
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	if err = slot.current(ctx, lease); err != nil {
		return nil, err
	}
	if err = legacyExitTUNAbsent(); err != nil {
		return nil, err
	}
	if err = s.loadProfilesContext(ctx); err != nil {
		return nil, err
	}
	if err = desktopnetwork.LockContext(ctx, &s.app.mu); err != nil {
		return nil, err
	}
	profile, exists := s.app.profileByIDLocked(slot.profileID)
	policy, lan := profile.KillSwitchPolicy, profile.HomeLANAccess
	if slot.bootPolicy != nil {
		policy, lan, err = slot.bootPolicy.selection(s.app.profiles, slot.profileID)
	}
	s.app.mu.Unlock()
	revision, revisionErr := linuxStandardProfileDigest(profile)
	if err != nil || revisionErr != nil || !exists || policy != "always" || lan != slot.homeLAN {
		return nil, errors.Join(err, revisionErr, errors.New("image original selected policy changed"))
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	session, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	e := linuxStandardImageUpgradeEnvelope{Schema: 1, ID: id, DeadlineNS: q.DeadlineNS, OldGeneration: a.generation.selection, NewGeneration: *q.Generation, ProfileID: slot.profileID, ProfileRevision: revision, BootPolicy: slot.bootPolicy.clone(), HomeLAN: slot.homeLAN, DestinationSession: session}
	e.Root, err = desktopLinuxNodeObjectOf(lease.rootInfo)
	if err != nil {
		return nil, err
	}
	e.Run, err = desktopLinuxNodeObjectOf(lease.runInfo)
	if err != nil {
		return nil, err
	}
	e.MutationLock, err = desktopLinuxNodeObjectOf(lease.lockInfo)
	if err != nil {
		return nil, err
	}
	e.SavedState, err = desktopLinuxNodeObjectOf(slot.saved.info)
	if err != nil {
		return nil, err
	}
	e.SavedStateSHA256 = linuxStandardImageBytesDigest(slot.saved.body)
	activation, _, err := linuxStandardGenerationOpen(filepath.Join(s.root, linuxStandardGenerationActivation), false)
	if err != nil {
		return nil, err
	}
	raw, err := linuxStandardGenerationRead(ctx, activation, 4096)
	_ = activation.Close()
	if err != nil {
		return nil, err
	}
	var selected linuxStandardGenerationSelection
	if err = linuxStandardGenerationDecode(raw, &selected); err != nil || selected != e.OldGeneration {
		return nil, errors.Join(err, errors.New("image activation changed before reservation"))
	}
	e.ActivationSHA256 = linuxStandardImageBytesDigest(raw)
	t := &linuxStandardImageUpgrade{envelope: e, phase: "reserved", coordinator: peer, oldGeneration: a.generation, newGeneration: next, slot: slot}
	s.imageUpgrade = t
	retained = true
	if err = s.imageBoundary(ctx, t); err != nil {
		return t, err
	}
	_ = native
	return t, s.resumeImageReservation(ctx, t)

}
func (s *linuxStandardService) imageReleaseSource(ctx context.Context) error {
	a := s.imageAuthority
	if a == nil || a.generation == nil {
		return errors.New("image source has no original code lease")
	}
	if err := a.generation.Current(ctx); err != nil {
		return err
	}
	if a.source != nil {
		if err := a.source.Close(); err != nil {
			return err
		}
		a.source = nil
	}
	return ctx.Err()
}
func (s *linuxStandardService) imageAcquireSource(ctx context.Context, g *linuxStandardServiceGeneration) error {
	if s.imageAuthority.source == nil {
		f, err := ownedDesktopLock(s.imageAuthority.sourcePath, false)
		if err != nil {
			return err
		}
		info, statErr := f.Stat()
		named, nameErr := os.Lstat(s.imageAuthority.sourcePath)
		retained, identityErr := s.imageAuthority.sourceIdentity.Stat()
		if statErr != nil || nameErr != nil || identityErr != nil || !os.SameFile(info, retained) || s.imageAuthority.sourceInfo == nil || !os.SameFile(info, s.imageAuthority.sourceInfo) || !os.SameFile(info, named) {
			f.Close()
			return errors.Join(statErr, nameErr, errors.New("image source lock changed original inode"))
		}
		s.imageAuthority.source = f
	}
	return verifyLinuxStandardGenerationCode(ctx, s.root, g)
}
func (p *legacyExitProtectionSlot) finishImageTransfer(ctx context.Context) error {
	if p.closed {
		return nil
	}
	if err := p.kernel.Close(ctx); err != nil {
		return err
	}
	if err := p.saved.Close(); err != nil {
		return err
	}
	if !legacyStandardProtectionOwners.CompareAndDelete(p.app, p) {
		return errors.New("image transfer cannot discard replacement slot")
	}
	p.removed = true
	p.closed = true
	return ctx.Err()
}

var linuxStandardImageCodeTrees = map[string]bool{"client": true, "modes": true, "runtime": true}
var linuxStandardImageCodeFiles = map[string]bool{
	"modes.json": true, "logical-modes.json": true, "router-vpn-client": true, "router-vpn-dns": true, "router-vpn-start-layer-relay": true, "router-vpn-update": true, "router-vpn-app": true, "RouterVPN.ico": true, "router-vpn.png": true, "router-vpn.desktop": true, "MODES.md": true, "CLIENT.md": true, "SECURITY.md": true, "LICENSE": true, "DNS-PROXY-NOTICES.json": true, "ROUTER-VPN-SOURCE.json": true,
}

func verifyLinuxStandardGenerationCode(ctx context.Context, root string, g *linuxStandardServiceGeneration) error {
	if err := g.Current(ctx); err != nil {
		return err
	}
	raw, err := linuxStandardGenerationRead(ctx, g.manifest, 2<<20)
	if err != nil {
		return err
	}
	var manifest linuxStandardGenerationManifestData
	if err = linuxStandardGenerationDecode(raw, &manifest); err != nil {
		return err
	}
	declared := make(map[string]bool, len(manifest.Files))
	for _, entry := range manifest.Files {
		top, _, _ := strings.Cut(entry.Path, "/")
		if !linuxStandardImageCodeTrees[top] && !linuxStandardImageCodeFiles[entry.Path] {
			return errors.New("generation manifest escaped exact code-only promotion scope")
		}
		declared[entry.Path] = true
		f, info, e := linuxStandardGenerationOpen(filepath.Join(root, entry.Path), entry.SHA256 == "")
		if e != nil {
			return e
		}
		if uint32(info.Mode().Perm()) != entry.Mode {
			f.Close()
			return errors.New("promoted code mode differs from captured generation")
		}
		if entry.SHA256 != "" {
			digest, e := linuxStandardGenerationHash(ctx, f)
			if e != nil || digest != entry.SHA256 {
				f.Close()
				return errors.Join(e, errors.New("promoted code differs from captured immutable generation"))
			}
		}
		after, e := f.Stat()
		named, nameErr := os.Lstat(filepath.Join(root, entry.Path))
		f.Close()
		if e != nil || nameErr != nil || !linuxStandardGenerationEqual(info, after) || !linuxStandardGenerationEqual(info, named) {
			return errors.Join(e, nameErr, errors.New("promoted code changed during verification"))
		}
	}
	seen := map[string]bool{}
	visit := func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name, e := filepath.Rel(root, path)
		if e != nil {
			return e
		}
		if !declared[name] || seen[name] || len(seen) >= 8192 {
			return errors.New("promoted code contains undeclared source")
		}
		seen[name] = true
		return nil
	}
	for name := range linuxStandardImageCodeTrees {
		path := filepath.Join(root, name)
		info, e := os.Lstat(path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("promoted code tree changed type")
		}
		if e = filepath.WalkDir(path, visit); e != nil {
			return e
		}
	}
	for name := range linuxStandardImageCodeFiles {
		path := filepath.Join(root, name)
		info, e := os.Lstat(path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() {
			return errors.New("promoted code file changed type")
		}
		if e = visit(path, nil, nil); e != nil {
			return e
		}
	}
	if len(seen) != len(declared) {
		return errors.New("promoted code inventory is incomplete")
	}
	return ctx.Err()
}

func (s *linuxStandardService) resumeImageReservation(ctx context.Context, t *linuxStandardImageUpgrade) error {
	if t.transfer == nil {
		native, ok := t.slot.kernel.(*legacyExitNativeProtection)
		if !ok || native == nil {
			return errors.New("image reservation lost actual original creator")
		}
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return err
		}
		defer lease.Close()
		if err = t.slot.current(ctx, lease); err != nil {
			return err
		}
		t.transfer, err = native.ReserveImageTransfer(ctx, t.envelope.ID, lease.lock)
		if err != nil {
			return err
		}
	}
	source, err := t.transfer.Snapshot(ctx)
	if err != nil {
		return err
	}
	if t.envelope.SourceSHA256 != "" && t.envelope.SourceSHA256 != linuxStandardImageDigest(source) {
		return errors.New("image reservation changed original source readback")
	}
	t.source = source
	t.envelope.Endpoints = append(t.envelope.Endpoints[:0], source.Endpoints...)
	if !t.envelope.matchesNativePolicy(source) {
		return errors.New("image reservation changed its original boot or endpoint policy")
	}
	t.envelope.SourceSHA256 = linuxStandardImageDigest(source)
	t.envelope.DestinationSHA256 = linuxStandardImageDigest(struct {
		ID, Session, Source, Generation string
		BootPolicy                      *linuxStandardBootPolicy `json:"BootPolicy,omitempty"`
	}{t.envelope.ID, t.envelope.DestinationSession, t.envelope.SourceSHA256, t.envelope.NewGeneration.Generation, t.envelope.BootPolicy})
	if err = t.envelope.validate(); err != nil {
		return err
	}
	if err := t.coordinator.Current(ctx); err != nil {
		return err
	}
	if err := s.publishRestartImage(ctx, t); err != nil {
		return err
	}
	t.reservationPublished = true
	return nil
}

func captureLinuxStandardImageAuthority(g *linuxStandardServiceGeneration, source, owner *os.File, path string) (*linuxStandardImageAuthority, error) {
	if source == nil || owner == nil {
		return nil, errors.New("image authority omitted retained source or lifetime lease")
	}
	info, err := source.Stat()
	if err != nil {
		return nil, err
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, named) {
		return nil, errors.Join(err, errors.New("image authority source changed before capture"))
	}
	identity, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(source.Fd()), 10))
	if err != nil {
		return nil, err
	}
	actual, err := identity.Stat()
	if err != nil || !os.SameFile(actual, info) {
		identity.Close()
		return nil, errors.Join(err, errors.New("image authority failed to pin original source inode"))
	}
	return &linuxStandardImageAuthority{generation: g, source: source, owner: owner, sourceInfo: info, sourceIdentity: identity, sourcePath: path}, nil
}
func (s *linuxStandardService) retireImageTerminal(ctx context.Context) error {
	t := s.imageUpgrade
	if t == nil || t.phase != "settled" && t.phase != "aborted" {
		return errors.New("original image transfer is not terminal")
	}
	if !t.terminalPeersJoined {
		for _, peer := range []*linuxStandardServicePeer{t.coordinator, t.successor, t.oldPeer} {
			if peer == nil {
				continue
			}
			dead, err := peer.Retired()
			if err != nil || !dead {
				return errors.Join(err, errors.New("terminal image transfer retains an original live peer"))
			}
		}
		t.terminalPeersJoined = true
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	if t.slot == nil {
		return errors.New("terminal image transfer lost live selected slot")
	}
	if err = t.slot.current(ctx, lease); err != nil {
		return err
	}
	for _, peer := range []*linuxStandardServicePeer{t.coordinator, t.successor, t.oldPeer} {
		if peer != nil {
			if err = peer.Close(); err != nil {
				return err
			}
		}
	}
	for _, g := range []*linuxStandardServiceGeneration{t.oldGeneration, t.newGeneration} {
		if g != nil && g != s.imageAuthority.generation {
			if err = g.Close(); err != nil {
				return err
			}
		}
	}
	for _, file := range []*os.File{t.rootPin, t.runPin} {
		if file != nil {
			if err = file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				return err
			}
		}
	}
	s.imageUpgrade = nil
	return ctx.Err()
}

func (s *linuxStandardService) imageBoundary(ctx context.Context, t *linuxStandardImageUpgrade) error {
	for _, v := range []struct {
		path string
		pin  **os.File
		want linuxprotection.NativeObject
	}{{s.root, &t.rootPin, t.envelope.Root}, {filepath.Join(s.root, "run"), &t.runPin, t.envelope.Run}} {
		if err := ctx.Err(); err != nil {
			return err
		}
		if *v.pin == nil {
			file, _, err := linuxStandardGenerationOpen(v.path, true)
			if err != nil {
				return err
			}
			info, err := file.Stat()
			if err != nil {
				file.Close()
				return err
			}
			object, err := desktopLinuxNodeObjectOf(info)
			if err != nil || object != v.want {
				file.Close()
				return errors.Join(err, errors.New("image transfer original state boundary changed"))
			}
			*v.pin = file
		}
		actual, err := (*v.pin).Stat()
		named, nameErr := os.Lstat(v.path)
		if err != nil || nameErr != nil || !os.SameFile(actual, named) {
			return errors.Join(err, nameErr, errors.New("image transfer state boundary was replaced"))
		}
	}
	return ctx.Err()
}

func (s *linuxStandardService) imageCurrent(ctx context.Context, t *linuxStandardImageUpgrade) error {
	if err := s.imageBoundary(ctx, t); err != nil {
		return err
	}
	if t.candidate {
		if t.phase == "aborted" {
			return errors.New("candidate original guard retired")
		}
		if t.slot == nil || t.slot.kernel == nil {
			return errors.New("candidate native preparation remains incomplete")
		}
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return err
		}
		defer lease.Close()
		if t.slot.persisted {
			if err = t.slot.current(ctx, lease); err != nil {
				return err
			}
			if t.pin == nil || t.destination == nil {
				return errors.New("candidate current proof lost original pin")
			}
			if err = t.pin.Resolve(ctx, t.source, true); err != nil {
				return err
			}
			return mobiletor.ReadDesktopLinuxClosedTransferExclusive(ctx, *t.destination)
		}
		return t.slot.kernel.Current(ctx, lease.lock)
	}
	if t.phase == "aborted" {
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return err
		}
		defer lease.Close()
		return t.slot.current(ctx, lease)
	}
	if t.oldTransferFinished {
		if t.destination == nil {
			return errors.New("settled source has no original successor")
		}
		return mobiletor.ReadDesktopLinuxClosedTransferExclusive(ctx, *t.destination)
	}
	if t.transfer == nil {
		return errors.New("original source reservation remains incomplete")
	}
	removed, err := t.transfer.Result(ctx)
	if err != nil {
		return err
	}
	if removed {
		t.removed = true
		if t.phase != "settled" {
			t.phase = "source-removed"
		}
	}
	return nil
}

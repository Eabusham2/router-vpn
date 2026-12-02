//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/linuxprocess"
	"router-vpn/internal/linuxprotection"
	"router-vpn/internal/mobiletor"
)

// A compiled path may combine stricter independently captured members. The
// native destination still proves its exact full source; this control-profile
// comparison permits only stronger protection and narrower LAN access.
func linuxStandardDestinationProfileMatches(profile common.RouterProfile, revision string, destination linuxprotection.NodeSelection) bool {
	rank := func(policy string) int {
		switch policy {
		case "off":
			return 0
		case "on-connect":
			return 1
		case "always":
			return 2
		}
		return -1
	}
	before, after := rank(desktopOwnedNodeProtectionPolicy(profile)), rank(destination.Policy)
	return desktopOwnedNodeProfileToken(profile) == revision && before >= 0 && after >= before && (!destination.HomeLAN || profile.HomeLANAccess)
}

// Transition records retain only the accepted original facts. Native mutation
// authority remains on the separately retained creator/socket journal; peers
// and code boundaries remain pinned by their original descriptions.
type linuxStandardRestartTransition struct {
	Kind                string
	Session             string
	Peers               []linuxprocess.Observation
	PIDFDInodes         []uint64
	Source              *mobiletor.DesktopLinuxClosedTransferSnapshot
	TransferRequest     *linuxStandardServiceTransferRequest
	Transfer            *linuxStandardServiceTransferResponse
	Prepared            *linuxprotection.NodePreparedRecord
	Snapshot            *mobiletor.DesktopLinuxNodeTransferSnapshot
	ReverseRequest      *linuxStandardServiceReverseRequest
	Reverse             *linuxStandardServiceReverseResponse
	Image               *linuxStandardServiceImageUpgradeResponse
	Candidate           bool
	ExpectedCoordinator linuxprocess.Observation
	Code                []linuxprocess.Object
}

func (t *linuxStandardRestartTransition) descriptorCount() int {
	if t == nil || !validControllerOwnerToken(t.Session) || len(t.Peers) < 1 || len(t.Peers) > 3 || len(t.PIDFDInodes) != len(t.Peers) {
		return 0
	}
	for i, p := range t.Peers {
		if p.Validate() != nil || t.PIDFDInodes[i] == 0 {
			return 0
		}
	}
	switch t.Kind {
	case "forward":
		if len(t.Peers) != 1 || t.TransferRequest == nil || !validControllerOwnerToken(t.TransferRequest.ID) || t.TransferRequest.DeadlineNS <= 0 || t.TransferRequest.Destination.Validate() != nil || !validProfileID(t.TransferRequest.ProfileID) || len(t.TransferRequest.ProfileRevision) != 64 || t.Transfer == nil || t.Reverse != nil || t.ReverseRequest != nil || t.Image != nil || len(t.Code) != 0 || t.Candidate {
			return 0
		}
		if t.Transfer.NoBoot {
			if !t.TransferRequest.Boot || t.TransferRequest.Prepared != nil || t.TransferRequest.Snapshot != nil || !t.Transfer.Boot || t.Transfer.Phase != "no-boot" || t.Transfer.Committed || t.Transfer.Intent != (linuxprotection.StandardNodeTransfer{}) || t.Transfer.DestinationSHA256 != "" || t.Source != nil || t.Prepared != nil || t.Snapshot != nil {
				return 0
			}
		} else if t.Transfer.Intent.Validate() != nil || t.Transfer.Intent.ID != t.TransferRequest.ID || t.Source == nil || t.Source.Validate() != nil || !t.Source.Standard {
			return 0
		}
	case "reverse":
		if len(t.Peers) != 1 || t.ReverseRequest == nil || t.ReverseRequest.Intent.Validate() != nil || t.ReverseRequest.Source.Validate() != nil || t.Reverse == nil || t.Reverse.Intent != t.ReverseRequest.Intent || t.Transfer != nil || t.TransferRequest != nil || t.Image != nil || len(t.Code) != 0 || t.Candidate {
			return 0
		}
	case "image":
		if t.Image == nil || t.Image.Envelope.validate() != nil || t.Image.Source == nil || t.Image.Source.Validate() != nil || t.Image.Envelope.ID != t.Session || len(t.Code) != 10 || t.Transfer != nil || t.TransferRequest != nil || t.Reverse != nil || t.ReverseRequest != nil {
			return 0
		}
		for _, object := range t.Code {
			if object.Inode == 0 || object.UID != 0 || object.Mode&0022 != 0 {
				return 0
			}
		}
		if t.Candidate && t.ExpectedCoordinator.Validate() != nil {
			return 0
		}
	default:
		return 0
	}
	return len(t.Peers) + len(t.Code)
}

func (s *linuxStandardService) publishRestartTransition(ctx context.Context, record *linuxStandardRestartTransition, peers []*linuxStandardServicePeer, code []*os.File, creator *linuxprocess.Observation) error {
	if s.restart == nil {
		return nil
	}
	var files []*os.File
	for _, p := range peers {
		if p == nil {
			continue
		}
		if p.pidfd == nil {
			return errors.New("transition checkpoint lost original peer descriptor")
		}
		info, err := p.pidfd.Stat()
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("transition checkpoint lacks native pidfd identity")
		}
		record.Peers = append(record.Peers, p.record)
		record.PIDFDInodes = append(record.PIDFDInodes, st.Ino)
		files = append(files, p.pidfd)
	}
	var pins []*os.File
	defer func() {
		for _, p := range pins {
			p.Close()
		}
	}()
	for _, original := range code {
		if original == nil {
			return errors.New("transition checkpoint omitted original code boundary")
		}
		// Reopen this retained descriptor, never its pathname. This pins the
		// same inode without keeping its active flock alive across process loss.
		pin, err := os.Open("/proc/self/fd/" + strconv.FormatUint(uint64(original.Fd()), 10))
		if err != nil {
			return err
		}
		pins = append(pins, pin)
		a, err := original.Stat()
		b, other := pin.Stat()
		if err != nil || other != nil || !os.SameFile(a, b) {
			return errors.Join(err, other, errors.New("transition code identity changed while pinning"))
		}
		object, err := desktopLinuxNodeObjectOf(b)
		if err != nil {
			return err
		}
		record.Code = append(record.Code, linuxprocess.Object(object))
		files = append(files, pin)
	}
	if record.descriptorCount() != len(files) {
		return errors.New("transition checkpoint changed its fixed original shape")
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "transition", Boot: boot, Transition: record, Creator: creator}, files, "transition:"+hex.EncodeToString(sum[:]))
}

func (s *linuxStandardService) publishRestartForward(ctx context.Context, t *linuxStandardServiceTransfer, phase string) error {
	if s.restart == nil {
		return nil
	}
	if t == nil || t.slot == nil {
		return errors.New("forward checkpoint has no original source")
	}
	native, ok := t.slot.kernel.(*legacyExitNativeProtection)
	if !ok || native == nil {
		return errors.New("forward checkpoint lost native creator")
	}
	if t.restartTerminal {
		return nil
	}
	if t.peer == nil || t.peer.pidfd == nil {
		return errors.New("forward history lost original participant")
	}
	if t.result.history == nil {
		t.result.history = &linuxStandardServiceTransferHistory{Peer: t.peer.record, Session: t.sourceRequestSession(), Request: t.request}
	}
	if t.result.history.retirement == nil {
		fd, err := syscall.Dup(int(t.peer.pidfd.Fd()))
		if err != nil {
			return err
		}
		syscall.CloseOnExec(fd)
		t.result.history.retirement = os.NewFile(uintptr(fd), "original-forward-retirement")
	}
	if t.restartSource == nil {
		source, err := native.RecoverySnapshot(ctx)
		if err != nil {
			return err
		}
		t.restartSource = &source
	}
	result := t.result
	if phase != "" {
		result.Phase = phase
	}
	err := s.publishRestartTransition(ctx, &linuxStandardRestartTransition{Kind: "forward", Session: t.sourceRequestSession(), Source: t.restartSource, TransferRequest: &t.request, Transfer: &result, Prepared: t.prepared, Snapshot: t.snapshot}, []*linuxStandardServicePeer{t.peer}, nil, nil)
	if err == nil && t.nativeFinished && (result.Phase == "settled" || result.Phase == "aborted") {
		t.restartTerminal = true
	}
	return err
}

func (s *linuxStandardService) publishRestartReverse(ctx context.Context, t *linuxStandardServiceReverse) error {
	if s.restart == nil {
		return nil
	}
	var creator *linuxprocess.Observation
	if t.recovery != nil {
		creator = t.recovery.record.Creator
	}
	return s.publishRestartTransition(ctx, &linuxStandardRestartTransition{Kind: "reverse", Session: t.request.Intent.DestinationSession, ReverseRequest: &t.request, Reverse: t.response()}, []*linuxStandardServicePeer{t.peer}, nil, creator)
}

func (s *linuxStandardService) publishRestartImage(ctx context.Context, t *linuxStandardImageUpgrade) error {
	if s.restart == nil {
		return nil
	}
	if t == nil || s.imageAuthority == nil || t.oldGeneration == nil || t.newGeneration == nil {
		return errors.New("image checkpoint lost original generation owners")
	}
	if err := s.imageBoundary(ctx, t); err != nil {
		return err
	}
	a := s.imageAuthority
	var creator *linuxprocess.Observation
	if t.recovery != nil {
		creator = t.recovery.record.Creator
	}
	return s.publishRestartTransition(ctx, &linuxStandardRestartTransition{Kind: "image", Session: t.envelope.ID, Image: t.view(), Candidate: t.candidate, ExpectedCoordinator: t.expectedCoordinator}, []*linuxStandardServicePeer{t.coordinator, t.successor, t.oldPeer}, []*os.File{a.sourceIdentity, a.owner, t.rootPin, t.runPin, t.oldGeneration.directory, t.oldGeneration.image, t.oldGeneration.manifest, t.newGeneration.directory, t.newGeneration.image, t.newGeneration.manifest}, creator)
}

func linuxStandardTransitionPeer(frame *linuxStandardRestartFrame, index int) (*linuxStandardServicePeer, error) {
	if frame == nil || frame.record.Transition == nil || index < 0 || index >= len(frame.record.Transition.Peers) || len(frame.files) != 3+frame.record.Transition.descriptorCount() {
		return nil, errors.New("recovered transition omitted original participant rights")
	}
	original := frame.files[3+index]
	if original == nil {
		return nil, errors.New("recovered transition lost original pidfd")
	}
	info, err := original.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Ino != frame.record.Transition.PIDFDInodes[index] {
		return nil, errors.New("recovered transition participant descriptor changed")
	}
	fd, err := syscall.Dup(int(original.Fd()))
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(fd)
	return &linuxStandardServicePeer{pidfd: os.NewFile(uintptr(fd), "retained-transition-participant"), pidfdInfo: info, record: frame.record.Transition.Peers[index]}, nil
}

// Called after original child retirement and native journal reconciliation.
// It restores terminal facts or a cleanup-only pending successor; no phase can
// resume Start, native creation, transfer admission, or an expired work clock.
func (s *linuxStandardService) recoverRestartTransitions(ctx context.Context, frames []linuxStandardRestartFrame, guards []linuxStandardRestartGuard) (transferred bool, failure error) {
	latest := map[string]int{}
	for i := range frames {
		t := frames[i].record.Transition
		if t == nil {
			continue
		}
		if t.descriptorCount() == 0 || len(frames[i].files) != 3+t.descriptorCount() || frames[i].record.Creator == nil || frames[i].record.Creator.Validate() != nil {
			return false, errors.New("recovered transition changed its original checkpoint")
		}
		key := t.Kind + ":" + t.Session
		if t.Transfer != nil {
			key = t.Kind + ":" + t.TransferRequest.ID
		}
		if t.Reverse != nil {
			key = t.Kind + ":" + t.Reverse.Intent.ID
		}
		latest[key] = i
	}
	for i := range frames {
		record := frames[i].record.Transition
		if record == nil {
			continue
		}
		key := record.Kind + ":" + record.Session
		if record.Transfer != nil {
			key = record.Kind + ":" + record.TransferRequest.ID
		}
		if record.Reverse != nil {
			key = record.Kind + ":" + record.Reverse.Intent.ID
		}
		if latest[key] != i {
			continue
		}
		frame := &frames[i]
		findGuard := func(capture mobiletor.DesktopSocketCapture) *linuxStandardRestartGuard {
			for index := range guards {
				if guards[index].capture == capture && guards[index].native != nil {
					return &guards[index]
				}
			}
			return nil
		}
		switch record.Kind {
		case "forward":
			if record.Transfer.NoBoot {
				result := *record.Transfer
				result.history = &linuxStandardServiceTransferHistory{Peer: record.Peers[0], Session: record.Session, Request: *record.TransferRequest, recovery: frame}
				if s.transferHistory == nil {
					s.transferHistory = map[string]linuxStandardServiceTransferResponse{}
				}
				s.transferHistory[record.TransferRequest.ID] = result
				continue
			}
			guard := findGuard(record.Source.Capture)
			if guard == nil {
				return transferred, errors.New("recovered forward transfer lost original source creator")
			}
			actual, err := guard.native.RecoverySnapshot(ctx)
			if err != nil || !reflect.DeepEqual(actual, *record.Source) {
				return transferred, errors.Join(err, errors.New("recovered forward source changed its original inventory"))
			}
			result := *record.Transfer
			result.Committed = guard.removed
			result.Phase = "aborted"
			if guard.removed {
				if record.Snapshot == nil || record.Prepared == nil || record.Prepared.Validate() != nil || record.Prepared.Protection != record.Snapshot.Record || record.Prepared.Policy != record.TransferRequest.Destination.Policy {
					return transferred, errors.New("recovered forward removal omitted captured successor")
				}
				raw, _ := json.Marshal(struct {
					Snapshot mobiletor.DesktopLinuxNodeTransferSnapshot
					Prepared linuxprotection.NodePreparedRecord
				}{*record.Snapshot, *record.Prepared})
				sum := sha256.Sum256(raw)
				if result.DestinationSHA256 != hex.EncodeToString(sum[:]) {
					return transferred, errors.New("recovered forward destination hash changed")
				}
				if err := func() error {
					if record.Transfer.Phase == "settled" && record.Transfer.Committed {
						return nil
					}
					return guard.native.RecoveryNodeResult(ctx, *record.Snapshot)
				}(); err != nil {
					return transferred, err
				}
				result.Phase = "settled"
				transferred = true
			}
			result.history = &linuxStandardServiceTransferHistory{Peer: record.Peers[0], Session: record.Session, Request: *record.TransferRequest, recovery: frame, guard: guard}
			if s.transferHistory == nil {
				s.transferHistory = map[string]linuxStandardServiceTransferResponse{}
			}
			s.transferHistory[result.Intent.ID] = result
		case "reverse":
			q := record.ReverseRequest
			var guard *linuxStandardRestartGuard
			for index := range guards {
				if guards[index].capture.SessionID == q.Intent.DestinationSession && guards[index].capture.SourceSHA256 == q.Intent.DestinationConfigSHA256 {
					guard = &guards[index]
					break
				}
			}
			peer, err := linuxStandardTransitionPeer(frame, 0)
			if err != nil {
				return transferred, err
			}
			t := &linuxStandardServiceReverse{peer: peer, request: *q, phase: "retained", recovery: frame, recoveryGuard: guard, destination: record.Reverse.Destination}
			if guard != nil && guard.native != nil && !guard.removed {
				destination, err := guard.native.RecoverySnapshot(ctx)
				if err != nil {
					peer.Close()
					return transferred, err
				}
				if record.Reverse.Destination != nil && !reflect.DeepEqual(destination, *record.Reverse.Destination) {
					peer.Close()
					return transferred, errors.New("recovered reverse destination replaced original pin")
				}
				t.destination = &destination
				t.phase = "prepared"
			}
			if record.Reverse.Committed {
				if t.destination == nil {
					peer.Close()
					return transferred, errors.New("committed reverse lost original surviving successor")
				}
				t.committed = true
				t.resolved = true
				t.phase = "committed"
			}
			if record.Reverse.Phase == "aborted" {
				if guard != nil && !guard.removed {
					peer.Close()
					return transferred, errors.New("aborted reverse retained native successor")
				}
				t.phase = "aborted"
				t.resolved = true
			}
			if s.reverseHistory == nil {
				s.reverseHistory = map[string]*linuxStandardServiceReverse{}
			}
			s.reverseHistory[q.Intent.ID] = t
			s.reverse = t
		case "image":
			if record.Image.Phase == "settled" || record.Image.Phase == "aborted" {
				retired := true
				for index := range record.Peers {
					p, err := linuxStandardTransitionPeer(frame, index)
					if err != nil {
						return transferred, err
					}
					dead, err := p.Retired()
					p.Close()
					if err != nil {
						return transferred, err
					}
					retired = retired && dead
				}
				if retired {
					continue
				}
			}
			if err := s.recoverRestartImage(ctx, frame, guards); err != nil {
				return transferred, err
			}
			if s.imageUpgrade.removed && !s.imageUpgrade.candidate {
				transferred = true
			}
		}
	}
	if err := s.recoverRestartUnenteredTransitions(ctx, frames, guards); err != nil {
		return transferred, err
	}
	return transferred, s.recoverRestartTransitionAcknowledgements(frames)
}

// The request is retained before the first typed reservation. A crash between
// those publications cannot have entered a native transfer. Restore only its
// abort result beside the unchanged original source, never a new reservation.
func (s *linuxStandardService) recoverRestartUnenteredTransitions(ctx context.Context, frames []linuxStandardRestartFrame, guards []linuxStandardRestartGuard) error {
	for i := range frames {
		f := &frames[i]
		q := f.record.Request
		if f.record.Kind != "request" || q == nil || q.Transfer == nil && q.Reverse == nil {
			continue
		}
		if q.Transfer != nil {
			if q.Action != "transfer-reserve" && q.Action != "transfer-resolve" || s.transferHistory[q.Transfer.ID].history != nil {
				continue
			}
		} else if q.Action != "reverse-prepare" && q.Action != "reverse-abort" || s.reverseHistory[q.Reverse.Intent.ID] != nil {
			continue
		}
		dead, err := linuxStandardRestartCallerRetired(f)
		if err != nil {
			return err
		}
		if dead {
			continue
		}
		r := &linuxStandardRestartTransition{Session: q.Session, Peers: []linuxprocess.Observation{*f.record.Peer}, PIDFDInodes: []uint64{f.record.PeerPIDFDInode}}
		frame := &linuxStandardRestartFrame{record: linuxStandardRestartRecord{Kind: "unentered", Boot: f.record.Boot, Creator: f.record.Creator, Transition: r}, files: append([]*os.File(nil), f.files[:4]...)}
		if q.Transfer != nil {
			var guard *linuxStandardRestartGuard
			for n := range guards {
				g := &guards[n]
				if g.native == nil || g.removed || g.frame > i || !q.Transfer.Boot && g.capture.SessionID != q.Session {
					continue
				}
				if guard != nil {
					return errors.New("unentered forward request has ambiguous original source")
				}
				guard = g
			}
			if guard == nil {
				if !q.Transfer.Boot {
					return errors.New("unentered forward request lost its original retained source")
				}
				if err := mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx); err != nil {
					return err
				}
				result := linuxStandardServiceTransferResponse{Boot: true, NoBoot: true, Phase: "no-boot"}
				original := *q.Transfer
				original.Snapshot, original.Prepared = nil, nil
				r.Kind, r.TransferRequest, r.Transfer = "forward", &original, &result
				if r.descriptorCount() != 1 {
					return errors.New("unentered boot request changed its absent original source")
				}
				result.history = &linuxStandardServiceTransferHistory{Peer: *f.record.Peer, Session: q.Session, Request: original, recovery: frame}
				if s.transferHistory == nil {
					s.transferHistory = map[string]linuxStandardServiceTransferResponse{}
				}
				s.transferHistory[q.Transfer.ID] = result
				continue
			}
			source, err := guard.native.RecoverySnapshot(ctx)
			if err != nil {
				return err
			}
			if err = mobiletor.ReadDesktopLinuxClosedTransferCurrent(ctx, source); err != nil {
				return err
			}
			receipt, err := guard.native.Receipt(ctx)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(receipt)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(raw)
			original := *q.Transfer
			original.Snapshot, original.Prepared = nil, nil
			intent := linuxprotection.StandardNodeTransfer{ID: original.ID, DeadlineNS: original.DeadlineNS, SourceSession: receipt.Session, SourceConfigSHA256: receipt.ConfigSHA256, SourceReceiptSHA256: hex.EncodeToString(sum[:]), Destination: original.Destination, ProfileID: original.ProfileID, ProfileRevision: original.ProfileRevision}
			result := linuxStandardServiceTransferResponse{Intent: intent, Boot: original.Boot, Phase: "aborted"}
			r.Kind, r.Source, r.TransferRequest, r.Transfer = "forward", &source, &original, &result
			if r.descriptorCount() != 1 {
				return errors.New("unentered forward request changed original abort scope")
			}
			result.history = &linuxStandardServiceTransferHistory{Peer: *f.record.Peer, Session: q.Session, Request: original, recovery: frame, guard: guard}
			if s.transferHistory == nil {
				s.transferHistory = map[string]linuxStandardServiceTransferResponse{}
			}
			s.transferHistory[original.ID] = result
		} else {
			for _, g := range guards {
				if g.capture.SessionID == q.Reverse.Intent.DestinationSession {
					return errors.New("unentered reverse request has an unrecorded native successor")
				}
			}
			if err := s.reverseSourceStillPresent(ctx, q.Reverse.Source); err != nil {
				return err
			}
			r.Kind, r.ReverseRequest = "reverse", q.Reverse
			r.Reverse = &linuxStandardServiceReverseResponse{Intent: q.Reverse.Intent, Phase: "aborted"}
			peer, err := linuxStandardTransitionPeer(frame, 0)
			if err != nil {
				return err
			}
			t := &linuxStandardServiceReverse{peer: peer, request: *q.Reverse, phase: "aborted", resolved: true, recovery: frame}
			if s.reverseHistory == nil {
				s.reverseHistory = map[string]*linuxStandardServiceReverse{}
			}
			s.reverseHistory[q.Reverse.Intent.ID] = t
		}
	}
	return ctx.Err()
}

func (s *linuxStandardService) recoverRestartTransitionAcknowledgements(frames []linuxStandardRestartFrame) error {
	for i := range frames {
		f := &frames[i]
		q := f.record.Request
		if f.record.Kind != "request" || q == nil {
			continue
		}
		var original *linuxStandardRestartFrame
		var accepted *bool
		switch q.Action {
		case "transfer-ack":
			if q.Transfer != nil {
				r := s.transferHistory[q.Transfer.ID]
				if h := r.history; h != nil && q.Session == h.Session && reflect.DeepEqual(*q.Transfer, h.Request) && linuxStandardTransferResultTerminal(r) {
					original, accepted = h.recovery, &h.acknowledged
				}
			}
		case "reverse-ack":
			if q.Reverse != nil {
				if t := s.reverseHistory[q.Reverse.Intent.ID]; t != nil && q.Session == t.request.Intent.DestinationSession && reflect.DeepEqual(*q.Reverse, t.request) && (t.phase == "committed" || t.phase == "aborted") {
					original, accepted = t.recovery, &t.recoveryAcknowledged
				}
			}
		case "image-ack":
			if t := s.imageUpgrade; t != nil && q.ImageUpgrade != nil && q.ImageUpgrade.Envelope != nil && q.Session == t.envelope.ID && reflect.DeepEqual(*q.ImageUpgrade.Envelope, t.envelope) && q.ImageUpgrade.CleanupDeadlineNS == t.cleanupDeadline && (t.phase == "settled" || t.phase == "aborted") {
				original, accepted = t.recovery, &t.recoveryAcknowledged
			}
		default:
			continue
		}
		if original == nil || accepted == nil || f.record.Peer == nil {
			return errors.New("restart acknowledgement lost its original terminal transition")
		}
		caller := linuxStandardRestartCallerFiles(f)
		if len(caller) != 3 {
			return errors.New("restart acknowledgement lost its original caller files")
		}
		matched := false
		for index, p := range original.record.Transition.Peers {
			if p == *f.record.Peer && linuxStandardRestartSameFiles([]*os.File{original.files[3+index]}, caller[:1]) {
				matched = true
			}
		}
		if !matched {
			return errors.New("restart acknowledgement changed original caller capability")
		}
		*accepted = true
	}
	return nil
}

func linuxStandardRecoveredTransitionReply(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest, frame *linuxStandardRestartFrame) (*linuxStandardServiceResponse, error) {
	if frame == nil || frame.record.Transition == nil || frame.record.Creator == nil || frame.record.Creator.Validate() != nil || peer == nil {
		return nil, errors.New("recovered response lost original participants")
	}
	t := frame.record.Transition
	index := -1
	for i, original := range t.Peers {
		if original == peer.record {
			index = i
			break
		}
	}
	if index < 0 {
		return nil, errors.New("recovered transition cannot accept a replacement caller")
	}
	pin, err := linuxStandardTransitionPeer(frame, index)
	if err != nil {
		return nil, err
	}
	defer pin.Close()
	retired, err := pin.Retired()
	if err != nil || retired {
		return nil, errors.Join(err, errors.New("recovered transition original caller retired"))
	}
	if err = peer.Current(ctx); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &linuxStandardServiceResponse{Schema: 1, Session: q.Session, Action: q.Action, Complete: true, Recovery: &linuxStandardServiceRecoveryProof{Schema: 1, Session: q.Session, PreviousService: *frame.record.Creator, RequestSHA256: hex.EncodeToString(sum[:])}}, nil
}

func linuxStandardRecoveredRequestReply(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest, frame *linuxStandardRestartFrame) (*linuxStandardServiceResponse, error) {
	if frame == nil || frame.record.Peer == nil || frame.record.Creator == nil || frame.record.Creator.Validate() != nil || peer == nil || *frame.record.Peer != peer.record || !bytes.Equal(frame.record.PeerArguments, peer.arguments) {
		return nil, errors.New("recovered request replaced original authenticated caller")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, err
	}
	dead, err := linuxStandardRestartCallerRetired(frame)
	if err != nil || dead {
		return nil, errors.Join(err, errors.New("recovered request caller retired"))
	}
	directory, err := peer.task.DuplicateDirectory(ctx)
	if err != nil {
		return nil, err
	}
	same := linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(frame), []*os.File{peer.pidfd, directory, peer.command})
	err = directory.Close()
	if err != nil || !same {
		return nil, errors.Join(err, errors.New("recovered request replaced original caller descriptions"))
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &linuxStandardServiceResponse{Schema: 1, Session: q.Session, Action: q.Action, Complete: true, Recovery: &linuxStandardServiceRecoveryProof{Schema: 1, Session: q.Session, PreviousService: *frame.record.Creator, RequestSHA256: hex.EncodeToString(sum[:])}}, nil
}

func (s *linuxStandardService) recoveredRestartTransition(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	if q.Bootstrap != nil {
		return s.recoveredRestartBootstrap(ctx, peer, q)
	}
	if q.Transfer != nil || q.Reverse != nil || q.ImageUpgrade != nil {
		count := 0
		for _, present := range []bool{q.Transfer != nil, q.Reverse != nil, q.ImageUpgrade != nil} {
			if present {
				count++
			}
		}
		if count != 1 || ctx == nil || ctx.Err() != nil || q.Schema != 1 || !validControllerOwnerToken(q.Session) || q.BudgetMS < 1 || q.BudgetMS > 120000 || q.DeadlineNS <= time.Now().UnixNano() || q.Bootstrap != nil || q.MTU != nil || q.Release || q.Directory != "" || q.ConfigSHA256 != "" || q.ProfileID != "" || q.ProfileSHA256 != "" || q.NetworkID != "" || q.RouterID != "" || q.Endpoint != "" || q.RuntimeMode != "" || q.Base != "" || q.ProfileRevision != "" || q.ResultRevision != "" {
			return nil, true, errors.New("recovered transition changed its fixed cleanup scope")
		}
	}
	if q.Action == "transfer-ack" || q.Action == "reverse-ack" || q.Action == "image-ack" {
		return s.ackRestartTransition(ctx, peer, q)
	}
	if q.Transfer != nil {
		result, exists := s.transferHistory[q.Transfer.ID]
		if !exists || result.history == nil || result.history.recovery == nil {
			return nil, false, nil
		}
		h := result.history
		original := *q.Transfer
		original.Snapshot = nil
		original.Prepared = nil
		if q.Action != "transfer-resolve" || q.Session != h.Session || q.Transfer.Snapshot != nil || q.Transfer.Prepared != nil || !reflect.DeepEqual(original, h.Request) {
			return nil, true, errors.New("recovered forward transfer permits original terminal resolution only")
		}
		response, err := linuxStandardRecoveredTransitionReply(ctx, peer, q, h.recovery)
		if err != nil {
			return nil, true, err
		}
		if result.Committed && h.recovery.record.Transition.Transfer.Phase != "settled" {
			if err = h.guard.native.RecoveryNodeResult(ctx, *h.recovery.record.Transition.Snapshot); err != nil {
				return nil, true, err
			}
		} else if !result.Committed && !result.NoBoot {
			if err = mobiletor.ReadDesktopLinuxClosedTransferCurrent(ctx, *h.recovery.record.Transition.Source); err != nil {
				return nil, true, err
			}
		}
		if h.recovery.record.Kind == "unentered" || h.recovery.record.Transition.Transfer.Phase != result.Phase {
			r := *h.recovery.record.Transition
			r.Peers, r.PIDFDInodes = nil, nil
			r.Transfer = &result
			if err = s.publishRestartTransition(ctx, &r, []*linuxStandardServicePeer{peer}, nil, h.recovery.record.Creator); err != nil {
				return nil, true, err
			}
			frame := *h.recovery
			frame.record.Kind, frame.record.Transition = "transition", &r
			h.recovery = &frame
		}
		response.Transfer = &result
		return response, true, nil
	}
	if q.Reverse != nil {
		t := s.reverseHistory[q.Reverse.Intent.ID]
		if t == nil || t.recovery == nil {
			return nil, false, nil
		}
		if q.Session != t.request.Intent.DestinationSession || !reflect.DeepEqual(*q.Reverse, t.request) || q.Action != "reverse-abort" && q.Action != "reverse-commit" {
			return nil, true, errors.New("recovered reverse transfer permits original cleanup decision only")
		}
		response, err := linuxStandardRecoveredTransitionReply(ctx, peer, q, t.recovery)
		if err != nil {
			return nil, true, err
		}
		committed := q.Action == "reverse-commit"
		guard := t.recoveryGuard
		if t.resolved && committed != t.committed {
			return nil, true, errors.New("recovered reverse decision cannot replace original settlement")
		}
		if t.resolved && (t.recovery.record.Transition.Reverse.Phase == "committed" || t.recovery.record.Transition.Reverse.Phase == "aborted") {
			if t.recovery.record.Kind == "unentered" {
				if err = s.publishRestartReverse(ctx, t); err != nil {
					return nil, true, err
				}
				t.recovery.record.Kind = "transition"
			}
			response.Reverse = t.response()
			return response, true, nil
		}
		if committed && (guard == nil || guard.native == nil || guard.removed || t.destination == nil) {
			return nil, true, errors.New("recovered reverse commit lost original successor")
		}
		if guard != nil && guard.native != nil && !guard.removed {
			lease, err := acquireLegacyExitMutationLease(ctx, s.root)
			if err != nil {
				return nil, true, err
			}
			err = guard.native.RecoveryResolveSuccessor(ctx, t.request.Source, committed, !committed, lease.lock)
			lease.Close()
			if err != nil {
				return nil, true, err
			}
			if !committed {
				guard.removed = true
			}
		}
		if !committed {
			if err := s.reverseSourceStillPresent(ctx, t.request.Source); err != nil {
				return nil, true, err
			}
		}
		t.resolved, t.committed = true, committed
		t.phase = "aborted"
		if committed {
			t.phase = "committed"
		}
		if err = s.publishRestartReverse(ctx, t); err != nil {
			return nil, true, err
		}
		if err = s.finishRestartProtection(ctx); err != nil {
			return nil, true, err
		}
		response.Reverse = t.response()
		return response, true, nil
	}
	if q.ImageUpgrade != nil && s.imageUpgrade != nil && s.imageUpgrade.recovery != nil {
		return s.recoveredRestartImage(ctx, peer, q)
	}
	if q.Action == "image-reservation" && q.ImageUpgrade != nil {
		return s.recoveredUnenteredImage(ctx, peer, q)
	}
	return nil, false, nil
}

func (s *linuxStandardService) ackRestartTransition(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceResponse, bool, error) {
	if peer == nil {
		return nil, true, errors.New("transition acknowledgement lost authenticated caller")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, true, err
	}
	response := &linuxStandardServiceResponse{Schema: 1, Session: q.Session, Action: q.Action, Complete: true}
	var frame *linuxStandardRestartFrame
	var accept func()
	switch q.Action {
	case "transfer-ack":
		if q.Transfer == nil {
			return nil, true, errors.New("forward acknowledgement omitted original transfer")
		}
		result, exists := s.transferHistory[q.Transfer.ID]
		h := result.history
		if !exists || h == nil || q.Session != h.Session || peer.record != h.Peer || !reflect.DeepEqual(*q.Transfer, h.Request) || !linuxStandardTransferResultTerminal(result) {
			return nil, true, errors.New("forward acknowledgement changed original terminal intent")
		}
		frame = h.recovery
		response.Transfer = &result
		accept = func() {
			h.acknowledged = true
			if h.retirement != nil {
				h.retirement.Close()
				h.retirement = nil
			}
		}
	case "reverse-ack":
		if q.Reverse == nil {
			return nil, true, errors.New("reverse acknowledgement omitted original transfer")
		}
		t := s.reverseHistory[q.Reverse.Intent.ID]
		if t == nil || t.peer == nil || peer.record != t.peer.record || q.Session != t.request.Intent.DestinationSession || !reflect.DeepEqual(*q.Reverse, t.request) || t.phase != "committed" && t.phase != "aborted" {
			return nil, true, errors.New("reverse acknowledgement changed original terminal intent")
		}
		frame = t.recovery
		response.Reverse = t.response()
		accept = func() { t.recoveryAcknowledged = true }
	case "image-ack":
		t := s.imageUpgrade
		if q.ImageUpgrade == nil || t == nil || t.coordinator == nil || peer.record != t.coordinator.record || q.Session != t.envelope.ID || q.ImageUpgrade.Envelope == nil || !reflect.DeepEqual(*q.ImageUpgrade.Envelope, t.envelope) || q.ImageUpgrade.Generation != nil || q.ImageUpgrade.DeadlineNS != 0 || q.ImageUpgrade.Source != nil || q.ImageUpgrade.Destination != nil || q.ImageUpgrade.CleanupDeadlineNS != t.cleanupDeadline || t.phase != "settled" && t.phase != "aborted" {
			return nil, true, errors.New("image acknowledgement changed original terminal envelope")
		}
		frame = t.recovery
		response.ImageUpgrade = t.view()
		accept = func() { t.recoveryAcknowledged = true }
	default:
		return nil, true, errors.New("unknown transition acknowledgement")
	}
	if frame != nil {
		proof, err := linuxStandardRecoveredTransitionReply(ctx, peer, q, frame)
		if err != nil {
			return nil, true, err
		}
		response.Recovery = proof.Recovery
	}
	if err := s.publishRestartRequest(ctx, peer, q); err != nil {
		return nil, true, err
	}
	accept()
	return response, true, nil
}

func (s *linuxStandardService) restartTransitionsRetained(ctx context.Context) (bool, error) {
	if s.transferPending() || s.reversePending() || s.imageUpgrade != nil && s.imageUpgrade.phase != "settled" && s.imageUpgrade.phase != "aborted" {
		return true, nil
	}
	for _, result := range s.transferHistory {
		h := result.history
		if h == nil || h.acknowledged {
			continue
		}
		var dead bool
		var err error
		if h.recovery != nil {
			p, e := linuxStandardTransitionPeer(h.recovery, 0)
			if e != nil {
				return true, e
			}
			dead, err = p.Retired()
			p.Close()
		} else if h.retirement != nil {
			dead, err = legacyExitPIDFDState(h.retirement)
		} else {
			return true, errors.New("forward retirement lost original participant")
		}
		if err != nil || !dead {
			return true, err
		}
		h.acknowledged = true
		if h.retirement != nil {
			h.retirement.Close()
			h.retirement = nil
		}
	}
	for _, t := range s.reverseHistory {
		if t == nil || t.recoveryAcknowledged {
			continue
		}
		dead, err := t.peer.Retired()
		if err != nil || !dead {
			return true, err
		}
		t.recoveryAcknowledged = true
	}
	if t := s.imageUpgrade; t != nil && !t.recoveryAcknowledged {
		if t.coordinator == nil {
			return true, nil
		}
		dead, err := t.coordinator.Retired()
		if err != nil || !dead {
			return true, err
		}
		t.recoveryAcknowledged = true
	}
	return false, ctx.Err()
}

func linuxStandardTransferResultTerminal(r linuxStandardServiceTransferResponse) bool {
	return r.Phase == "settled" || r.Phase == "aborted" || r.NoBoot && r.Boot && r.Phase == "no-boot" && !r.Committed
}

func (s *linuxStandardService) rememberNoBootTransfer(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) (*linuxStandardServiceTransferResponse, error) {
	if len(s.transferHistory) >= 128 {
		return nil, errors.New("original transfer history is full")
	}
	result := linuxStandardServiceTransferResponse{Boot: true, NoBoot: true, Phase: "no-boot"}
	h := &linuxStandardServiceTransferHistory{Peer: peer.record, Session: q.Session, Request: *q.Transfer}
	if s.restart != nil {
		fd, err := syscall.Dup(int(peer.pidfd.Fd()))
		if err != nil {
			return nil, err
		}
		syscall.CloseOnExec(fd)
		h.retirement = os.NewFile(uintptr(fd), "original-no-boot-caller")
		if err := s.publishRestartTransition(ctx, &linuxStandardRestartTransition{Kind: "forward", Session: q.Session, TransferRequest: q.Transfer, Transfer: &result}, []*linuxStandardServicePeer{peer}, nil, nil); err != nil {
			h.retirement.Close()
			return nil, err
		}
	}
	result.history = h
	if s.transferHistory == nil {
		s.transferHistory = map[string]linuxStandardServiceTransferResponse{}
	}
	s.transferHistory[q.Transfer.ID] = result
	return &result, nil
}

type linuxStandardServiceTransfer struct {
	restartSource   *mobiletor.DesktopLinuxClosedTransferSnapshot
	restartTerminal bool
	bootstrap       *linuxStandardServiceBootBootstrap
	peer            *linuxStandardServicePeer
	session         *linuxStandardServiceSession
	slot            *legacyExitProtectionSlot
	native          *mobiletor.DesktopLinuxStandardNodeTransfer
	request         linuxStandardServiceTransferRequest
	result          linuxStandardServiceTransferResponse
	requestSession  string
	bootPeerClosed  bool
	nativeFinished  bool
	pendingPhase    string
	snapshot        *mobiletor.DesktopLinuxNodeTransferSnapshot
	prepared        *linuxprotection.NodePreparedRecord
}

func (t *linuxStandardServiceTransfer) persist(ctx context.Context, lease *legacyExitMutationLease, phase string) error {
	if t.pendingPhase != "" && t.pendingPhase != phase {
		return errors.New("transfer retains another original durable phase")
	}
	t.pendingPhase = phase
	if s, _ := ctx.Value(linuxStandardRestartContextKey{}).(*linuxStandardService); s != nil {
		if err := s.publishRestartForward(ctx, t, phase); err != nil {
			return err
		}
	}
	var state legacyExitProtectionState
	if err := json.Unmarshal(t.slot.body, &state); err != nil {
		return err
	}
	next := t.result
	next.Phase = phase
	state.Transfer = &next
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if !bytes.Equal(t.slot.body, body) {
		before := t.slot.saved
		saved, writeErr := legacyExitWriteState(ctx, lease, before, body)
		if saved != nil {
			t.slot.saved = saved
			t.slot.body = append([]byte(nil), body...)
			if err := before.Close(); err != nil {
				return errors.Join(writeErr, err)
			}
		}
		if writeErr != nil {
			return writeErr
		}
	}
	if err := t.slot.saved.Current(lease); err != nil {
		return err
	}
	if err := lease.run.Sync(); err != nil {
		return err
	}
	t.result = next
	t.pendingPhase = ""
	return nil
}

func (s *linuxStandardService) transferRequest(ctx context.Context, peer *linuxStandardServicePeer, request linuxStandardServiceRequest) (out *linuxStandardServiceTransferResponse, failure error) {
	q := request.Transfer
	switch request.Action {
	case "transfer-reserve", "transfer-current", "transfer-held", "transfer-commit", "transfer-resolve":
	default:
		return nil, errors.New("standard transfer action is unavailable")
	}
	if ctx == nil || ctx.Err() != nil || q == nil || request.Bootstrap != nil || request.BudgetMS < 1 || request.BudgetMS > 120000 || request.DeadlineNS <= time.Now().UnixNano() || request.Schema != 1 || !validControllerOwnerToken(request.Session) || !validControllerOwnerToken(q.ID) || request.Reverse != nil || request.MTU != nil || request.Release || request.Directory != "" || request.ConfigSHA256 != "" || request.ProfileSHA256 != "" || request.ProfileID != "" || request.Endpoint != "" || request.RuntimeMode != "" || request.Base != "" || request.NetworkID != "" || request.RouterID != "" || request.ProfileRevision != "" || request.ResultRevision != "" {
		return nil, errors.New("standard transfer request changed its fixed original scope")
	}
	if q.DeadlineNS <= 0 || q.Destination.Validate() != nil || !validProfileID(q.ProfileID) || len(q.ProfileRevision) != 64 {
		return nil, errors.New("standard transfer omitted its destination selection")
	}
	if err := peer.Current(ctx); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.gate:
	}
	defer func() {
		if out != nil {
			copy := *out
			out = &copy
		}
		s.gate <- struct{}{}
	}()
	if err := s.publishRestartRequest(ctx, peer, request); err != nil {
		return nil, err
	}
	if s.imageUpgrade != nil && s.imageUpgrade.phase != "aborted" && s.imageUpgrade.phase != "settled" {
		return nil, errors.New("original image handoff freezes ordinary service requests")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ns, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || !os.SameFile(ns, s.namespace) {
		return nil, errors.Join(err, errors.New("standard transfer changed its original namespace"))
	}
	if s.reversePending() {
		return nil, errors.New("reverse transfer must resolve before forward transfer")
	}
	t := s.transfer
	if old, exists := s.transferHistory[q.ID]; exists {
		if q.Boot || old.Boot {
			original := *q
			original.Snapshot = nil
			original.Prepared = nil
			if !q.Boot || !old.Boot || old.history == nil || old.history.Peer != peer.record || old.history.Session != request.Session || !reflect.DeepEqual(old.history.Request, original) || q.Snapshot != nil || q.Prepared != nil {
				return nil, errors.New("retired boot transfer changed original peer or intent")
			}
			if request.Action != "transfer-resolve" && request.Action != "transfer-held" {
				return &old, errors.New("boot transfer ID was already retired")
			}
			return &old, nil
		}
		if old.Intent.SourceSession != request.Session || old.Intent.Destination != q.Destination || old.Intent.ProfileID != q.ProfileID || old.Intent.ProfileRevision != q.ProfileRevision || old.Intent.DeadlineNS != q.DeadlineNS || s.session == nil || s.session.peer.record != peer.record {
			return nil, errors.New("retired transfer request changed its original intent")
		}
		if request.Action != "transfer-resolve" && request.Action != "transfer-held" {
			return &old, errors.New("transfer ID was already retired")
		}
		if request.Action == "transfer-resolve" {
			return &old, nil
		}
	}
	if q.Boot && (s.boot == nil || s.boot.closed) && (t == nil || t.request.ID != q.ID) {
		if s.quiescing {
			return nil, errors.New("boot service is retiring")
		}
		if s.bootFailure != nil {
			return nil, errors.Join(s.bootFailure, errors.New("boot transfer cannot infer recovery from a failed boot"))
		}
		if t != nil && !t.terminal() {
			return nil, errors.New("original boot transfer remains unresolved")
		}
		if raw, exists := legacyStandardProtectionOwners.Load(s.app); exists {
			if slot, ok := raw.(*legacyExitProtectionSlot); !ok || slot == nil || !slot.closed {
				return nil, errors.New("service retains another original protection source")
			}
		}
		if s.session != nil && (!s.session.joined || s.session.cleanupPending) {
			return nil, errors.New("service still owns an original engine")
		}
		if q.Snapshot != nil || q.Prepared != nil || request.Action != "transfer-reserve" && request.Action != "transfer-resolve" {
			return nil, errors.New("missing boot creator cannot settle another phase")
		}
		return s.rememberNoBootTransfer(ctx, peer, request)
	}
	if t != nil && t.terminal() && t.result.Phase == "aborted" && q.ID != t.request.ID && request.Action == "transfer-reserve" && (q.Boot && t.request.Boot && t.sourceStillCaptured(s) || !q.Boot && !t.request.Boot && t.peer.record == peer.record && t.sourceRequestSession() == request.Session) {
		t = nil
	}
	if t == nil {
		if err := s.validateBootBootstrapTransfer(ctx, peer, q, request.Action == "transfer-resolve"); err != nil {
			return nil, err
		}
		if (request.Action != "transfer-reserve" && request.Action != "transfer-resolve") || q.Snapshot != nil || q.Prepared != nil || s.quiescing || !q.Boot && (s.session == nil || s.session.cleanupPending || s.session.request.Session != request.Session || s.session.peer.record != peer.record) || q.Boot && (s.boot == nil || s.boot.closed || s.bootFailure != nil || s.session != nil && (!s.session.joined || s.session.cleanupPending)) {
			return nil, errors.New("standard transfer has no live original source to reserve")
		}
		if len(s.transferHistory) >= 128 {
			return nil, errors.New("standard transfer history is full; retain original protection")
		}
		// Cleanup of an overtaken unsent request cannot depend on a still-selected
		// destination. It only seals this ID against later admission.
		if request.Action == "transfer-reserve" {
			if err := s.loadProfiles(); err != nil {
				return nil, err
			}
			s.app.mu.Lock()
			profile, exists := s.app.profileByIDLocked(q.ProfileID)
			s.app.mu.Unlock()
			if !exists || !linuxStandardDestinationProfileMatches(profile, q.ProfileRevision, q.Destination) {
				return nil, errors.New("standard transfer destination profile changed")
			}
		}
		var slot *legacyExitProtectionSlot
		if q.Boot {
			slot = s.boot
		} else {
			slot = s.session.owner.protection
		}
		native, ok := func() (*legacyExitNativeProtection, bool) {
			if slot == nil {
				return nil, false
			}
			v, ok := slot.kernel.(*legacyExitNativeProtection)
			return v, ok
		}()
		if !ok || native == nil || slot.removed || slot.closed {
			return nil, errors.New("standard transfer has no original native protection creator")
		}
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return nil, err
		}
		defer lease.Close()
		if err = slot.current(ctx, lease); err != nil {
			return nil, err
		}
		receipt, err := native.Receipt(ctx)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(receipt)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		sourceSession, sourceConfig := receipt.Session, receipt.ConfigSHA256
		if !q.Boot {
			sourceSession, sourceConfig = request.Session, s.session.request.ConfigSHA256
		}
		intent := linuxprotection.StandardNodeTransfer{ID: q.ID, DeadlineNS: q.DeadlineNS, SourceSession: sourceSession, SourceConfigSHA256: sourceConfig, SourceReceiptSHA256: hex.EncodeToString(sum[:]), Destination: q.Destination, ProfileID: q.ProfileID, ProfileRevision: q.ProfileRevision}
		if err = intent.Validate(); err != nil {
			return nil, err
		}
		original := *q
		original.Snapshot = nil
		original.Prepared = nil
		t = &linuxStandardServiceTransfer{peer: peer, slot: slot, request: original, requestSession: request.Session, result: linuxStandardServiceTransferResponse{Intent: intent, Boot: q.Boot}}
		if q.Boot {
			t.result.history = &linuxStandardServiceTransferHistory{Peer: peer.record, Session: request.Session, Request: original}
		} else {
			t.peer = s.session.peer
			t.session = s.session
		}
		if request.Action == "transfer-reserve" {
			deadline, bounded := ctx.Deadline()
			if !bounded || q.DeadlineNS > deadline.UnixNano() || time.Now().UnixNano() >= q.DeadlineNS {
				return nil, context.DeadlineExceeded
			}
		}
		t.native, err = native.ReserveNodeTransfer(ctx, q.ID, lease.lock)
		if err != nil {
			return nil, err
		}
		if s.transferHistory == nil {
			s.transferHistory = make(map[string]linuxStandardServiceTransferResponse)
		}
		s.transfer = t // Retain original creator before persistence can fail.
		if q.Bootstrap != nil && s.bootstrap != nil {
			t.bootstrap = s.bootstrap
			t.peer = s.bootstrap.peer
			if err := t.finishBootstrapAdoption(s); err != nil {
				return &t.result, err
			}
		}

		if request.Action == "transfer-resolve" {
			_, err = t.native.Finish(ctx)
			if err == nil {
				t.nativeFinished = true

				err = t.persist(ctx, lease, "aborted")
			}
			if err == nil {
				err = t.finishBootPeer()
			}
			if err == nil {
				s.transferHistory[q.ID] = t.result
			}
			return &t.result, err
		}
		if err = t.native.Exclusive(ctx); err != nil {
			return &t.result, err
		}
		err = t.persist(ctx, lease, "reserved")
		return &t.result, err
	}
	original := *q
	original.Snapshot = nil
	original.Prepared = nil
	if !t.sourceStillCaptured(s) || t.peer.record != peer.record || request.Session != t.sourceRequestSession() || !reflect.DeepEqual(original, t.request) {
		return nil, errors.New("standard transfer request replaced its exact original reservation")
	}
	if err := t.finishBootstrapAdoption(s); err != nil {
		return &t.result, err
	}
	if request.Action == "transfer-reserve" || request.Action == "transfer-current" || request.Action == "transfer-commit" {
		if time.Now().UnixNano() >= t.request.DeadlineNS {
			return &t.result, context.DeadlineExceeded
		}
	}
	if t.native == nil {
		return &t.result, errors.New("standard transfer admission retained incomplete native creation")
	}
	if request.Action != "transfer-commit" && (q.Snapshot != nil || q.Prepared != nil) {
		return nil, errors.New("standard transfer supplied unexpected destination evidence")
	}
	if t.terminal() && request.Action != "transfer-held" {
		if request.Action == "transfer-reserve" || request.Action == "transfer-current" || request.Action == "transfer-commit" {
			return &t.result, errors.New("standard transfer reservation is terminal")
		}
		return &t.result, nil
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return &t.result, err
	}
	defer lease.Close()
	if err = t.slot.scope(lease); err != nil {
		return &t.result, err
	}
	// A positively finished original release removes its registry entry and
	// closes its own descriptors. Retry only the retained cleanup milestone;
	// do not select a new owner or reread deliberately retired native handles.
	if t.slot.closed {
		if request.Action != "transfer-resolve" || !t.nativeFinished || !t.result.Committed || t.result.Phase != "settled" || t.pendingPhase != "" || !t.slot.removed || !t.slot.stateRemoved {
			return &t.result, errors.New("transfer has no completed original release milestone")
		}
	} else if err = t.slot.selected(); err != nil {
		return &t.result, err
	}
	if !t.slot.stateRemoved {
		if err = t.slot.saved.Current(lease); err != nil {
			return &t.result, err
		}
	}
	switch request.Action {
	case "transfer-reserve":
		if t.result.Phase != "" && t.result.Phase != "reserved" {
			return &t.result, errors.New("standard transfer cannot reserve entered work")
		}
		err = t.persist(ctx, lease, "reserved")
	case "transfer-current":
		if time.Now().UnixNano() >= t.request.DeadlineNS {
			return &t.result, context.DeadlineExceeded
		}
		if t.result.Phase != "reserved" || t.pendingPhase != "" {
			return &t.result, errors.New("standard transfer is no longer an unentered predecessor")
		}
		err = t.slot.current(ctx, lease)
		if err == nil {
			err = t.native.Exclusive(ctx)
		}
	case "transfer-held":
		err = t.native.Exclusive(ctx)
	case "transfer-commit":
		if err = s.loadProfiles(); err != nil {
			return &t.result, err
		}
		s.app.mu.Lock()
		target, found := s.app.profileByIDLocked(t.request.ProfileID)
		s.app.mu.Unlock()
		if !found || !linuxStandardDestinationProfileMatches(target, t.request.ProfileRevision, t.request.Destination) {
			return &t.result, errors.New("transfer destination changed before original admission")
		}
		if time.Now().UnixNano() >= t.request.DeadlineNS {
			return &t.result, context.DeadlineExceeded
		}
		call, cancel := context.WithDeadline(ctx, time.Unix(0, t.request.DeadlineNS))
		defer cancel()
		ctx = call
		if !t.sourceJoined(s) || !t.slot.detached || q.Snapshot == nil || q.Prepared == nil || q.Prepared.Validate() != nil || q.Prepared.Protection != q.Snapshot.Record || q.Prepared.Policy != q.Destination.Policy || q.Prepared.Guardian.Engine.BootID != peer.record.BootID || q.Prepared.Guardian.Engine.ProcParentID != peer.record.ProcProcessID || q.Prepared.Guardian.Engine.NetworkNamespace != peer.record.NetworkNamespace || q.Prepared.Guardian.Engine.PIDNamespace != peer.record.PIDNamespace || q.Snapshot.Record.Capture.SessionID != q.Destination.SessionID || q.Snapshot.Record.Capture.SourceSHA256 != q.Destination.SourceSHA256 || q.Snapshot.HomeLAN != q.Destination.HomeLAN {
			return &t.result, errors.New("standard transfer preceded source join or changed destination")
		}
		if t.snapshot != nil && (!reflect.DeepEqual(*t.snapshot, *q.Snapshot) || !reflect.DeepEqual(*t.prepared, *q.Prepared)) {
			return &t.result, errors.New("transfer cannot replace its first captured successor inventory")
		}
		if t.snapshot == nil {
			copy := *q.Snapshot
			copy.Inventory = append([]byte(nil), q.Snapshot.Inventory...)
			t.snapshot = &copy
			prepared := *q.Prepared
			t.prepared = &prepared
			raw, _ := json.Marshal(struct {
				Snapshot mobiletor.DesktopLinuxNodeTransferSnapshot
				Prepared linuxprotection.NodePreparedRecord
			}{copy, prepared})
			digest := sha256.Sum256(raw)
			t.result.DestinationSHA256 = hex.EncodeToString(digest[:])
		}
		if t.result.Phase == "reserved" || t.pendingPhase == "entered" {
			if err = t.persist(ctx, lease, "entered"); err != nil {
				return &t.result, err
			}
		}
		if t.result.Phase != "entered" && t.result.Phase != "committed" {
			return &t.result, errors.New("standard transfer omitted its durable removal intent")
		}
		if err = t.native.Commit(ctx, *q.Snapshot, lease.lock); err != nil {
			return &t.result, err
		}
		t.result.Committed = true
		err = t.persist(ctx, lease, "committed")
	case "transfer-resolve":
		// Once Finish has positively joined the original native result, later
		// retries only finish that exact durable cleanup. The creator may have
		// intentionally closed some/all descriptors in slot.release already.
		if !t.nativeFinished {
			committed, resultErr := t.native.Result(ctx)
			if resultErr != nil {
				return &t.result, resultErr
			}
			t.result.Committed = committed
			phase := "aborted"
			if committed {
				phase = "committed"
			}
			if t.pendingPhase != "" {
				if err = t.persist(ctx, lease, t.pendingPhase); err != nil {
					return &t.result, err
				}
			}
			if !t.slot.stateRemoved {
				if err = t.persist(ctx, lease, phase); err != nil {
					return &t.result, err
				}
			}
			if _, err = t.native.Finish(ctx); err != nil {
				return &t.result, err
			}
			t.nativeFinished = true
		} else if t.pendingPhase != "" {
			if err = t.persist(ctx, lease, t.pendingPhase); err != nil {
				return &t.result, err
			}
		}
		if t.result.Committed {
			t.slot.removed = true
			if err = t.slot.release(ctx, lease); err != nil {
				return &t.result, err
			}
			t.result.Phase = "settled"
		}
		// Validate the replying peer before intentionally retiring the original
		// boot conversation. An overtaken unsent resolve may own this same peer.
		if err = errors.Join(ctx.Err(), peer.Current(ctx)); err != nil {
			return &t.result, err
		}
		if err = s.publishRestartForward(ctx, t, t.result.Phase); err != nil {
			return &t.result, err
		}
		if err = t.finishBootPeer(); err != nil {
			return &t.result, err
		}
		if q.Boot && t.result.Committed && s.boot == t.slot {
			s.boot = nil
		}
		s.transferHistory[q.ID] = t.result
	default:
		return nil, errors.New("standard transfer action is unavailable")
	}
	if request.Action == "transfer-resolve" && t.request.Boot && t.bootPeerClosed {
		return &t.result, errors.Join(err, ctx.Err())
	}
	return &t.result, errors.Join(err, ctx.Err(), peer.Current(ctx))
}

func (s *linuxStandardService) transferPending() bool {
	return s.transfer != nil && !s.transfer.terminal()
}
func standardTransferAction(action string) bool { return strings.HasPrefix(action, "transfer-") }

func (t *linuxStandardServiceTransfer) terminal() bool {
	return t != nil && (!t.request.Boot || t.bootPeerClosed) && t.nativeFinished && t.pendingPhase == "" && (t.result.Phase == "settled" || t.result.Phase == "aborted")
}

func (t *linuxStandardServiceTransfer) sourceRequestSession() string {
	if t.requestSession != "" {
		return t.requestSession
	}
	return t.result.Intent.SourceSession
}
func (t *linuxStandardServiceTransfer) sourceStillCaptured(s *linuxStandardService) bool {
	if t.request.Boot {
		return t.session == nil && s.boot == t.slot && t.slot != nil
	}
	return t.session == s.session
}
func (t *linuxStandardServiceTransfer) sourceJoined(s *linuxStandardService) bool {
	if t.request.Boot {
		return t.sourceStillCaptured(s) && (s.session == nil || s.session.joined && !s.session.cleanupPending)
	}
	return t.session != nil && t.session == s.session && t.session.joined && !t.session.cleanupPending
}
func (t *linuxStandardServiceTransfer) finishBootPeer() error {
	if !t.request.Boot || t.bootPeerClosed {
		return nil
	}
	if t.peer == nil {
		return errors.New("boot transfer lost retained authenticated peer")
	}
	if err := t.peer.Close(); err != nil {
		return err
	}
	t.bootPeerClosed = true
	return nil
}

// A failed fixed descriptor close remains on the accepted original transfer;
// retrying settlement cannot rerun the lookup or create a second reservation.
func (t *linuxStandardServiceTransfer) finishBootstrapAdoption(s *linuxStandardService) error {
	original := t.bootstrap
	if original == nil {
		return nil
	}
	if s.bootstrap != original || t.peer != original.peer || t.request.Bootstrap == nil || t.request.Bootstrap.ID != original.request.ID {
		return errors.New("transfer lost original bootstrap adoption")
	}
	if original.resolver != nil {
		if err := original.resolver.close(); err != nil {
			return err
		}
	}
	s.recordBootBootstrapRetirement(original.request, original.session, original.peer)
	s.bootstrap = nil
	t.bootstrap = nil
	return nil
}

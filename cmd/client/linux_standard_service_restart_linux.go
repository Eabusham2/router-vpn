//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/linuxprocess"
	"router-vpn/internal/mobiletor"
	"router-vpn/internal/standardengine"
)

// systemd holds the two ends of one private socketpair across an automatic
// service restart. Write-ahead records pin original objects before their native
// effects. A settled checkpoint replaces them only after cleanup is proved.
// Kernel SCM_RIGHTS pins the original objects, including the listener inode.
type linuxStandardRestart struct {
	mu            sync.Mutex
	input, output *os.File
	workers       int
	armed         bool
	listener      *net.UnixListener
	socket        string
	listenerInfo  os.FileInfo
	records       int
	recovery      []linuxStandardRestartFrame
	identities    map[string][32]byte
	creator       *linuxprocess.Observation
	guards        []linuxStandardRestartGuard
	sessions      map[string]*linuxStandardRestartSession
	transferred   bool
	state         *legacyExitStateToken
	replayed      int
	nativeSettled bool
}

type linuxStandardRestartRecord struct {
	Kind           string
	Boot, Profile  string
	State          [32]byte
	Native         mobiletor.DesktopLinuxStandardRestart
	Engine         *linuxStandardEngineRestart
	Pending        *mobiletor.DesktopLinuxStandardRecovery
	Slot           *linuxStandardRestartSlot
	StateEdit      *linuxStandardRestartStateEdit
	Request        *linuxStandardServiceRequest
	Peer           *linuxprocess.Observation
	PeerPIDFDInode uint64
	PeerArguments  []byte
	Creator        *linuxprocess.Observation
	Transition     *linuxStandardRestartTransition
	Helper         *linuxStandardRestartHelper
	BootstrapGuard *mobiletor.DesktopSocketCapture
	Protection     *linuxStandardRestartProtection
}

type linuxStandardRestartHelper struct {
	Kind, BootstrapID, Session, CaptureSHA256 string
	PID                                       int
	PIDFDInode                                uint64
	Image                                     linuxprocess.Object
	ImageSize                                 int64
	Guard                                     mobiletor.DesktopSocketCapture
}

type linuxStandardRestartGuard struct {
	native  *mobiletor.DesktopLinuxStandardProtection
	removed bool
	slot    *linuxStandardRestartSlot
	capture mobiletor.DesktopSocketCapture
	frame   int
}

type linuxStandardRestartSlot struct {
	Policy, ProfileID, Endpoint string
	HomeLAN, Absent             bool
	StateSHA256                 [32]byte
	BootPolicy                  *linuxStandardBootPolicy
}

func (p *linuxStandardRestartSlot) validateNative(bootClosed bool, endpoints []netip.Addr, homeLAN bool) error {
	if p == nil || !validProfileID(p.ProfileID) || p.Policy != "always" && p.Policy != "on-connect" || p.HomeLAN != homeLAN || bootClosed != (p.BootPolicy != nil) {
		return errors.New("restart creator changed its captured protection selection")
	}
	if p.BootPolicy != nil {
		if err := p.BootPolicy.validate(p.ProfileID); err != nil || p.Policy != "always" || p.Endpoint != "" || len(endpoints) != 0 {
			return errors.Join(err, errors.New("restart creator changed its closed boot policy"))
		}
		return nil
	}
	endpoint, err := netip.ParseAddr(p.Endpoint)
	if err != nil || endpoint.String() != p.Endpoint || endpoint.Is4In6() || endpoint.Zone() != "" || endpoint.IsUnspecified() || endpoint.IsMulticast() || len(endpoints) != 1 || endpoints[0] != endpoint {
		return errors.New("restart creator changed its captured endpoint")
	}
	return nil
}

func linuxStandardRestartSavedSlot(state legacyExitProtectionState, digest [32]byte) (*linuxStandardRestartSlot, error) {
	p := &linuxStandardRestartSlot{Policy: state.Policy, ProfileID: state.PolicyProfileID, Endpoint: state.Endpoint, HomeLAN: state.HomeLAN, StateSHA256: digest, BootPolicy: state.BootPolicy.clone()}
	if p.BootPolicy != nil {
		if state.ProfileID != p.BootPolicy.RuntimeProfileID || len(state.EndpointIPs) != 0 {
			return nil, errors.New("restart saved state changed its closed boot selection")
		}
	} else if state.ProfileID != state.PolicyProfileID || len(state.EndpointIPs) != 1 || state.EndpointIPs[0] != state.Endpoint {
		return nil, errors.New("restart saved state changed its captured endpoint selection")
	}
	return p, nil
}

type linuxStandardRestartStateEdit struct {
	BeforeAbsent, Remove bool
	Before, After        [32]byte
	Leaf                 string
}

type linuxStandardRestartFrame struct {
	record linuxStandardRestartRecord
	files  []*os.File
}

const restartPacketLimit = 48 << 10
const restartRecordLimit = 64

var errLinuxStandardRestartStateReplaced = errors.New("restart named state has no original pinned comparison")

func linuxStandardRestartStore(ctx context.Context, notify string, generation *linuxStandardServiceGeneration) (*linuxStandardRestart, bool, error) {
	pid, count, names := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS"), os.Getenv("LISTEN_FDNAMES")
	inherited := pid != "" || count != "" || names != ""
	unit := "router-vpn-standard-owner.service"
	if generation != nil {
		unit = "router-vpn-standard-owner-" + generation.selection.Generation + ".service"
	}
	managed := false
	if os.Getppid() == 1 && validControllerOwnerToken(os.Getenv("INVOCATION_ID")) {
		groups, err := os.ReadFile("/proc/self/cgroup")
		if err != nil {
			return nil, false, err
		}
		for _, line := range strings.Split(string(groups), "\n") {
			fields := strings.SplitN(line, ":", 3)
			if len(fields) == 3 && (fields[1] == "" || fields[1] == "name=systemd") {
				name := filepath.Base(fields[2])
				managed = managed || name == unit || name == "router-vpn-standard-owner.service"
			}
		}
	}
	if !managed {
		if inherited {
			return nil, false, errors.New("standard restart descriptors did not come from its installed system service")
		}
		return nil, false, nil
	}
	if inherited {
		parts := strings.Split(names, ":")
		if pid != strconv.Itoa(os.Getpid()) || count != "2" || len(parts) != 2 || parts[0] == parts[1] {
			return nil, false, errors.New("standard restart inherited an incomplete service descriptor store")
		}
		r := new(linuxStandardRestart)
		for i, name := range parts {
			fd := i + 3
			syscall.CloseOnExec(fd)
			kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
			peer, peerErr := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if err != nil || peerErr != nil || peer.Uid != 0 || kind != syscall.SOCK_SEQPACKET {
				return nil, false, errors.New("standard restart lost its original privileged channel")
			}
			switch name {
			case "routervpn-restart-in":
				r.input = os.NewFile(uintptr(fd), name)
			case "routervpn-restart-out":
				r.output = os.NewFile(uintptr(fd), name)
			default:
				return nil, false, errors.New("standard restart received an unrelated descriptor")
			}
		}
		return r, true, nil
	}
	// The installed systemd service has a manager-supplied invocation ID.
	// Standalone native fixtures continue to own their in-process creator.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unixgram", notify)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	channel := conn.(*net.UnixConn)
	deadline, _ := ctx.Deadline()
	if err = channel.SetWriteDeadline(deadline); err != nil {
		return nil, false, err
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, false, err
	}
	r := &linuxStandardRestart{input: os.NewFile(uintptr(pair[0]), "routervpn-restart-in"), output: os.NewFile(uintptr(pair[1]), "routervpn-restart-out")}
	send := func(body string, file *os.File) error {
		rights := syscall.UnixRights(int(file.Fd()))
		n, oob, err := channel.WriteMsgUnix([]byte(body), rights, nil)
		if err == nil && (n != len(body) || oob != len(rights)) {
			err = io.ErrShortWrite
		}
		return err
	}
	for _, file := range []*os.File{r.input, r.output} {
		if err = send("FDSTORE=1\nFDPOLL=0\nFDNAME="+file.Name(), file); err != nil {
			r.close()
			return nil, false, err
		}
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		r.close()
		return nil, false, err
	}
	defer reader.Close()
	err = send("BARRIER=1", writer)
	writer.Close()
	if err == nil {
		err = reader.SetReadDeadline(deadline)
	}
	if err == nil {
		var one [1]byte
		_, err = reader.Read(one[:])
		if errors.Is(err, io.EOF) {
			err = nil
		} else if err == nil {
			err = errors.New("standard restart manager barrier returned data")
		}
	}
	if err != nil {
		r.close()
		return nil, false, err
	}
	return r, false, nil
}

func (r *linuxStandardRestart) close() {
	if r != nil {
		_ = r.state.Close()
		for _, guard := range r.guards {
			if guard.native != nil {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				_ = guard.native.Close(ctx)
				cancel()
			}
		}
		for _, frame := range r.recovery {
			for _, file := range frame.files {
				if file != nil {
					_ = file.Close()
				}
			}
		}
		r.input.Close()
		r.output.Close()
	}
}

func (r *linuxStandardRestart) begin() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Admission does not erase the sole crash-recovery capability. Mutations
	// append their exact original authority before performing the effect.
	r.armed = false
	r.workers++
	return nil
}
func (r *linuxStandardRestart) end() {
	if r != nil {
		r.mu.Lock()
		r.workers--
		r.mu.Unlock()
	}
}

// The service gate is held, so a parallel handler can only invalidate this
// checkpoint before it enters the owner's service or native operations.
func (s *linuxStandardService) checkpointRestart(ctx context.Context) error {
	r := s.restart
	if r == nil || s.session != nil && (!s.session.joined || s.session.cleanupPending) || s.quiescing || s.bootFailure != nil ||
		s.legacyBoot != nil || s.bootstrapPending() || s.transferPending() || s.reversePending() ||
		s.imageUpgrade != nil && s.imageUpgrade.phase != "settled" && s.imageUpgrade.phase != "aborted" ||
		s.protectionView != nil && s.protectionView.data.Pending {
		return nil
	}
	if err := s.settleRetiredRestartClients(ctx); err != nil {
		return err
	}
	if retained, err := s.restartTransitionsRetained(ctx); err != nil || retained {
		return err
	}
	if retained, err := s.restartRequestsRetained(ctx); err != nil || retained {
		return err
	}
	if s.session != nil && !s.session.retirementAcknowledged {
		return nil
	}
	for _, session := range r.sessions {
		if !session.acknowledged {
			return nil
		}
	}
	raw, _ := legacyStandardProtectionOwners.Load(s.app)
	p, ok := raw.(*legacyExitProtectionSlot)
	if !ok || p == nil {
		return s.checkpointEmptyRestart(ctx)
	}
	if !p.detached || !p.persisted || p.closed || p.removed || p.saved == nil || p.prior != nil && !p.prior.closed {
		return nil
	}
	creator, ok := p.kernel.(*legacyExitNativeProtection)
	if !ok {
		return errors.New("standard restart lost its native creator")
	}
	if err := r.ensureCreator(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.armed || r.workers != 0 || r.listener == nil {
		return nil
	}
	if err := legacyExitTUNAbsent(); err != nil {
		return err
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err = p.current(ctx, lease); err != nil {
		return err
	}
	if err = s.loadProfilesContext(ctx); err != nil {
		return err
	}
	s.app.mu.Lock()
	profile, exists := s.app.profileByIDLocked(p.profileID)
	policy, lan := profile.KillSwitchPolicy, profile.HomeLANAccess
	if p.bootPolicy != nil {
		policy, lan, err = p.bootPolicy.selection(s.app.profiles, p.profileID)
	}
	s.app.mu.Unlock()
	if err != nil || !exists || policy != p.policy || lan != p.homeLAN {
		return errors.New("standard restart protection changed its saved profile")
	}
	listener, err := r.listener.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	const oPath = 0x200000
	pathFD, err := syscall.Open(r.socket, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	path := os.NewFile(uintptr(pathFD), "original-service-listener-path")
	defer path.Close()
	original, err := path.Stat()
	if err != nil || original.Mode()&os.ModeSocket == 0 || !os.SameFile(original, r.listenerInfo) {
		return errors.New("standard restart listener path changed")
	}
	image, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer image.Close()
	record := linuxStandardRestartRecord{Kind: "idle", Boot: p.boot, Profile: profileStartupSettingsToken(profile), State: sha256.Sum256(p.body), Creator: r.creator}
	var caller []*os.File
	if original := r.sessions[p.receipt.Session]; original != nil && original.protection == p {
		f := original.requestFrame
		caller = linuxStandardRestartCallerFiles(f)
		if len(caller) != 3 {
			return errors.New("idle restart lost original held caller")
		}
		record.Request, record.Peer, record.PeerPIDFDInode, record.PeerArguments, record.Creator = f.record.Request, f.record.Peer, f.record.PeerPIDFDInode, append([]byte(nil), f.record.PeerArguments...), f.record.Creator
	} else if current := s.session; current != nil && current.request.Session == p.receipt.Session {
		dead, err := current.peer.Retired()
		if err != nil {
			return err
		}
		if !dead {
			if err = current.peer.Current(ctx); err != nil {
				return err
			}
			directory, err := current.peer.task.DuplicateDirectory(ctx)
			if err != nil {
				return err
			}
			defer directory.Close()
			var identity syscall.Stat_t
			if err = syscall.Fstat(int(current.peer.pidfd.Fd()), &identity); err != nil {
				return err
			}
			request, observation := current.request, current.peer.record
			record.Request, record.Peer, record.PeerPIDFDInode, record.PeerArguments = &request, &observation, identity.Ino, append([]byte(nil), current.peer.arguments...)
			caller = []*os.File{current.peer.pidfd, directory, current.peer.command}
		}
	}
	return creator.Checkpoint(ctx, lease.lock, func(native mobiletor.DesktopLinuxStandardRestart, ns, link *os.File) error {
		if err := (&linuxStandardRestartSlot{Policy: p.policy, ProfileID: p.profileID, Endpoint: p.endpoint, HomeLAN: p.homeLAN, BootPolicy: p.bootPolicy}).validateNative(native.Inventory.BootClosed, native.Inventory.Endpoints, native.Inventory.HomeLAN); err != nil {
			return err
		}
		record.Native = native
		files := append([]*os.File{listener, path, image, p.saved.file, ns, link}, caller...)
		return s.compactRestart(ctx, record, files, p)
	})
}

// Compaction retains a complete successor before consuming any old queued
// capability. The gate and restart mutex are held and all clients have joined.
func (s *linuxStandardService) compactRestart(ctx context.Context, record linuxStandardRestartRecord, files []*os.File, held *legacyExitProtectionSlot) error {
	r := s.restart
	if record.descriptorCount() != len(files) {
		return errors.New("restart checkpoint omitted its original capability")
	}
	body, err := json.Marshal(record)
	if err != nil || len(body) > restartPacketLimit {
		return errors.New("restart checkpoint exceeded its bounded inventory")
	}
	next := linuxStandardRestartFrame{record: record}
	keep := false
	defer func() {
		if !keep {
			for _, file := range next.files {
				_ = file.Close()
			}
		}
	}()
	rights := make([]int, len(files))
	for i, file := range files {
		if file == nil {
			return errors.New("restart checkpoint lost an original descriptor")
		}
		rights[i] = int(file.Fd())
		fd, err := syscall.Dup(rights[i])
		if err != nil {
			return err
		}
		syscall.CloseOnExec(fd)
		next.files = append(next.files, os.NewFile(uintptr(fd), "original-settled-restart-object"))
	}
	if err = syscall.Sendmsg(int(r.output.Fd()), body, syscall.UnixRights(rights...), nil, syscall.MSG_DONTWAIT); err != nil {
		return err
	}
	previous := r.records
	r.records++
	for i := 0; i < previous; i++ {
		var one [1]byte
		if _, _, err = syscall.Recvfrom(int(r.input.Fd()), one[:], syscall.MSG_DONTWAIT); err != nil {
			return err
		}
		r.records--
	}
	for _, frame := range r.recovery {
		for _, file := range frame.files {
			if file != nil {
				_ = file.Close()
			}
		}
	}
	r.recovery = []linuxStandardRestartFrame{next}
	keep = true
	for key, session := range r.sessions {
		if held != nil && record.Request != nil && key == record.Request.Session && session.protection == held {
			session.requestFrame = &r.recovery[0]
			session.engineFrame = nil
			session.acknowledged = true
		} else {
			delete(r.sessions, key)
		}
	}
	for _, result := range s.transferHistory {
		if result.history != nil {
			result.history.recovery = nil
			result.history.guard = nil
		}
	}
	for _, transition := range s.reverseHistory {
		if transition != nil {
			transition.recovery = nil
			transition.recoveryGuard = nil
		}
	}
	if s.imageUpgrade != nil {
		s.imageUpgrade.recovery = nil
		s.imageUpgrade.recoveryGuard = nil
	}
	if s.protectionView != nil && s.protectionView.recoveryAcknowledged {
		s.protectionView.recovery = nil
	}
	var retained []linuxStandardRestartGuard
	for _, guard := range r.guards {
		if guard.native == nil {
			continue
		}
		if held != nil {
			if native, ok := held.kernel.(*legacyExitNativeProtection); ok && native.DesktopLinuxStandardProtection == guard.native {
				retained = append(retained, guard)
				continue
			}
		}
		if err = guard.native.Close(ctx); err != nil {
			return err
		}
	}
	r.guards = retained
	r.replayed = 0
	r.identities = nil
	r.armed = true
	return ctx.Err()
}

func (s *linuxStandardService) checkpointEmptyRestart(ctx context.Context) error {
	r := s.restart
	if err := r.ensureCreator(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.armed || r.workers != 0 || r.listener == nil {
		return nil
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err = legacyExitStateAbsent(lease); err != nil {
		return err
	}
	// A settled handoff may leave its separately owned Node successor live.
	// This checkpoint grants no authority over that successor or a new Start.
	if err = mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx); err != nil {
		return err
	}
	if err = legacyExitStateAbsent(lease); err != nil {
		return err
	}
	listener, err := r.listener.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	const oPath = 0x200000
	fd, err := syscall.Open(r.socket, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	path := os.NewFile(uintptr(fd), "original-empty-restart-path")
	defer path.Close()
	info, err := path.Stat()
	if err != nil || !os.SameFile(info, r.listenerInfo) {
		return errors.New("empty restart checkpoint replaced original listener")
	}
	image, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer image.Close()
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	return s.compactRestart(ctx, linuxStandardRestartRecord{Kind: "empty", Boot: boot, Creator: r.creator}, []*os.File{listener, path, image}, nil)
}

func (r *linuxStandardRestart) ensureCreator(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.creator != nil {
		return nil
	}
	self, err := linuxprocess.CaptureSelf(ctx)
	if err != nil {
		return err
	}
	observation, err := self.Current(ctx)
	err = errors.Join(err, self.Close(ctx))
	if err != nil {
		return err
	}
	r.creator = &observation
	return nil
}

// The listener and executable are retained alongside every write-ahead record.
// sendRecord is called under the original service gate; it never re-enters a
// native owner whose creation or netlink lock may already be held.
func (r *linuxStandardRestart) sendRecord(ctx context.Context, record linuxStandardRestartRecord, extra []*os.File, identity string) error {
	if r == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("restart publication lost its original operation")
	}
	r.mu.Lock()
	if r.creator == nil {
		self, err := linuxprocess.CaptureSelf(ctx)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		observation, err := self.Current(ctx)
		err = errors.Join(err, self.Close(ctx))
		if err != nil {
			r.mu.Unlock()
			return err
		}
		r.creator = &observation
	}
	creator := *r.creator
	r.mu.Unlock()
	if record.Creator == nil {
		record.Creator = &creator
	}
	body, err := json.Marshal(record)
	if err != nil || len(body) == 0 || len(body) > restartPacketLimit {
		return errors.New("restart publication exceeds its bounded record")
	}
	identityRecord := record
	if record.Kind == "native" && record.Slot != nil {
		// Publication changes the state comparison, not this original creator.
		// Exact later state inodes are retained by their own pre-rename records.
		slot := *record.Slot
		slot.Absent = false
		slot.StateSHA256 = [32]byte{}
		identityRecord.Slot = &slot
	}
	canonical, _ := json.Marshal(identityRecord)
	digest := sha256.Sum256(canonical)
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, exists := r.identities[identity]; identity != "" && exists {
		if old != digest {
			return errors.New("restart original capability changed its captured meaning")
		}
		return nil
	}
	// Reserve one packet for an atomic complete checkpoint before draining.
	if r.records >= restartRecordLimit-1 || r.listener == nil {
		return errors.New("restart original capability inventory is full or unavailable")
	}
	listener, err := r.listener.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	const oPath = 0x200000
	fd, err := syscall.Open(r.socket, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	path := os.NewFile(uintptr(fd), "original-restart-listener-path")
	defer path.Close()
	info, err := path.Stat()
	if err != nil || info.Mode()&os.ModeSocket == 0 || !os.SameFile(info, r.listenerInfo) {
		return errors.New("restart original listener path changed")
	}
	image, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer image.Close()
	files := append([]*os.File{listener, path, image}, extra...)
	rights := make([]int, len(files))
	frame := linuxStandardRestartFrame{}
	if err = linuxStandardServiceDecode(body, &frame.record); err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			for _, file := range frame.files {
				_ = file.Close()
			}
		}
	}()
	for i, file := range files {
		if file == nil {
			return errors.New("restart publication omitted an original descriptor")
		}
		rights[i] = int(file.Fd())
		fd, err := syscall.Dup(rights[i])
		if err != nil {
			return err
		}
		syscall.CloseOnExec(fd)
		frame.files = append(frame.files, os.NewFile(uintptr(fd), "retained-original-restart-object"))
	}
	if err = syscall.Sendmsg(int(r.output.Fd()), body, syscall.UnixRights(rights...), nil, syscall.MSG_DONTWAIT); err != nil {
		return err
	}
	r.records++
	r.recovery = append(r.recovery, frame)
	keep = true
	r.armed = false
	if r.identities == nil {
		r.identities = make(map[string][32]byte)
	}
	if identity != "" {
		r.identities[identity] = digest
	}
	return nil
}

func (r linuxStandardRestartRecord) descriptorCount() int {
	if r.Creator == nil || r.Creator.Validate() != nil || r.Creator.BootID != r.Boot {
		return 0
	}
	if r.Kind != "request" && r.Kind != "idle" && (r.Request != nil || r.Peer != nil || r.PeerPIDFDInode != 0 || len(r.PeerArguments) != 0) {
		return 0
	}
	if r.Kind != "transition" && r.Transition != nil {
		return 0
	}
	if r.Kind != "helper" && r.Helper != nil || r.Kind != "request" && r.Kind != "idle" && (r.BootstrapGuard != nil || r.Protection != nil) {
		return 0
	}
	switch r.Kind {
	case "idle":
		if r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil {
			if r.Request == nil && r.Peer == nil && r.PeerPIDFDInode == 0 && len(r.PeerArguments) == 0 {
				return 6
			}
			if r.Request != nil && r.Peer != nil && r.Peer.Validate() == nil && r.PeerPIDFDInode != 0 && len(r.PeerArguments) > 0 && len(r.PeerArguments) <= 8192 {
				return 9
			}
		}
	case "engine", "engine-retired":
		if r.Engine != nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil {
			return 3 + linuxStandardEngineRestartFDCount
		}
	case "prestart":
		if r.Engine != nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil {
			return 7
		}
	case "native":
		if r.Engine == nil && r.Pending != nil && r.Slot != nil && r.StateEdit == nil {
			if r.Slot.Absent {
				return 6
			}
			return 7
		}
	case "state":
		if r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit != nil {
			n := 4 // the original run directory follows the common descriptors
			if !r.StateEdit.BeforeAbsent {
				n++
			}
			if !r.StateEdit.Remove {
				n++
			}
			return n
		}
	case "helper":
		if r.Helper != nil && r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil {
			return 6
		}
	case "anchor", "empty":
		if r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil {
			return 3
		}
	case "request":
		if r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil && r.Request != nil && r.Peer != nil && r.PeerPIDFDInode != 0 && len(r.PeerArguments) > 0 && len(r.PeerArguments) <= 8192 {
			return 6
		}
	case "transition":
		if r.Engine == nil && r.Pending == nil && r.Slot == nil && r.StateEdit == nil && r.Transition != nil {
			if count := r.Transition.descriptorCount(); count > 0 && count <= 24 {
				return 3 + count
			}
		}
	}
	return 0
}

// SO_PEEK_OFF walks original sequenced records without consuming any queued
// SCM_RIGHTS. If recovery itself crashes, systemd still holds the same objects.
func (r *linuxStandardRestart) receive(socket string, image os.FileInfo) (linuxStandardRestartRecord, []*os.File, *net.UnixListener, error) {
	var chosen linuxStandardRestartRecord
	var selected []*os.File
	var listener *net.UnixListener
	const soPeekOff = 42
	if err := syscall.SetsockoptInt(int(r.input.Fd()), syscall.SOL_SOCKET, soPeekOff, 0); err != nil {
		return chosen, nil, nil, err
	}
	defer syscall.SetsockoptInt(int(r.input.Fd()), syscall.SOL_SOCKET, soPeekOff, -1)
	for count := 0; count <= restartRecordLimit; count++ {
		body, rights := make([]byte, restartPacketLimit), make([]byte, syscall.CmsgSpace(32*4))
		n, used, flags, _, err := syscall.Recvmsg(int(r.input.Fd()), body, rights, syscall.MSG_PEEK|syscall.MSG_DONTWAIT|syscall.MSG_CMSG_CLOEXEC)
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			return chosen, nil, nil, err
		}
		messages, err := syscall.ParseSocketControlMessage(rights[:used])
		frame := linuxStandardRestartFrame{}
		for i := range messages {
			fds, parseErr := syscall.ParseUnixRights(&messages[i])
			if parseErr != nil {
				err = errors.Join(err, parseErr)
				continue
			}
			for _, fd := range fds {
				frame.files = append(frame.files, os.NewFile(uintptr(fd), "original-restart-object"))
			}
		}
		r.recovery = append(r.recovery, frame)
		if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(messages) != 1 ||
			linuxStandardServiceDecode(body[:n], &frame.record) != nil || frame.record.descriptorCount() != len(frame.files) || len(frame.files) < 3 || count == restartRecordLimit {
			return chosen, nil, nil, errors.New("restart received an invalid original capability record")
		}
		r.recovery[len(r.recovery)-1].record = frame.record
		exe, err := frame.files[2].Stat()
		if err != nil || !os.SameFile(image, exe) {
			return chosen, nil, nil, errors.New("restart original image changed")
		}
		path, pathErr := os.Lstat(socket)
		pinned, pinErr := frame.files[1].Stat()
		if pathErr != nil || pinErr != nil || !os.SameFile(path, pinned) || path.Mode()&os.ModeSocket == 0 || path.Mode().Perm() != 0600 || !ownedDesktopInfo(path) {
			continue
		}
		native, err := net.FileListener(frame.files[0])
		if err != nil {
			return chosen, nil, nil, err
		}
		actual, ok := native.(*net.UnixListener)
		if !ok || native.Addr().Network() != "unixpacket" || native.Addr().String() != socket {
			native.Close()
			return chosen, nil, nil, errors.New("restart original listener differs")
		}
		actual.SetUnlinkOnClose(false)
		if listener != nil {
			listener.Close()
		}
		listener = actual
		chosen, selected = frame.record, frame.files
	}
	if listener == nil || len(r.recovery) == 0 {
		return chosen, nil, nil, errors.New("previous service retained no original restart listener")
	}
	r.records = len(r.recovery)
	r.armed = false
	return chosen, selected, listener, nil
}

type linuxStandardRestartContextKey struct{}

func (s *linuxStandardService) restartContext(ctx context.Context) context.Context {
	if s.restart == nil {
		return ctx
	}
	return context.WithValue(ctx, linuxStandardRestartContextKey{}, s)
}

func linuxStandardProtectionRestartContext(ctx context.Context, p *legacyExitProtectionSlot) context.Context {
	s, _ := ctx.Value(linuxStandardRestartContextKey{}).(*linuxStandardService)
	if s == nil || s.restart == nil {
		return ctx
	}
	return mobiletor.WithDesktopLinuxStandardRecovery(ctx, func(meta mobiletor.DesktopLinuxStandardRecovery, native []*os.File) error {
		return s.publishRestartProtection(ctx, p, meta, native)
	})
}

func (s *linuxStandardService) publishRestartProtection(ctx context.Context, p *legacyExitProtectionSlot, native mobiletor.DesktopLinuxStandardRecovery, files []*os.File) error {
	if p == nil || p.root != s.root || len(files) != 3 || p.closed || p.removed {
		return errors.New("restart native creation lost its original service slot")
	}
	expected := p.saved
	if expected == nil {
		expected = p.expected
	}
	if expected == nil {
		return errors.New("restart native creation omitted its original state comparison")
	}
	slot := &linuxStandardRestartSlot{Policy: p.policy, ProfileID: p.profileID, Endpoint: p.endpoint, HomeLAN: p.homeLAN, Absent: expected.absent, StateSHA256: sha256.Sum256(expected.body), BootPolicy: p.bootPolicy.clone()}
	if err := slot.validateNative(native.BootClosed, native.Endpoints, native.HomeLAN); err != nil {
		return err
	}
	extra := append([]*os.File(nil), files...)
	if !expected.absent {
		extra = append(extra, expected.file)
	}
	meta, _ := json.Marshal(native)
	digest := sha256.Sum256(meta)
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "native", Boot: p.boot, Pending: &native, Slot: slot}, extra, "native:"+fmt.Sprintf("%x", digest))
}

func (s *linuxStandardService) retainRestartProtection(ctx context.Context) error {
	if s.restart == nil {
		return nil
	}
	raw, present := legacyStandardProtectionOwners.Load(s.app)
	if !present {
		return nil
	}
	p, ok := raw.(*legacyExitProtectionSlot)
	if !ok || p == nil || p.closed || p.removed {
		return errors.New("restart lost its original protection slot")
	}
	native, ok := p.kernel.(*legacyExitNativeProtection)
	if !ok || native == nil {
		return errors.New("restart protection has no native creator")
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	return native.RecoveryCheckpoint(ctx, lease.lock, func(meta mobiletor.DesktopLinuxStandardRecovery, files []*os.File) error {
		return s.publishRestartProtection(ctx, p, meta, files)
	})
}

func (s *linuxStandardService) publishRestartEngine(ctx context.Context, n *linuxStandardEngine) error {
	if s.restart == nil {
		return nil
	}
	record, files, err := n.restartCapsule(ctx)
	if err != nil {
		return err
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "engine", Boot: boot, Engine: &record}, files, "engine:"+record.CaptureSHA256)
}

// routingRetired calls this while holding the original owner lock, after its
// complete native absence proof and before any successor can be admitted.
func (s *linuxStandardService) publishRestartEngineRetired(ctx context.Context, n *linuxStandardEngine) error {
	if s.restart == nil {
		return nil
	}
	record, files, err := n.restartCapsuleLocked(ctx, true)
	if err != nil {
		return err
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "engine-retired", Boot: boot, Engine: &record}, files, "engine-retired:"+record.CaptureSHA256)
}

func (s *linuxStandardService) publishRestartPrestart(ctx context.Context, n *linuxStandardEngine) error {
	if s.restart == nil {
		return nil
	}
	record, files, err := n.prestartCapsule(ctx)
	if err != nil {
		return err
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "prestart", Boot: boot, Engine: &record}, files, "prestart:"+record.CaptureSHA256)
}

func (s *linuxStandardService) publishRestartRequest(ctx context.Context, peer *linuxStandardServicePeer, q linuxStandardServiceRequest) error {
	if s.restart == nil {
		return nil
	}
	// Telemetry and read-only polls do not grow the retained transaction log.
	switch q.Action {
	case "start", "stop", "recovery-finish", "boot-bootstrap", "boot-bootstrap-cleanup", "boot-bootstrap-ack", "protection-release", "protection-complete", "protection-finish", "protection-ack", "transfer-reserve", "transfer-commit", "transfer-resolve", "transfer-ack", "reverse-prepare", "reverse-commit", "reverse-abort", "reverse-ack", "image-prepare", "image-cleanup", "image-successor-started", "image-freeze", "image-code-promoted", "image-commit", "image-activation-published", "image-settle", "image-abort", "image-code-restored", "image-ack":
	default:
		return nil
	}
	if peer == nil {
		return errors.New("restart request omitted original authenticated peer")
	}
	if err := peer.Current(ctx); err != nil {
		return err
	}
	directory, err := peer.task.DuplicateDirectory(ctx)
	if err != nil {
		return err
	}
	defer directory.Close()
	var identity syscall.Stat_t
	if err = syscall.Fstat(int(peer.pidfd.Fd()), &identity); err != nil {
		return err
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	observation := peer.record
	request := q
	canonical, _ := json.Marshal(request)
	key := fmt.Sprintf("request:%x", sha256.Sum256(canonical))
	record := linuxStandardRestartRecord{Kind: "request", Boot: boot, Request: &request, Peer: &observation, PeerPIDFDInode: identity.Ino, PeerArguments: append([]byte(nil), peer.arguments...)}
	if q.Bootstrap != nil && s.boot != nil && !s.boot.closed && !s.boot.removed {
		record.BootstrapGuard = &mobiletor.DesktopSocketCapture{SessionID: s.boot.receipt.Session, SourceSHA256: s.boot.receipt.ConfigSHA256, NetworkID: s.boot.receipt.Session}
	}
	if strings.HasPrefix(q.Action, "protection-") && s.protectionView != nil {
		view := s.protectionView
		capture := view.recoveryCapture
		if capture.SessionID == "" && view.slot != nil {
			capture = mobiletor.DesktopSocketCapture{SessionID: view.slot.receipt.Session, SourceSHA256: view.slot.receipt.ConfigSHA256, NetworkID: view.slot.receipt.Session}
		}
		record.Protection = &linuxStandardRestartProtection{Data: view.data, Capture: capture}
		if view.recovery != nil && !view.recoveryAdopted && view.recovery.record.Peer != nil && *view.recovery.record.Peer == peer.record {
			record.Creator = view.recovery.record.Creator
		}
	}
	return s.restart.sendRecord(ctx, record, []*os.File{peer.pidfd, directory, peer.command}, key)
}

// These children own read-only observers. Retain their original clone pidfd
// before the authenticated channel can admit a resolver or validator query.
func (s *linuxStandardService) publishRestartHelper(ctx context.Context, h *linuxResolvedHelper) error {
	if s.restart == nil {
		return nil
	}
	t := s.bootstrap
	if h == nil || h.command == nil || h.command.Process == nil || h.pidfd == nil || h.capture == nil || h.image == nil || t == nil || t.slot == nil || t.peer == nil || len(h.command.Args) != 4 {
		return errors.New("bootstrap helper lost original creation or operation")
	}
	kind := ""
	switch h.command.Args[1] {
	case "routervpn-resolved-policy":
		kind = "resolved"
	case "routervpn-dnssec-validate":
		kind = "dnssec"
	default:
		return errors.New("restart helper is not the original read-only command")
	}
	info, err := h.pidfd.Stat()
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("bootstrap helper lost original pidfd identity")
	}
	image, err := h.image.Stat()
	if err != nil {
		return err
	}
	object, err := desktopLinuxNodeObjectOf(image)
	if err != nil {
		return err
	}
	record := linuxStandardRestartHelper{Kind: kind, BootstrapID: t.request.ID, Session: t.session, CaptureSHA256: h.captureSHA, PID: h.command.Process.Pid, PIDFDInode: st.Ino, Image: linuxprocess.Object(object), ImageSize: image.Size(), Guard: mobiletor.DesktopSocketCapture{SessionID: t.slot.receipt.Session, SourceSHA256: t.slot.receipt.ConfigSHA256, NetworkID: t.slot.receipt.Session}}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "helper", Boot: boot, Helper: &record}, []*os.File{h.pidfd, h.capture, h.image}, fmt.Sprintf("helper:%s:%d", h.captureSHA, st.Ino))
}

func (s *linuxStandardService) restartRetireHelpers(ctx context.Context, frames []linuxStandardRestartFrame) error {
	seen := map[string]int{}
	for i := range frames {
		f := &frames[i]
		h := f.record.Helper
		if f.record.Kind != "helper" {
			continue
		}
		if h == nil || len(f.files) != 6 || !validControllerOwnerToken(h.BootstrapID) || !validControllerOwnerToken(h.Session) {
			return errors.New("restart helper changed original operation")
		}
		key := fmt.Sprintf("%s:%d", h.CaptureSHA256, h.PIDFDInode)
		if old, ok := seen[key]; ok {
			if *frames[old].record.Helper != *h || !linuxStandardRestartSameFiles(frames[old].files[3:], f.files[3:]) {
				return errors.New("restart helper substituted an original child")
			}
			continue
		}
		seen[key] = i
		raw, err := standardengine.ReadSealed(f.files[4], standardengine.MaxDNSSECCapture)
		if err != nil {
			return err
		}
		var session string
		var deadline int64
		switch h.Kind {
		case "resolved":
			capture, e := standardengine.DecodeResolvedCapture(raw, h.CaptureSHA256)
			if e != nil {
				return e
			}
			session, deadline = capture.Session, capture.DeadlineNS
		case "dnssec":
			capture, e := standardengine.DecodeDNSSECCapture(raw, h.CaptureSHA256)
			if e != nil {
				return e
			}
			session, deadline = capture.Session, capture.DeadlineNS
		default:
			return errors.New("restart helper cannot acquire mutating command authority")
		}
		bound := false
		for j := 0; j < i; j++ {
			prior := frames[j].record
			q := prior.Request
			if prior.Kind == "request" && q != nil && q.Action == "boot-bootstrap" && q.Bootstrap != nil && q.Bootstrap.ID == h.BootstrapID && q.Session == h.Session && session == h.Session && deadline <= q.Bootstrap.DeadlineNS && prior.BootstrapGuard != nil && *prior.BootstrapGuard == h.Guard && prior.Creator != nil && f.record.Creator != nil && *prior.Creator == *f.record.Creator {
				bound = true
				break
			}
		}
		if !bound {
			return errors.New("restart helper has no original accepted bootstrap request")
		}
		image, err := f.files[5].Stat()
		if err != nil {
			return err
		}
		object, err := desktopLinuxNodeObjectOf(image)
		if err != nil || linuxprocess.Object(object) != h.Image || image.Size() != h.ImageSize {
			return errors.New("restart helper replaced original sealed command")
		}
		proof, err := linuxprocess.CaptureSealedImage(f.files[5])
		if err != nil {
			return err
		}
		if err = proof.Current(); err != nil {
			return err
		}
		process := linuxStandardEngineRestart{PID: h.PID, PIDFDInode: h.PIDFDInode}
		dead, err := process.processRetired(f.files[3])
		if err != nil {
			return err
		}
		if !dead {
			if err = dnssecKillOriginal(f.files[3]); err != nil {
				return err
			}
		}
		for !dead {
			timer := time.NewTimer(5 * time.Millisecond)
			select {
			case <-ctx.Done():
				stopTimerWithoutBlocking(timer)
				return ctx.Err()
			case <-timer.C:
			}
			dead, err = process.processRetired(f.files[3])
			if err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (s *linuxStandardService) restartBootstrapRetired(ctx context.Context, original *linuxStandardRestartFrame) error {
	r := s.restart
	if r == nil || !r.nativeSettled || original == nil || original.record.Request == nil || original.record.Request.Bootstrap == nil {
		return errors.New("bootstrap cleanup lacks original completed recovery")
	}
	matched := false
	for i := 0; i < r.replayed && i < len(r.recovery); i++ {
		f := &r.recovery[i]
		if f.record.Kind == "request" && reflect.DeepEqual(f.record.Request, original.record.Request) && reflect.DeepEqual(f.record.Creator, original.record.Creator) && linuxStandardRestartSameFiles(linuxStandardRestartCallerFiles(f), linuxStandardRestartCallerFiles(original)) {
			matched = true
			break
		}
	}
	if !matched {
		return errors.New("bootstrap cleanup has no original recovered request")
	}
	q := original.record.Request
	for i := 0; i < r.replayed && i < len(r.recovery); i++ {
		f := &r.recovery[i]
		h := f.record.Helper
		if h == nil || h.BootstrapID != q.Bootstrap.ID || h.Session != q.Session {
			continue
		}
		dead, err := (linuxStandardEngineRestart{PID: h.PID, PIDFDInode: h.PIDFDInode}).processRetired(f.files[3])
		if err != nil || !dead {
			return errors.Join(err, errors.New("bootstrap original helper has not retired"))
		}
	}
	if original.record.BootstrapGuard == nil {
		return ctx.Err()
	}
	for i := range r.guards {
		guard := &r.guards[i]
		if guard.capture != *original.record.BootstrapGuard {
			continue
		}
		if guard.native == nil {
			return errors.New("bootstrap cleanup lost original acknowledged guard")
		}
		if guard.removed {
			return ctx.Err()
		}
		lease, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return err
		}
		defer lease.Close()
		return guard.native.Current(ctx, lease.lock)
	}
	return errors.New("bootstrap cleanup lost original native grant journal")
}

func linuxStandardRestartStateChange(ctx context.Context, l *legacyExitMutationLease, expected *legacyExitStateToken, next *os.File, body []byte, remove bool) error {
	s, _ := ctx.Value(linuxStandardRestartContextKey{}).(*linuxStandardService)
	if s == nil || s.restart == nil {
		return nil
	}
	if expected == nil || l == nil || l.rootPath != s.root || remove && expected.absent {
		return errors.New("restart state change lost its original comparison")
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	edit := &linuxStandardRestartStateEdit{BeforeAbsent: expected.absent, Remove: remove, Before: sha256.Sum256(expected.body), After: sha256.Sum256(body)}
	files := []*os.File{l.run}
	if !expected.absent {
		files = append(files, expected.file)
	}
	identity := "state-remove:" + fmt.Sprintf("%x", edit.Before)
	if !remove {
		if next == nil {
			return errors.New("restart state commit omitted its original temporary inode")
		}
		edit.Leaf = next.Name()
		files = append(files, next)
		identity = "state-write:" + edit.Leaf
	}
	return s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "state", Boot: boot, StateEdit: edit}, files, identity)
}

func linuxStandardRestartSameFiles(a, b []*os.File) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil || b[i] == nil {
			return false
		}
		left, err := a[i].Stat()
		right, other := b[i].Stat()
		if err != nil || other != nil || !os.SameFile(left, right) {
			return false
		}
	}
	return true
}

func linuxStandardRestartReadState(file *os.File, digest [32]byte) ([]byte, os.FileInfo, error) {
	if file == nil {
		return nil, nil, errors.New("restart state omitted its pinned original inode")
	}
	info, err := file.Stat()
	if err != nil {
		return nil, nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink > 1 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > legacyExitStateLimit {
		return nil, nil, errors.New("restart state changed its private original file")
	}
	body := make([]byte, int(info.Size()))
	n, err := file.ReadAt(body, 0)
	if err != nil && !errors.Is(err, io.EOF) || n != len(body) || sha256.Sum256(body) != digest {
		return nil, nil, errors.New("restart state changed its original captured bytes")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() {
		return nil, nil, errors.New("restart state changed during captured readback")
	}
	return body, info, nil
}

// Only a retained before/proposed inode can explain a named state after an
// interrupted rename. A matching JSON body at a replacement inode is refused.
func (s *linuxStandardService) restartState(ctx context.Context, lease *legacyExitMutationLease) (*legacyExitStateToken, error) {
	current, err := legacyExitCaptureState(lease)
	if err != nil {
		return nil, err
	}
	accepted, absence := false, false
	failed := true
	defer func() {
		if failed {
			_ = current.Close()
		}
	}()
	check := func(file *os.File, digest [32]byte) error {
		_, info, err := linuxStandardRestartReadState(file, digest)
		if err != nil {
			return err
		}
		if !current.absent && os.SameFile(current.info, info) && sha256.Sum256(current.body) == digest {
			accepted = true
		}
		return nil
	}
	base := 0
	for i := range s.restart.recovery {
		if kind := s.restart.recovery[i].record.Kind; kind == "idle" || kind == "empty" {
			base = i
		}
	}
	for i := base; i < len(s.restart.recovery); i++ {
		frame := &s.restart.recovery[i]
		r := frame.record
		switch r.Kind {
		case "empty":
			absence = true
		case "idle":
			if frame.files[3] != nil {
				if err = check(frame.files[3], r.State); err != nil {
					return nil, err
				}
			}
		case "native":
			if r.Slot.Absent {
				if r.Slot.StateSHA256 != sha256.Sum256(nil) {
					return nil, errors.New("restart creation changed captured state absence")
				}
				absence = true
			} else if err = check(frame.files[6], r.Slot.StateSHA256); err != nil {
				return nil, err
			}
		case "state":
			edit := r.StateEdit
			run, err := frame.files[3].Stat()
			if err != nil || !os.SameFile(run, lease.runInfo) {
				return nil, errors.New("restart state mutation belongs to another original directory")
			}
			index := 4
			if edit.BeforeAbsent {
				if edit.Before != sha256.Sum256(nil) || edit.Remove {
					return nil, errors.New("restart state removal changed original absence")
				}
				absence = true
			} else {
				if err = check(frame.files[index], edit.Before); err != nil {
					return nil, err
				}
				index++
			}
			if edit.Remove {
				if edit.Leaf != "" || edit.After != sha256.Sum256(nil) {
					return nil, errors.New("restart state unlink changed its original intent")
				}
				absence = true
			} else {
				if !strings.HasPrefix(edit.Leaf, ".standard-state-") || !validControllerOwnerToken(strings.TrimPrefix(edit.Leaf, ".standard-state-")) {
					return nil, errors.New("restart state rename changed its original temporary name")
				}
				if err = check(frame.files[index], edit.After); err != nil {
					return nil, err
				}
			}
		}
	}
	if current.absent && !absence || !current.absent && !accepted {
		return nil, errLinuxStandardRestartStateReplaced
	}
	if err = current.Current(lease); err != nil {
		return nil, err
	}
	failed = false
	return current, nil
}

func (s *linuxStandardService) cleanRestartStateTemps(lease *legacyExitMutationLease) error {
	changed := false
	for _, frame := range s.restart.recovery {
		edit := frame.record.StateEdit
		if frame.record.Kind != "state" || edit == nil || edit.Remove {
			continue
		}
		if !strings.HasPrefix(edit.Leaf, ".standard-state-") || !validControllerOwnerToken(strings.TrimPrefix(edit.Leaf, ".standard-state-")) {
			return errors.New("restart rename cleanup changed its original leaf")
		}
		run, err := frame.files[3].Stat()
		if err != nil || !os.SameFile(run, lease.runInfo) {
			return errors.New("restart rename cleanup changed original directory")
		}
		index := 4
		if !edit.BeforeAbsent {
			index++
		}
		if len(frame.files) <= index || frame.files[index] == nil {
			return errors.New("restart rename cleanup lost its original temporary inode")
		}
		fd, err := syscall.Openat(int(lease.run.Fd()), edit.Leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		file := os.NewFile(uintptr(fd), edit.Leaf)
		actual, err := file.Stat()
		original, other := frame.files[index].Stat()
		file.Close()
		if err != nil || other != nil || !os.SameFile(actual, original) {
			return errors.New("restart rename cleanup cannot unlink a replacement temporary inode")
		}
		if err = lease.Current(); err != nil {
			return err
		}
		if err = syscall.Unlinkat(int(lease.run.Fd()), edit.Leaf); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return lease.run.Sync()
	}
	return lease.Current()
}

func (s *linuxStandardService) restartScope(ctx context.Context, frames []linuxStandardRestartFrame) error {
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	current, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || s.namespace == nil || !os.SameFile(current, s.namespace) {
		return errors.New("restart service left its original namespace")
	}
	ns, err := desktopLinuxNodeObjectOf(current)
	if err != nil {
		return err
	}
	for i := range frames {
		f := &frames[i]
		r := f.record
		if r.Boot != boot || r.descriptorCount() != len(f.files) || r.Creator == nil || r.Creator.NetworkNamespace != linuxprocess.Object(ns) {
			return errors.New("restart capability crossed its original boot or namespace")
		}
		image, err := f.files[2].Stat()
		if err != nil {
			return err
		}
		object, err := desktopLinuxNodeObjectOf(image)
		if err != nil || r.Creator.Image != linuxprocess.Object(object) {
			return errors.New("restart capability changed its original executable source")
		}
		if r.Kind == "native" {
			meta, slot := r.Pending, r.Slot
			if err := slot.validateNative(meta.BootClosed, meta.Endpoints, meta.HomeLAN); err != nil || meta.NamespaceDevice != ns.Device || meta.NamespaceInode != ns.Inode {
				return errors.New("restart creator changed its captured protection selection")
			}
		}
	}
	return ctx.Err()
}

func (s *linuxStandardService) restartRetireEngines(ctx context.Context, frames []linuxStandardRestartFrame) error {
	engines, prestarts, retired := map[string]int{}, map[string]int{}, map[string]int{}
	for i := range frames {
		f := &frames[i]
		if f.record.Kind != "engine" && f.record.Kind != "prestart" && f.record.Kind != "engine-retired" {
			continue
		}
		record := f.record.Engine
		index := 3
		if f.record.Kind != "prestart" {
			index++
		}
		raw, err := standardengine.ReadSealed(f.files[index], 2048)
		if err != nil {
			return err
		}
		capture, err := standardengine.DecodeCapture(raw, record.CaptureSHA256)
		if err != nil {
			return err
		}
		bound := false
		for k := 0; k < i; k++ {
			request := frames[k].record.Request
			if request == nil || request.Action != "start" && request.Action != "reverse-prepare" {
				continue
			}
			if request.Schema == 1 && request.Session == capture.Session && request.ConfigSHA256 == capture.ConfigSHA256 && request.RuntimeMode == capture.Mode && request.DeadlineNS >= capture.DeadlineNS && frames[k].record.Creator != nil && *frames[k].record.Creator == *f.record.Creator {
				bound = true
				break
			}
		}
		// A later service may record completed cleanup of the original capsule;
		// its preceding engine still binds to the actual accepted launch.
		if !bound && f.record.Kind != "engine-retired" {
			return errors.New("restart engine has no original accepted start request")
		}
		selected := engines
		if f.record.Kind == "prestart" {
			selected = prestarts
		}
		if f.record.Kind == "engine-retired" {
			selected = retired
		}
		if old, ok := selected[record.CaptureSHA256]; ok {
			if !reflect.DeepEqual(frames[old].record.Engine, record) || !linuxStandardRestartSameFiles(frames[old].files[3:], f.files[3:]) {
				return errors.New("restart engine capsule replaced an original launch")
			}
		} else {
			selected[record.CaptureSHA256] = i
		}
	}
	for capture, index := range retired {
		original, ok := engines[capture]
		if !ok || original >= index || !reflect.DeepEqual(frames[original].record.Engine, frames[index].record.Engine) || !linuxStandardRestartSameFiles(frames[original].files[3:], frames[index].files[3:]) {
			return errors.New("restart retirement fact lost its original engine")
		}
	}
	for capture, index := range engines {
		f := &frames[index]
		if before, ok := prestarts[capture]; ok {
			p := &frames[before]
			a, b := *p.record.Engine, *f.record.Engine
			b.PID, b.PIDFDInode = 0, 0
			if before >= index || a != b || !linuxStandardRestartSameFiles(p.files[3:], f.files[4:]) {
				return errors.New("restart engine changed its original prestart capture")
			}
		}
		if _, ok := retired[capture]; ok {
			if err := readLinuxStandardRetiredEngine(ctx, *f.record.Engine, f.files[3:]); err != nil {
				return err
			}
			continue
		}
		if err := retireLinuxStandardRestartEngine(ctx, *f.record.Engine, f.files[3:]); err != nil {
			return err
		}
		boot, err := readDesktopLinuxNodeBootID()
		if err != nil {
			return err
		}
		if err = s.restart.sendRecord(ctx, linuxStandardRestartRecord{Kind: "engine-retired", Boot: boot, Engine: f.record.Engine}, f.files[3:], "engine-retired:"+capture); err != nil {
			return err
		}
	}
	for capture, index := range prestarts {
		if _, ok := engines[capture]; !ok {
			f := &frames[index]
			if err := retireLinuxStandardPrestartEngine(ctx, *f.record.Engine, f.files[3:]); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (s *linuxStandardService) resumeRestart(ctx context.Context, record linuxStandardRestartRecord, files []*os.File) error {
	if s.restart == nil || len(s.restart.recovery) == 0 || ctx == nil || ctx.Err() != nil {
		return errors.New("standard restart has no retained original capability queue")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("standard restart requires a bounded original recovery attempt")
	}
	s.restart.replayed = len(s.restart.recovery)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.restartScope(ctx, s.restart.recovery); err != nil {
		return err
	}
	frames := s.restart.recovery
	base := -1
	for i := range frames {
		if frames[i].record.Kind == "idle" || frames[i].record.Kind == "empty" {
			base = i
		}
	}
	if base >= 0 {
		frames = frames[base:]
	}
	onlyIdle := base >= 0 && frames[0].record.Kind == "idle"
	for i := 1; i < len(frames); i++ {
		if frames[i].record.Kind != "anchor" {
			onlyIdle = false
		}
	}
	if onlyIdle {
		err := s.resumeIdleRestart(ctx, frames[0].record, frames[0].files)
		s.restart.nativeSettled = err == nil
		return err
	}
	if err := s.restartRetireHelpers(ctx, frames); err != nil {
		return err
	}
	if err := s.restartRetireEngines(ctx, frames); err != nil {
		return err
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	unique := map[mobiletor.DesktopSocketCapture]int{}
	for i := range frames {
		f := &frames[i]
		if f.record.Kind != "native" {
			continue
		}
		if old, exists := unique[f.record.Pending.Capture]; exists {
			prior := &frames[old]
			a, b := *prior.record.Slot, *f.record.Slot
			a.Absent, b.Absent = false, false
			a.StateSHA256, b.StateSHA256 = [32]byte{}, [32]byte{}
			if !reflect.DeepEqual(prior.record.Pending, f.record.Pending) || !reflect.DeepEqual(a, b) || !linuxStandardRestartSameFiles(prior.files[3:6], f.files[3:6]) {
				return errors.New("restart native capsule changed an original creator")
			}
		} else {
			unique[f.record.Pending.Capture] = i
		}
	}
	guards := make([]linuxStandardRestartGuard, 0, len(unique)+1)
	s.restart.guards = guards
	if base >= 0 && frames[0].record.Kind == "idle" {
		f := &frames[0]
		capture := f.record.Native.Inventory.Capture
		if index, found := unique[capture]; found {
			meta := frames[index].record.Pending
			if meta.Port != f.record.Native.Port || meta.SocketInode != f.record.Native.SocketInode || meta.BootClosed != f.record.Native.Inventory.BootClosed || meta.HomeLAN != f.record.Native.Inventory.HomeLAN || !reflect.DeepEqual(meta.Endpoints, f.record.Native.Inventory.Endpoints) || !linuxStandardRestartSameFiles(f.files[4:6], frames[index].files[3:5]) {
				return errors.New("restart idle guard was replaced before mutation")
			}
		} else {
			body, _, err := linuxStandardRestartReadState(f.files[3], f.record.State)
			if err != nil {
				return err
			}
			var state legacyExitProtectionState
			if decodeRelayControlJSON(body, &state) != nil || state.Owner.BootID != f.record.Boot || state.Owner.Receipt.Session != capture.SessionID || state.Owner.Receipt.ConfigSHA256 != capture.SourceSHA256 {
				return errors.New("restart idle state changed original creator")
			}
			slot, err := linuxStandardRestartSavedSlot(state, f.record.State)
			if err != nil {
				return err
			}
			if err = slot.validateNative(f.record.Native.Inventory.BootClosed, f.record.Native.Inventory.Endpoints, f.record.Native.Inventory.HomeLAN); err != nil {
				return err
			}
			native, err := mobiletor.ResumeDesktopLinuxStandardProtection(ctx, f.record.Native, f.files[4], f.files[5], lease.lock)
			if err != nil {
				return err
			}
			f.files[4], f.files[5] = nil, nil
			guards = append(guards, linuxStandardRestartGuard{native: native, slot: slot, capture: capture, frame: base})
			s.restart.guards = guards
		}
	}
	for i := range frames {
		f := &frames[i]
		if f.record.Kind != "native" || unique[f.record.Pending.Capture] != i {
			continue
		}
		native, removed, err := mobiletor.RecoverDesktopLinuxStandardProtection(ctx, *f.record.Pending, f.files[3:6], lease.lock)
		if err != nil {
			return err
		}
		if native != nil {
			f.files[3], f.files[4], f.files[5] = nil, nil, nil
		}
		position := i
		if base >= 0 {
			position += base
		}
		guards = append(guards, linuxStandardRestartGuard{native: native, removed: removed, slot: f.record.Slot, capture: f.record.Pending.Capture, frame: position})
		s.restart.guards = guards
	}
	s.restart.guards = guards
	lease.Close()
	s.restart.nativeSettled = true
	transferred, err := s.recoverRestartTransitions(ctx, frames, s.restart.guards)
	if err != nil {
		return err
	}
	s.restart.transferred = transferred
	hasTransition := false
	for i := range frames {
		hasTransition = hasTransition || frames[i].record.Transition != nil
	}
	if len(guards) == 0 && !hasTransition {
		// An initial anchor has performed no native mutation. Policy selection
		// may create a fresh guard after full absence; a same-boot marked owner
		// still requires its original retained mutation capsule.
		l, err := acquireLegacyExitMutationLease(ctx, s.root)
		if err != nil {
			return err
		}
		saved, err := legacyExitCaptureState(l)
		if err != nil {
			l.Close()
			return err
		}
		if saved.absent {
			if base >= 0 && frames[0].record.Kind == "empty" {
				err = mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx)
				if err == nil {
					err = saved.Current(l)
				}
			} else {
				err = s.protectionAbsent(ctx, l)
			}
			saved.Close()
			l.Close()
			if err == nil && base < 0 {
				return s.reassert(ctx)
			}
			return err
		}
		var state legacyExitProtectionState
		boot, bootErr := readDesktopLinuxNodeBootID()
		marked, markerErr := linuxStandardServiceStandardMarker(saved.body)
		if marked {
			err = decodeRelayControlJSON(saved.body, &state)
		}
		saved.Close()
		l.Close()
		if base >= 0 || err != nil || bootErr != nil || markerErr != nil || marked && (state.Owner.Schema != 1 || state.Owner.BootID == boot || !linuxprocess.ValidBootID(state.Owner.BootID)) {
			return errors.New("restart anchor cannot adopt same-boot unpinned protection")
		}
		if err = mobiletor.ReadDesktopLinuxProtectionAbsence(ctx); err != nil {
			return err
		}
		return s.reassert(ctx)
	}
	return s.finishRestartProtection(ctx)
}

// Recovery publishes only an original acknowledged creator. Pending cross-owner
// candidates remain fenced until their original participant settles cleanup.
func (s *linuxStandardService) finishRestartProtection(ctx context.Context) error {
	r := s.restart
	if r == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("restart protection has no bounded original recovery")
	}
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("restart protection cleanup requires its bounded caller")
	}
	if t := s.reverse; t != nil && t.recovery != nil && !t.resolved {
		return nil
	}
	if t := s.imageUpgrade; t != nil && t.recovery != nil && t.candidate && !t.removed && t.phase != "aborted" {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	var chosen *linuxStandardRestartGuard
	for i := range r.guards {
		guard := &r.guards[i]
		if guard.native != nil && !guard.removed && (chosen == nil || guard.frame > chosen.frame) {
			chosen = guard
		}
	}
	if raw, exists := legacyStandardProtectionOwners.Load(s.app); exists {
		p, ok := raw.(*legacyExitProtectionSlot)
		if !ok || p == nil || chosen == nil {
			return errors.New("restart protection found a replacement selected owner")
		}
		native, ok := p.kernel.(*legacyExitNativeProtection)
		if !ok || native.DesktopLinuxStandardProtection != chosen.native {
			return errors.New("restart protection cannot replace another native creator")
		}
		if err = p.current(ctx, lease); err != nil {
			return err
		}
		return s.cleanRestartStateTemps(lease)
	}
	externalRemoved := chosen == nil && r.transferred
	if t := s.imageUpgrade; t != nil && t.recovery != nil && !t.candidate && t.removed {
		externalRemoved = true
	}
	if chosen == nil && len(r.guards) == 0 {
		if t := s.reverse; t != nil && t.recovery != nil && t.resolved && !t.committed {
			return s.reverseSourceStillPresent(ctx, t.request.Source)
		}
		for _, result := range s.transferHistory {
			if !result.Boot || !result.NoBoot || result.Committed || result.Phase != "no-boot" || result.history == nil || result.history.recovery == nil {
				continue
			}
			// This original terminal reply granted no local protection owner.
			// A subsequently created Node remains independently owned.
			if err = legacyExitStateAbsent(lease); err != nil {
				return err
			}
			if err = mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx); err != nil {
				return err
			}
			return legacyExitStateAbsent(lease)
		}
	}
	expected := r.state
	if expected == nil {
		expected, err = s.restartState(ctx, lease)
		if err != nil {
			// A proved removed source owns no successor state. Its independently
			// owned replacement inode is neither adopted nor unlinked here.
			if externalRemoved && errors.Is(err, errLinuxStandardRestartStateReplaced) {
				return nil
			}
			return err
		}
	} else if err = expected.Current(lease); err != nil {
		if externalRemoved {
			actual, readErr := legacyExitCaptureState(lease)
			if readErr != nil {
				return errors.Join(err, readErr)
			}
			replaced := expected.absent && !actual.absent || !expected.absent && (actual.absent || !os.SameFile(expected.info, actual.info))
			actual.Close()
			if replaced {
				_ = expected.Close()
				r.state = nil
				return nil
			}
		}
		return err
	}
	r.state = nil
	keep := false
	defer func() {
		if !keep {
			_ = expected.Close()
		}
	}()
	if chosen == nil {
		if !expected.absent {
			var state legacyExitProtectionState
			if decodeRelayControlJSON(expected.body, &state) != nil {
				return errors.New("restart state is not its captured protection record")
			}
			owned := false
			for i := range r.guards {
				guard := &r.guards[i]
				if guard.native == nil || !guard.removed || state.Owner.Receipt.Session != guard.capture.SessionID {
					continue
				}
				receipt, e := guard.native.Receipt(ctx)
				if e != nil {
					return e
				}
				if state.Owner.Schema != 1 || !reflect.DeepEqual(receipt, state.Owner.Receipt) {
					return errors.New("restart removed state differs from its original creator")
				}
				owned = true
				break
			}
			if !owned {
				if t := s.imageUpgrade; t != nil && t.recovery != nil && t.candidate && !t.removed && t.phase == "aborted" && state.Owner.Receipt.Session == t.source.Capture.SessionID && state.Owner.Receipt.ConfigSHA256 == t.source.Capture.SourceSHA256 {
					return mobiletor.ReadDesktopLinuxClosedTransferCurrent(ctx, t.source)
				}
				if externalRemoved {
					return expected.Current(lease)
				}
				return errors.New("restart cannot remove another original creator's saved state")
			}
			removed, e := legacyExitRemoveState(s.restartContext(ctx), lease, expected)
			if removed {
				r.state = &legacyExitStateToken{absent: true}
			}
			if e != nil {
				return e
			}
		}
		if err = s.cleanRestartStateTemps(lease); err != nil {
			return err
		}
		if t := s.reverse; t != nil && t.recovery != nil && !t.committed {
			return s.reverseSourceStillPresent(ctx, t.request.Source)
		}
		if externalRemoved {
			if image := s.imageUpgrade; image != nil && image.recovery != nil && !image.candidate && image.removed {
				if image.phase == "settled" {
					return nil
				}
				if image.destination == nil {
					return errors.New("removed image source lost captured successor")
				}
				return mobiletor.ReadDesktopLinuxClosedTransferCurrent(ctx, *image.destination)
			}
			return mobiletor.ReadDesktopLinuxStandardAndLegacyProtectionAbsence(ctx)
		}
		return s.protectionAbsent(ctx, lease)
	}
	slot := chosen.slot
	if slot == nil || !validProfileID(slot.ProfileID) || slot.Policy != "always" && slot.Policy != "on-connect" {
		return errors.New("restart creator omitted its captured policy")
	}
	receipt, err := chosen.native.Receipt(ctx)
	if err != nil {
		return err
	}
	if receipt.Session != chosen.capture.SessionID || receipt.ConfigSHA256 != chosen.capture.SourceSHA256 {
		return errors.New("restart creator replaced its captured native receipt")
	}
	if err = chosen.native.Current(ctx, lease.lock); err != nil {
		return err
	}
	for i := range r.guards {
		prior := &r.guards[i]
		if prior == chosen || prior.native == nil || prior.removed {
			continue
		}
		if prior.frame >= chosen.frame {
			return errors.New("restart succession changed original creator order")
		}
		if err = prior.native.Supersede(ctx, chosen.native, lease.lock); err != nil {
			return err
		}
		prior.removed = true
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil {
		return err
	}
	state := legacyExitProtectionState{Policy: slot.Policy, ProfileID: slot.ProfileID, PolicyProfileID: slot.ProfileID, Endpoint: slot.Endpoint, EndpointIPs: []string{slot.Endpoint}, HomeLAN: slot.HomeLAN, Platform: "linux", Enforced: true, Owner: legacyExitProtectionMarker{Schema: 1, BootID: boot, Receipt: receipt}}
	if slot.BootPolicy != nil {
		if err = slot.BootPolicy.validate(slot.ProfileID); err != nil || slot.Endpoint != "" || slot.Policy != "always" {
			return errors.Join(err, errors.New("restart lost its original closed boot selection"))
		}
		state.ProfileID, state.EndpointIPs, state.BootPolicy = slot.BootPolicy.RuntimeProfileID, []string{}, slot.BootPolicy.clone()
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	saved := expected
	if expected.absent || !bytes.Equal(expected.body, body) {
		saved, err = legacyExitWriteState(s.restartContext(ctx), lease, expected, body)
		if saved != nil {
			r.state = saved
		}
		if err != nil {
			return err
		}
	}
	p := &legacyExitProtectionSlot{app: s.app, root: s.root, namespace: s.namespace, policy: slot.Policy, profileID: slot.ProfileID, endpoint: slot.Endpoint, boot: boot, homeLAN: slot.HomeLAN, bootPolicy: slot.BootPolicy.clone(), kernel: &legacyExitNativeProtection{chosen.native}, receipt: receipt, body: body, saved: saved, persisted: true, detached: true}
	if _, loaded := legacyStandardProtectionOwners.LoadOrStore(s.app, p); loaded {
		return errors.New("restart publication cannot replace another selected owner")
	}
	r.state = nil
	s.boot = p
	keep = saved == expected
	if err = p.current(ctx, lease); err != nil {
		return err
	}
	return s.cleanRestartStateTemps(lease)
}

func (s *linuxStandardService) resumeIdleRestart(ctx context.Context, record linuxStandardRestartRecord, files []*os.File) error {
	if err := legacyExitTUNAbsent(); err != nil {
		return err
	}
	boot, err := readDesktopLinuxNodeBootID()
	if err != nil || record.Boot != boot {
		return errors.New("standard restart crossed boot identity")
	}
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return err
	}
	defer lease.Close()
	saved, err := legacyExitCaptureState(lease)
	if err != nil {
		return err
	}
	retained := false
	defer func() {
		if !retained {
			saved.Close()
		}
	}()
	pinned, err := files[3].Stat()
	var state legacyExitProtectionState
	if err != nil || saved.absent || !os.SameFile(saved.info, pinned) || sha256.Sum256(saved.body) != record.State || decodeRelayControlJSON(saved.body, &state) != nil || state.Owner.BootID != boot || !state.Enforced || state.Transfer != nil || state.Platform != "linux" {
		return errors.New("standard restart changed its original saved protection")
	}
	slot, err := linuxStandardRestartSavedSlot(state, record.State)
	if err != nil {
		return err
	}
	if err = slot.validateNative(record.Native.Inventory.BootClosed, record.Native.Inventory.Endpoints, record.Native.Inventory.HomeLAN); err != nil {
		return err
	}
	if err = s.loadProfilesContext(ctx); err != nil {
		return err
	}
	s.app.mu.Lock()
	profile, exists := s.app.profileByIDLocked(slot.ProfileID)
	policy, lan := profile.KillSwitchPolicy, profile.HomeLANAccess
	if slot.BootPolicy != nil {
		policy, lan, err = slot.BootPolicy.selection(s.app.profiles, slot.ProfileID)
	}
	s.app.mu.Unlock()
	if err != nil || !exists || profileStartupSettingsToken(profile) != record.Profile || policy != state.Policy || lan != state.HomeLAN {
		return errors.New("standard restart changed the captured profile revision")
	}
	if err := saved.file.Close(); err != nil {
		return err
	}
	saved.file, files[3] = files[3], nil
	native, err := mobiletor.ResumeDesktopLinuxStandardProtection(ctx, record.Native, files[4], files[5], lease.lock)
	if err != nil {
		return err
	}
	receipt, err := native.Receipt(ctx)
	if err != nil || !reflect.DeepEqual(receipt, state.Owner.Receipt) || saved.Current(lease) != nil {
		return errors.New("standard restart original creation differs from its persisted receipt")
	}
	p := &legacyExitProtectionSlot{app: s.app, root: s.root, namespace: s.namespace, policy: state.Policy, profileID: profile.ID, endpoint: state.Endpoint, boot: boot, homeLAN: state.HomeLAN, bootPolicy: slot.BootPolicy.clone(), kernel: &legacyExitNativeProtection{native}, receipt: receipt, body: append([]byte(nil), saved.body...), saved: saved, persisted: true, detached: true}
	if err = legacyExitTUNAbsent(); err != nil {
		return err
	}
	if err = s.restart.begin(); err != nil {
		return err
	}
	defer s.restart.end()
	if _, loaded := legacyStandardProtectionOwners.LoadOrStore(s.app, p); loaded {
		return errors.New("standard restart found a replacement owner")
	}
	files[4], files[5] = nil, nil
	s.boot = p
	retained = true
	return nil
}

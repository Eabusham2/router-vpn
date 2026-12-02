//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/mobiletor"
)

// systemd holds the two ends of one private socketpair across an automatic
// service restart. Only a fully retired engine can leave a checkpoint in the
// receive queue. Every service request consumes it before touching any owner.
// Kernel SCM_RIGHTS pins the original objects, including the listener inode.
type linuxStandardRestart struct {
	mu            sync.Mutex
	input, output *os.File
	workers       int
	armed         bool
	listener      *net.UnixListener
	socket        string
	listenerInfo  os.FileInfo
}

type linuxStandardRestartRecord struct {
	Boot, Profile string
	State         [32]byte
	Native        mobiletor.DesktopLinuxStandardRestart
}

const restartPacketLimit = 48 << 10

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
	if r.armed {
		// No ancillary buffer: Linux closes every descriptor from the old
		// checkpoint as the message is discarded.
		var one [1]byte
		if _, _, err := syscall.Recvfrom(int(r.input.Fd()), one[:], syscall.MSG_DONTWAIT); err != nil {
			return err
		}
		r.armed = false
	}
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
	raw, _ := legacyStandardProtectionOwners.Load(s.app)
	p, ok := raw.(*legacyExitProtectionSlot)
	if !ok || p == nil || !p.detached || !p.persisted || p.closed || p.removed || p.saved == nil || p.prior != nil && !p.prior.closed {
		return nil
	}
	creator, ok := p.kernel.(*legacyExitNativeProtection)
	if !ok {
		return errors.New("standard restart lost its native creator")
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
	s.app.mu.Unlock()
	if !exists || profile.KillSwitchPolicy != p.policy {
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
	return creator.Checkpoint(ctx, lease.lock, func(native mobiletor.DesktopLinuxStandardRestart, ns, link *os.File) error {
		body, err := json.Marshal(linuxStandardRestartRecord{p.boot, profileStartupSettingsToken(profile), sha256.Sum256(p.body), native})
		if err != nil || len(body) > restartPacketLimit {
			return errors.New("standard restart checkpoint exceeded its bounded inventory")
		}
		rights := syscall.UnixRights(int(listener.Fd()), int(path.Fd()), int(image.Fd()), int(p.saved.file.Fd()), int(ns.Fd()), int(link.Fd()))
		if err = syscall.Sendmsg(int(r.output.Fd()), body, rights, nil, syscall.MSG_DONTWAIT); err == nil {
			r.armed = true
		}
		return err
	})
}

// Only an inherited private socket can yield the creator's original fds. The
// original listener is accepted only with its pathname and executable pinned.
func (r *linuxStandardRestart) receive(socket string, image os.FileInfo) (linuxStandardRestartRecord, []*os.File, *net.UnixListener, error) {
	var record linuxStandardRestartRecord
	body, rights := make([]byte, restartPacketLimit), make([]byte, syscall.CmsgSpace(6*4))
	n, used, flags, _, err := syscall.Recvmsg(int(r.input.Fd()), body, rights, syscall.MSG_PEEK|syscall.MSG_DONTWAIT|syscall.MSG_CMSG_CLOEXEC)
	if err != nil {
		return record, nil, nil, errors.Join(err, errors.New("previous service had no settled native restart checkpoint"))
	}
	messages, err := syscall.ParseSocketControlMessage(rights[:used])
	var files []*os.File
	good := false
	defer func() {
		if !good {
			for _, f := range files {
				f.Close()
			}
		}
	}()
	for i := range messages {
		fds, e := syscall.ParseUnixRights(&messages[i])
		if e != nil {
			return record, nil, nil, e
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "original-standard-restart-object"))
		}
	}
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || len(messages) != 1 || len(files) != 6 || linuxStandardServiceDecode(body[:n], &record) != nil {
		return record, nil, nil, errors.New("invalid standard service restart checkpoint")
	}
	path, a := os.Lstat(socket)
	pinned, b := files[1].Stat()
	exe, c := files[2].Stat()
	if a != nil || b != nil || c != nil || !os.SameFile(path, pinned) || path.Mode()&os.ModeSocket == 0 || path.Mode().Perm() != 0600 || !ownedDesktopInfo(path) || !os.SameFile(image, exe) {
		return record, nil, nil, errors.New("original standard service listener or image was replaced")
	}
	native, err := net.FileListener(files[0])
	if err != nil {
		return record, nil, nil, err
	}
	listener, ok := native.(*net.UnixListener)
	if !ok || native.Addr().Network() != "unixpacket" || native.Addr().String() != socket {
		native.Close()
		return record, nil, nil, errors.New("standard service restart received a different listener")
	}
	listener.SetUnlinkOnClose(false)
	r.armed = true
	good = true
	return record, files, listener, nil
}

func (s *linuxStandardService) resumeRestart(ctx context.Context, record linuxStandardRestartRecord, files []*os.File) error {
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
	if err != nil || saved.absent || !os.SameFile(saved.info, pinned) || sha256.Sum256(saved.body) != record.State || decodeRelayControlJSON(saved.body, &state) != nil || state.Owner.BootID != boot || !state.Enforced || state.Transfer != nil || state.Platform != "linux" || state.Policy != "always" && state.Policy != "on-connect" || state.ProfileID != state.PolicyProfileID || state.HomeLAN != record.Native.Inventory.HomeLAN || len(record.Native.Inventory.Endpoints) != 1 || record.Native.Inventory.Endpoints[0].String() != state.Endpoint {
		return errors.New("standard restart changed its original saved protection")
	}
	if err = s.loadProfilesContext(ctx); err != nil {
		return err
	}
	s.app.mu.Lock()
	profile, exists := s.app.profileByIDLocked(state.ProfileID)
	s.app.mu.Unlock()
	if !exists || profileStartupSettingsToken(profile) != record.Profile || profile.KillSwitchPolicy != state.Policy {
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
	p := &legacyExitProtectionSlot{app: s.app, root: s.root, namespace: s.namespace, policy: state.Policy, profileID: profile.ID, endpoint: state.Endpoint, boot: boot, homeLAN: state.HomeLAN, kernel: &legacyExitNativeProtection{native}, receipt: receipt, body: append([]byte(nil), saved.body...), saved: saved, persisted: true, detached: true}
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

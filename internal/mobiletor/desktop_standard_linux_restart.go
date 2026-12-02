//go:build linux

package mobiletor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// The original service transfers this comparison data and both open kernel
// descriptions in one private SCM_RIGHTS message. A disk receipt alone cannot
// resume the netlink sequence or supply its original socket and namespace.
type DesktopLinuxStandardRestart struct {
	Inventory   DesktopLinuxClosedTransferSnapshot
	Generation  uint32
	Port        uint32
	Sequence    uint32
	SocketInode uint64
}

func (p *DesktopLinuxStandardProtection) Checkpoint(ctx context.Context, lease *os.File, send func(DesktopLinuxStandardRestart, *os.File, *os.File) error) error {
	if p == nil || p.baseline == nil || send == nil {
		return errors.New("standard checkpoint lost its original creator")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return err
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	if !p.acknowledged || !b.standard || !b.complete || b.closed || b.removed || b.successor != nil || b.crossTransfer != "" || p.bootstrap != nil || p.bootstrapGroup.Load() != nil {
		return errors.New("standard protection still owns an unfinished operation")
	}
	endpoints, err := desktopLinuxImageEndpoints(b.nft)
	if err != nil {
		return err
	}
	snapshot, err := desktopLinuxClosedSnapshot(b, endpoints)
	if err != nil {
		return err
	}
	if err = ReadDesktopLinuxClosedTransferExclusive(ctx, snapshot); err != nil {
		return err
	}
	link := b.netlink
	link.mu.Lock()
	defer link.mu.Unlock()
	if link.file == nil || link.uncertain != nil || link.bootstrap != nil {
		return errors.New("standard protection has an unsettled netlink stream")
	}
	var st syscall.Stat_t
	if err = syscall.Fstat(int(link.file.Fd()), &st); err != nil {
		return err
	}
	return send(DesktopLinuxStandardRestart{snapshot, p.generation, link.port, link.seq, st.Ino}, b.namespace, link.file)
}

// The caller keeps both files on failure and transfers them on success.
func ResumeDesktopLinuxStandardProtection(ctx context.Context, checkpoint DesktopLinuxStandardRestart, namespace, socket, lease *os.File) (*DesktopLinuxStandardProtection, error) {
	if namespace == nil || socket == nil || !checkpoint.Inventory.Standard || checkpoint.Port == 0 || checkpoint.SocketInode == 0 {
		return nil, errors.New("standard restart omitted its original kernel descriptors")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return nil, err
	}
	n, err := checkpoint.Inventory.inventory()
	if err != nil {
		return nil, err
	}
	info, err := namespace.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Dev) != checkpoint.Inventory.NamespaceDevice || stat.Ino != checkpoint.Inventory.NamespaceInode {
		return nil, errors.New("standard restart changed its original namespace")
	}
	fd := int(socket.Fd())
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	address, addrErr := syscall.Getsockname(fd)
	local, ok := address.(*syscall.SockaddrNetlink)
	protocol, protocolErr := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
	if addrErr != nil || protocolErr != nil || !ok || local.Pid != checkpoint.Port || local.Groups != 0 || st.Ino != checkpoint.SocketInode || protocol != syscall.NETLINK_NETFILTER {
		return nil, errors.New("standard restart changed its original netfilter endpoint")
	}
	if err = ReadDesktopLinuxClosedTransferExclusive(ctx, checkpoint.Inventory); err != nil {
		return nil, err
	}
	link := &desktopLinuxBaselineNetlink{file: socket, port: local.Pid, seq: checkpoint.Sequence}
	b := &DesktopLinuxNodeBaseline{gate: make(chan struct{}, 1), nft: n, netlink: link, namespace: namespace, namespaceInfo: info, standard: true, homeLAN: checkpoint.Inventory.HomeLAN, bootClosed: checkpoint.Inventory.BootClosed, complete: true}
	b.gate <- struct{}{}
	// The exclusive inventory was read through an independent observer. Keep
	// the original socket's captured sequence untouched until adoption.
	return &DesktopLinuxStandardProtection{baseline: b, acknowledged: true, generation: checkpoint.Generation}, nil
}

// This capsule is published before its original endpoint can send a mutation.
// The three borrowed descriptions are the namespace, netlink socket and private
// journal, in that order. Neither these comparison fields nor a disk copy can
// replace those descriptions. Recovery grants cleanup, never engine admission.
type DesktopLinuxStandardRecovery struct {
	Capture                         DesktopSocketCapture
	HomeLAN                         bool
	BootClosed                      bool
	Endpoints                       []netip.Addr
	NamespaceDevice, NamespaceInode uint64
	Port                            uint32
	SocketInode, JournalInode       uint64
}

type desktopLinuxRecoveryPublisher func(DesktopLinuxStandardRecovery, []*os.File) error
type desktopLinuxRecoveryContextKey struct{}

func WithDesktopLinuxStandardRecovery(ctx context.Context, publish func(DesktopLinuxStandardRecovery, []*os.File) error) context.Context {
	return context.WithValue(ctx, desktopLinuxRecoveryContextKey{}, desktopLinuxRecoveryPublisher(publish))
}

type desktopLinuxNativeFrame struct {
	Data   []byte
	Groups uint32
	Flags  int
}
type desktopLinuxNativeTransaction struct {
	Request []byte
	Frames  []desktopLinuxNativeFrame
	Peeked  bool
}
type desktopLinuxNativeRecoveryState struct {
	Meta       DesktopLinuxStandardRecovery
	Sequence   uint32
	NFT        *desktopLinuxNFT
	Generation uint32
	Removed    bool
	Grants     []desktopLinuxNativeTransaction
	Pending    *desktopLinuxNativeTransaction
}
type desktopLinuxNativeJournal struct {
	file    *os.File
	version uint64
	state   desktopLinuxNativeRecoveryState
}

// Two fixed slots make a process death during a write unambiguous. The previous
// authenticated slot survives until the new complete payload and hash exist.
// No consumed kernel reply is represented only by an in-progress write.
const desktopLinuxNativeJournalSlot = 4 << 20

func (j *desktopLinuxNativeJournal) save() error {
	if j == nil || j.file == nil || j.version == ^uint64(0) {
		return errors.New("native recovery lost its original journal")
	}
	body, err := json.Marshal(j.state)
	if err != nil || len(body) > desktopLinuxNativeJournalSlot-48 {
		return errors.Join(err, errors.New("native recovery exceeded its bounded original inventory"))
	}
	version := j.version + 1
	frame := make([]byte, 48+len(body))
	binary.LittleEndian.PutUint64(frame, version)
	binary.LittleEndian.PutUint64(frame[8:], uint64(len(body)))
	copy(frame[48:], body)
	digest := sha256.Sum256(append(append([]byte{}, frame[:16]...), body...))
	copy(frame[16:48], digest[:])
	if _, err = j.file.WriteAt(frame, int64(version%2)*desktopLinuxNativeJournalSlot); err != nil {
		return err
	}
	j.version = version
	return nil
}

func desktopLinuxReadNativeJournal(file *os.File) (*desktopLinuxNativeJournal, error) {
	j := &desktopLinuxNativeJournal{file: file}
	for slot := int64(0); slot < 2; slot++ {
		header := make([]byte, 48)
		if _, err := file.ReadAt(header, slot*desktopLinuxNativeJournalSlot); err != nil {
			continue
		}
		version, size := binary.LittleEndian.Uint64(header), binary.LittleEndian.Uint64(header[8:])
		if version == 0 || version%2 != uint64(slot) || size == 0 || size > desktopLinuxNativeJournalSlot-48 {
			continue
		}
		body := make([]byte, int(size))
		if _, err := file.ReadAt(body, slot*desktopLinuxNativeJournalSlot+48); err != nil {
			continue
		}
		digest := sha256.Sum256(append(append([]byte{}, header[:16]...), body...))
		if !bytes.Equal(header[16:48], digest[:]) || version <= j.version {
			continue
		}
		var state desktopLinuxNativeRecoveryState
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&state); err != nil {
			return nil, err
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return nil, errors.New("native recovery journal contains trailing data")
		}
		j.version, j.state = version, state
	}
	if j.version == 0 {
		return nil, errors.New("native recovery has no complete original journal slot")
	}
	return j, nil
}

func desktopLinuxNewNativeJournal() (*desktopLinuxNativeJournal, error) {
	var number uintptr
	switch runtime.GOARCH {
	case "amd64":
		number = 319
	case "arm64":
		number = 279
	default:
		return nil, errors.New("native recovery has no validated memfd ABI")
	}
	name, _ := syscall.BytePtrFromString("original-standard-netfilter")
	fd, _, errno := syscall.Syscall(number, uintptr(unsafe.Pointer(name)), 3, 0)
	if errno != 0 {
		return nil, errno
	}
	j := &desktopLinuxNativeJournal{file: os.NewFile(fd, "original-standard-netfilter")}
	if err := j.file.Truncate(2 * desktopLinuxNativeJournalSlot); err != nil {
		_ = j.file.Close()
		return nil, err
	}
	if err := j.file.Chmod(0600); err != nil {
		_ = j.file.Close()
		return nil, err
	}
	// Seal size and sealing policy; the original service keeps write access.
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, 1033, 7); errno != 0 {
		_ = j.file.Close()
		return nil, errno
	}
	return j, nil
}

func (p *DesktopLinuxStandardProtection) enableRecovery(ctx context.Context, endpoints []netip.Addr) error {
	publish, _ := ctx.Value(desktopLinuxRecoveryContextKey{}).(desktopLinuxRecoveryPublisher)
	if publish == nil {
		return nil
	}
	b := p.baseline
	n := b.netlink
	if n.recovery != nil {
		return nil
	}
	if b.closed || b.removed || b.uncertain != nil || n.uncertain != nil || n.bootstrap != nil || p.bootstrap != nil || p.bootstrapGroup.Load() != nil {
		return errors.New("native recovery cannot begin after an unfinished mutation")
	}
	if len(endpoints) == 0 && p.acknowledged {
		var err error
		endpoints, err = desktopLinuxImageEndpoints(b.nft)
		if err != nil {
			return err
		}
	}
	if b.bootClosed != (len(endpoints) == 0) {
		return errors.New("native recovery changed its captured boot or endpoint policy")
	}
	if _, err := desktopLinuxStandardRequest(b.nft.Capture, endpoints, b.homeLAN); err != nil {
		return err
	}
	j, err := desktopLinuxNewNativeJournal()
	if err != nil {
		return err
	}
	var ns, socket, journal syscall.Stat_t
	for _, pair := range []struct {
		file *os.File
		stat *syscall.Stat_t
	}{{b.namespace, &ns}, {n.file, &socket}, {j.file, &journal}} {
		if err = syscall.Fstat(int(pair.file.Fd()), pair.stat); err != nil {
			_ = j.file.Close()
			return err
		}
	}
	j.state.Meta = DesktopLinuxStandardRecovery{Capture: b.nft.Capture, HomeLAN: b.homeLAN, BootClosed: b.bootClosed, Endpoints: append([]netip.Addr(nil), endpoints...), NamespaceDevice: uint64(ns.Dev), NamespaceInode: ns.Ino, Port: n.port, SocketInode: socket.Ino, JournalInode: journal.Ino}
	j.state.Sequence = n.seq
	if p.acknowledged {
		j.state.NFT, j.state.Generation = b.nft, p.generation
	}
	if err = j.save(); err != nil {
		_ = j.file.Close()
		return err
	}
	// Retain even an uncertain publication. No native send is allowed unless
	// the caller has synchronously retained these exact descriptions.
	n.recovery = j
	if err = publish(j.state.Meta, []*os.File{b.namespace, n.file, j.file}); err != nil {
		n.uncertain = err
		return err
	}
	return nil
}

// RecoveryCheckpoint upgrades an original settled creator before subsequent
// work; the constructor invokes the same publication before its first send.
func (p *DesktopLinuxStandardProtection) RecoveryCheckpoint(ctx context.Context, lease *os.File, publish func(DesktopLinuxStandardRecovery, []*os.File) error) error {
	if p == nil || p.nodeBootstrapLease != nil || publish == nil {
		return errors.New("native recovery omitted its retained publication")
	}
	if err := p.Current(ctx, lease); err != nil {
		return err
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	b.netlink.mu.Lock()
	defer b.netlink.mu.Unlock()
	if b.netlink.recovery != nil {
		j := b.netlink.recovery
		return publish(j.state.Meta, []*os.File{b.namespace, b.netlink.file, j.file})
	}
	return p.enableRecovery(WithDesktopLinuxStandardRecovery(ctx, publish), nil)
}

func desktopLinuxNativeRequests(request []byte, port uint32) ([][]byte, error) {
	if len(request) == 0 || len(request) > 64<<10 || port == 0 {
		return nil, errors.New("native journal omitted its bounded request")
	}
	var rows [][]byte
	var previous uint32
	for len(request) != 0 {
		if len(request) < 20 {
			return nil, errors.New("native journal contains a truncated request")
		}
		length := int(binary.NativeEndian.Uint32(request))
		sequence := binary.NativeEndian.Uint32(request[8:])
		if length < 20 || length%4 != 0 || length > len(request) || sequence == 0 || sequence <= previous || binary.NativeEndian.Uint32(request[12:]) != port {
			return nil, errors.New("native journal changed original request framing or sequence")
		}
		rows = append(rows, bytes.Clone(request[:length]))
		previous, request = sequence, request[length:]
	}
	if len(rows) > 64 {
		return nil, errors.New("native journal exceeded its original transaction width")
	}
	return rows, nil
}

func (n *desktopLinuxBaselineNetlink) recoveryPrepare(request []byte) error {
	j := n.recovery
	if j == nil {
		return nil
	}
	if j.state.Pending != nil {
		if bytes.Equal(j.state.Pending.Request, request) {
			return nil // Resume receipt delivery only; the caller never resends.
		}
		if complete, err := j.settle(); err != nil || !complete {
			return errors.Join(err, errors.New("native journal still retains its previous transaction"))
		}
	}
	rows, err := desktopLinuxNativeRequests(request, n.port)
	if err != nil {
		return err
	}
	if binary.NativeEndian.Uint32(rows[0][8:]) <= j.state.Sequence {
		return errors.New("native journal refused reused sequence authority")
	}
	j.state.Sequence = max(n.seq, binary.NativeEndian.Uint32(rows[len(rows)-1][8:]))
	j.state.Pending = &desktopLinuxNativeTransaction{Request: bytes.Clone(request)}
	return j.save()
}

// The original endpoint stays locked. Persist a peek before consuming it, so
// death in either syscall leaves the reply in the socket, journal, or both.
func (n *desktopLinuxBaselineNetlink) receive(raw syscall.RawConn, buffer []byte) (size, flags int, source syscall.Sockaddr, failure error) {
	mode := 0
	if n.recovery != nil {
		mode = syscall.MSG_PEEK
	}
	var nativeErr error
	err := raw.Read(func(fd uintptr) bool {
		size, _, flags, source, nativeErr = syscall.Recvmsg(int(fd), buffer, nil, mode)
		return !errors.Is(nativeErr, syscall.EAGAIN) && !errors.Is(nativeErr, syscall.EINTR)
	})
	if err != nil || nativeErr != nil || n.recovery == nil {
		return size, flags, source, errors.Join(err, nativeErr)
	}
	kernel, ok := source.(*syscall.SockaddrNetlink)
	j := n.recovery
	if size < 1 || size > len(buffer) || flags != 0 || !ok || kernel.Family != syscall.AF_NETLINK || kernel.Pid != 0 || j.state.Pending == nil || len(j.state.Pending.Frames) >= 64 {
		return size, flags, source, errors.New("native recovery refused an unrelated or truncated receipt")
	}
	j.state.Pending.Frames = append(j.state.Pending.Frames, desktopLinuxNativeFrame{bytes.Clone(buffer[:size]), kernel.Groups, flags})
	j.state.Pending.Peeked = true
	if err = j.save(); err != nil {
		return size, flags, source, err
	}
	consumed := make([]byte, len(buffer))
	var consumedSize, consumedFlags int
	var consumedSource syscall.Sockaddr
	err = raw.Read(func(fd uintptr) bool {
		consumedSize, _, consumedFlags, consumedSource, nativeErr = syscall.Recvmsg(int(fd), consumed, nil, 0)
		return !errors.Is(nativeErr, syscall.EAGAIN) && !errors.Is(nativeErr, syscall.EINTR)
	})
	actual, ok := consumedSource.(*syscall.SockaddrNetlink)
	if err != nil || nativeErr != nil || !ok || *actual != *kernel || consumedFlags != flags || consumedSize != size || !bytes.Equal(consumed[:consumedSize], buffer[:size]) {
		return size, flags, source, errors.Join(err, nativeErr, errors.New("native recovery consumed a different original kernel receipt"))
	}
	j.state.Pending.Peeked = false
	return size, flags, source, nil
}

func (n *desktopLinuxBaselineNetlink) recoveryFinish() error {
	if n.recovery == nil {
		return nil
	}
	complete, err := n.recovery.settle()
	if err != nil || !complete {
		n.uncertain = errors.Join(err, errors.New("native recovery did not retain a complete original transaction"))
		return n.uncertain
	}
	return nil
}

func (n *desktopLinuxBaselineNetlink) recoveryUnsent() error {
	if n.recovery == nil {
		return nil
	}
	p := n.recovery.state.Pending
	if p == nil || len(p.Frames) != 0 {
		return errors.New("native recovery cannot discard a received transaction")
	}
	n.recovery.state.Pending = nil
	return n.recovery.save()
}

func desktopLinuxNativeGrant(t desktopLinuxNativeTransaction, n *desktopLinuxBaselineNetlink) (*desktopLinuxBootstrapGrant, error) {
	requests, err := desktopLinuxNativeRequests(t.Request, n.port)
	if err != nil || len(requests) != 5 || binary.NativeEndian.Uint16(requests[1][4:]) != desktopLinuxNFTNewSet || binary.NativeEndian.Uint16(requests[3][4:]) != desktopLinuxNFTNewRule {
		return nil, errors.Join(err, errors.New("native recovery grant changed its original operation"))
	}
	fields, err := desktopLinuxBootstrapAttributeMap(requests[1][20:], 14)
	if err != nil || len(fields[1]) < 2 || len(fields[2]) < 2 || len(fields[11]) != 8 {
		return nil, errors.Join(err, errors.New("native recovery grant lost its exact bounded set"))
	}
	table, set := string(fields[1][:len(fields[1])-1]), string(fields[2][:len(fields[2])-1])
	milliseconds := binary.BigEndian.Uint64(fields[11])
	if !desktopLinuxOwnedTableName(table) || !desktopLinuxBootstrapSetName(set) || fields[1][len(fields[1])-1] != 0 || fields[2][len(fields[2])-1] != 0 || milliseconds == 0 || milliseconds > uint64(desktopLinuxBootstrapMaxPermit/time.Millisecond) {
		return nil, errors.New("native recovery grant widened its original scope")
	}
	duration := time.Duration(milliseconds) * time.Millisecond
	g := &desktopLinuxBootstrapGrant{owner: n, file: n.file, port: n.port, requests: requests, table: table, set: set, duration: duration, sent: true}
	for _, frame := range t.Frames {
		if err := g.datagram(frame.Data, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: frame.Groups}, frame.Flags, n.port); err != nil {
			return g, err
		}
	}
	return g, nil
}

// Replaying a transaction uses only the original socket transcript. A later
// table listing cannot supply a missing handle, commit, or bootstrap receipt.
func (j *desktopLinuxNativeJournal) settle() (bool, error) {
	t := j.state.Pending
	if t == nil {
		return true, nil
	}
	requests, err := desktopLinuxNativeRequests(t.Request, j.state.Meta.Port)
	if err != nil {
		return false, err
	}
	complete := false
	var rejection syscall.Errno
	if len(requests) == 1 {
		kind := binary.NativeEndian.Uint16(requests[0][4:])
		if kind != desktopLinuxNFTGetGeneration && kind != 0x0a0a && kind != 0x0a07 {
			return false, errors.New("native recovery encountered an unowned point read")
		}
		if len(t.Frames) == 0 {
			return false, nil
		}
		if len(t.Frames) != 1 {
			return false, errors.New("native recovery point read contains extra replies")
		}
		frame := t.Frames[0]
		reply, e := desktopLinuxBaselineReply(frame.Data, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: frame.Groups}, frame.Flags, j.state.Meta.Port, binary.NativeEndian.Uint32(requests[0][8:]))
		if e != nil {
			return false, e
		}
		if reply.Header.Type == syscall.NLMSG_ERROR {
			err = desktopLinuxBaselineKernelError(reply, requests[0])
		} else if kind == desktopLinuxNFTGetGeneration {
			_, err = desktopLinuxBaselineGeneration(reply)
		} else if reply.Header.Type != kind-1 {
			err = errors.New("native recovery point read changed its original object type")
		}
		complete = err == nil || errors.As(err, &rejection)
	} else if len(requests) > 2 && binary.NativeEndian.Uint16(requests[1][4:]) == 0x0a00 {
		if j.state.NFT != nil || j.state.Removed || len(j.state.Grants) != 0 {
			return false, errors.New("native recovery cannot create a second baseline")
		}
		var created *desktopLinuxNFT
		var generation uint32
		created, generation, complete, err = desktopLinuxStandardNativeCreation(requests, t.Frames, j.state.Meta.Capture, j.state.Meta.HomeLAN, j.state.Meta.Endpoints)
		if complete && err == nil {
			j.state.NFT, j.state.Generation = created, generation
		}
	} else {
		if j.state.NFT == nil || j.state.Removed || len(requests) < 3 {
			return false, errors.New("native recovery mutation has no original live baseline")
		}
		switch binary.NativeEndian.Uint16(requests[1][4:]) {
		case desktopLinuxNFTDeleteTable:
			if len(requests) != 3 || len(j.state.Grants) != 0 {
				return false, errors.New("native recovery changed closed-table removal")
			}
			fields, e := desktopLinuxBootstrapAttributeMap(requests[1][20:], 0)
			generation, genErr := desktopLinuxBootstrapAttributeMap(requests[0][20:], 0)
			if e != nil || genErr != nil || len(fields) != 1 || !bytes.Equal(fields[4], bootstrapBE64(j.state.NFT.TableHandle)) || len(generation[1]) != 4 {
				return false, errors.New("native recovery deletion changed its original handle or generation")
			}
			proof := desktopLinuxTableRemoval{table: j.state.NFT.TableName, handle: j.state.NFT.TableHandle, next: desktopLinuxNextGeneration(binary.BigEndian.Uint32(generation[1]))}
			for _, frame := range t.Frames {
				source := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: frame.Groups}
				if frame.Groups == 0 {
					reply, e := desktopLinuxBaselineReply(frame.Data, source, frame.Flags, j.state.Meta.Port, binary.NativeEndian.Uint32(requests[0][8:]), binary.NativeEndian.Uint32(requests[1][8:]), binary.NativeEndian.Uint32(requests[2][8:]))
					if e != nil {
						return false, e
					}
					_, err = desktopLinuxBaselineDeleteReceipt(reply, [3][]byte{requests[0], requests[1], requests[2]})
					if !proof.objectSeen && errors.As(err, &rejection) {
						complete = true
						break
					}
					return false, errors.New("native recovery deletion received contradictory acknowledgement")
				}
				complete, err = proof.receive(frame.Data, source, frame.Flags, j.state.Meta.Port, binary.NativeEndian.Uint32(requests[1][8:]))
				if err != nil {
					return false, err
				}
			}
			if proof.committed {
				j.state.Removed = true
			}
		case desktopLinuxNFTNewSet:
			n := &desktopLinuxBaselineNetlink{port: j.state.Meta.Port}
			grant, e := desktopLinuxNativeGrant(*t, n)
			err = e
			if grant != nil {
				complete = grant.complete()
				if grant.table != j.state.NFT.TableName {
					return false, errors.New("native recovery bootstrap left its original baseline")
				}
				if complete && !grant.rejected {
					if len(j.state.Grants) >= desktopLinuxBootstrapGroupTotal {
						return false, errors.New("native recovery exceeded original bootstrap capacity")
					}
					j.state.Grants = append(j.state.Grants, *t)
				}
			}
		case desktopLinuxNFTDeleteRule:
			if len(requests) != 4 || binary.NativeEndian.Uint16(requests[2][4:]) != desktopLinuxNFTDeleteSet {
				return false, errors.New("native recovery removal omitted original bootstrap pair")
			}
			rule, e := desktopLinuxBootstrapAttributeMap(requests[1][20:], 0)
			set, setErr := desktopLinuxBootstrapAttributeMap(requests[2][20:], 0)
			if e != nil || setErr != nil || len(rule[3]) != 8 || len(set[16]) != 8 || !bytes.Equal(rule[1], append([]byte(j.state.NFT.TableName), 0)) || !bytes.Equal(set[1], rule[1]) || !bytes.Equal(rule[2], []byte("output\x00")) {
				return false, errors.New("native recovery removal changed original grant scope")
			}
			index := -1
			originalSet := ""
			n := &desktopLinuxBaselineNetlink{port: j.state.Meta.Port}
			for i, original := range j.state.Grants {
				g, e := desktopLinuxNativeGrant(original, n)
				if e != nil || !g.complete() || g.rejected {
					return false, errors.Join(e, errors.New("native recovery retained an incomplete grant"))
				}
				if g.ruleHandle == binary.BigEndian.Uint64(rule[3]) && g.setHandle == binary.BigEndian.Uint64(set[16]) {
					index = i
					originalSet = g.set
				}
			}
			if index < 0 {
				return false, errors.New("native recovery removal has no original grant handles")
			}
			g := &desktopLinuxBootstrapGrant{requests: requests, port: j.state.Meta.Port, table: j.state.NFT.TableName, set: originalSet}
			for _, frame := range t.Frames {
				if err = g.datagram(frame.Data, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: frame.Groups}, frame.Flags, j.state.Meta.Port); err != nil {
					break
				}
			}
			complete = g.complete()
			if complete && !g.rejected {
				j.state.Grants = append(j.state.Grants[:index], j.state.Grants[index+1:]...)
			}
		default:
			return false, errors.New("native recovery refused an unowned mutation")
		}
	}
	if errors.As(err, &rejection) {
		complete, err = true, nil
	}
	if err != nil || !complete {
		return complete, err
	}
	j.state.Pending = nil
	return true, j.save()
}

func (j *desktopLinuxNativeJournal) unpeek(socket *os.File) error {
	p := j.state.Pending
	if p == nil || !p.Peeked {
		return nil
	}
	if len(p.Frames) == 0 {
		return errors.New("native recovery lost its persisted peek")
	}
	last := p.Frames[len(p.Frames)-1]
	buffer := make([]byte, 64<<10)
	size, _, flags, source, err := syscall.Recvmsg(int(socket.Fd()), buffer, nil, syscall.MSG_DONTWAIT|syscall.MSG_PEEK)
	if err != nil && !errors.Is(err, syscall.EAGAIN) {
		return err
	}
	if err == nil {
		kernel, ok := source.(*syscall.SockaddrNetlink)
		if !ok || kernel.Family != syscall.AF_NETLINK || kernel.Pid != 0 || flags != 0 || size < 1 || size > len(buffer) {
			return errors.New("native recovery found an unrelated queued receipt")
		}
		if kernel.Groups == last.Groups && flags == last.Flags && bytes.Equal(buffer[:size], last.Data) {
			consumed, _, consumedFlags, consumedSource, err := syscall.Recvmsg(int(socket.Fd()), buffer, nil, syscall.MSG_DONTWAIT)
			actual, ok := consumedSource.(*syscall.SockaddrNetlink)
			if err != nil || !ok || *actual != *kernel || consumedFlags != flags || consumed != size || !bytes.Equal(buffer[:consumed], last.Data) {
				return errors.Join(err, errors.New("native recovery could not join its original peek"))
			}
		}
	}
	p.Peeked = false
	return j.save()
}

func desktopLinuxRecoveryGrantMark(g *desktopLinuxBootstrapGrant) (uint32, error) {
	fields, err := desktopLinuxBootstrapAttributeMap(g.requests[2][20:], 0)
	if err != nil {
		return 0, err
	}
	elements, err := desktopLinuxBootstrapAttributes(fields[3])
	if err != nil || len(elements) != 1 || elements[0].kind != 1 {
		return 0, errors.New("native recovery grant changed its original element")
	}
	element, err := desktopLinuxBootstrapAttributeMap(elements[0].value, 0)
	if err != nil {
		return 0, err
	}
	key, err := desktopLinuxBootstrapAttributeMap(element[1], 0)
	if err != nil || len(key) != 1 || len(key[1]) != 4 {
		return 0, errors.New("native recovery grant lost its original socket key")
	}
	return binary.NativeEndian.Uint32(key[1]), nil
}

// The caller's original process has exited before recovery. These finite
// bootstrap grants authorize no new traffic; only their exact old handles may
// be retired. Independent point reads verify their original native expressions.
func desktopLinuxRecoveryObserve(ctx context.Context, b *DesktopLinuxNodeBaseline, journal *desktopLinuxNativeJournal, observer *desktopLinuxBaselineNetlink) (uint32, error) {
	before, err := observer.generation(ctx)
	if err != nil {
		return 0, err
	}
	rows, err := desktopLinuxNFTReadTable(ctx, b.nft.table())
	if err != nil {
		return 0, err
	}
	for _, original := range journal.state.Grants {
		g, err := desktopLinuxNativeGrant(original, b.netlink)
		if err != nil || !g.complete() || g.rejected || g.table != b.nft.TableName {
			return 0, errors.Join(err, errors.New("native recovery lost an original bootstrap grant"))
		}
		if observer != b.netlink {
			// This clone is an observer only. Its fresh read sequence does not
			// become mutation authority or change the retained grant transcript.
			g.owner, g.file, g.port = observer, observer.file, observer.port
			for i, request := range g.requests {
				g.requests[i] = bytes.Clone(request)
				binary.NativeEndian.PutUint32(g.requests[i][12:], observer.port)
			}
		}
		if err = observer.observeBootstrapGrant(ctx, g); err != nil {
			return 0, err
		}
		mark, err := desktopLinuxRecoveryGrantMark(g)
		if err != nil {
			return 0, err
		}
		t := &desktopLinuxStandardBootstrap{grant: g, handle: g.ruleHandle, mark: mark}
		rows, _, err = t.filterInventory(b, rows)
		if err != nil {
			return 0, err
		}
	}
	closed := *b.nft
	closed.Baseline = make(map[uint64]any, len(b.nft.Baseline))
	for handle, expression := range b.nft.Baseline {
		closed.Baseline[handle] = desktopLinuxSetNormalized(expression)
	}
	for i, row := range rows {
		rows[i] = desktopLinuxSetNormalized(row).(map[string]any)
	}
	if err = desktopLinuxProtectionInventoryRows(&closed, rows, false); err != nil {
		return 0, err
	}
	after, err := observer.generation(ctx)
	if err != nil || before != after {
		return 0, errors.Join(err, errors.New("native recovery inventory changed during observation"))
	}
	return after, nil
}

func desktopLinuxRecoveryAbsent(ctx context.Context, meta DesktopLinuxStandardRecovery) error {
	observer, err := desktopLinuxOpenBaselineNetlink()
	if err != nil {
		return err
	}
	defer observer.close()
	before, err := observer.generation(ctx)
	if err != nil {
		return err
	}
	rows, err := desktopLinuxNFTReadTable(ctx, desktopLinuxStandardTable(meta.Capture))
	if err != nil || len(rows) != 0 {
		return errors.Join(err, errors.New("native recovery cannot prove its uncreated table absent"))
	}
	after, err := observer.generation(ctx)
	if err != nil || before != after {
		return errors.Join(err, errors.New("native recovery absence changed generation"))
	}
	return nil
}

// The caller keeps the files on failure or a nil owner. Otherwise ownership of
// all three descriptions transfers to the returned creator. The boolean proves
// original removal (or a never-created table's absence), not a usable engine.
// Other independently captured guards may coexist during a transfer; their
// reconciliation remains with the service which retained every participant.
func RecoverDesktopLinuxStandardProtection(ctx context.Context, meta DesktopLinuxStandardRecovery, files []*os.File, lease *os.File) (*DesktopLinuxStandardProtection, bool, error) {
	if ctx == nil || ctx.Err() != nil || len(files) != 3 || files[0] == nil || files[1] == nil || files[2] == nil || !meta.Capture.valid() || meta.Port == 0 || meta.SocketInode == 0 || meta.JournalInode == 0 {
		return nil, false, errors.New("native recovery omitted original descriptors or capture")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return nil, false, err
	}
	if meta.BootClosed != (len(meta.Endpoints) == 0) {
		return nil, false, errors.New("native recovery changed its captured boot or endpoint policy")
	}
	if _, err := desktopLinuxStandardRequest(meta.Capture, meta.Endpoints, meta.HomeLAN); err != nil {
		return nil, false, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	info, err := files[0].Stat()
	if err != nil {
		return nil, false, err
	}
	ns, ok := info.Sys().(*syscall.Stat_t)
	current, currentErr := os.Stat("/proc/thread-self/ns/net")
	if !ok || currentErr != nil || uint64(ns.Dev) != meta.NamespaceDevice || ns.Ino != meta.NamespaceInode || !os.SameFile(info, current) {
		return nil, false, errors.Join(currentErr, errors.New("native recovery left its original namespace"))
	}
	var socket, journal syscall.Stat_t
	if err := syscall.Fstat(int(files[1].Fd()), &socket); err != nil {
		return nil, false, err
	}
	address, addressErr := syscall.Getsockname(int(files[1].Fd()))
	local, ok := address.(*syscall.SockaddrNetlink)
	protocol, protocolErr := syscall.GetsockoptInt(int(files[1].Fd()), syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
	if addressErr != nil || protocolErr != nil || !ok || local.Family != syscall.AF_NETLINK || local.Pid != meta.Port || local.Groups != 0 || socket.Ino != meta.SocketInode || protocol != syscall.NETLINK_NETFILTER {
		return nil, false, errors.New("native recovery replaced its original netfilter endpoint")
	}
	if err := syscall.Fstat(int(files[2].Fd()), &journal); err != nil {
		return nil, false, err
	}
	seals, _, errno := syscall.Syscall(syscall.SYS_FCNTL, files[2].Fd(), 1034, 0)
	if errno != 0 || seals != 7 || journal.Ino != meta.JournalInode || journal.Size != 2*desktopLinuxNativeJournalSlot || journal.Uid != 0 || journal.Mode&syscall.S_IFMT != syscall.S_IFREG || journal.Mode&0077 != 0 || journal.Nlink != 0 {
		return nil, false, errors.New("native recovery replaced its original private journal")
	}
	j, err := desktopLinuxReadNativeJournal(files[2])
	if err != nil {
		return nil, false, err
	}
	want, _ := json.Marshal(meta)
	got, _ := json.Marshal(j.state.Meta)
	if !bytes.Equal(want, got) || len(j.state.Grants) > desktopLinuxBootstrapGroupTotal {
		return nil, false, errors.New("native recovery changed its captured journal authority")
	}
	n := &desktopLinuxBaselineNetlink{file: files[1], port: meta.Port, seq: j.state.Sequence, recovery: j}
	b := &DesktopLinuxNodeBaseline{gate: make(chan struct{}, 1), nft: j.state.NFT, netlink: n, namespace: files[0], namespaceInfo: info, standard: true, homeLAN: meta.HomeLAN, bootClosed: meta.BootClosed}
	b.gate <- struct{}{}
	if err := j.unpeek(n.file); err != nil {
		return nil, false, err
	}
	complete, err := j.settle()
	if err != nil {
		return nil, false, err
	}
	if !complete {
		deadline := time.Now().Add(2 * time.Second)
		if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
			deadline = earlier
		}
		if err := n.file.SetReadDeadline(deadline); err != nil {
			return nil, false, err
		}
		raw, err := n.file.SyscallConn()
		if err != nil {
			return nil, false, err
		}
		for !complete && ctx.Err() == nil {
			_, _, _, err = n.receive(raw, make([]byte, 64<<10))
			if err != nil {
				break
			}
			complete, err = j.settle()
			if err != nil {
				break
			}
		}
		reset := n.file.SetReadDeadline(time.Time{})
		if reset != nil || ctx.Err() != nil {
			return nil, false, errors.Join(err, reset, ctx.Err())
		}
		if !complete {
			// A crash before send leaves an intent with no kernel response.
			// It is safe to keep a previously acknowledged, unchanged guard,
			// or prove that the original table never appeared. No readback
			// supplies new handles or claims an unacknowledged removal.
			if j.state.Pending == nil || len(j.state.Pending.Frames) != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, false, errors.Join(err, errors.New("native recovery still lacks its original commit receipt"))
			}
			if j.state.NFT == nil || j.state.Removed {
				if err := desktopLinuxRecoveryAbsent(ctx, meta); err != nil {
					return nil, false, err
				}
			} else {
				b.nft = j.state.NFT
				observer, err := desktopLinuxOpenBaselineNetlink()
				if err != nil {
					return nil, false, err
				}
				_, err = desktopLinuxRecoveryObserve(ctx, b, j, observer)
				closeErr := observer.close()
				if err != nil || closeErr != nil {
					return nil, false, errors.Join(err, closeErr)
				}
			}
			j.state.Pending = nil
			if err := j.save(); err != nil {
				return nil, false, err
			}
		}
	}
	if j.state.NFT == nil {
		if err := desktopLinuxRecoveryAbsent(ctx, meta); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	}
	b.nft, b.removed = j.state.NFT, j.state.Removed
	snapshot := DesktopLinuxClosedTransferSnapshot{Standard: true, BootClosed: meta.BootClosed, NamespaceDevice: meta.NamespaceDevice, NamespaceInode: meta.NamespaceInode, Capture: meta.Capture, HomeLAN: meta.HomeLAN, Endpoints: meta.Endpoints}
	snapshot.Inventory, err = json.Marshal(b.nft)
	if err != nil || snapshot.Validate() != nil || j.state.Generation == 0 {
		return nil, false, errors.Join(err, errors.New("native recovery lost its complete original creation"))
	}
	if b.removed {
		b.complete = true
		if err := b.absence(ctx); err != nil {
			return nil, false, err
		}
		return &DesktopLinuxStandardProtection{baseline: b, acknowledged: true, generation: j.state.Generation}, true, nil
	}
	var generation uint32
	if len(j.state.Grants) != 0 {
		generation, err = desktopLinuxRecoveryObserve(ctx, b, j, n)
		if err != nil {
			return nil, false, err
		}
	}
	for len(j.state.Grants) != 0 {
		grant, err := desktopLinuxNativeGrant(j.state.Grants[0], n)
		if err != nil {
			return nil, false, err
		}
		removal, err := n.newBootstrapRemoval(generation, grant)
		if err != nil {
			return nil, false, err
		}
		if err := n.bootstrapExchange(ctx, removal); err != nil {
			return nil, false, err
		}
		// Every successful batch proves this exact next generation. A foreign
		// mutation rejects the next conditional batch before either handle is
		// removed; no quadratic full-inventory scan is needed per grant.
		generation = desktopLinuxNextGeneration(generation)
	}
	if _, err := b.observe(ctx, false); err != nil {
		return nil, false, err
	}
	b.complete = true
	return &DesktopLinuxStandardProtection{baseline: b, acknowledged: true, generation: j.state.Generation}, false, nil
}

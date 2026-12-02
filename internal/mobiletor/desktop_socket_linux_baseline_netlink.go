//go:build linux

package mobiletor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	desktopLinuxNFTSubsystem     = 10
	desktopLinuxNFTInet          = 1
	desktopLinuxNFTDeleteTable   = 0x0a02
	desktopLinuxNFTNewGeneration = 0x0a0f
	desktopLinuxNFTGetGeneration = 0x0a10
	desktopLinuxNFTBatchBegin    = 0x10
	desktopLinuxNFTBatchEnd      = 0x11
)

// This retained endpoint observes generations and removes original handles
// conditional on that generation. Its scoped bootstrap transaction additionally
// creates one finite tuple permit and retains its original echo/commit receipts.
// It cannot flush a ruleset, delete by name, or adopt a replacement owner. Linux's UAPI
// uses native-endian headers and network-endian attribute payloads.
type desktopLinuxBaselineNetlink struct {
	mu        sync.Mutex
	file      *os.File
	port      uint32
	seq       uint32
	uncertain error
	bootstrap *desktopLinuxBootstrapGrant
	recovery  *desktopLinuxNativeJournal
}

func desktopLinuxOpenBaselineNetlink() (_ *desktopLinuxBaselineNetlink, failure error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	n := &desktopLinuxBaselineNetlink{file: os.NewFile(uintptr(fd), "routervpn-owned-baseline-netlink")}
	defer func() {
		if failure != nil {
			failure = errors.Join(failure, n.close())
		}
	}()
	if err = syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return nil, err
	}
	address, err := syscall.Getsockname(fd)
	local, ok := address.(*syscall.SockaddrNetlink)
	if err != nil || !ok || local.Pid == 0 || local.Groups != 0 {
		return nil, errors.Join(err, errors.New("Linux baseline lost its original netlink endpoint"))
	}
	n.port = local.Pid
	var seed [4]byte
	if _, err = rand.Read(seed[:]); err != nil {
		return nil, err
	}
	n.seq = binary.NativeEndian.Uint32(seed[:]) & 0x3fffffff
	return n, nil
}

func desktopLinuxBaselineAttribute(kind uint16, value []byte) []byte {
	length := 4 + len(value)
	result := make([]byte, (length+3)&^3)
	binary.NativeEndian.PutUint16(result[:2], uint16(length))
	binary.NativeEndian.PutUint16(result[2:4], kind)
	copy(result[4:], value)
	return result
}

func desktopLinuxBaselineMessage(kind, flags uint16, seq, port uint32, family byte, subsystem uint16, attributes []byte) []byte {
	result := make([]byte, 20+len(attributes))
	binary.NativeEndian.PutUint32(result[:4], uint32(len(result)))
	binary.NativeEndian.PutUint16(result[4:6], kind)
	binary.NativeEndian.PutUint16(result[6:8], flags)
	binary.NativeEndian.PutUint32(result[8:12], seq)
	binary.NativeEndian.PutUint32(result[12:16], port)
	result[16] = family
	binary.BigEndian.PutUint16(result[18:20], subsystem)
	copy(result[20:], attributes)
	return result
}

func desktopLinuxBaselineReply(data []byte, source syscall.Sockaddr, flags int, port uint32, expected ...uint32) (*syscall.NetlinkMessage, error) {
	kernel, ok := source.(*syscall.SockaddrNetlink)
	if !ok || kernel.Family != syscall.AF_NETLINK || kernel.Pid != 0 || kernel.Groups != 0 || flags != 0 || len(data) < 16 || port == 0 || len(expected) == 0 || len(expected) > 64 {
		return nil, errors.New("Linux baseline did not receive a complete kernel reply")
	}
	length := int(binary.NativeEndian.Uint32(data[:4]))
	if length < 16 || length > len(data) || (length+3)&^3 != len(data) || !bytes.Equal(data[length:], make([]byte, len(data)-length)) {
		return nil, errors.New("Linux baseline received an incomplete or trailing native message")
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil || len(messages) != 1 || messages[0].Header.Pid != port || messages[0].Header.Flags&syscall.NLM_F_MULTI != 0 {
		return nil, errors.Join(err, errors.New("Linux baseline received an unrelated or ambiguous netlink reply"))
	}
	for _, sequence := range expected {
		if messages[0].Header.Seq == sequence {
			return &messages[0], nil
		}
	}
	return nil, errors.New("Linux baseline reply belongs to another native sequence")
}

// Single-reply point reads and mutations retain their original cancellation
// behavior. Only generation opts in to draining its read-only receipt.
func (n *desktopLinuxBaselineNetlink) exchange(ctx context.Context, request []byte, expected ...uint32) (reply *syscall.NetlinkMessage, sent bool, failure error) {
	return n.exchangeReply(ctx, request, false, expected...)
}

// Draining retains the same endpoint, sequence and absolute deadline. The
// original caller still receives its cancellation and cannot admit a proof.
func (n *desktopLinuxBaselineNetlink) exchangeReply(ctx context.Context, request []byte, drainGeneration bool, expected ...uint32) (reply *syscall.NetlinkMessage, sent bool, failure error) {
	sent, failure = n.exchangeUntilReceipt(ctx, request, drainGeneration, func(data []byte, source syscall.Sockaddr, flags int) (bool, error) {
		var err error
		reply, err = desktopLinuxBaselineReply(data, source, flags, n.port, expected...)
		return reply != nil, err
	})
	return reply, sent, failure
}

func (n *desktopLinuxBaselineNetlink) exchangeUntil(ctx context.Context, request []byte, receive func([]byte, syscall.Sockaddr, int) (bool, error)) (sent bool, failure error) {
	return n.exchangeUntilReceipt(ctx, request, false, receive)
}

// The caller holds mu, so the original deadline callback is always joined
// before another operation can use this endpoint. Mutations retain their
// cancellation and uncertain-receipt behavior unchanged.
func (n *desktopLinuxBaselineNetlink) exchangeUntilReceipt(ctx context.Context, request []byte, drainGeneration bool, receive func([]byte, syscall.Sockaddr, int) (bool, error)) (sent bool, failure error) {
	var complete bool
	if n.file == nil || n.port == 0 || n.uncertain != nil || n.bootstrap != nil || ctx == nil || ctx.Err() != nil || len(request) == 0 || len(request) > 64<<10 {
		return false, errors.Join(n.uncertain, errors.New("Linux baseline netlink operation lost its live original endpoint"))
	}
	deadline := time.Now().Add(2 * time.Second)
	if earlier, ok := ctx.Deadline(); ok && earlier.Before(deadline) {
		deadline = earlier
	}
	if err := n.file.SetDeadline(deadline); err != nil {
		return false, err
	}
	receiptContext := ctx
	if drainGeneration {
		// Preserve the already captured absolute deadline, including a shorter
		// caller deadline. Every send attempt still checks the original caller;
		// a descriptor wait cannot outlive this deadline or admit another send.
		// The result retains the original caller's cancellation.
		var cancel context.CancelFunc
		receiptContext, cancel = context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer cancel()
	}
	joined := make(chan struct{})
	stop := context.AfterFunc(receiptContext, func() { _ = n.file.SetDeadline(time.Now()); close(joined) })
	defer func() {
		if !stop() {
			<-joined
		}
		reset := n.file.SetDeadline(time.Time{})
		failure = errors.Join(failure, ctx.Err(), reset)
		if sent && !complete || reset != nil {
			n.uncertain = errors.Join(failure, errors.New("Linux baseline retained an unacknowledged native operation"))
		}
	}()
	raw, err := n.file.SyscallConn()
	if err != nil {
		return false, err
	}
	if err = n.recoveryPrepare(request); err != nil {
		return false, err
	}
	var nativeErr error
	err = raw.Write(func(fd uintptr) bool {
		if nativeErr = ctx.Err(); nativeErr != nil {
			return true
		}
		nativeErr = syscall.Sendto(int(fd), request, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
		if errors.Is(nativeErr, syscall.EAGAIN) || errors.Is(nativeErr, syscall.EINTR) {
			return false
		}
		sent = nativeErr == nil
		return true
	})
	if err != nil || nativeErr != nil {
		if !sent {
			err = errors.Join(err, n.recoveryUnsent())
		}
		return sent, errors.Join(err, nativeErr)
	}
	buffer := make([]byte, 64<<10)
	for frames := 0; frames < 64; frames++ {
		var size, flags int
		var source syscall.Sockaddr
		size, flags, source, err = n.receive(raw, buffer)
		if err != nil || size < 0 || size > len(buffer) {
			return sent, errors.Join(err, errors.New("Linux baseline has no complete native receipt"))
		}
		complete, err = receive(buffer[:size], source, flags)
		if err != nil || complete {
			if complete {
				err = errors.Join(err, n.recoveryFinish())
			}
			return sent, err
		}
	}
	return sent, errors.New("Linux baseline exceeded its original native receipt bound")
}

func (n *desktopLinuxBaselineNetlink) nextSequence() (uint32, error) {
	if n.seq > ^uint32(0)-4 {
		return 0, errors.New("Linux baseline exhausted its original native sequence")
	}
	n.seq += 3
	return n.seq, nil
}

func desktopLinuxBaselineKernelError(message *syscall.NetlinkMessage, request []byte) error {
	if message == nil || message.Header.Type != syscall.NLMSG_ERROR || len(message.Data) < 20 || len(request) < 16 {
		return errors.New("Linux baseline did not receive a complete native acknowledgement")
	}
	if !bytes.Equal(message.Data[4:20], request[:16]) || message.Header.Seq != binary.NativeEndian.Uint32(request[8:12]) || message.Header.Pid != binary.NativeEndian.Uint32(request[12:16]) {
		return errors.New("Linux baseline acknowledgement belongs to another request")
	}
	code := int32(binary.NativeEndian.Uint32(message.Data[:4]))
	if code > 0 || code < -4095 {
		return errors.New("Linux baseline acknowledgement has a malformed native error")
	}
	if code != 0 {
		return fmt.Errorf("Linux baseline kernel transaction rejected: %w", syscall.Errno(-int64(code)))
	}
	return nil
}

func desktopLinuxBaselineGeneration(message *syscall.NetlinkMessage) (uint32, error) {
	if message == nil || message.Header.Type != desktopLinuxNFTNewGeneration || len(message.Data) < 12 || message.Data[0] != syscall.AF_UNSPEC || message.Data[1] != 0 {
		return 0, errors.New("Linux baseline generation has an unexpected native shape")
	}
	var generation uint32
	seen := make(map[uint16]bool)
	for data := message.Data[4:]; len(data) != 0; {
		if len(data) < 4 {
			return 0, errors.New("Linux baseline generation has a truncated attribute")
		}
		length, rawKind := int(binary.NativeEndian.Uint16(data[:2])), binary.NativeEndian.Uint16(data[2:4])
		kind, aligned := rawKind&0x3fff, (length+3)&^3
		if length < 4 || aligned > len(data) || kind < 1 || kind > 3 || seen[kind] || rawKind&0x8000 != 0 {
			return 0, errors.New("Linux baseline generation has an ambiguous attribute")
		}
		seen[kind] = true
		switch kind {
		case 1, 2:
			if length != 8 {
				return 0, errors.New("Linux baseline generation metadata is not an exact native integer")
			}
			if kind == 1 {
				generation = binary.BigEndian.Uint32(data[4:8])
			}
		case 3:
			if length < 5 || length > 68 || data[length-1] != 0 || bytes.IndexByte(data[4:length-1], 0) >= 0 {
				return 0, errors.New("Linux baseline generation has malformed process metadata")
			}
		}
		data = data[aligned:]
	}
	if generation == 0 || binary.BigEndian.Uint16(message.Data[2:4]) != uint16(generation) {
		return 0, errors.New("Linux baseline has no exact nonzero ruleset generation")
	}
	return generation, nil
}

func desktopLinuxNextGeneration(generation uint32) uint32 {
	if generation == ^uint32(0) {
		return 1 // nft skips zero on generation wrap.
	}
	return generation + 1
}

func (n *desktopLinuxBaselineNetlink) generation(ctx context.Context) (uint32, error) {
	if n == nil {
		return 0, errors.New("Linux baseline has no retained netlink endpoint")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	seq, err := n.nextSequence()
	if err != nil {
		return 0, err
	}
	request := desktopLinuxBaselineMessage(desktopLinuxNFTGetGeneration, syscall.NLM_F_REQUEST, seq, n.port, 0, 0, nil)
	reply, _, err := n.exchangeReply(ctx, request, true, seq)
	if reply == nil {
		return 0, err
	}
	generation, receiptErr := n.generationReceipt(reply, request)
	if failure := errors.Join(err, receiptErr); failure != nil {
		return 0, failure
	}
	return generation, nil
}

// The caller holds the endpoint's operation lock. A parsed datagram is only
// transport evidence; malformed semantic contents still retire that stream.
func (n *desktopLinuxBaselineNetlink) generationReceipt(reply *syscall.NetlinkMessage, request []byte) (uint32, error) {
	if reply.Header.Type == syscall.NLMSG_ERROR {
		err := errors.Join(desktopLinuxBaselineKernelError(reply, request), errors.New("Linux baseline received no generation identity"))
		n.retainUncertainReceipt(err)
		return 0, err
	}
	generation, err := desktopLinuxBaselineGeneration(reply)
	n.retainUncertainReceipt(err)
	return generation, err
}

func desktopLinuxBaselineDeleteReceipt(reply *syscall.NetlinkMessage, requests [3][]byte) (bool, error) {
	if reply == nil {
		return false, errors.New("Linux baseline has no native transaction receipt")
	}
	for index, request := range requests {
		if len(request) < 16 || reply.Header.Seq != binary.NativeEndian.Uint32(request[8:12]) {
			continue
		}
		if err := desktopLinuxBaselineKernelError(reply, request); err != nil {
			return false, err
		}
		// A command ACK can precede transaction commit failure. Only the
		// kernel's successful BATCH_END receipt proves the complete commit.
		if index != 2 {
			return false, errors.New("Linux baseline received no committed batch acknowledgement")
		}
		return true, nil
	}
	return false, errors.New("Linux baseline receipt belongs to another transaction")
}

func (n *desktopLinuxBaselineNetlink) retainUncertainReceipt(err error) {
	var rejection syscall.Errno
	if err != nil && !errors.As(err, &rejection) {
		// Only an exactly attributed kernel negative is a known unchanged
		// transaction. Other replies cannot authorize another native send.
		n.uncertain = err
	}
}

func (n *desktopLinuxBaselineNetlink) deleteReceipt(reply *syscall.NetlinkMessage, requests [3][]byte) (bool, error) {
	acknowledged, err := desktopLinuxBaselineDeleteReceipt(reply, requests)
	n.retainUncertainReceipt(err)
	return acknowledged, err
}

func (n *desktopLinuxBaselineNetlink) delete(ctx context.Context, generation uint32, table string, handle uint64) (acknowledged, sent bool, failure error) {
	if n == nil || table != desktopLinuxNFTTable && !desktopLinuxOwnedTableName(table) || generation == 0 || handle == 0 || handle > 1<<53-1 {
		return false, false, errors.New("Linux baseline deletion requires its original exact handle and generation")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	seq, err := n.nextSequence()
	if err != nil {
		return false, false, err
	}
	var gen [4]byte
	binary.BigEndian.PutUint32(gen[:], generation)
	var object [8]byte
	binary.BigEndian.PutUint64(object[:], handle)
	requests := [3][]byte{
		desktopLinuxBaselineMessage(desktopLinuxNFTBatchBegin, syscall.NLM_F_REQUEST, seq, n.port, 0, desktopLinuxNFTSubsystem, desktopLinuxBaselineAttribute(1, gen[:])),
		desktopLinuxBaselineMessage(desktopLinuxNFTDeleteTable, syscall.NLM_F_REQUEST|syscall.NLM_F_ECHO, seq+1, n.port, desktopLinuxNFTInet, 0, desktopLinuxBaselineAttribute(4, object[:])),
		desktopLinuxBaselineMessage(desktopLinuxNFTBatchEnd, syscall.NLM_F_REQUEST, seq+2, n.port, 0, desktopLinuxNFTSubsystem, nil),
	}
	proof := desktopLinuxTableRemoval{table: table, handle: handle, next: desktopLinuxNextGeneration(generation)}
	request := bytes.Join(requests[:], nil)
	sent, err = n.exchangeUntil(ctx, request, func(data []byte, source syscall.Sockaddr, flags int) (bool, error) {
		kernel, ok := source.(*syscall.SockaddrNetlink)
		if ok && kernel.Groups == 0 {
			reply, err := desktopLinuxBaselineReply(data, source, flags, n.port, seq, seq+1, seq+2)
			if err != nil {
				return false, err
			}
			_, err = desktopLinuxBaselineDeleteReceipt(reply, requests)
			var rejected syscall.Errno
			if !proof.objectSeen && errors.As(err, &rejected) {
				return true, err
			}
			return false, errors.New("Linux baseline deletion received a contradictory acknowledgement")
		}
		return proof.receive(data, source, flags, n.port, seq+1)
	})
	return proof.committed, sent, err
}

func (n *desktopLinuxBaselineNetlink) close() error {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.file != nil {
		if err := n.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			return err
		}
		n.file = nil
	}
	if n.recovery != nil && n.recovery.file != nil {
		if err := n.recovery.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			return err
		}
		n.recovery.file = nil
	}
	return nil
}

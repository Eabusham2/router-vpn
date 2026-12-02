//go:build linux

package mobiletor

import (
	"context"
	"errors"
	"os"
	"syscall"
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
	if err := p.Current(ctx, lease); err != nil {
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
	b := &DesktopLinuxNodeBaseline{gate: make(chan struct{}, 1), nft: n, netlink: link, namespace: namespace, namespaceInfo: info, standard: true, homeLAN: checkpoint.Inventory.HomeLAN, complete: true}
	b.gate <- struct{}{}
	// The exclusive inventory was read through an independent observer. Keep
	// the original socket's captured sequence untouched until adoption.
	return &DesktopLinuxStandardProtection{baseline: b, acknowledged: true, generation: checkpoint.Generation}, nil
}

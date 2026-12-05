//go:build windows

package main

import (
	"context"
	"errors"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
)

func speedLabWindowsProcessObserver(process desktopNodeProcess) <-chan struct{} {
	switch owner := process.(type) {
	case *desktopNodeProcessOwner:
		if owner != nil {
			return owner.waitDone
		}
	case *desktopNodeWindowsJournalProcess:
		if owner != nil && owner.desktopNodeProcessOwner != nil {
			return owner.waitDone
		}
	}
	return nil
}

func captureSpeedLabPlatformTunnelDialer(ctx context.Context, a *app, identity speedLabPathIdentity) (speedLabTunnelDialer, bool, error) {
	if identity.Node == nil {
		if identity.Linux != nil {
			return nil, true, errors.New("Speed Lab Linux owner cannot supply a Windows transport")
		}
		return nil, false, nil
	}
	if ctx == nil || a == nil {
		return nil, true, errors.New("Speed Lab Windows capture has no original caller")
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := validateSpeedLabIdentityContext(call, a, identity); err != nil {
		return nil, true, err
	}
	launch := identity.Node
	owned := launch.ownedNode
	if owned == nil || owned.policy == nil || owned.policy.Validate() != nil || launch.pairedNode != nil || launch.chain != nil || launch.candidatePrefix != nil || owned.imported != nil || owned.chain != nil || owned.candidatePrefix != nil || launch.command != identity.Command {
		return nil, true, errors.New("Speed Lab Windows capture requires its ordinary retained Router owner")
	}
	policy := owned.policy
	if policy.Metadata().AppTCP {
		return nil, true, errors.New("Speed Lab per-app measurement needs a proved final transport")
	}
	if err := desktopnetwork.LockContext(call, &launch.workspaceMu); err != nil {
		return nil, true, err
	}
	process, retired := owned.process, owned.retired
	launch.workspaceMu.Unlock()
	joined := speedLabWindowsProcessObserver(process)
	if process == nil || retired || joined == nil {
		return nil, true, errors.New("Speed Lab Windows capture lost its created process observer")
	}
	// The connection request ends after Connect/SMART succeeds. Keep the
	// original authenticated controller owner that retains this native runtime.
	host := owned.host
	if host == nil || host.capture.lifetime == nil {
		return nil, true, errors.New("Speed Lab Windows capture lost its retained controller lifetime")
	}
	lifetime := host.capture.lifetime
	if err := host.currentContext(call); err != nil {
		return nil, true, err
	}
	observe := func(current context.Context) (mobilemultihop.DesktopNodeReadyRecord, desktopNodeMTURecord, error) {
		var empty mobilemultihop.DesktopNodeReadyRecord
		if launch.ownedNode != owned || owned.host != host || host.capture.lifetime != lifetime || owned.policy != policy || policy.Validate() != nil || policy.Metadata().AppTCP {
			return empty, desktopNodeMTURecord{}, errors.New("Speed Lab Windows policy was replaced")
		}
		if err := desktopnetwork.LockContext(current, &a.mu); err != nil {
			return empty, desktopNodeMTURecord{}, err
		}
		active := !a.closing && a.state.Connected && a.state.Phase == "connected" && a.cmd == identity.Command
		a.mu.Unlock()
		if !active {
			return empty, desktopNodeMTURecord{}, errors.New("Speed Lab Windows connection was replaced")
		}
		if err := desktopnetwork.LockContext(current, &launch.workspaceMu); err != nil {
			return empty, desktopNodeMTURecord{}, err
		}
		same := owned.process == process && !owned.retired && speedLabWindowsProcessObserver(owned.process) == joined
		launch.workspaceMu.Unlock()
		if !same {
			return empty, desktopNodeMTURecord{}, errors.New("Speed Lab Windows process was replaced")
		}
		ready, err := a.readDesktopOwnedNodeReadyContext(current, launch, false)
		if err != nil {
			return empty, desktopNodeMTURecord{}, err
		}
		live, err := readDesktopNodeMTUContext(current, launch)
		return ready, live, err
	}
	ready, live, err := observe(call)
	if err != nil || ready.SessionID != identity.NodeSession || ready.SourceSHA256 != identity.NodeSource || live.Active || live.Failure != "" {
		return nil, true, errors.Join(err, errors.New("Speed Lab Windows owner has no idle original reader"))
	}
	receipt, err := desktopnetwork.ParseDesktopNetworkReceipt(live.NetworkReceipt)
	if err != nil || receipt.TargetOS != "windows" || receipt.Name != live.Interface || receipt.Index != uint32(live.Index) || receipt.MTU != live.MTU {
		return nil, true, errors.Join(err, errors.New("Speed Lab Windows TUN has no exact source receipt"))
	}
	luid, err := mtuLUIDCurrent(receipt.LUID)
	if err != nil || luid.LUID != receipt.LUID || luid.GUID == ([16]byte{}) || luid.Index != receipt.Index || luid.Alias != receipt.Name {
		return nil, true, errors.Join(err, errors.New("Speed Lab Windows TUN lost its original LUID"))
	}
	d := &speedLabNativeBoundDialer{owner: lifetime, processDone: joined, receipt: receipt, ipv6: policy.Metadata().IPv6Mode == "on"}
	d.current = func(current context.Context) error {
		next, reader, err := observe(current)
		before, after := live, reader
		before.Heartbeat, after.Heartbeat = 0, 0
		if err != nil || next != ready || before != after {
			return errors.Join(err, errors.New("Speed Lab Windows reader or routing epoch changed"))
		}
		return current.Err()
	}
	d.kernel = func(current context.Context) error {
		next, err := mtuLUIDCurrent(receipt.LUID)
		if err != nil || next != luid {
			return errors.Join(err, errors.New("Speed Lab Windows interface LUID or GUID changed"))
		}
		return speedLabNativeNetworkCurrent(current, receipt)
	}
	d.bind = func(current context.Context, network string, raw syscall.RawConn) error {
		return bindDesktopImportedMTUSocket(current, network, raw, live, d.Current)
	}
	d.source = func(current context.Context) (string, error) {
		if err := current.Err(); err != nil {
			return "", err
		}
		return policy.OriginalProfile().LaunchInput()
	}
	if err := d.Current(call); err != nil {
		return nil, true, err
	}
	return d, true, nil
}

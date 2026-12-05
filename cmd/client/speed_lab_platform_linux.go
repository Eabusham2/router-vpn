//go:build linux

package main

import (
	"context"
	"errors"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
)

func captureSpeedLabPlatformTunnelDialer(ctx context.Context, a *app, identity speedLabPathIdentity) (speedLabTunnelDialer, bool, error) {
	if identity.Linux == nil {
		if identity.Node != nil {
			return nil, true, errors.New("Speed Lab has no original retained Linux Router owner")
		}
		return nil, false, nil
	}
	if ctx == nil || a == nil {
		return nil, true, errors.New("Speed Lab Linux capture has no original caller")
	}
	call, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := validateSpeedLabIdentityContext(call, a, identity); err != nil {
		return nil, true, err
	}
	path := identity.Linux
	if path.app != a || path.policy == nil || path.policy.Validate() != nil || path.lifetime == nil || path.processJoined == nil || identity.Command != path.command || identity.Network != path.network || identity.ProfileToken != path.revision {
		return nil, true, errors.New("Speed Lab Linux capture changed its immutable path")
	}
	policy := path.policy
	if policy.Metadata().AppTCP {
		return nil, true, errors.New("Speed Lab per-app measurement needs a proved final transport")
	}
	var ready mobilemultihop.DesktopNodeReadyRecord
	var live desktopNodeMTURecord
	observe := func(observeCtx context.Context) (mobilemultihop.DesktopNodeReadyRecord, desktopNodeMTURecord, error) {
		if err := path.session.enter(observeCtx); err != nil {
			return mobilemultihop.DesktopNodeReadyRecord{}, desktopNodeMTURecord{}, err
		}
		defer func() { path.session.gate <- struct{}{} }()
		if err := path.host.enter(observeCtx); err != nil {
			return mobilemultihop.DesktopNodeReadyRecord{}, desktopNodeMTURecord{}, err
		}
		defer func() { path.host.gate <- struct{}{} }()
		if path.policy != policy || policy.Validate() != nil || policy.Metadata().AppTCP || path.host.mtu != nil {
			return mobilemultihop.DesktopNodeReadyRecord{}, desktopNodeMTURecord{}, errors.New("Speed Lab Linux owner changed its source or MTU operation")
		}
		return path.currentLocked(observeCtx)
	}
	var err error
	ready, live, err = observe(call)
	if err != nil || live.Active || live.Failure != "" {
		return nil, true, errors.Join(err, errors.New("Speed Lab Linux owner has no idle original TUN"))
	}
	receipt, err := desktopnetwork.ParseDesktopNetworkReceipt(live.NetworkReceipt)
	if err != nil || receipt.TargetOS != "linux" || receipt.Name != live.Interface || receipt.Index != uint32(live.Index) || receipt.MTU != live.MTU {
		return nil, true, errors.Join(err, errors.New("Speed Lab Linux TUN has no exact source receipt"))
	}
	d := &speedLabNativeBoundDialer{owner: path.lifetime, processDone: path.processJoined, receipt: receipt, ipv6: policy.Metadata().IPv6Mode == "on"}
	d.current = func(current context.Context) error {
		if path.app != a || path.command != identity.Command || path.policy != policy {
			return errors.New("Speed Lab Linux path was replaced")
		}
		next, reader, err := observe(current)
		if err != nil || next != ready || !sameDesktopLinuxNodeProofTUN(live, reader) {
			return errors.Join(err, errors.New("Speed Lab Linux reader or routing epoch changed"))
		}
		return current.Err()
	}
	d.kernel = func(current context.Context) error { return speedLabNativeNetworkCurrent(current, receipt) }
	d.bind = func(current context.Context, network string, raw syscall.RawConn) error {
		return bindDesktopLinuxNodeProofSocket(current, network, raw, live)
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

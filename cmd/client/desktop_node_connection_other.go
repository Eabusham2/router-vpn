//go:build !linux

package main

import (
	"context"
	"errors"
	"net/netip"

	"router-vpn/internal/common"
)

func (*app) startDesktopLinuxNodeConnection(context.Context, common.RouterProfile, common.Mode, [3]bool, bool, ...*modeAttemptTransition) (bool, error) {
	return false, nil
}

func (*app) guardDesktopLinuxNodeLegacyTransition() error { return nil }

func prepareDesktopRetainedTor(context.Context, *app, torBridgeRuntime) (desktopTorRetainedRuntime, error) {
	return nil, nil
}

func lookupDesktopLinuxBootEndpoint(context.Context, *app, common.RouterProfile, string, string, *desktopStandardExternalSelection) ([]netip.Addr, bool, error) {
	return nil, false, nil
}

func (*app) guardDesktopLinuxNodeLegacyTransitionContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("native transition requires its original caller")
	}
	return ctx.Err()
}

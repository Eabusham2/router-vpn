//go:build !linux && !windows

package main

import "context"

func captureSpeedLabPlatformTunnelDialer(context.Context, *app, speedLabPathIdentity) (speedLabTunnelDialer, bool, error) {
	return nil, false, nil
}

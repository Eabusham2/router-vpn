//go:build !linux

package main

import (
	"context"
	"errors"
	"os/exec"
	"router-vpn/internal/mobilemultihop"
)

type desktopLinuxNodePath struct{}

func (*desktopLinuxNodePath) startupReady(context.Context) (mobilemultihop.DesktopNodeReadyRecord, error) {
	return mobilemultihop.DesktopNodeReadyRecord{}, errors.New("paired exit has no Linux host on this platform")
}

func captureDesktopLinuxNodePath(context.Context, *app, *exec.Cmd) (*desktopLinuxNodePath, bool, error) {
	return nil, false, nil
}

func validateDesktopLinuxNodePath(_ context.Context, _ *app, path *desktopLinuxNodePath) error {
	if path != nil {
		return errors.New("Speed Lab Linux path has no matching native host")
	}
	return nil
}

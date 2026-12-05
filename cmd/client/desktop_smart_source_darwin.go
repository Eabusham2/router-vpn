//go:build darwin

package main

import (
	"context"
	"errors"
)

// Read only the original sealed constructor retained by this exact native
// measurement. Current brackets the host gate and its immutable-source read.
func (m *desktopMacOSPairedNodeNativeMeasurement) PerformanceSource(ctx context.Context) (string, error) {
	if err := m.Current(ctx); err != nil {
		return "", err
	}
	h := m.host
	if err := h.enter(ctx); err != nil {
		return "", err
	}
	input, err := func() (string, error) {
		defer func() { h.gate <- struct{}{} }()
		if !m.MatchesOriginal() || h.policy == nil || h.policy.OriginalProfile() == nil {
			return "", errors.New("SMART cache lost its original paired source")
		}
		return h.policy.OriginalProfile().LaunchInput()
	}()
	if err != nil {
		return "", err
	}
	if err := m.Current(ctx); err != nil {
		return "", err
	}
	return input, nil
}

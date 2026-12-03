package main

import (
	"context"
	"errors"
	"math"
	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
	"time"
)

func validateDesktopPairedWrapperReady(record desktopNodeMTURecord) error {
	address, err := common.NormalizeExpectedPublicIP(record.PublicExitIP)
	if err != nil || address != record.PublicExitIP || record.ProvedAt <= 0 || record.ProvedAt > time.Now().UnixMilli() ||
		record.DNSMilliseconds <= 0 || record.DNSMilliseconds > 5000 || math.IsNaN(record.DNSMilliseconds) || math.IsInf(record.DNSMilliseconds, 0) {
		return errors.New("the native Router tunnel has not verified its selected DNS and public exit")
	}
	return nil
}

func (a *app) waitDesktopPairedWrapperReady(parent, operation context.Context, launch *desktopNodeLaunch) error {
	budget, err := desktopNodeReadyBudget(launch)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := a.checkCapturedConnectionOperation(operation); err != nil {
			return err
		}
		if !a.ownsConnectionRuntime(launch.command) {
			return errors.New("paired startup lost its native command")
		}
		if stopped, err := readDesktopNodeStoppedContext(ctx, launch); err != nil || stopped || desktopNodeProcessExited(launch) {
			return errors.Join(err, errors.New("the native Router tunnel stopped before its DNS and public exit checks completed"))
		}
		if record, err := readDesktopNodeMTUContext(ctx, launch); err == nil && validateDesktopPairedWrapperReady(record) == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), errors.New("the native Router tunnel did not finish its DNS and public exit checks"))
		case <-ticker.C:
		}
	}
}

// Restoration holds only original source and parent authority. A fresh runtime
// must prove its own new native child/DNS/utun and paired private response.
type desktopMacOSPairedNodeRestore interface {
	clear()
	restart(context.Context, *app, common.RouterProfile) error
}

// Startup proof remains eligible only while the same command, source and
// retained native path still own this connected session.
func (a *app) desktopPairedExitForSession(session connectionSession) (mobilemultihop.DesktopNodeReadyRecord, error) {
	var empty mobilemultihop.DesktopNodeReadyRecord
	if !session.Connected || session.Phase != "connected" || session.PathProof != "passed" || session.ID == "" {
		return empty, errors.New("paired exit has no connected original session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	a.mu.Lock()
	st, command := a.state, a.cmd
	profile, present := a.profileByIDLocked(session.RouterID)
	value, found := desktopNodeOwners.Load(a)
	launch, _ := value.(*desktopNodeLaunch)
	a.mu.Unlock()
	if !present || profile.External != nil || profile.NodeKind != "" && profile.NodeKind != "router-vpn" ||
		!st.Connected || st.Phase != "connected" || st.Mode == "multihop" || st.Mode == "external-node" ||
		st.RouterID != session.RouterID || st.RuntimeMode != session.ActualMode || st.Base != session.ActualBase {
		return empty, errors.New("paired exit belongs to another active connection")
	}
	var record mobilemultihop.DesktopNodeReadyRecord
	var err error
	if path, owned, captureErr := captureDesktopLinuxNodePath(ctx, a, command); owned || captureErr != nil {
		if captureErr != nil || path == nil {
			return empty, errors.Join(captureErr, errors.New("paired exit lost its retained Linux path"))
		}
		record, err = path.startupReady(ctx)
	} else {
		if !found || launch == nil || launch.command != command || launch.chain != nil || launch.external != nil ||
			launch.tor != nil || launch.importedEntry || launch.candidatePrefix != nil {
			return empty, errors.New("paired exit lost its original native command")
		}
		if launch.ownedNode == nil && launch.pairedNode == nil {
			var startup desktopNodeMTURecord
			startup, err = readDesktopNodeMTUContext(ctx, launch)
			if err == nil {
				err = validateDesktopPairedWrapperReady(startup)
			}
			record.PublicExitIP, record.DNSMilliseconds, record.ProvedAt = startup.PublicExitIP, startup.DNSMilliseconds, startup.ProvedAt
		} else {
			record, err = a.readDesktopRouterReadyContext(ctx, launch, false)
		}
	}
	if err != nil || record.PublicExitIP == "" {
		return empty, errors.Join(err, errors.New("paired exit has no native public observation"))
	}
	tracker := sessionTrackerFor(a)
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	a.mu.Lock()
	now, exists := a.profileByIDLocked(session.RouterID)
	current := tracker.session != nil && tracker.session.ID == session.ID && tracker.session.Connected &&
		tracker.session.Phase == "connected" && tracker.session.ActualMode == session.ActualMode &&
		tracker.session.RouterID == session.RouterID && tracker.session.ActualBase == session.ActualBase &&
		a.state == st && a.cmd == command && exists && desktopOwnedNodeProfileToken(now) == desktopOwnedNodeProfileToken(profile)
	a.mu.Unlock()
	if !current || ctx.Err() != nil {
		return empty, errors.Join(ctx.Err(), errors.New("paired exit changed during native observation"))
	}
	return record, nil
}

func (a *app) readDesktopRouterReadyContext(ctx context.Context, launch *desktopNodeLaunch, fresh bool) (mobilemultihop.DesktopNodeReadyRecord, error) {
	if launch == nil || launch.ownedNode != nil && launch.pairedNode != nil {
		return mobilemultihop.DesktopNodeReadyRecord{}, errors.New("Router readiness has conflicting original native hosts")
	}
	if launch.pairedNode != nil {
		if fresh {
			return mobilemultihop.DesktopNodeReadyRecord{}, errors.New("paired Router fresh readiness belongs only to its startup host")
		}
		return launch.pairedNode.Ready(ctx)
	}
	return a.readDesktopOwnedNodeReadyContext(ctx, launch, fresh)
}

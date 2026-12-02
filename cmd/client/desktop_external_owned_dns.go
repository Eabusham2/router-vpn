package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
)

func capturedDesktopExternalDNSSelection(ctx context.Context, launch *desktopNodeLaunch) (dnsSelection, error) {
	if launch == nil || launch.external == nil || launch.tor != nil {
		return dnsSelection{}, errors.New("external DNS lost its original native graph")
	}
	owner := launch.external
	if err := desktopnetwork.LockContext(ctx, &owner.mu); err != nil {
		return dnsSelection{}, err
	}
	defer owner.mu.Unlock()
	policy, err := mobilemultihop.NewExternalPolicy(string(owner.source), string(owner.capture))
	if err != nil {
		return dnsSelection{}, err
	}
	var metadata struct {
		SourceSHA256  string `json:"source_sha256"`
		ConfigSHA256  string `json:"config_sha256"`
		ExitID        string `json:"exit_id"`
		DNSMode       string `json:"dns_mode"`
		DNSProtocol   string `json:"dns_protocol"`
		DNSServer     string `json:"dns_server"`
		DNSPort       int    `json:"dns_port"`
		DNSServerName string `json:"dns_server_name"`
		DNSPath       string `json:"dns_path"`
	}
	if json.Unmarshal([]byte(policy.Metadata()), &metadata) != nil || metadata.SourceSHA256 != owner.expected.SourceSHA256 ||
		metadata.ConfigSHA256 != owner.expected.ConfigSHA256 || metadata.ExitID != owner.expected.ExitID ||
		metadata.DNSServer == "" || metadata.DNSPort < 1 || metadata.DNSPort > 65535 {
		return dnsSelection{}, errors.New("external DNS differs from its original compiled source")
	}
	return dnsSelection{Mode: metadata.DNSMode, Protocol: metadata.DNSProtocol, Host: metadata.DNSServer, Port: metadata.DNSPort, ServerName: metadata.DNSServerName, Path: metadata.DNSPath}, ctx.Err()
}

// The original Linux owner proves the compiled resolver, including Home on a
// captured entry and a standard-store exit's independently saved control.
func proveDesktopRetainedExternalDNS(ctx context.Context, a *app, observed observedConnection, runtimeID string) (dnsProofState, bool) {
	raw, found := desktopExternalRetainedLaunches.Load(a)
	launch, valid := raw.(*desktopNodeLaunch)
	if !found || !valid || launch == nil || launch.external == nil || launch.external.physical == nil || launch.external.physical.Metadata().TargetOS != "linux" {
		return dnsProofState{}, false
	}
	selected, err := capturedDesktopExternalDNSSelection(ctx, launch)
	if err != nil {
		return dnsProofState{Status: "failed", Reason: err.Error()}, true
	}
	result, owned := proveDesktopLinuxNodeDNS(ctx, a, observed, runtimeID, selected)
	if !owned {
		return dnsProofState{Mode: selected.Mode, Host: selected.Host, Status: "failed", Reason: "selected external DNS lost its original retained Linux session"}, true
	}
	return result, true
}

// The retained external owner has already proved a query through its selected
// native DNS router. Observing that proof must not start an ordinary resolver
// query or borrow the authenticated Router-node proof/registry.
func proveDesktopWindowsExternalDNS(ctx context.Context, a *app, observed observedConnection, runtimeID string, selected dnsSelection) (dnsProofState, bool) {
	result := dnsProofState{Mode: selected.Mode, Host: selected.Host, Status: "failed"}
	fail := func(err error) (dnsProofState, bool) {
		result.Reason = err.Error()
		return result, true
	}
	if a == nil {
		return result, false
	}
	raw, exists := desktopExternalRetainedLaunches.Load(a)
	if !exists {
		return result, false
	}
	l, ok := raw.(*desktopNodeLaunch)
	if !ok || l == nil || l.external == nil {
		return fail(errors.New("selected external DNS proof lost its retained runtime"))
	}
	owner := l.external.windows
	if owner == nil {
		return result, false // A different typed platform consumes its own retained proof.
	}
	if ctx == nil || ctx.Err() != nil || owner.app != a || owner.launch != l || l.external.retained != owner {
		return fail(errors.New("selected Windows external DNS proof has no original bounded owner"))
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := owner.enter(ctx); err != nil {
		return fail(err)
	}
	defer func() { owner.gate <- struct{}{} }()
	owner.mu.Lock()
	active := owner.activated && owner.proof != nil
	owner.mu.Unlock()
	revision := desktopOwnedNodeProfileToken(observed.Profile)
	if !active || !observed.Connected || observed.Phase != "connected" || observed.RouterID != l.policyProfileID ||
		runtimeID != l.mode || observed.RuntimeMode != runtimeID ||
		revision != owner.profileToken && revision != owner.persistedToken ||
		[3]bool{observed.Profile.DAITAEnabled, observed.Profile.JumboTUN, observed.Profile.SocksEnabled} != owner.savedOptions ||
		validateDesktopWindowsExternalSource(observed.Profile, l) != nil {
		return fail(errors.New("selected Windows external DNS proof belongs to another observed source or path"))
	}
	wanted, err := expectedDNSSelection(l.external.profile)
	if err != nil || wanted != selected {
		return fail(errors.Join(err, errors.New("selected Windows external DNS policy changed")))
	}
	if _, err := a.readDesktopExternalProof(l); err != nil {
		return fail(err)
	}
	if err := owner.current(true); err != nil {
		return fail(err)
	}
	// Keep source and saved-state validation atomic in the same lock order
	// as CurrentProof; never wait for the source while retaining app.mu.
	l.external.mu.Lock()
	a.mu.Lock()
	current := a.state
	profile, found := a.profileByIDLocked(l.policyProfileID)
	revision = desktopOwnedNodeProfileToken(profile)
	currentPath := found && a.cmd == l.command && current.Connected && current.Phase == "connected" &&
		current.RouterID == observed.RouterID && current.Mode == observed.Mode && current.LogicalMode == observed.LogicalMode &&
		current.RuntimeMode == runtimeID && current.Base == observed.Base &&
		(revision == owner.profileToken || revision == owner.persistedToken) && owner.sourcesCurrentLocked(profile) == nil &&
		[3]bool{profile.DAITAEnabled, profile.JumboTUN, profile.SocksEnabled} == owner.savedOptions &&
		[3]bool{current.DAITA, current.Jumbo, current.Socks} == owner.options
	a.mu.Unlock()
	l.external.mu.Unlock()
	if !currentPath || ctx.Err() != nil {
		return fail(errors.New("selected Windows external DNS proof lost its captured connection during readback"))
	}
	result.Status = "passed"
	result.Reason = "the captured native DNS router proved this selected resolver before public-exit activation; the original external process, Windows TUN and protection remain current"
	return result, true
}

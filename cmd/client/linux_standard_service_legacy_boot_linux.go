//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"syscall"

	"router-vpn/internal/common"
	"router-vpn/internal/mobiletor"
)

// A boot policy selects only a fresh closed guard. These saved revisions do
// not describe a running graph or recreate a prior table/process capability.
type linuxStandardBootPolicy struct {
	Schema           int                        `json:"schema"`
	RuntimeProfileID string                     `json:"runtime_profile_id"`
	Profiles         []linuxStandardBootProfile `json:"profiles"`
}

type linuxStandardBootProfile struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
}

func (p *linuxStandardBootPolicy) clone() *linuxStandardBootPolicy {
	if p == nil {
		return nil
	}
	copy := *p
	copy.Profiles = append([]linuxStandardBootProfile(nil), p.Profiles...)
	return &copy
}

func (p *linuxStandardBootPolicy) validate(profileID string) error {
	if p == nil || p.Schema != 1 || !validProfileID(profileID) || !validProfileID(p.RuntimeProfileID) || len(p.Profiles) < 1 || len(p.Profiles) > common.MultihopPhysicalTraversalDepth+1 || p.Profiles[0].ID != profileID {
		return errors.New("closed boot policy lost its captured profile selection")
	}
	seen := make(map[string]bool, len(p.Profiles))
	for _, profile := range p.Profiles {
		if !validProfileID(profile.ID) || !linuxStandardGenerationHex(profile.Revision) || seen[profile.ID] {
			return errors.New("closed boot policy has an invalid original member")
		}
		seen[profile.ID] = true
	}
	if !seen[p.RuntimeProfileID] {
		return errors.New("closed boot policy omitted its original physical profile")
	}
	return nil
}

// Selection is the strongest saved policy and the intersection of the saved
// LAN choices. Endpoint text/credentials remain in the original private profile
// whose complete revision is captured; boot grants no physical destination.
func (p *linuxStandardBootPolicy) selection(store common.RouterProfileStore, profileID string) (string, bool, error) {
	if err := p.validate(profileID); err != nil {
		return "", false, err
	}
	policy, lan := "off", true
	for _, wanted := range p.Profiles {
		found := false
		for _, profile := range store.Profiles {
			if profile.ID != wanted.ID {
				continue
			}
			original, err := wanted.original(profile)
			if found || err != nil {
				return "", false, errors.New("closed boot policy changed an original profile")
			}
			found = true
			member := desktopOwnedNodeProtectionPolicy(original)
			if member != "off" && member != "on-connect" && member != "always" {
				return "", false, errors.New("closed boot policy has an invalid protection choice")
			}
			if member == "always" || policy == "off" && member == "on-connect" {
				policy = member
			}
			lan = lan && profile.HomeLANAccess
		}
		if !found {
			return "", false, errors.New("closed boot policy lost an original linked profile")
		}
	}
	return policy, lan, nil
}

// A disconnected member can save its own explicit Off preference without
// discarding another member's Always guard. Only that exact policy-only result
// is accepted against the original hash; credentials, graph and LAN cannot move.
func (p linuxStandardBootProfile) original(current common.RouterProfile) (common.RouterProfile, error) {
	if current.ID == p.ID && desktopOwnedNodeProfileToken(current) == p.Revision {
		return current, nil
	}
	if current.ID == p.ID && current.KillSwitchPolicy == "off" && !current.KillSwitch {
		for _, policy := range []string{"", "on-connect", "always"} {
			for _, legacy := range []bool{false, true} {
				before := cloneRouterProfile(current)
				before.KillSwitchPolicy, before.KillSwitch = policy, legacy
				if desktopOwnedNodeProfileToken(before) != p.Revision {
					continue
				}
				after, err := profileProtectionOffResult(before)
				if err == nil && desktopOwnedNodeProfileToken(after) == desktopOwnedNodeProfileToken(current) {
					return before, nil
				}
			}
		}
	}
	return common.RouterProfile{}, errors.New("boot member changed beyond its original explicit Off preference")
}

func (p *linuxStandardBootPolicy) releaseSelection(store common.RouterProfileStore, profileID string) error {
	if p == nil {
		return nil
	}
	if _, _, err := p.selection(store, profileID); err != nil {
		return err
	}
	for _, wanted := range p.Profiles {
		if wanted.ID == profileID {
			continue
		}
		for _, current := range store.Profiles {
			if current.ID == wanted.ID && desktopOwnedNodeProtectionPolicy(current) == "always" {
				return errors.New("selected boot member " + current.ID + " still requires Always protection; turn that member Off before releasing this guard")
			}
		}
	}
	return nil
}

func captureLinuxStandardBootPolicy(store common.RouterProfileStore, profileID, runtimeID string) (*linuxStandardBootPolicy, string, bool, error) {
	if profileID == "" {
		profileID = store.SelectedID
	}
	p := &linuxStandardBootPolicy{Schema: 1}
	seen := map[string]bool{}
	add := func(id string) (common.RouterProfile, error) {
		var result common.RouterProfile
		found := false
		for _, profile := range store.Profiles {
			if profile.ID == id {
				if found || !validProfileID(id) {
					return result, errors.New("boot selection has an ambiguous private profile")
				}
				result, found = profile, true
			}
		}
		if !found {
			return result, errors.New("boot selection lost its original linked profile")
		}
		if !seen[id] {
			p.Profiles = append(p.Profiles, linuxStandardBootProfile{ID: id, Revision: desktopOwnedNodeProfileToken(result)})
			seen[id] = true
		}
		return result, nil
	}
	control, err := add(profileID)
	if err != nil {
		return nil, "", false, err
	}
	if runtimeID == "" {
		runtimeID = control.ID
		if control.MultihopEnabled {
			if len(control.MultihopNodes) > 0 {
				runtimeID = control.MultihopNodes[0].ID
			} else {
				runtimeID = control.MultihopEntryID
			}
		}
	}
	p.RuntimeProfileID = runtimeID
	if _, err = add(runtimeID); err != nil {
		return nil, "", false, err
	}
	if control.MultihopEnabled {
		if len(control.MultihopNodes) > 0 {
			if err = common.ValidateMultihopNodes(control.MultihopNodes); err != nil {
				return nil, "", false, err
			}
			for _, member := range control.MultihopNodes {
				if _, err = add(member.ID); err != nil {
					return nil, "", false, err
				}
			}
		} else {
			if _, err = add(control.MultihopEntryID); err != nil {
				return nil, "", false, err
			}
			if _, err = add(control.MultihopExitID); err != nil {
				return nil, "", false, err
			}
		}
	}
	policy, lan, err := p.selection(store, profileID)
	return p, policy, lan, err
}

// A prior-boot receipt selects the standard policy implementation only. Its
// fields never recreate native ownership; reassert still proves full absence
// and obtains a fresh creator before changing any saved state.
func linuxStandardServiceStandardMarker(body []byte) (bool, error) {
	var row map[string]json.RawMessage
	if err := decodeRelayControlJSON(body, &row); err != nil {
		return false, err
	}
	raw, exists := row["linux_standard_owner"]
	if !exists {
		return false, nil
	}
	var marker legacyExitProtectionMarker
	if err := decodeRelayControlJSON(raw, &marker); err != nil {
		return false, err
	}
	r := marker.Receipt
	validHex := func(value string, size int) bool {
		decoded, err := hex.DecodeString(value)
		return err == nil && len(value) == size && hex.EncodeToString(decoded) == value
	}
	bounded := func(value uint64) bool { return value > 0 && value < 1<<53 }
	if marker.Schema != 1 || !regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString(marker.BootID) ||
		!validHex(r.Session, 32) || !validHex(r.ConfigSHA256, 64) || !validHex(r.BaselineSHA256, 64) || r.Table != "router_vpn_standard_"+r.Session ||
		!bounded(r.NamespaceDevice) || !bounded(r.NamespaceInode) || !bounded(r.TableHandle) || !bounded(r.ChainHandle) || r.CreationGeneration == 0 {
		return false, errors.New("standard boot selection has an invalid prior creation marker")
	}
	var baseline map[string]json.RawMessage
	if err := decodeRelayControlJSON(r.Baseline, &baseline); err != nil || len(baseline) < 5 || len(baseline) > 30 {
		return false, errors.Join(err, errors.New("standard boot selection lost its bounded prior baseline"))
	}
	for key := range baseline {
		handle, err := strconv.ParseUint(key, 10, 64)
		if err != nil || !bounded(handle) || strconv.FormatUint(handle, 10) != key || handle == r.ChainHandle {
			return false, errors.New("standard boot selection has an invalid prior rule identity")
		}
	}
	canonical, err := json.Marshal(baseline)
	digest := sha256.Sum256(canonical)
	if err != nil || hex.EncodeToString(digest[:]) != r.BaselineSHA256 {
		return false, errors.Join(err, errors.New("standard boot selection lost its prior baseline digest"))
	}
	return true, nil
}

// The service retains this exact created helper through deadline expiry. It
// never kills it and assumes its nft child disappeared, nor starts a replacement
// while its original Wait/pidfd and mutation lease remain unresolved.
type linuxStandardServiceLegacyBoot struct {
	command          *exec.Cmd
	pidfd            *os.File
	originalPIDFD    *os.File
	pidInfo          os.FileInfo
	done             chan struct{}
	err              error
	joined, complete bool
}

func (s *linuxStandardService) reassertLegacy(ctx context.Context) error {
	return s.reassertUnmarkedWithObservers(ctx, legacyExitTUNAbsent, mobiletor.ReadDesktopLinuxProtectionAbsence, createLegacyExitBootProtection)
}

// command is constructed only by the fixed production wrapper above. The
// argument is also the explicit real-child test boundary, not a wire input.
func (s *linuxStandardService) startLegacyBoot(ctx context.Context, command *exec.Cmd) error {
	if ctx == nil || ctx.Err() != nil || s.legacyBoot != nil || command == nil {
		return errors.New("legacy boot lost its original bounded child admission")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return errors.New("legacy boot helper requires its original deadline")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	namespace, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || !os.SameFile(namespace, s.namespace) {
		return errors.Join(err, errors.New("legacy boot helper left its original namespace"))
	}
	pidfd := -1
	command.SysProcAttr = &syscall.SysProcAttr{PidFD: &pidfd}
	if err = command.Start(); err != nil {
		return err
	}
	owner := &linuxStandardServiceLegacyBoot{command: command, done: make(chan struct{})}
	s.legacyBoot = owner
	if pidfd >= 0 {
		owner.pidfd = os.NewFile(uintptr(pidfd), "original-legacy-boot-helper")
		owner.originalPIDFD = owner.pidfd
		owner.pidInfo, err = owner.pidfd.Stat()
	}
	go func() { owner.err = command.Wait(); close(owner.done) }()
	if owner.pidfd == nil || err != nil {
		return errors.Join(err, errors.New("legacy boot helper creation lost its original pidfd"))
	}
	return nil
}

func (s *linuxStandardService) joinLegacyBoot(ctx context.Context) error {
	owner := s.legacyBoot
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("legacy boot has no live original completion request")
	}
	if owner.complete {
		return owner.err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-owner.done:
	}
	if owner.pidfd == nil || owner.pidfd != owner.originalPIDFD || owner.pidInfo == nil {
		return errors.New("legacy boot completion changed its original child descriptor")
	}
	actual, err := owner.pidfd.Stat()
	if err != nil || !os.SameFile(actual, owner.pidInfo) {
		return errors.Join(err, errors.New("legacy boot completion changed its original child identity"))
	}
	if err := legacyExitPIDFDRetired(owner.pidfd); err != nil {
		return err
	}
	owner.joined = true
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	namespace, err := os.Stat("/proc/thread-self/ns/net")
	if err != nil || !os.SameFile(namespace, s.namespace) {
		return errors.Join(err, errors.New("legacy boot join left its original namespace"))
	}
	// Python passes its original mutation descriptor to nft. Acquiring this
	// same lock proves no still-running mutation child retains that authority.
	lease, err := acquireLegacyExitMutationLease(ctx, s.root)
	if err != nil {
		return errors.Join(owner.err, err)
	}
	defer lease.Close()
	if err = lease.Current(); err != nil {
		return err
	}
	if err = owner.pidfd.Close(); err != nil {
		return err
	}
	owner.complete = true
	return errors.Join(owner.err, ctx.Err())
}

package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/routechoice"
)

type speedLabRequest struct {
	preparedExternal       *speedLabExternalPreparation
	preparedMultihop       *speedLabMultihopPreparation
	Scope                  string            `json:"scope,omitempty"`
	Topology               string            `json:"topology,omitempty"`
	NodeID                 string            `json:"node_id,omitempty"`
	EntryID                string            `json:"entry_id,omitempty"`
	EntryMode              string            `json:"entry_mode,omitempty"`
	ExitID                 string            `json:"exit_id,omitempty"`
	Mode                   string            `json:"mode,omitempty"`
	Base                   string            `json:"base,omitempty"`
	ExitMode               string            `json:"exit_mode,omitempty"`
	Execution              string            `json:"execution,omitempty"`
	ComparisonRequestID    string            `json:"comparison_request_id,omitempty"`
	CustomLayers           []string          `json:"custom_layers,omitempty"`
	CustomTransports       []string          `json:"custom_transports,omitempty"`
	DurationMode           string            `json:"duration_mode,omitempty"`
	MinSeconds             float64           `json:"min_seconds,omitempty"`
	MaxSeconds             float64           `json:"max_seconds,omitempty"`
	DAITA                  *bool             `json:"daita,omitempty"`
	Jumbo                  *bool             `json:"jumbo,omitempty"`
	RequireEncrypted       *bool             `json:"require_encrypted,omitempty"`
	RequireObfuscation     *bool             `json:"require_obfuscation,omitempty"`
	ExpectedSelectedNodeID string            `json:"expected_selected_node_id,omitempty"`
	ExpectedProfileTokens  map[string]string `json:"expected_profile_tokens,omitempty"`
}

type speedLabPath struct {
	StandardExitID      string              `json:"standard_exit_id,omitempty"`
	Scope               string              `json:"scope"`
	Topology            string              `json:"topology"`
	Temporary           bool                `json:"temporary"`
	NodeID              string              `json:"node_id,omitempty"`
	NodeName            string              `json:"node_name,omitempty"`
	EntryID             string              `json:"entry_id,omitempty"`
	EntryName           string              `json:"entry_name,omitempty"`
	EntryMode           string              `json:"entry_mode,omitempty"`
	ExitID              string              `json:"exit_id,omitempty"`
	ExitName            string              `json:"exit_name,omitempty"`
	RequestedMode       string              `json:"requested_mode,omitempty"`
	RuntimeMode         string              `json:"runtime_mode,omitempty"`
	LogicalMode         string              `json:"logical_mode,omitempty"`
	CustomTransports    []string            `json:"custom_transports,omitempty"`
	Base                string              `json:"base,omitempty"`
	ExitMode            string              `json:"exit_mode,omitempty"`
	Execution           string              `json:"execution,omitempty"`
	Comparison          *routechoice.Result `json:"comparison,omitempty"`
	LastNodeMeasurement string              `json:"last_node_measurement,omitempty"`
	ExternalMeasurement string              `json:"external_measurement,omitempty"`
	ExternalProtocol    string              `json:"external_protocol,omitempty"`
	StartedAt           time.Time           `json:"started_at,omitempty"`
	Description         string              `json:"description"`
}

type speedLabPathIdentity struct {
	Tracker               *sessionTracker
	Standard              speedLabStandardServiceIdentity
	SessionID             string
	StateToken            string
	RouterID              string
	Graph                 activeMultihopGraph
	GraphOK               bool
	Imported              *nativeMultihopRuntime
	Ordered               *nativeMultihopRuntime
	orderedLocalSource    *desktopOrderedPerformanceSource
	orderedOriginalSource *desktopSelectedPerformanceSource
	ImportedOpenVPN       *nativeMultihopRuntime
	Command               *exec.Cmd
	Network               string
	ProfileToken          string
	EntryToken            string
	External              *desktopNodeLaunch
	ExternalSession       string
	Tor                   *desktopNodeLaunch
	TorSession            string
	TorEntry              *desktopTorPredecessorCapture
	Node                  *desktopNodeLaunch
	NodeSession           string
	NodeSource            string
	Linux                 *desktopLinuxNodePath
	Execution             string
	Options               [3]bool
}

type speedLabTemporarySnapshot struct {
	Profiles common.RouterProfileStore
	State    state
	Runtime  *exec.Cmd
	Plan     speedLabRestorePlan
	Owner    *speedLabTemporaryOwner
}

func captureSpeedLabIdentity(a *app) (speedLabPathIdentity, speedLabPath, error) {
	return captureSpeedLabIdentityContext(context.Background(), a)
}

func captureSpeedLabIdentityContext(ctx context.Context, a *app) (speedLabPathIdentity, speedLabPath, error) {
	if identity, path, handled, err := captureStandardServiceSpeedLabCallerContext(ctx, a); handled {
		return identity, path, err
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return speedLabPathIdentity{}, speedLabPath{}, fmt.Errorf("Speed Lab identity app observation: %w", err)
	}
	st, command := a.state, a.cmd
	profile, profileOK := a.profileByIDLocked(strings.TrimSpace(st.RouterID))
	profile = cloneRouterProfile(profile)
	a.mu.Unlock()
	if !st.Connected || strings.TrimSpace(st.Phase) != "connected" {
		return speedLabPathIdentity{}, speedLabPath{}, errors.New("Speed Lab current-path test requires a stable connected VPN; choose system-direct or a temporary test path while disconnected")
	}
	tracker, session, err := measurementSessionContext(ctx, a, nil)
	if err != nil {
		return speedLabPathIdentity{}, speedLabPath{}, fmt.Errorf("Speed Lab identity session observation: %w", err)
	}
	if session.ID == "" || !session.Connected || session.Phase != "connected" || session.PathProof != "passed" || strings.TrimSpace(st.RouterID) == "" || session.RouterID != st.RouterID {
		return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Speed Lab path identity is unavailable or disagrees with the session tracker")
	}
	if !profileOK {
		return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Speed Lab node disappeared")
	}
	graph, graphOK := getActiveMultihopGraph(a)
	if st.Mode == "multihop" && !graphOK {
		return speedLabPathIdentity{}, speedLabPath{}, errors.New("active multihop graph identity is unavailable")
	}
	var network string
	var imported, ordered *nativeMultihopRuntime
	if st.Mode == "multihop" && graphOK && (graph.ImportedEntry || graph.ChainNodes > 0) {
		imported, err = capturedNativeMultihopRuntimeContext(ctx, a, command, graph)
		if err == nil {
			network = imported.network
			if graph.ChainNodes > 0 {
				ordered, imported = imported, nil
			}
		}
	} else {
		network, err = physicalNetworkIdentityContext(ctx)
	}
	if err != nil {
		return speedLabPathIdentity{}, speedLabPath{}, fmt.Errorf("Speed Lab identity physical-network capture: %w", err)
	}
	identity := speedLabPathIdentity{Tracker: tracker, SessionID: session.ID, StateToken: mtuStateSnapshotToken(st), RouterID: st.RouterID, Graph: graph, GraphOK: graphOK && st.Mode == "multihop", Imported: imported, Ordered: ordered, Command: command, Network: network, ProfileToken: liveMeasurementProfileToken(profile), Options: [3]bool{st.DAITA, st.Jumbo, st.Socks}}
	if identity.Network == "" {
		return speedLabPathIdentity{}, speedLabPath{}, errors.New("Speed Lab cannot capture the current physical network")
	}
	linuxPath, retainedLinux, err := captureDesktopLinuxNodePath(ctx, a, command)
	if err != nil {
		return speedLabPathIdentity{}, speedLabPath{}, err
	}
	if retainedLinux {
		if linuxPath == nil {
			return speedLabPathIdentity{}, speedLabPath{}, errors.New("Speed Lab lost its retained Linux path capture")
		}
		identity.Linux = linuxPath
		identity.ProfileToken = desktopOwnedNodeProfileToken(profile)
	}
	path := speedLabPath{Scope: "current", Topology: "router", NodeID: profile.ID, NodeName: profile.Name, RuntimeMode: st.RuntimeMode, LogicalMode: st.LogicalMode, Base: st.Base, Description: "actual currently connected AI-Board-VPN path; mutable selection is not used as path proof"}
	if st.RuntimeMode == "custom" {
		path.CustomTransports = cloneStrings(profile.CustomTransports)
	}
	if strings.EqualFold(profile.NodeKind, "external") || profile.External != nil {
		path.Topology = "external"
		if profile.External != nil {
			path.ExternalProtocol = profile.External.Protocol
		}
	}
	if identity.Linux != nil {
		if identity.GraphOK || st.Mode == "external-node" || profile.External != nil || strings.EqualFold(profile.NodeKind, "external") {
			return speedLabPathIdentity{}, speedLabPath{}, errors.New("Speed Lab Linux path conflicts with another selected topology")
		}
		path.Description = "actual retained Linux Router path with original activation, process, source, selected DNS and current TUN proof"
	} else if st.Mode == "multihop" {
		path.Topology = "multihop"
		path.EntryID, path.ExitID = graph.EntryID, graph.ExitID
		path.EntryMode = graph.EntryMode
		path.Base, path.ExitMode, path.StartedAt, path.Execution = graph.Base, graph.ExitMode, graph.Started, graph.Execution
		identity.ImportedOpenVPN, err = captureDesktopImportedOpenVPNRuntime(ctx, a, command, graph)
		if err != nil {
			return speedLabPathIdentity{}, speedLabPath{}, err
		}
		if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
			return speedLabPathIdentity{}, speedLabPath{}, err
		}
		entry, entryOK := a.profileByIDLocked(graph.EntryID)
		if entryOK {
			path.EntryName = entry.Name
			identity.EntryToken = liveMeasurementProfileToken(entry)
		}
		if exit, ok := a.profileByIDLocked(graph.ExitID); ok {
			path.ExitName = exit.Name
		}
		a.mu.Unlock()
		if !entryOK {
			return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Speed Lab entry disappeared")
		}
	} else if st.Mode == "external-node" {
		if raw, exists := lookupDesktopNativeLaunch(a); exists {
			launch, ok := raw.(*desktopNodeLaunch)
			if !ok || launch == nil || launch.command != command || desktopExternalPathProfileID(launch) != profile.ID {
				return speedLabPathIdentity{}, speedLabPath{}, errors.New("active external Speed Lab runtime owner changed")
			}
			if launch.tor != nil {
				if launch.external != nil || profile.External == nil || !desktopTorProtocol(profile.External.Protocol) || !desktopTorRuntimeID(st.RuntimeMode) || launch.mode != st.RuntimeMode || desktopTorProfileRuntime(profile) != st.RuntimeMode {
					return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Tor Speed Lab owner belongs to a different path")
				}
				proof, err := a.readDesktopTorProofContext(ctx, launch)
				if err != nil {
					return speedLabPathIdentity{}, speedLabPath{}, fmt.Errorf("Speed Lab identity Tor-proof capture: %w", err)
				}
				identity.Tor, identity.TorSession, identity.Execution = launch, proof.SessionID, desktopTorExecution(proof.Policy.Execution)
				identity.TorEntry = launch.tor.predecessor
				if entry := identity.TorEntry; entry != nil {
					path.EntryID, path.EntryName, path.EntryMode = entry.entry.ID, entry.entry.Name, entry.mode
					if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
						return speedLabPathIdentity{}, speedLabPath{}, err
					}
					current, exists := a.profileByIDLocked(entry.entry.ID)
					identity.EntryToken = liveMeasurementProfileToken(current)
					a.mu.Unlock()
					if !exists {
						return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Tor Speed Lab Router entry disappeared")
					}
				}
				path.Execution, path.ExitID, path.ExitName = identity.Execution, profile.ID, profile.Name
				path.StartedAt = launch.tor.started
				path.Description = "actual captured Tor path with owned Tor exit, selected DNS and interface proof"
			} else {
				if launch.external == nil || launch.external.standard == nil && profile.External != nil && desktopTorProtocol(profile.External.Protocol) {
					return speedLabPathIdentity{}, speedLabPath{}, errors.New("active external Speed Lab runtime has no matching proof owner")
				}
				proof, err := a.readDesktopExternalProofContext(ctx, launch)
				if err != nil {
					return speedLabPathIdentity{}, speedLabPath{}, err
				}
				identity.External, identity.ExternalSession, identity.Execution = launch, proof.SessionID, proof.Execution
				path.Execution, path.ExitID, path.ExitName = proof.Execution, profile.ID, profile.Name
				if selected := launch.external.standard; selected != nil {
					path.Topology, path.StandardExitID, path.ExitID, path.ExitName = "external", selected.exit.ID, selected.exit.ID, selected.exit.Name
					path.ExternalProtocol = selected.exit.Protocol
					path.Description = "actual retained standard exit with its original saved credentials, policy profile, selected DNS and native path proof"
				}
				path.StartedAt = launch.external.started
				if !launch.external.direct {
					path.EntryID, path.EntryName = launch.external.entry.ID, launch.external.entry.Name
					path.EntryMode = launch.external.profile.MultihopEntryMode
					if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
						return speedLabPathIdentity{}, speedLabPath{}, err
					}
					entry, ok := a.profileByIDLocked(path.EntryID)
					a.mu.Unlock()
					if !ok {
						return speedLabPathIdentity{}, speedLabPath{}, errors.New("active external Speed Lab entry disappeared")
					}
					identity.EntryToken = liveMeasurementProfileToken(entry)
				}
			}
		} else if profile.External != nil && desktopTorProtocol(profile.External.Protocol) {
			return speedLabPathIdentity{}, speedLabPath{}, errors.New("active Tor Speed Lab path has no captured native owner")
		}
	} else if raw, exists := lookupDesktopNativeLaunch(a); exists {
		launch, ok := raw.(*desktopNodeLaunch)
		if ok && launch != nil && (launch.ownedNode != nil || launch.pairedNode != nil) {
			proof, err := a.readDesktopRouterReadyContext(ctx, launch, false)
			if err != nil || launch.command != command || launch.profileID != profile.ID || launch.external != nil || launch.tor != nil {
				return speedLabPathIdentity{}, speedLabPath{}, errors.Join(err, errors.New("active Router Speed Lab path lost its exact native owner"))
			}
			identity.Node, identity.NodeSession, identity.NodeSource = launch, proof.SessionID, proof.SourceSHA256
			identity.ProfileToken = desktopOwnedNodeProfileToken(profile)
			path.Description = "actual captured native Router path with selected DNS, source, process and interface proof"
		}
	}
	if err := validateSpeedLabIdentityContext(ctx, a, identity); err != nil {
		return speedLabPathIdentity{}, speedLabPath{}, fmt.Errorf("Speed Lab identity revalidation: %w", err)
	}
	return identity, path, nil
}

func validateSpeedLabIdentity(a *app, identity speedLabPathIdentity) error {
	return validateSpeedLabIdentityContext(context.Background(), a, identity)
}

func validateSpeedLabIdentityContext(ctx context.Context, a *app, identity speedLabPathIdentity) error {
	if identity.GraphOK && identity.Graph.ChainNodes > 0 || identity.Ordered != nil {
		if !identity.GraphOK || identity.Graph.ChainNodes < 2 || identity.Ordered == nil || identity.Imported != nil || identity.ImportedOpenVPN != nil || identity.Standard != nil || identity.External != nil || identity.Node != nil || identity.Tor != nil || identity.TorEntry != nil || identity.Linux != nil {
			return errors.New("Speed Lab ordered identity changed topology")
		}
		owner, err := capturedNativeMultihopRuntimeContext(ctx, a, identity.Command, identity.Graph)
		if err != nil || owner != identity.Ordered || owner.launch.chain == nil || !a.nativeMultihopProofOwnerCurrentContext(ctx, owner.selection, identity.Command) {
			return errors.Join(err, errors.New("Speed Lab ordered owner changed"))
		}
	}

	if identity.Imported != nil && (!identity.GraphOK || !identity.Graph.ImportedEntry || identity.External != nil || identity.Tor != nil || identity.Node != nil || identity.Linux != nil) {
		return errors.New("Speed Lab imported identity belongs to another topology")
	}
	if identity.GraphOK && identity.Graph.ImportedEntry {
		owner, exists := nativeMultihopOwners.Load(a)
		if !exists || identity.Imported == nil || owner != identity.Imported {
			return errors.New("Speed Lab imported runtime owner changed")
		}
	}
	if identity.ImportedOpenVPN != nil && (!identity.GraphOK || !identity.Graph.ImportedEntry || identity.Graph.EntryMode != "openvpn" || identity.External != nil || identity.Tor != nil || identity.Node != nil || identity.Linux != nil) {
		return errors.New("Speed Lab imported OpenVPN identity belongs to another topology")
	}
	if identity.Standard != nil {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		return identity.Standard.current(ctx, a, identity)
	}
	if identity.External != nil && (identity.External.external == nil || identity.External.tor != nil || identity.Tor != nil) ||
		identity.Tor != nil && (identity.Tor.tor == nil || identity.Tor.external != nil || identity.GraphOK || identity.TorEntry != identity.Tor.tor.predecessor || (identity.TorEntry == nil) != (identity.EntryToken == "")) ||
		identity.Node != nil && (identity.Node.ownedNode == nil && identity.Node.pairedNode == nil || identity.Node.external != nil || identity.Node.tor != nil || identity.External != nil || identity.Tor != nil || identity.GraphOK) {
		return errors.New("Speed Lab identity mixes incompatible native path owners")
	}
	if identity.Linux != nil && (identity.External != nil || identity.Tor != nil || identity.TorEntry != nil || identity.Node != nil || identity.GraphOK) {
		return errors.New("Speed Lab identity mixes its retained Linux path with another native owner")
	}
	if identity.Tracker == nil {
		return errors.New("Speed Lab lost its original session tracker")
	}
	_, session, err := measurementSessionContext(ctx, a, identity.Tracker)
	if err != nil {
		return fmt.Errorf("session observation: %w", err)
	}
	if identity.SessionID == "" || session.ID != identity.SessionID || !session.Connected || session.Phase != "connected" || session.PathProof != "passed" || session.RouterID != identity.RouterID {
		return errors.New("Speed Lab result became stale because the VPN session/path changed")
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return fmt.Errorf("app observation: %w", err)
	}
	st, command := a.state, a.cmd
	profile, profileOK := a.profileByIDLocked(identity.RouterID)
	profileToken := liveMeasurementProfileToken(profile)
	if identity.Node != nil || identity.Linux != nil {
		profileToken = desktopOwnedNodeProfileToken(profile)
	}
	entryID := identity.Graph.EntryID
	if identity.External != nil {
		entryID = identity.External.external.entry.ID
	}
	if identity.TorEntry != nil {
		entryID = identity.TorEntry.entry.ID
	}
	entry, entryOK := a.profileByIDLocked(entryID)
	entryToken := liveMeasurementProfileToken(entry)
	a.mu.Unlock()
	if !st.Connected || st.RouterID != identity.RouterID || mtuStateSnapshotToken(st) != identity.StateToken || command != identity.Command || [3]bool{st.DAITA, st.Jumbo, st.Socks} != identity.Options {
		return errors.New("Speed Lab result became stale because the active node/mode/base changed")
	}
	if !profileOK || profileToken != identity.ProfileToken || identity.EntryToken != "" && (!entryOK || entryToken != identity.EntryToken) {
		return errors.New("Speed Lab result became stale because the captured node policy or credentials changed")
	}
	var network string
	if identity.Ordered != nil {
		network, err = identity.Ordered.physicalNetworkContext(ctx)
	} else if identity.Imported != nil {
		network, err = identity.Imported.physicalNetworkContext(ctx)
	} else {
		network, err = physicalNetworkIdentityContext(ctx)
	}
	if err != nil {
		return fmt.Errorf("physical-network observation: %w", err)
	}
	if identity.Network == "" || network != identity.Network {
		return errors.New("Speed Lab result became stale because the physical network changed")
	}
	if identity.GraphOK {
		current, ok := getActiveMultihopGraph(a)
		if !ok || !sameActiveMultihopGraph(current, identity.Graph) {
			return errors.New("Speed Lab result became stale because the launched multihop graph changed")
		}
		if current.ImportedEntry {
			owner, err := capturedNativeMultihopRuntimeContext(ctx, a, identity.Command, current)
			if err != nil || identity.Imported == nil || owner != identity.Imported ||
				!a.nativeMultihopProofOwnerCurrentContext(ctx, owner.selection, identity.Command) {
				return errors.Join(err, errors.New("Speed Lab imported runtime owner changed"))
			}
		}
		if current.ImportedEntry && current.EntryMode == "openvpn" {
			if err := validateDesktopImportedOpenVPNRuntime(ctx, a, identity.ImportedOpenVPN); err != nil {
				return err
			}
		}
	}
	if identity.External != nil {
		current, exists := lookupDesktopNativeLaunch(a)
		if !exists || current != identity.External {
			return errors.New("Speed Lab result became stale because the native external owner changed")
		}
		proof, err := a.readDesktopExternalProofContext(ctx, identity.External)
		if err != nil {
			return err
		}
		if proof.SessionID != identity.ExternalSession || proof.Execution != identity.Execution {
			return errors.New("Speed Lab result belongs to a different external execution")
		}
	}
	if identity.Tor != nil {
		current, exists := lookupDesktopNativeLaunch(a)
		if !exists || current != identity.Tor || identity.Tor.command != identity.Command || identity.Tor.profileID != identity.RouterID {
			return errors.New("Speed Lab result became stale because the native Tor owner changed")
		}
		proof, err := a.readDesktopTorProofContext(ctx, identity.Tor)
		if err != nil {
			return fmt.Errorf("Tor-proof observation: %w", err)
		}
		if identity.TorSession == "" || proof.SessionID != identity.TorSession || identity.Execution == "" || identity.Execution != desktopTorExecution(proof.Policy.Execution) {
			return errors.New("Speed Lab result belongs to a different Tor execution")
		}
	}
	if identity.Node != nil {
		if raw, exists := lookupDesktopNativeLaunch(a); !exists || raw != identity.Node || identity.Node.command != identity.Command || identity.Node.profileID != identity.RouterID {
			return errors.New("Speed Lab result belongs to a replacement native Router process")
		}
		proof, err := a.readDesktopRouterReadyContext(ctx, identity.Node, false)
		if err != nil || proof.SessionID != identity.NodeSession || proof.SourceSHA256 != identity.NodeSource || identity.NodeSession == "" || identity.NodeSource == "" {
			return errors.Join(err, errors.New("Speed Lab result belongs to a changed native Router source"))
		}
	}
	// A complete ordered graph retains its original typed native owner instead
	// of a single-node Linux identity. Recheck that exact command and graph.
	if identity.Ordered != nil {
		current, err := capturedNativeMultihopRuntimeContext(ctx, a, identity.Command, identity.Graph)
		if err != nil || current != identity.Ordered {
			return errors.Join(err, errors.New("Speed Lab ordered owner changed"))
		}
		return ctx.Err()
	}
	if identity.Imported != nil && identity.Imported.launch != nil && identity.Imported.launch.importedPlatform != nil {
		if identity.Linux != nil {
			return errors.New("Speed Lab imported graph cannot replace its original identity with a single-node path")
		}
		return identity.Imported.launch.importedPlatform.Current(ctx)
	}
	return errors.Join(validateDesktopLinuxNodePath(ctx, a, identity.Linux), ctx.Err())
}

func (a *app) speedLabSnapshotTemporary() (speedLabTemporarySnapshot, error) {
	return a.speedLabSnapshotTemporaryContext(context.Background())
}

func (a *app) speedLabSnapshotTemporaryContext(ctx context.Context) (speedLabTemporarySnapshot, error) {
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return speedLabTemporarySnapshot{}, err
	}
	snapshot := speedLabTemporarySnapshot{Profiles: cloneRouterProfileStore(a.profiles), State: a.state, Runtime: a.cmd}
	a.mu.Unlock()
	plan, err := a.speedLabCaptureRestorePlanContext(ctx, snapshot)
	if err != nil {
		return speedLabTemporarySnapshot{}, err
	}
	snapshot.Plan = plan
	return snapshot, nil
}

func (a *app) speedLabWriteStore(store common.RouterProfileStore) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.profileLoad != nil && !a.profileLoad.Finished {
		return errProfileLoadPending
	}
	body, err := marshalPrivateProfiles(store, a.profileLoad)
	if err != nil {
		return err
	}
	return atomicWritePrivate(a.cfg.ProfilesFile, append(body, '\n'))
}

func (a *app) speedLabRestoreTemporary(snapshot speedLabTemporarySnapshot) error {
	return a.speedLabRestoreWith(snapshot, speedLabRestoreActions{stop: a.speedLabStopRuntime, restartContext: a.speedLabRestartPlanContext, persist: a.speedLabWriteStore, network: physicalNetworkIdentity})
}

func speedLabProfileOverrides(profile common.RouterProfile, q speedLabRequest) common.RouterProfile {
	p := cloneRouterProfile(profile)
	if len(q.CustomTransports) != 0 {
		p.CustomTransports = cloneStrings(q.CustomTransports)
		p.CustomLayers = nil
	} else if len(q.CustomLayers) != 0 {
		p.CustomLayers = cloneStrings(q.CustomLayers)
		p.CustomTransports = nil
	}
	if base := normalizeBase(q.Base); base == "wg" || base == "awg" {
		p.BaseTunnel = base
	}
	if q.RequireEncrypted != nil {
		p.AutoRequireEncrypted = *q.RequireEncrypted
	}
	if q.RequireObfuscation != nil {
		p.AutoRequireObfuscation = *q.RequireObfuscation
	}
	if q.DAITA != nil {
		p.DAITAEnabled = *q.DAITA
	}
	if q.Jumbo != nil {
		p.JumboTUN = *q.Jumbo
	}
	return p
}

func (a *app) previewSpeedLabTemporaryProfile(nodeID string, q speedLabRequest) (common.RouterProfile, error) {
	return a.previewSpeedLabTemporaryProfileContext(context.Background(), nodeID, q)
}

func (a *app) previewSpeedLabTemporaryProfileContext(ctx context.Context, nodeID string, q speedLabRequest) (common.RouterProfile, error) {
	nodeID = strings.TrimSpace(nodeID)
	if !validProfileID(nodeID) {
		return common.RouterProfile{}, errors.New("temporary Speed Lab path requires a valid linked node id")
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return common.RouterProfile{}, err
	}
	profile, ok := a.profileByIDLocked(nodeID)
	profile = cloneRouterProfile(profile)
	a.mu.Unlock()
	if !ok {
		return common.RouterProfile{}, errors.New("temporary Speed Lab node is not linked")
	}
	return speedLabProfileOverrides(profile, q), nil
}

func (a *app) applySpeedLabTemporaryProfile(nodeID string, q speedLabRequest) (common.RouterProfile, error) {
	nodeID = strings.TrimSpace(nodeID)
	if !validProfileID(nodeID) {
		return common.RouterProfile{}, errors.New("temporary Speed Lab path requires a valid linked node id")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.profiles.Profiles {
		if a.profiles.Profiles[i].ID != nodeID {
			continue
		}
		a.profiles.Profiles[i] = speedLabProfileOverrides(a.profiles.Profiles[i], q)
		a.profiles.SelectedID = nodeID
		if q.DAITA != nil {
			a.state.DAITA = *q.DAITA
		}
		if q.Jumbo != nil {
			a.state.Jumbo = *q.Jumbo
		}
		a.state.RouterID = nodeID
		return cloneRouterProfile(a.profiles.Profiles[i]), nil
	}
	return common.RouterProfile{}, errors.New("temporary Speed Lab node is not linked")
}

func waitForSpeedLabConnectedIdentity(a *app, timeout time.Duration) (speedLabPathIdentity, error) {
	ctx, cancel := context.WithTimeout(a.connectionOperationContextOrBackground(), timeout)
	defer cancel()
	var lastObservation error
	for ctx.Err() == nil {
		identity, _, err := captureSpeedLabIdentityContext(ctx, a)
		if err == nil {
			return identity, nil
		}
		if ctx.Err() != nil {
			// A final capture may meet cancellation at its first lock rather
			// than reaching the observation that kept the path unavailable.
			// Keep both failures without accumulating every retry.
			lastObservation = errors.Join(lastObservation, err)
		} else {
			lastObservation = err
		}
		if opErr := a.checkConnectionOperation(); opErr != nil {
			return speedLabPathIdentity{}, errors.Join(opErr, lastObservation)
		}
		select {
		case <-ctx.Done():
			return speedLabPathIdentity{}, errors.Join(ctx.Err(), lastObservation)
		case <-time.After(50 * time.Millisecond):
		}
	}
	return speedLabPathIdentity{}, errors.Join(ctx.Err(), lastObservation, errors.New("temporary Speed Lab path connected but typed path proof did not become current"))
}

func (a *app) startSpeedLabRouterPath(q speedLabRequest) (path speedLabPath, resultErr error) {
	defer func() { resultErr = errors.Join(resultErr, a.speedLabCheckLaunchedRuntime()) }()
	profile, err := a.applySpeedLabTemporaryProfile(q.NodeID, q)
	if err != nil {
		return speedLabPath{}, err
	}
	if strings.EqualFold(profile.NodeKind, "external") || profile.External != nil {
		return speedLabPath{}, errors.New("choose topology=external for an external custom node")
	}
	mode := strings.ToLower(strings.TrimSpace(q.Mode))
	if mode == "" {
		mode = "smart-auto"
	}
	base := normalizeBase(q.Base)
	if base == "auto" {
		base = ""
	}
	var runtimeID, actualBase, logical string
	switch mode {
	case "smart-auto":
		result, runErr := a.runSmartStrategy()
		if runErr != nil {
			return speedLabPath{}, runErr
		}
		runtimeID, logical = result.RuntimeMode, "smart-auto"
		a.mu.Lock()
		actualBase = a.state.Base
		a.mu.Unlock()
	case "auto":
		result, runErr := a.runAutoStrategy("auto")
		if runErr != nil {
			return speedLabPath{}, runErr
		}
		runtimeID, logical = result.RuntimeMode, "auto"
		a.mu.Lock()
		actualBase = a.state.Base
		a.mu.Unlock()
	case "custom":
		var result strategyResult
		var runErr error
		if len(q.CustomTransports) != 0 {
			result, runErr = a.runOrderedCustomStrategy(q.CustomTransports)
		} else {
			result, runErr = a.runCustomStrategy(q.CustomLayers)
		}
		if runErr != nil {
			return speedLabPath{}, runErr
		}
		runtimeID, logical = result.RuntimeMode, "custom"
		a.mu.Lock()
		actualBase = a.state.Base
		a.mu.Unlock()
	default:
		sessionTrackerFor(a).declareRequest("speed-lab:"+mode, base)
		used, runErr := a.startLogicalMode(mode, base)
		if runErr != nil {
			return speedLabPath{}, runErr
		}
		runtimeID, actualBase, logical = used.RuntimeID, used.Base, mode
		a.mu.Lock()
		a.state.LogicalMode = logical
		a.state.RuntimeMode = runtimeID
		if actualBase != "native" && actualBase != "auto" {
			a.state.Base = actualBase
		}
		a.state.RouterID = profile.ID
		a.state.Connected = true
		a.state.Phase = "connected"
		a.mu.Unlock()
	}
	if _, err := waitForSpeedLabConnectedIdentity(a, 2500*time.Millisecond); err != nil {
		return speedLabPath{}, err
	}
	path = speedLabPath{Scope: "temporary", Topology: "router", Temporary: true, NodeID: profile.ID, NodeName: profile.Name, RequestedMode: mode, RuntimeMode: runtimeID, LogicalMode: logical, Base: actualBase, Description: "temporary AI-Board-VPN path; linked-node selection and profile settings are restored after the test"}
	if runtimeID == "custom" {
		path.CustomTransports = cloneStrings(profile.CustomTransports)
	}
	return path, nil
}

func (a *app) resolveSpeedLabMultihop(q speedLabRequest, control common.RouterProfile, profiles []common.RouterProfile) (multihopSelection, error) {
	request := multihopConnectRequest{EntryID: q.EntryID, ExitID: q.ExitID, Base: q.Base, EntryMode: q.EntryMode, ExitMode: q.ExitMode, Execution: q.Execution}
	if runtime.GOOS == "linux" && !retainedNativeMultihopSelected() {
		return resolveMultihopSelection(control, profiles, request)
	}
	if retainedNativeMultihopSelected() {
		return resolveNativeMultihopSelection(control, profiles, request)
	}
	return multihopSelection{}, errors.New("temporary desktop multihop Speed Lab is unavailable on this platform")
}

func (a *app) startSpeedLabMultihopPath(q speedLabRequest) (speedLabPath, error) {
	if prepared := q.preparedMultihop; prepared != nil {
		selection, err := prepared.apply(prepared.caller, a, q)
		if err != nil {
			return speedLabPath{}, err
		}
		return a.startSpeedLabMultihopSelection(selection, q)
	}
	// The visible complete-profile selection owns the raw entry default. The
	// temporary hop's own saved graph is a different preference and must not
	// become the default merely because it becomes the temporary policy owner.
	a.mu.Lock()
	selected, _ := a.profileByIDLocked(a.profiles.SelectedID)
	selected = cloneRouterProfile(selected)
	entry, _ := a.profileByIDLocked(strings.TrimSpace(q.EntryID))
	imported := entry.External != nil || entry.NodeKind == "external"
	a.mu.Unlock()
	if imported {
		return speedLabPath{}, errors.New("temporary imported entry requires its prepared native graph before the previous VPN is suspended")
	}
	entryProfile, err := a.applySpeedLabTemporaryProfile(q.EntryID, q)
	if err != nil {
		return speedLabPath{}, err
	}
	a.mu.Lock()
	profiles := cloneRouterProfileStore(a.profiles).Profiles
	a.mu.Unlock()
	sel, err := a.resolveSpeedLabTemporaryMultihop(q, selected, entryProfile, profiles)
	if err != nil {
		return speedLabPath{}, err
	}
	return a.startSpeedLabMultihopSelection(sel, q)
}

func (a *app) resolveSpeedLabTemporaryMultihop(q speedLabRequest, selected, entryProfile common.RouterProfile, profiles []common.RouterProfile) (multihopSelection, error) {
	if entryProfile.External != nil || entryProfile.NodeKind == "external" {
		final, exists := profileByID(profiles, strings.TrimSpace(q.ExitID))
		if !exists {
			return multihopSelection{}, errors.New("temporary imported entry requires its independently paired final")
		}
		control := cloneRouterProfile(final)
		// Only the visible complete profile supplies an omitted selection. The
		// final's own saved graph must not silently replace that selection.
		control.MultihopEntryMode, control.MultihopExecution = selected.MultihopEntryMode, selected.MultihopExecution
		selection, err := a.resolveSpeedLabMultihop(q, control, profiles)
		if err != nil {
			return selection, err
		}
		selection.Control = cloneRouterProfile(final)
		return selection, nil
	}
	mode, base, err := resolveNativeMultihopEntryMode(selected, entryProfile, q.EntryMode, q.Base)
	if err != nil {
		return multihopSelection{}, err
	}
	control := cloneRouterProfile(entryProfile)
	control.MultihopEntryMode = mode
	q.EntryMode = mode
	if mode == "" {
		q.Base = base
	}
	sel, err := a.resolveSpeedLabMultihop(q, control, profiles)
	if err != nil {
		return sel, err
	}
	// Only the selection default came from the visible profile. Keep the exact
	// actual temporary policy owner's token for proof, cancellation and restore.
	sel.Control = cloneRouterProfile(entryProfile)
	return sel, nil
}

func (a *app) startSpeedLabMultihopSelection(sel multihopSelection, q speedLabRequest) (speedLabPath, error) {
	if len(sel.Nodes) != 0 && q.Execution != "local" {
		ctx := a.connectionOperationContextOrBackground()
		s, err := a.connectDesktopOrderedExecution(ctx, sel, q.Execution, false)
		if err != nil {
			return speedLabPath{}, err
		}
		if !desktopMultihopPlatformLaunch(s.launch) {
			a.monitorDesktopOwnedNodeRuntime(s.launch)
		}
		return speedLabPath{Scope: "temporary", Topology: "multihop", Temporary: true,
			EntryID: sel.Entry.ID, EntryName: sel.Entry.Name, ExitID: sel.Exit.ID, ExitName: sel.Exit.Name,
			RuntimeMode: sel.ExitMode, LogicalMode: "multihop", Base: sel.Base, EntryMode: s.graph.EntryMode,
			ExitMode: sel.ExitMode, Execution: s.graph.Execution, StartedAt: s.graph.Started,
			Description: "temporary original ordered child-selected execution; saved choice remains unchanged"}, nil
	}
	execution, err := routeExecution(multihopConnectRequest{Execution: q.Execution})
	if err != nil {
		return speedLabPath{}, err
	}
	modes := []string{sel.ExitMode}
	if q.ExitMode == "auto" && execution == "auto" {
		modes = []string{"shadowsocks", "hysteria2"}
	}
	if retainedNativeMultihopSelected() && sel.Native == nil {
		sel, err = captureNativeMultihopForApp(a, sel, modes)
		if err != nil {
			return speedLabPath{}, err
		}
	}
	parent := a.connectionOperationContextOrBackground()
	network := ""
	if prepared := q.preparedMultihop; prepared != nil {
		if execution != routechoice.Local || sel.Native != prepared.selection.Native {
			return speedLabPath{}, errors.New("temporary imported path changed its captured Local selection")
		}
		if err := prepared.current(prepared.caller, a, true); err != nil {
			return speedLabPath{}, err
		}
		parent, network = prepared.caller, prepared.network
	} else {
		network = physicalNetworkIdentity()
	}
	if network == "" {
		return speedLabPath{}, errors.New("temporary multihop cannot capture its physical network")
	}
	sessionTrackerFor(a).declareRequest("speed-lab:multihop", sel.Base)
	if err := a.speedLabStopRuntime(true); err != nil {
		return speedLabPath{}, err
	}
	ctx, cancel := context.WithTimeout(parent, 180*time.Second)
	defer cancel()
	driver := &desktopExecutionDriver{a: a, selection: sel, network: network, prepared: q.preparedMultihop}
	var active routechoice.Session
	var winner *routechoice.Candidate
	if execution == "auto" {
		var candidates []routechoice.Candidate
		for _, mode := range modes {
			for _, kind := range []routechoice.Execution{routechoice.Local, routechoice.Server} {
				candidates = append(candidates, routechoice.Candidate{Execution: kind, Transport: mode, EntryID: sel.Entry.ID, ExitID: sel.Exit.ID})
			}
		}
		var result routechoice.Result
		result, active, err = routechoice.Compare(ctx, candidates, driver, routechoice.Options{Targets: comparisonTargets, StartupTimeout: 25 * time.Second, ProbeTimeout: 2500 * time.Millisecond, CleanupTimeout: 15 * time.Second, Preferred: routechoice.Local})
		winner = result.Winner
	} else {
		candidate := routechoice.Candidate{Execution: execution, Transport: sel.ExitMode, EntryID: sel.Entry.ID, ExitID: sel.Exit.ID}
		start, stop := context.WithTimeout(ctx, 25*time.Second)
		active, err = driver.Open(start, candidate)
		stop()
		if err == nil {
			verify, stop := context.WithTimeout(ctx, 5*time.Second)
			err = active.Verify(verify)
			stop()
		}
		if err == nil {
			winner = &candidate
		}
	}
	// Capture the concrete session returned by the driver, never whichever
	// process is currently selected after an asynchronous proof completes.
	real, ok := active.(*desktopExecutionSession)
	if ok && real.command != nil && a.ownsConnectionRuntime(real.command) {
		err = errors.Join(err, a.speedLabOwnRuntime(real.command))
	} else {
		err = errors.Join(err, a.speedLabCheckLaunchedRuntime())
	}
	if err == nil {
		err = a.checkConnectionOperation()
	}
	if err == nil && (!ok || winner == nil || real.identityContext(ctx) == "") {
		err = errors.New("temporary multihop result lost its captured path before adoption")
	}
	if err != nil {
		if active != nil {
			cleanup, stop := context.WithTimeout(context.Background(), 15*time.Second)
			err = errors.Join(err, active.Close(cleanup))
			stop()
			err = errors.Join(err, a.speedLabCheckLaunchedRuntime())
		}
		return speedLabPath{}, err
	}
	a.mu.Lock()
	a.state.Connected, a.state.Phase, a.state.LastError = true, "connected", ""
	a.mu.Unlock()
	if real.native != nil && real.native.ownedNode != nil {
		a.monitorDesktopOwnedNodeRuntime(real.native)
	}
	if _, err := waitForSpeedLabConnectedIdentity(a, 2500*time.Millisecond); err != nil {
		return speedLabPath{}, err
	}
	graph, _ := getActiveMultihopGraph(a)
	return speedLabPath{Scope: "temporary", Topology: "multihop", Temporary: true, EntryID: sel.Entry.ID, EntryName: sel.Entry.Name, ExitID: sel.Exit.ID, ExitName: sel.Exit.Name, RuntimeMode: winner.Transport, LogicalMode: "multihop", Base: sel.Base, EntryMode: graph.EntryMode, ExitMode: winner.Transport, Execution: string(winner.Execution), StartedAt: graph.Started, Description: "temporary proven multihop graph; entry/exit/base/exit transport and execution are not saved"}, nil
}

func speedLabExternalEntry(profiles []common.RouterProfile, external common.RouterProfile, q speedLabRequest) (common.RouterProfile, string, bool, error) {
	entryID := strings.TrimSpace(q.EntryID)
	if entryID == "" {
		if q.EntryMode != "" {
			return common.RouterProfile{}, "", false, errors.New("an external Speed Lab entry mode requires its captured Router entry")
		}
		return common.RouterProfile{}, "", true, nil
	}
	if entryID == external.ID {
		return common.RouterProfile{}, "", false, errors.New("temporary external entry and exit must be different")
	}
	entry, ok := profileByID(profiles, entryID)
	if !ok {
		return common.RouterProfile{}, "", false, errors.New("temporary external entry is not linked")
	}
	kind := strings.TrimSpace(entry.NodeKind)
	if kind == "" {
		kind = "router-vpn"
	}
	switch kind {
	case "router-vpn":
		if _, err := desktopExternalEntryMode(external, entry, q.EntryMode, q.Base); err != nil {
			return common.RouterProfile{}, "", false, err
		}
		if strings.TrimSpace(entry.Endpoint) == "" {
			return common.RouterProfile{}, "", false, errors.New("AI-Board-VPN external-entry hop has no public endpoint")
		}
	case "external":
		if q.EntryMode != "" {
			return common.RouterProfile{}, "", false, errors.New("an external Speed Lab entry mode requires its captured Router entry")
		}
		_, err := standardExitFromExternalProfile(entry)
		if err != nil {
			return common.RouterProfile{}, "", false, err
		}
	default:
		return common.RouterProfile{}, "", false, errors.New("unsupported temporary external entry kind")
	}
	return entry, kind, false, nil
}

func (a *app) startSpeedLabExternalPath(q speedLabRequest) (speedLabPath, error) {
	return a.startSpeedLabExternalPathCaptured(q, nil)
}

type speedLabExternalPreparation struct {
	profile, policy, entry common.RouterProfile
	exit                   standardExit
	entryKind              string
	direct                 bool
	native                 *desktopNodeLaunch
	tor                    *speedLabTorPreparation
}

func (prepared *speedLabExternalPreparation) releaseUnused() {
	if prepared != nil && prepared.tor != nil {
		_ = prepared.tor.releaseUnused()
	}
	if prepared == nil || prepared.native == nil || prepared.native.command != nil && prepared.native.command.Process != nil {
		return
	}
	if prepared.native.external != nil && prepared.native.external.windows != nil {
		// The retained host owns these bytes as soon as it captures the launch,
		// including partial startup or failed cleanup. Its real child is not the
		// exec.Cmd descriptor, and only its joined retirement may clear them.
		return
	}
	clear(prepared.native.config)
	clear(prepared.native.metadata)
	clear(prepared.native.external.source)
	clear(prepared.native.external.capture)
}

func (a *app) prepareSpeedLabExternalPath(q speedLabRequest, restored *speedLabExternalRestore) (*speedLabExternalPreparation, error) {
	return a.prepareSpeedLabExternalPathWithRuntime(q, restored, desktopTorConnectRuntime{})
}

func (a *app) prepareSpeedLabExternalPathWithRuntime(q speedLabRequest, restored *speedLabExternalRestore, torDriver desktopTorConnectRuntime) (*speedLabExternalPreparation, error) {
	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return nil, errors.New("temporary external Speed Lab path requires the desktop external-node runtime on this platform")
	}
	caller := torDriver.requestContext
	if torDriver.operation != nil {
		var finish context.CancelFunc
		var err error
		caller, finish, err = desktopTorChoiceCaller(torDriver.operation, caller)
		if err != nil {
			return nil, err
		}
		defer finish()
	}
	if caller == nil {
		caller = context.Background()
	}
	external, err := a.previewSpeedLabTemporaryProfileContext(caller, q.NodeID, q)
	if err != nil {
		return nil, err
	}
	savedProfile := cloneRouterProfile(external)
	if restored != nil && restored.standard != nil {
		a.mu.Lock()
		entry, _ := a.profileByIDLocked(restored.standard.entry.ID)
		a.mu.Unlock()
		external, err = restored.standard.source(savedProfile, entry)
		if err != nil {
			return nil, err
		}
	}
	if external.NodeKind != "external" || external.External == nil {
		return nil, errors.New("temporary external Speed Lab path requires an external custom node")
	}
	if desktopTorProtocol(external.External.Protocol) {
		if restored != nil {
			return nil, errors.New("Tor restoration cannot borrow an ordinary external receipt")
		}
		tor, err := a.prepareSpeedLabTorPathWithRuntime(q, external, nil, torDriver)
		if err != nil {
			return nil, err
		}
		prepared := &speedLabExternalPreparation{profile: external, policy: tor.selection.policy, direct: tor.selection.predecessor == nil, tor: tor}
		if entry := tor.selection.predecessor; entry != nil {
			prepared.entry, prepared.entryKind = entry.entry, "router-vpn"
		}
		return prepared, nil
	}
	policy, err := externalRuntimePolicy(external)
	if err != nil {
		return nil, err
	}
	exit, err := standardExitFromExternalProfile(external)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	profiles := cloneRouterProfileStore(a.profiles).Profiles
	a.mu.Unlock()
	entry, entryKind, direct, err := speedLabExternalEntry(profiles, external, q)
	if err != nil {
		return nil, err
	}
	if !direct && entryKind == "router-vpn" {
		policy.MultihopEntryMode, err = desktopExternalEntryMode(policy, entry, q.EntryMode, q.Base)
		if err != nil {
			return nil, err
		}
	} else {
		if q.EntryMode != "" {
			return nil, errors.New("an external Speed Lab entry mode requires its captured Router entry")
		}
		policy.MultihopEntryMode = ""
	}
	policy, err = externalDNSPolicyForPath(policy, entry, direct)
	if err != nil {
		return nil, err
	}
	execution, err := externalExecutionChoice(external, q.Execution, direct)
	if err != nil {
		return nil, err
	}
	policy.MultihopExecution = execution
	var native *desktopNodeLaunch
	if restored != nil {
		if restored.profile.ID != external.ID || restored.profile.External == nil || restored.profile.External.Protocol != exit.Protocol || restored.execution != q.Execution || restored.direct != direct || !direct && restored.entry.ID != entry.ID || restored.network == "" || restored.network != physicalNetworkIdentity() {
			return nil, errors.New("saved external Speed Lab restore receipt differs from the captured path")
		}
		native, err = compileSpeedLabExternalRestoreContext(a.connectionOperationContextOrBackground(), restored, exit)
		if err == nil && restored.windowsHost != nil {
			err = preflightDesktopWindowsExternalRestore(a, native)
		} else if err == nil {
			var binary string
			binary, err = verifyBundledNative(desktopAmneziaPackageRoot())
			if err == nil {
				err = preflightDesktopExternalLaunch(a.connectionOperationContextOrBackground(), binary, native, runDesktopExternalPreflightCommand)
			}
		}
	} else if desktopExternalNativeProtocol(exit.Protocol) {
		native, err = prepareDesktopExternalLaunch(a, policy, entry, exit, direct, "")
	} else if execution != "local" {
		err = errors.New("this external Speed Lab protocol requires a paired server credential adapter for Server/Compare")
	}
	if err != nil {
		return nil, err
	}
	if exit.Protocol == "openvpn" && native == nil {
		capability := openVPNRuntimeCapability()
		if runtime.GOOS == "windows" {
			capability = windowsOpenVPNRuntimeCapability()
		}
		if !capability.Supported {
			return nil, errors.New(capability.Reason)
		}
		if !direct && !openVPNProtocolIsTCP(exit.Method) {
			return nil, errors.New("hopped OpenVPN Speed Lab tests require TCP OpenVPN; UDP remains fail-closed")
		}
	}
	return &speedLabExternalPreparation{profile: savedProfile, policy: policy, entry: entry, exit: exit, entryKind: entryKind, direct: direct, native: native}, nil
}

func (a *app) startSpeedLabExternalPathCaptured(q speedLabRequest, restored *speedLabExternalRestore) (result speedLabPath, failure error) {
	operation := a.connectionOperationContextOrBackground()
	prepared := q.preparedExternal
	var err error
	if prepared == nil || restored != nil {
		prepared, err = a.prepareSpeedLabExternalPath(q, restored)
	}
	if err != nil {
		return speedLabPath{}, err
	}
	defer prepared.releaseUnused()
	if prepared.tor != nil {
		if err := prepared.tor.current(a, false); err != nil {
			return speedLabPath{}, err
		}
	}
	external, err := a.applySpeedLabTemporaryProfile(q.NodeID, q)
	if err != nil {
		return speedLabPath{}, err
	}
	if liveMeasurementProfileToken(external) != liveMeasurementProfileToken(prepared.profile) {
		return speedLabPath{}, errors.New("temporary external profile changed after native preflight")
	}
	if prepared.tor != nil {
		return a.startPreparedSpeedLabTorPath(q, external, prepared.tor)
	}
	policy, entry, exit, entryKind, direct, native := prepared.policy, prepared.entry, prepared.exit, prepared.entryKind, prepared.direct, prepared.native
	if !direct {
		a.mu.Lock()
		current, exists := a.profileByIDLocked(entry.ID)
		a.mu.Unlock()
		if !exists || liveMeasurementProfileToken(current) != liveMeasurementProfileToken(entry) {
			return speedLabPath{}, errors.New("temporary external entry changed after native preflight")
		}
	}
	sessionBase := "external"
	if !direct && entryKind == "router-vpn" {
		sessionBase = desktopExternalEntryBase(policy.MultihopEntryMode)
	}
	var nativeRetained desktopExternalRetainedRuntime
	retainedComplete := false
	if native != nil {
		nativeRetained, err = prepareDesktopRetainedExternalForLaunch(a, native)
		if nativeRetained != nil {
			defer func() {
				if !retainedComplete {
					cleanup, cancel := context.WithTimeout(context.Background(), 45*time.Second)
					defer cancel()
					closeErr := nativeRetained.Close(cleanup)
					failure = errors.Join(failure, closeErr)
					if closeErr == nil {
						failure = errors.Join(failure, a.speedLabCheckLaunchedRuntime())
					}
				}
			}()
		}
		if err != nil {
			return speedLabPath{}, err
		}
	}
	if nativeRetained != nil {
		if err := nativeRetained.Stage(a.connectionOperationContextOrBackground()); err != nil {
			return speedLabPath{}, err
		}
	} else if err := a.guardDesktopOwnedNodeTransition(nil); err != nil {
		return speedLabPath{}, err
	}
	if err := a.requireDeviceMTUNativeOwner(operation, native != nil); err != nil {
		return speedLabPath{}, err
	}
	sessionTrackerFor(a).declareRequest("speed-lab:external", sessionBase)
	if err := a.speedLabStopRuntime(true); err != nil {
		return speedLabPath{}, err
	}
	var cmd *exec.Cmd
	if nativeRetained != nil {
		// The retained host staged before the original Stop.
	} else if native != nil {
		err = stageDesktopNodeLaunch(a, native)
		cmd = native.command
	} else if exit.Protocol == "openvpn" {
		if runtime.GOOS == "windows" {
			cmd, err = windowsOpenVPNStandardExitCommand(a, policy, entry, exit, direct)
		} else {
			cmd, err = openVPNStandardExitCommand(a, policy, entry, exit, direct)
		}
	} else if !direct && entryKind == "external" {
		cmd, err = nativeExternalEntryStandardExitCommand(a, policy, entry, exit)
	} else {
		cmd, err = nativeStandardExitCommand(a, policy, entry, exit, direct)
	}
	if err != nil {
		return speedLabPath{}, err
	}
	started := false
	defer func() {
		if native != nil && nativeRetained == nil && !started {
			clear(native.config)
			clear(native.metadata)
			clear(native.external.source)
			clear(native.external.capture)
			if native.directory != "" {
				_ = cleanupDesktopNodeLaunch(native)
			}
		}
	}()
	if err := a.checkConnectionOperation(); err != nil {
		return speedLabPath{}, err
	}
	if native != nil && native.external != nil {
		var startup context.Context
		startup, err = captureDesktopNativeStartup(operation, native)
		if err == nil && nativeRetained == nil {
			cmd.Env, err = desktopNativeStartupEnvironment(startup, native, cmd.Env)
		}
	}
	if err == nil {
		if nativeRetained != nil {
			err = nativeRetained.Start(a.connectionOperationContextOrBackground())
			cmd = native.command
		} else {
			err = cmd.Start()
		}
	}
	if err != nil {
		return speedLabPath{}, err
	}
	started = true
	if native != nil && nativeRetained == nil {
		native.external.started = time.Now()
		desktopNodeOwners.Store(a, native)
	}
	a.mu.Lock()
	if nativeRetained != nil && (a.cmd != cmd || a.checkCapturedConnectionOperationLocked(operation) != nil || a.connectionCancelIntent == operation) {
		a.mu.Unlock()
		return speedLabPath{}, errors.New("temporary retained external start cannot publish over a replaced operation or runtime")
	}
	a.cmd = cmd
	a.state.Mode = "external-node"
	a.state.LogicalMode = "external-node"
	if native != nil && native.external != nil && native.external.standard != nil {
		a.state.LogicalMode = "standard-exit"
	}
	a.state.RuntimeMode = "external-" + exit.Protocol
	a.state.Base = sessionBase
	a.state.RouterID = external.ID
	a.state.Connected = false
	a.state.Phase = "speed-lab:external:proving-exit"
	a.state.LastError = ""
	a.mu.Unlock()
	if err := a.speedLabOwnRuntime(cmd); err != nil {
		return speedLabPath{}, err
	}
	if err := a.checkConnectionOperation(); err != nil {
		return speedLabPath{}, err
	}
	chosenExecution := "local"
	if native != nil {
		proof, proofErr := a.waitDesktopExternalProof(a.connectionOperationContextOrBackground(), native)
		err = proofErr
		chosenExecution = proof.Execution
		if err == nil {
			err = a.restoreDesktopCapturedMTU(a.connectionOperationContextOrBackground(), native)
		}
		if err == nil {
			err = a.verifyDesktopExternalCurrentPath(a.connectionOperationContextOrBackground(), native)
		}
		if err == nil {
			err = registerActiveDNSRuntimeConfig(a, external.ID, "external-"+exit.Protocol, filepath.Join(native.directory, "sing-box.json"))
		}
	} else if exit.Protocol == "openvpn" {
		err = a.proveOpenVPNStandardExitForOperation(exit.ExpectedPublicIP)
	} else {
		err = a.proveStandardExitForOperation(exit.ExpectedPublicIP)
	}
	if err != nil {
		return speedLabPath{}, fmt.Errorf("temporary external path proof failed: %w", err)
	}
	if err := a.checkConnectionOperation(); err != nil || !a.ownsConnectionRuntime(cmd) {
		cause := "temporary external runtime changed before proof adoption"
		if err != nil {
			cause = err.Error()
		}
		return speedLabPath{}, errors.New(cause)
	}
	if nativeRetained != nil {
		if err := nativeRetained.Activate(a.connectionOperationContextOrBackground()); err != nil {
			return speedLabPath{}, err
		}
	}
	a.mu.Lock()
	if a.cmd != cmd || a.checkCapturedConnectionOperationLocked(operation) != nil || a.connectionCancelIntent == operation {
		a.mu.Unlock()
		return speedLabPath{}, errors.New("temporary external activation lost its current runtime before publication")
	}
	a.state.Connected = true
	a.state.Phase = "connected"
	a.mu.Unlock()
	if _, err := waitForSpeedLabConnectedIdentity(a, 2500*time.Millisecond); err != nil {
		return speedLabPath{}, err
	}
	if native != nil {
		if nativeRetained != nil {
			if err := nativeRetained.Monitor(a.connectionOperationContextOrBackground()); err != nil {
				return speedLabPath{}, err
			}
			a.startDesktopExternalAutomaticMTU(native)
		} else {
			a.monitorDesktopExternalRuntime(native)
		}
	}
	retainedComplete = true
	path := speedLabPath{Scope: "temporary", Topology: "external", Temporary: true, NodeID: external.ID, NodeName: external.Name, ExitID: external.ID, ExitName: external.Name, RuntimeMode: "external-" + exit.Protocol, LogicalMode: "external-node", Base: sessionBase, ExternalProtocol: exit.Protocol, Execution: chosenExecution, Description: "temporary external direct/hopped exit; captured native node/DNS/execution proof passes before measurement and no profile selection is saved"}
	if native != nil && native.external != nil && native.external.standard != nil {
		path.StandardExitID, path.ExitID, path.ExitName, path.LogicalMode = exit.ID, exit.ID, exit.Name, "standard-exit"
	}
	if !direct {
		path.EntryID, path.EntryName = entry.ID, entry.Name
		path.EntryMode = policy.MultihopEntryMode
	}
	return path, nil
}

func (a *app) startSpeedLabTemporaryPath(q speedLabRequest) (speedLabPath, error) {
	topology := strings.ToLower(strings.TrimSpace(q.Topology))
	switch topology {
	case "", "router", "direct":
		return a.startSpeedLabRouterPath(q)
	case "multihop":
		return a.startSpeedLabMultihopPath(q)
	case "external":
		return a.startSpeedLabExternalPath(q)
	default:
		return speedLabPath{}, fmt.Errorf("unsupported temporary Speed Lab topology %q", topology)
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"router-vpn/internal/mobilemtu"
	"runtime"
	"sync"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/mobilemultihop"
	"router-vpn/internal/nativeopenvpn"
	"router-vpn/internal/routechoice"
)

// One desktop process owns the same compiled graph and native proof lifecycle
// as PacketTunnel/VpnService. The controller never implements comparison with
// host-default HTTP requests or treats the start of a helper as Connected.
type desktopExternalRuntime struct {
	mu                                     sync.Mutex
	pathMu                                 sync.Mutex
	pathGeneration                         uint64
	pathFailed                             bool
	dnsMu                                  sync.Mutex
	dnsGeneration                          uint64
	dnsFailed                              bool
	latencyMu                              sync.Mutex
	latencyGeneration                      uint64
	latencyFailed                          bool
	source, capture                        []byte
	devicePreference                       *mobilemultihop.DesktopExternalDevicePreference
	protection                             desktopExternalProtectionCapture
	offRetainedTargets                     uint8
	predecessor                            string
	session, network, selection, execution string
	networkIdentityContext                 func(context.Context) (string, error)
	networkIdentity                        func() string
	expected                               mobilemultihop.ExternalProofResult
	profile, entry                         common.RouterProfile
	standard                               *desktopStandardExternalSelection
	physicalEndpoints                      []string
	physicalEgress                         []nativeopenvpn.LayerEgress
	physical                               *mobilemultihop.DesktopExternalPolicy
	retained                               desktopExternalRetainedRuntime
	windowsHost                            *desktopWindowsExternalHost
	windows                                *desktopWindowsExternalRuntime
	mtu                                    *desktopMTUSession
	direct                                 bool
	started                                time.Time
	checkedAt                              int64
	stopAcknowledged                       bool
	waitOnce                               sync.Once
	waitDone                               chan struct{}
	waitErr                                error
	progress                               *comparisonOwner
}

// A captured native owner uses one physical-network observation dependency at
// every admission and adoption boundary. Production owners use the real link
// inventory; isolated child-protocol fixtures can supply their own inventory
// without making unrelated runner interface changes part of an IPC test.
func (o *desktopExternalRuntime) currentNetworkIdentity() string {
	if o != nil && o.networkIdentity != nil {
		return o.networkIdentity()
	}
	return physicalNetworkIdentity()
}

type desktopExternalProof struct {
	DevicePreference *mobilemultihop.DesktopExternalDevicePreference `json:"device_mtu,omitempty"`
	mobilemultihop.ExternalProofResult
	NetworkReceipt string                                  `json:"network_receipt,omitempty"`
	Physical       *mobilemultihop.DesktopExternalMetadata `json:"desktop_physical,omitempty"`
	Healthy        bool                                    `json:"healthy"`
	HeartbeatAt    int64                                   `json:"heartbeat_at"`
	Progress       json.RawMessage                         `json:"progress,omitempty"`
}

type desktopExternalStop struct {
	Schema       int    `json:"schema"`
	SessionID    string `json:"session_id"`
	SourceSHA256 string `json:"source_sha256"`
	Closed       bool   `json:"closed,omitempty"`
}

type desktopExternalProgressRecord struct {
	Physical     *mobilemultihop.DesktopExternalMetadata `json:"desktop_physical,omitempty"`
	Schema       int                                     `json:"schema"`
	SessionID    string                                  `json:"session_id"`
	SourceSHA256 string                                  `json:"source_sha256"`
	ConfigSHA256 string                                  `json:"config_sha256"`
	Stage        string                                  `json:"stage"`
	Progress     mobilemultihop.Progress                 `json:"progress"`
}

// Exactly one goroutine reaps the wrapper. Startup, heartbeat monitoring and
// Disconnect observe this same channel; none may race a second Cmd.Wait.
func desktopExternalProcessDone(launch *desktopNodeLaunch) <-chan struct{} {
	if launch == nil || launch.external == nil || launch.command == nil {
		return nil
	}
	owner := launch.external
	if owner.retained != nil {
		return owner.retained.ProcessDone()
	}
	if launch.command.Process == nil {
		return nil
	}
	owner.waitOnce.Do(func() {
		owner.waitDone = make(chan struct{})
		go func() {
			err := launch.command.Wait()
			owner.mu.Lock()
			owner.waitErr = err
			owner.mu.Unlock()
			close(owner.waitDone)
		}()
	})
	return owner.waitDone
}

func desktopExternalProcessExited(launch *desktopNodeLaunch) bool {
	select {
	case <-desktopExternalProcessDone(launch):
		return true
	default:
		return false
	}
}

func desktopConnectionProcessDone(a *app, command *exec.Cmd) <-chan struct{} {
	if raw, ok := lookupDesktopNativeLaunch(a); ok {
		if launch, ok := raw.(*desktopNodeLaunch); ok && launch.command == command {
			if launch.external != nil {
				return desktopExternalProcessDone(launch)
			}
			if launch.mtuSession != "" || launch.tor != nil {
				return desktopNodeProcessDone(launch)
			}
		}
	}
	done := make(chan struct{})
	go func() { _ = command.Wait(); close(done) }()
	return done
}

func desktopExternalNativeProtocol(protocol string) bool {
	switch protocol {
	case "wireguard", "amneziawg", "shadowsocks", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn":
		return true
	}
	return false
}

func externalExecutionChoice(profile common.RouterProfile, requested string, direct bool) (string, error) {
	choice := requested
	if choice == "" {
		choice = profile.MultihopExecution
	}
	execution, err := routeExecution(multihopConnectRequest{Execution: choice})
	if err != nil {
		return "", err
	}
	if direct {
		if requested != "" && requested != "local" {
			return "", errors.New("Server/Compare requires a captured Router entry")
		}
		return "local", nil
	}
	return string(execution), nil
}

func compileDesktopExternalGraphWithPredecessor(graph map[string]any, profile, entry common.RouterProfile, exit standardExit, direct bool, restored, predecessor string) (*desktopNodeLaunch, error) {
	return compileDesktopExternalGraphCapturedExecution(graph, profile, entry, exit, direct, restored, predecessor, false)
}

// Normalization is shared by full launches and source-only candidate compilation.
func normalizeDesktopExternalSourceTUN(graph map[string]any) error {
	// One native TUN is the sole OS and DNS owner. The old loopback public-IP
	// probe listener is not part of this runtime: Box proves its own routes.
	var tun map[string]any
	ins, ok := graph["inbounds"].([]any)
	if !ok {
		return errors.New("external source has no captured native TUN")
	}
	for _, raw := range ins {
		in, ok := raw.(map[string]any)
		if !ok {
			return errors.New("external source inbound is invalid")
		}
		if in["type"] == "tun" {
			if tun != nil {
				return errors.New("external source has competing native TUN owners")
			}
			tun = in
		} else if in["tag"] != "standard-exit-proof" || in["type"] != "mixed" || in["listen"] != "127.0.0.1" {
			return errors.New("external source contains an unowned listener")
		}
	}
	if tun == nil {
		return errors.New("external source has no captured native TUN")
	}
	tun["mtu"] = 1280 // cached MTU is historical; the compiler applies captured Fixed policy.
	if runtime.GOOS == "darwin" {
		delete(tun, "interface_name")
	} else {
		tun["interface_name"] = "router-vpn"
	}
	graph["inbounds"] = []any{tun}
	return nil
}

func compileDesktopExternalGraphCapturedExecution(graph map[string]any, profile, entry common.RouterProfile, exit standardExit, direct bool, restored, predecessor string, paired bool) (*desktopNodeLaunch, error) {
	profile = cloneRouterProfile(profile)
	entry = cloneRouterProfile(entry)
	if profile.NodeKind != "external" || profile.External == nil || profile.ID != exit.ID || !desktopExternalNativeProtocol(exit.Protocol) {
		return nil, errors.New("desktop external capture requires its exact private native node")
	}
	if profile.MultihopExecution == "" {
		profile.MultihopExecution = "local"
	}
	profile.MultihopEnabled, profile.MultihopEntryID, profile.MultihopExitID = !direct, "", ""
	if !direct {
		profile.MultihopEntryID, profile.MultihopExitID = entry.ID, profile.ID
	}
	if err := normalizeDesktopExternalSourceTUN(graph); err != nil {
		return nil, err
	}
	rawProfile, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}
	var capturedProfile map[string]any
	if json.Unmarshal(rawProfile, &capturedProfile) != nil {
		return nil, errors.New("external profile capture is invalid")
	}
	capturedProfile["multihop_exit_mode"] = exit.Protocol
	capture := map[string]any{"schema": 1, "exit_id": exit.ID, "protocol": exit.Protocol, "expected_public_ip": exit.ExpectedPublicIP, "profile": capturedProfile}
	if !direct {
		capture["entry"], capture["entry_tag"] = entry, "entry-wg"
		if entry.NodeKind == "external" || predecessor != "" {
			capture["entry_tag"] = "external-entry"
		}
		if predecessor != "" {
			capture["predecessor_config"] = predecessor
		}
	} else if predecessor != "" {
		return nil, errors.New("direct external source cannot acquire an unrelated predecessor")
	}
	source, err := json.Marshal(graph)
	if err != nil {
		return nil, err
	}
	rawCapture, err := json.Marshal(capture)
	if err != nil {
		return nil, err
	}
	prepareExecution := mobilemultihop.PrepareExternalExecutionCapture
	if paired && !direct && predecessor != "" && desktopWindowsExternalRouterPairedGraph(profile, entry, restored) {
		prepareExecution = mobilemultihop.PrepareExternalPairedExecutionCapture
	}
	prepared, err := prepareExecution(string(source), string(rawCapture), restored)
	if err != nil {
		return nil, err
	}
	compiled, err := mobilemultihop.NewExternalPolicy(string(source), prepared)
	if err != nil {
		return nil, err
	}
	var expected mobilemultihop.ExternalProofResult
	if json.Unmarshal([]byte(compiled.Metadata()), &expected) != nil {
		return nil, errors.New("external native compiler returned invalid identity metadata")
	}
	expected.IP = exit.ExpectedPublicIP
	expected.DNSProven, expected.EntryProven = true, !direct
	session, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	expected.SessionID = session
	policyID := profile.ID
	physicalID, endpoint := profile.ID, exit.Server
	if !direct {
		physicalID, endpoint = entry.ID, entry.Endpoint
	}
	physicalEndpoints, err := desktopExternalPhysicalEndpoints(profile, entry, direct, endpoint)
	if err != nil {
		return nil, err
	}
	physicalEgress, err := desktopExternalCompiledPhysical(compiled)
	if err != nil {
		return nil, err
	}
	if len(physicalEgress) != 0 {
		physicalEndpoints, err = desktopExternalEgressEndpoints(endpoint, physicalEgress)
		if err != nil {
			return nil, err
		}
	}
	selection := profile.MultihopExecution
	if restored != "" {
		selection = restored // Restoring an already proved winner never reruns Compare.
	}
	progress := &comparisonOwner{value: routeComparisonProgress{ID: session, Stage: "starting", Measurements: []routechoice.Measurement{}}}
	launch := &desktopNodeLaunch{profileID: physicalID, policyProfileID: policyID, endpoint: endpoint, mode: "external-" + exit.Protocol, config: []byte(compiled.Config()), metadata: []byte(compiled.Metadata()), external: &desktopExternalRuntime{source: source, capture: []byte(prepared), protection: captureDesktopExternalProtection(compiled, source, []byte(prepared)), predecessor: predecessor, session: session, selection: selection, expected: expected, profile: profile, entry: entry, physicalEndpoints: physicalEndpoints, physicalEgress: physicalEgress, direct: direct, progress: progress}}
	launch.external.offRetainedTargets = desktopExternalOriginalOffTargets(launch.external)
	return launch, nil
}

func prepareDesktopExternalLaunch(a *app, profile, entry common.RouterProfile, exit standardExit, direct bool, restored string) (*desktopNodeLaunch, error) {
	return prepareDesktopExternalLaunchWithStandard(a, profile, entry, exit, direct, restored, nil)
}

func prepareDesktopExternalLaunchWithStandard(a *app, profile, entry common.RouterProfile, exit standardExit, direct bool, restored string, standard *desktopStandardExternalSelection) (*desktopNodeLaunch, error) {
	if host := a.desktopNodeConnectionHost(); host != nil && (desktopExternalProtectionPolicy(profile, entry, direct) != "off" || desktopWindowsExternalGraphEligible(profile, entry, direct, restored)) {
		if !desktopWindowsExternalGraphEligible(profile, entry, direct, restored) {
			return nil, errors.New("this protected Windows external graph has no captured native controller successor; the previous path is retained")
		}
		return prepareDesktopWindowsExternalLaunch(a, host, profile, entry, exit, direct, restored)
	}
	if runtime.GOOS == "windows" && desktopExternalProtectionPolicy(profile, entry, direct) == "off" && desktopWindowsExternalGraphEligible(profile, entry, direct, restored) {
		return nil, errors.New("captured Off external graph requires its installed Windows controller")
	}
	binary, err := verifyBundledNative(desktopAmneziaPackageRoot())
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(clientRoot(a))
	if err != nil {
		return nil, err
	}
	network := physicalNetworkIdentity()
	if network == "" {
		return nil, errors.New("external connection cannot capture the physical network")
	}
	var files, start map[string][]byte
	if !direct && entry.NodeKind != "external" {
		mode, err := desktopExternalEntryMode(profile, entry, "", "")
		if err != nil {
			return nil, err
		}
		profile.MultihopEntryMode = mode
		files, err = readDesktopNodeAssets(root, entry.ID, mode)
		if err != nil {
			return nil, err
		}
		defer func() {
			for _, data := range files {
				clear(data)
			}
		}()
		if entry.StartLayer != "" && entry.StartLayer != "off" && !mobilemultihop.MAXMode(mode) && mode != "shadowsocks" {
			start, err = readDesktopNodeAssets(root, entry.ID, "shadowsocks")
			if err != nil {
				return nil, err
			}
			defer func() {
				for _, data := range start {
					clear(data)
				}
			}()
		}
	}
	ctx, cancel := context.WithTimeout(a.connectionOperationContextOrBackground(), 10*time.Second)
	launch, err := compileDesktopExternalCaptured(ctx, profile, entry, exit, direct, restored, files, start, func(ctx context.Context, host string) ([]netip.Addr, error) {
		selected, mode, source := profile, "external-"+exit.Protocol, standard
		if !direct && host == entry.Endpoint {
			selected, source = entry, nil
			if entry.External != nil {
				mode = "external-" + entry.External.Protocol
			} else {
				var err error
				mode, err = desktopExternalEntryMode(profile, entry, "", "")
				if err != nil {
					return nil, err
				}
			}
		}
		if source != nil {
			selected = source.control
		}
		answers, handled, err := lookupDesktopLinuxBootEndpoint(ctx, a, selected, mode, host, source)
		if handled || err != nil {
			return answers, err
		}
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	})
	cancel()
	if err != nil {
		return nil, err
	}
	launch.root, launch.external.network = root, network
	if err = a.checkConnectionOperation(); err != nil {
		return nil, err
	}
	if network != physicalNetworkIdentity() {
		return nil, errors.New("external network changed during native preparation")
	}
	if err = preflightDesktopExternalLaunch(a.connectionOperationContextOrBackground(), binary, launch, runDesktopExternalPreflightCommand); err != nil {
		return nil, err
	}
	if err = a.checkConnectionOperation(); err != nil {
		return nil, err
	}
	if network != physicalNetworkIdentity() {
		return nil, errors.New("external network changed during native preflight")
	}
	return launch, nil
}

func validateDesktopExternalProof(raw []byte, owner *desktopExternalRuntime, now time.Time) (desktopExternalProof, error) {
	var proof desktopExternalProof
	bad := errors.New("native external proof is stale or differs from the captured session, DNS or node path")
	if owner == nil || len(raw) == 0 || len(raw) > 256<<10 || decodeRelayControlJSON(raw, &proof) != nil {
		return proof, bad
	}
	if proof.NetworkReceipt != "" {
		target := runtime.GOOS
		if owner != nil && owner.windows != nil && owner.windows.policy != nil {
			target = owner.windows.policy.Metadata().TargetOS
		}
		network, err := desktopnetwork.ParseDesktopNetworkReceipt(proof.NetworkReceipt)
		if err != nil || network.TargetOS != target {
			return proof, bad
		}
	}
	if !desktopExternalPhysicalReceipt(owner, proof.Physical) {
		return proof, bad
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	expected := owner.expected
	if !reflect.DeepEqual(proof.DevicePreference, owner.devicePreference) {
		return proof, bad
	}
	if proof.Schema != 1 || !proof.Healthy || !proof.DNSProven || proof.EntryProven != expected.EntryProven || proof.SessionID != expected.SessionID || proof.SourceSHA256 != expected.SourceSHA256 || proof.ConfigSHA256 != expected.ConfigSHA256 || proof.ExitID != expected.ExitID || proof.EntryID != expected.EntryID || proof.EntryNodeID != expected.EntryNodeID || proof.IP != expected.IP || proof.CheckedAt <= 0 || proof.CheckedAt < owner.started.Add(-time.Second).UnixMilli() || proof.CheckedAt > now.Add(time.Second).UnixMilli() || proof.HeartbeatAt < now.Add(-3*time.Second).UnixMilli() || proof.HeartbeatAt > now.Add(time.Second).UnixMilli() || proof.HeartbeatAt < proof.CheckedAt {
		return proof, bad
	}
	if owner.selection == "auto" {
		if proof.Execution != "local" && proof.Execution != "server" {
			return proof, bad
		}
	} else if proof.Execution != owner.selection && !(owner.selection == "local" && proof.Execution == "") {
		return proof, bad
	}
	if proof.Execution == "" {
		proof.Execution = "local"
	}
	if owner.execution != "" && owner.execution != proof.Execution || owner.checkedAt != 0 && owner.checkedAt != proof.CheckedAt {
		return proof, bad
	}
	return proof, nil
}

func validateDesktopExternalProofContext(ctx context.Context, raw []byte, owner *desktopExternalRuntime, now time.Time) (desktopExternalProof, error) {
	var proof desktopExternalProof
	bad := errors.New("native external proof is stale or differs from the captured session, DNS or node path")
	if owner == nil || len(raw) == 0 || len(raw) > 256<<10 || decodeRelayControlJSON(raw, &proof) != nil {
		return proof, bad
	}
	if proof.NetworkReceipt != "" {
		target := runtime.GOOS
		if owner != nil && owner.windows != nil && owner.windows.policy != nil {
			target = owner.windows.policy.Metadata().TargetOS
		}
		network, err := desktopnetwork.ParseDesktopNetworkReceipt(proof.NetworkReceipt)
		if err != nil || network.TargetOS != target {
			return proof, bad
		}
	}
	if err := desktopExternalPhysicalReceiptContext(ctx, owner, proof.Physical); err != nil {
		return proof, errors.Join(bad, err)
	}
	if err := mobilemtu.LockContext(ctx, &owner.mu); err != nil {
		return proof, err
	}
	defer owner.mu.Unlock()
	expected := owner.expected
	if !reflect.DeepEqual(proof.DevicePreference, owner.devicePreference) {
		return proof, bad
	}
	if proof.Schema != 1 || !proof.Healthy || !proof.DNSProven || proof.EntryProven != expected.EntryProven || proof.SessionID != expected.SessionID || proof.SourceSHA256 != expected.SourceSHA256 || proof.ConfigSHA256 != expected.ConfigSHA256 || proof.ExitID != expected.ExitID || proof.EntryID != expected.EntryID || proof.EntryNodeID != expected.EntryNodeID || proof.IP != expected.IP || proof.CheckedAt <= 0 || proof.CheckedAt < owner.started.Add(-time.Second).UnixMilli() || proof.CheckedAt > now.Add(time.Second).UnixMilli() || proof.HeartbeatAt < now.Add(-3*time.Second).UnixMilli() || proof.HeartbeatAt > now.Add(time.Second).UnixMilli() || proof.HeartbeatAt < proof.CheckedAt {
		return proof, bad
	}
	if owner.selection == "auto" {
		if proof.Execution != "local" && proof.Execution != "server" {
			return proof, bad
		}
	} else if proof.Execution != owner.selection && !(owner.selection == "local" && proof.Execution == "") {
		return proof, bad
	}
	if proof.Execution == "" {
		proof.Execution = "local"
	}
	if owner.execution != "" && owner.execution != proof.Execution || owner.checkedAt != 0 && owner.checkedAt != proof.CheckedAt {
		return proof, bad
	}
	return proof, nil
}

func (a *app) readDesktopExternalProof(launch *desktopNodeLaunch) (desktopExternalProof, error) {
	proof, err := a.readDesktopExternalProofRecord(launch)
	if err == nil && launch.external.retained != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		err = launch.external.retained.CurrentProof(ctx, proof)
	}
	return proof, err
}

func (a *app) readDesktopExternalProofRecord(launch *desktopNodeLaunch) (desktopExternalProof, error) {
	if launch == nil || launch.external == nil || launch.command == nil || !a.ownsConnectionRuntime(launch.command) {
		return desktopExternalProof{}, errors.New("external native process is no longer owned")
	}
	if launch.external.windows != nil {
		if err := launch.external.windows.current(true); err != nil {
			return desktopExternalProof{}, err
		}
	} else if launch.command.Process == nil {
		return desktopExternalProof{}, errors.New("external native process has no actual original process")
	}
	owner := launch.external
	if desktopExternalProcessExited(launch) {
		return desktopExternalProof{}, errors.New("native external process exited before the captured proof could be retained")
	}
	if owner.network == "" || owner.network != owner.currentNetworkIdentity() {
		return desktopExternalProof{}, errors.New("external proof belongs to a retired physical network")
	}
	raw, err := readDesktopRuntimeFile(launch, "proof.json", 256<<10)
	if err != nil {
		return desktopExternalProof{}, err
	}
	proof, err := validateDesktopExternalProof(raw, owner, time.Now())
	if err == nil && (!a.ownsConnectionRuntime(launch.command) || desktopExternalProcessExited(launch) || owner.network != owner.currentNetworkIdentity()) {
		err = errors.New("native external process or physical network changed during proof adoption")
	}
	return proof, err
}

func readDesktopExternalStopped(launch *desktopNodeLaunch) (bool, error) {
	return readDesktopExternalStoppedContext(context.Background(), launch)
}
func readDesktopExternalStoppedContext(ctx context.Context, launch *desktopNodeLaunch) (bool, error) {
	raw, err := readDesktopRuntimeFileContext(ctx, launch, "stopped.json", 4096)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var closed desktopExternalStop
	owner := launch.external
	if decodeRelayControlJSON(raw, &closed) != nil || !closed.Closed || closed.Schema != 1 || closed.SessionID != owner.session || closed.SourceSHA256 != owner.expected.SourceSHA256 {
		return false, errors.New("native external teardown acknowledgement has another owner")
	}
	if err := desktopnetwork.LockContext(ctx, &owner.mu); err != nil {
		return false, err
	}
	owner.stopAcknowledged = true
	owner.mu.Unlock()
	return true, nil
}

func (a *app) readDesktopExternalProgressContext(ctx context.Context, launch *desktopNodeLaunch) error {
	raw, err := readDesktopRuntimeFileContext(ctx, launch, "progress.json", 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	owner := launch.external
	var record desktopExternalProgressRecord
	if decodeRelayControlJSON(raw, &record) != nil || record.Schema != 1 || record.SessionID != owner.session || record.SourceSHA256 != owner.expected.SourceSHA256 || record.ConfigSHA256 != owner.expected.ConfigSHA256 || len(record.Progress.Measurements) > 8 || !desktopExternalPhysicalReceipt(owner, record.Physical) {
		return errors.New("external progress does not belong to the captured graph")
	}
	switch record.Stage {
	case "starting", "proving", "connected", "stopping", "cleanup-pending", "closed":
	default:
		return errors.New("external progress has an invalid lifecycle stage")
	}
	stage := record.Stage
	if stage == "proving" {
		switch record.Progress.Stage {
		case "prepared", "starting", "probing", "stopping", "measured", "activating", "activation-failed", "selected", "failed":
			stage += ":" + record.Progress.Stage
		}
	}
	if len(record.Progress.Measurements) != 0 && (record.Progress.LastNodeMeasurement != "https-response-time" || record.Progress.ExternalMeasurement != "https-response-time") {
		return errors.New("external comparison progress has incorrect measurement labels")
	}
	// Error details and native keys never enter the public status. Only a
	// captured candidate's checked numeric response measurements are displayed.
	for i := range record.Progress.Measurements {
		measurement := &record.Progress.Measurements[i]
		if !measurement.Candidate.Valid() || measurement.Candidate.EntryID != owner.expected.EntryID || measurement.Candidate.ExitID != owner.expected.ExitID || measurement.Candidate.Transport != owner.profile.External.Protocol || measurement.Eligible && (measurement.ScoreMS == nil || measurement.LastNodeMS <= 0 || measurement.ExternalMS <= 0 || *measurement.ScoreMS != measurement.LastNodeMS/2+measurement.ExternalMS/2) || !measurement.Eligible && measurement.ScoreMS != nil {
			return errors.New("external progress has an invalid captured path measurement")
		}
		if measurement.Failure != "" {
			measurement.Failure = "candidate did not pass its routed proof"
		}
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return err
	}
	defer a.mu.Unlock()
	if a.cmd != launch.command {
		return errors.New("external progress belongs to a retired connection")
	}
	if !a.state.Connected {
		a.state.Phase = "external-node:" + stage
	}
	if owner.progress != nil {
		if err := desktopnetwork.LockContext(ctx, &owner.progress.mu); err != nil {
			return err
		}
		owner.progress.value.Stage = stage
		owner.progress.value.Complete = record.Progress.Complete || record.Stage == "closed"
		owner.progress.value.Measurements = append([]routechoice.Measurement{}, record.Progress.Measurements...)
		owner.progress.value.LastNodeMeasurement = record.Progress.LastNodeMeasurement
		owner.progress.value.ExternalMeasurement = record.Progress.ExternalMeasurement
		if record.Progress.Failure != "" {
			owner.progress.value.Failure = "captured external execution failed"
		}
		owner.progress.mu.Unlock()
		desktopComparisons.Store(a, owner.progress)
	}
	return nil
}

func (a *app) waitDesktopExternalProof(ctx context.Context, launch *desktopNodeLaunch) (result desktopExternalProof, failure error) {
	if launch == nil || launch.external == nil {
		return result, errors.New("external proof has no captured native owner")
	}
	defer func() {
		if failure != nil && launch.external.progress != nil {
			progress := launch.external.progress
			if !progress.mu.TryLock() {
				return
			}
			progress.value.Stage, progress.value.Complete, progress.value.Failure = "failed", true, "captured external execution did not complete"
			progress.mu.Unlock()
		}
	}()
	deadline, cancel, err := desktopNativeStartupObservation(ctx, launch)
	if err != nil {
		return result, err
	}
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if deadline.Err() != nil {
			return desktopExternalProof{}, deadline.Err()
		}
		if err := a.checkNativeStartupConnectionContext(deadline); err != nil {
			return desktopExternalProof{}, err
		}
		closed, err := readDesktopExternalStoppedContext(deadline, launch)
		if err != nil {
			return desktopExternalProof{}, err
		}
		if closed {
			return desktopExternalProof{}, errors.New("native external startup failed and its captured resources were closed")
		}
		if err := a.readDesktopExternalProgressContext(deadline, launch); err != nil {
			return desktopExternalProof{}, err
		}
		proof, err := a.readDesktopExternalProofContext(deadline, launch)
		if err == nil {
			if err := desktopnetwork.LockContext(deadline, &launch.external.mu); err != nil {
				return result, err
			}
			progress := launch.external.progress
			if progress != nil {
				if err := desktopnetwork.LockContext(deadline, &progress.mu); err != nil {
					launch.external.mu.Unlock()
					return result, err
				}
			}
			// Acquire all publication locks before changing the captured result.
			// Expiry waiting for progress must not leave an adopted execution.
			if err := deadline.Err(); err != nil {
				if progress != nil {
					progress.mu.Unlock()
				}
				launch.external.mu.Unlock()
				return result, err
			}
			launch.external.execution = proof.Execution
			launch.external.checkedAt = proof.CheckedAt
			if progress != nil {
				progress.value.Stage, progress.value.Complete, progress.value.Execution, progress.value.Failure = "selected", true, proof.Execution, ""
				progress.mu.Unlock()
			}
			launch.external.mu.Unlock()
			return proof, deadline.Err()
		}
		if !errors.Is(err, os.ErrNotExist) {
			return desktopExternalProof{}, err
		}
		select {
		case <-deadline.Done():
			return desktopExternalProof{}, deadline.Err()
		case <-ticker.C:
		case <-desktopExternalProcessDone(launch):
			return desktopExternalProof{}, errors.New("native external startup exited before a valid path proof")
		}
	}
}

// Request native lease-first close before signalling the platform wrapper. A
// Windows force-stop cannot certify server cleanup; only the exact native
// acknowledgement permits the enclosing disconnect transaction to continue.
func prepareDesktopExternalStop(a *app, command *exec.Cmd) error {
	raw, exists := desktopNodeOwners.Load(a)
	if !exists {
		return nil
	}
	launch, ok := raw.(*desktopNodeLaunch)
	if !ok || launch == nil || launch.external == nil {
		return nil
	}
	if command != nil && command != launch.command {
		return errors.New("external teardown belongs to another runtime")
	}
	current := func() error {
		if raw, ok := desktopNodeOwners.Load(a); !ok || raw != launch {
			return errors.New("external teardown owner changed before acknowledgement")
		}
		a.mu.Lock()
		owned := a.cmd == nil || a.cmd == launch.command
		a.mu.Unlock()
		if !owned {
			return errors.New("external teardown cannot change a replacement connection")
		}
		return nil
	}
	if err := current(); err != nil {
		return err
	}
	owner := launch.external
	owner.mu.Lock()
	acknowledged := owner.stopAcknowledged
	owner.mu.Unlock()
	if acknowledged {
		// A later firewall-release retry may follow successful private cleanup.
		// It still refuses a new directory at the retired owner's pathname.
		if _, err := os.Lstat(launch.directory); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	if closed, err := readDesktopExternalStopped(launch); err != nil || closed {
		return errors.Join(err, current())
	}
	request := desktopExternalStop{Schema: 1, SessionID: owner.session, SourceSHA256: owner.expected.SourceSHA256}
	encoded, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err = writeDesktopRuntimeFile(launch, "stop.json", encoded, true); err != nil {
		return err
	}
	deadline := time.NewTimer(25 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := current(); err != nil {
			return err
		}
		closed, err := readDesktopExternalStopped(launch)
		if err != nil || closed {
			return errors.Join(err, current())
		}
		if desktopExternalProcessExited(launch) {
			// A dead wrapper cannot vouch for a native server lease. Preserve the
			// guard and capture; an exact close acknowledgement is still needed.
			return errors.New("native external process exited without a checked close acknowledgement; protection and private ownership retained")
		}
		select {
		case <-deadline.C:
			return errors.New("native external teardown is pending; private lease and protection ownership retained")
		case <-ticker.C:
		case <-desktopExternalProcessDone(launch):
			// Inspect the final atomically published acknowledgement once more.
		}
	}
}

func desktopExternalProfilesUnchanged(current, captured common.RouterProfile) bool {
	return reflect.DeepEqual(current, captured)
}

func (a *app) monitorDesktopExternalRuntime(launch *desktopNodeLaunch) {
	a.startDesktopExternalAutomaticMTU(launch)
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			if !a.ownsConnectionRuntime(launch.command) {
				return
			}
			if _, err := a.readDesktopExternalProof(launch); err == nil {
				continue
			}
			release, current := a.claimRuntimeMonitorOperation(launch.command)
			if !current {
				return
			}
			if release == nil {
				continue
			}
			if !a.ownsConnectionRuntime(launch.command) {
				release()
				return
			}
			if _, err := a.readDesktopExternalProof(launch); err == nil {
				release()
				continue
			}
			// A failed native proof retires measured DNS even when the physical
			// fingerprint is unchanged. Only explicit Disconnect retains drafts.
			invalidateDesktopDNSResults(a)
			err := a.stopModeWithIntent(true)
			message := "external native proof or physical network retired; protection is held"
			if err != nil {
				message += "; " + err.Error()
			}
			a.mu.Lock()
			a.state.Connected, a.state.Phase, a.state.LastError = false, "failed", message
			a.mu.Unlock()
			sessionTrackerFor(a).markRequestFailure(message)
			release()
			return
		}
	}()
}

func (a *app) readDesktopExternalProofContext(ctx context.Context, launch *desktopNodeLaunch) (desktopExternalProof, error) {
	proof, err := a.readDesktopExternalProofRecordContext(ctx, launch)
	if err == nil && launch.external.retained != nil {
		err = launch.external.retained.CurrentProof(ctx, proof)
	}
	if err == nil {
		err = a.desktopExternalProofCurrentContext(ctx, launch)
	}
	return proof, errors.Join(err, ctx.Err())
}
func (a *app) desktopExternalProofCurrentContext(ctx context.Context, launch *desktopNodeLaunch) error {
	if ctx == nil {
		return errors.New("external proof requires its original caller")
	}
	if launch == nil || launch.external == nil || launch.command == nil {
		return errors.New("external native process is no longer owned")
	}
	if err := mobilemtu.LockContext(ctx, &a.mu); err != nil {
		return err
	}
	owned := a.cmd == launch.command
	a.mu.Unlock()
	if !owned {
		return errors.New("external native process is no longer owned")
	}
	owner := launch.external
	if owner.windows != nil {
		if err := owner.windows.currentContext(ctx, true); err != nil {
			return err
		}
	} else if launch.command.Process == nil {
		return errors.New("external native process has no actual original process")
	}
	var done <-chan struct{}
	if owner.retained != nil {
		observer, ok := owner.retained.(interface {
			ProcessDoneContext(context.Context) (<-chan struct{}, error)
		})
		if !ok {
			return errors.New("retained external process has no contextual observation")
		}
		var err error
		done, err = observer.ProcessDoneContext(ctx)
		if err != nil {
			return err
		}
	} else {
		done = desktopExternalProcessDone(launch)
	}
	select {
	case <-done:
		return errors.New("native external process exited before the captured proof could be retained")
	default:
	}
	network, err := owner.currentNetworkIdentityContext(ctx)
	if err != nil {
		return err
	}
	if owner.network == "" || owner.network != network {
		return errors.New("external proof belongs to a retired physical network")
	}
	return ctx.Err()
}
func (a *app) readDesktopExternalProofRecordContext(ctx context.Context, launch *desktopNodeLaunch) (desktopExternalProof, error) {
	if err := a.desktopExternalProofCurrentContext(ctx, launch); err != nil {
		return desktopExternalProof{}, err
	}
	owner := launch.external
	raw, err := readDesktopRuntimeFileContext(ctx, launch, "proof.json", 256<<10)
	if err != nil {
		return desktopExternalProof{}, err
	}
	proof, err := validateDesktopExternalProofContext(ctx, raw, owner, time.Now())
	if err == nil {
		err = a.desktopExternalProofCurrentContext(ctx, launch)
	}
	return proof, errors.Join(err, ctx.Err())
}

func (owner *desktopExternalRuntime) currentNetworkIdentityContext(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("network observation requires its original caller")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if owner != nil && owner.networkIdentityContext != nil {
		value, err := owner.networkIdentityContext(ctx)
		return value, errors.Join(err, ctx.Err())
	}
	if owner != nil && owner.networkIdentity != nil {
		return "", errors.New("captured network observer has no contextual capability")
	}
	return physicalNetworkIdentityContext(ctx)
}

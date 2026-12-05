package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
)

var errSmartPerformanceRetain = errors.New("SMART retained the better measured configuration")

type desktopSmartPerformance struct {
	a                 *app
	operation         context.Context
	profile           common.RouterProfile
	network           string
	cache             *smartPerformanceCache
	history, measured map[string]smartPerformanceSample
	pending           []string
	revisited         map[string]bool
}

func smartPerformanceProfile(p common.RouterProfile) string {
	// EffectiveMTU is historical measurement readback. Saved Auto/Manual MTU,
	// manual value and every selected feature remain part of this identity.
	p.EffectiveMTU = 0
	return liveMeasurementProfileToken(p)
}

func (a *app) smartPerformanceStore() *smartPerformanceCache {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.smartPerformance == nil {
		a.smartPerformance = new(smartPerformanceCache)
	}
	return a.smartPerformance
}

func smartPerformanceKey(a *app, profile common.RouterProfile, mode, network string) string {
	if a == nil || network == "" {
		return ""
	}
	files, err := readDesktopSelectedNodeAssets(clientRoot(a), profile, mode)
	if err != nil {
		return ""
	}
	defer func() {
		for _, body := range files {
			clear(body)
		}
	}()
	start, err := readDesktopNodeStartAssets(clientRoot(a), profile, mode)
	if err != nil {
		return ""
	}
	defer func() {
		for _, body := range start {
			clear(body)
		}
	}()
	assets, err := desktopNodeAssetsIdentity(mode, files, start)
	if err != nil {
		return ""
	}
	return smartPerformanceKeyForAssets(profile, network, assets)
}

func smartPerformanceKeyForAssets(profile common.RouterProfile, network, assets string) string {
	sum := sha256.Sum256([]byte(network + "\x00" + smartPerformanceProfile(profile) + "\x00" + assets))
	return hex.EncodeToString(sum[:])
}

// Only the native transport actually captured by this measurement may supply
// its original constructor input. A current file or a restored display label
// cannot stand in for that immutable source.
type smartPerformanceSource interface {
	PerformanceSource(context.Context) (string, error)
}

func smartPerformanceCapturedInput(ctx context.Context) (string, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", errors.New("SMART cache has no original live measurement caller")
	}
	var source smartPerformanceSource
	if raw := ctx.Value(desktopPairedMeasurementContextKey{}); raw != nil {
		paired, ok := raw.(*desktopPairedMeasurementBinding)
		if !ok || paired == nil || paired.current(ctx) != nil {
			return "", errors.New("SMART cache lost its captured paired measurement")
		}
		source, _ = paired.measurement.(smartPerformanceSource)
	} else if capture, ok := ctx.Value(speedLabTunnelDialerKey{}).(speedLabTunnelDialCapture); ok {
		source, _ = capture.dialer.(smartPerformanceSource)
	}
	if source == nil {
		return "", errors.New("SMART cache has no captured native source capability")
	}
	input, err := source.PerformanceSource(ctx)
	if err != nil || validateSpeedLabMeasurementTransportContext(ctx) != nil {
		return "", errors.New("SMART cache lost its original native source")
	}
	return input, nil
}

// Input comes only from the retained native source capability above. Decode
// its bounded private Files/Start in memory; this grants no path authority.
func smartPerformanceKeyFromInput(profile common.RouterProfile, mode, network, currentKey, input string) string {
	if currentKey == "" || network == "" || len(input) == 0 || len(input) > mobilemultihop.NodeLaunchInputLimit {
		return ""
	}
	var captured struct {
		Schema       int    `json:"schema"`
		Kind         string `json:"kind"`
		Mode         string `json:"mode"`
		Files        string `json:"files"`
		ProfileJSON  string `json:"profile_json"`
		Start        string `json:"start"`
		DNSBootstrap string `json:"dns_bootstrap"`
	}
	if json.Unmarshal([]byte(input), &captured) != nil || captured.Schema != 1 || captured.Kind != "routervpn-node-launch-input" || captured.Mode != mode {
		return ""
	}
	type profileWire common.RouterProfile
	var original profileWire
	if json.Unmarshal([]byte(captured.ProfileJSON), &original) != nil || smartPerformanceProfile(common.RouterProfile(original)) != smartPerformanceProfile(profile) {
		return ""
	}
	bootstrap, err := desktopNodeDNSBootstrap(profile)
	if err != nil || captured.DNSBootstrap != bootstrap {
		return ""
	}
	var files, start map[string][]byte
	defer func() {
		for _, body := range files {
			clear(body)
		}
		for _, body := range start {
			clear(body)
		}
	}()
	if json.Unmarshal([]byte(captured.Files), &files) != nil || len(files) == 0 {
		return ""
	}
	if captured.Start != "" && json.Unmarshal([]byte(captured.Start), &start) != nil {
		return ""
	}
	assets, err := desktopNodeAssetsIdentity(mode, files, start)
	if err != nil {
		return ""
	}
	if key := smartPerformanceKeyForAssets(profile, network, assets); key == currentKey {
		return key
	}
	return ""
}

func newDesktopSmartPerformance(a *app, profile common.RouterProfile) *desktopSmartPerformance {
	operation := a.connectionOperationContextOrBackground()
	network, err := physicalNetworkIdentityContext(operation)
	if err != nil || network == "" {
		return nil
	}
	p := &desktopSmartPerformance{a: a, operation: operation, profile: cloneRouterProfile(profile), network: network,
		cache: a.smartPerformanceStore(), history: map[string]smartPerformanceSample{}, measured: map[string]smartPerformanceSample{}, revisited: map[string]bool{}}
	for _, mode := range a.modes {
		if !mode.AutoEligible {
			continue
		}
		// A cold cache still compares the remaining catalog after first Connect.
		// The ordinary filters and fresh path/measurement proofs remain required.
		p.pending = append(p.pending, mode.ID)
		if s, ok := p.cache.get(smartPerformanceKey(a, profile, mode.ID, network), time.Now()); ok {
			p.history[mode.ID] = s
		}
	}
	return p
}

// This runs only AFTER the initial proven connection has been reported. It
// shares Speed Lab's exclusive traffic owner and exact runtime/path proof.
// Missing baseline authority retains the first proved connection without
// authorizing an unmeasured reduction.
func (p *desktopSmartPerformance) observe(mode common.Mode) bool {
	if p == nil || p.a.checkCapturedConnectionOperation(p.operation) != nil {
		return false
	}
	key := smartPerformanceKey(p.a, p.profile, mode.ID, p.network)
	if key == "" {
		return false
	}
	finish, err := beginSpeedLabRun(p.a)
	if err != nil {
		return false
	}
	defer finish()
	ctx, cancel := context.WithTimeout(p.operation, 12*time.Second)
	defer cancel()
	releaseMTU, err := p.a.holdDesktopMTUForMeasurement(ctx)
	if err != nil {
		return false
	}
	defer releaseMTU()
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/api/speed-lab/run", nil)
	path, m, _, err := p.a.speedLabCurrentExpected(r, speedLabRequest{}, speedLabDuration{Mode: "smart-background", MinSeconds: 2, MaxSeconds: 2}, 2*time.Second, 2*time.Second)
	if err != nil || ctx.Err() != nil || p.a.checkCapturedConnectionOperation(p.operation) != nil || path.Topology != "router" || path.NodeID != p.profile.ID || path.RuntimeMode != mode.ID {
		return false
	}
	network, err := physicalNetworkIdentityContext(ctx)
	if err != nil || network != p.network || key != smartPerformanceKey(p.a, p.profile, mode.ID, network) {
		return false
	}
	p.a.mu.Lock()
	current, ok := p.a.profileByIDLocked(p.profile.ID)
	p.a.mu.Unlock()
	if !ok || smartPerformanceProfile(current) != smartPerformanceProfile(p.profile) {
		return false
	}
	s, valid := smartSampleFromSpeedLab(mode.ID, m)
	if !valid {
		return false
	}
	p.measured[mode.ID], p.history[mode.ID] = s, s
	p.pending = append(p.pending, mode.SmartSimplify...)
	// Only Speed Lab's source-checked observation hook may cache a sample.
	// This run can still rank a proved current path without transferable hints.
	sessionTrackerFor(p.a).strategyEvent("smart-performance", mode.ID+" measured speed, idle latency and latency under download/upload load")
	return true
}

func (p *desktopSmartPerformance) preferred() string {
	if p == nil {
		return ""
	}
	samples := make([]smartPerformanceSample, 0, len(p.measured))
	for _, s := range p.measured {
		samples = append(samples, s)
	}
	if order := rankSmartPerformance(samples, time.Now()); len(order) != 0 {
		return order[0]
	}
	return ""
}

// Keep every old simplification edge. Previously measured alternatives are
// additional hints; they still pass the old filters, Connect proof and a new
// measurement. Failed/unknown measurements never become a zero-latency winner.
func (p *desktopSmartPerformance) candidates(best common.Mode, visited map[string]bool) []string {
	if p == nil {
		return best.SmartSimplify
	}
	ids := append(append([]string{}, best.SmartSimplify...), p.pending...)
	history := make([]smartPerformanceSample, 0, len(p.history))
	for _, s := range p.history {
		history = append(history, s)
	}
	order := rankSmartPerformance(history, time.Now())
	ids = append(ids, order...)
	ranks := map[string]int{}
	for i, id := range order {
		ranks[id] = i
	}
	seen := map[string]bool{}
	var unvisited []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] && !visited[id] {
			seen[id] = true
			unvisited = append(unvisited, id)
		}
	}
	sort.SliceStable(unvisited, func(i, j int) bool {
		a, aok := ranks[unvisited[i]]
		b, bok := ranks[unvisited[j]]
		if aok != bok {
			return aok
		}
		return aok && a < b
	})
	if len(unvisited) != 0 {
		return unvisited
	}
	// A later fastest sample can move the global 90% band. Re-prove an earlier
	// winner once rather than using a non-transitive pairwise speed comparator.
	if id := p.preferred(); id != "" && id != best.ID && !p.revisited[id] {
		p.revisited[id] = true
		delete(visited, id)
		return []string{id}
	}
	return nil
}

func (p *desktopSmartPerformance) hasMore(best common.Mode, visited map[string]bool) bool {
	if p == nil {
		return false
	}
	for _, id := range append(append([]string{}, best.SmartSimplify...), p.pending...) {
		id = strings.TrimSpace(id)
		if id != "" && !visited[id] {
			return true
		}
	}
	for id, sample := range p.history {
		if !visited[id] && sample.valid(time.Now()) {
			return true
		}
	}
	id := p.preferred()
	return id != "" && id != best.ID && !p.revisited[id]
}

func smartSampleFromSpeedLab(mode string, m speedLabMeasurement) (smartPerformanceSample, bool) {
	if m.Idle.Samples < 3 || m.Idle.Failed != 0 || m.Download.LoadedLatency.Samples < 2 || m.Download.LoadedLatency.Failed != 0 || m.Upload.LoadedLatency.Samples < 2 || m.Upload.LoadedLatency.Failed != 0 {
		return smartPerformanceSample{}, false
	}
	s := smartPerformanceSample{Mode: mode, Download: m.Download.Mbps, Upload: m.Upload.Mbps, Idle: m.Idle.MedianMs,
		DownloadLoaded: m.Download.LoadedLatency.MedianMs, UploadLoaded: m.Upload.LoadedLatency.MedianMs, Observed: m.Finished}
	return s, s.valid(time.Now())
}

func (a *app) smartSpeedLabObservation(ctx context.Context, identity speedLabPathIdentity, path speedLabPath, m speedLabMeasurement) (string, smartPerformanceSample) {
	if path.Topology != "router" || path.NodeID == "" || path.RuntimeMode == "" || identity.RouterID != path.NodeID || identity.Network == "" {
		return "", smartPerformanceSample{}
	}
	s, ok := smartSampleFromSpeedLab(path.RuntimeMode, m)
	if !ok {
		return "", smartPerformanceSample{}
	}
	a.mu.Lock()
	profile, found := a.profileByIDLocked(path.NodeID)
	profile = cloneRouterProfile(profile)
	a.mu.Unlock()
	if !found {
		return "", smartPerformanceSample{}
	}
	profile.DAITAEnabled, profile.JumboTUN, profile.SocksEnabled = identity.Options[0], identity.Options[1], identity.Options[2]
	key := smartPerformanceKey(a, profile, path.RuntimeMode, identity.Network)
	input, err := smartPerformanceCapturedInput(ctx)
	if err != nil {
		return "", smartPerformanceSample{}
	}
	key = smartPerformanceKeyFromInput(profile, path.RuntimeMode, identity.Network, key, input)
	if key == "" || validateSpeedLabIdentityContext(ctx, a, identity) != nil || validateSpeedLabMeasurementTransportContext(ctx) != nil {
		return "", smartPerformanceSample{}
	}
	return key, s
}

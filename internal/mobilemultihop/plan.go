// Package mobilemultihop composes and compares local/server exits inside one
// already-owned mobile TUN. It does not start another OS VPN or alter host routes.
package mobilemultihop

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/mobilepq"
	"router-vpn/internal/multihoprelay"
	"router-vpn/internal/nativecomposite"
	"router-vpn/internal/nativeopenvpn"
	"router-vpn/internal/routechoice"
)

const LocalTag = "routervpn-execution-local"
const ServerTag = "routervpn-execution-server"
const SelectorTag = "proxy"

var exactID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var proofID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var Targets = []string{"https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace"}

// Metadata is captured from the paired entry and exit, never the mutable UI.
// It contains credentials and must not be returned by a progress/status API.
type Metadata struct {
	TransportCapability     string `json:"transport_capability,omitempty"`
	EntryPacketMTU          string `json:"entry_packet_mtu,omitempty"`
	ExitPacketRequestedMTU  string `json:"exit_packet_requested_mtu,omitempty"`
	ExitPacketEffectiveMTU  string `json:"exit_packet_effective_mtu,omitempty"`
	PacketDataOverhead      string `json:"packet_data_overhead,omitempty"`
	PacketControlMax        string `json:"packet_control_max,omitempty"`
	SOCKSDatagramBoundState string `json:"socks_datagram_bound_state,omitempty"`
	SOCKSDatagramDataMax    string `json:"socks_datagram_data_max,omitempty"`
	SOCKSDatagramControlMax string `json:"socks_datagram_control_max,omitempty"`
	PacketMTUState          string `json:"packet_mtu_state,omitempty"`
	EntryKind               string `json:"entry_kind,omitempty"`
	EntryID                 string `json:"entry_id"`
	ExitID                  string `json:"exit_id"`
	EntryNodeID             string `json:"entry_node_id"`
	ExitNodeID              string `json:"exit_node_id"`
	ExitPublicIP            string `json:"exit_public_ip,omitempty"`
	EntryAPI                string `json:"entry_api"`
	ExitAPI                 string `json:"exit_api"`
	EntryToken              string `json:"entry_token"`
	ExitToken               string `json:"exit_token"`
	EntryTag                string `json:"entry_tag"`
	EntryMode               string `json:"entry_mode,omitempty"`
	EntryStartLayer         string `json:"entry_start_layer,omitempty"`
	ExitMode                string `json:"exit_mode"`
	ExitStartLayer          string `json:"exit_start_layer,omitempty"`
	Execution               string `json:"execution"`
	// Runtime-only restore pins from a previously proved server owner. An
	// initial connection may omit them; discovery cannot replace captured pins.
	ExpectedPacketPublicKey  string `json:"expected_packet_public_key,omitempty"`
	ExpectedPQClientIdentity string `json:"expected_pq_client_identity,omitempty"`
}

// Engine must dial the named outbound on the same retained native instance.
// A recreated instance, network transition, sleep/wake or stop invalidates it.
type Engine interface {
	Identity() string
	Dial(context.Context, string, string) (net.Conn, error)
	Select(string) error
	Selected() string
}

type Progress struct {
	DNSProven           bool                      `json:"dns_proven,omitempty"`
	PublicExitIP        string                    `json:"public_exit_ip,omitempty"`
	Stage               string                    `json:"stage"`
	Complete            bool                      `json:"complete"`
	Execution           string                    `json:"execution,omitempty"`
	Measurements        []routechoice.Measurement `json:"measurements"`
	Failure             string                    `json:"failure,omitempty"`
	LastNodeMeasurement string                    `json:"last_node_measurement,omitempty"`
	ExternalMeasurement string                    `json:"external_measurement,omitempty"`
}

type Controller struct {
	parallelDNS         bool
	meta                Metadata
	config              string
	proposal            multihoprelay.Request
	expected            multihoprelay.Lease
	localPublicKey      string
	localPQIdentity     string
	generation          atomic.Uint64
	mu                  sync.Mutex
	progress            Progress
	engine              Engine
	engineID            string
	cancel              context.CancelFunc
	runDone             chan struct{}
	leaseMu             sync.Mutex
	leaseDeadline       atomic.Pointer[time.Time]
	ownsLease           bool
	leaseStop           LeaseStop
	leaseStopCapture    LeaseStopCapture
	renewCancel         context.CancelFunc
	renewDone           chan struct{}
	imported            *importedEntry
	external            *ExternalPolicy
	externalResponseTLS *tls.Config // Unexported loopback-test trust; nil in every host bridge.
	openvpnTransport    map[string]any
	openvpnResponses    nativeopenvpn.ResponseProbes
	openvpnActive       atomic.Pointer[openVPNRemoteState]
	openvpnRemoteCancel context.CancelFunc
	openvpnRemoteDone   chan struct{}

	// Tests capture a failed clock before proof I/O. Lease exchanges never use it.
	testProofInterval func() (hopmeasure.Interval, error)
}

func exactJSON(data []byte, output any, limit int) error {
	bad := errors.New("bounded unambiguous multihop JSON required")
	if len(data) == 0 || len(data) > limit || !utf8.Valid(data) {
		return bad
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var check func(int) error
	check = func(depth int) error {
		if depth > 48 {
			return bad
		}
		t, e := decoder.Token()
		if e != nil {
			return bad
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				k, e := decoder.Token()
				s, ok := k.(string)
				if e != nil || !ok || seen[s] {
					return bad
				}
				seen[s] = true
				if e = check(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim('}') {
				return bad
			}
		case '[':
			for decoder.More() {
				if e := check(depth + 1); e != nil {
					return e
				}
			}
			end, e := decoder.Token()
			if e != nil || end != json.Delim(']') {
				return bad
			}
		default:
			return bad
		}
		return nil
	}
	if check(0) != nil {
		return bad
	}
	if _, e := decoder.Token(); e != io.EOF {
		return bad
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(output) != nil {
		return bad
	}
	return nil
}
func privateAPI(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u == nil || !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("private paired Router API required")
	}
	ip, e := netip.ParseAddr(u.Hostname())
	if e != nil || ip.Zone() != "" || !ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return nil, errors.New("private literal Router API required")
	}
	if port, e := strconv.Atoi(u.Port()); e != nil || port < 1 || port > 65535 {
		return nil, errors.New("explicit Router API port required")
	}
	return u, nil
}
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}

func New(config, metadata string) (*Controller, error) {
	var meta Metadata
	if exactJSON([]byte(metadata), &meta, 16384) != nil {
		return nil, errors.New("invalid frozen multihop metadata")
	}
	// Older captures copied a previously observed paired address into this
	// field. A new session proves its current exit after the private node.
	meta.ExitPublicIP = ""
	if meta.EntryKind != "" {
		return nil, errors.New("imported entry requires its complete captured source constructor")
	}
	if err := validateMetadataIdentityPins(metadata, meta); err != nil {
		return nil, err
	}
	if meta.EntryStartLayer != "" && !MAXMode(meta.EntryMode) && !CompositeMode(meta.EntryMode) || meta.ExitStartLayer != "" && !MAXMode(meta.ExitMode) && !CompositeMode(meta.ExitMode) {
		return nil, errors.New("captured entry or exit layer requires its authenticated native source")
	}
	if !exactID.MatchString(meta.EntryID) || !exactID.MatchString(meta.ExitID) || meta.EntryID == meta.ExitID || !proofID.MatchString(meta.EntryNodeID) || !proofID.MatchString(meta.ExitNodeID) || meta.EntryNodeID == meta.ExitNodeID {
		return nil, errors.New("distinct paired multihop identities required")
	}
	if meta.EntryTag != "entry-wg" && meta.EntryTag != "routervpn-hop-entry" {
		return nil, errors.New("unowned entry endpoint")
	}
	if meta.EntryMode == "" {
		meta.EntryMode = "wg"
	}
	if !awgpolicy.WireGuardFamily(meta.EntryMode) && !IsPQMode(meta.EntryMode) && !MAXMode(meta.EntryMode) && !ProxyEntryMode(meta.EntryMode) && !CompositeMode(meta.EntryMode) {
		return nil, errors.New("unimplemented entry transport")
	}
	if !multihoprelay.PacketMode(meta.ExitMode) && !MAXMode(meta.ExitMode) && meta.ExitMode != "shadowsocks" && meta.ExitMode != "hysteria2" && !multihoprelay.NaiveMode(meta.ExitMode) && !XrayEntryMode(meta.ExitMode) && !CompositeMode(meta.ExitMode) {
		return nil, errors.New("unimplemented exit transport")
	}
	if meta.Execution != "local" && meta.Execution != "server" && meta.Execution != "auto" {
		return nil, errors.New("select local, server, or auto execution")
	}
	entry, e := privateAPI(meta.EntryAPI)
	if e != nil {
		return nil, e
	}
	if _, e = privateAPI(meta.ExitAPI); e != nil {
		return nil, e
	}
	for _, token := range []string{meta.EntryToken, meta.ExitToken} {
		if len(token) < 1 || len(token) > 4096 || strings.ContainsAny(token, "\r\n\x00") {
			return nil, errors.New("invalid node credential")
		}
	}
	var root map[string]any
	if exactJSON([]byte(config), &root, 4<<20) != nil || root == nil {
		return nil, errors.New("invalid owned mobile graph")
	}
	route, ok := root["route"].(map[string]any)
	if !ok || route["final"] != "proxy" {
		return nil, errors.New("mobile graph lost its exit final route")
	}
	if endpoints, exists := root["endpoints"]; exists {
		if _, ok := endpoints.([]any); !ok {
			return nil, errors.New("invalid native endpoints")
		}
	}
	if err := validateMAXGraphOwners(root, meta); err != nil {
		return nil, err
	}
	if err := validateCompositeGraphOwners(root, meta); err != nil {
		return nil, err
	}
	var local map[string]any
	var exitList string
	entryCount, exitCount := 0, 0
	for _, list := range []string{"outbounds", "endpoints"} {
		values, _ := root[list].([]any)
		for _, raw := range values {
			value, ok := raw.(map[string]any)
			if !ok {
				return nil, errors.New("invalid mobile outbound")
			}
			if value["tag"] == LocalTag || value["tag"] == ServerTag {
				return nil, errors.New("execution tags already owned")
			}
			if value["tag"] == meta.EntryTag {
				entryCount++
				expectedEntry := proxyEntryType(meta.EntryMode)
				expectedList := "outbounds"
				if awgpolicy.WireGuardFamily(meta.EntryMode) {
					expectedList = "endpoints"
					expectedEntry = "wireguard"
					if meta.EntryMode != "wg" {
						expectedEntry = AmneziaType
					}
				}
				if MAXMode(meta.EntryMode) {
					expectedList, expectedEntry = "endpoints", PQType
				}
				if CompositeMode(meta.EntryMode) {
					expectedList, expectedEntry = "outbounds", nativecomposite.Type
				}
				if IsPQMode(meta.EntryMode) {
					expectedList, expectedEntry = "endpoints", PQType
					if err := validatePQEntry(value, meta.EntryMode, meta.EntryNodeID); err != nil {
						return nil, err
					}
				}
				if list != expectedList {
					return nil, errors.New("entry transport is not owned by its native manager")
				}
				if ProxyEntryMode(meta.EntryMode) {
					if err := validateProxyEntry(value, meta.EntryMode); err != nil {
						return nil, err
					}
				}
				if value["type"] != expectedEntry {
					return nil, errors.New("entry label does not match the owned native endpoint")
				}
				if expectedEntry == AmneziaType {
					raw, err := json.Marshal(value)
					if err != nil {
						return nil, err
					}
					if _, err = AmneziaRuntimeConfig(string(raw)); err != nil {
						return nil, err
					}
				}
			}
			if value["tag"] == "proxy" {
				exitCount++
				local = value
				exitList = list
			}
		}
	}
	if entryCount != 1 || exitCount != 1 || local == nil || !MAXMode(meta.ExitMode) && !CompositeMode(meta.ExitMode) && local["detour"] != meta.EntryTag {
		return nil, errors.New("exact nested local graph required")
	}
	expectedType := proxyEntryType(meta.ExitMode)
	if expectedType == "wg" {
		expectedType = "wireguard"
	} else if awgpolicy.IsMode(expectedType) {
		expectedType = AmneziaType
	}
	if MAXMode(meta.ExitMode) {
		expectedType = PQType
	}
	if CompositeMode(meta.ExitMode) {
		expectedType = nativecomposite.Type
		if exitList != "outbounds" {
			return nil, errors.New("composite exit requires its native outbound manager")
		}
	}
	if IsPQMode(meta.ExitMode) {
		expectedType = PQType
		if exitList != "endpoints" {
			return nil, errors.New("PQ exit requires its native endpoint owner")
		}
		if err := validatePQExit(local, meta.ExitMode, meta.ExitNodeID, meta.EntryTag); err != nil {
			return nil, err
		}
	}
	if local["type"] != expectedType {
		return nil, errors.New("exit label does not match the dataplane")
	}
	if multihoprelay.NaiveMode(meta.ExitMode) {
		if exitList != "outbounds" {
			return nil, errors.New("Naive exit requires its native outbound manager")
		}
		detached := make(map[string]any, len(local))
		for key, value := range local {
			if key != "detour" {
				detached[key] = value
			}
		}
		if err := multihoprelay.ValidateNaiveTransport(detached, meta.ExitMode); err != nil {
			return nil, err
		}
	}
	if XrayEntryMode(meta.ExitMode) {
		if exitList != "outbounds" {
			return nil, errors.New("native Xray exit belongs to the outbound manager")
		}
		if err := validateNestedXrayExit(local, meta.ExitMode, meta.EntryTag); err != nil {
			return nil, err
		}
	}
	if expectedType == AmneziaType {
		raw, err := json.Marshal(local)
		if err != nil {
			return nil, err
		}
		if _, err = AmneziaRuntimeConfig(string(raw)); err != nil {
			return nil, err
		}
	}
	c := &Controller{meta: meta, progress: Progress{Stage: "prepared", Measurements: []routechoice.Measurement{}}}
	dns, _ := root["dns"].(map[string]any)
	servers, _ := dns["servers"].([]any)
	for _, raw := range servers {
		row, _ := raw.(map[string]any)
		if row["tag"] == dns["final"] && row["type"] == ParallelDNSType {
			if raw, present := dns["rules"]; present {
				if rules, ok := raw.([]any); !ok || len(rules) != 0 {
					return nil, errors.New("parallel DNS requires the selected resolver for every application query")
				}
			}
			if selectedDNSPrimary(servers, row, "proxy") == nil {
				return nil, errors.New("parallel DNS members must use the final path selector")
			}
			c.parallelDNS = true
		}
	}
	c.generation.Store(1)
	nonce, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	user, e := randomHex(24)
	if e != nil {
		return nil, e
	}
	password, e := randomHex(24)
	if e != nil {
		return nil, e
	}
	var seed [1]byte
	if _, e = rand.Read(seed[:]); e != nil {
		return nil, e
	}
	c.proposal = multihoprelay.Request{SessionID: nonce, EntryNodeID: meta.EntryNodeID, ExitID: meta.ExitID, ExitMode: meta.ExitMode, Port: 26240 + int(seed[0]%32), Username: user, Password: password}
	c.proposal.ExpectedPacketPublicKey = meta.ExpectedPacketPublicKey
	c.proposal.ExpectedPQClientIdentity = meta.ExpectedPQClientIdentity
	if MAXMode(meta.ExitMode) || CompositeMode(meta.ExitMode) {
		c.proposal.ExitStartLayer = meta.ExitStartLayer
	}
	c.expected = multihoprelay.Lease{Request: c.proposal, NodeID: meta.EntryNodeID, ExitNodeID: meta.ExitNodeID, Host: entry.Hostname(), Port: c.proposal.Port, Username: user, Password: password}
	if multihoprelay.PacketMode(meta.ExitMode) || MAXMode(meta.ExitMode) {
		text, _ := local["private_key"].(string)
		key, e := base64.StdEncoding.Strict().DecodeString(text)
		if e != nil || len(key) != 32 {
			return nil, errors.New("invalid local WireGuard key")
		}
		private, e := ecdh.X25519().NewPrivateKey(key)
		if e != nil {
			return nil, e
		}
		c.localPublicKey = base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())
	}
	if IsPQMode(meta.ExitMode) || MAXMode(meta.ExitMode) {
		raw, err := json.Marshal(local)
		if err != nil {
			return nil, err
		}
		runtime, err := PQRuntimeConfig(string(raw))
		if err != nil {
			return nil, err
		}
		c.localPQIdentity, err = mobilepq.ClientIdentity(runtime.PQ)
		runtime.PQ.Erase()
		if err != nil {
			return nil, err
		}
	}
	if err := c.validateServerIdentityPins(false); err != nil {
		return nil, err
	}
	local["tag"] = LocalTag
	outbounds, _ := root["outbounds"].([]any)
	outbounds = append(outbounds, map[string]any{"type": "socks", "tag": ServerTag, "server": c.expected.Host, "server_port": c.expected.Port, "version": "5", "username": user, "password": password, "detour": meta.EntryTag})
	initial := LocalTag
	if meta.Execution == "server" {
		initial = ServerTag
	}
	outbounds = append(outbounds, map[string]any{"type": "selector", "tag": "proxy", "outbounds": []string{LocalTag, ServerTag}, "default": initial, "interrupt_exist_connections": true})
	root["outbounds"] = outbounds
	// All existing DNS detours and exit-proof routes still point to proxy, now the
	// selected encrypted path. The comparator dials individual tags internally.
	encoded, e := json.Marshal(root)
	if e != nil {
		return nil, e
	}
	c.config = string(encoded)
	return c, nil
}
func (c *Controller) Config() string { return c.config }
func (c *Controller) ProgressJSON() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	progress := c.progress
	if c.generation.Load() != 1 || !progress.Complete || progress.Stage != "selected" {
		progress.DNSProven, progress.PublicExitIP = false, ""
	}
	b, _ := json.Marshal(progress)
	return string(b)
}
func (c *Controller) invalidate() {
	c.generation.Add(1)
	c.mu.Lock()
	if c.cancel != nil {
		c.cancel()
	}
	c.mu.Unlock()
}
func (c *Controller) NetworkChanged() { c.invalidate() }
func (c *Controller) valid() bool {
	if c.imported != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		return c.requireValidContext(ctx) == nil
	}
	return c.engine != nil && c.engine.Identity() != "" && c.engine.Identity() == c.engineID && c.generation.Load() == 1
}
func (c *Controller) candidate(execution routechoice.Execution) routechoice.Candidate {
	return routechoice.Candidate{Execution: execution, Transport: c.meta.ExitMode, EntryID: c.meta.EntryID, ExitID: c.meta.ExitID}
}
func (c *Controller) event(event routechoice.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if event.Stage == "activation-failed" {
		// Only the original active comparison can retire its own previously
		// measured candidate. A late event cannot alter completed progress.
		if c.generation.Load() != 1 || c.progress.Complete || event.Result == nil ||
			event.Candidate != c.candidate(event.Candidate.Execution) ||
			event.Result.Candidate != event.Candidate || event.Result.Eligible ||
			event.Result.ScoreMS != nil || event.Result.Failure == "" {
			return
		}
		for i := range c.progress.Measurements {
			if c.progress.Measurements[i].Candidate == event.Candidate {
				c.progress.Measurements[i] = *event.Result
				c.progress.Stage = event.Stage
				return
			}
		}
		return
	}
	c.progress.Stage = event.Stage
	if event.Stage == "measured" && event.Result != nil {
		c.progress.Measurements = append(c.progress.Measurements, *event.Result)
	}
}
func (c *Controller) failed(message string) {
	c.mu.Lock()
	if !c.progress.Complete {
		// Partial trials are not eligible after cancellation or failed
		// activation. Completed selected measurements remain historical.
		for i := range c.progress.Measurements {
			row := &c.progress.Measurements[i]
			row.Eligible, row.ScoreMS = false, nil
			if row.Failure == "" {
				row.Failure = message
			}
		}
	}
	c.progress.Complete = true
	c.progress.Stage = "failed"
	c.progress.Failure = message
	c.mu.Unlock()
}
func (c *Controller) requireValid() error {
	if !c.valid() {
		return fmt.Errorf("mobile multihop session or network changed")
	}
	return nil
}

// Native engines expose a cancellable read of their original owner. Imported
// proofs require it; older non-native paired engines keep their prior contract.
func (c *Controller) requireValidContext(ctx context.Context) error {
	if c == nil {
		return errors.New("multihop owner retired")
	}
	if err := externalObservationLock(ctx, &c.mu); err != nil {
		return err
	}
	engine, expected := c.engine, c.engineID
	c.mu.Unlock()
	if engine == nil || c.generation.Load() != 1 {
		return errors.New("multihop owner retired")
	}
	var identity string
	var err error
	if _, ok := engine.(interface {
		IdentityContext(context.Context) (string, error)
	}); ok {
		identity, err = externalObservedIdentity(ctx, engine)
	} else if c.imported != nil {
		return errors.New("imported engine has no bounded identity observation")
	} else {
		// Preserve the existing non-native paired engine contract.
		identity = engine.Identity()
	}
	if err != nil {
		return err
	}
	if err = externalObservationLock(ctx, &c.mu); err != nil {
		return err
	}
	defer c.mu.Unlock()
	if identity == "" || identity != expected || c.engine != engine || c.engineID != expected || c.generation.Load() != 1 {
		return errors.New("multihop owner changed")
	}
	return ctx.Err()
}

func (c *Controller) selectionContext(ctx context.Context) (string, error) {
	if c == nil {
		return "", errors.New("multihop owner retired")
	}
	if err := externalObservationLock(ctx, &c.mu); err != nil {
		return "", err
	}
	engine := c.engine
	c.mu.Unlock()
	if engine == nil || c.generation.Load() != 1 {
		return "", errors.New("multihop owner retired")
	}
	var selected string
	var err error
	if _, ok := engine.(interface {
		SelectedContext(context.Context) (string, error)
	}); ok {
		selected, err = externalObservedSelection(ctx, engine)
	} else if c.imported != nil {
		return "", errors.New("imported engine has no bounded selector observation")
	} else {
		selected = engine.Selected()
	}
	if err != nil {
		return "", err
	}
	if err = externalObservationLock(ctx, &c.mu); err != nil {
		return "", err
	}
	defer c.mu.Unlock()
	if c.engine != engine || c.generation.Load() != 1 {
		return "", errors.New("multihop owner changed")
	}
	return selected, ctx.Err()
}

// Selection is a mutation of the original retained engine. External engines
// must admit the caller before committing; a completed native commit remains
// joined even when cancellation arrives during persistence or stream closure.
func (c *Controller) selectContext(ctx context.Context, tag string) error {
	if err := c.requireValidContext(ctx); err != nil {
		return err
	}
	if err := externalObservationLock(ctx, &c.mu); err != nil {
		return err
	}
	engine := c.engine
	external := c.external != nil
	c.mu.Unlock()
	if selector, ok := engine.(interface {
		SelectContext(context.Context, string) error
	}); ok {
		if err := selector.SelectContext(ctx, tag); err != nil {
			return err
		}
	} else if external {
		return errors.New("external engine has no owned selection context")
	} else if err := engine.Select(tag); err != nil {
		// Preserve older non-native paired engines while shipping native
		// adapters adopt the context-aware mutation contract.
		return err
	}
	return c.requireValidContext(ctx)
}

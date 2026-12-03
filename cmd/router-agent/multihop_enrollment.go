package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"router-vpn/internal/common"
	"router-vpn/internal/enrollment"
	"router-vpn/internal/mobilemultihop"
	"router-vpn/internal/multihoprelay"
)

func enrolledCaptureDevice(token, peer string) (enrollment.AccessDevice, error) {
	body, err := enrollmentRead(getenv("ROUTER_VPN_ENROLLMENT_ACCESS", "/var/lib/router-vpn-enrollment-access/access.json"), 4<<20)
	var access enrollment.Access
	if err != nil || json.Unmarshal(body, &access) != nil || enrollment.ValidateAccess(access) != nil {
		return enrollment.AccessDevice{}, multihoprelay.ErrOwnership
	}
	for _, device := range access.Devices {
		if !device.Enabled || !device.Published || device.Revoked || device.ProfileID == "" || len(device.RawSources) == 0 || subtle.ConstantTimeCompare([]byte(token), []byte(device.Token)) != 1 {
			continue
		}
		for _, tunnel := range device.Peers {
			for _, raw := range tunnel.AllowedIPs {
				prefix, err := netip.ParsePrefix(raw)
				if err == nil && prefix.Addr().String() == peer {
					return device, nil
				}
			}
		}
	}
	return enrollment.AccessDevice{}, multihoprelay.ErrOwnership
}

func enrollmentExactJSON(raw []byte, value any, limit int) error {
	if len(raw) == 0 || len(raw) > limit || !utf8.Valid(raw) {
		return multihoprelay.ErrOwnership
	}
	check := json.NewDecoder(bytes.NewReader(raw))
	var visit func(int) bool
	visit = func(depth int) bool {
		if depth > 48 {
			return false
		}
		token, err := check.Token()
		if err != nil {
			return false
		}
		delim, compound := token.(json.Delim)
		if !compound {
			return true
		}
		seen := map[string]bool{}
		if delim != '{' && delim != '[' {
			return false
		}
		for check.More() {
			if delim == '{' {
				key, err := check.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !visit(depth + 1) {
				return false
			}
		}
		end, err := check.Token()
		return err == nil && (delim == '{' && end == json.Delim('}') || delim == '[' && end == json.Delim(']'))
	}
	if !visit(0) {
		return multihoprelay.ErrOwnership
	}
	if _, err := check.Token(); err != io.EOF {
		return multihoprelay.ErrOwnership
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) != nil || decoder.Decode(new(any)) != io.EOF {
		return multihoprelay.ErrOwnership
	}
	return nil
}

func enrolledAssetMap(raw string, expected map[string]string) error {
	var files map[string]string
	if len(expected) == 0 || enrollmentExactJSON([]byte(raw), &files, 16<<20) != nil || len(files) != len(expected) {
		return multihoprelay.ErrOwnership
	}
	for name, encoded := range files {
		body, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return multihoprelay.ErrOwnership
		}
		sum := sha256.Sum256(body)
		clear(body)
		if hex.EncodeToString(sum[:]) != expected[name] {
			return multihoprelay.ErrOwnership
		}
	}
	return nil
}

func validateEnrolledCapture(c mobilemultihop.EnrolledNodeChainCapture, device enrollment.AccessDevice, node string) error {
	var input struct {
		Kind           string `json:"kind"`
		Schema         int    `json:"schema,omitempty"`
		Mode           string `json:"mode"`
		Files          string `json:"files"`
		ProfileJSON    string `json:"profile_json"`
		Start          string `json:"start"`
		DNSBootstrap   string `json:"dns_bootstrap"`
		SourceSHA256   string `json:"source_sha256,omitempty"`
		ConfigSHA256   string `json:"config_sha256,omitempty"`
		MetadataSHA256 string `json:"metadata_sha256,omitempty"`
	}
	raw := []byte(c.Entry)
	var outer struct {
		Kind     string          `json:"kind"`
		Original json.RawMessage `json:"original"`
		Address  string          `json:"address"`
	}
	if json.Unmarshal(raw, &outer) != nil {
		return multihoprelay.ErrOwnership
	}
	if outer.Kind == "routervpn-enrolled-physical-peer-v1" {
		raw = outer.Original
	}
	if enrollmentExactJSON(raw, &input, mobilemultihop.NodeLaunchInputLimit) != nil || input.Kind != "routervpn-node-launch-input" && input.Kind != "routervpn-enrolled-peer-hostname-v1" {
		return multihoprelay.ErrOwnership
	}
	var profile map[string]any
	if enrollmentExactJSON([]byte(input.ProfileJSON), &profile, 256<<10) != nil || profile["id"] != device.ProfileID || profile["node_proof_id"] != device.NodeID || device.NodeID != node || profile["endpoint"] != device.Endpoint || profile["router_api"] != device.RouterAPI || profile["api_token"] != device.Token || profile["node_kind"] != "router-vpn" {
		return multihoprelay.ErrOwnership
	}
	if input.Mode == "custom" {
		var files map[string]string
		if enrollmentExactJSON([]byte(input.Files), &files, 16<<20) != nil || len(files) != 1 {
			return multihoprelay.ErrOwnership
		}
		body, err := base64.StdEncoding.Strict().DecodeString(files["custom.json"])
		if err != nil {
			return multihoprelay.ErrOwnership
		}
		defer clear(body)
		var source struct {
			Schema int `json:"schema"`
			Units  []struct {
				Mode  string `json:"mode"`
				Files string `json:"files"`
			} `json:"units"`
		}
		if enrollmentExactJSON(body, &source, 4<<20) != nil || source.Schema != 1 || len(source.Units) == 0 || len(source.Units) > common.CustomTransportMaximum {
			return multihoprelay.ErrOwnership
		}
		for _, unit := range source.Units {
			if enrolledAssetMap(unit.Files, device.RawSources[unit.Mode]) != nil {
				return multihoprelay.ErrOwnership
			}
		}
	} else if enrolledAssetMap(input.Files, device.RawSources[input.Mode]) != nil {
		return multihoprelay.ErrOwnership
	}
	if input.Start != "" && input.Start != "{}" && enrolledAssetMap(input.Start, device.RawSources["shadowsocks"]) != nil {
		return multihoprelay.ErrOwnership
	}
	if enrolledAssetMap(c.IdentitySource, device.RawSources["wg"]) != nil {
		return multihoprelay.ErrOwnership
	}
	if c.LocalSource != "" {
		var local mobilemultihop.NodeChainSource
		if enrollmentExactJSON([]byte(c.LocalSource), &local, mobilemultihop.NodeChainInputLimit) != nil ||
			local.Execution != "local" || local.Schema < 1 || local.Schema > 9 || len(local.Nodes) < 2 || len(local.Nodes) > mobilemultihop.NodeChainExtendedLocalMaximumNodes ||
			len(local.IdentitySources) != len(local.Nodes) || local.Nodes[0] != c.Entry || local.IdentitySources[0] != c.IdentitySource {
			return multihoprelay.ErrOwnership
		}
	}
	return nil
}

type relayEnrolledSources struct {
	runner            *relayNodeChainExecRunner
	identity          string
	current           func(context.Context) error
	chains            []*mobilemultihop.NodeChainServerPolicy
	chainDescriptors  []multihoprelay.NodeChainDescriptor
	chainCurrent      []func() bool
	prefixes          []*mobilemultihop.NodeChainServerPrefixPolicy
	prefixDescriptors []multihoprelay.NodeChainPrefixDescriptor
	prefixCurrent     []func() bool
	catalog           *relayPrefixCatalogOwner
	closed            atomic.Bool
}

func (s *relayEnrolledSources) IdentitySHA256() string { return s.identity }
func (s *relayEnrolledSources) ChainSources() []multihoprelay.NodeChainDescriptor {
	result := make([]multihoprelay.NodeChainDescriptor, len(s.chainDescriptors))
	for i, source := range s.chainDescriptors {
		result[i] = source.Clone()
	}
	return result
}
func (s *relayEnrolledSources) PrefixSources() []multihoprelay.NodeChainPrefixDescriptor {
	result := make([]multihoprelay.NodeChainPrefixDescriptor, len(s.prefixDescriptors))
	for i, source := range s.prefixDescriptors {
		result[i] = source.Clone()
	}
	return result
}
func (s *relayEnrolledSources) SelectionCatalog() multihoprelay.NodeChainPrefixSelectionCatalog {
	if s.catalog == nil {
		return nil
	}
	return s.catalog
}
func (s *relayEnrolledSources) CurrentContext(ctx context.Context) error {
	if s == nil || s.closed.Load() || ctx == nil || ctx.Err() != nil || s.current == nil {
		return multihoprelay.ErrOwnership
	}
	return s.current(ctx)
}
func (s *relayEnrolledSources) CloseContext(ctx context.Context) error {
	if ctx == nil {
		return multihoprelay.ErrOwnership
	}
	s.closed.Store(true)
	if s.catalog != nil {
		return s.catalog.CloseContext(ctx)
	}
	return ctx.Err()
}
func (s *relayEnrolledSources) StartChain(ctx context.Context, capture multihoprelay.NodeChainCapture) (multihoprelay.NodeChainProcess, error) {
	if s.CurrentContext(ctx) != nil {
		return nil, multihoprelay.ErrOwnership
	}
	want, err := capture.Source.Digest()
	if err != nil {
		return nil, multihoprelay.ErrOwnership
	}
	for i, source := range s.chains {
		got, err := source.Descriptor().Digest()
		if err == nil && got == want {
			current := s.chainCurrent[i]
			return s.runner.startChainWithSource(ctx, capture, source, func() bool {
				check, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				return current() && s.CurrentContext(check) == nil
			})
		}
	}
	return nil, multihoprelay.ErrOwnership
}
func (s *relayEnrolledSources) StartPrefix(ctx context.Context, capture multihoprelay.NodeChainPrefixCapture) (multihoprelay.NodeChainPrefixProcess, error) {
	if s.CurrentContext(ctx) != nil {
		return nil, multihoprelay.ErrOwnership
	}
	want, err := capture.Source.Digest()
	if err != nil {
		return nil, multihoprelay.ErrOwnership
	}
	for i, source := range s.prefixes {
		descriptor, err := source.Descriptor()
		got, digestErr := descriptor.Digest()
		if err == nil && digestErr == nil && got == want {
			current := s.prefixCurrent[i]
			return s.runner.startPrefixWithSource(ctx, capture, source, func(check context.Context) bool { return current() && s.CurrentContext(check) == nil })
		}
	}
	return nil, multihoprelay.ErrOwnership
}

func (r *relayNodeChainExecRunner) enrolledSources(ctx context.Context, capture mobilemultihop.EnrolledNodeChainCapture, peer string, device enrollment.AccessDevice) (*relayEnrolledSources, error) {
	source := &relayEnrolledSources{runner: r}
	source.current = func(check context.Context) error {
		if check == nil || check.Err() != nil {
			return multihoprelay.ErrOwnership
		}
		current, err := enrolledCaptureDevice(device.Token, peer)
		if err != nil || current.ID != device.ID || current.Revision != device.Revision || current.SourceSHA256 != device.SourceSHA256 {
			return multihoprelay.ErrOwnership
		}
		return check.Err()
	}
	for _, descriptor := range r.registered {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		original, current, err := r.captureSource(descriptor, device.NodeID)
		if err != nil {
			return nil, err
		}
		rebound, err := original.RebindEnrolledEntry(capture, peer)
		if err == nil {
			source.chains = append(source.chains, rebound)
			source.chainDescriptors = append(source.chainDescriptors, rebound.Descriptor())
			source.chainCurrent = append(source.chainCurrent, current)
		}
	}
	for _, descriptor := range r.registeredPrefixes {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		original, current, err := r.capturePrefixSource(descriptor, device.NodeID)
		if err != nil {
			return nil, err
		}
		rebound, err := original.RebindEnrolledEntry(capture, peer)
		if err == nil {
			actual, descriptorErr := rebound.Descriptor()
			if descriptorErr != nil {
				return nil, descriptorErr
			}
			source.prefixes = append(source.prefixes, rebound)
			source.prefixDescriptors = append(source.prefixDescriptors, actual)
			source.prefixCurrent = append(source.prefixCurrent, current)
		}
	}
	if r.prefixCatalog != nil && r.prefixCatalog.acquire(ctx) == nil {
		original := r.prefixCatalog.policy
		currentErr := r.prefixCatalog.currentLocked(ctx)
		<-r.prefixCatalog.gate
		if currentErr != nil || original == nil {
			return nil, multihoprelay.ErrOwnership
		}
		policy, err := original.RebindEnrolledEntry(capture, peer)
		if err == nil {
			nonce, err := torIPCNonce()
			if err != nil {
				return nil, err
			}
			generation, err := multihoprelay.NodeChainPrefixSelectionGeneration(policy.SourceSHA256(), nonce)
			if err != nil {
				return nil, err
			}
			source.catalog = &relayPrefixCatalogOwner{runner: r, reference: policy.Reference(), generation: generation, peers: slices.Clone(policy.EntryPeerAddresses()), policy: policy, gate: make(chan struct{}, 1), parent: r.prefixCatalog, enrollmentCurrent: source.CurrentContext}
			source.catalog.self = source.catalog
		}
	}
	var catalog multihoprelay.NodeChainPrefixCatalogReference
	if source.catalog != nil {
		catalog = source.catalog.Reference()
	}
	// A different client operation can retain the same admitted entry. Only
	// source data that changes the resulting registration replaces its owner;
	// external-final Local commitments are already part of those descriptors.
	encoded, err := json.Marshal([]any{"routervpn-enrolled-node-chain-source-v1", peer, device.SourceSHA256,
		capture.Entry, capture.IdentitySource, source.chainDescriptors, source.prefixDescriptors, catalog})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	clear(encoded)
	source.identity = hex.EncodeToString(sum[:])
	return source, source.CurrentContext(ctx)
}

func (s *server) multihopEnrollment(w http.ResponseWriter, request *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if request.Method != http.MethodPost || request.URL.RawQuery != "" {
		http.Error(w, "invalid enrollment source request", 400)
		return
	}
	token, address, err := s.clientRequestToken(request)
	if err != nil {
		http.Error(w, "authenticated enrollment required", 403)
		return
	}
	if s.relay == nil {
		http.Error(w, "ordered server path is unavailable", 503)
		return
	}
	if token == s.cfg.Token {
		_ = json.NewEncoder(w).Encode(map[string]bool{"registered": false})
		return
	}
	peer, err := netip.ParseAddr(address.String())
	if err != nil {
		http.Error(w, "invalid enrollment owner", 403)
		return
	}
	device, err := enrolledCaptureDevice(token, peer.String())
	if err != nil {
		http.Error(w, "current issued source required", 403)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, request.Body, 2*mobilemultihop.NodeChainInputLimit+4096))
	if err != nil {
		http.Error(w, "invalid captured source", 400)
		return
	}
	defer clear(body)
	var capture mobilemultihop.EnrolledNodeChainCapture
	if enrollmentExactJSON(body, &capture, 2*mobilemultihop.NodeChainInputLimit+4096) != nil || validateEnrolledCapture(capture, device, s.cfg.NodeID) != nil {
		http.Error(w, "captured source does not match its current issuer", 403)
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), 8*time.Second)
	defer cancel()
	runner, ok := s.relay.EnrolledSourceRunner().(*relayNodeChainExecRunner)
	if !ok {
		http.Error(w, "ordered server path is unavailable", 503)
		return
	}
	source, err := runner.enrolledSources(ctx, capture, peer.String(), device)
	if err == nil {
		err = s.relay.RegisterPeerSources(ctx, peer, source)
	}
	if err != nil {
		if source != nil {
			_ = source.CloseContext(ctx)
		}
		status := http.StatusServiceUnavailable
		if errors.Is(err, multihoprelay.ErrOwnership) {
			status = http.StatusForbidden
		}
		if errors.Is(err, multihoprelay.ErrBusy) {
			status = http.StatusConflict
		}
		http.Error(w, http.StatusText(status), status)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"registered": true})
}

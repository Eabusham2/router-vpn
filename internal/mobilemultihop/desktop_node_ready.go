package mobilemultihop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
)

const DesktopNodeReadyRecordLimit = 2048

// DesktopNodeReadyRecord reports a fresh query through the running native DNS
// router after the exact physical/TUN owner was activated. It is a constrained
// private receipt, not permission to contact a node or change kernel policy.
// The host must still own/join the native process, check its live handoff and
// selected-node proof, and independently verify protection at retirement.
type DesktopNodeReadyRecord struct {
	Schema          int     `json:"schema"`
	Kind            string  `json:"kind"`
	SessionID       string  `json:"session_id"`
	SourceSHA256    string  `json:"source_sha256"`
	ConfigSHA256    string  `json:"config_sha256"`
	TransferSHA256  string  `json:"transfer_sha256"`
	DNSConfigSHA256 string  `json:"dns_config_sha256"`
	InterfaceName   string  `json:"interface_name"`
	InterfaceIndex  uint32  `json:"interface_index"`
	MTU             int     `json:"mtu"`
	ProvedAt        int64   `json:"proved_at"`
	DNSMilliseconds float64 `json:"dns_milliseconds"`
	PublicExitIP    string  `json:"public_exit_ip,omitempty"`
	CoverServices   int     `json:"cover_services,omitempty"`
	CoverSHA256     string  `json:"cover_sha256,omitempty"`
}

// DesktopNodeReadyRead binds one synchronous readiness observation to its
// original ordinary desktop policy. Its caller must still perform every live
// process, controller, network, TUN and kernel check around the native receipt.
type DesktopNodeReadyRead struct {
	ctx         context.Context
	owner       *DesktopNodePolicy
	desktop     DesktopNodePolicy
	node        NodeProfile
	profileHash string
	meta        DesktopPhysicalMetadata
	capture     DesktopPhysicalCapture
}

func (p *DesktopNodePolicy) WithReadyRead(ctx context.Context, use func(*DesktopNodeReadyRead) error) error {
	if p == nil || ctx == nil || use == nil {
		return desktopNodePolicyError
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	_, meta, capture, err := p.PhysicalReadValidated()
	if err != nil {
		return err
	}
	read := &DesktopNodeReadyRead{ctx: ctx, owner: p, desktop: *p, node: *p.original,
		profileHash: desktopExternalObjectDigest(p.original.profile), meta: meta, capture: capture}
	read.desktop.metadata.Roots = slices.Clone(p.metadata.Roots)
	if read.profileHash == "" {
		return desktopNodePolicyError
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := use(read); err != nil {
		return err
	}
	return read.current(p)
}

// The full constructor has already checked these exact values in this callback.
// All strings (including sealed PQ assets) are immutable. Roots and the small
// decoded profile are the two mutable containers and are compared by value.
func (r *DesktopNodeReadyRead) current(p *DesktopNodePolicy) error {
	if r == nil || r.ctx == nil || p == nil || p != r.owner || p.original == nil || p.original != r.desktop.original {
		return desktopNodePolicyError
	}
	if err := r.ctx.Err(); err != nil {
		return err
	}
	n := p.original
	if p.config != r.desktop.config || p.inputs != r.desktop.inputs || p.seal != r.desktop.seal ||
		!reflect.DeepEqual(p.metadata, r.desktop.metadata) || n.config != r.node.config || n.source != r.node.source ||
		n.metadata != r.node.metadata || n.mode != r.node.mode || n.inputs != r.node.inputs || n.desktopSeal != r.node.desktopSeal ||
		desktopExternalObjectDigest(n.profile) != r.profileHash {
		return desktopNodePolicyError
	}
	return r.ctx.Err()
}

func (r *DesktopNodeReadyRead) Metadata(p *DesktopNodePolicy) (DesktopNodeMetadata, error) {
	if err := r.current(p); err != nil {
		return DesktopNodeMetadata{}, err
	}
	meta := r.desktop.metadata
	meta.Roots = slices.Clone(meta.Roots)
	return meta, nil
}

func (r *DesktopNodeReadyRead) Parse(raw []byte, p *DesktopNodePolicy, transfer string) (DesktopNodeReadyRecord, error) {
	if err := r.current(p); err != nil {
		return DesktopNodeReadyRecord{}, err
	}
	return parseDesktopNodeReadyRecord(raw, func(record DesktopNodeReadyRecord) error {
		return record.validateRead(p, transfer, r.desktop.config, r.meta, r.capture)
	})
}

func (r DesktopNodeReadyRecord) Validate(policy DesktopPhysicalPolicy, transfer string) error {
	// A private prefix never opens application/DNS ingress or proves the saved
	// final. Even exact positive fields cannot upgrade its distinct purpose.
	if _, prefixOnly := policy.(*DesktopNodeCandidatePreparationPolicy); prefixOnly {
		return errors.New("candidate prefix preparation cannot become ordinary Router readiness")
	}
	if policy == nil || !proofID.MatchString(transfer) {
		return errors.New("native Router readiness lost its captured policy")
	}
	config, meta, capture, err := ReadDesktopPhysicalPolicy(policy)
	if err != nil {
		return errors.New("native Router readiness lost its original source")
	}
	return r.validateRead(policy, transfer, config, meta, capture)
}

func (r DesktopNodeReadyRecord) validateRead(policy DesktopPhysicalPolicy, transfer, config string, meta DesktopPhysicalMetadata, capture DesktopPhysicalCapture) error {
	if !proofID.MatchString(transfer) {
		return errors.New("native Router readiness lost its captured policy")
	}
	if _, ordinary := policy.(*DesktopNodePolicy); ordinary {
		if !externalPublicIP(r.PublicExitIP) {
			return errors.New("native Router readiness has no verified selected public exit")
		}
	} else if r.PublicExitIP != "" {
		return errors.New("ordinary public exit proof belongs to a different native policy")
	}
	// Linux starts its exact captured native cover service before readiness.
	// The count and digest describe that initial activation; its continuing
	// health is required by the same native heartbeat/lifetime guard. Existing
	// targets cannot claim this Linux proof merely by adding receipt fields.
	coverCount, coverSHA256 := 0, ""
	if meta.TargetOS == "linux" {
		cover, digest, err := desktopPhysicalCoverPolicy(config, meta.NodeID)
		if err != nil {
			return err
		}
		coverCount, coverSHA256 = len(cover), digest
	}
	mtu := capture.ConfiguredMTU
	if meta.RestoredMTU != 0 {
		mtu = meta.RestoredMTU
	} else if meta.DeviceFixedMTU != 0 {
		mtu = meta.DeviceFixedMTU
	}
	// Darwin allocation requires an admitted concrete sealed policy. A foreign
	// imported/external capture cannot opt into it with a utun-shaped name.
	interfaceValid := (meta.TargetOS == "windows" || meta.TargetOS == "linux") && r.InterfaceName == "router-vpn"
	if meta.TargetOS == "darwin" {
		switch original := policy.(type) {
		case *DesktopNodePolicy:
			interfaceValid = original != nil && DesktopLinuxNodePhysicalGraphSupported(meta.Mode, meta.StartLayer) && desktopNodeChainReadyInterface("darwin", r.InterfaceName)
		case *DesktopNodeChainPolicy:
			interfaceValid = original != nil && desktopNodeChainReadyInterface("darwin", r.InterfaceName)
		case *DesktopNodeChainExecutionPhysicalPolicy:
			interfaceValid = original != nil && desktopNodeChainReadyInterface("darwin", r.InterfaceName)
		case *DesktopNodeChainCONNECTExecutionPhysicalPolicy:
			interfaceValid = original != nil && desktopNodeChainReadyInterface("darwin", r.InterfaceName)
		case *DesktopNodeChainSOCKSExecutionPhysicalPolicy:
			interfaceValid = original != nil && desktopNodeChainReadyInterface("darwin", r.InterfaceName)
		}
	}
	if r.Schema != 1 || r.Kind != "routervpn-node-ready-v1" || !interfaceValid ||
		r.SessionID != meta.SessionID || r.SourceSHA256 != meta.SourceSHA256 || r.ConfigSHA256 != meta.ConfigSHA256 ||
		r.TransferSHA256 != transfer || r.DNSConfigSHA256 != capture.SelectedDNS.ConfigSHA256 ||
		r.CoverServices != coverCount || r.CoverSHA256 != coverSHA256 ||
		r.InterfaceIndex == 0 || r.MTU != mtu || r.ProvedAt <= 0 ||
		r.DNSMilliseconds <= 0 || r.DNSMilliseconds > 5000 || math.IsNaN(r.DNSMilliseconds) || math.IsInf(r.DNSMilliseconds, 0) {
		return errors.New("native Router readiness differs from its captured path")
	}
	return nil
}

func CanonicalDesktopNodeReadyRecord(record DesktopNodeReadyRecord, policy DesktopPhysicalPolicy, transfer string) ([]byte, error) {
	if err := record.Validate(policy, transfer); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > DesktopNodeReadyRecordLimit {
		return nil, errors.New("native Router readiness exceeds its private record bound")
	}
	return raw, nil
}

func ParseDesktopNodeReadyRecord(raw []byte, policy DesktopPhysicalPolicy, transfer string) (DesktopNodeReadyRecord, error) {
	return parseDesktopNodeReadyRecord(raw, func(record DesktopNodeReadyRecord) error { return record.Validate(policy, transfer) })
}

func parseDesktopNodeReadyRecord(raw []byte, validate func(DesktopNodeReadyRecord) error) (DesktopNodeReadyRecord, error) {
	var record DesktopNodeReadyRecord
	if len(raw) == 0 || len(raw) > DesktopNodeReadyRecordLimit || json.Unmarshal(raw, &record) != nil {
		return DesktopNodeReadyRecord{}, errors.New("native Router readiness is not a bounded private record")
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, canonical) || validate(record) != nil {
		return DesktopNodeReadyRecord{}, errors.New("native Router readiness is not canonical and complete")
	}
	return record, nil
}

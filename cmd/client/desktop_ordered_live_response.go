package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/mobilemtu"
)

func (a *app) orderedLiveResponse(parent context.Context, graph activeMultihopGraph, entry, exit common.RouterProfile, samples int) ([]connectionLatencyResult, error) {
	var output []connectionLatencyResult
	ctx, cancel := context.WithTimeout(parent, hopmeasure.PathResponseTimeout)
	defer cancel()
	identity, _, err := captureSpeedLabIdentityContext(ctx, a)
	if err != nil || identity.Ordered == nil || !sameActiveMultihopGraph(identity.Graph, graph) || graph.mapRouteID() == "" {
		return output, errors.Join(err, errors.New("ordered live response lost the original running route"))
	}
	launch := identity.Ordered.launch
	frozen := launch.chain.selection.Nodes
	if len(frozen) < 2 || len(frozen) != graph.ChainNodes || frozen[0].Profile.ID != entry.ID || frozen[len(frozen)-1].Profile.ID != exit.ID {
		return output, errors.New("ordered live response changed its original private endpoints")
	}
	current := func(call context.Context) error { return validateSpeedLabIdentityContext(call, a, identity) }
	if err := current(ctx); err != nil {
		return output, err
	}
	release, err := a.holdIdleTelemetryMTU(ctx, func() {
		original, ok := nativeMultihopOwners.Load(a)
		if ok && original == identity.Ordered {
			a.startRouterNodeAutomaticMTU()
		}
	})
	if err != nil {
		return output, err
	}
	hold, err := bindDesktopNodeChainMeasurementHold(ctx, launch, release)
	if err != nil {
		return output, err
	}

	var status hopmeasure.Status
	var nonce string
	var at int64
	endpoints := make([]hopmeasure.Hop, len(frozen))
	var server bool
	if launch.chain.execution == nil {
		_, meta, _, err := launch.chain.readLaunchPolicy()
		if err != nil || !desktopNodeChainMetadataMatchesSelection(meta, launch.chain.selection) || len(meta.Prefixes) != len(frozen) {
			hold(true)
			return nil, errors.Join(err, errors.New("ordered live response lost its original prefixes"))
		}
		for i, member := range frozen {
			kind, label := "private-node", fmt.Sprintf("Cumulative path through node %d of %d", i+1, len(frozen))
			if member.Profile.NodeKind == "external" {
				kind, label = "public-path", fmt.Sprintf("Cumulative path through custom node %d of %d → Cloudflare edge", i+1, len(frozen))
			}
			endpoints[i] = hopmeasure.Hop{ID: member.Profile.ID, Kind: kind, Label: label, Tag: meta.Prefixes[i].Tag}
		}
		result, exchangeErr := exchangeDesktopNodeChainOperation(ctx, launch, current, nil, samples)
		if errors.Is(exchangeErr, errDesktopNodeChainMeasurementPending) && result.Request != "" {
			go func() { waitDesktopOrderedLatencyDrain(launch, result.desktopNodeChainMeasurementRequest); hold(true) }()
			return output, exchangeErr
		}
		defer hold(true)
		if exchangeErr != nil {
			return output, exchangeErr
		}
		nonce, status, at = result.Request, result.Status, result.CompletedAt
	} else {
		publication, ready, capture, nodes, err := readDesktopSelectedLatencyCapture(ctx, launch)
		if err != nil || capture.Execution != graph.Execution || len(nodes) != len(frozen) {
			hold(true)
			return output, errors.Join(err, errors.New("ordered live response lost its selected source"))
		}
		selectedCurrent := func(call context.Context) error {
			if err := current(call); err != nil {
				return err
			}
			live, latest, _, _, err := readDesktopSelectedLatencyCapture(call, launch)
			if err != nil || live.Selected != publication.Selected || !sameDesktopSelectedLatencyReady(ready, latest) {
				return errors.Join(err, errors.New("ordered live response changed its selected source"))
			}
			return call.Err()
		}
		last := nodes[len(nodes)-1]
		nonce, err = randomHex(16)
		if err != nil {
			hold(true)
			return output, err
		}
		request := desktopOrderedLatencyRequest{Request: nonce, NodeID: last.NodeID, Position: last.Position, Capture: desktopOrderedLatencyCapture{
			SessionID: identity.SessionID, ProfileID: identity.RouterID, ProfileToken: identity.ProfileToken, SourceSHA256: capture.SourceSHA256, ConfigSHA256: capture.ConfigSHA256,
			GenerationSHA256: capture.GenerationSHA256, SelectedCaptureJSON: publication.Selected}}
		if len(nodes) > 8 {
			request.Capture.ExtendedOriginalNodes = launch.chain.execution.preparation.ExtendedOriginalNodeCount()
		}
		result, exchangeErr := exchangeDesktopSelectedOperation(ctx, launch, selectedCurrent, request, 0, samples)
		if errors.Is(exchangeErr, errDesktopNodeChainMeasurementPending) && result.Request != "" {
			go func() {
				waitDesktopSelectedThroughputDrain(launch, result.desktopSelectedLatencyRequest, result.throughputFile)
				hold(true)
			}()
			return output, exchangeErr
		}
		defer hold(true)
		if exchangeErr != nil {
			return output, exchangeErr
		}
		if err := selectedCurrent(ctx); err != nil {
			return output, err
		}
		execution := launch.chain.execution
		if err := mobilemtu.LockContext(ctx, &execution.mu); err != nil {
			return nil, err
		}
		projection := execution.projection
		execution.mu.Unlock()
		if projection == nil {
			return nil, errors.New("selected live response lost its original projection")
		}
		proofs, err := projection.ProofInventory(capture.Execution)
		if err != nil || len(proofs) != len(nodes) {
			return nil, errors.Join(err, errors.New("selected live response lost its original prefixes"))
		}
		server = capture.Execution == "server"
		for i, node := range nodes {
			if node.NodeID != frozen[i].Profile.ID || proofs[i].ProfileID != node.NodeID || proofs[i].Position != i {
				return nil, errors.New("selected live response changed a retained node")
			}
			endpoints[i] = hopmeasure.Hop{ID: node.NodeID, Kind: node.Kind, Label: node.Label, Tag: proofs[i].Tag}
		}
		status, at = result.Status, result.CompletedAt
	}
	measured, err := hopmeasure.OrderedResponseLatencies(status, nonce, samples, endpoints, server)
	if err != nil {
		return output, err
	}
	output = make([]connectionLatencyResult, len(measured))
	for i, d := range measured {
		proof := endpoints[i].Label + " · authenticated private HTTP response"
		if endpoints[i].Kind == "public-path" {
			proof = endpoints[i].Label + " · HTTPS response after TLS through the captured prefix"
			if i == len(measured)-1 {
				proof = endpoints[i].Label + " · HTTPS response after TLS through the captured external exit"
			}
		}
		output[i] = connectionLatencyResult{Connected: true, Mode: "multihop", RouterID: frozen[i].Profile.ID, Name: frozen[i].Profile.Name, Samples: samples,
			MinMs: d.Min, MedianMs: d.Median, AverageMs: d.Average, P90Ms: d.P90, MaxMs: d.Max, MeasuredAt: time.UnixMilli(at).UTC(), Proof: proof}
	}
	return output, current(ctx)
}

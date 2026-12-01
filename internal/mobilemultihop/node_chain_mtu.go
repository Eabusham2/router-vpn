package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"router-vpn/internal/mobilemtu"
)

// MTUProfile retains the final node's private probe identity and policy. It
// never substitutes a middle node, saved measurement, or public test service.
func (c *NodeChain) MTUProfile() string {
	if c == nil || c.validateCapture() != nil {
		return ""
	}
	raw, err := json.Marshal(c.finalPreferences())
	if err != nil {
		return ""
	}
	return string(raw)
}

// PlanForMTU keeps the original mobile or sealed desktop physical graph. A TUN
// reader replacement changes only actual MTU; all physical owner objects,
// endpoints, keys, routes and DNS stay exactly as the captured source.
func (c *NodeChain) PlanForMTU(config string, actual int) (*mobilemtu.Plan, error) {
	if c == nil || c.validateCapture() != nil {
		return nil, nodeChainError
	}
	if _, err := mtuNumber(float64(actual)); err != nil {
		return nil, err
	}
	var original, current map[string]any
	if exactJSON([]byte(c.config), &original, 4<<20) != nil || exactJSON([]byte(config), &current, 4<<20) != nil {
		return nil, nodeChainError
	}
	inbounds, ok := original["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		return nil, nodeChainError
	}
	tun, ok := inbounds[0].(map[string]any)
	if !ok || tun["type"] != "tun" {
		return nil, nodeChainError
	}
	tun["mtu"] = float64(actual)
	if !reflect.DeepEqual(original, current) {
		return nil, errors.New("ordered MTU source changed beyond its captured TUN readback")
	}
	// The sealed original projection supplies every prefix bound. Actual MTU
	// readback changes no endpoint envelope or physical policy source identity.
	bound, err := c.MTUPlan()
	if err != nil || actual > bound.Ceiling || len(bound.Prefixes) != len(c.proofs) {
		return nil, errors.Join(err, nodeChainError)
	}
	if c.registered != nil {
		plan, _, err := mobilemtu.RegisteredGraphPlan(config, actual, c.PrefixTags(), false)
		if err != nil || plan.TunTag != bound.TUNTag || plan.Ceiling != bound.Ceiling {
			return nil, errors.Join(err, nodeChainError)
		}
		return plan, nil
	}
	route := current["route"].(map[string]any)
	var plans []*mobilemtu.Plan
	for _, prefix := range c.proofs {
		route["final"] = prefix.Tag
		raw, err := json.Marshal(current)
		if err != nil {
			return nil, err
		}
		plan, err := mobilemtu.NewPlan(string(raw), actual)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
	}
	var combined *mobilemtu.Plan
	if count := c.PairedProxyEntryLocalNodeCount(); count > NodeChainMaximumNodes {
		if count != len(plans) {
			return nil, nodeChainError
		}
		combined, err = mobilemtu.CombineExtendedPairedProxyEntryLocalPlans(config, actual, plans, c.PrefixTags())
	} else if count := c.PairedHysteriaLocalNodeCount(); count > NodeChainMaximumNodes {
		if count != len(plans) {
			return nil, nodeChainError
		}
		combined, err = mobilemtu.CombineExtendedPairedHysteriaLocalPlans(config, actual, plans, c.PrefixTags())
	} else if c.ExtendedPairedLocalNodeCount() == len(plans) {
		combined, err = mobilemtu.CombineExtendedPairedLocalPlans(config, actual, plans, c.PrefixTags())
	} else if packets := c.ExtendedMixedLocalPacketCount(); packets > 0 {
		combined, err = mobilemtu.CombineExtendedMixedLocalPlans(config, actual, plans, c.PrefixTags(), packets)
	} else if len(plans) > NodeChainMaximumNodes {
		if c.ExtendedLocalNodeCount() != len(plans) {
			return nil, nodeChainError
		}
		if c.HasExternalFinal() && c.proofs[0].StartLayer != "off" {
			first := c.proofs[0]
			outer := nodeChainNamespace(0, first.SourceSHA256, "node", NativeStartLayerTag)
			combined, err = mobilemtu.CombineExtendedLayeredExternalPlans(config, actual, plans, c.PrefixTags(), outer, first.StartLayer)
		} else if c.HasExternalFinal() && c.proofs[0].Mode != "wg" {
			combined, err = mobilemtu.CombineExtendedMixedLocalPlans(config, actual, plans, c.PrefixTags(), 1)
		} else {
			combined, err = mobilemtu.CombineExtendedImportedLocalPlans(config, actual, plans, c.PrefixTags())
		}
	} else {
		combined, err = mobilemtu.CombinePlans(config, actual, plans)
	}
	if err != nil || combined.Ceiling != bound.Ceiling || combined.TunTag != bound.TUNTag {
		return nil, errors.Join(err, nodeChainError)
	}
	return combined, nil
}

func (c *NodeChain) NewMTUControllerContext(ctx context.Context, owner mobilemtu.Owner, cache mobilemtu.Cache) (*mobilemtu.Controller, error) {
	if c == nil || c.validateCapture() != nil {
		return nil, nodeChainError
	}
	return mobilemtu.NewCapturedContext(ctx, owner, c.config, c.MTUProfile(), cache, c)
}

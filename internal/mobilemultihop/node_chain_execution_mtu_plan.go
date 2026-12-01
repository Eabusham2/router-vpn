package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"

	"router-vpn/internal/mobilemtu"
)

// MTUPlan reports a configured bound, not measured path MTU. Both executions
// retain the same TUN and complete original Local packet graph. Server adds a
// captured TCP/UoT2 front over the entry and cannot enlarge that shared ceiling.
func (p *NodeChainExecutionProjection) MTUPlan() (NodeChainMTUPlan, error) {
	if p.validateCapture() != nil {
		return NodeChainMTUPlan{}, nodeChainExecutionError
	}
	local := p.policy.local
	if p.preparation.multiple != nil && p.preparation.multiple.desktop != nil {
		local = p.preparation.multiple.desktop.native
	} else if p.preparation.openvpn != nil && p.preparation.openvpn.desktop != nil {
		local = p.preparation.openvpn.desktop.native
	} else if p.preparation.desktop != nil {
		local = p.preparation.desktop.chain
	} else if p.preparation.mobile != nil {
		local = p.preparation.mobile.chain
	}
	bound, err := local.MTUPlan()
	localConfig := local.config
	if m := p.preparation.mobile; m != nil && (m.connect != nil || m.socks != nil || m.openvpn != nil || m.multiple != nil || m.externalFinal != nil) {
		localConfig = m.config()
		bound, err = nodeChainProjectedMTUPlan(localConfig, local.proofs, nodeChainProjection{TargetOS: m.readback.TargetOS, RestoredMTU: m.readback.MTU})
	}
	if err != nil {
		return NodeChainMTUPlan{}, err
	}
	var actual, original map[string]any
	if exactJSON([]byte(p.config), &actual, 4<<20) != nil || exactJSON([]byte(localConfig), &original, 4<<20) != nil ||
		!reflect.DeepEqual(actual["inbounds"], original["inbounds"]) || bound.TUNTag != p.transition.TUNTag {
		return NodeChainMTUPlan{}, nodeChainExecutionError
	}
	return bound, nil
}

func (p *NodeChainExecutionProjection) MTUProfile() string {
	if p.validateCapture() != nil {
		return ""
	}
	return p.policy.local.MTUProfile()
}

// PlanForMTU preserves the actual preparation/adoption graph and original
// physical owner. Only the one captured TUN's actual MTU readback may differ;
// neither a generic graph nor caller-supplied ceiling can replace this source.
func (p *NodeChainExecutionProjection) PlanForMTU(config string, actual int) (*mobilemtu.Plan, error) {
	bound, err := p.MTUPlan()
	if err != nil || actual < mobilemtu.MinMTU || actual > bound.Ceiling {
		return nil, errors.Join(err, nodeChainExecutionError)
	}
	var original, current map[string]any
	if exactJSON([]byte(p.config), &original, 4<<20) != nil || exactJSON([]byte(config), &current, 4<<20) != nil {
		return nil, nodeChainExecutionError
	}
	inbounds, ok := original["inbounds"].([]any)
	if !ok || len(inbounds) != 1 {
		return nil, nodeChainExecutionError
	}
	tun, ok := inbounds[0].(map[string]any)
	if !ok || tun["type"] != "tun" || tun["tag"] != bound.TUNTag {
		return nil, nodeChainExecutionError
	}
	tun["mtu"] = float64(actual)
	if !reflect.DeepEqual(original, current) {
		return nil, errors.New("ordered execution MTU source changed beyond original TUN readback")
	}
	if p.policy.source.Schema == 9 {
		plan, _, err := mobilemtu.RegisteredGraphPlan(config, actual, p.policy.local.PrefixTags(), true)
		if err != nil || plan.TunTag != bound.TUNTag || plan.Ceiling != bound.Ceiling {
			return nil, errors.Join(err, nodeChainExecutionError)
		}
		return plan, nil
	}
	route := current["route"].(map[string]any)
	originalLocal := p.policy.local
	extended := len(originalLocal.proofs) > NodeChainMaximumNodes
	if extended && (p.policy.multiple == nil && p.policy.externalFinal == nil || originalLocal.ExtendedLocalNodeCount() != len(originalLocal.proofs) || len(config) > NodeChainInputLimit/len(originalLocal.proofs)) {
		return nil, nodeChainExecutionError
	}
	var plans []*mobilemtu.Plan
	for _, proof := range p.policy.local.proofs {
		route["final"] = proof.Tag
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
	if p.policy.externalFinal != nil {
		first := originalLocal.proofs[0]
		outer := ""
		if first.StartLayer != "off" {
			outer = nodeChainNamespace(0, first.SourceSHA256, "node", NativeStartLayerTag)
		}
		combined, err = mobilemtu.CombineExternalFinalExecutionPlans(config, actual, plans, originalLocal.PrefixTags(), first.Mode, outer, first.StartLayer)
	} else if extended && originalLocal.extendedAWGSelectedSource() {
		combined, err = mobilemtu.CombineExtendedAWGExecutionPlans(config, actual, plans, originalLocal.PrefixTags())
	} else if extended {
		combined, err = mobilemtu.CombineExtendedExecutionPlans(config, actual, plans, originalLocal.PrefixTags())
	} else {
		combined, err = mobilemtu.CombineExecutionPlans(config, actual, plans)
	}
	if err != nil || combined.Ceiling != bound.Ceiling || combined.TunTag != bound.TUNTag {
		return nil, errors.Join(err, nodeChainExecutionError)
	}
	return combined, nil
}

func (p *NodeChainExecutionProjection) NewMTUControllerContext(ctx context.Context, owner mobilemtu.Owner, cache mobilemtu.Cache) (*mobilemtu.Controller, error) {
	if p.validateCapture() != nil {
		return nil, nodeChainExecutionError
	}
	return mobilemtu.NewCapturedContext(ctx, owner, p.config, p.MTUProfile(), cache, p)
}

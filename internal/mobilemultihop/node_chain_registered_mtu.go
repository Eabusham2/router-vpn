package mobilemultihop

import (
	"encoding/json"
	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/mobilemtu"
)

func validateRegisteredPhysicalMTU(config string, bound int) error {
	if bound < 1280 || bound > 9000 {
		return nodeChainServerCarrierError
	}
	all, _, err := nodeChainPrefixPacketGraph(config)
	if err != nil {
		return err
	}
	for tag, v := range all {
		if v["type"] == PQType {
			base, e := nodePQBase(v, predecessorText(v, "mode"))
			if e != nil {
				return e
			}
			base["detour"] = v["detour"]
			all[tag] = base
		}
	}
	for _, v := range all {
		if v["type"] != "wireguard" && v["type"] != AmneziaType {
			continue
		}
		requested, e := mtuNumber(v["mtu"])
		if e != nil {
			return e
		}
		actual, e := awgpolicy.CapturedPacketCapacity(v, all, bound, requested, true)
		if e != nil || actual != requested {
			return nodeChainServerCarrierError
		}
	}
	return nil
}

// Construction and projection use the same original prefix traversal as a live
// TUN readback. Only the explicit registered source can select this planner.
func (c *NodeChain) configuredMTUPlan() (NodeChainMTUPlan, error) {
	if c.registered == nil {
		return nodeChainProjectedMTUPlan(c.config, c.proofs, c.projection)
	}
	base, err := nodeChainProjectionBaseConfig(c.config, c.projection)
	if err != nil {
		return NodeChainMTUPlan{}, err
	}
	var head struct {
		Inbounds []struct {
			MTU int `json:"mtu"`
		} `json:"inbounds"`
	}
	if json.Unmarshal([]byte(base), &head) != nil || len(head.Inbounds) != 1 {
		return NodeChainMTUPlan{}, nodeChainError
	}
	tags := c.PrefixTags()
	plan, bounds, err := mobilemtu.RegisteredGraphPlan(base, head.Inbounds[0].MTU, tags, false)
	if err != nil {
		return NodeChainMTUPlan{}, err
	}
	result := NodeChainMTUPlan{Original: plan.Original, Ceiling: plan.Ceiling, TUNTag: plan.TunTag, Prefixes: make([]NodeChainMTUBound, len(tags))}
	for i, tag := range tags {
		result.Prefixes[i] = NodeChainMTUBound{i, tag, bounds[i]}
	}
	return result, nil
}

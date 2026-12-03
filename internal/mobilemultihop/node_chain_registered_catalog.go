package mobilemultihop

import (
	"encoding/json"
	"slices"

	"router-vpn/internal/multihoprelay"
)

func newRegisteredPrefixCatalog(root map[string]any) (*NodeChainServerPrefixCatalog, error) {
	entryRaw, a := root["entry"].(map[string]any)
	rows, b := root["pairs"].([]any)
	if !a || !b || len(rows) < 1 || len(rows) > multihoprelay.NodeChainPrefixMaximumMembers-1+multihoprelay.NodeChainPrefixMaximumCandidates {
		return nil, errNodeChainAppendExecution
	}
	entry, err := nodeChainPlanCapture(entryRaw)
	if err != nil {
		return nil, err
	}
	member, peers, _, err := registeredPlanEntry(entry)
	if err != nil {
		return nil, err
	}
	c := &NodeChainServerPrefixCatalog{entry: entry.node, entryMember: member, peers: peers}
	c.self = c
	entryJSON, _ := json.Marshal(entryRaw)
	c.record = nodeChainPrefixSelectionCatalogRecord{Schema: 3, Kind: nodeChainPrefixSelectionCatalogKind, Entry: entryJSON, Pairs: make([]json.RawMessage, 0, len(rows))}
	if raw, exists := root["enrolled_entry_peers"]; exists {
		encoded, _ := json.Marshal(raw)
		if json.Unmarshal(encoded, &c.record.EnrolledEntryPeers) != nil || len(c.record.EnrolledEntryPeers) == 0 || c.bindEnrolledPeers(entry) != nil {
			return nil, errNodeChainAppendExecution
		}
	}
	for _, row := range rows {
		value, ok := row.(map[string]any)
		if !ok {
			return nil, errNodeChainAppendExecution
		}
		pair, err := captureRegisteredPlanPair(value, 1)
		if err != nil || pair.pair.Local.ProfileID == member.ProfileID || pair.pair.Local.NodeID != "" && pair.pair.Local.NodeID == member.NodeID {
			return nil, errNodeChainAppendExecution
		}
		selected := registeredSelectionCandidate(pair.pair.Local)
		for _, previous := range c.pairs {
			if previous.candidate == selected {
				return nil, errNodeChainAppendExecution
			}
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		c.record.Pairs = append(c.record.Pairs, raw)
		c.pairs = append(c.pairs, nodeChainPrefixSelectionCatalogPair{raw: raw, member: pair.pair.Local, candidate: selected, registered: pair})
	}
	raw, err := json.Marshal(c.record)
	if err != nil || len(raw) > NodeChainInputLimit {
		return nil, errNodeChainAppendExecution
	}
	c.source = string(raw)
	c.sourceSHA, err = nodeChainAppendExecutionDigest(nodeChainPrefixCatalogDomain(3), c.record)
	if err != nil || !c.validRegistered() {
		return nil, errNodeChainAppendExecution
	}
	return c, nil
}

func (c *NodeChainServerPrefixCatalog) validRegistered() bool {
	if c == nil || c.self != c || c.entry == nil || c.record.Schema != 3 || c.source == "" || c.sourceSHA == "" ||
		c.entry.validateNodeDesktopCapture() != nil || c.entry.enrolledSourceSHA() != c.entryMember.SourceSHA256 || len(c.pairs) == 0 || len(c.pairs) != len(c.record.Pairs) {
		return false
	}
	raw, err := json.Marshal(c.record)
	if err != nil || string(raw) != c.source {
		return false
	}
	for i, pair := range c.pairs {
		if pair.registered == nil || pair.registered.pair.Validate() != nil || pair.member != pair.registered.pair.Local ||
			pair.candidate != registeredSelectionCandidate(pair.member) || !slices.Equal(pair.raw, c.record.Pairs[i]) {
			return false
		}
	}
	digest, err := nodeChainAppendExecutionDigest(nodeChainPrefixCatalogDomain(3), c.record)
	return err == nil && digest == c.sourceSHA
}

func (c *NodeChainServerPrefixCatalog) selectRegistered(q multihoprelay.NodeChainPrefixSelectionRequest) (*NodeChainServerPrefixPolicy, error) {
	members, candidates := []json.RawMessage{}, []json.RawMessage{}
	for i, wanted := range q.LocalPrefix[1:] {
		matches := 0
		for _, pair := range c.pairs {
			member := pair.member
			member.Position = i + 1
			if member == wanted {
				matches++
				members = append(members, pair.raw)
			}
		}
		if matches != 1 {
			return nil, errNodeChainAppendExecution
		}
	}
	for _, wanted := range q.Candidates {
		matches := 0
		for _, pair := range c.pairs {
			if pair.candidate == wanted {
				matches++
				candidates = append(candidates, pair.raw)
			}
		}
		if matches != 1 {
			return nil, errNodeChainAppendExecution
		}
	}
	raw, err := json.Marshal(map[string]any{"schema": 8, "purpose": multihoprelay.NodeChainPrefixPurpose, "entry_node_id": q.EntryNodeID, "entry": c.record.Entry, "members": members, "candidates": candidates})
	if err != nil {
		return nil, err
	}
	policy, err := NewNodeChainServerPrefixPlan(string(raw))
	if err != nil {
		return nil, errNodeChainAppendExecution
	}
	policy, err = c.bindEnrolledPolicy(policy)
	if err != nil || !q.MatchesSelectedDescriptor(policy.descriptor) {
		return nil, errNodeChainAppendExecution
	}
	return policy, nil
}

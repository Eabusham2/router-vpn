package mobilemultihop

import (
	"errors"
	"net/netip"
	"reflect"
)

// ValidateNodePredecessor validates a complete captured Router node without
// inventing an external exit. Desktop Tor reuses this same family/key/DNS,
// Start Layer, performance and dependency validation before retaining a graph.
// This function performs no I/O and never reports a running or proved path.
func ValidateNodePredecessor(mode, profileJSON, configJSON string) error {
	if !NodeProfileMode(mode) || configJSON == "" {
		return errors.New("desktop predecessor requires one exact supported Router mode and complete graph")
	}
	var entry map[string]any
	if exactJSON([]byte(profileJSON), &entry, 256<<10) != nil || entry == nil {
		return errors.New("desktop predecessor requires the captured private Router profile")
	}
	predecessor, err := newExternalPredecessor(externalPolicyCapture{
		EntryTag: externalEntryTag, Entry: entry,
		Profile: map[string]any{"multihop_entry_mode": mode}, PredecessorConfig: configJSON,
	})
	if err != nil {
		return err
	}
	// The external-exit compositor replaces dns.final. Desktop Tor retains
	// this complete graph for the predecessor's bootstrap, so its original
	// final resolver must also name an owner from that validated graph.
	dns, ok := predecessor.graph["dns"].(map[string]any)
	if !ok || predecessor.resolvers[predecessorText(dns, "final")] == nil {
		return errors.New("desktop predecessor lost its captured final resolver")
	}
	return nil
}

// BindDesktopPredecessorSockets rewrites only original, validated lower rows
// identified by the common physical dependency walk. All proof/DNS payload
// destinations remain inside the predecessor; only its own sockets are bound.
func BindDesktopPredecessorSockets(graph map[string]any, original string, networks []string, expected []PhysicalEgress, lower string) error {
	bad := errors.New("Tor predecessor has no exact socket-bound lower graph")
	recorder := &externalDesktopRecorder{families: map[string]string{}, roots: map[string]*ExternalDesktopPhysicalRoot{}, bootstrap: map[string]ExternalDesktopDNS{}}
	tuples, err := compiledPhysicalEgressWithDesktop(original, networks, recorder)
	if err != nil || len(expected) == 0 || !reflect.DeepEqual(tuples, expected) || len(recorder.roots) == 0 {
		return bad
	}
	bind := func(rows []any, tag, digest string) error {
		var target map[string]any
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			if row["tag"] == tag {
				if target != nil || row["detour"] != nil || desktopExternalObjectDigest(row) != digest {
					return bad
				}
				target = row
			}
		}
		if target == nil {
			return bad
		}
		target["detour"] = lower
		return nil
	}
	for _, root := range recorder.roots {
		if root.DynamicSOCKSUDP || len(root.Destinations) == 0 {
			return bad
		}
		for _, destination := range root.Destinations {
			if _, err := netip.ParseAddr(destination.Host); err != nil {
				return bad
			}
		}
		rows, _ := graph[root.Family].([]any)
		if err := bind(rows, root.Tag, root.ConfigSHA256); err != nil {
			return err
		}
	}
	dns, _ := graph["dns"].(map[string]any)
	rows, _ := dns["servers"].([]any)
	for _, resolver := range recorder.bootstrap {
		if resolver.Physical {
			if err := bind(rows, resolver.Tag, resolver.ConfigSHA256); err != nil {
				return err
			}
		}
	}
	return nil
}

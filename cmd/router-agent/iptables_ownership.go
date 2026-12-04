package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

// A private, versioned marker chain replaces xt_comment only on kernels whose
// original ingress guard uses this graph. Every rule and every inbound reference
// is checked before adoption; a matching chain name alone never conveys ownership.
const enrollmentIPTMarker = "RV_ENROLL_OWN_V1"

var iptMutationMu sync.Mutex

type iptOwnedChain struct {
	name, marker, parent string
	hook                 []string
}

type iptOwnedSnapshot struct {
	rows   [][]string
	bodies map[string][][]string
	owned  map[string]bool
	first  map[string]bool
	legacy []byte
}

func iptMarkerTail(chain iptOwnedChain) []string {
	return []string{"-A", chain.name, "-j", chain.marker}
}

func iptTableListing(ctx context.Context, command, table string) ([][]string, error) {
	body, err := enrollmentFirewallCommand(ctx, command, "", "-w", "2", "-t", table, "-S")
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		args, err := ingressIPTArgs(line)
		if err != nil || len(args) < 2 {
			return nil, errors.New("invalid structural iptables listing")
		}
		rows = append(rows, args)
	}
	return rows, nil
}

func inspectIPTOwned(rows [][]string, chains []iptOwnedChain) (*iptOwnedSnapshot, error) {
	state := &iptOwnedSnapshot{rows: rows, bodies: map[string][][]string{}, owned: map[string]bool{}, first: map[string]bool{}}
	for _, chain := range chains {
		var body, marker [][]string
		hooks, refs, parentRules := 0, 0, 0
		for _, row := range rows {
			if len(row) < 2 {
				return nil, errors.New("invalid structural iptables row")
			}
			if row[1] == chain.name {
				body = append(body, row)
			}
			if row[1] == chain.marker {
				marker = append(marker, row)
			}
			if row[0] == "-A" && row[1] == chain.parent {
				parentRules++
			}
			for i := 0; i+1 < len(row); i++ {
				if row[i] != "-j" && row[i] != "-g" {
					continue
				}
				if row[i+1] == chain.name {
					if !reflect.DeepEqual(row, chain.hook) {
						return nil, errors.New("foreign reference to structural iptables chain")
					}
					hooks++
					state.first[chain.name] = parentRules == 1
				}
				if row[i+1] == chain.marker {
					if !reflect.DeepEqual(row, iptMarkerTail(chain)) {
						return nil, errors.New("foreign reference to structural iptables owner")
					}
					refs++
				}
			}
		}
		if len(body) == 0 && len(marker) == 0 && hooks == 0 && refs == 0 {
			continue
		}
		wantMarker := [][]string{{"-N", chain.marker}, {"-A", chain.marker, "-j", "RETURN"}}
		if len(body) < 2 || !reflect.DeepEqual(body[0], []string{"-N", chain.name}) || !reflect.DeepEqual(body[len(body)-1], iptMarkerTail(chain)) || !reflect.DeepEqual(marker, wantMarker) || hooks != 1 || refs != 1 {
			return nil, errors.New("structural iptables ownership is incomplete or changed")
		}
		for _, row := range body[1 : len(body)-1] {
			if row[0] != "-A" {
				return nil, errors.New("unexpected structural iptables definition")
			}
		}
		state.owned[chain.name], state.bodies[chain.name] = true, body[1:len(body)-1]
	}
	var legacy [][]string
	for _, row := range rows {
		owned := false
		for _, chain := range chains {
			owned = owned || state.owned[chain.name] && (row[1] == chain.name || row[1] == chain.marker || reflect.DeepEqual(row, chain.hook))
		}
		if !owned {
			legacy = append(legacy, row)
		}
	}
	state.legacy, _ = json.Marshal(legacy)
	return state, nil
}

func iptWriteRow(batch *strings.Builder, args []string) {
	for index, arg := range args {
		if index != 0 {
			batch.WriteByte(' ')
		}
		if strings.ContainsAny(arg, " \t\"\\") {
			batch.WriteString(strconv.Quote(arg))
		} else {
			batch.WriteString(arg)
		}
	}
	batch.WriteByte('\n')
}

func iptOwnedReplacement(table string, chains []iptOwnedChain, before *iptOwnedSnapshot, desired map[string][][]string, first bool) (string, error) {
	var batch strings.Builder
	fmt.Fprintf(&batch, "*%s\n", table)
	for _, chain := range chains {
		if _, present := desired[chain.name]; !present {
			return "", errors.New("missing structural iptables replacement body")
		}
		fmt.Fprintf(&batch, ":%s - [0:0]\n", chain.name)
		if !before.owned[chain.name] {
			fmt.Fprintf(&batch, ":%s - [0:0]\n", chain.marker)
		}
	}
	for _, chain := range chains {
		fmt.Fprintf(&batch, "-F %s\n", chain.name)
		if !before.owned[chain.name] {
			iptWriteRow(&batch, []string{"-A", chain.marker, "-j", "RETURN"})
		}
		for _, row := range desired[chain.name] {
			iptWriteRow(&batch, row)
		}
		iptWriteRow(&batch, iptMarkerTail(chain))
		planned := false
		for _, parent := range chains {
			if parent.name == chain.parent {
				for _, row := range desired[parent.name] {
					planned = planned || reflect.DeepEqual(row, chain.hook)
				}
			}
		}
		if planned {
			continue
		}
		if !before.owned[chain.name] || first && !before.first[chain.name] {
			if before.owned[chain.name] {
				iptWriteRow(&batch, append([]string{"-D", chain.parent}, chain.hook[2:]...))
			}
			if first {
				iptWriteRow(&batch, append([]string{"-I", chain.parent, "1"}, chain.hook[2:]...))
			} else {
				iptWriteRow(&batch, chain.hook)
			}
		}
	}
	batch.WriteString("COMMIT\n")
	return batch.String(), nil
}

func replaceIPTOwned(ctx context.Context, command, table string, chains []iptOwnedChain, before *iptOwnedSnapshot, desired map[string][][]string, first bool) error {
	batch, err := iptOwnedReplacement(table, chains, before, desired, first)
	if err != nil {
		return err
	}
	if _, err := enrollmentFirewallCommand(ctx, command+"-restore", batch, "-w", "2", "--noflush"); err != nil {
		return err
	}
	rows, err := iptTableListing(ctx, command, table)
	if err != nil {
		return err
	}
	after, err := inspectIPTOwned(rows, chains)
	if err != nil || !bytes.Equal(before.legacy, after.legacy) {
		return errors.New("structural iptables update changed an unrelated rule")
	}
	for _, chain := range chains {
		if !after.owned[chain.name] || first && !after.first[chain.name] || !reflect.DeepEqual(after.bodies[chain.name], desired[chain.name]) && (len(after.bodies[chain.name]) != 0 || len(desired[chain.name]) != 0) {
			return errors.New("structural iptables rule readback differs")
		}
	}
	return nil
}

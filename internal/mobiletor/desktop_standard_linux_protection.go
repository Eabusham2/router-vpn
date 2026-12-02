//go:build linux

package mobiletor

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const desktopLinuxStandardTablePrefix = "router_vpn_standard_"

// DesktopLinuxStandardProtection retains the creator of a standard-exit deny
// table. It is not a socket guardian and grants no engine/process authority.
// Callers must join the original engine, prove TUN absence, and compare their
// persisted owner under their retained mutation lease before Release.
// Close joins descriptors only and deliberately leaves kernel protection.
type DesktopLinuxStandardProtection struct {
	baseline       *DesktopLinuxNodeBaseline
	generation     uint32
	acknowledged   bool
	bootstrap      *desktopLinuxStandardBootstrap
	bootstrapGroup atomic.Pointer[DesktopLinuxBootstrapDNSGroup]
	// A Node borrow shares only the original closed baseline's finite DNS
	// exchange machinery. It never acquires standard creation or transfer rights.
	nodeBootstrapLease    *os.File
	nodeBootstrapContext  context.Context
	nodeBootstrapDeadline time.Time
	nodeBootstrapClosed   bool
}

// DesktopLinuxStandardProtectionReceipt describes the original acknowledged
// creation. A receipt is observation, never authority to recover this object.
type DesktopLinuxStandardProtectionReceipt struct {
	NamespaceDevice    uint64          `json:"namespace_device"`
	NamespaceInode     uint64          `json:"namespace_inode"`
	Baseline           json.RawMessage `json:"baseline"`
	CreationGeneration uint32          `json:"creation_generation"`
	Session            string          `json:"session"`
	ConfigSHA256       string          `json:"config_sha256"`
	Table              string          `json:"table"`
	TableHandle        uint64          `json:"table_handle"`
	ChainHandle        uint64          `json:"chain_handle"`
	BaselineSHA256     string          `json:"baseline_sha256"`
}

func desktopLinuxStandardTable(c DesktopSocketCapture) string {
	return desktopLinuxStandardTablePrefix + c.SessionID
}
func desktopLinuxOwnedTableName(name string) bool {
	for _, prefix := range []string{desktopLinuxNodeTablePrefix, desktopLinuxStandardTablePrefix} {
		if strings.HasPrefix(name, prefix) && desktopSocketHex(strings.TrimPrefix(name, prefix), 32) {
			return true
		}
	}
	return false
}

func desktopLinuxStandardRequest(c DesktopSocketCapture, endpoints []netip.Addr, homeLAN bool) ([]map[string]any, error) {
	if !c.valid() || len(endpoints) > 16 {
		return nil, errors.New("standard protection requires bounded captured literal endpoints")
	}
	options := DesktopLinuxSocketOptions{}
	if homeLAN {
		for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"} {
			options.LANPrefixes = append(options.LANPrefixes, netip.MustParsePrefix(p))
		}
	}
	request := desktopLinuxNodeBaselineRequest(c, options)
	table := desktopLinuxStandardTable(c)
	request[0]["create"].(map[string]any)["table"].(map[string]any)["name"] = table
	for _, row := range request[1:] {
		for _, obj := range row["add"].(map[string]any) {
			obj.(map[string]any)["table"] = table
		}
	}
	seen := map[netip.Addr]bool{}
	for _, endpoint := range endpoints {
		if !endpoint.IsValid() || endpoint.Zone() != "" || endpoint.Is4In6() || endpoint.IsUnspecified() || endpoint.IsMulticast() || seen[endpoint] {
			return nil, errors.New("standard protection has an invalid or duplicate physical endpoint")
		}
		seen[endpoint] = true
		family := "ip6"
		if endpoint.Is4() {
			family = "ip"
		}
		expressions := []any{map[string]any{"match": map[string]any{"op": "==", "left": map[string]any{"payload": map[string]any{"protocol": family, "field": "daddr"}}, "right": endpoint.String()}}, map[string]any{"accept": nil}}
		request = append(request, map[string]any{"add": map[string]any{"rule": map[string]any{"family": "inet", "table": table, "chain": "output", "expr": expressions}}})
	}
	return request, nil
}

// Scalar rules preserve the exact selected exemptions without anonymous sets.
// Each object can therefore be created and acknowledged on the original native
// socket in one atomic batch, including across creator loss. Existing recorded
// set inventories retain their original representation and handles.
func desktopLinuxStandardScalarRequest(c DesktopSocketCapture, endpoints []netip.Addr, homeLAN bool) ([]map[string]any, error) {
	request, err := desktopLinuxStandardRequest(c, endpoints, homeLAN)
	if err != nil {
		return nil, err
	}
	result := append([]map[string]any(nil), request[:2]...)
	for _, row := range request[2:] {
		rule := row["add"].(map[string]any)["rule"].(map[string]any)
		expressions := rule["expr"].([]any)
		expanded := false
		for index, expression := range expressions {
			match, ok := expression.(map[string]any)["match"].(map[string]any)
			if !ok {
				continue
			}
			right, ok := match["right"].(map[string]any)
			if !ok {
				continue
			}
			values, ok := right["set"].([]any)
			if !ok {
				continue
			}
			for _, value := range values {
				copy := append([]any(nil), expressions...)
				copy[index] = map[string]any{"match": map[string]any{"op": match["op"], "left": match["left"], "right": value}}
				result = append(result, map[string]any{"add": map[string]any{"rule": map[string]any{"family": rule["family"], "table": rule["table"], "chain": rule["chain"], "expr": copy}}})
			}
			expanded = true
			break
		}
		if !expanded {
			result = append(result, row)
		}
	}
	return result, nil
}

func desktopLinuxStandardRuleWire(expressions []any) ([]byte, error) {
	var wire []byte
	family := byte(0)
	for _, expression := range expressions {
		row, ok := expression.(map[string]any)
		if !ok || len(row) != 1 {
			return nil, errors.New("standard native rule changed its exact expression")
		}
		if verdict, ok := row["accept"]; ok && verdict == nil {
			wire = append(wire, bootstrapExpr("immediate", bootstrapU32(1, 0), bootstrapNest(2, bootstrapNest(2, bootstrapU32(1, 1))))...)
			continue
		}
		match, ok := row["match"].(map[string]any)
		if !ok || match["op"] != "==" {
			return nil, errors.New("standard native rule changed its exact match")
		}
		left, ok := match["left"].(map[string]any)
		if !ok {
			return nil, errors.New("standard native rule lost its captured field")
		}
		if meta, ok := left["meta"].(map[string]any); ok {
			name, valid := match["right"].(string)
			if meta["key"] != "oifname" || !valid || len(name) == 0 || len(name) >= 16 {
				return nil, errors.New("standard native rule changed its interface allowance")
			}
			value := make([]byte, 16)
			copy(value, name)
			wire = append(wire, bootstrapAttrs(bootstrapMeta(7), bootstrapCompare(value))...)
			continue
		}
		payload, ok := left["payload"].(map[string]any)
		if !ok {
			return nil, errors.New("standard native rule has an unknown payload")
		}
		protocol, field := payload["protocol"], payload["field"]
		wanted := byte(0)
		if protocol == "ip" {
			wanted = syscall.AF_INET
		} else if protocol == "ip6" {
			wanted = syscall.AF_INET6
		}
		if wanted != 0 && family == 0 {
			family = wanted
			wire = append(wire, bootstrapAttrs(bootstrapMeta(15), bootstrapCompare([]byte{family}))...)
		} else if wanted != 0 && family != wanted {
			return nil, errors.New("standard native rule mixed address families")
		}
		base, offset, size := uint32(1), uint32(0), uint32(1)
		var value []byte
		switch {
		case protocol == "ip" && field == "protocol":
			offset, value = 9, []byte{17}
			if match["right"] != float64(17) {
				return nil, errors.New("standard native DHCP protocol changed")
			}
		case protocol == "ip6" && field == "nexthdr":
			offset, value = 6, []byte{58}
			if match["right"] != float64(58) {
				return nil, errors.New("standard native neighbor protocol changed")
			}
		case protocol == "udp" && (field == "sport" || field == "dport"):
			base, size = 2, 2
			port := uint16(68)
			if field == "dport" {
				offset, port = 2, 67
			}
			if family != syscall.AF_INET || match["right"] != float64(port) {
				return nil, errors.New("standard native DHCP port changed")
			}
			value = binary.BigEndian.AppendUint16(nil, port)
		case protocol == "icmpv6" && field == "type":
			number, ok := match["right"].(float64)
			if !ok || family != syscall.AF_INET6 || number < 133 || number > 136 || number != float64(byte(number)) {
				return nil, errors.New("standard native neighbor type changed")
			}
			base, value = 2, []byte{byte(number)}
		case (protocol == "ip" || protocol == "ip6") && field == "daddr":
			offset, size = 16, 4
			if family == syscall.AF_INET6 {
				offset, size = 24, 16
			}
			if literal, ok := match["right"].(string); ok {
				address, err := netip.ParseAddr(literal)
				if err != nil || address.Is4() != (family == syscall.AF_INET) {
					return nil, errors.New("standard native endpoint changed family")
				}
				value = address.AsSlice()
			} else {
				prefix := match["right"].(map[string]any)["prefix"].(map[string]any)
				address, err := netip.ParseAddr(prefix["addr"].(string))
				bits := int(prefix["len"].(float64))
				if err != nil || address.Is4() != (family == syscall.AF_INET) || bits < 0 || bits > len(address.AsSlice())*8 {
					return nil, errors.New("standard native LAN prefix changed")
				}
				mask := make([]byte, size)
				for bit := 0; bit < bits; bit++ {
					mask[bit/8] |= 0x80 >> (bit % 8)
				}
				value = address.AsSlice()
				wire = append(wire, bootstrapPayload(base, offset, size)...)
				wire = append(wire, bootstrapExpr("bitwise", bootstrapU32(1, 1), bootstrapU32(2, 1), bootstrapU32(3, size), bootstrapNest(4, bootstrapAttr(1, mask)), bootstrapNest(5, bootstrapAttr(1, make([]byte, size))), bootstrapU32(6, 0))...)
				wire = append(wire, bootstrapCompare(value)...)
				continue
			}
		default:
			return nil, errors.New("standard native rule has an unselected field")
		}
		wire = append(wire, bootstrapAttrs(bootstrapPayload(base, offset, size), bootstrapCompare(value))...)
	}
	return bootstrapNest(4, wire), nil
}

func desktopLinuxStandardNativeRequests(c DesktopSocketCapture, endpoints []netip.Addr, homeLAN bool, generation, sequence, port uint32) ([][]byte, []map[string]any, error) {
	rows, err := desktopLinuxStandardScalarRequest(c, endpoints, homeLAN)
	if err != nil || generation == 0 || sequence == 0 || port == 0 || sequence > ^uint32(0)-uint32(len(rows)+2) {
		return nil, nil, errors.Join(err, errors.New("standard native creation lacks its original sequence"))
	}
	table := desktopLinuxStandardTable(c)
	flags := uint16(syscall.NLM_F_REQUEST | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL | syscall.NLM_F_ECHO)
	requests := [][]byte{desktopLinuxBaselineMessage(desktopLinuxNFTBatchBegin, syscall.NLM_F_REQUEST, sequence, port, 0, desktopLinuxNFTSubsystem, bootstrapU32(1, generation)),
		desktopLinuxBaselineMessage(0x0a00, flags, sequence+1, port, desktopLinuxNFTInet, 0, bootstrapString(1, table))}
	comment := "routervpn-owned-baseline:" + c.SessionID + ":" + c.SourceSHA256
	userdata := append([]byte{0, byte(len(comment) + 1)}, append([]byte(comment), 0)...)
	priority := int32(-310)
	chain := bootstrapAttrs(bootstrapString(1, table), bootstrapString(3, "output"), bootstrapNest(4, bootstrapU32(1, 3), bootstrapU32(2, uint32(priority))), bootstrapU32(5, 0), bootstrapString(7, "filter"), bootstrapAttr(12, userdata))
	requests = append(requests, desktopLinuxBaselineMessage(0x0a03, flags, sequence+2, port, desktopLinuxNFTInet, 0, chain))
	for _, row := range rows[2:] {
		rule, err := desktopLinuxStandardRuleWire(row["add"].(map[string]any)["rule"].(map[string]any)["expr"].([]any))
		if err != nil {
			return nil, nil, err
		}
		requests = append(requests, desktopLinuxBaselineMessage(desktopLinuxNFTNewRule, flags|syscall.NLM_F_APPEND, sequence+uint32(len(requests)), port, desktopLinuxNFTInet, 0, bootstrapAttrs(bootstrapString(1, table), bootstrapString(2, "output"), rule)))
	}
	requests = append(requests, desktopLinuxBaselineMessage(desktopLinuxNFTBatchEnd, syscall.NLM_F_REQUEST, sequence+uint32(len(requests)), port, 0, desktopLinuxNFTSubsystem, nil))
	return requests, rows, nil
}

func desktopLinuxStandardExpressionShape(data []byte) ([]any, error) {
	list, err := desktopLinuxBootstrapAttributes(data)
	if err != nil {
		return nil, err
	}
	var result []any
	for _, item := range list {
		expr, err := desktopLinuxBootstrapAttributeMap(item.value, 0)
		if err != nil || item.kind != 1 {
			return nil, errors.New("standard creation received an invalid native expression")
		}
		if bytes.Equal(expr[1], []byte("bitwise\x00")) {
			fields, err := desktopLinuxBootstrapAttributeMap(expr[2], 0)
			if err != nil || len(expr) != 2 || len(fields) != 6 || !bytes.Equal(fields[6], bootstrapBE32(0)) {
				return nil, errors.New("standard creation changed its native prefix operation")
			}
			for _, key := range []uint16{4, 5} {
				value, err := desktopLinuxBootstrapAttributeMap(fields[key], 0)
				if err != nil || len(value) != 1 || value[1] == nil {
					return nil, errors.New("standard creation changed its native prefix mask")
				}
				fields[key] = value[1]
			}
			result = append(result, []any{"bitwise", fields})
		} else {
			shape, err := desktopLinuxBootstrapExpressionShape(bootstrapNest(1, item.value))
			if err != nil {
				return nil, err
			}
			result = append(result, shape...)
		}
	}
	return result, nil
}

// Only original ordered ECHO objects followed by their exact NEWGEN commit
// establish handles. Partial valid frames can be retained for crash recovery;
// a matching later ruleset is never substituted for an original creation.
func desktopLinuxStandardNativeCreation(requests [][]byte, frames []desktopLinuxNativeFrame, capture DesktopSocketCapture, homeLAN bool, endpoints []netip.Addr) (*desktopLinuxNFT, uint32, bool, error) {
	bad := errors.New("standard native creation lost its original complete kernel receipt")
	if len(requests) < 4 || len(requests[0]) < 20 || len(frames) > 64 {
		return nil, 0, false, bad
	}
	sequence, port := binary.NativeEndian.Uint32(requests[0][8:]), binary.NativeEndian.Uint32(requests[0][12:])
	gen, err := desktopLinuxBootstrapAttributeMap(requests[0][20:], 0)
	if err != nil || len(gen) != 1 || len(gen[1]) != 4 {
		return nil, 0, false, bad
	}
	generation := binary.BigEndian.Uint32(gen[1])
	expected, rows, err := desktopLinuxStandardNativeRequests(capture, endpoints, homeLAN, generation, sequence, port)
	if err != nil || !reflect.DeepEqual(expected, requests) {
		return nil, 0, false, bad
	}
	n := desktopLinuxNFTForCapture(capture, true)
	n.TableName = desktopLinuxStandardTable(capture)
	seen, committed := 0, false
	previousRule := uint64(0)
	next := desktopLinuxNextGeneration(generation)
	for _, frame := range frames {
		if committed {
			return nil, 0, false, bad
		}
		source := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: frame.Groups}
		if frame.Groups == 0 {
			if len(frame.Data) < 16 || seen != 0 {
				return nil, 0, false, bad
			}
			seq := binary.NativeEndian.Uint32(frame.Data[8:])
			if seq < sequence || int(seq-sequence) >= len(requests) {
				return nil, 0, false, bad
			}
			reply, err := desktopLinuxBaselineReply(frame.Data, source, frame.Flags, port, seq)
			if err != nil {
				return nil, 0, false, err
			}
			err = desktopLinuxBaselineKernelError(reply, requests[seq-sequence])
			var rejected syscall.Errno
			if !errors.As(err, &rejected) {
				return nil, 0, false, bad
			}
			return nil, 0, false, err
		}
		_, err = desktopLinuxCommitDatagram(frame.Data, source, frame.Flags, port, sequence+1, next, &committed, func(message *syscall.NetlinkMessage) error {
			if message.Header.Type == desktopLinuxNFTNewGeneration {
				if seen != len(rows) {
					return bad
				}
				return nil
			}
			if seen >= len(rows) || message.Data[0] != desktopLinuxNFTInet {
				return bad
			}
			request := requests[seen+1]
			if message.Header.Type != binary.NativeEndian.Uint16(request[4:]) || message.Header.Seq != binary.NativeEndian.Uint32(request[8:]) || message.Header.Flags != binary.NativeEndian.Uint16(request[6:])&(syscall.NLM_F_CREATE|syscall.NLM_F_EXCL|syscall.NLM_F_APPEND) {
				return bad
			}
			pad, handleKey := uint16(5), uint16(4)
			if seen == 1 {
				pad, handleKey = 9, 2
			} else if seen > 1 {
				pad, handleKey = 8, 3
			}
			fields, err := desktopLinuxBootstrapAttributeMap(message.Data[4:], pad)
			if err != nil || len(fields[handleKey]) != 8 {
				return bad
			}
			handle := binary.BigEndian.Uint64(fields[handleKey])
			if handle == 0 || handle > 1<<53-1 {
				return bad
			}
			delete(fields, handleKey)
			wanted, err := desktopLinuxBootstrapAttributeMap(request[20:], 0)
			if err != nil {
				return bad
			}
			switch seen {
			case 0:
				if !bytes.Equal(fields[2], bootstrapBE32(0)) || !bytes.Equal(fields[3], bootstrapBE32(1)) {
					return bad
				}
				delete(fields, 2)
				delete(fields, 3)
				n.TableHandle = handle
			case 1:
				if !bytes.Equal(fields[6], bootstrapBE32(uint32(len(rows)-2))) || !bytes.Equal(fields[10], bootstrapBE32(1)) {
					return bad
				}
				delete(fields, 6)
				delete(fields, 10)
				actualHook, a := desktopLinuxBootstrapAttributeMap(fields[4], 0)
				expectedHook, b := desktopLinuxBootstrapAttributeMap(wanted[4], 0)
				if a != nil || b != nil || !reflect.DeepEqual(actualHook, expectedHook) {
					return bad
				}
				delete(fields, 4)
				delete(wanted, 4)
				n.ChainHandle = handle
			default:
				if handle == n.ChainHandle || n.Baseline[handle] != nil {
					return bad
				}
				if seen > 2 && seen < len(rows)-1 {
					if !bytes.Equal(fields[6], bootstrapBE64(previousRule)) {
						return bad
					}
					delete(fields, 6)
				}
				actual, a := desktopLinuxStandardExpressionShape(fields[4])
				want, b := desktopLinuxStandardExpressionShape(wanted[4])
				if a != nil || b != nil || !reflect.DeepEqual(actual, want) {
					return bad
				}
				delete(fields, 4)
				delete(wanted, 4)
				n.Baseline[handle] = rows[seen]["add"].(map[string]any)["rule"].(map[string]any)["expr"]
				previousRule = handle
			}
			if !reflect.DeepEqual(fields, wanted) {
				return bad
			}
			seen++
			return nil
		})
		if err != nil {
			return nil, 0, false, err
		}
	}
	return n, next, committed, nil
}

func (p *DesktopLinuxStandardProtection) createNative(ctx context.Context, endpoints []netip.Addr) error {
	b := p.baseline
	if err := p.enableRecovery(ctx, endpoints); err != nil {
		return err
	}
	generation, err := b.netlink.generation(ctx)
	if err != nil {
		return err
	}
	link := b.netlink
	link.mu.Lock()
	defer link.mu.Unlock()
	requests, _, err := desktopLinuxStandardNativeRequests(b.nft.Capture, endpoints, b.homeLAN, generation, link.seq+1, link.port)
	if err != nil {
		return err
	}
	link.seq += uint32(len(requests))
	var frames []desktopLinuxNativeFrame
	_, err = link.exchangeUntilReceipt(ctx, bytes.Join(requests, nil), false, func(data []byte, source syscall.Sockaddr, flags int) (bool, error) {
		kernel, ok := source.(*syscall.SockaddrNetlink)
		if !ok || kernel.Family != syscall.AF_NETLINK || kernel.Pid != 0 {
			return false, errors.New("standard native creation received a non-kernel sender")
		}
		frames = append(frames, desktopLinuxNativeFrame{Data: bytes.Clone(data), Groups: kernel.Groups, Flags: flags})
		native, generation, complete, err := desktopLinuxStandardNativeCreation(requests, frames, b.nft.Capture, b.homeLAN, endpoints)
		if complete && err == nil {
			b.nft, p.generation, p.acknowledged = native, generation, true
		}
		var rejected syscall.Errno
		if errors.As(err, &rejected) {
			return true, err
		}
		return complete, err
	})
	if err != nil {
		return err
	}
	if !p.acknowledged {
		return errors.New("standard protection retained an unacknowledged creation")
	}
	return nil
}

func desktopLinuxStandardLease(lease *os.File) error {
	if lease == nil || os.Geteuid() != 0 {
		return errors.New("standard protection requires its retained privileged mutation lease")
	}
	info, err := lease.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Uid != 0 || stat.Nlink != 1 {
		return errors.New("standard protection mutation lease lost its private inode")
	}
	// flock on this same open description preserves an already held lock. A
	// different live helper lease is rejected; the caller retains/joins this fd.
	return syscall.Flock(int(lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

// NewDesktopLinuxStandardProtection atomically creates an exclusive session
// table. It records original echoed handles then verifies their exact namespace
// and complete inventory between native generation reads. Never replace an
// existing table. A partial owner is retained on uncertain creation.
func NewDesktopLinuxStandardProtection(ctx context.Context, session, configSHA256 string, endpoints []netip.Addr, homeLAN bool, lease *os.File) (*DesktopLinuxStandardProtection, error) {
	return newDesktopLinuxStandardProtection(ctx, session, configSHA256, endpoints, homeLAN, false, lease)
}

// NewDesktopLinuxBootProtection creates a retained closed boot policy without
// granting any physical endpoint. It owns no engine or graph authority. The
// original bootstrap and successor protocols add their own bounded permissions.
func NewDesktopLinuxBootProtection(ctx context.Context, session, configSHA256 string, homeLAN bool, lease *os.File) (*DesktopLinuxStandardProtection, error) {
	return newDesktopLinuxStandardProtection(ctx, session, configSHA256, nil, homeLAN, true, lease)
}

func newDesktopLinuxStandardProtection(ctx context.Context, session, configSHA256 string, endpoints []netip.Addr, homeLAN, bootClosed bool, lease *os.File) (*DesktopLinuxStandardProtection, error) {
	capture := DesktopSocketCapture{SessionID: session, SourceSHA256: configSHA256, NetworkID: session}
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("standard protection creation was cancelled")
	}
	if bootClosed != (len(endpoints) == 0) {
		return nil, errors.New("standard protection changed its captured boot or endpoint policy")
	}
	_, err := desktopLinuxStandardRequest(capture, endpoints, homeLAN)
	if err != nil {
		return nil, err
	}
	if err = desktopLinuxStandardLease(lease); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b := &DesktopLinuxNodeBaseline{gate: make(chan struct{}, 1), nft: desktopLinuxNFTForCapture(capture, true), standard: true, homeLAN: homeLAN, bootClosed: bootClosed}
	b.nft.TableName = desktopLinuxStandardTable(capture)
	owner := &DesktopLinuxStandardProtection{baseline: b}
	defer func() { b.gate <- struct{}{} }()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	b.namespace, err = os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return owner, err
	}
	b.namespaceInfo, err = b.namespace.Stat()
	if err != nil {
		return owner, err
	}
	b.netlink, err = desktopLinuxOpenBaselineNetlink()
	if err != nil {
		return owner, err
	}
	if err = b.currentNamespace(ctx); err != nil {
		return owner, err
	}
	if err = owner.createNative(ctx, endpoints); err != nil {
		b.uncertain = errors.Join(err, errors.New("standard protection retained an unacknowledged creation"))
		return owner, b.uncertain
	}
	if _, err = b.observe(ctx, false); err != nil {
		return owner, err
	}
	b.complete = true
	return owner, nil
}

// An acknowledged creator may finish its interrupted read-only validation.
// An unknown command outcome or malformed original receipt can never resume.
func (p *DesktopLinuxStandardProtection) complete(ctx context.Context) error {
	if p == nil || p.baseline == nil || p.nodeBootstrapLease != nil || !p.acknowledged {
		return errors.New("standard protection lacks its original acknowledged creation")
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	if b.uncertain != nil {
		return b.uncertain
	}
	if p.bootstrap != nil {
		return errors.New("standard protection retains original bootstrap cleanup")
	}
	if b.complete {
		return nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_, err := b.observe(ctx, false)
	if err != nil {
		return err
	}
	b.complete = true
	return nil
}

func (p *DesktopLinuxStandardProtection) Receipt(ctx context.Context) (DesktopLinuxStandardProtectionReceipt, error) {
	if err := p.complete(ctx); err != nil {
		return DesktopLinuxStandardProtectionReceipt{}, err
	}
	if p == nil || p.baseline == nil {
		return DesktopLinuxStandardProtectionReceipt{}, errors.New("standard protection has no original creator")
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return DesktopLinuxStandardProtectionReceipt{}, err
	}
	defer func() { b.gate <- struct{}{} }()
	if !b.complete || b.closed || b.uncertain != nil || p.bootstrap != nil {
		return DesktopLinuxStandardProtectionReceipt{}, errors.New("standard protection creation is incomplete")
	}
	encoded, err := json.Marshal(b.nft.Baseline)
	if err != nil {
		return DesktopLinuxStandardProtectionReceipt{}, err
	}
	n := b.nft
	namespace, ok := b.namespaceInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return DesktopLinuxStandardProtectionReceipt{}, errors.New("standard creation lost native namespace identity")
	}
	return DesktopLinuxStandardProtectionReceipt{NamespaceDevice: uint64(namespace.Dev), NamespaceInode: namespace.Ino, Baseline: encoded, CreationGeneration: p.generation, Session: n.Capture.SessionID, ConfigSHA256: n.Capture.SourceSHA256, Table: n.TableName, TableHandle: n.TableHandle, ChainHandle: n.ChainHandle, BaselineSHA256: desktopLinuxBaselineDigest(encoded)}, nil
}

// RecoverySnapshot reads the original retained inventory, including a proved
// removed creator. The comparison data grants no new transfer or engine work.
func (p *DesktopLinuxStandardProtection) RecoverySnapshot(ctx context.Context) (DesktopLinuxClosedTransferSnapshot, error) {
	if p == nil || p.baseline == nil || !p.acknowledged {
		return DesktopLinuxClosedTransferSnapshot{}, errors.New("recovery snapshot has no original acknowledged creator")
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return DesktopLinuxClosedTransferSnapshot{}, err
	}
	defer func() { b.gate <- struct{}{} }()
	if !b.complete || b.closed || b.uncertain != nil || b.nft == nil {
		return DesktopLinuxClosedTransferSnapshot{}, errors.New("recovery snapshot lost complete original inventory")
	}
	endpoints, err := desktopLinuxImageEndpoints(b.nft)
	if err != nil {
		return DesktopLinuxClosedTransferSnapshot{}, err
	}
	return desktopLinuxClosedSnapshot(b, endpoints)
}

// RecoveryNodeResult joins a previously acknowledged source deletion to its
// originally captured destination. Readback cannot substitute for that deletion.
func (p *DesktopLinuxStandardProtection) RecoveryNodeResult(ctx context.Context, destination DesktopLinuxNodeTransferSnapshot) error {
	if p == nil || p.baseline == nil || p.nodeBootstrapLease != nil {
		return errors.New("recovered transfer lost original source")
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	if !b.removed || b.netlink == nil || b.netlink.recovery == nil {
		return errors.New("recovered transfer has no original acknowledged removal")
	}
	n, err := destination.inventory()
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := b.netlink.generation(ctx)
	if err != nil {
		return err
	}
	if err = b.absence(ctx); err != nil {
		return err
	}
	rows, err := desktopLinuxNFTReadTable(ctx, n.table())
	if err != nil {
		return err
	}
	if prepared := desktopLinuxProtectionRows(n, rows, true); prepared != nil {
		if err = desktopLinuxProtectionInventoryRows(n, rows, false); err != nil {
			return errors.Join(prepared, err)
		}
	}
	after, err := b.netlink.generation(ctx)
	if err != nil || before != after {
		return errors.Join(err, errors.New("recovered destination changed during source settlement"))
	}
	return ctx.Err()
}

// RecoveryResolveSuccessor only settles or retires this retained original
// successor. The original authenticated source participant supplies committed;
// an absent table alone never grants that decision. Abort deletion shares the
// same checked generation as the still-present original source.
func (p *DesktopLinuxStandardProtection) RecoveryResolveSuccessor(ctx context.Context, source DesktopLinuxClosedTransferSnapshot, committed, retire bool, lease *os.File) error {
	if p == nil || p.baseline == nil || p.nodeBootstrapLease != nil || committed && retire {
		return errors.New("recovered successor changed cleanup scope")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return err
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	if b.netlink == nil || b.netlink.recovery == nil || b.closed || b.uncertain != nil {
		return errors.New("recovered successor lost original native journal")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if b.removed {
		if !retire {
			return errors.New("recovered successor already retired")
		}
		return b.absence(ctx)
	}
	before, err := b.observe(ctx, false)
	if err != nil {
		return err
	}
	if err = desktopLinuxClosedTransferRead(ctx, source, committed); err != nil {
		return err
	}
	after, err := b.netlink.generation(ctx)
	if err != nil || before != after {
		return errors.Join(err, errors.New("recovered source/successor changed during resolution"))
	}
	if retire {
		if err = b.remove(ctx, after); err != nil {
			return err
		}
		return b.absence(ctx)
	}
	return ctx.Err()
}
func (p *DesktopLinuxStandardProtection) Current(ctx context.Context, lease *os.File) error {
	if p == nil || p.baseline == nil {
		return errors.New("standard protection has no original creator")
	}
	if p.nodeBootstrapLease != nil {
		return p.currentNodeBootstrap(ctx, lease)
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return err
	}
	if err := p.complete(ctx); err != nil {
		return err
	}
	b := p.baseline
	if err := b.enter(ctx); err != nil {
		return err
	}
	defer func() { b.gate <- struct{}{} }()
	if b.closed || b.removed || b.uncertain != nil {
		return errors.New("standard protection lost its original closed creator")
	}
	if err := b.currentNamespace(ctx); err != nil {
		return err
	}
	endpoints, err := desktopLinuxImageEndpoints(b.nft)
	if err != nil {
		return err
	}
	snapshot, err := desktopLinuxClosedSnapshot(b, endpoints)
	if err != nil {
		return err
	}
	// A settled checkpoint pins the original stream at its captured sequence.
	// Ordinary readback uses an independent observer, so a crash before the
	// next write-ahead publication cannot leave an unrecorded original reply.
	return ReadDesktopLinuxClosedTransferCurrent(ctx, snapshot)
}
func (p *DesktopLinuxStandardProtection) Release(ctx context.Context, lease *os.File) error {
	if p == nil || p.baseline == nil {
		return errors.New("standard protection has no original creator")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return err
	}
	if err := p.complete(ctx); err != nil {
		return err
	}
	return p.baseline.Release(ctx)
}

// Supersede keeps successor installed while a shared native generation binds
// both exact inventories to deletion of the predecessor's original handle.
func (p *DesktopLinuxStandardProtection) Supersede(ctx context.Context, next *DesktopLinuxStandardProtection, lease *os.File) error {
	if p == nil || next == nil || p.baseline == nil || next.baseline == nil {
		return errors.New("standard succession requires two original creators")
	}
	if err := desktopLinuxStandardLease(lease); err != nil {
		return err
	}
	if err := p.complete(ctx); err != nil {
		return err
	}
	if err := next.complete(ctx); err != nil {
		return err
	}
	return p.baseline.supersede(ctx, next.baseline, false)
}
func (p *DesktopLinuxStandardProtection) Close(ctx context.Context) error {
	if p == nil || p.baseline == nil {
		return nil
	}
	if p.nodeBootstrapLease != nil {
		return p.closeNodeBootstrap(ctx)
	}
	return p.baseline.Close(ctx)
}

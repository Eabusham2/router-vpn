package mobilemultihop

// DesktopLinuxNodePhysicalGraphSupported is the retained Linux host's bounded
// composition shared with the retained macOS owner. WireGuard, AWG2 Fast/Strong,
// Shadowsocks, Hysteria2, ss-v2ray, Naive H2 and the three REALITY families retain
// Off, authenticated SS2022 AES, or that ciphertext with the native owned
// whitening adapter. Hysteria2 keeps its final QUIC/TLS identity and UDP detour.
// ss-v2ray retains its independent SS2022/TLS/WebSocket TCP and HY2 UDP lanes.
// Naive H2 keeps authenticated TLS/H2 and UoT-v2 over its captured TCP lower.
// REALITY keeps its complete VLESS/Vision, PQ or XHTTP source and TCP lower.
// Other compositions have separate gates.
func DesktopLinuxNodePhysicalGraphSupported(mode, startLayer string) bool {
	if mode != "custom" && mode != "shadowsocks" && mode != "hysteria2" && mode != "wg" && mode != "awg2-fast" && mode != "awg2-strong" && mode != "ss-v2ray" && mode != "naive-h2" && mode != "reality-vision" && mode != "reality-pq-vision" && mode != "reality-xhttp" {
		return false
	}
	return startLayer == "" || startLayer == "off" || startLayer == "aes-256-gcm" || startLayer == "aes-256-gcm+xor-whitening"
}

// Every already-supported protected native graph uses the installed Linux
// controller's retained owner. SMART can then move from PQ, H3 or composite
// winners to their simpler successors under the same journal and guardian.
// The graph compiler still validates every layer and physical destination.
func DesktopLinuxRetainedNodeGraphSupported(mode, layer, protection string) bool {
	if DesktopLinuxNodePhysicalGraphSupported(mode, layer) {
		return true
	}
	return (protection == "on-connect" || protection == "always") &&
		DesktopNodePhysicalGraphSupported(mode, layer)
}

// DesktopNodePhysicalGraphSupported identifies the graph families admitted by
// the native owned-socket composition. It is a capability gate, not a profile
// constructor: callers still validate the sealed policy and complete Box.
// Broader raw modes remain in the product catalog while their native lower
// composition is proved; they must never be relabeled as one of these graphs.
func DesktopNodePhysicalGraphSupported(mode, startLayer string) bool {
	if startLayer != "" && startLayer != "off" && startLayer != "aes-256-gcm" && startLayer != "aes-256-gcm+xor-whitening" {
		return false
	}
	switch mode {
	case "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg":
		return true
	case "wg-pq", "awg2-pq":
		return true
	case "custom", "wg", "awg2-fast", "awg2-strong", "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "split", "max", "ss-v2ray":
		return true
	default:
		return false
	}
}

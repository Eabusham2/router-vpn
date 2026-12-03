package awgpolicy

import (
	"errors"
	"net/netip"

	"router-vpn/internal/nativesip003"
)

// CapturedPacketCapacity walks the original UDP lane. Packet predecessors impose their interface MTU, while a reliable stream carries a framed datagram and HY2 has a protocol message limit.
func CapturedPacketCapacity(packet map[string]any, all map[string]map[string]any, physical, requested int, fixed bool) (int, error) {
	bad := errors.New("packet route has no captured carrier capacity")
	if physical < 1280 || physical > 9000 {
		return 0, bad
	}
	e, err := EndpointEnvelope(packet, nil)
	if err != nil {
		return 0, err
	}
	p := packet["peers"].([]any)[0].(map[string]any)
	host := p["address"].(string)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return 0, bad
	}
	port, _ := packetCarrierPort(p["port"])
	header := func(v6 bool) int {
		if v6 {
			return 48
		}
		return 28
	}
	ipHeader := header(ip.Is6())
	e.DataOverhead -= ipHeader
	e.ControlMax -= ipHeader
	current := packet
	seen := map[string]bool{}
	for {
		next, _ := current["detour"].(string)
		if next == "" {
			break
		}
		v := all[next]
		if v == nil || seen[next] || len(seen) >= 96 {
			return 0, bad
		}
		seen[next] = true
		if v["type"] == "routervpn-composite" {
			tag, _ := v["udp"].(string)
			if all[tag] == nil {
				return 0, bad
			}
			current = map[string]any{"detour": tag}
			continue
		}
		outerTag, _ := v["detour"].(string)
		outer := all[outerTag]
		maxStream := (outer["type"] == "routervpn-xray" || outer["type"] == "hysteria2") &&
			nativesip003.ValidateMAXDatagramStream(v) == nil
		if v["type"] == "routervpn-xray" || maxStream {
			// A framed reliable stream owns segmentation. Its carried
			// datagram still has a finite protocol length.
			if e.ControlMax > 65535 || requested+e.DataOverhead > 65535 {
				return 0, bad
			}
			return requested, nil
		}
		switch v["type"] {
		case "naive":
			// Both native H2 and H3 carry version-2 UDP over reliable
			// streams. Their protocol framing owns segmentation.
			uot, ok := v["udp_over_tcp"].(map[string]any)
			if !ok || len(uot) != 2 || uot["enabled"] != true || uot["version"] != float64(2) || e.ControlMax > 65535 || requested+e.DataOverhead > 65535 {
				return 0, bad
			}
			if _, ok := v["quic"].(bool); !ok {
				return 0, bad
			}
			return requested, nil
		case "hysteria2":
			return (HysteriaPacketEnvelope{dataOverhead: e.DataOverhead, controlMax: e.ControlMax, bound: true}).Capacity(requested, fixed)
		case "wireguard", Type, "routervpn-pq", "openvpn-client":
			cap, ok := v["mtu"].(float64)
			if !ok || cap != float64(int(cap)) {
				return 0, bad
			}
			e.DataOverhead += ipHeader
			e.ControlMax += ipHeader
			return e.Capacity(int(cap), requested, fixed)
		case "socks":
			if v["version"] != "5" || !packetCarrierUOTDisabled(v["udp_over_tcp"]) {
				return 0, bad
			}
			address := 7
			if ipHeader == 48 {
				address = 19
			}
			e.DataOverhead += 3 + address
			e.ControlMax += 3 + address
			// The negotiated SOCKS relay may have a different address family from the TCP control connection.
			ipHeader = 48
		case "shadowsocks", "routervpn-aes-xor":
			overhead, e2 := capturedSSDatagramOverhead(v, ipHeader == 48)
			if e2 != nil {
				return 0, e2
			}
			remote, _ := v["server"].(string)
			addr, e2 := netip.ParseAddr(remote)
			if e2 != nil || addr.Zone() != "" || addr.Is4In6() {
				return 0, bad
			}
			e.DataOverhead += overhead
			if port == 53 {
				e.ControlMax = max(e.ControlMax, 900)
			}
			e.ControlMax += overhead
			ipHeader = header(addr.Is6())
		default:
			return 0, bad
		}
		port, err = packetCarrierPort(v["server_port"])
		if err != nil {
			return 0, err
		}
		current = v
	}
	e.DataOverhead += ipHeader
	e.ControlMax += ipHeader
	return e.Capacity(physical, requested, fixed)
}

package common

import "fmt"

const CustomTransportMaximum = 8

// CustomTransportMode names a complete native protocol unit. Properties such
// as REALITY, TLS, PQ and Salamander keep their protocol-defined positions.
func CustomTransportMode(mode string) bool {
	switch mode {
	case "wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "ss-v2ray", "split", "max", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg":
		return true
	}
	return false
}

// ValidateCustomTransports never sorts or deduplicates. Empty means that the
// ordered compiler is off; callers starting CUSTOM additionally require a unit.
func ValidateCustomTransports(units []string) error {
	if len(units) > CustomTransportMaximum {
		return fmt.Errorf("ordered CUSTOM supports at most %d complete transports", CustomTransportMaximum)
	}
	for position, unit := range units {
		if !CustomTransportMode(unit) {
			return fmt.Errorf("CUSTOM transport %d is not a supported complete native protocol", position+1)
		}
	}
	return nil
}

// RouterStartLayerPort preserves legacy captures without sharing a new enrollment listener.
func RouterStartLayerPort(value int) int {
	if value == 0 {
		return 8389
	}
	return value
}

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"router-vpn/internal/enrollment"
)

type enrollmentUDPActivity struct {
	Protocol       string  `json:"protocol"`
	SourceEndpoint string  `json:"source_endpoint"`
	LocalEndpoint  string  `json:"local_endpoint"`
	TimeoutSeconds uint64  `json:"timeout_seconds"`
	Replied        bool    `json:"replied"`
	UploadBytes    *uint64 `json:"upload_bytes,omitempty"`
	DownloadBytes  *uint64 `json:"download_bytes,omitempty"`
}

// UDP conntrack records are expiring network tuples, never authenticated
// clients. No kernel accounting setting is changed to manufacture counters.
func parseEnrollmentUDP(body string, listeners map[int]proxyTCPListener, local map[string]bool) []enrollmentUDPActivity {
	rows := []enrollmentUDPActivity{}
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		index := -1
		for i, field := range fields {
			if field == "udp" && i+2 < len(fields) && fields[i+1] == "17" {
				index = i
				break
			}
		}
		if index < 0 {
			continue
		}
		timeout, err := strconv.ParseUint(fields[index+2], 10, 64)
		if err != nil {
			continue
		}
		tuples := [2]map[string]string{{}, {}}
		direction := 0
		for _, field := range fields[index+3:] {
			name, value, ok := strings.Cut(field, "=")
			if !ok {
				continue
			}
			if name == "src" && tuples[0]["src"] != "" {
				direction = 1
			}
			if name == "src" || name == "dst" || name == "sport" || name == "dport" || name == "bytes" {
				tuples[direction][name] = value
			}
		}
		a, b := tuples[0], tuples[1]
		port, err := strconv.Atoi(a["dport"])
		listener := listeners[port]
		source, destination := net.ParseIP(a["src"]), net.ParseIP(a["dst"])
		if err != nil || listener.Protocol == "" || source == nil || destination == nil || source.IsUnspecified() || destination.IsUnspecified() || !local[destination.String()] || a["src"] != b["dst"] || a["dst"] != b["src"] || a["sport"] != b["dport"] || a["dport"] != b["sport"] {
			continue
		}
		sp, err := strconv.Atoi(a["sport"])
		if err != nil || sp < 1 || sp > 65535 {
			continue
		}
		bound := false
		for _, ip := range listener.Addresses {
			if ip != nil && (ip.IsUnspecified() || ip.Equal(destination)) {
				bound = true
			}
		}
		if !bound {
			continue
		}
		row := enrollmentUDPActivity{Protocol: listener.Protocol, SourceEndpoint: net.JoinHostPort(source.String(), a["sport"]), LocalEndpoint: net.JoinHostPort(destination.String(), a["dport"]), TimeoutSeconds: timeout, Replied: !strings.Contains(line, "[UNREPLIED]")}
		key := row.SourceEndpoint + "/" + row.LocalEndpoint
		if seen[key] {
			continue
		}
		seen[key] = true
		if value, err := strconv.ParseUint(a["bytes"], 10, 64); err == nil {
			row.UploadBytes = &value
		}
		if value, err := strconv.ParseUint(b["bytes"], 10, 64); err == nil {
			row.DownloadBytes = &value
		}
		rows = append(rows, row)
		if len(rows) > 2048 {
			return rows
		}
	}
	return rows
}

func readEnrollmentUDP() (string, string) {
	for _, path := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(file, (4<<20)+1))
		_ = file.Close()
		if err == nil && len(body) <= 4<<20 {
			return string(body), "Recent tracked UDP tuples; authentication is unknown. Entries may remain until their kernel timeout. Byte counters, when present, include network framing."
		}
	}
	return "", "UDP tuple observation unavailable: this kernel does not expose a bounded readable conntrack table. Device policy controls remain independent of observation."
}

func (m *enrollmentManager) observations(ctx context.Context) map[string]map[string]any {
	result := map[string]map[string]any{}
	status := map[string]enrollment.Status{}
	statusErrors := map[string]error{}
	var mutex sync.Mutex
	var pending sync.WaitGroup
	for _, family := range enrollmentFamilies {
		pending.Add(1)
		go func(family string) {
			defer pending.Done()
			value, err := m.nativeStatus(ctx, family)
			mutex.Lock()
			status[family], statusErrors[family] = value, err
			mutex.Unlock()
		}(family)
	}
	pending.Wait()
	tcpBody := ""
	tcpAvailable := false
	command := exec.CommandContext(ctx, "ss", "-H", "-t", "-n", "-i", "-p", "-a")
	if stdout, err := command.StdoutPipe(); err == nil && command.Start() == nil {
		body, readErr := io.ReadAll(io.LimitReader(stdout, (2<<20)+1))
		if readErr != nil || len(body) > 2<<20 {
			_ = command.Process.Kill()
		}
		waitErr := command.Wait()
		if readErr == nil && waitErr == nil && len(body) <= 2<<20 {
			tcpBody = string(body)
			tcpAvailable = true
		}
	}
	udpBody, udpDetail := readEnrollmentUDP()
	local := map[string]bool{}
	if addresses, err := net.InterfaceAddrs(); err == nil {
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil {
				local[ip.String()] = true
			}
		}
	}
	workers := make(chan struct{}, 4)
	for _, record := range m.registry.Devices {
		pending.Add(1)
		go func(record enrollmentRecord) {
			defer pending.Done()
			select {
			case workers <- struct{}{}:
				defer func() { <-workers }()
			case <-ctx.Done():
				return
			}
			row := map[string]any{"native_flows": []proxyFlow{}, "tcp_activity": []proxyTransport{}, "udp_activity": []enrollmentUDPActivity{}, "activity_detail": udpDetail, "native_sources_available": 0, "native_sources_total": 2, "tcp_observation_available": tcpAvailable, "udp_observation_available": !strings.HasPrefix(udpDetail, "UDP tuple observation unavailable"), "activity_truncated": false}
			owners := []map[string]string{}
			for _, family := range enrollmentFamilies {
				state := "unavailable"
				if statusErrors[family] == nil {
					for _, device := range status[family].Devices {
						if device.ID == record.Access.ID && device.Revision == enrollmentNativeRevision(record, family) {
							state = device.State
						}
					}
				}
				owners = append(owners, map[string]string{"family": family, "state": state})
			}
			row["runtime"] = owners
			compiled, err := m.compiled(record.Access.ID)
			if err == nil && record.Access.Enabled {
				flows := []proxyFlow{}
				nativeAvailable := 0
				tcpListeners, udpListeners := map[int]proxyTCPListener{}, map[int]proxyTCPListener{}
				for family, jobs := range compiled.Families {
					for _, job := range jobs {
						protocol := map[string]string{"sing-box": "Native proxy", "xray": "Xray REALITY/XHTTP", "naive": "Naive / OverTLS HTTPS", "ss-v2ray": "SS + V2Ray TLS", "aux": "OverTLS / SSR / Start Layer", "rosenpass": "Rosenpass key exchange"}[family]
						for _, port := range job.Ports {
							if strings.HasPrefix(job.ID, "private") || strings.HasPrefix(port.Bind, "127.") {
								continue
							}
							listener := proxyTCPListener{Protocol: protocol, Addresses: []net.IP{net.ParseIP(port.Bind)}}
							if port.Network == "tcp" {
								tcpListeners[port.Port] = listener
							} else {
								udpListeners[port.Port] = listener
							}
						}
						if family != "sing-box" {
							continue
						}
						body, decodeErr := base64.StdEncoding.Strict().DecodeString(job.Files[job.Config])
						if decodeErr != nil {
							continue
						}
						var config struct {
							Experimental struct {
								Clash struct {
									Address string `json:"external_controller"`
									Secret  string `json:"secret"`
								} `json:"clash_api"`
							} `json:"experimental"`
							Inbounds []struct{ Type, Tag string } `json:"inbounds"`
						}
						if json.Unmarshal(body, &config) != nil {
							continue
						}
						var snapshot json.RawMessage
						if enrollmentHTTP(ctx, config.Experimental.Clash.Address, config.Experimental.Clash.Secret, "/connections", http.MethodGet, nil, &snapshot) != nil {
							continue
						}
						controller := proxyController{backend: "enrolled-" + record.Access.ID, inbounds: map[string]string{}}
						for _, inbound := range config.Inbounds {
							if name := map[string]string{"shadowsocks": "Shadowsocks 2022", "hysteria2": "Hysteria2", "socks": "Private SOCKS5"}[inbound.Type]; name != "" {
								key := inbound.Type
								if inbound.Tag != "" {
									key += "/" + inbound.Tag
								}
								controller.inbounds[key] = name
							}
						}
						if native, err := parseProxyFlows(controller, snapshot); err == nil {
							nativeAvailable++
							for index := range native {
								native[index].Identity = "Accepted by this enrollment's independently credentialed native listener"
							}
							flows = append(flows, native...)
						}
					}
				}
				tcp, udp := parseProxyTCP(tcpBody, tcpListeners), parseEnrollmentUDP(udpBody, udpListeners, local)
				row["native_sources_available"] = nativeAvailable
				row["native_flow_count"], row["tcp_activity_count"], row["udp_activity_count"] = len(flows), len(tcp), len(udp)
				if len(tcp) > 2048 {
					row["tcp_observation_available"] = false
					tcp = nil
				}
				if len(udp) > 2048 {
					row["udp_observation_available"] = false
					udp = nil
				}
				if len(flows) > 16 {
					flows = flows[:16]
					row["activity_truncated"] = true
				}
				if len(tcp) > 16 {
					tcp = tcp[:16]
					row["activity_truncated"] = true
				}
				if len(udp) > 16 {
					udp = udp[:16]
					row["activity_truncated"] = true
				}
				row["native_flows"], row["tcp_activity"], row["udp_activity"] = flows, tcp, udp
			}
			mutex.Lock()
			result[record.Access.ID] = row
			mutex.Unlock()
		}(record)
	}
	pending.Wait()
	return result
}

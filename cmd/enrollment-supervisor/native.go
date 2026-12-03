package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"router-vpn/internal/enrollment"
)

func (s *supervisor) prepare(deviceID string, job enrollment.Job) (*jobRuntime, error) {
	root := filepath.Join(s.state, "devices", deviceID)
	if err := privateDir(root); err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp(root, job.ID+"-")
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(directory)
		}
	}()
	if err := materialize(directory, job); err != nil {
		return nil, err
	}
	if err := validateNativeFiles(job, directory); err != nil {
		return nil, err
	}
	if err := s.validateNative(deviceID, job, directory); err != nil {
		return nil, err
	}
	success = true
	return &jobRuntime{job: job, directory: directory, lastKeys: make(map[string]string)}, nil
}

func validateNativeFiles(job enrollment.Job, directory string) error {
	body, err := os.ReadFile(filepath.Join(directory, job.Config))
	if err != nil {
		return err
	}
	switch job.Engine {
	case "caddy":
		if !regexp.MustCompile(`(?m)^\s*admin\s+off\s*$`).Match(body) || regexp.MustCompile(`(?m)^\s*import\s`).Match(body) {
			return errors.New("enrolled Caddy requires admin off and a self-contained config")
		}
	case "ssserver":
		var config map[string]any
		if json.Unmarshal(body, &config) != nil {
			return errors.New("invalid native Shadowsocks config")
		}
		var pinPlugin func(map[string]any) error
		pinPlugin = func(value map[string]any) error {
			for key, field := range value {
				if key == "plugin" {
					if field != "v2ray-plugin" && field != "/usr/bin/v2ray-plugin" {
						return errors.New("enrolled Shadowsocks only permits the pinned V2Ray plugin")
					}
					value[key] = "/usr/bin/v2ray-plugin"
				}
				if key == "plugin_args" || key == "daemonize" {
					return errors.New("enrolled Shadowsocks cannot override process arguments")
				}
				if nested, ok := field.(map[string]any); ok {
					if err := pinPlugin(nested); err != nil {
						return err
					}
				}
				if list, ok := field.([]any); ok {
					for _, item := range list {
						if nested, ok := item.(map[string]any); ok {
							if err := pinPlugin(nested); err != nil {
								return err
							}
						}
					}
				}
			}
			return nil
		}
		if err := pinPlugin(config); err != nil {
			return err
		}
		body, err = json.Marshal(config)
		if err == nil {
			err = os.WriteFile(filepath.Join(directory, job.Config), body, 0600)
		}
		return err
	case "rosenpass":
		allowed := regexp.MustCompile(`^(?:public_key|secret_key)\s*=\s*"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"\s*$|^key_out\s*=\s*"(?:wg|awg)\.psk"\s*$|^listen\s*=\s*\[[0-9a-fA-F:.\[\]", ]*\]\s*$|^verbosity\s*=\s*"Quiet"\s*$|^\[\[peers\]\]$`)
		peers, wg, awg := 0, 0, 0
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !allowed.MatchString(line) {
				return errors.New("enrolled Rosenpass config contains unsupported paths or actions")
			}
			if line == "[[peers]]" {
				peers++
			}
			if regexp.MustCompile(`^key_out\s*=\s*"wg\.psk"`).MatchString(line) {
				wg++
			}
			if regexp.MustCompile(`^key_out\s*=\s*"awg\.psk"`).MatchString(line) {
				awg++
			}
		}
		if peers != 2 || wg != 1 || awg != 1 {
			return errors.New("enrolled Rosenpass requires its two separate PQ peer outputs")
		}
	}
	return nil
}

func (s *supervisor) nativeSpec(deviceID string, job enrollment.Job, directory string, check bool) (commandSpec, error) {
	config := job.Config
	spec := commandSpec{}
	switch job.Engine {
	case "sing-box":
		spec.executable = "/usr/local/bin/sing-box"
		operation := "run"
		if check {
			operation = "check"
		}
		spec.args = []string{operation, "-c", config}
	case "xray":
		spec.executable = "/usr/local/bin/xray"
		spec.args = []string{"run"}
		if check {
			spec.args = append(spec.args, "-test")
		}
		spec.args = append(spec.args, "-c", config)
	case "caddy":
		spec.executable = "/usr/bin/caddy"
		operation := "run"
		if check {
			operation = "validate"
		}
		spec.args = []string{operation, "--config", config, "--adapter", "caddyfile"}
		data := filepath.Join(s.state, "caddy", deviceID, job.ID)
		if err := privateDir(data); err != nil {
			return spec, err
		}
		spec.env = []string{"XDG_DATA_HOME=" + data, "XDG_CONFIG_HOME=" + data}
	case "ssserver":
		spec.executable, spec.args = "/usr/bin/ssserver", []string{"--log-without-time", "-c", config}
	case "v2ray-plugin":
		spec.executable = "/usr/bin/v2ray-plugin"
		spec.args = []string{"-server", "-localAddr", "127.0.0.1", "-localPort", strconv.Itoa(job.Options.ListenPort), "-remoteAddr", "127.0.0.1", "-remotePort", strconv.Itoa(job.Options.TargetPort), "-tls", "-mux=0", "-host", job.Options.TLSName, "-path", job.Options.Path, "-cert", "cert.pem", "-key", "key.pem"}
	case "overtls":
		spec.executable, spec.args = "/usr/local/bin/overtls-bin", []string{"-r", "server", "-c", config}
	case "ssr":
		spec.executable, spec.args = "/usr/local/bin/ssr-server", []string{"-c", config}
	case "start-layer":
		spec.executable = "/usr/local/bin/router-vpn-start-layer-relay"
		bind := "0.0.0.0"
		for _, port := range job.Ports {
			if port.Port == job.Options.ListenPort {
				bind = port.Bind
				break
			}
		}
		spec.args = []string{"--mode", "server", "--listen", net.JoinHostPort(bind, strconv.Itoa(job.Options.ListenPort)), "--target", "127.0.0.1:" + strconv.Itoa(job.Options.TargetPort), "--key-config", config}
	case "rosenpass":
		spec.executable, spec.args = "/usr/local/bin/rosenpass", []string{"exchange-config", config}
	default:
		return spec, errors.New("unsupported pinned native engine")
	}
	return spec, nil
}

func (s *supervisor) validateNative(deviceID string, job enrollment.Job, directory string) error {
	if job.Engine == "sing-box" || job.Engine == "xray" || job.Engine == "caddy" {
		spec, err := s.nativeSpec(deviceID, job, directory, true)
		if err != nil {
			return err
		}
		if err := s.runCheck(spec, directory, 15*time.Second); err != nil {
			return fmt.Errorf("pinned %s configuration validation failed", job.Engine)
		}
		return nil
	}
	// These pinned upstream CLIs have no check-only config command. Exercise
	// their real parser, crypto/plugin initialization and listeners on an
	// isolated temporary loopback configuration, then prove process absence.
	probeDir, err := os.MkdirTemp(filepath.Dir(directory), "native-validation-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(probeDir)
	if err := materialize(probeDir, job); err != nil {
		return err
	}
	if err := validateNativeFiles(job, probeDir); err != nil {
		return err
	}
	probe, err := isolatedProbe(job, probeDir)
	if err != nil {
		return err
	}
	spec, err := s.nativeSpec(deviceID, probe, probeDir, false)
	if err != nil {
		return err
	}
	p, err := startOwned(spec, probeDir, filepath.Join(s.state, "processes"))
	if err != nil {
		return fmt.Errorf("pinned %s native validation could not start", job.Engine)
	}
	ready := waitReady(p, probe.Ports, 8*time.Second)
	stopErr := p.stop()
	if stopErr != nil {
		return stopErr
	}
	if !ready {
		return fmt.Errorf("pinned %s native loopback validation failed", job.Engine)
	}
	return nil
}

func (s *supervisor) runCheck(spec commandSpec, directory string, timeout time.Duration) error {
	p, err := startOwned(spec, directory, filepath.Join(s.state, "processes"))
	if err != nil {
		return err
	}
	select {
	case <-p.done:
		if err := p.stop(); err != nil {
			return err
		}
		return p.err
	case <-time.After(timeout):
		if err := p.stop(); err != nil {
			return err
		}
		return errors.New("native validation timed out")
	}
}

func freeProbePort() (int, error) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer tcp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, err
	}
	_ = udp.Close()
	return port, nil
}

func isolatedProbe(job enrollment.Job, directory string) (enrollment.Job, error) {
	port, err := freeProbePort()
	if err != nil {
		return job, err
	}
	probe := job
	probe.Ports = []enrollment.Port{{Network: "tcp", Bind: "127.0.0.1", Port: port}}
	path := filepath.Join(directory, job.Config)
	body, err := os.ReadFile(path)
	if err != nil {
		return probe, err
	}
	switch job.Engine {
	case "v2ray-plugin":
		probe.Options.ListenPort = port
	case "start-layer":
		probe.Options.ListenPort = port
		probe.Ports = append(probe.Ports, enrollment.Port{Network: "udp", Bind: "127.0.0.1", Port: port})
	case "rosenpass":
		listen := regexp.MustCompile(`(?m)^\s*listen\s*=\s*\[[^\n]*\]`)
		if !listen.Match(body) {
			return probe, errors.New("native Rosenpass config has no owned listener")
		}
		body = listen.ReplaceAll(body, []byte(fmt.Sprintf("listen = [\"127.0.0.1:%d\"]", port)))
		probe.Ports = []enrollment.Port{{Network: "udp", Bind: "127.0.0.1", Port: port}}
	default:
		var config map[string]any
		if json.Unmarshal(body, &config) != nil {
			return probe, errors.New("invalid native JSON for loopback validation")
		}
		if job.Engine == "ssserver" {
			if _, multi := config["servers"]; multi {
				return probe, errors.New("enrolled Shadowsocks config must contain a single owned server")
			}
			config["server"], config["server_port"] = "127.0.0.1", port
		} else {
			settings, ok := config["server_settings"].(map[string]any)
			if !ok {
				return probe, errors.New("native proxy config has no owned server_settings")
			}
			settings["listen_port"] = port
			if job.Engine == "overtls" {
				settings["listen_host"] = "127.0.0.1"
			} else {
				settings["listen_address"] = "127.0.0.1"
			}
		}
		body, err = json.Marshal(config)
		if err != nil {
			return probe, err
		}
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		return probe, err
	}
	return probe, nil
}

func waitReady(p *ownedProcess, ports []enrollment.Port, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	var readySince time.Time
	for time.Now().Before(deadline) {
		if p.ownsPorts(ports) {
			if readySince.IsZero() {
				readySince = time.Now()
			}
			if time.Since(readySince) >= 300*time.Millisecond {
				return true
			}
		} else {
			readySince = time.Time{}
		}
		if !p.running() {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

func (s *supervisor) start(deviceID string, job *jobRuntime) error {
	spec, err := s.nativeSpec(deviceID, job.job, job.directory, false)
	if err != nil {
		return err
	}
	p, err := startOwned(spec, job.directory, filepath.Join(s.state, "processes"))
	if err != nil {
		return err
	}
	job.process = p
	if !waitReady(p, job.job.Ports, 30*time.Second) {
		if err := stopJob(job); err != nil {
			return err
		}
		return errors.New("native engine did not own every reserved listener")
	}
	if job.job.Engine == "rosenpass" {
		job.keyState = "waiting-for-exchange"
	}
	return nil
}

func (s *supervisor) refreshKeys(deviceID string, job *jobRuntime) error {
	applied := 0
	for _, peer := range []struct{ file, tool, iface, key string }{
		{"wg.psk", "/usr/bin/wg", "wg0", job.job.Options.WGPeer},
		{"awg.psk", "/usr/local/bin/awg", "awg0", job.job.Options.AWGPeer},
	} {
		path := filepath.Join(job.directory, peer.file)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() < 32 || info.Size() > 128 {
			return errors.New("invalid native PQ output")
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(body)))
		if err != nil || len(decoded) != 32 {
			return errors.New("native PQ output is not a WireGuard preshared key")
		}
		sum := sha256.Sum256(body)
		digest := hex.EncodeToString(sum[:])
		if job.lastKeys[peer.file] != digest {
			// A native output is never interpreted as argv or a command. Only
			// the predeclared enrolled peer on its fixed interface is touched.
			spec := commandSpec{executable: peer.tool, args: []string{"set", peer.iface, "peer", peer.key, "preshared-key", path}}
			if err := s.runCheck(spec, job.directory, 5*time.Second); err != nil {
				return err
			}
			job.lastKeys[peer.file] = digest
		}
		applied++
	}
	job.keyState = "waiting-for-exchange"
	if applied == 2 {
		job.keyState = "applied"
	} else if applied == 1 {
		job.keyState = "partially-applied"
	}
	return nil
}

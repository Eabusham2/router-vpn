// Package enrollment contains the private, versioned contract between the
// enrollment manager and the narrowly scoped native engine supervisors.
package enrollment

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const Version = 1

type Desired struct {
	Version int      `json:"version"`
	Family  string   `json:"family"`
	Devices []Device `json:"devices"`
}

type Device struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Revision uint64 `json:"revision"`
	Enabled  bool   `json:"enabled"`
	Jobs     []Job  `json:"jobs"`
}

type Job struct {
	ID           string            `json:"id"`
	Engine       string            `json:"engine"`
	SourceSHA256 string            `json:"source_sha256"`
	Config       string            `json:"config"`
	Files        map[string]string `json:"files"`
	Options      Options           `json:"options"`
	Ports        []Port            `json:"ports"`
}

type Options struct {
	ListenPort int    `json:"listen_port,omitempty"`
	TargetPort int    `json:"target_port,omitempty"`
	TLSName    string `json:"tls_name,omitempty"`
	Path       string `json:"path,omitempty"`
	WGPeer     string `json:"wg_peer,omitempty"`
	AWGPeer    string `json:"awg_peer,omitempty"`
}

type Port struct {
	Network string `json:"network"`
	Bind    string `json:"bind"`
	Port    int    `json:"port"`
}

type Descriptor struct {
	Version int    `json:"version"`
	Family  string `json:"family"`
	Address string `json:"address"`
	Token   string `json:"token"`
}

type Request struct {
	DeviceID string `json:"device_id"`
	Revision uint64 `json:"revision"`
}

type Status struct {
	Version int            `json:"version"`
	Family  string         `json:"family"`
	Devices []DeviceStatus `json:"devices"`
}

type DeviceStatus struct {
	ID       string      `json:"id"`
	Revision uint64      `json:"revision"`
	State    string      `json:"state"`
	Error    string      `json:"error,omitempty"`
	Jobs     []JobStatus `json:"jobs"`
}

type JobStatus struct {
	ID           string `json:"id"`
	Engine       string `json:"engine"`
	SourceSHA256 string `json:"source_sha256"`
	State        string `json:"state"`
	Error        string `json:"error,omitempty"`
	PID          int    `json:"pid,omitempty"`
	StartID      string `json:"start_id,omitempty"`
	KeyState     string `json:"key_state,omitempty"`
}

var (
	deviceID = regexp.MustCompile(`^[a-f0-9]{32}$`)
	jobID    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	filename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	families = map[string]map[string]bool{
		"sing-box": {"sing-box": true}, "xray": {"xray": true},
		"naive": {"caddy": true}, "ss-v2ray": {"ssserver": true, "v2ray-plugin": true},
		"aux":       {"overtls": true, "ssr": true, "start-layer": true},
		"rosenpass": {"rosenpass": true},
	}
)

func ValidDeviceID(id string) bool { return deviceID.MatchString(id) }

func ValidFamily(family string) bool { _, ok := families[family]; return ok }

// DigestJob includes every server file and option. The hash is unaffected by
// JSON object ordering or by the field carrying the digest itself.
func DigestJob(job Job) string {
	job.SourceSHA256 = ""
	body, _ := json.Marshal(job)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func ValidateDescriptor(d Descriptor, family string) error {
	if d.Version != Version || !ValidFamily(d.Family) || d.Family != family {
		return errors.New("unsupported enrollment control descriptor")
	}
	host, port, err := net.SplitHostPort(d.Address)
	ip := net.ParseIP(host)
	p, pErr := strconv.Atoi(port)
	if err != nil || ip == nil || !ip.IsLoopback() || pErr != nil || p < 1024 || p > 65535 {
		return errors.New("enrollment control address must be a literal loopback IP and unprivileged port")
	}
	if len(d.Token) < 32 || len(d.Token) > 256 || strings.IndexFunc(d.Token, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 {
		return errors.New("enrollment control credential is missing or invalid")
	}
	return nil
}

func Validate(d Desired) error {
	if d.Version != Version || !ValidFamily(d.Family) || len(d.Devices) > 256 {
		return errors.New("unsupported enrollment desired envelope")
	}
	seen := make(map[string]bool)
	ports := make(map[string]string)
	total := 0
	for _, device := range d.Devices {
		if !ValidDeviceID(device.ID) || seen[device.ID] || device.Revision == 0 || len(device.Name) > 256 || len(device.Jobs) > 32 {
			return errors.New("invalid or duplicate enrollment device")
		}
		seen[device.ID] = true
		jobs := make(map[string]bool)
		for _, job := range device.Jobs {
			if !jobID.MatchString(job.ID) || jobs[job.ID] || !families[d.Family][job.Engine] {
				return fmt.Errorf("invalid job or engine for family %s", d.Family)
			}
			jobs[job.ID] = true
			// A disabled family needs only the original source identity and
			// reservations. Removing its bulky keys/configs also removes those
			// server secrets from the engine's read-only projection. No disabled
			// tombstone can pass through the native start/validation path.
			metadataOnly := !device.Enabled && job.Config == "" && len(job.Files) == 0 && job.Options == (Options{})
			if metadataOnly {
				decoded, err := hex.DecodeString(job.SourceSHA256)
				if err != nil || len(decoded) != 32 || job.SourceSHA256 != strings.ToLower(job.SourceSHA256) {
					return errors.New("disabled native source digest is invalid")
				}
			} else {
				if !filename.MatchString(job.Config) || filepath.Base(job.Config) != job.Config || len(job.Files) == 0 || len(job.Files) > 32 {
					return errors.New("native job config must be a private basename file")
				}
				if _, ok := job.Files[job.Config]; !ok {
					return errors.New("native job config file is missing")
				}
				for name, content := range job.Files {
					if !filename.MatchString(name) || name == "." || name == ".." || strings.Contains(name, "..") || filepath.Base(name) != name {
						return errors.New("native job files must be basenames")
					}
					if len(content) > 6<<20 {
						return errors.New("native job file is oversized")
					}
					decoded, err := base64.StdEncoding.Strict().DecodeString(content)
					if err != nil || len(decoded) == 0 || len(decoded) > 4<<20 {
						return errors.New("native job file must be nonempty bounded base64")
					}
					total += len(decoded)
					if total > 128<<20 {
						return errors.New("native desired files are oversized")
					}
				}
				if len(job.SourceSHA256) != 64 || job.SourceSHA256 != DigestJob(job) {
					return errors.New("native job source digest does not match its files and options")
				}
				if err := validateOptions(job); err != nil {
					return err
				}
			}
			if len(job.Ports) == 0 || len(job.Ports) > 32 {
				return errors.New("native job needs bounded declared listener ports")
			}
			for _, port := range job.Ports {
				if (port.Network != "tcp" && port.Network != "udp") || net.ParseIP(port.Bind) == nil || port.Port < 1024 || port.Port > 65535 {
					return errors.New("invalid native job listener reservation")
				}
				key := fmt.Sprintf("%s:%d", port.Network, port.Port)
				owner := device.ID + "/" + job.ID
				if previous, ok := ports[key]; device.Enabled && ok && previous != owner {
					return fmt.Errorf("listener reservation collides between %s and %s", previous, device.ID)
				}
				if device.Enabled {
					ports[key] = owner
				}
			}
		}
	}
	return nil
}

func validateOptions(job Job) error {
	o := job.Options
	if o.ListenPort != 0 && (o.ListenPort < 1024 || o.ListenPort > 65535) || o.TargetPort != 0 && (o.TargetPort < 1024 || o.TargetPort > 65535) {
		return errors.New("invalid native job option port")
	}
	switch job.Engine {
	case "v2ray-plugin":
		if o.ListenPort == 0 || o.TargetPort == 0 || o.TLSName == "" || len(o.TLSName) > 253 || strings.ContainsAny(o.TLSName, "\x00\r\n ;/\\") || !strings.HasPrefix(o.Path, "/") || len(o.Path) > 256 || strings.ContainsAny(o.Path, "\x00\r\n ;") || o.WGPeer != "" || o.AWGPeer != "" {
			return errors.New("invalid typed V2Ray plugin options")
		}
	case "start-layer":
		if o.ListenPort == 0 || o.TargetPort == 0 || o.TLSName != "" || o.Path != "" || o.WGPeer != "" || o.AWGPeer != "" {
			return errors.New("invalid typed start-layer options")
		}
	case "rosenpass":
		wg, errWG := base64.StdEncoding.Strict().DecodeString(o.WGPeer)
		awg, errAWG := base64.StdEncoding.Strict().DecodeString(o.AWGPeer)
		if errWG != nil || errAWG != nil || len(wg) != 32 || len(awg) != 32 || o.ListenPort != 0 || o.TargetPort != 0 || o.TLSName != "" || o.Path != "" {
			return errors.New("invalid typed Rosenpass peer options")
		}
	default:
		if o != (Options{}) {
			return errors.New("unexpected native job options")
		}
	}
	return nil
}

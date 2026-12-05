package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"router-vpn/internal/enrollment"
)

var enrollmentFamilies = []string{"sing-box", "xray", "naive", "ss-v2ray", "aux", "rosenpass"}

type enrollmentCompiled struct {
	Version              int                          `json:"version"`
	ID                   string                       `json:"id"`
	Token                string                       `json:"token"`
	Peers                []enrollment.Peer            `json:"peers"`
	ServerPSKs           map[string]string            `json:"server_psks"`
	Ports                []enrollment.Port            `json:"ports"`
	Families             map[string][]enrollment.Job  `json:"families"`
	BundleSHA256         string                       `json:"bundle_sha256"`
	ProfileID            string                       `json:"profile_id"`
	NodeID               string                       `json:"node_id"`
	Endpoint             string                       `json:"endpoint"`
	RouterAPI            string                       `json:"router_api"`
	RawSources           map[string]map[string]string `json:"raw_sources"`
	TLSName              string                       `json:"tls_name,omitempty"`
	TLSCertificateSource string                       `json:"tls_certificate_source,omitempty"`
}

type enrollmentRecord struct {
	Access              enrollment.AccessDevice `json:"access"`
	Name                string                  `json:"name"`
	State               string                  `json:"state"`
	CreatedAt           string                  `json:"created_at"`
	BundleSHA256        string                  `json:"bundle_sha256"`
	CompiledSHA256      string                  `json:"compiled_sha256"`
	Retired             bool                    `json:"retired,omitempty"`
	RetirementSHA256    string                  `json:"retirement_sha256,omitempty"`
	NativeRevisions     map[string]uint64       `json:"native_revisions,omitempty"`
	TLSRefreshSHA256    string                  `json:"tls_refresh_sha256,omitempty"`
	TLSRefreshRevisions map[string]uint64       `json:"tls_refresh_revisions,omitempty"`
	NativeRefreshKind   string                  `json:"native_refresh_kind,omitempty"`
	NaiveWrappedPort    int                     `json:"naive_wrapped_port,omitempty"`
	WrappedQUICApplied  bool                    `json:"wrapped_quic_applied,omitempty"`
	TLSError            string                  `json:"tls_error,omitempty"`
	Error               string                  `json:"error,omitempty"`
}

type enrollmentRegistry struct {
	Version int                `json:"version"`
	Devices []enrollmentRecord `json:"devices"`
}

type enrollmentManager struct {
	mu                       sync.Mutex
	base, state              string
	token                    string
	registry                 enrollmentRegistry
	controls                 map[string]enrollment.Descriptor
	address                  string
	gated                    sync.Map // enrollment ID -> exact access source acknowledged by network owner
	projectedSHA256          string
	agentRead, agentMutation string
	reuseBlocked             map[int]bool
	lastTLSCheck             time.Time
	loopbackUDPReservations  bool
}

func (m *enrollmentManager) agentAddress(mutation bool) string {
	if mutation {
		if m.agentMutation != "" {
			return m.agentMutation
		}
		return "127.0.0.1:8790"
	}
	if m.agentRead != "" {
		return m.agentRead
	}
	return "127.0.0.1:8789"
}

func enrollmentRead(path string, limit int64) ([]byte, error) {
	if limit < 1 || limit > 128<<20 {
		return nil, errors.New("invalid enrollment private read bound")
	}
	if err := validateEnrollmentParents(path); err != nil {
		return nil, err
	}
	if err := validatePrivilegedStateParent(path); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != 0o600 || before.Size() > limit {
		return nil, errors.New("enrollment state is not a bounded private regular file")
	}
	uid, links, valid := enrollmentFileOwner(before)
	if !valid || uid != uint64(os.Geteuid()) || links != 1 {
		return nil, errors.New("enrollment private file ownership is unsafe")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("enrollment state changed during open")
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	after, statErr := os.Lstat(path)
	if err != nil || statErr != nil || !os.SameFile(opened, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || int64(len(body)) > limit {
		return nil, errors.New("enrollment state changed or exceeded its private bound")
	}
	uid, links, valid = enrollmentFileOwner(after)
	if !valid || uid != uint64(os.Geteuid()) || links != 1 {
		return nil, errors.New("enrollment private file ownership changed")
	}
	if err := validateEnrollmentParents(path); err != nil {
		return nil, err
	}
	return body, nil
}

func enrollmentWrite(path string, value any) error {
	if err := validateEnrollmentParents(path); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		uid, links, valid := enrollmentFileOwner(info)
		if !valid || uid != uint64(os.Geteuid()) || links != 1 {
			return errors.New("enrollment private output ownership is unsafe")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if len(body) > 128<<20 {
		return errors.New("enrollment projection exceeds its private bound")
	}
	if err := validatePrivilegedStateParent(path); err != nil {
		return err
	}
	var before os.FileInfo
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return errors.New("unsafe enrollment projection target")
		}
		before = info
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".enrollment-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(0o600); err == nil {
		_, err = file.Write(body)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = atomicWritePrivilegedStateTargetUnchanged(path, before); err != nil {
		return err
	}
	if err = validatePrivilegedStateParent(path); err != nil {
		return err
	}
	if err = validateEnrollmentParents(path); err != nil {
		return err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func enrollmentRandom() string {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(value[:])
}

// The manager runs in the existing init image, where pinned native keygen tools
// already exist. Only this loopback, authenticated process can write enrollment
// state. Engines receive a separate server-only read-only projection per family.
func (m *enrollmentManager) configureControls(occupied map[int]bool) error {
	var body []byte
	var err error
	for _, family := range enrollmentFamilies {
		path := filepath.Join(m.state, "runtime", family, "control.json")
		var descriptor enrollment.Descriptor
		if body, err = enrollmentRead(path, 8192); err == nil {
			if json.Unmarshal(body, &descriptor) != nil || enrollment.ValidateDescriptor(descriptor, family) != nil {
				return errors.New("invalid persisted enrollment controller; refusing credential rotation")
			}
		} else if os.IsNotExist(err) {
			if len(m.registry.Devices) != 0 {
				return errors.New("existing enrollment controller descriptor is missing; refusing credential rotation")
			}
			port, allocErr := enrollmentFreePort(34000, 39999, occupied)
			if allocErr != nil {
				return allocErr
			}
			descriptor = enrollment.Descriptor{Version: 1, Family: family, Address: fmt.Sprintf("127.0.0.1:%d", port), Token: enrollmentRandom()}
			if err = enrollmentWrite(path, descriptor); err != nil {
				return err
			}
		} else {
			return err
		}
		if descriptor.Token == m.token {
			return errors.New("enrollment engine cannot use the Setup Center credential")
		}
		_, rawPort, _ := net.SplitHostPort(descriptor.Address)
		var selected int
		_, _ = fmt.Sscan(rawPort, &selected)
		for _, previous := range m.controls {
			_, oldRaw, _ := net.SplitHostPort(previous.Address)
			var oldPort int
			_, _ = fmt.Sscan(oldRaw, &oldPort)
			if descriptor.Token == previous.Token || selected == oldPort {
				return errors.New("enrollment controllers require distinct persisted credentials and listener addresses")
			}
		}
		occupied[selected] = true
		m.controls[family] = descriptor
	}
	return nil
}

func runEnrollmentManager() error {
	m := &enrollmentManager{base: getenv("ROUTER_VPN_ENROLLMENT_BASE", "/opt/router-vpn"), state: getenv("ROUTER_VPN_ENROLLMENT_STATE", "/var/lib/router-vpn-enrollments"), controls: map[string]enrollment.Descriptor{}, registry: enrollmentRegistry{Version: 1, Devices: []enrollmentRecord{}}}
	body, err := enrollmentRead(filepath.Join(m.base, "config/setup-center.token"), 4096)
	if err != nil {
		return err
	}
	m.token = strings.TrimSpace(string(body))
	if len(m.token) < 32 {
		return errors.New("enrollment manager requires the private Setup Center credential")
	}
	if body, err = enrollmentRead(filepath.Join(m.state, "private/registry.json"), 4<<20); err == nil {
		if json.Unmarshal(body, &m.registry) != nil || (m.registry.Version != 1 && m.registry.Version != 2) || len(m.registry.Devices) > 256 {
			return errors.New("enrollment registry is invalid; refusing reissue")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for index := range m.registry.Devices {
		record := &m.registry.Devices[index]
		if record.NativeRefreshKind != "" && record.NativeRefreshKind != enrollmentWrappedRefresh {
			return errors.New("unsupported prepared native refresh")
		}
		if record.NativeRefreshKind == enrollmentWrappedRefresh && (record.TLSRefreshSHA256 == "" || record.NaiveWrappedPort < 32000 || record.NaiveWrappedPort > 33999) {
			return errors.New("invalid prepared wrapped refresh")
		}
		if record.TLSRefreshSHA256 != "" && record.NativeRefreshKind != enrollmentWrappedRefresh {
			if err := m.commitTLSRefresh(record); err != nil {
				return err
			}
		}
		if (record.Retired || record.RetirementSHA256 != "") && !record.Access.Revoked {
			return errors.New("invalid enrollment retirement state")
		}
		if record.Access.Revoked && (record.Retired || record.RetirementSHA256 != "") {
			if err := m.retirePrivate(record); err != nil {
				return err
			}
		}
	}
	occupied, err := m.occupied(context.Background())
	if err != nil {
		return fmt.Errorf("cannot establish enrollment listener ownership: %w", err)
	}
	if err := m.configureControls(occupied); err != nil {
		return err
	}
	listener, err := m.managerListener(occupied)
	if err != nil {
		return err
	}
	defer listener.Close()
	m.address = listener.Addr().String()
	wrappedCtx, wrappedCancel := context.WithTimeout(context.Background(), 90*time.Second)
	wrappedErrors := m.refreshWrappedQUIC(wrappedCtx)
	wrappedCancel()
	for i := range m.registry.Devices {
		if migrationErr := wrappedErrors[m.registry.Devices[i].Access.ID]; migrationErr != nil {
			m.registry.Devices[i].Error = migrationErr.Error()
		}
	}
	if err = m.persist(); err != nil {
		return err
	}
	// A previous enabled owner may be restored only after the network guard
	// confirms its persisted source. Failed/revoked records are never revived.
	for index := range m.registry.Devices {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err = m.bridge(ctx, &m.registry.Devices[index])
		cancel()
		m.registry.Devices[index].Error = ""
		if err != nil {
			m.registry.Devices[index].Error = err.Error()
		}
		if migrationErr := wrappedErrors[m.registry.Devices[index].Access.ID]; migrationErr != nil {
			m.registry.Devices[index].Error = migrationErr.Error()
		}
		if m.registry.Devices[index].NativeRefreshKind == enrollmentWrappedRefresh {
			m.registry.Devices[index].Error = "Prepared native update is not yet committed."
		}
	}
	if err = m.projectDesired(); err != nil {
		return err
	}
	if err = enrollmentWrite(getenv("ROUTER_VPN_ENROLLMENT_DISCOVERY", "/run/router-vpn-enrollment-discovery/manager.json"), map[string]any{"version": 1, "address": m.address}); err != nil {
		return err
	}
	// Recovery uses the same durable identities. A pending activation can become
	// published only after its exact network guard and every native owner agree.
	go func() {
		for {
			m.mu.Lock()
			wrappedCtx, wrappedCancel := context.WithTimeout(context.Background(), 90*time.Second)
			beforeWrapped := map[string]string{}
			for _, record := range m.registry.Devices {
				beforeWrapped[record.Access.ID] = record.CompiledSHA256
			}
			wrappedErrors := m.refreshWrappedQUIC(wrappedCtx)
			wrappedCancel()
			wrappedChanged := map[string]bool{}
			for _, record := range m.registry.Devices {
				wrappedChanged[record.Access.ID] = beforeWrapped[record.Access.ID] != record.CompiledSHA256
			}
			tlsChanged := map[string]bool{}
			if m.lastTLSCheck.IsZero() || time.Since(m.lastTLSCheck) >= time.Hour {
				deferredTLS := false
				for index := range m.registry.Devices {
					record := &m.registry.Devices[index]
					if !record.Access.Enabled || record.Access.Revoked || record.Retired {
						continue
					}
					if record.NativeRefreshKind == enrollmentWrappedRefresh {
						deferredTLS = true
						continue
					}
					changed, err := m.refreshPublicTLS(record)
					record.TLSError = ""
					if err != nil {
						record.TLSError = err.Error()
					} else if changed {
						tlsChanged[record.Access.ID] = true
					}
				}
				if !deferredTLS {
					m.lastTLSCheck = time.Now()
				}
			}
			captured := append([]enrollmentRecord(nil), m.registry.Devices...)
			for index := range captured {
				captured[index].NativeRevisions = copyEnrollmentRevisions(captured[index].NativeRevisions)
			}
			m.mu.Unlock()
			for _, record := range captured {
				if record.Access.Revoked && record.Retired && record.RetirementSHA256 == "" && record.Error == "" {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				families := enrollmentFamilies
				if tlsChanged[record.Access.ID] || wrappedChanged[record.Access.ID] {
					families = []string{"naive"}
					if tlsChanged[record.Access.ID] {
						families = append(families, "ss-v2ray")
					}
					if wrappedChanged[record.Access.ID] {
						families = append(families, "sing-box")
					}
				}
				err := wrappedErrors[record.Access.ID]
				if err == nil {
					if record.NativeRefreshKind == enrollmentWrappedRefresh {
						err = errors.New("prepared native update has not received its owners' confirmation")
					} else {
						err = m.reconcileFamilies(ctx, &record, false, false, families)
					}
				}
				m.mu.Lock()
				for index := range m.registry.Devices {
					current := &m.registry.Devices[index]
					if current.Access.ID == record.Access.ID && current.Access.SourceSHA256 == record.Access.SourceSHA256 && current.CompiledSHA256 == record.CompiledSHA256 {
						if tlsChanged[record.Access.ID] {
							current.TLSError = ""
							if err != nil {
								current.TLSError = err.Error()
							}
						}
						current.Error = ""
						if err != nil {
							current.Error = err.Error()
						} else if current.Access.Enabled && !current.Access.Published {
							current.Access.Published, current.State = true, "active"
							if publishErr := m.persist(); publishErr == nil {
								publishErr = m.bridge(ctx, current)
								if publishErr != nil {
									current.Access.Published, current.State = false, "pending"
									current.Error = publishErr.Error()
									_ = m.persist()
								}
							} else {
								current.Access.Published, current.State = false, "pending"
								current.Error = publishErr.Error()
							}
						} else if current.Access.Revoked {
							if retirementErr := m.retirePrivate(current); retirementErr != nil {
								current.Error = retirementErr.Error()
							}
						}
					}
				}
				m.mu.Unlock()
				cancel()
			}
			time.Sleep(15 * time.Second)
		}
	}()
	server := &http.Server{Handler: http.HandlerFunc(m.serve), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	log.Printf("enrollment management listening on %s", m.address)
	return server.Serve(listener)
}

func (m *enrollmentManager) compiled(id string) (enrollmentCompiled, error) {
	var compiled enrollmentCompiled
	if !enrollment.ValidDeviceID(id) {
		return compiled, errors.New("invalid enrollment identity")
	}
	body, err := enrollmentRead(filepath.Join(m.state, "private/devices", id, "compiled.json"), 32<<20)
	if err != nil || json.Unmarshal(body, &compiled) != nil || compiled.Version != 1 || compiled.ID != id {
		return compiled, errors.New("private enrollment source unavailable")
	}
	sum := sha256.Sum256(body)
	for _, record := range m.registry.Devices {
		if record.Access.ID == id && (record.CompiledSHA256 == "" || record.CompiledSHA256 != hex.EncodeToString(sum[:]) && (!record.Access.Revoked || record.RetirementSHA256 != hex.EncodeToString(sum[:])) && record.TLSRefreshSHA256 != hex.EncodeToString(sum[:]) || record.BundleSHA256 != compiled.BundleSHA256) {
			return compiled, errors.New("enrollment native source changed after issuance")
		}
	}
	return compiled, nil
}

func (m *enrollmentManager) compiledFor(record enrollmentRecord) (enrollmentCompiled, error) {
	var compiled enrollmentCompiled
	body, err := enrollmentRead(filepath.Join(m.state, "private/devices", record.Access.ID, "compiled.json"), 32<<20)
	if err != nil || json.Unmarshal(body, &compiled) != nil || compiled.Version != 1 || compiled.ID != record.Access.ID {
		return compiled, errors.New("private enrollment source unavailable")
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if record.CompiledSHA256 == "" || digest != record.CompiledSHA256 && digest != record.TLSRefreshSHA256 && (!record.Access.Revoked || digest != record.RetirementSHA256) || record.BundleSHA256 != compiled.BundleSHA256 {
		return compiled, errors.New("enrollment native source changed after issuance")
	}
	return compiled, nil
}

func (m *enrollmentManager) persist() error {
	if m.registry.Version != 1 && m.registry.Version != 2 {
		return errors.New("unsupported enrollment private registry")
	}
	for _, record := range m.registry.Devices {
		if record.NaiveWrappedPort != 0 {
			m.registry.Version = 2
		}
	}
	projection := enrollment.Access{Version: 1, Devices: []enrollment.AccessDevice{}}
	for _, record := range m.registry.Devices {
		if record.NaiveWrappedPort != 0 {
			if record.NaiveWrappedPort < 32000 || record.NaiveWrappedPort > 33999 {
				return errors.New("invalid private wrapped listener reservation")
			}
			for _, network := range []string{"tcp", "udp"} {
				projection.ControlPorts = append(projection.ControlPorts, enrollment.Port{Network: network, Bind: "127.0.0.1", Port: record.NaiveWrappedPort})
			}
		}
	}
	for _, descriptor := range m.controls {
		host, raw, _ := net.SplitHostPort(descriptor.Address)
		var port int
		_, _ = fmt.Sscan(raw, &port)
		projection.ControlPorts = append(projection.ControlPorts, enrollment.Port{Network: "tcp", Bind: host, Port: port})
	}
	if m.address != "" {
		_, raw, _ := net.SplitHostPort(m.address)
		var port int
		_, _ = fmt.Sscan(raw, &port)
		projection.ControlPorts = append(projection.ControlPorts, enrollment.Port{Network: "tcp", Bind: "127.0.0.1", Port: port})
	}
	sort.Slice(projection.ControlPorts, func(i, j int) bool {
		a, b := projection.ControlPorts[i], projection.ControlPorts[j]
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Network != b.Network {
			return a.Network < b.Network
		}
		return a.Bind < b.Bind
	})
	for index := range m.registry.Devices {
		if m.registry.Devices[index].Retired {
			m.registry.Devices[index].Access.SourceSHA256 = enrollment.DigestAccessDevice(m.registry.Devices[index].Access)
			projection.Devices = append(projection.Devices, m.registry.Devices[index].Access)
			continue
		}
		compiled, err := m.compiled(m.registry.Devices[index].Access.ID)
		if err != nil {
			return err
		}
		for peerIndex, peer := range compiled.Peers {
			psk := compiled.ServerPSKs[peer.PublicKey]
			sum := sha256.Sum256([]byte(psk + "\n"))
			if psk == "" || hex.EncodeToString(sum[:]) != peer.PresharedKeySHA256 {
				return errors.New("enrollment peer bootstrap source mismatch")
			}
			path := filepath.Join(m.state, "access", fmt.Sprintf("%s-%d.psk", compiled.ID, peerIndex))
			if current, err := enrollmentRead(path, 4096); err == nil && bytes.Equal(current, []byte(psk+"\n")) {
				continue
			}
			if err := atomicWritePrivilegedState(path, []byte(psk+"\n")); err != nil {
				return err
			}
		}
		m.registry.Devices[index].Access.SourceSHA256 = enrollment.DigestAccessDevice(m.registry.Devices[index].Access)
		projection.Devices = append(projection.Devices, m.registry.Devices[index].Access)
	}
	if err := enrollment.ValidateAccess(projection); err != nil {
		return err
	}
	// Durably commit desired denial before projecting it to the network owners.
	if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
		return err
	}
	return enrollmentWrite(filepath.Join(m.state, "access/access.json"), projection)
}

func (m *enrollmentManager) projectDesired() error {
	type identity struct {
		ID, Name, CompiledSHA string
		Revision              uint64
		Enabled               bool
	}
	identities := []identity{}
	for _, record := range m.registry.Devices {
		gate, _ := m.gated.Load(record.Access.ID)
		identities = append(identities, identity{record.Access.ID, record.Name, record.CompiledSHA256, record.Access.Revision, record.Access.Enabled && gate == record.Access.SourceSHA256})
	}
	body, _ := json.Marshal(identities)
	sum := sha256.Sum256(body)
	fingerprint := hex.EncodeToString(sum[:])
	if fingerprint == m.projectedSHA256 {
		return nil
	}
	desireds := map[string]enrollment.Desired{}
	for _, family := range enrollmentFamilies {
		desireds[family] = enrollment.Desired{Version: 1, Family: family, Devices: []enrollment.Device{}}
	}
	for _, record := range m.registry.Devices {
		gate, _ := m.gated.Load(record.Access.ID)
		enabled := record.Access.Enabled && gate == record.Access.SourceSHA256
		compiled, err := m.compiled(record.Access.ID)
		if err != nil {
			return err
		}
		for _, family := range enrollmentFamilies {
			desired := desireds[family]
			jobs := compiled.Families[family]
			if len(jobs) == 0 {
				return errors.New("enrollment has an incomplete native family")
			}
			for index := range jobs {
				jobs[index].SourceSHA256 = enrollmentIssuedJobDigest(jobs[index])
				if !enabled {
					jobs[index].Config = ""
					jobs[index].Files = nil
					jobs[index].Options = enrollment.Options{}
				}
			}
			desired.Devices = append(desired.Devices, enrollment.Device{ID: record.Access.ID, Name: record.Name, Revision: enrollmentNativeRevision(record, family), Enabled: enabled, Jobs: jobs})
			desireds[family] = desired
		}
	}
	for _, family := range enrollmentFamilies {
		desired := desireds[family]
		if err := enrollment.Validate(desired); err != nil {
			return err
		}
		if err := enrollmentWrite(filepath.Join(m.state, "runtime", family, "desired.json"), desired); err != nil {
			return err
		}
	}
	m.projectedSHA256 = fingerprint
	return nil
}

func enrollmentHTTP(ctx context.Context, address, token, path, method string, input, output any) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("enrollment management requires a literal loopback owner")
	}
	var body []byte
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://"+address+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	timeout := 15 * time.Second
	if strings.HasPrefix(path, "/v1/") && method == http.MethodPost {
		timeout = 75 * time.Second
	}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return errors.New("enrollment native owner unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("enrollment native owner rejected reconciliation")
	}
	if output != nil {
		decoder := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
		if decoder.Decode(output) != nil {
			return errors.New("invalid native enrollment owner response")
		}
	}
	return nil
}

func (m *enrollmentManager) bridge(ctx context.Context, record *enrollmentRecord) error {
	var reply struct {
		OK, PeersVerified, GuardsVerified bool
		DeviceID                          string `json:"device_id"`
		Revision                          uint64 `json:"revision"`
		SourceSHA256                      string `json:"source_sha256"`
	}
	// Explicit tags keep native confirmation independent of Go field spelling.
	var response map[string]json.RawMessage
	input := map[string]any{"device_id": record.Access.ID, "revision": record.Access.Revision, "source_sha256": record.Access.SourceSHA256}
	if err := enrollmentHTTP(ctx, m.agentAddress(true), m.token, "/api/admin/enrollment/reconcile", http.MethodPost, input, &response); err != nil {
		return err
	}
	_ = json.Unmarshal(response["ok"], &reply.OK)
	_ = json.Unmarshal(response["peers_verified"], &reply.PeersVerified)
	_ = json.Unmarshal(response["guards_verified"], &reply.GuardsVerified)
	_ = json.Unmarshal(response["device_id"], &reply.DeviceID)
	_ = json.Unmarshal(response["revision"], &reply.Revision)
	_ = json.Unmarshal(response["source_sha256"], &reply.SourceSHA256)
	if !reply.OK || !reply.PeersVerified || !reply.GuardsVerified || reply.DeviceID != record.Access.ID || reply.Revision != record.Access.Revision || reply.SourceSHA256 != record.Access.SourceSHA256 {
		return errors.New("enrollment peers/guards did not confirm this exact desired source")
	}
	m.gated.Store(record.Access.ID, record.Access.SourceSHA256)
	return nil
}

func (m *enrollmentManager) nativeStatus(ctx context.Context, family string) (enrollment.Status, error) {
	var status enrollment.Status
	descriptor := m.controls[family]
	err := enrollmentHTTP(ctx, descriptor.Address, descriptor.Token, "/v1/status", http.MethodGet, nil, &status)
	if err == nil && (status.Version != 1 || status.Family != family) {
		err = errors.New("native enrollment owner identity differs")
	}
	return status, err
}

func (m *enrollmentManager) reconcile(ctx context.Context, record *enrollmentRecord, disconnect bool) error {
	return m.reconcileOwners(ctx, record, disconnect, true)
}

func (m *enrollmentManager) reconcileOwners(ctx context.Context, record *enrollmentRecord, disconnect, locked bool) error {
	return m.reconcileFamilies(ctx, record, disconnect, locked, enrollmentFamilies)
}

func (m *enrollmentManager) reconcileFamilies(ctx context.Context, record *enrollmentRecord, disconnect, locked bool, families []string) error {
	// Gate denied access first. A final bridge after joined RP ownership prevents
	// a racing PSK watcher from recreating a removed WireGuard-family peer.
	bridgeErr := m.bridge(ctx, record)
	if bridgeErr != nil && record.Access.Enabled {
		return bridgeErr
	}
	// Restore a disabled/missing startup manifest after its exact guard ACK,
	// before any native command. Background callers take the registry lock only
	// for publication; HTTP actions already hold it across their transaction.
	if !locked {
		m.mu.Lock()
	}
	current := false
	for _, candidate := range m.registry.Devices {
		if candidate.Access.ID == record.Access.ID && candidate.Access.SourceSHA256 == record.Access.SourceSHA256 && candidate.CompiledSHA256 == record.CompiledSHA256 {
			current = true
		}
	}
	var projectionErr error
	if current {
		projectionErr = m.projectDesired()
	} else {
		projectionErr = errors.New("enrollment recovery generation changed")
	}
	if !locked {
		m.mu.Unlock()
	}
	if projectionErr != nil {
		return projectionErr
	}
	var compiled enrollmentCompiled
	var err error
	if locked {
		compiled, err = m.compiled(record.Access.ID)
	} else {
		compiled, err = m.compiledFor(*record)
	}
	if err != nil {
		return err
	}
	var failures []error
	if bridgeErr != nil {
		failures = append(failures, bridgeErr)
	}
	for _, family := range families {
		descriptor := m.controls[family]
		path := "/v1/reconcile"
		if disconnect {
			path = "/v1/disconnect"
		}
		if err := enrollmentHTTP(ctx, descriptor.Address, descriptor.Token, path, http.MethodPost, enrollment.Request{DeviceID: record.Access.ID, Revision: enrollmentNativeRevision(*record, family)}, nil); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", family, err))
			continue
		}
		status, err := m.nativeStatus(ctx, family)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", family, err))
			continue
		}
		matched := false
		for _, actual := range status.Devices {
			if actual.ID != record.Access.ID || actual.Revision != enrollmentNativeRevision(*record, family) {
				continue
			}
			expected := "stopped"
			if record.Access.Enabled {
				expected = "running"
			}
			if actual.State != expected || len(actual.Jobs) != len(compiled.Families[family]) {
				failures = append(failures, fmt.Errorf("%s native enrollment is not %s", family, expected))
				continue
			}
			for _, job := range compiled.Families[family] {
				found := false
				for _, actualJob := range actual.Jobs {
					if actualJob.ID == job.ID && actualJob.Engine == job.Engine && actualJob.SourceSHA256 == enrollmentIssuedJobDigest(job) && actualJob.State == expected && (!record.Access.Enabled || actualJob.PID > 0 && actualJob.StartID != "") {
						found = true
					}
				}
				if !found {
					failures = append(failures, fmt.Errorf("%s native source/process ownership is unconfirmed", family))
				}
			}
			matched = true
		}
		if !matched {
			failures = append(failures, fmt.Errorf("%s enrollment generation is unavailable", family))
		}
	}
	if !record.Access.Enabled {
		if err := m.bridge(ctx, record); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func enrollmentIssuedJobDigest(job enrollment.Job) string {
	if job.Config == "" && len(job.Files) == 0 {
		return job.SourceSHA256
	}
	return enrollment.DigestJob(job)
}

// Retirement removes client/server secrets only after the native close and
// final network-owner acknowledgement. The prepared hash makes a crash between
// the two private-file commits recoverable without accepting arbitrary changes.
func (m *enrollmentManager) retirePrivate(record *enrollmentRecord) error {
	if !record.Access.Revoked || record.Access.Enabled || record.Access.Published {
		return errors.New("only a permanently revoked enrollment may erase private source")
	}
	compiled, err := m.compiled(record.Access.ID)
	if err != nil {
		return err
	}
	for family, jobs := range compiled.Families {
		for index := range jobs {
			jobs[index].SourceSHA256 = enrollmentIssuedJobDigest(jobs[index])
			jobs[index].Config = ""
			jobs[index].Files = nil
			jobs[index].Options = enrollment.Options{}
		}
		compiled.Families[family] = jobs
	}
	compiled.Token = ""
	compiled.ServerPSKs = nil
	body, err := json.Marshal(compiled)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append(body, '\n'))
	digest := hex.EncodeToString(sum[:])
	if record.RetirementSHA256 != "" && record.RetirementSHA256 != digest {
		return errors.New("enrollment retirement source changed")
	}
	if !record.Retired {
		record.RetirementSHA256 = digest
		if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
			return err
		}
		if err := enrollmentWrite(filepath.Join(m.state, "private/devices", record.Access.ID, "compiled.json"), compiled); err != nil {
			return err
		}
		record.CompiledSHA256, record.Retired, record.RetirementSHA256 = digest, true, ""
		if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
			return err
		}
	}
	for _, path := range []string{filepath.Join(m.state, "private/devices", record.Access.ID, "bundle.json"), filepath.Join(m.state, "private/devices", record.Access.ID, "tls-refresh.json"), filepath.Join(m.state, "access", record.Access.ID+"-0.psk"), filepath.Join(m.state, "access", record.Access.ID+"-1.psk"), filepath.Join(m.state, "access", record.Access.ID+"-2.psk"), filepath.Join(m.state, "access", record.Access.ID+"-3.psk")} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return errors.New("enrollment private artifact retirement incomplete")
		}
	}
	return nil
}

func (m *enrollmentManager) occupied(ctx context.Context) (map[int]bool, error) {
	ports := map[int]bool{}
	m.reuseBlocked = map[int]bool{}
	var status struct {
		Reserved               []int           `json:"reserved_ports"`
		Listeners              []adminListener `json:"listeners"`
		ForwardedPorts         []int           `json:"forwarded_ports"`
		ForwardedPortsVerified bool            `json:"forwarded_ports_verified"`
		ReservedPortsVerified  bool            `json:"reserved_ports_verified"`
		Capabilities           struct {
			LoopbackUDPReservations bool `json:"enrollment_loopback_udp_reservations_v1"`
		} `json:"capabilities"`
	}
	if err := enrollmentHTTP(ctx, m.agentAddress(false), m.token, "/api/admin/status", http.MethodGet, nil, &status); err != nil {
		return nil, err
	}
	m.loopbackUDPReservations = status.Capabilities.LoopbackUDPReservations
	if !status.ForwardedPortsVerified || !status.ReservedPortsVerified {
		return nil, errors.New("live forwarded-port ownership is unavailable")
	}
	for _, port := range status.ForwardedPorts {
		ports[port] = true
		m.reuseBlocked[port] = true
	}
	for _, port := range status.Reserved {
		ports[port] = true
	}
	for _, listener := range status.Listeners {
		ports[listener.Port] = true
		m.reuseBlocked[listener.Port] = true
	}
	var forwarding struct {
		Rules []adminForwardRule `json:"rules"`
	}
	if err := enrollmentHTTP(ctx, m.agentAddress(true), m.token, "/api/admin/forwarding", http.MethodGet, nil, &forwarding); err != nil {
		return nil, err
	}
	for _, rule := range forwarding.Rules {
		for port := rule.From; port <= rule.To && port <= 65535; port++ {
			ports[port] = true
			m.reuseBlocked[port] = true
		}
	}
	for _, record := range m.registry.Devices {
		if record.NaiveWrappedPort != 0 {
			ports[record.NaiveWrappedPort] = true
		}
		for _, port := range record.Access.Ports {
			ports[port.Port] = true
		}
	}
	for _, descriptor := range m.controls {
		var port int
		_, raw, _ := net.SplitHostPort(descriptor.Address)
		_, _ = fmt.Sscan(raw, &port)
		ports[port] = true
	}
	return ports, nil
}

func (m *enrollmentManager) managerListener(occupied map[int]bool) (net.Listener, error) {
	path := getenv("ROUTER_VPN_ENROLLMENT_DISCOVERY", "/run/router-vpn-enrollment-discovery/manager.json")
	if body, err := enrollmentRead(path, 8192); err == nil {
		var descriptor struct {
			Version int    `json:"version"`
			Address string `json:"address"`
		}
		if json.Unmarshal(body, &descriptor) == nil && descriptor.Version == 1 {
			host, raw, err := net.SplitHostPort(descriptor.Address)
			var port int
			_, portErr := fmt.Sscan(raw, &port)
			if err == nil && portErr == nil && net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback() && port >= 1024 && port <= 65535 {
				blocked := m.reuseBlocked[port]
				for _, record := range m.registry.Devices {
					blocked = blocked || record.NaiveWrappedPort == port
					for _, claim := range record.Access.Ports {
						blocked = blocked || claim.Port == port
					}
				}
				for _, control := range m.controls {
					_, old, _ := net.SplitHostPort(control.Address)
					var p int
					_, _ = fmt.Sscan(old, &p)
					blocked = blocked || p == port
				}
				if configBody, err := enrollmentRead(filepath.Join(m.base, "config/router-agent.json"), 2<<20); err == nil {
					var config cfg
					if json.Unmarshal(configBody, &config) == nil {
						config = withReservedPorts(config, filepath.Join(m.base, "config/router-agent.json"))
						legacy := config.LegacyReservedPorts
						if legacy == nil {
							legacy = config.ReservedPorts
						}
						for _, p := range legacy {
							blocked = blocked || p == port
						}
					} else {
						blocked = true
					}
				} else {
					blocked = true
				}
				if !blocked {
					if listener, err := net.Listen("tcp", descriptor.Address); err == nil {
						return listener, nil
					}
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	port, err := enrollmentFreePort(40000, 49999, occupied)
	if err != nil {
		return nil, err
	}
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

func enrollmentFreePort(from, to int, used map[int]bool) (int, error) {
	for port := from; port <= to; port++ {
		if used[port] {
			continue
		}
		listener, err := net.Listen("tcp", fmt.Sprintf("[::]:%d", port))
		if err != nil {
			continue
		}
		packet, err := net.ListenPacket("udp", fmt.Sprintf("[::]:%d", port))
		_ = listener.Close()
		if err != nil {
			continue
		}
		_ = packet.Close()
		used[port] = true
		return port, nil
	}
	return 0, errors.New("enrollment listener candidate pool is exhausted")
}

func (m *enrollmentManager) allocate(ctx context.Context) (map[string]int, map[string][]string, error) {
	used, err := m.occupied(ctx)
	if err != nil {
		return nil, nil, err
	}
	ports := map[string]int{}
	for _, label := range []string{"ss", "hy2", "reality", "pq", "xhttp", "ss-v2ray", "naive", "overtls", "ssr", "start-layer", "rosenpass", "max-v2ray", "overtls-backend", "socks5", "clash-transports", "clash-socks", "naive-wrapped"} {
		from, to := 30000, 31999
		if label == "max-v2ray" || label == "overtls-backend" || label == "socks5" || strings.HasPrefix(label, "clash-") || label == "naive-wrapped" {
			from, to = 32000, 33999
		}
		port, err := enrollmentFreePort(from, to, used)
		if err != nil {
			return nil, nil, err
		}
		ports[label] = port
	}
	var inventory struct {
		Clients  []adminPeer `json:"clients"`
		Coverage struct {
			Sources []string `json:"sources"`
		} `json:"coverage"`
	}
	if err := enrollmentHTTP(ctx, m.agentAddress(false), m.token, "/api/admin/clients", http.MethodGet, nil, &inventory); err != nil || len(inventory.Coverage.Sources) == 0 {
		return nil, nil, errors.New("live tunnel peer ownership is unavailable")
	}
	addresses := map[string]bool{}
	for _, peer := range inventory.Clients {
		for _, raw := range peer.AllowedIPs {
			ip, _, err := net.ParseCIDR(raw)
			if err == nil {
				addresses[ip.String()] = true
			}
		}
	}
	for _, record := range m.registry.Devices {
		for _, peer := range record.Access.Peers {
			for _, raw := range peer.AllowedIPs {
				ip, _, _ := net.ParseCIDR(raw)
				addresses[ip.String()] = true
			}
		}
	}
	result := map[string][]string{}
	for _, pair := range []struct{ kind, v4, v6 string }{{"wg", "10.77.0.", "fd77:77::"}, {"wg-pq", "10.77.0.", "fd77:77::"}, {"awg", "10.78.0.", "fd78:78::"}, {"awg-pq", "10.78.0.", "fd78:78::"}} {
		for host := 16; host < 254; host++ {
			v4, v6 := fmt.Sprint(pair.v4, host), fmt.Sprintf("%s%x", pair.v6, host)
			if addresses[v4] || addresses[v6] {
				continue
			}
			addresses[v4], addresses[v6] = true, true
			result[pair.kind] = []string{v4 + "/32", v6 + "/128"}
			break
		}
		if result[pair.kind] == nil {
			return nil, nil, errors.New("enrollment tunnel peer address pool is exhausted")
		}
	}
	return ports, result, nil
}

func (m *enrollmentManager) create(ctx context.Context, name string) (*enrollmentRecord, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 96 || strings.IndexFunc(name, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return nil, errors.New("device name must contain 1–96 printable characters")
	}
	active := 0
	for _, record := range m.registry.Devices {
		if record.Access.Enabled {
			active++
		}
	}
	if active >= 32 || len(m.registry.Devices) >= 256 {
		return nil, errors.New("at most 32 active enrollments and 256 durable enrollment identities are supported")
	}
	ports, addresses, err := m.allocate(ctx)
	if err != nil {
		return nil, err
	}
	id := enrollmentRandom()[:32]
	output := filepath.Join(m.state, "private/devices", id)
	if _, err := os.Lstat(output); err == nil {
		return nil, errors.New("enrollment candidate already exists")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	claimed := false
	defer func() {
		if !claimed {
			_ = os.RemoveAll(output)
		}
	}()
	if err := validatePrivilegedStateParent(output); err != nil {
		return nil, err
	}
	portBody, _ := json.Marshal(ports)
	addressBody, _ := json.Marshal(addresses)
	compiler := filepath.Join(getenv("ROUTER_VPN_SOURCE_ROOT", "/src"), "server/scripts/enroll-device.py")
	command := exec.CommandContext(ctx, "python3", compiler, "--base", m.base, "--output", output, "--id", id, "--ports", string(portBody), "--addresses", string(addressBody))
	if err := command.Run(); err != nil {
		_ = os.RemoveAll(output) // This random candidate did not enter the registry.
		return nil, errors.New("native enrollment compilation failed; no profile was published")
	}
	compiled, err := m.compiled(id)
	if err != nil {
		return nil, err
	}
	compiledBody, err := enrollmentRead(filepath.Join(output, "compiled.json"), 32<<20)
	if err != nil {
		return nil, err
	}
	compiledSum := sha256.Sum256(compiledBody)
	record := enrollmentRecord{Name: name, State: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339), BundleSHA256: compiled.BundleSHA256,
		CompiledSHA256: hex.EncodeToString(compiledSum[:]),
		Access:         enrollment.AccessDevice{ID: id, Revision: 1, Enabled: true, Token: compiled.Token, Peers: compiled.Peers, Ports: compiled.Ports}}
	record.Access.ProfileID, record.Access.NodeID, record.Access.Endpoint, record.Access.RouterAPI, record.Access.RawSources = compiled.ProfileID, compiled.NodeID, compiled.Endpoint, compiled.RouterAPI, compiled.RawSources
	m.registry.Devices = append(m.registry.Devices, record)
	claimed = true // Preserve a possibly committed registry/ownership attempt.
	result := &m.registry.Devices[len(m.registry.Devices)-1]
	if err = m.persist(); err == nil {
		err = m.bridge(ctx, result)
	}
	if err == nil {
		err = m.projectDesired()
	}
	if err == nil {
		err = m.reconcile(ctx, result, false)
	}
	if err == nil {
		result.Access.Published, result.State = true, "active"
		err = m.persist()
		if err == nil {
			err = m.bridge(ctx, result)
		}
	}
	if err != nil {
		result.Access.Enabled, result.Access.Published = false, false
		result.Access.Revision++
		result.State, result.Error = "failed", err.Error()
		_ = m.persist()
		_ = m.projectDesired()
		cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = m.reconcile(cleanup, result, false)
		return result, err
	}
	return result, nil
}

func (m *enrollmentManager) public(record enrollmentRecord) map[string]any {
	return map[string]any{"id": record.Access.ID, "name": record.Name, "revision": record.Access.Revision, "state": record.State, "created_at": record.CreatedAt, "error": strings.TrimSpace(record.Error + " " + record.TLSError), "bundle_available": record.Access.Enabled && record.Access.Published && !record.Access.Revoked, "ports": record.Access.Ports, "peers": record.Access.Peers, "scope": "This enrollment only. Previously held legacy shared credentials retain access."}
}

func (m *enrollmentManager) forwardingTarget() string {
	body, err := enrollmentRead(filepath.Join(m.base, "config/router-agent.json"), 2<<20)
	if err != nil {
		return ""
	}
	var config cfg
	if json.Unmarshal(body, &config) != nil {
		return ""
	}
	iface, err := net.InterfaceByName(config.WANInterface)
	if err != nil {
		return ""
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err != nil || ip.To4() == nil || !ip.IsPrivate() || ip.IsLoopback() {
			continue
		}
		tunnel := false
		for _, raw := range config.TunnelCIDRs {
			_, network, err := net.ParseCIDR(raw)
			if err == nil && network.Contains(ip) {
				tunnel = true
			}
		}
		if !tunnel {
			return ip.String()
		}
	}
	return ""
}

func (m *enrollmentManager) serve(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+m.token)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	m.mu.Lock()
	defer m.mu.Unlock()
	const prefix = "/api/admin/enrollments"
	if r.URL.Path == prefix && r.Method == http.MethodGet {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		observed := m.observations(ctx)
		rows := []any{}
		for _, record := range m.registry.Devices {
			row := m.public(record)
			for key, value := range observed[record.Access.ID] {
				row[key] = value
			}
			rows = append(rows, row)
		}
		writeAdminJSON(w, 200, map[string]any{"ok": true, "devices": rows, "maximum_active_devices": 32, "forwarding_target_lan_ip": m.forwardingTarget(), "legacy_scope": "Existing shared profiles remain unchanged and cannot be individually revoked. Enroll each device and import its dedicated bundle for individual controls."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if r.URL.Path == prefix && r.Method == http.MethodPost {
		var input struct {
			Name string `json:"name"`
		}
		if decodeAdminJSON(w, r, &input) != nil {
			return
		}
		record, err := m.create(ctx, input.Name)
		if err != nil {
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeAdminJSON(w, 200, map[string]any{"ok": true, "device": m.public(*record)})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, prefix+"/"), "/")
	if len(parts) != 2 || !enrollment.ValidDeviceID(parts[0]) {
		http.NotFound(w, r)
		return
	}
	var record *enrollmentRecord
	for index := range m.registry.Devices {
		if m.registry.Devices[index].Access.ID == parts[0] {
			record = &m.registry.Devices[index]
			break
		}
	}
	if record == nil {
		http.NotFound(w, r)
		return
	}
	if record.NativeRefreshKind == enrollmentWrappedRefresh {
		if _, err := m.occupied(ctx); err != nil || !m.loopbackUDPReservations {
			http.Error(w, "wrapped refresh awaits its compatible network owner", 409)
			return
		}
		if err := m.finishWrappedRefresh(ctx, record); err != nil {
			http.Error(w, "prepared native refresh could not be recovered", 409)
			return
		}
	}
	if record.TLSRefreshSHA256 != "" {
		if err := m.commitTLSRefresh(record); err != nil {
			http.Error(w, "prepared TLS refresh could not be recovered", 409)
			return
		}
	}
	if parts[1] == "bundle" && r.Method == http.MethodGet {
		if !record.Access.Enabled || !record.Access.Published || record.Access.Revoked || record.State != "active" {
			http.Error(w, "enrollment bundle is unavailable", 409)
			return
		}
		if err := m.reconcile(ctx, record, false); err != nil {
			http.Error(w, "current native enrollment ownership is unconfirmed", 409)
			return
		}
		body, err := enrollmentRead(filepath.Join(m.state, "private/devices", record.Access.ID, "bundle.json"), 32<<20)
		sum := sha256.Sum256(body)
		if err != nil || hex.EncodeToString(sum[:]) != record.BundleSHA256 {
			http.Error(w, "enrollment bundle source changed", 409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="router-vpn-device-`+record.Access.ID[:8]+`.json"`)
		_, _ = w.Write(body)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	if record.Access.Revoked {
		http.Error(w, "enrollment was permanently revoked", 409)
		return
	}
	action := parts[1]
	if action != "ban" && action != "unban" && action != "revoke" && action != "disconnect" {
		http.NotFound(w, r)
		return
	}
	if action == "disconnect" {
		if !record.Access.Enabled {
			http.Error(w, "disabled enrollment cannot reconnect", 409)
			return
		}
		record.Access.Enabled, record.Access.Published = false, false
		record.Access.Revision++
		record.State = "pending"
		if err := m.persist(); err != nil {
			http.Error(w, "could not persist session restart", 500)
			return
		}
		if err := m.reconcile(ctx, record, false); err != nil {
			record.State, record.Error = "banned", err.Error()
			_ = m.persist()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
			return
		}
		record.Access.Enabled = true
		record.Access.Revision++
		if err := m.persist(); err != nil {
			http.Error(w, "could not persist session restart", 500)
			return
		}
		if err := m.reconcile(ctx, record, false); err != nil {
			record.Error = err.Error()
			_ = m.persist()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
			return
		}
		record.Access.Published, record.State, record.Error = true, "active", ""
		if err := m.persist(); err != nil {
			http.Error(w, "could not publish session restart", 500)
			return
		}
		if err := m.bridge(ctx, record); err != nil {
			record.Access.Published, record.State, record.Error = false, "pending", err.Error()
			_ = m.persist()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
			return
		}
		writeAdminJSON(w, 200, map[string]any{"ok": true, "device": m.public(*record), "reconnect_allowed": true})
		return
	}
	if action == "unban" {
		if _, err := m.refreshPublicTLS(record); err != nil {
			record.TLSError = err.Error()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.TLSError})
			return
		}
	}
	if action != "disconnect" {
		if action == "unban" && !record.Access.Enabled {
			active := 0
			for _, other := range m.registry.Devices {
				if other.Access.Enabled {
					active++
				}
			}
			if active >= 32 {
				http.Error(w, "at most 32 active enrollments are supported", 409)
				return
			}
		}
		record.Access.Revision++
		record.Access.Enabled = action == "unban"
		record.Access.Published = false
		record.Access.Revoked = action == "revoke"
		record.State = map[string]string{"ban": "banned", "unban": "pending", "revoke": "revoked"}[action]
		if err := m.persist(); err != nil {
			http.Error(w, "could not persist enrollment policy", 500)
			return
		}
		// Publish denial before starting shutdown. Enabled publication follows a
		// synchronous port/peer guard confirmation before any native owner starts.
		if err := m.bridge(ctx, record); err != nil && record.Access.Enabled {
			record.Error = err.Error()
			_ = m.projectDesired()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
			return
		}
		if err := m.projectDesired(); err != nil {
			record.Error = err.Error()
			writeAdminJSON(w, 500, map[string]any{"ok": false, "error": "could not project enrollment policy: " + record.Error})
			return
		}
	}
	if action == "disconnect" && !record.Access.Enabled {
		http.Error(w, "disabled enrollment cannot reconnect", 409)
		return
	}
	if err := m.reconcile(ctx, record, action == "disconnect"); err != nil {
		record.Error = err.Error()
		_ = m.persist()
		writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
		return
	}
	if action == "unban" {
		record.Access.Published = true
		record.State = "active"
		if err := m.persist(); err != nil {
			http.Error(w, "could not publish verified enrollment", 500)
			return
		}
		if err := m.bridge(ctx, record); err != nil {
			record.Access.Published = false
			record.State = "pending"
			_ = m.persist()
			http.Error(w, "enrollment publication was not confirmed", 409)
			return
		}
	}
	if action == "revoke" {
		if err := m.retirePrivate(record); err != nil {
			record.Error = err.Error()
			_ = m.persist()
			writeAdminJSON(w, 409, map[string]any{"ok": false, "error": record.Error})
			return
		}
	}
	record.Error = ""
	_ = m.persist()
	writeAdminJSON(w, 200, map[string]any{"ok": true, "device": m.public(*record), "reconnect_allowed": action == "disconnect"})
}

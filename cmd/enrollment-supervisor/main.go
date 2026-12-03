// enrollment-supervisor owns only the per-device processes of one engine family.
// The shared legacy services never enter its process table or desired envelope.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/enrollment"
)

const maxDesiredBytes = 128 << 20

type jobRuntime struct {
	job       enrollment.Job
	directory string
	process   *ownedProcess
	err       string
	keyState  string
	lastKeys  map[string]string
}

type deviceRuntime struct {
	revision    uint64
	lastAttempt uint64
	enabled     bool
	jobs        map[string]*jobRuntime
	err         string
}

type supervisor struct {
	family       string
	input        string
	state        string
	mu           sync.Mutex
	devices      map[string]*deviceRuntime
	desiredMu    sync.Mutex
	desiredInfo  os.FileInfo
	desiredCache enrollment.Desired
}

func privateInputOwner(info os.FileInfo) (uint64, uint64, bool) {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return 0, 0, false
	}
	uid, links := value.FieldByName("Uid"), value.FieldByName("Nlink")
	if !uid.IsValid() || !links.IsValid() || !uid.CanUint() || !links.CanUint() {
		return 0, 0, false
	}
	return uid.Uint(), links.Uint(), true
}

func privateInputInfo(path string, limit int64) (os.FileInfo, error) {
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil {
			return nil, err
		}
		uid, _, ok := privateInputOwner(info)
		stickyRoot := uid == 0 && info.Mode()&os.ModeSticky != 0
		if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || uid != 0 && uid != uint64(os.Geteuid()) || info.Mode().Perm()&0022 != 0 && !stickyRoot {
			return nil, errors.New("enrollment input parent ownership is unsafe")
		}
		if filepath.Dir(parent) == parent {
			break
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := validatePrivateInputInfo(info, limit); err != nil {
		return nil, err
	}
	return info, nil
}

func validatePrivateInputInfo(info os.FileInfo, limit int64) error {
	uid, links, ok := privateInputOwner(info)
	if limit < 1 || limit > maxDesiredBytes || !ok || uid != uint64(os.Geteuid()) || links != 1 || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > limit {
		return errors.New("enrollment input must be a bounded private regular file owned only by this runtime UID")
	}
	return nil
}

func samePrivateInput(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func readPrivateJSON(path string, limit int64, value any) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	before, err := privateInputInfo(path, limit)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || validatePrivateInputInfo(opened, limit) != nil || !samePrivateInput(before, opened) {
		return errors.New("enrollment input changed during open")
	}
	decoder := json.NewDecoder(io.LimitReader(f, limit+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid enrollment JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing enrollment JSON")
	}
	current, err := privateInputInfo(path, limit)
	if err != nil {
		return err
	}
	retained, err := f.Stat()
	if err != nil || validatePrivateInputInfo(retained, limit) != nil || !samePrivateInput(opened, current) || !samePrivateInput(opened, retained) {
		return errors.New("enrollment input authority changed during read")
	}
	return nil
}

func (s *supervisor) desired() (enrollment.Desired, error) {
	s.desiredMu.Lock()
	defer s.desiredMu.Unlock()
	var desired enrollment.Desired
	path, err := filepath.Abs(filepath.Join(s.input, "desired.json"))
	if err != nil {
		return desired, err
	}
	info, err := privateInputInfo(path, maxDesiredBytes)
	if err != nil {
		return desired, err
	}
	// Atomic manager projections get a new inode. Avoid repeatedly decoding
	// the large native PQ public keys when no family source has changed.
	if s.desiredInfo != nil && os.SameFile(info, s.desiredInfo) && info.Mode() == s.desiredInfo.Mode() && info.Size() == s.desiredInfo.Size() && info.ModTime() == s.desiredInfo.ModTime() {
		current, err := privateInputInfo(path, maxDesiredBytes)
		if err != nil {
			return desired, err
		}
		if !samePrivateInput(info, current) {
			return desired, errors.New("enrollment input authority changed before cache reuse")
		}
		return s.desiredCache, nil
	}
	if err := readPrivateJSON(path, maxDesiredBytes, &desired); err != nil {
		return desired, err
	}
	if desired.Family != s.family {
		return desired, errors.New("desired engine family does not match this supervisor")
	}
	if err := enrollment.Validate(desired); err != nil {
		return desired, err
	}
	s.desiredInfo, s.desiredCache = info, desired
	return desired, nil
}

func (s *supervisor) statusLocked(id string, d *deviceRuntime) enrollment.DeviceStatus {
	out := enrollment.DeviceStatus{ID: id, Revision: d.revision, State: "stopped", Jobs: []enrollment.JobStatus{}, Error: d.err}
	names := make([]string, 0, len(d.jobs))
	for name := range d.jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		r := d.jobs[name]
		status := enrollment.JobStatus{ID: name, Engine: r.job.Engine, SourceSHA256: r.job.SourceSHA256, State: "stopped", Error: r.err, KeyState: r.keyState}
		if r.process != nil {
			if r.process.ownsPorts(r.job.Ports) {
				status.State, status.PID, status.StartID = "running", r.process.pid, r.process.startID
			} else {
				status.State, status.Error = "error", "owned native process or reserved listener is absent"
			}
		}
		if status.Error != "" {
			status.State = "error"
		}
		out.Jobs = append(out.Jobs, status)
		if status.State == "error" {
			out.State = "error"
		} else if status.State == "running" && out.State != "error" {
			out.State = "running"
		}
	}
	if d.enabled && len(d.jobs) == 0 {
		out.State, out.Error = "error", "enabled device has no native jobs"
	}
	if out.Error != "" {
		out.State = "error"
	}
	return out
}

func (s *supervisor) snapshot() enrollment.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := enrollment.Status{Version: enrollment.Version, Family: s.family, Devices: []enrollment.DeviceStatus{}}
	ids := make([]string, 0, len(s.devices))
	for id := range s.devices {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		status.Devices = append(status.Devices, s.statusLocked(id, s.devices[id]))
	}
	return status
}

// stopJob joins its command and all owned descendants before acknowledging stop.
func stopJob(job *jobRuntime) error {
	if job.process != nil {
		if err := job.process.stop(); err != nil {
			job.err = err.Error()
			return err
		}
	}
	job.process = nil
	job.err, job.keyState = "", ""
	if job.directory != "" {
		_ = os.RemoveAll(job.directory)
		job.directory = ""
	}
	return nil
}

func (s *supervisor) reconcile(device enrollment.Device, disconnect bool) (enrollment.DeviceStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[device.ID]
	if d == nil {
		d = &deviceRuntime{jobs: make(map[string]*jobRuntime)}
		s.devices[device.ID] = d
	}
	if device.Revision < d.revision {
		return s.statusLocked(device.ID, d), errors.New("stale enrollment revision")
	}
	d.lastAttempt = device.Revision
	if d.revision != 0 && device.Revision == d.revision {
		if device.Enabled != d.enabled || len(device.Jobs) != len(d.jobs) {
			return s.statusLocked(device.ID, d), errors.New("native desired state changed without a new device revision")
		}
		for _, job := range device.Jobs {
			if old := d.jobs[job.ID]; old == nil || old.job.SourceSHA256 != job.SourceSHA256 {
				return s.statusLocked(device.ID, d), errors.New("native source changed without a new device revision")
			}
		}
	}
	if !device.Enabled {
		var errs []error
		for _, job := range d.jobs {
			if err := stopJob(job); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) != 0 {
			d.err = "owned native process cleanup could not prove absence"
			return s.statusLocked(device.ID, d), errors.Join(errs...)
		}
		d.jobs = make(map[string]*jobRuntime)
		for _, job := range device.Jobs {
			d.jobs[job.ID] = &jobRuntime{job: job}
		}
		d.revision, d.enabled, d.err = device.Revision, false, ""
		return s.statusLocked(device.ID, d), nil
	}
	// Validate every changed native config before stopping an existing listener.
	prepared := make(map[string]*jobRuntime)
	for _, job := range device.Jobs {
		old := d.jobs[job.ID]
		if !disconnect && old != nil && old.job.SourceSHA256 == job.SourceSHA256 && old.process != nil && old.process.running() {
			continue
		}
		r, err := s.prepare(device.ID, job)
		if err != nil {
			for _, candidate := range prepared {
				_ = os.RemoveAll(candidate.directory)
			}
			d.err = err.Error()
			return s.statusLocked(device.ID, d), err
		}
		prepared[job.ID] = r
	}
	keep := make(map[string]bool)
	for _, job := range device.Jobs {
		keep[job.ID] = true
	}
	for id, old := range d.jobs {
		if !keep[id] || prepared[id] != nil {
			if err := stopJob(old); err != nil {
				for _, candidate := range prepared {
					_ = os.RemoveAll(candidate.directory)
				}
				d.err = err.Error()
				return s.statusLocked(device.ID, d), err
			}
			delete(d.jobs, id)
		}
	}
	d.revision, d.enabled, d.err = device.Revision, true, ""
	for id, r := range prepared {
		d.jobs[id] = r
	}
	for _, job := range device.Jobs {
		r := prepared[job.ID]
		if r == nil {
			continue
		}
		if err := s.start(device.ID, r); err != nil {
			r.err, d.err = err.Error(), "one or more native jobs failed to start"
			for _, candidate := range prepared {
				if candidate != r {
					_ = stopJob(candidate)
				}
			}
			return s.statusLocked(device.ID, d), err
		}
	}
	status := s.statusLocked(device.ID, d)
	if status.State != "running" {
		return status, errors.New("enrollment native jobs are not running")
	}
	return status, nil
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *supervisor) handler(token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if credential == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(credential), []byte(token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "enrollment control credential required"})
			return
		}
		if r.URL.RawQuery != "" {
			writeJSON(w, 400, map[string]string{"error": "query parameters are not accepted"})
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/status" {
			writeJSON(w, 200, s.snapshot())
			return
		}
		if r.Method != http.MethodPost || (r.URL.Path != "/v1/reconcile" && r.URL.Path != "/v1/disconnect") {
			writeJSON(w, 404, map[string]string{"error": "unknown enrollment control operation"})
			return
		}
		var request enrollment.Request
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || !enrollment.ValidDeviceID(request.DeviceID) || request.Revision == 0 {
			writeJSON(w, 400, map[string]string{"error": "invalid enrollment device request"})
			return
		}
		desired, err := s.desired()
		if err != nil {
			writeJSON(w, 409, map[string]string{"error": "desired native configuration is unavailable or invalid"})
			return
		}
		for _, device := range desired.Devices {
			if device.ID != request.DeviceID {
				continue
			}
			if device.Revision != request.Revision {
				writeJSON(w, 409, map[string]string{"error": "desired revision does not match request"})
				return
			}
			status, err := s.reconcile(device, r.URL.Path == "/v1/disconnect")
			if err != nil {
				writeJSON(w, 409, status)
			} else {
				writeJSON(w, 200, status)
			}
			return
		}
		writeJSON(w, 404, map[string]string{"error": "enrolled device is absent from this engine family"})
	})
}

func (s *supervisor) shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, device := range s.devices {
		for _, job := range device.jobs {
			if err := stopJob(job); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (s *supervisor) refresh() {
	desired, err := s.desired()
	if err != nil {
		return
	}
	seen := make(map[string]bool)
	for _, device := range desired.Devices {
		seen[device.ID] = true
		s.mu.Lock()
		current := s.devices[device.ID]
		attempted := current != nil && current.lastAttempt == device.Revision
		s.mu.Unlock()
		if !attempted {
			_, _ = s.reconcile(device, false)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, device := range s.devices {
		if seen[id] {
			continue
		}
		var stopErr error
		for _, job := range device.jobs {
			if err := stopJob(job); err != nil {
				stopErr = err
			}
		}
		if stopErr == nil {
			delete(s.devices, id)
		} else {
			device.err = "removed device still has an owned native process"
		}
	}
	for id, device := range s.devices {
		for _, job := range device.jobs {
			if job.job.Engine == "rosenpass" && job.process != nil && job.process.running() {
				if err := s.refreshKeys(id, job); err != nil {
					job.err = "Rosenpass output could not be applied to its enrolled peer"
				} else {
					job.err = ""
				}
			}
		}
	}
}

func privateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("supervisor state must be a private directory")
	}
	return os.Chmod(path, 0700)
}

func run(ctx context.Context, family, input, state string) error {
	if !enrollment.ValidFamily(family) {
		return errors.New("a fixed enrollment engine family is required")
	}
	if err := platformInit(); err != nil {
		return err
	}
	if err := privateDir(state); err != nil {
		return err
	}
	lock, err := lockState(filepath.Join(state, "supervisor.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := recoverOwnedState(state); err != nil {
		return err
	}
	s := &supervisor{family: family, input: input, state: state, devices: make(map[string]*deviceRuntime)}
	defer s.shutdown()
	var descriptor enrollment.Descriptor
	for {
		err := readPrivateJSON(filepath.Join(input, "control.json"), 4096, &descriptor)
		if err == nil {
			err = enrollment.ValidateDescriptor(descriptor, family)
		}
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	listener, err := net.Listen("tcp", descriptor.Address)
	if err != nil {
		return errors.New("persisted enrollment control port could not be bound")
	}
	server := &http.Server{Handler: s.handler(descriptor.Token), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	errors := make(chan error, 1)
	go func() { errors <- server.Serve(listener) }()
	s.refresh()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(stopCtx)
			return s.shutdown()
		case err := <-errors:
			return err
		case <-ticker.C:
			var current enrollment.Descriptor
			if readPrivateJSON(filepath.Join(input, "control.json"), 4096, &current) != nil || current != descriptor {
				_ = server.Close()
				return fmt.Errorf("%s enrollment control descriptor changed; restart required", family)
			}
			s.refresh()
		}
	}
}

func main() {
	family := flag.String("family", "", "fixed native engine family")
	input := flag.String("input", "", "family-only read-only desired/control directory")
	state := flag.String("state", "", "family-private native process state directory")
	flag.Parse()
	if *input == "" {
		*input = filepath.Join("/var/lib/router-vpn/enrollment/runtime", *family)
	}
	if *state == "" {
		*state = filepath.Join("/run/router-vpn-enrollment", *family)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, *family, *input, *state); err != nil {
		log.Fatal(err)
	}
}

// Materialized file names have already passed enrollment.Validate; no paths,
// shell snippets, executable names, or argv can be supplied by a desired job.
func materialize(directory string, job enrollment.Job) error {
	for name, encoded := range job.Files {
		body, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil {
			return errors.New("invalid native file encoding")
		}
		if err := os.WriteFile(filepath.Join(directory, name), body, 0600); err != nil {
			return err
		}
	}
	return nil
}

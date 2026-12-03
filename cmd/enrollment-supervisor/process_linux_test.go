//go:build linux

package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"router-vpn/internal/enrollment"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEnrollmentOwnedFixture(t *testing.T) {
	args := os.Args
	index := -1
	for i, v := range args {
		if v == "--enrollment-fixture" {
			index = i
			break
		}
	}
	if index < 0 {
		return
	}
	mode := args[index+1]
	if mode == "listen" {
		port := args[index+2]
		tcp, err := net.Listen("tcp4", "127.0.0.1:"+port)
		if err != nil {
			os.Exit(3)
		}
		defer tcp.Close()
		udp, err := net.ListenPacket("udp4", "127.0.0.1:"+port)
		if err != nil {
			os.Exit(4)
		}
		defer udp.Close()
		child := exec.Command(os.Args[0], "-test.run=TestEnrollmentOwnedFixture", "--", "--enrollment-fixture", "child")
		if child.Start() != nil {
			os.Exit(5)
		}
		_ = os.WriteFile("child.pid", []byte(strconv.Itoa(child.Process.Pid)), 0600)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// TERM/KILL without joining descendants, foreign listener readiness, and whole-
// family restarts all break this real-process lifecycle test.
func TestOwnedGroupDisconnectPreservesAnotherDevice(t *testing.T) {
	if err := platformInit(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	makeProcess := func(name string) (*ownedProcess, []enrollment.Port, string) {
		dir := filepath.Join(root, name)
		if err := privateDir(dir); err != nil {
			t.Fatal(err)
		}
		port, err := freeProbePort()
		if err != nil {
			t.Fatal(err)
		}
		spec := commandSpec{executable: os.Args[0], args: []string{"-test.run=TestEnrollmentOwnedFixture", "--", "--enrollment-fixture", "listen", strconv.Itoa(port)}}
		p, err := startOwned(spec, dir, filepath.Join(root, "processes"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.stop() })
		ports := []enrollment.Port{{Network: "tcp", Bind: "127.0.0.1", Port: port}, {Network: "udp", Bind: "127.0.0.1", Port: port}}
		if !waitReady(p, ports, 5*time.Second) {
			t.Fatal("fixture listener missing")
		}
		return p, ports, dir
	}
	first, ports, firstDir := makeProcess("first")
	second, secondPorts, secondDir := makeProcess("second")
	foreign := exec.Command("/bin/sleep", "60")
	foreign.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := foreign.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-foreign.Process.Pid, syscall.SIGKILL); _ = foreign.Wait() })
	if first.ownsPorts(secondPorts) {
		t.Fatal("foreign listener reported owned")
	}
	firstChild, err := os.ReadFile(filepath.Join(firstDir, "child.pid"))
	if err != nil {
		t.Fatal(err)
	}
	childPID, _ := strconv.Atoi(string(firstChild))
	job := enrollment.Job{ID: "transport", Engine: "sing-box", Config: "config.json", Files: map[string]string{"config.json": base64.StdEncoding.EncodeToString([]byte(`{"inbounds":[]}`))}}
	job.Ports = ports
	job.SourceSHA256 = enrollment.DigestJob(job)
	other := job
	other.Ports = secondPorts
	other.SourceSHA256 = enrollment.DigestJob(other)
	id1, id2 := strings.Repeat("a", 32), strings.Repeat("b", 32)
	s := &supervisor{family: "sing-box", state: root, devices: map[string]*deviceRuntime{
		id1: {revision: 1, lastAttempt: 1, enabled: true, jobs: map[string]*jobRuntime{job.ID: {job: job, directory: firstDir, process: first}}},
		id2: {revision: 1, lastAttempt: 1, enabled: true, jobs: map[string]*jobRuntime{other.ID: {job: other, directory: secondDir, process: second}}},
	}}
	unchanged, err := s.reconcile(enrollment.Device{ID: id2, Revision: 2, Enabled: true, Jobs: []enrollment.Job{other}}, false)
	if err != nil || unchanged.Jobs[0].PID != second.pid {
		t.Fatalf("unchanged native source restarted: %+v %v", unchanged, err)
	}
	altered := other
	altered.ID = "different-job"
	altered.SourceSHA256 = enrollment.DigestJob(altered)
	if _, err := s.reconcile(enrollment.Device{ID: id2, Revision: 2, Enabled: true, Jobs: []enrollment.Job{altered}}, false); err == nil || !second.running() {
		t.Fatal("a changed source reused an accepted revision or stopped its existing process")
	}
	tombstone := enrollment.Job{ID: job.ID, Engine: job.Engine, SourceSHA256: job.SourceSHA256, Ports: job.Ports}
	stopped, err := s.reconcile(enrollment.Device{ID: id1, Revision: 2, Enabled: false, Jobs: []enrollment.Job{tombstone}}, true)
	if err != nil || stopped.State != "stopped" || stopped.Jobs[0].SourceSHA256 != job.SourceSHA256 {
		t.Fatalf("disconnect: %+v %v", stopped, err)
	}
	if err := syscall.Kill(childPID, 0); err != syscall.ESRCH {
		t.Fatalf("owned descendant still present: %d %v", childPID, err)
	}
	if !second.running() {
		t.Fatal("disconnect stopped another device")
	}
	if err := syscall.Kill(foreign.Process.Pid, 0); err != nil {
		t.Fatalf("disconnect stopped a foreign process: %v", err)
	}
	if err := recoverOwnedState(root); err == nil {
		t.Fatal("live process was silently adopted after supervisor restart")
	}
	if err := second.stop(); err != nil {
		t.Fatal(err)
	}
	if err := recoverOwnedState(root); err != nil {
		t.Fatal(fmt.Errorf("dead ownership records not cleaned: %w", err))
	}
}

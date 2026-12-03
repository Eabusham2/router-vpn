//go:build linux

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"router-vpn/internal/enrollment"
)

type commandSpec struct {
	executable string
	args       []string
	env        []string
}

type ownedProcess struct {
	pid        int
	startID    string
	startTicks uint64
	done       chan struct{}
	err        error
	ledger     string
}

type processRecord struct {
	PID        int    `json:"pid"`
	StartID    string `json:"start_id"`
	StartTicks uint64 `json:"start_ticks"`
	Directory  string `json:"directory"`
}

func platformInit() error {
	// Adopt the engines' plugin descendants so cleanup can join them as well as
	// their leader. This does not expose another container's process namespace.
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0) // PR_SET_CHILD_SUBREAPER
	if errno != 0 {
		return fmt.Errorf("enable owned descendant reaping: %w", errno)
	}
	return nil
}

func lockState(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("another supervisor owns this family state")
	}
	return f, nil
}

func procInfo(pid int) (group int, ticks uint64, state string, err error) {
	body, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0, "", err
	}
	end := strings.LastIndexByte(string(body), ')')
	if end < 0 {
		return 0, 0, "", errors.New("invalid native process identity")
	}
	fields := strings.Fields(string(body)[end+1:])
	if len(fields) < 20 {
		return 0, 0, "", errors.New("incomplete native process identity")
	}
	group, err = strconv.Atoi(fields[2])
	if err != nil {
		return 0, 0, "", err
	}
	ticks, err = strconv.ParseUint(fields[19], 10, 64)
	return group, ticks, fields[0], err
}

func processIdentity(pid int) (string, uint64, error) {
	_, ticks, _, err := procInfo(pid)
	if err != nil {
		return "", 0, err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(string(boot)) + ":" + strconv.FormatUint(ticks, 10), ticks, nil
}

func startOwned(spec commandSpec, directory, ledgerRoot string) (*ownedProcess, error) {
	cmd := exec.Command(spec.executable, spec.args...)
	cmd.Dir = directory
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + directory}, spec.env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, io.Discard, io.Discard
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("pinned native executable could not be started")
	}
	identity, ticks, err := processIdentity(cmd.Process.Pid)
	if err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return nil, errors.New("native process identity could not be recorded")
	}
	p := &ownedProcess{pid: cmd.Process.Pid, startID: identity, startTicks: ticks, done: make(chan struct{})}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	if ledgerRoot != "" {
		if err := privateDir(ledgerRoot); err != nil {
			_ = p.stop()
			return nil, err
		}
		p.ledger = filepath.Join(ledgerRoot, fmt.Sprintf("%d-%d.json", p.pid, ticks))
		body, _ := json.Marshal(processRecord{PID: p.pid, StartID: p.startID, StartTicks: ticks, Directory: directory})
		if err := os.WriteFile(p.ledger, body, 0600); err != nil {
			_ = p.stop()
			return nil, err
		}
	}
	return p, nil
}

func (p *ownedProcess) running() bool {
	select {
	case <-p.done:
		return false
	default:
	}
	id, _, err := processIdentity(p.pid)
	return err == nil && id == p.startID
}

func groupMembers(group int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var members []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		g, _, _, err := procInfo(pid)
		if err == nil && g == group {
			members = append(members, pid)
		}
	}
	return members, nil
}

func (p *ownedProcess) safeGroup() error {
	group, ticks, _, err := procInfo(p.pid)
	if err == nil && (group != p.pid || ticks != p.startTicks) {
		return errors.New("owned process identity changed; refusing to signal a reused PID")
	}
	if err != nil && !os.IsNotExist(err) {
		return errors.New("owned process identity could not be verified")
	}
	members, err := groupMembers(p.pid)
	if err != nil {
		return err
	}
	for _, pid := range members {
		_, ticks, _, err := procInfo(pid)
		if err != nil && os.IsNotExist(err) {
			continue
		}
		if err != nil || ticks < p.startTicks {
			return errors.New("owned process group identity could not be verified")
		}
	}
	return nil
}

func (p *ownedProcess) reapAbsent() bool {
	select {
	case <-p.done:
		for {
			var status syscall.WaitStatus
			pid, err := syscall.Wait4(-p.pid, &status, syscall.WNOHANG, nil)
			if err != nil || pid <= 0 {
				break
			}
		}
	default:
		return false
	}
	return errors.Is(syscall.Kill(-p.pid, 0), syscall.ESRCH)
}

func (p *ownedProcess) stop() error {
	if err := p.safeGroup(); err != nil {
		return err
	}
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if err := syscall.Kill(-p.pid, signal); err != nil && !errors.Is(err, syscall.ESRCH) {
			return errors.New("owned native process group could not be signaled")
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if p.reapAbsent() {
				if p.ledger != "" {
					_ = os.Remove(p.ledger)
				}
				return nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := p.safeGroup(); err != nil {
			return err
		}
	}
	return errors.New("owned native process group remains after termination")
}

func recoverOwnedState(state string) error {
	root := filepath.Join(state, "processes")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		var record processRecord
		if entry.IsDir() || readPrivateJSON(path, 4096, &record) != nil {
			return errors.New("invalid previous native process ownership record")
		}
		id, _, err := processIdentity(record.PID)
		if err == nil && id == record.StartID {
			// A process-local restart must not adopt or kill a PID it did not
			// create. Container restart kills the private PID namespace first.
			return errors.New("previous native process is still alive; restart this enrollment container to reestablish ownership")
		}
		members, err := groupMembers(record.PID)
		if err != nil {
			return err
		}
		if len(members) != 0 {
			return errors.New("previous native group is still present; restart this enrollment container")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// Listener readiness is based on socket inodes held by this process group, so a
// preexisting unrelated listener cannot make a failed engine appear healthy.
func (p *ownedProcess) ownsPorts(ports []enrollment.Port) bool {
	if !p.running() {
		return false
	}
	members, err := groupMembers(p.pid)
	if err != nil {
		return false
	}
	inodes := make(map[string]bool)
	for _, pid := range members {
		fds, _ := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
		for _, fd := range fds {
			target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
			if err == nil && strings.HasPrefix(target, "socket:[") {
				inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
			}
		}
	}
	for _, port := range ports {
		found := false
		for _, suffix := range []string{"", "6"} {
			body, err := os.ReadFile("/proc/net/" + port.Network + suffix)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(body), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) < 10 || !inodes[fields[9]] || port.Network == "tcp" && fields[3] != "0A" {
					continue
				}
				parts := strings.Split(fields[1], ":")
				if len(parts) != 2 {
					continue
				}
				localPort, _ := strconv.ParseUint(parts[1], 16, 16)
				ip := procIP(parts[0])
				want := net.ParseIP(port.Bind)
				if int(localPort) == port.Port && ip != nil && (ip.Equal(want) || ip.IsUnspecified() && want.IsUnspecified()) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func procIP(value string) net.IP {
	body, err := hex.DecodeString(value)
	if err != nil || len(body) != 4 && len(body) != 16 {
		return nil
	}
	for offset := 0; offset < len(body); offset += 4 {
		body[offset], body[offset+1], body[offset+2], body[offset+3] = body[offset+3], body[offset+2], body[offset+1], body[offset]
	}
	return net.IP(body)
}

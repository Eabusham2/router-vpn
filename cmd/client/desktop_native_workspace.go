package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"router-vpn/internal/mobilemtu"
	"runtime"

	"router-vpn/internal/mobilemultihop"
)

// Keep a directory handle as well as its pathname. A superseding session or a
// renamed directory must never redirect a proof read, stop request or cleanup.
func captureDesktopRuntimeDirectory(launch *desktopNodeLaunch, directory string) error {
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return errors.New("native runtime workspace is not a private directory")
	}
	// Root.OpenRoot opens the child with delete sharing on Windows. Keep that
	// child handle through the identity check and eventual empty-directory
	// removal; closing it before cleanup would discard its ownership guard.
	capturePath := filepath.Clean(directory)
	parent, err := os.OpenRoot(filepath.Dir(capturePath))
	if err != nil {
		return err
	}
	defer parent.Close()
	root, err := parent.OpenRoot(filepath.Base(capturePath))
	if err != nil {
		return err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return errors.New("native runtime workspace changed while being captured")
	}
	launch.directory, launch.directoryInfo, launch.directoryRoot = directory, info, root
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		_ = root.Close()
		return err
	}
	return nil
}

func desktopExternalDirectoryCurrent(launch *desktopNodeLaunch) error {
	if launch == nil || launch.directoryInfo == nil || launch.directoryRoot == nil {
		return errors.New("native runtime has no captured private workspace identity")
	}
	current, err := os.Lstat(launch.directory)
	if err != nil || !current.IsDir() || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(current, launch.directoryInfo) {
		return errors.New("native runtime workspace was replaced; refusing another owner's files")
	}
	opened, err := launch.directoryRoot.Stat(".")
	if err != nil || !os.SameFile(opened, launch.directoryInfo) {
		return errors.New("native runtime workspace handle is no longer owned")
	}
	return nil
}

func desktopRuntimeFilename(name string) bool {
	return name != "" && filepath.Base(name) == name && name != "." && name != ".."
}

// Heartbeats are atomically replaced by the native owner. Read one complete
// opened record; a newer record may replace its name while this read finishes.
// The opened file must still be the private regular file inspected before open.
func readDesktopRuntimeFile(launch *desktopNodeLaunch, name string, limit int64) ([]byte, error) {
	if launch == nil {
		return nil, errors.New("native runtime record has no captured owner")
	}
	launch.workspaceMu.Lock()
	defer launch.workspaceMu.Unlock()
	if !desktopRuntimeFilename(name) || limit <= 0 {
		return nil, errors.New("invalid native runtime record")
	}
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 3; attempt++ {
		body, err := readDesktopRuntimeSnapshot(launch.directoryRoot, name, limit)
		if errors.Is(err, errDesktopRuntimeSnapshotChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err = desktopExternalDirectoryCurrent(launch); err != nil {
			return nil, err
		}
		return body, nil
	}
	return nil, errDesktopRuntimeSnapshotChanged
}

func readDesktopRuntimeFileContext(ctx context.Context, launch *desktopNodeLaunch, name string, limit int64) ([]byte, error) {
	if launch == nil {
		return nil, errors.New("native runtime record has no captured owner")
	}
	if err := mobilemtu.LockContext(ctx, &launch.workspaceMu); err != nil {
		return nil, err
	}
	defer launch.workspaceMu.Unlock()
	if !desktopRuntimeFilename(name) || limit <= 0 {
		return nil, errors.New("invalid native runtime record")
	}
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 3; attempt++ {
		body, err := readDesktopRuntimeSnapshot(launch.directoryRoot, name, limit)
		if errors.Is(err, errDesktopRuntimeSnapshotChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if err = desktopExternalDirectoryCurrent(launch); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return body, nil
	}
	return nil, errDesktopRuntimeSnapshotChanged
}

var errDesktopRuntimeSnapshotChanged = errors.New("native runtime record changed while opening")

func readDesktopRuntimeSnapshot(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("native runtime record is not a bounded private file")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errDesktopRuntimeSnapshotChanged
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || len(body) == 0 || int64(len(body)) > limit || int64(len(body)) != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return nil, errors.New("native runtime record changed while reading")
	}
	return body, nil
}

// Initial inputs and stop requests are immutable. O_EXCL prevents truncating a
// replacement owner's file; retries may only accept the exact existing bytes.
// The CLI ignores a not-yet-complete stop JSON record until this write finishes.
func writeDesktopRuntimeFile(launch *desktopNodeLaunch, name string, data []byte, retry bool) error {
	limit := 8 << 20
	if launch != nil && name == "node-source.json" {
		limit = mobilemultihop.NodeLaunchInputLimit
	}
	if launch != nil && name == "imported-source.json" {
		limit = mobilemultihop.ImportedLaunchInputLimit
	}
	if launch != nil && (name == "node-chain-source.json" || name == "node-chain-socks-source.json" || name == "node-chain-connect-source.json" || name == "node-chain-execution-source.json") {
		limit = mobilemultihop.NodeChainInputLimit
	}
	if launch == nil || !desktopRuntimeFilename(name) || len(data) == 0 || len(data) > limit {
		return errors.New("invalid native runtime input")
	}
	launch.workspaceMu.Lock()
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		launch.workspaceMu.Unlock()
		return err
	}
	file, err := launch.directoryRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		launch.workspaceMu.Unlock()
		if retry && errors.Is(err, os.ErrExist) {
			body, readErr := readDesktopRuntimeFile(launch, name, int64(len(data)))
			if readErr == nil && bytes.Equal(data, body) {
				return nil
			}
			return errors.New("native runtime request already has another owner or contents")
		}
		return err
	}
	info, err := file.Stat()
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	current, statErr := launch.directoryRoot.Lstat(name)
	if err == nil && (closeErr != nil || statErr != nil || info == nil || !os.SameFile(info, current) || current.Size() != int64(len(data))) {
		err = errors.New("native runtime input changed during publication")
	}
	if err == nil {
		err = desktopExternalDirectoryCurrent(launch)
	}
	launch.workspaceMu.Unlock()
	if err != nil {
		return err
	}
	body, err := readDesktopRuntimeFile(launch, name, int64(len(data)))
	if err != nil || !bytes.Equal(data, body) {
		return errors.New("native runtime input did not retain its captured contents")
	}
	return nil
}

func writeDesktopRuntimeFileContext(ctx context.Context, launch *desktopNodeLaunch, name string, data []byte, retry bool) error {
	_, err := writeDesktopRuntimeFileAdmissionContext(ctx, launch, name, data, retry)
	return err
}

// entered is false only when publication was never attempted. Once the
// original OpenFile is entered, its caller must retain uncertain ownership:
// the native child may consume a complete input before the final readback.
func writeDesktopRuntimeFileAdmissionContext(ctx context.Context, launch *desktopNodeLaunch, name string, data []byte, retry bool) (entered bool, failure error) {
	limit := 8 << 20
	if launch != nil && name == "node-source.json" {
		limit = mobilemultihop.NodeLaunchInputLimit
	}
	if launch != nil && name == "imported-source.json" {
		limit = mobilemultihop.ImportedLaunchInputLimit
	}
	if launch != nil && (name == "node-chain-source.json" || name == "node-chain-socks-source.json" || name == "node-chain-connect-source.json" || name == "node-chain-execution-source.json") {
		limit = mobilemultihop.NodeChainInputLimit
	}
	if launch == nil || !desktopRuntimeFilename(name) || len(data) == 0 || len(data) > limit {
		return false, errors.New("invalid native runtime input")
	}
	if err := mobilemtu.LockContext(ctx, &launch.workspaceMu); err != nil {
		return false, err
	}
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		launch.workspaceMu.Unlock()
		return false, err
	}
	if err := ctx.Err(); err != nil {
		launch.workspaceMu.Unlock()
		return false, err
	}
	file, err := launch.directoryRoot.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		launch.workspaceMu.Unlock()
		if retry && errors.Is(err, os.ErrExist) {
			body, readErr := readDesktopRuntimeFileContext(ctx, launch, name, int64(len(data)))
			if readErr == nil && bytes.Equal(data, body) {
				return true, nil
			}
			return true, errors.Join(readErr, errors.New("native runtime request already has another owner or contents"))
		}
		return true, err
	}
	info, err := file.Stat()
	if err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	current, statErr := launch.directoryRoot.Lstat(name)
	if err == nil && (closeErr != nil || statErr != nil || info == nil || !os.SameFile(info, current) || current.Size() != int64(len(data))) {
		err = errors.New("native runtime input changed during publication")
	}
	if err == nil {
		err = desktopExternalDirectoryCurrent(launch)
	}
	launch.workspaceMu.Unlock()
	if err != nil {
		return true, err
	}
	body, err := readDesktopRuntimeFileContext(ctx, launch, name, int64(len(data)))
	if err != nil || !bytes.Equal(data, body) {
		return true, errors.Join(err, errors.New("native runtime input did not retain its captured contents"))
	}
	return true, ctx.Err()
}

// The selected child uses an original request nonce for its immutable staged
// publications. Only these two exact producers use that staging convention.
var desktopSelectedCandidateStagingName = regexp.MustCompile(`^\.node-chain-execution-(candidate-(metadata|result)|throughput-result)\.json\.[0-9a-f]{32}\.pending$`)

func desktopRuntimeOwnedFile(name string) bool {
	switch name {
	case desktopSelectedThroughputResultFile, "node-candidate-prefix-source.json", "node-candidate-prefix-ready.json", ".node-candidate-prefix-ready.json.pending",
		"node-candidate-append-execution-ready.json", ".node-candidate-append-execution-ready.json.pending",
		"node-candidate-prefix-request.json", ".node-candidate-prefix-request.json.pending", "node-candidate-prefix-live.json", ".node-candidate-prefix-live.json.pending",
		"node-candidate-prefix-cancel.json", ".node-candidate-prefix-cancel.json.pending", "node-candidate-prefix-result.json", ".node-candidate-prefix-result.json.pending",
		"sing-box.json", "source.json", "capture.json", "proof.json", "progress.json", "stop.json", "stopped.json", "native-multihop.process.json",
		".proof.json.pending", ".progress.json.pending", ".stopped.json.pending", "mtu-request.json", "mtu-commit.json", "mtu-cancel.json", "mtu-status.json", ".mtu-status.json.pending",
		"path-request.json", "path-cancel.json", "path-status.json", ".path-status.json.pending",
		"dns-request.json", "dns-cancel.json", "dns-status.json", ".dns-status.json.pending",
		"latency-request.json", "latency-cancel.json", "latency-status.json", ".latency-status.json.pending",
		"node-source.json", "imported-source.json", "node-chain-source.json", "node-chain-socks-source.json", "node-chain-connect-source.json", "node-chain-execution-source.json", "node-protection-transfer.json", "node-protection-retired.json", ".node-protection-retired.json.pending",
		"node-physical-handoff-ready.json", ".node-physical-handoff-ready.json.pending", "node-physical-handoff-ack.json",
		"node-chain-measure-request.json", ".node-chain-measure-request.json.pending", "node-chain-measure-cancel.json", ".node-chain-measure-cancel.json.pending", "node-chain-measure-result.json", ".node-chain-measure-result.json.pending",
		"node-chain-candidate-request.json", ".node-chain-candidate-request.json.pending", "node-chain-candidate-source.json", ".node-chain-candidate-source.json.pending", "node-chain-candidate-live.json", ".node-chain-candidate-live.json.pending", "node-chain-candidate-cancel.json", ".node-chain-candidate-cancel.json.pending", "node-chain-candidate-result.json", ".node-chain-candidate-result.json.pending",
		"node-chain-typed-candidate-request.json", ".node-chain-typed-candidate-request.json.pending", "node-chain-typed-candidate-source.json", ".node-chain-typed-candidate-source.json.pending", "node-chain-typed-candidate-live.json", ".node-chain-typed-candidate-live.json.pending", "node-chain-typed-candidate-cancel.json", ".node-chain-typed-candidate-cancel.json.pending", "node-chain-typed-candidate-result.json", ".node-chain-typed-candidate-result.json.pending",
		"node-chain-execution-latency-capture.json", ".node-chain-execution-latency-capture.json.pending",
		"node-chain-execution-measure-request.json", ".node-chain-execution-measure-request.json.pending", "node-chain-execution-measure-cancel.json", ".node-chain-execution-measure-cancel.json.pending", "node-chain-execution-measure-result.json", ".node-chain-execution-measure-result.json.pending",
		desktopSelectedCandidateSourceFile, ".node-chain-execution-candidate-source.json.pending",
		desktopSelectedCandidateRequestFile, ".node-chain-execution-candidate-request.json.pending",
		desktopSelectedCandidateStartFile, ".node-chain-execution-candidate-start.json.pending",
		desktopSelectedCandidateLiveFile, ".node-chain-execution-candidate-live.json.pending",
		desktopSelectedCandidateCancelFile, ".node-chain-execution-candidate-cancel.json.pending",
		desktopSelectedCandidateMetadataFile, desktopSelectedCandidateResultFile,
		"node-chain-execution-ready.json", ".node-chain-execution-ready.json.pending",
		"node-chain-execution-adoption.json", ".node-chain-execution-adoption.json.pending",
		"node-chain-execution-last.json", ".node-chain-execution-last.json.pending",
		"node-ready.json", ".node-ready.json.pending", "node-chain-socks-ready.json", ".node-chain-socks-ready.json.pending", "node-chain-connect-ready.json", ".node-chain-connect-ready.json.pending", "node-chain-ready.json", ".node-chain-ready.json.pending",
		"node-dns-request.json", ".node-dns-request.json.pending", "node-dns-cancel.json", ".node-dns-cancel.json.pending", "node-dns-result.json", ".node-dns-result.json.pending",
		"node-journal-capture.json", "external-journal-capture.json", "external-protection-transfer.json", "external-protection-retired.json", ".external-protection-retired.json.pending",
		"node-mtu-request.json", "node-mtu-status.json", ".node-mtu-status.json.pending":
		return true
	}
	return desktopSelectedCandidateStagingName.MatchString(name)
}

// Used after the exact process has drained (or before it ever started). File
// removals are relative to the captured handle. No recursive pathname deletion
// is permitted, and unknown files are retained for explicit recovery.
func cleanupDesktopNodeLaunch(launch *desktopNodeLaunch) error {
	if launch == nil || launch.directory == "" {
		return nil
	}
	retired := false
	defer func() {
		if retired && launch.candidatePrefix != nil {
			launch.candidatePrefix.mu.Lock()
			if pending := launch.candidatePrefix.candidatePending; pending != nil {
				pending.joined.Store(true)
				launch.candidatePrefix.candidatePending = nil
			}
			launch.candidatePrefix.mu.Unlock()
		}
		if retired && launch.chain != nil {
			launch.chain.mu.Lock()
			release := launch.chain.measurementRelease
			launch.chain.measurementRelease = nil
			launch.chain.measurementOwner = nil
			if pending := launch.chain.candidatePending; pending != nil {
				pending.joined.Store(true)
				launch.chain.candidatePending = nil
			}
			launch.chain.mu.Unlock()
			if release != nil {
				release()
			}
		}
	}()
	launch.workspaceMu.Lock()
	defer launch.workspaceMu.Unlock()
	if launch.ownedNode != nil && (launch.ownedNode.attempt != nil || launch.ownedNode.process != nil) && !launch.ownedNode.retired {
		return errors.New("native workspace still owns a pending process or protection transfer")
	}
	if launch.external != nil && launch.external.windows != nil {
		owner := launch.external.windows
		owner.mu.Lock()
		pending := (owner.attempt != nil || owner.process != nil || owner.startEntered) && !owner.retired
		owner.mu.Unlock()
		if pending {
			return errors.New("native external workspace still owns its exact child or protection transfer")
		}
	}
	if err := desktopExternalDirectoryCurrent(launch); err != nil {
		return err
	}
	directory, err := launch.directoryRoot.Open(".")
	if err != nil {
		return err
	}
	entries, err := directory.ReadDir(-1)
	_ = directory.Close()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, e := launch.directoryRoot.Lstat(entry.Name())
		if e != nil || !desktopRuntimeOwnedFile(entry.Name()) || !info.Mode().IsRegular() {
			return errors.New("native workspace contains unowned files; captured workspace retained")
		}
	}
	for _, entry := range entries {
		if err := desktopExternalDirectoryCurrent(launch); err != nil {
			return err
		}
		if err := launch.directoryRoot.Remove(entry.Name()); err != nil {
			return err
		}
	}
	// The parent is opened before checking the child again; removal cannot be
	// redirected through a renamed parent or a substituted parent symlink.
	parent, err := os.OpenRoot(filepath.Dir(launch.directory))
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(launch.directory)
	info, err := parent.Lstat(name)
	if err != nil || !os.SameFile(info, launch.directoryInfo) || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("native workspace changed before final retirement")
	}
	if err = desktopExternalDirectoryCurrent(launch); err != nil {
		return err
	}
	if err = parent.Remove(name); err != nil { // Only an empty directory; never replacement contents.
		return err
	}
	err = launch.directoryRoot.Close()
	retired = err == nil
	return err
}

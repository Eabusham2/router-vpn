package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"router-vpn/internal/common"
	"strings"
	"testing"
	"time"

	"router-vpn/internal/mobiletor"
)

func envValueForTest(env []string, key string) (string, int) {
	prefix := key + "="
	value := ""
	count := 0
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			value = strings.TrimPrefix(item, prefix)
			count++
		}
	}
	return value, count
}

func TestProtectedStopAndCapturedRestore(t *testing.T) {
	t.Run("private-capture-retains-original-owner-and-source", func(t *testing.T) {
		profile := common.RouterProfile{ID: "saved-ss", NodeKind: "external", Name: "Private import", Endpoint: "192.0.2.41", DNSMode: "rescue",
			External: &common.ExternalNodeConfig{Protocol: "shadowsocks", ExpectedPublicIP: "192.0.2.41",
				Shadowsocks: &common.ExternalShadowsocksConfig{Server: "192.0.2.41", Port: 443, Method: "2022-blake3-aes-128-gcm", Password: base64.StdEncoding.EncodeToString(make([]byte, 16))}}}
		if err := common.NormalizeRouterProfile(&profile); err != nil {
			t.Fatal(err)
		}
		ownerDone := make(chan struct{})
		owner := &ownedDesktopController{processID: 1, callerUID: 1, accessToken: strings.Repeat("a", 64), ownerToken: strings.Repeat("b", 32), ownerDone: ownerDone}
		a := &app{localController: owner, profiles: common.RouterProfileStore{SelectedID: profile.ID, Profiles: []common.RouterProfile{cloneRouterProfile(profile)}}, state: state{Phase: "off"}}
		revision, err := a.candidateCatalogRevisionLocked()
		if err != nil {
			t.Fatal(err)
		}
		body := func(rev, token string) string {
			b, _ := json.Marshal(map[string]string{"profile_id": profile.ID, "expected_catalog_revision": rev, "expected_profile_token": token})
			return string(b)
		}
		originalBody := body(revision, publicProfileToken(profile))
		call := func(text string, authenticate bool, ctx context.Context) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8788/api/external-profile/export-private-capture", strings.NewReader(text)).WithContext(ctx)
			r.RemoteAddr = "127.0.0.1:12345"
			r.URL.Scheme = ""
			r.URL.Host = ""
			r.Header.Set("Authorization", "Bearer "+owner.accessToken)
			w := httptest.NewRecorder()
			if authenticate {
				owner.handler(http.HandlerFunc(a.exportPrivateImportedCapture)).ServeHTTP(w, r)
			} else {
				a.exportPrivateImportedCapture(w, r)
			}
			return w
		}
		check := func(text string, want int) *httptest.ResponseRecorder {
			t.Helper()
			w := call(text, true, context.Background())
			if w.Code != want {
				t.Fatalf("private capture HTTP %d, want %d", w.Code, want)
			}
			return w
		}
		if w := call(originalBody, false, context.Background()); w.Code != http.StatusForbidden {
			t.Fatal("unowned route exported credentials")
		}
		raw, err := compilePrivateImportedCapture(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		var exported map[string]string
		if json.Unmarshal(raw, &exported) != nil || len(exported) != 2 || exported["config"] == "" || exported["capture"] == "" {
			t.Fatal("private two-string contract changed")
		}
		config, capture, _, err := desktopImportedEntrySource(context.Background(), profile, nil)
		if err != nil || exported["config"] != config || exported["capture"] != capture {
			t.Fatal("export replaced the original compiler strings")
		}
		for _, bad := range []string{
			`{}`, `null`, originalBody + `{}`, strings.Replace(originalBody, `"profile_id"`, `"PROFILE_ID"`, 1),
			strings.Replace(originalBody, `"profile_id":"saved-ss"`, `"profile_id":null`, 1),
			strings.TrimSuffix(originalBody, "}") + `,"path":"/tmp/private"}`,
			strings.TrimSuffix(originalBody, "}") + `,"profile_id":"saved-ss"}`,
		} {
			check(bad, http.StatusBadRequest)
		}
		a.state.Connected = true
		check(originalBody, http.StatusConflict)
		a.state.Connected = false
		a.state.Phase = "starting"
		check(originalBody, http.StatusConflict)
		a.state.Phase = "off"
		a.operationMu.Lock()
		check(originalBody, http.StatusConflict)
		a.operationMu.Unlock()
		a.profileLoad = &connectionProfileLoadTransaction{}
		check(originalBody, http.StatusConflict)
		a.profileLoad = nil
		a.profiles.Profiles[0].External.Shadowsocks.Password = base64.StdEncoding.EncodeToString([]byte("changed-fixture!"))
		_, _ = a.candidateCatalogRevisionLocked()
		a.profiles.Profiles[0] = cloneRouterProfile(profile)
		_, _ = a.candidateCatalogRevisionLocked()
		q, err := decodePrivateImportedCaptureRequest(strings.NewReader(originalBody))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.privateImportedCaptureProfileLocked(q); err == nil {
			t.Fatal("A -> B -> A restored an old catalog epoch")
		}
		fresh, _ := a.candidateCatalogRevisionLocked()
		q.CatalogRevision = fresh
		q.ProfileToken = strings.Repeat("f", 64)
		if _, err := a.privateImportedCaptureProfileLocked(q); err == nil {
			t.Fatal("wrong source token was accepted")
		}
		q.ProfileToken = publicProfileToken(profile)
		if _, err := a.privateImportedCaptureProfileLocked(q); err != nil {
			t.Fatal("unchanged original capture was rejected")
		}
		for _, mutate := range []func(*common.RouterProfile){
			func(p *common.RouterProfile) {
				p.Endpoint = "proxy.example"
				p.External.Shadowsocks.Server = p.Endpoint
			},
			func(p *common.RouterProfile) { p.External.Shadowsocks.Method = "aes-128-gcm" },
			func(p *common.RouterProfile) { p.External.Shadowsocks.Password = "secret-must-not-leak" },
			func(p *common.RouterProfile) { p.StartLayer = "aes" },
			func(p *common.RouterProfile) { p.NodeProofID = strings.Repeat("1", 64) },
		} {
			changed := cloneRouterProfile(profile)
			mutate(&changed)
			if _, err := compilePrivateImportedCapture(context.Background(), changed); err == nil {
				t.Fatal("unsupported source exported")
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if w := call(body(fresh, publicProfileToken(profile)), true, ctx); w.Code == http.StatusOK {
			t.Fatal("cancelled export produced private output")
		}
		close(ownerDone)
		if w := call(body(fresh, publicProfileToken(profile)), true, context.Background()); w.Code == http.StatusOK {
			t.Fatal("retired owner exported private output")
		}
	})
	t.Setenv(killSwitchHoldEnv, "stale")
	a := &app{}
	if value, count := envValueForTest(a.stopCommandEnv(false), killSwitchHoldEnv); value != "0" || count != 1 {
		t.Fatal("manual stop retained a stale protection hold")
	}
	if value, count := envValueForTest(a.stopCommandEnv(true), killSwitchHoldEnv); value != "1" || count != 1 {
		t.Fatal("transition stop did not retain protection")
	}
	t.Run("running-protection-keeps-original-target", func(t *testing.T) {
		target := mobiletor.DesktopWindowsProtectionTarget{
			Capture: mobiletor.DesktopSocketCapture{SessionID: strings.Repeat("1", 32), SourceSHA256: strings.Repeat("2", 64), NetworkID: strings.Repeat("3", 32)},
			Policy:  "on-connect", BaselineSHA256: strings.Repeat("4", 64),
		}
		attempt := &desktopNodeProtectionAttempt{prepared: &target}
		observed := 0
		slot := &desktopNodeProtectionSlot{active: attempt, generation: 7,
			backend: desktopNodeProtectionBackend{
				prepared: func(context.Context, mobiletor.DesktopWindowsProtectionTarget) error {
					t.Fatal("running health reused the closed pre-TUN handoff observer")
					return nil
				},
				running: func(ctx context.Context, actual mobiletor.DesktopWindowsProtectionTarget) error {
					observed++
					if actual != target {
						t.Fatal("running observation replaced the accepted native target")
					}
					return ctx.Err()
				},
			}}
		if err := slot.observeRunning(context.Background(), attempt, 7, target); err != nil || observed != 1 {
			t.Fatalf("original running protection was not observed: %v", err)
		}
		changed := target
		changed.BaselineSHA256 = strings.Repeat("5", 64)
		if slot.observeRunning(context.Background(), attempt, 8, target) == nil ||
			slot.observeRunning(context.Background(), &desktopNodeProtectionAttempt{prepared: &target}, 7, target) == nil ||
			slot.observeRunning(context.Background(), attempt, 7, changed) == nil || observed != 1 {
			t.Fatal("a changed generation, native attempt or baseline reached the running observer")
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if !errors.Is(slot.observeRunning(cancelled, attempt, 7, target), context.Canceled) || observed != 1 {
			t.Fatal("cancelled health entered the native running observer")
		}
		failure := errors.New("native baseline changed")
		slot.backend.running = func(context.Context, mobiletor.DesktopWindowsProtectionTarget) error { return failure }
		if !errors.Is(slot.observeRunning(context.Background(), attempt, 7, target), failure) {
			t.Fatal("running health discarded the native ownership failure")
		}
		slot.backend.running = nil
		if slot.observeRunning(context.Background(), attempt, 7, target) == nil {
			t.Fatal("running health fell back to the prepared handoff reader")
		}
	})

	for _, mode := range []string{"wg-pq", "naive-h3"} {
		t.Run(mode, func(t *testing.T) {
			launch := &desktopNodeLaunch{profileID: "home", mode: mode, mtuSession: strings.Repeat("1", 32)}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := captureDesktopRuntimeDirectory(launch, dir); err != nil {
				t.Fatal(err)
			}
			defer launch.directoryRoot.Close()
			write := func(name string, value any) {
				t.Helper()
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			graph := json.RawMessage(`{"inbounds":[{"type":"tun","mtu":1400}],"route":{"final":"original"}}`)
			launch.configSHA256 = fmt.Sprintf("%x", sha256.Sum256(graph))
			write("sing-box.json", graph)
			write("capture.json", map[string]any{"schema": 1, "profile_id": "home", "mode": mode, "config_sha256": launch.configSHA256})
			live := desktopNodeMTURecord{Schema: 1, Session: launch.mtuSession, Config: launch.configSHA256, Path: strings.Repeat("2", 64),
				Index: 7, Reader: 1, Interface: "router-vpn", MTU: 1340, Heartbeat: time.Now().UnixMilli()}
			write("node-mtu-status.json", live)
			var plan speedLabRestorePlan
			if err := plan.captureWrapper(context.Background(), launch); err != nil {
				t.Fatal(err)
			}
			defer clearSpeedLabRestorePlan(plan)
			wantBudget := 25 * time.Second
			if mode == "wg-pq" {
				wantBudget += 30 * time.Second
			}
			budget, err := desktopNodeReadyBudget(plan.native)
			if err != nil || budget != wantBudget {
				t.Fatalf("captured %s readiness budget is %s, want %s: %v", mode, budget, wantBudget, err)
			}
			var saved struct {
				Inbounds []struct {
					Type string
					MTU  int
				}
				Route struct{ Final string }
			}
			if err := json.Unmarshal(plan.native.config, &saved); err != nil {
				t.Fatal(err)
			}
			if plan.wrapperMTU != 1340 || plan.native.mode != mode || saved.Route.Final != "original" ||
				len(saved.Inbounds) != 1 || saved.Inbounds[0].Type != "tun" || saved.Inbounds[0].MTU != 1340 {
				t.Fatal("restore changed the captured route or TUN", plan.native.mode, plan.wrapperMTU)
			}
			live.Config = strings.Repeat("f", 64)
			write("node-mtu-status.json", live)
			var stale speedLabRestorePlan
			if err := stale.captureWrapper(context.Background(), launch); err == nil || stale.native != nil {
				t.Fatal("a different runtime supplied the restore MTU")
			}
		})
	}
}

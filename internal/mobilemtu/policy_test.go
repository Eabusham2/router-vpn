package mobilemtu

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func encoded(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// A retained interface fixture lets cancellation cross a completed native
// mutation while the ordinary authenticated node proof still uses real HTTP.
type rawMTUFixture struct {
	mu      sync.Mutex
	state   State
	address string
	changed chan struct{}
}

func (f *rawMTUFixture) Capture() (State, error) { return f.CaptureContext(context.Background()) }
func (f *rawMTUFixture) CaptureContext(ctx context.Context) (State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state, ctx.Err()
}
func (f *rawMTUFixture) ChangeMTU(ctx context.Context, expected State, mtu int) (State, error) {
	f.mu.Lock()
	if f.state != expected {
		f.mu.Unlock()
		return State{}, errors.New("wrong interface")
	}
	f.state.MTU = mtu
	state := f.state
	f.mu.Unlock()
	if mtu != 1280 {
		close(f.changed)
		<-ctx.Done()
	}
	return state, ctx.Err()
}
func (f *rawMTUFixture) DialThroughTunnel(ctx context.Context, expected State, network, address string) (net.Conn, error) {
	state, err := f.CaptureContext(ctx)
	if err != nil || state != expected || address != "10.77.0.1:8787" || network != "tcp" {
		return nil, errors.New("no owned fixture lane")
	}
	return (&net.Dialer{}).DialContext(ctx, network, f.address)
}

func TestRawMTUCancellationRestoresCapturedInterface(t *testing.T) {
	proof := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "node_id": proof, "proof": "router-vpn-private-agent-v1"})
	}))
	defer server.Close()
	original := State{Session: "original-session", Path: "original-network", Interface: "original-reader", MTU: 1280}
	owner := &rawMTUFixture{state: original, address: strings.TrimPrefix(server.URL, "http://"), changed: make(chan struct{})}
	profile := encoded(map[string]any{"id": "home", "node_proof_id": proof, "router_api": "http://10.77.0.1:8787", "api_token": "fixture-token", "socks_host": "10.77.0.1", "mtu_policy": "auto"})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	controller, err := NewWireGuardContext(ctx, owner, strings.Repeat("b", 64), profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	request := strings.Repeat("c", 32)
	done := make(chan error, 1)
	go func() { done <- controller.RunContext(ctx, request, true) }()
	select {
	case <-owner.changed:
	case <-ctx.Done():
		t.Fatal("no real MTU candidate was applied")
	}
	controller.Cancel(request)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled measurement was adopted")
		}
	case <-ctx.Done():
		t.Fatal("cancelled interface did not drain")
	}
	actual, err := owner.CaptureContext(ctx)
	var status Status
	if err != nil || actual != original || json.Unmarshal([]byte(controller.StatusJSON()), &status) != nil ||
		!status.Restored || status.Measured || status.Running || !status.Complete || status.EffectiveMTU != original.MTU {
		t.Fatal("cancellation did not restore the exact unmeasured interface", actual, status, err)
	}
}

func TestMTUPlanPreservesOriginalNestedRoute(t *testing.T) {
	graph := map[string]any{
		"inbounds":  []any{map[string]any{"type": "tun", "tag": "tun-in", "address": []string{"172.29.94.1/30", "fd29:94::1/126"}, "auto_route": true, "strict_route": true, "mtu": 1380}},
		"outbounds": []any{},
		"endpoints": []any{
			map[string]any{"type": "wireguard", "tag": "proxy", "mtu": 1420, "detour": "entry-wg", "private_key": "captured-final-key", "peers": []any{map[string]any{"address": "192.0.2.2"}}},
			map[string]any{"type": "routervpn-amneziawg", "tag": "entry-wg", "mtu": 1500, "private_key": "captured-entry-key", "amnezia": map[string]any{"s4": "32"}},
		},
		"route": map[string]any{"final": "proxy", "rules": []any{map[string]any{"protocol": "dns", "action": "hijack-dns"}}},
		"dns":   map[string]any{"final": "selected", "servers": []any{map[string]any{"type": "tls", "tag": "selected", "server": "192.0.2.53", "detour": "proxy"}}},
	}
	before := encoded(graph)
	plan, err := NewPlan(before, 1380)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Original != 1380 || plan.Ceiling != 1420 || plan.TunTag != "tun-in" {
		t.Fatal("lost original tunnel or nested packet ceiling", plan)
	}
	candidates := plan.Candidates(1500)
	if len(candidates) == 0 || len(candidates) > 5 {
		t.Fatal("unbounded or empty candidate plan")
	}
	changed := false
	for _, mtu := range candidates {
		changed = changed || mtu != plan.Original
		output, err := plan.Config(mtu)
		if err != nil || mtu > plan.Ceiling {
			t.Fatal("unsafe candidate", mtu, err)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(output), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["inbounds"].([]any)[0].(map[string]any)["mtu"] != float64(mtu) {
			t.Fatal("MTU was not applied to the owned TUN")
		}
		for _, key := range []string{"endpoints", "outbounds", "route", "dns"} {
			if encoded(parsed[key]) != encoded(graph[key]) {
				t.Fatal("MTU changed captured route or credentials", key)
			}
		}
	}
	if !changed {
		t.Fatal("no changed MTU candidate was exercised")
	}
	if restored, err := plan.Config(1380); err != nil || restored != before {
		t.Fatal("rollback did not retain exact original bytes")
	}
	if _, err := plan.Config(1421); err == nil {
		t.Fatal("candidate escaped captured packet ceiling")
	}
	profile, err := ReadProfile(encoded(map[string]any{
		"id": "home", "node_kind": "router-vpn", "node_proof_id": strings.Repeat("a", 64),
		"router_api": "http://10.77.0.1:8787", "api_token": "fixture-private-token",
		"daita_host": "10.77.0.1", "daita_port": 45999, "socks_host": "10.77.0.1", "mtu_policy": "auto",
	}))
	if err != nil {
		t.Fatal(err)
	}
	raw := wireGuardPlanner(strings.Repeat("b", 64))
	rawPlan, err := raw.PlanForMTU(raw.source(1280), 1280)
	if err != nil {
		t.Fatal(err)
	}
	trial, err := rawPlan.Config(1400)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := raw.PlanForMTU(trial, 1400)
	if err != nil {
		t.Fatal(err)
	}
	if restored, err := successor.Config(1280); err != nil || restored != raw.source(1280) {
		t.Fatal("raw rollback lost the captured adapter configuration", err)
	}
	if _, err := raw.PlanForMTU(trial, 1280); err == nil {
		t.Fatal("raw trial accepted a mismatched live readback")
	}
	if _, err := wireGuardPlanner(strings.Repeat("c", 64)).PlanForMTU(trial, 1400); err == nil {
		t.Fatal("raw trial accepted another configuration")
	}
	key := plan.PathKey(profile, "Wi-Fi A")
	if key == plan.PathKey(profile, "Wi-Fi B") || strings.Contains(key, profile.Token) {
		t.Fatal("cache identity lost the original path or exposed credentials")
	}
	graph["endpoints"].([]any)[1].(map[string]any)["mtu"] = 1280
	if _, err := NewPlan(encoded(graph), 1380); err == nil {
		t.Fatal("smaller predecessor ceiling was ignored")
	}
}

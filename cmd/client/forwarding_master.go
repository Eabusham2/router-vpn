package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"router-vpn/internal/common"
)

const desktopForwardingMasterPath = "/api/forwarding/master"
const desktopForwardingMasterMaxResponse = 64 * 1024

type desktopForwardingMasterReply struct {
	OK      bool   `json:"ok"`
	Enabled *bool  `json:"enabled"`
	Peer    string `json:"peer,omitempty"`
	Proof   string `json:"proof,omitempty"`
}

// Bind a displayed control to the original proved session and its frozen route.
// A new connection to the same node has a distinct session ID.
func (a *app) forwardingPathToken(profile common.RouterProfile, st state) (string, error) {
	sessionID := sessionTrackerFor(a).snapshot(0).ID
	if err := validateActiveTelemetryPath(a, profile, st, sessionID); err != nil {
		return "", err
	}
	var route string
	if st.Mode == "multihop" {
		graph, ok := getActiveMultihopGraph(a)
		route = graph.mapRouteID()
		if !ok || route == "" || graph.ExitID != profile.ID {
			return "", errors.New("forwarding master lost the proved ordered route")
		}
	}
	fields := []string{"routervpn-forwarding-master-v1", sessionID, profile.ID, activeTelemetryPathToken(st), liveMeasurementProfileToken(profile), route}
	raw, err := json.Marshal(fields)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func registerForwardingMasterRoute(h *http.ServeMux, a *app) {
	h.HandleFunc(desktopForwardingMasterPath, a.forwardingMaster)
}

func (a *app) forwardingMaster(w http.ResponseWriter, r *http.Request) {
	a.forwardingAction(w, r, desktopForwardingMasterPath)
}

func (a *app) forwardingAction(w http.ResponseWriter, r *http.Request, path string) {
	master := path == desktopForwardingMasterPath
	if master && r.Method != http.MethodGet && r.Method != http.MethodPut || !master && r.Method != http.MethodPost {
		allow := "POST"
		if master {
			allow = "GET, PUT"
		}
		w.Header().Set("Allow", allow)
		http.Error(w, allow+" only", http.StatusMethodNotAllowed)
		return
	}

	release, guardErr := a.beginNodeBoundOperation()
	if guardErr != nil {
		http.Error(w, guardErr.Error(), http.StatusConflict)
		return
	}
	defer release()

	profile, st, err := activeLatencyTarget(a)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !st.Connected || strings.EqualFold(strings.TrimSpace(profile.NodeKind), "external") || profile.External != nil {
		http.Error(w, "connect a AI-Board-VPN home-node path before changing forwarding", http.StatusConflict)
		return
	}
	base, err := validatedPrivateRouterAPI(profile.RouterAPI)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	token := strings.TrimSpace(profile.APIToken)
	if token == "" {
		http.Error(w, "active AI-Board-VPN node has no private router-agent token", http.StatusConflict)
		return
	}

	var displayedRouter, displayedPath string
	var requested *bool
	var rule common.ForwardRequest
	if r.Method != http.MethodGet {
		var body struct {
			Enabled   *bool  `json:"enabled"`
			RouterID  string `json:"router_id"`
			PathToken string `json:"path_token"`
			common.ForwardRequest
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil || dec.Decode(&struct{}{}) != io.EOF || master && body.Enabled == nil || body.RouterID == "" || body.PathToken == "" {
			http.Error(w, "an explicit state and original displayed router and path are required", http.StatusBadRequest)
			return
		}
		displayedRouter, displayedPath = body.RouterID, body.PathToken
		requested = body.Enabled
		rule = body.ForwardRequest
		if master && (rule != (common.ForwardRequest{})) || !master && body.Enabled != nil || rule.DMZ {
			http.Error(w, "explicit peer rules and forwarding master are separate; Protected DMZ requires Setup Center administrator authentication", http.StatusBadRequest)
			return
		}
		if path == "/api/forward" && (rule.Protocol != "tcp" && rule.Protocol != "udp" && rule.Protocol != "both" || rule.From < 1 || rule.To < rule.From || rule.To > 65535 || rule.To-rule.From > 4096 || rule.TargetPort < 0 || rule.TargetPort > 65535 || rule.TargetPort != 0 && rule.From != rule.To) {
			http.Error(w, "choose TCP, UDP or both; ports 1–65535, at most 4097 ports; target 0 preserves a range", http.StatusBadRequest)
			return
		}
		if path == "/api/forward/clear" && rule != (common.ForwardRequest{}) {
			http.Error(w, "Clear accepts only the original router and path", http.StatusBadRequest)
			return
		}
	}

	pathToken, err := a.forwardingPathToken(profile, st)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if r.Method != http.MethodGet && (displayedRouter != profile.ID || displayedPath != pathToken) {
		http.Error(w, "the displayed forwarding control belongs to a different connection", http.StatusConflict)
		return
	}

	method := http.MethodGet
	var payload io.Reader
	if requested != nil {
		method = http.MethodPut
		raw, _ := json.Marshal(map[string]bool{"enabled": *requested})
		payload = bytes.NewReader(raw)
	} else if !master {
		method = http.MethodPost
		raw := []byte("{}")
		if path == "/api/forward" {
			raw, _ = json.Marshal(rule)
		}
		payload = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(r.Context(), method, base+path, payload)
	if err != nil {
		http.Error(w, "could not create forwarding request", http.StatusInternalServerError)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   6 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("forwarding redirects are not allowed")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "active private router-agent forwarding request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, desktopForwardingMasterMaxResponse+1))
	if err != nil || len(body) > desktopForwardingMasterMaxResponse {
		http.Error(w, "forwarding response is invalid", http.StatusBadGateway)
		return
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		http.Error(w, fmt.Sprintf("private router-agent returned HTTP %d: %s", resp.StatusCode, msg), http.StatusBadGateway)
		return
	}
	var remote desktopForwardingMasterReply
	if err := json.Unmarshal(body, &remote); err != nil || !remote.OK || master && remote.Enabled == nil {
		http.Error(w, "forwarding response could not be verified", http.StatusBadGateway)
		return
	}
	if requested != nil && *remote.Enabled != *requested {
		http.Error(w, "forwarding master did not reach the requested state", http.StatusBadGateway)
		return
	}

	// Re-check that the active graph did not change while the mutation was in flight.
	after, err := a.forwardingPathToken(profile, st)
	if err != nil || after != pathToken {
		http.Error(w, "active AI-Board-VPN graph changed while forwarding was being verified", http.StatusConflict)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	reply := map[string]any{
		"ok":         true,
		"path_token": pathToken,
		"router_id":  profile.ID,
		"name":       profile.Name,
		"proof":      "active desktop AI-Board-VPN graph -> authenticated private router-agent forwarding master; Setup Center admin token remains server-side",
	}
	if master {
		reply["enabled"] = *remote.Enabled
	} else {
		reply["action"] = path
		reply["proof"] = "authenticated private router-agent accepted the peer-owned operation; off-LAN reachability is not implied"
		if path == "/api/forward" {
			reply["rule"] = rule
		}
	}
	_ = json.NewEncoder(w).Encode(reply)
}

func validatedPrivateRouterAPI(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("active AI-Board-VPN node has no private router API")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("active AI-Board-VPN private router API is invalid")
	}
	host := strings.TrimSpace(u.Hostname())
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
		return "", errors.New("active AI-Board-VPN router API must be a literal private/local IP")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("active AI-Board-VPN router API must not contain a path")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

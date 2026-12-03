package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"router-vpn/internal/mobilemultihop"
	"router-vpn/internal/multihoprelay"
	"time"
)

const multihopRelayPath = "/api/multihop/lease"
const multihopRelayConfig = "/etc/router-vpn/multihop-relays.json"

var relayExternalDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var relayExternalAttempt = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (s *server) initializeMultihopRelay() error {
	path := getenv("ROUTER_VPN_MULTIHOP_CONFIG", multihopRelayConfig)
	cfg, err := readRelayRegistry(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("private multihop relay configuration could not be read safely")
	}
	if cfg.FirstPort < 26240 || cfg.LastPort > 26271 {
		return errors.New("relay listener ports must use the reserved 26240..26271 pool")
	}
	host, err := netip.ParseAddr(cfg.ListenIP)
	if err != nil {
		return errors.New("invalid relay listen IP")
	}
	covered := false
	for _, n := range s.nets {
		p, e := netip.ParsePrefix(n.String())
		if e == nil && p.Contains(host) {
			covered = true
		}
	}
	if !covered {
		return errors.New("relay listen IP must belong to the configured tunnel ranges")
	}
	runner, err := installedRelayRunner(cfg, s.cfg.NodeID)
	if err != nil {
		return err
	}
	manager, err := multihoprelay.New(cfg, s.cfg.NodeID, runner)
	if err != nil {
		return err
	}
	s.relay = manager
	enrollmentRelayOwner.Lock()
	enrollmentRelayOwner.manager = manager
	enrollmentRelayOwner.Unlock()
	// The dedicated range is reserved both here and in the persisted startup
	// augmentation, including for the independent Protected-DMZ administrator.
	for port := 26240; port <= 26271; port++ {
		s.cfg.ReservedPorts = append(s.cfg.ReservedPorts, port)
	}
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			_ = manager.Sweep(context.Background())
		}
	}()
	return nil
}
func decodeRelayRequest(body io.Reader) (multihoprelay.Request, error) {
	var q multihoprelay.Request
	d := json.NewDecoder(body)
	bad := errors.New("expected one exact relay request")
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return q, bad
	}
	fields := map[string]string{}
	seen := map[string]bool{}
	port := 0
	var packetExpires *int64
	for d.More() {
		key, e := d.Token()
		name, ok := key.(string)
		if e != nil || !ok {
			return q, bad
		}
		if seen[name] {
			return q, bad
		}
		seen[name] = true
		if name == "external_expires_at" {
			if d.Decode(&packetExpires) != nil || packetExpires == nil || *packetExpires <= 0 {
				return q, bad
			}
			continue
		}
		if name == "listen_port" {
			if d.Decode(&port) != nil || port < 26240 || port > 26271 {
				return q, bad
			}
			continue
		}
		switch name {
		case "session_id", "entry_node_id", "exit_id", "exit_mode", "exit_start_layer", "listener_username", "listener_password", "expected_packet_public_key", "expected_pq_client_identity", "external_fingerprint", "external_authentication", "external_epoch", "external_peer", "external_attempt":
		default:
			return q, bad
		}
		var value *string
		if d.Decode(&value) != nil || value == nil || len(*value) == 0 || len(*value) > 128 {
			return q, bad
		}
		fields[name] = *value
	}
	if end, e := d.Token(); e != nil || end != json.Delim('}') {
		return q, bad
	}
	if _, e := d.Token(); e != io.EOF {
		return q, bad
	}
	for _, key := range []string{"session_id", "entry_node_id", "exit_id", "exit_mode"} {
		if fields[key] == "" {
			return q, bad
		}
	}
	if seen["exit_start_layer"] && !multihoprelay.ValidLayerMode(fields["exit_start_layer"]) {
		return q, bad
	}
	// Listener credentials are an all-or-nothing proposal. An optional layer
	// adds no executable/configuration input and does not change this contract.
	if seen["listen_port"] != seen["listener_username"] || seen["listen_port"] != seen["listener_password"] {
		return q, bad
	}
	// External authentication is an exact pair, bound to this captured listener
	// and session. Preserve both fields for the manager's private credential check;
	// neither field grants a Router node identity or supplies a transport.
	if seen["external_fingerprint"] != seen["external_authentication"] || seen["external_fingerprint"] &&
		(!relayExternalDigest.MatchString(fields["external_fingerprint"]) || !relayExternalDigest.MatchString(fields["external_authentication"])) {
		return q, bad
	}
	packet := seen["external_fingerprint"] || multihoprelay.ExternalIndependentMode(fields["exit_mode"])
	if packet && !seen["external_epoch"] && !seen["external_peer"] && !seen["external_expires_at"] && !seen["external_attempt"] {
		return q, multihoprelay.ErrExternalUpgradeRequired
	}
	for _, key := range []string{"external_epoch", "external_peer", "external_expires_at", "external_attempt"} {
		if seen[key] != packet {
			return q, bad
		}
	}
	var expires int64
	if packet {
		if !seen["external_fingerprint"] || !seen["listen_port"] || packetExpires == nil || !relayExternalAttempt.MatchString(fields["external_attempt"]) {
			return q, bad
		}
		expires = *packetExpires
		if (multihoprelay.ExternalPacketChallenge{Epoch: fields["external_epoch"], Peer: fields["external_peer"], ExpiresAt: expires}).Validate() != nil {
			return q, bad
		}
	}
	q = multihoprelay.Request{
		Port: port, Username: fields["listener_username"], Password: fields["listener_password"],
		SessionID: fields["session_id"], EntryNodeID: fields["entry_node_id"], ExitID: fields["exit_id"], ExitMode: fields["exit_mode"], ExitStartLayer: fields["exit_start_layer"],
		ExpectedPacketPublicKey:  fields["expected_packet_public_key"],
		ExpectedPQClientIdentity: fields["expected_pq_client_identity"],
		ExternalFingerprint:      fields["external_fingerprint"], ExternalAuthentication: fields["external_authentication"],
		ExternalEpoch: fields["external_epoch"], ExternalPeer: fields["external_peer"], ExternalExpiresAt: expires, ExternalAttempt: fields["external_attempt"],
	}
	return q, nil
}
func registerMultihopRelayRoute(h *http.ServeMux, s *server) {
	h.HandleFunc(mobilemultihop.NodeChainEnrollmentPath, s.multihopEnrollment)
	h.HandleFunc(multihopRelayPath, s.multihopRelay)
	h.HandleFunc(multihopTorLeasePath, s.multihopTorLease)
	h.HandleFunc(multihopNodeChainLeasePath, s.multihopNodeChainLease)
	h.HandleFunc(multihopNodeChainCandidatePath, s.multihopNodeChainCandidate)
	h.HandleFunc(multihopNodeChainPrefixLeasePath, s.multihopNodeChainPrefixLease)
	h.HandleFunc(multihopNodeChainPrefixCandidatePath, s.multihopNodeChainPrefixCandidate)
	h.HandleFunc(multihopNodeChainPrefixSelectionPath, s.multihopNodeChainPrefixSelection)
}
func (s *server) multihopRelay(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodPut && r.Method != http.MethodDelete && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, PUT, DELETE, POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	ip, err := s.authorized(r)
	if err != nil {
		http.Error(w, "authenticated tunnel peer required", 403)
		return
	}
	if s.relay == nil {
		http.Error(w, "server-side multihop has no provisioned exit registry", 503)
		return
	}
	peer, err := netip.ParseAddr(ip.String())
	if err != nil {
		http.Error(w, "invalid peer", 403)
		return
	}
	if r.Method == http.MethodGet {
		result := map[string]any{"node_id": s.cfg.NodeID, "execution": "server", "exits": s.relay.Available()}
		if r.URL.RawQuery != "" {
			// Preserve the exact catalog shape for existing strict native clients.
			// Current external clients explicitly request a fresh peer-bound
			// challenge. The historical query name preserves its wire contract.
			if r.URL.RawQuery != "external_packet=1" {
				http.Error(w, "invalid capability query", 400)
				return
			}
			challenge, err := s.relay.PacketChallenge(peer)
			if err != nil {
				http.Error(w, "relay unavailable", 503)
				return
			}
			result["external_packet_challenge"] = challenge
		}
		_ = json.NewEncoder(w).Encode(result)
		return
	}
	q, err := decodeRelayRequest(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		if errors.Is(err, multihoprelay.ErrExternalUpgradeRequired) {
			http.Error(w, multihoprelay.ErrExternalUpgradeRequired.Error(), 400)
			return
		}
		http.Error(w, "invalid relay request", 400)
		return
	}
	budget := 8 * time.Second
	if r.Method == http.MethodPut {
		budget = multihoprelay.AcquisitionTimeout(q.ExitMode)
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	if r.Method == http.MethodPost {
		if r.URL.RawQuery != "" {
			http.Error(w, "invalid remote status request", 400)
			return
		}
		remote, e := s.relay.OpenVPNRemote(ctx, peer, q)
		err = e
		if err == nil {
			_ = json.NewEncoder(w).Encode(remote)
			return
		}
	} else if r.Method == http.MethodDelete {
		err = s.relay.Delete(ctx, peer, q)
		if err == nil {
			_ = json.NewEncoder(w).Encode(map[string]any{"node_id": s.cfg.NodeID, "session_id": q.SessionID, "stopped": true})
			return
		}
	} else {
		lease, e := s.relay.Create(ctx, peer, q)
		err = e
		if err == nil {
			_ = json.NewEncoder(w).Encode(lease)
			return
		}
	}
	status := http.StatusBadGateway
	if errors.Is(err, multihoprelay.ErrOwnership) {
		status = 403
	}
	if errors.Is(err, multihoprelay.ErrBusy) {
		status = 409
	}
	if errors.Is(err, multihoprelay.ErrUnavailable) {
		status = 503
	}
	// Engine errors can contain private paths or imported transport material.
	http.Error(w, http.StatusText(status), status)
}

package mobilemultihop

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/multihoprelay"
	"router-vpn/internal/nativeopenvpn"
	"router-vpn/internal/routechoice"
)

type controlError struct{ status int }

func (e controlError) Error() string { return "private entry rejected the lease operation" }
func (c *Controller) exchange(ctx context.Context, tag, method, target, token string, payload []byte) ([]byte, time.Duration, error) {
	startInterval := hopmeasure.StartInterval
	if c.testProofInterval != nil {
		startInterval = c.testProofInterval
	}
	interval, err := startInterval()
	if err != nil {
		return nil, 0, routedRequestFailure{"routed response measurement unavailable", err}
	}
	data, _, err := c.exchangeBounded(ctx, tag, method, target, token, payload, multihoprelay.MaxControlResponseBytes)
	if err != nil {
		return nil, 0, err
	}
	elapsed, err := interval.Duration()
	if err != nil {
		return nil, 0, routedRequestFailure{"routed response measurement unavailable", err}
	}
	return data, elapsed, nil
}

// Keep private route/URL details out of the public error while retaining the
// cause for cancellation classification. A concurrent observer expiry must not
// turn a real HTTP, framing or transport failure into a healthy cancellation.
type routedRequestFailure struct {
	message string
	cause   error
}

func (e routedRequestFailure) Error() string { return e.message }
func (e routedRequestFailure) Unwrap() error { return e.cause }

func (c *Controller) exchangeBounded(ctx context.Context, tag, method, target, token string, payload []byte, limit int) ([]byte, time.Duration, error) {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSHandshakeTimeout: 2500 * time.Millisecond,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" {
				return nil, errors.New("unsupported probe network")
			}
			return c.engine.Dial(ctx, tag, address)
		}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are not permitted") }}
	request, e := http.NewRequestWithContext(ctx, method, target, strings.NewReader(string(payload)))
	if e != nil {
		return nil, 0, errors.New("invalid private request")
	}
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("Accept-Encoding", "identity")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if len(payload) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	start := time.Now()
	response, e := client.Do(request)
	if e != nil {
		return nil, 0, routedRequestFailure{"routed request failed or timed out", e}
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	_ = response.Body.Close()
	elapsed := time.Since(start)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, 0, controlError{response.StatusCode}
	}
	if len(data) > limit {
		return nil, 0, errors.New("routed response was oversized or expired")
	}
	if readErr != nil {
		return nil, 0, routedRequestFailure{"routed response was oversized or expired", readErr}
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, routedRequestFailure{"routed response was oversized or expired", err}
	}
	return data, elapsed, nil
}
func healthURL(raw string) string { u, _ := url.Parse(raw); u.Path = "/health"; return u.String() }
func (c *Controller) prove(ctx context.Context, tag, api, token, node string) (time.Duration, error) {
	if e := c.requireValidContext(ctx); e != nil {
		return 0, e
	}
	data, elapsed, e := c.exchange(ctx, tag, "GET", healthURL(api), token, nil)
	if e != nil {
		return 0, e
	}
	var response struct {
		OK     bool   `json:"ok"`
		NodeID string `json:"node_id"`
		Proof  string `json:"proof"`
	}
	if exactJSON(data, &response, 8192) != nil || !response.OK || response.NodeID != node || response.Proof != "router-vpn-private-agent-v1" {
		return 0, errors.New("candidate returned the wrong node proof")
	}
	return elapsed, c.requireValidContext(ctx)
}
func (c *Controller) leaseRequest(ctx context.Context, method string, body []byte) ([]byte, error) {
	target, _ := url.Parse(c.meta.EntryAPI)
	target.Path = "/api/multihop/lease"
	if method == "GET" && c.external != nil {
		target.RawQuery = "external_packet=1"
	}
	data, _, e := c.exchangeBounded(ctx, c.meta.EntryTag, method, target.String(), c.meta.EntryToken, body, multihoprelay.LeaseResponseLimit(method))
	return data, e
}
func (c *Controller) acquire(ctx context.Context) error {
	c.leaseMu.Lock()
	defer c.leaseMu.Unlock()
	if err := c.requireValidContext(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.ownsLease {
		return errors.New("a previous server lease has not been released")
	}
	data, e := c.leaseRequest(ctx, "GET", nil)
	if e != nil {
		return e
	}
	var caps multihoprelay.Capabilities
	if exactJSON(data, &caps, multihoprelay.MaxCapabilitiesBytes) != nil || caps.Validate(c.meta.EntryNodeID) != nil {
		return errors.New("unproved entry relay capabilities")
	}
	found := false
	packetPublic, pqClientIdentity := "", ""
	for _, exit := range caps.Exits {
		if exit.ID == c.meta.ExitID && exit.Mode == c.meta.ExitMode && exit.NodeID == c.meta.ExitNodeID && exit.Layer == c.meta.ExitStartLayer && exit.ExternalFingerprint == c.proposal.ExternalFingerprint {
			if c.openvpnResponses != nil && exit.OpenVPNRemote != "fresh-connected-transport-v1" {
				return errors.New("multi-host OpenVPN requires fresh connected-remote support on the entry server")
			}
			if c.openvpnResponses != nil && c.meta.ExitStartLayer != "" && exit.OpenVPNLayers != "captured-per-remote-v1" {
				return errors.New("mapped OpenVPN Start Layers require captured per-remote support on the entry server")
			}
			if c.external != nil && exit.ExpectedPublicIP != c.external.capture.ExpectedPublicIP {
				return errors.New("paired external public proof changed")
			}
			if (multihoprelay.PacketMode(c.meta.ExitMode) || MAXMode(c.meta.ExitMode)) && (exit.PublicKey == "" || exit.PublicKey == c.localPublicKey) {
				return errors.New("server WireGuard needs separately paired client credentials to avoid peer roaming")
			}
			if c.external != nil && multihoprelay.ExternalPacketMode(c.meta.ExitMode) {
				paired, err := externalRelaySelection(c.external.capture)
				if err != nil {
					return err
				}
				_, expectedKey, err := multihoprelay.ExternalPacketIdentities(paired)
				if err != nil || exit.PublicKey != expectedKey {
					return errors.New("server packet credentials differ from the captured independently provisioned peer")
				}
			}
			if (IsPQMode(c.meta.ExitMode) || MAXMode(c.meta.ExitMode)) && (!proofID.MatchString(exit.PQIdentity) || exit.PQIdentity == c.localPQIdentity) {
				return errors.New("server PQ needs independently paired KEM credentials to avoid cross-session rekeying")
			}
			if c.external == nil && (multihoprelay.PacketMode(c.meta.ExitMode) || MAXMode(c.meta.ExitMode)) {
				packetPublic = exit.PublicKey
				if IsPQMode(c.meta.ExitMode) || MAXMode(c.meta.ExitMode) {
					pqClientIdentity = exit.PQIdentity
				}
			}
			found = true
		}
	}
	if !found {
		return errors.New("the selected exit is not paired on the entry server")
	}
	// A comparison trial or restored owner may already have pinned this exact
	// server peer. A fresh catalog must confirm it, never replace it in place.
	if (c.proposal.ExpectedPacketPublicKey != "" || c.proposal.ExpectedPQClientIdentity != "") &&
		(c.proposal.ExpectedPacketPublicKey != packetPublic || c.proposal.ExpectedPQClientIdentity != pqClientIdentity) {
		return errors.New("paired server packet or PQ identity changed after capture")
	}
	// Discovery can finish after a network switch without cancelling its HTTP
	// response. Never use that stale catalog to authorize a new mutation.
	if err := c.requireValidContext(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.external != nil {
		if caps.PacketChallenge == nil {
			return errors.New("external relay requires an authenticated entry challenge; upgrade the client and entry server")
		}
		paired, err := externalRelaySelection(c.external.capture)
		if err != nil {
			return err
		}
		proposal, err := multihoprelay.ChallengeExternalRequest(paired, c.proposal, *caps.PacketChallenge)
		if err != nil {
			return err
		}
		// Only the request authenticator changes. The immutable final graph,
		// session/listener credentials and captured comparison paths stay owned.
		c.proposal, c.expected.Request = proposal, proposal
	} else {
		c.proposal.ExpectedPacketPublicKey = packetPublic
		c.proposal.ExpectedPQClientIdentity = pqClientIdentity
		c.expected.Request = c.proposal
	}
	// Seal the final authenticated request before a PUT can create remote state.
	if err := c.sealLeaseStop(ctx); err != nil {
		return err
	}
	c.ownsLease = true // An expired HTTP request may nevertheless have created it.
	if e = c.renewLocked(ctx); e != nil {
		var rejected controlError
		if errors.As(e, &rejected) && rejected.status >= 400 && rejected.status < 500 {
			c.ownsLease = false
			c.discardLeaseStop()
		}
	}
	return e
}
func (c *Controller) renewLocked(ctx context.Context) error {
	if err := c.requireValidContext(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.validateServerIdentityPins(true); err != nil {
		return err
	}
	if err := c.checkLeaseStop(); err != nil {
		return err
	}
	body, _ := json.Marshal(c.proposal)
	data, e := c.leaseRequest(ctx, "PUT", body)
	if e != nil {
		return e
	}
	if err := c.requireValidContext(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var lease multihoprelay.Lease
	if exactJSON(data, &lease, 8192) != nil || lease.Request != c.proposal || lease.NodeID != c.meta.EntryNodeID || lease.ExitNodeID != c.meta.ExitNodeID || lease.Host != c.expected.Host || lease.Port != c.expected.Port || lease.Username != c.expected.Username || lease.Password != c.expected.Password || lease.OpenVPNRemote != c.expected.OpenVPNRemote {
		return errors.New("server relay response changed the frozen lease")
	}
	acknowledgedAt := time.Now()
	remaining := lease.ExpiresAt.Sub(acknowledgedAt)
	if remaining < 2*time.Second || remaining > 305*time.Second {
		return errors.New("relay expiry is invalid")
	}
	c.expected.ExpiresAt = lease.ExpiresAt
	// Keep a local monotonic deadline. A wall-clock change must not prolong an
	// already acknowledged server lease, and health reads must not wait on HTTP.
	deadline := acknowledgedAt.Add(remaining)
	c.leaseDeadline.Store(&deadline)
	return nil
}
func (c *Controller) release() error {
	c.leaseMu.Lock()
	defer c.leaseMu.Unlock()
	// Revoke proof before sending DELETE. A missing acknowledgement retains
	// cleanup ownership, not permission to advertise the path as healthy.
	c.leaseDeadline.Store(nil)
	if !c.ownsLease {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := c.checkLeaseStop(); err != nil {
		return err
	}
	if c.leaseStop != nil {
		if err := c.leaseStop.Stop(ctx); err != nil {
			return errors.Join(errors.New("server lease cleanup is unverified; its original owner remains retained"), err)
		}
		c.ownsLease = false
		c.discardLeaseStop()
		return nil
	}
	body, _ := json.Marshal(c.proposal)
	data, e := c.leaseRequest(ctx, "DELETE", body)
	if e != nil {
		return errors.New("server lease cleanup is unverified; its original owner remains retained")
	}
	var response struct {
		Node    string `json:"node_id"`
		Session string `json:"session_id"`
		Stopped bool   `json:"stopped"`
	}
	if exactJSON(data, &response, 8192) != nil || !response.Stopped || response.Node != c.meta.EntryNodeID || response.Session != c.proposal.SessionID {
		return errors.New("server lease stop acknowledgement is invalid")
	}
	c.ownsLease = false
	return nil
}
func (c *Controller) renew() {
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.renewCancel = cancel
	c.renewDone = make(chan struct{})
	done := c.renewDone
	c.mu.Unlock()
	go func() {
		defer close(done)
		for {
			c.leaseMu.Lock()
			remaining := time.Until(c.expected.ExpiresAt)
			c.leaseMu.Unlock()
			period := remaining / 3
			if period > 20*time.Second {
				period = 20 * time.Second
			}
			if period < time.Second {
				period = time.Second
			}
			timer := time.NewTimer(period)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			child, stop := context.WithTimeout(ctx, 8*time.Second)
			c.leaseMu.Lock()
			err := c.renewLocked(child)
			c.leaseMu.Unlock()
			stop()
			if err != nil || !c.valid() {
				c.failed("Server lease renewal failed; this path is no longer proved.")
				c.invalidate()
				return
			}
		}
	}()
}

type trial struct {
	owner           *Controller
	candidate       routechoice.Candidate
	tag             string
	openvpnRemote   *nativeopenvpn.RemoteReceipt
	openvpnEntryMTU uint32
}

func (s *trial) Identity() string {
	if !s.owner.valid() {
		return ""
	}
	return s.owner.engineID + ":" + s.tag
}
func (s *trial) Verify(ctx context.Context) error {
	c := s.owner
	if c.external != nil {
		if err := s.checkOpenVPNRemote(ctx); err != nil {
			return err
		}
		if err := c.verifyExternalTrial(ctx, s.tag); err != nil {
			return err
		}
		return s.checkOpenVPNRemote(ctx)
	}
	if c.imported != nil {
		if err := s.checkOpenVPNRemote(ctx); err != nil {
			return err
		}
		if err := c.verifyImportedEntry(ctx); err != nil {
			return err
		}
		if err := s.checkOpenVPNRemote(ctx); err != nil {
			return err
		}
	} else if _, e := c.prove(ctx, c.meta.EntryTag, c.meta.EntryAPI, c.meta.EntryToken, c.meta.EntryNodeID); e != nil {
		return e
	}
	_, e := c.prove(ctx, s.tag, c.meta.ExitAPI, c.meta.ExitToken, c.meta.ExitNodeID)
	if e != nil {
		return e
	}
	if c.parallelDNS {
		engine, ok := c.engine.(importedDNSEngine)
		selected, err := c.selectionContext(ctx)
		if !ok || err != nil || selected != s.tag {
			return errors.New("parallel DNS has no selected trial owner")
		}
		if err := engine.DNSProof(ctx); err != nil {
			return err
		}
		if selected, err := c.selectionContext(ctx); err != nil || selected != s.tag {
			return errors.New("parallel DNS owner changed during proof")
		}
	}
	return s.checkOpenVPNRemote(ctx)
}

func (s *trial) observePairedWinner(ctx context.Context) (string, error) {
	c := s.owner
	current := func() error {
		if err := c.requireValidContext(ctx); err != nil {
			return err
		}
		selected, err := c.selectionContext(ctx)
		if err != nil || selected != s.tag {
			return errors.New("paired winner changed during final proof")
		}
		return s.checkOpenVPNRemote(ctx)
	}
	dns, ok := c.engine.(importedDNSEngine)
	if !ok || current() != nil {
		return "", errors.New("paired winner has no owned DNS route")
	}
	dnsCtx, finishDNS := context.WithTimeout(ctx, 5*time.Second)
	err := dns.DNSProof(dnsCtx)
	finishDNS()
	if err != nil {
		return "", err
	}
	if err := current(); err != nil {
		return "", err
	}
	address, err := observePairedPublicIP(ctx, c.engine.Dial, s.tag, c.meta.ExitPublicIP, c.externalResponseTLS)
	if err != nil {
		return "", err
	}
	return address, current()
}
func (s *trial) ProbeLast(ctx context.Context) (time.Duration, error) {
	c := s.owner
	if c.external != nil {
		if err := s.checkOpenVPNRemote(ctx); err != nil {
			return 0, err
		}
		elapsed, err := c.externalNodeResponseAt(ctx, s.tag, s.openvpnRemote)
		if err != nil {
			return 0, err
		}
		return elapsed, s.checkOpenVPNRemote(ctx)
	}
	if err := s.checkOpenVPNRemote(ctx); err != nil {
		return 0, err
	}
	elapsed, err := c.prove(ctx, s.tag, c.meta.ExitAPI, c.meta.ExitToken, c.meta.ExitNodeID)
	if err != nil {
		return 0, err
	}
	return elapsed, s.checkOpenVPNRemote(ctx)
}
func (s *trial) ProbeExternal(ctx context.Context, target string) (time.Duration, error) {
	allowed := false
	for _, t := range Targets {
		if t == target {
			allowed = true
		}
	}
	if !allowed {
		return 0, errors.New("unapproved external probe")
	}
	if err := s.owner.requireValidContext(ctx); err != nil {
		return 0, err
	}
	if err := s.checkOpenVPNRemote(ctx); err != nil {
		return 0, err
	}
	var elapsed time.Duration
	var e error
	if s.owner.external == nil {
		interval, err := hopmeasure.StartInterval()
		if err != nil {
			return 0, err
		}
		_, e = observeComparisonPublicIP(ctx, s.owner.engine.Dial, s.tag, target, s.owner.meta.ExitPublicIP, s.owner.externalResponseTLS)
		if e == nil {
			elapsed, e = interval.Duration()
		}
	} else {
		_, elapsed, e = s.owner.exchange(ctx, s.tag, "GET", target, "", nil)
	}
	if e != nil {
		return 0, e
	}
	if err := s.checkOpenVPNRemote(ctx); err != nil {
		return 0, err
	}
	return elapsed, s.owner.requireValidContext(ctx)
}
func (s *trial) Close(context.Context) error {
	if s.candidate.Execution == routechoice.Server {
		return s.owner.release()
	}
	return nil
}

type driver struct{ owner *Controller }

const executionBaseTimeout = 100 * time.Second

// The native local graph has already started before this controller runs.
// Only Server acquisition starts another captured exit. Compare may start
// that exit once for measurement and once for the final repeated proof.
func (c *Controller) executionBudgets() (time.Duration, time.Duration) {
	startup, total := 15*time.Second, executionBaseTimeout
	if c.meta.Execution == "local" {
		return startup, total
	}
	initial := multihoprelay.NativeStartupAllowance(c.meta.ExitMode)
	startup += initial
	total += initial
	if c.meta.Execution == "auto" {
		total += initial
	}
	return startup, total
}

func (d driver) Open(ctx context.Context, candidate routechoice.Candidate) (routechoice.Session, error) {
	c := d.owner
	if e := c.requireValidContext(ctx); e != nil {
		return nil, e
	}
	if candidate != c.candidate(candidate.Execution) {
		return nil, errors.New("candidate no longer matches the selected graph")
	}
	s := &trial{owner: c, candidate: candidate, tag: LocalTag}
	if candidate.Execution == routechoice.Server {
		s.tag = ServerTag
		if e := c.acquire(ctx); e != nil {
			return s, e
		}
	}
	if c.external != nil || c.parallelDNS {
		if err := c.selectContext(ctx, s.tag); err != nil {
			return s, err
		}
		selected, err := c.selectionContext(ctx)
		if err != nil {
			return s, err
		}
		if selected != s.tag {
			return s, errors.New("candidate selection retired")
		}
		if err := c.requireValidContext(ctx); err != nil {
			return s, err
		}
	}
	if c.hasImportedOpenVPN() {
		state, err := c.awaitImportedOpenVPN(ctx)
		if err != nil {
			return s, err
		}
		s.openvpnRemote, s.openvpnEntryMTU = &state.Remote, state.MTU
	} else if c.requiresOpenVPNRemote() {
		receipt, err := c.awaitOpenVPNRemote(ctx, s.tag)
		if err != nil {
			return s, err
		}
		s.openvpnRemote = &receipt
	}
	return s, nil
}
func (c *Controller) Run(parent context.Context, engine Engine) error {
	return c.runCaptured(parent, engine, "")
}

// A proof captured before this comparison may only admit its original graph.
// Engine capture itself is a callback and cannot silently adopt a replacement.
func (c *Controller) runCaptured(parent context.Context, engine Engine, expectedIdentity string) error {
	if c == nil {
		return errors.New("multihop controller is unavailable")
	}
	if err := externalObservationLock(parent, &c.mu); err != nil {
		return err
	}
	if c.runDone != nil || engine == nil {
		c.mu.Unlock()
		return errors.New("multihop controller cannot be reused")
	}
	startupBudget, totalBudget := c.executionBudgets()
	ctx, cancel := context.WithTimeout(parent, totalBudget)
	c.cancel = cancel
	c.runDone = make(chan struct{})
	done := c.runDone
	c.engine = engine
	c.mu.Unlock()
	defer close(done)
	defer cancel()
	var identity string
	var err error
	if _, ok := engine.(interface {
		IdentityContext(context.Context) (string, error)
	}); ok {
		identity, err = externalObservedIdentity(ctx, engine)
	} else if c.imported != nil {
		err = errors.New("imported engine has no bounded identity observation")
	} else {
		identity = engine.Identity()
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && expectedIdentity != "" && identity != expectedIdentity {
		err = errors.New("multihop graph changed before original proof execution")
	}
	if lockErr := externalObservationLock(ctx, &c.mu); lockErr != nil {
		c.generation.Add(1)
		return errors.Join(err, lockErr)
	}
	if c.generation.Load() != 1 && err == nil {
		err = errors.New("multihop owner retired during identity capture")
	}
	if err == nil {
		c.engineID = identity
	} else {
		c.generation.Add(1)
		c.progress.Complete = true
		c.progress.Stage = "failed"
		c.progress.Failure = "Native owner observation failed"
	}
	c.mu.Unlock()
	if err != nil {
		return err
	}
	var active routechoice.Session
	var result routechoice.Result
	options := routechoice.Options{Targets: Targets, StartupTimeout: startupBudget, ProbeTimeout: 2500 * time.Millisecond, CleanupTimeout: 10 * time.Second, Preferred: routechoice.Local, Notify: c.event}
	if c.meta.Execution == "auto" {
		result, active, err = routechoice.Compare(ctx, []routechoice.Candidate{c.candidate(routechoice.Local), c.candidate(routechoice.Server)}, driver{c}, options)
	} else {
		candidate := c.candidate(routechoice.Execution(c.meta.Execution))
		child, stop := context.WithTimeout(ctx, startupBudget)
		active, err = (driver{c}).Open(child, candidate)
		stop()
		if err == nil {
			child, stop = context.WithTimeout(ctx, 2500*time.Millisecond)
			err = active.Verify(child)
			stop()
		}
		if err == nil {
			child, stop = context.WithTimeout(ctx, 2500*time.Millisecond)
			last, e := active.ProbeLast(child)
			stop()
			err = e
			if err == nil {
				child, stop = context.WithTimeout(ctx, 2500*time.Millisecond)
				external, e := active.ProbeExternal(child, Targets[0])
				stop()
				err = e
				if err == nil {
					measurement, e := routechoice.Score(candidate, last, external)
					err = e
					result.Winner = &candidate
					result.Final = &measurement
					c.event(routechoice.Event{Stage: "measured", Candidate: candidate, Result: &measurement})
				}
			}
		}
	}
	if err == nil {
		err = c.requireValidContext(ctx)
	}
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	var pairedExit string
	if err == nil && result.Winner != nil {
		tag := LocalTag
		if result.Winner.Execution == routechoice.Server {
			tag = ServerTag
		}
		err = c.selectContext(ctx, tag)
		if err == nil {
			var selected string
			selected, err = c.selectionContext(ctx)
			if err == nil && selected != tag {
				err = errors.New("native selector did not retain the proved winner")
			}
		}
		// Selection may synchronously deliver a cancellation/network callback.
		// The pre-selection proof cannot authorize publication after that boundary.
		if err == nil {
			err = c.requireValidContext(ctx)
		}
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && result.Winner.Execution == routechoice.Server && !c.leaseFresh() {
			err = errors.New("proved server lease expired before activation")
		}
		if err == nil && c.external == nil {
			selected, ok := active.(*trial)
			if !ok || selected.tag != tag {
				err = errors.New("paired winner lost its original trial")
			} else {
				pairedExit, err = selected.observePairedWinner(ctx)
				if err == nil && result.Winner.Execution == routechoice.Server && !c.leaseFresh() {
					err = errors.New("server lease expired during final exit proof")
				}
			}
		}
		if err == nil && c.requiresOpenVPNRemote() {
			selected, ok := active.(*trial)
			if !ok || selected.openvpnRemote == nil {
				err = errors.New("selected OpenVPN candidate lost its connected remote proof")
			} else {
				err = selected.checkOpenVPNRemote(ctx)
				if err == nil {
					c.openvpnActive.Store(&openVPNRemoteState{tag: tag, receipt: *selected.openvpnRemote, entryMTU: selected.openvpnEntryMTU, deadline: time.Now().Add(openVPNRemoteFreshness)})
				}
			}
		}
	}
	if err != nil || result.Winner == nil {
		c.invalidate()
		if active != nil {
			if cleanup := active.Close(context.Background()); cleanup != nil {
				err = errors.Join(err, routechoice.ErrTeardown)
			}
		}
		c.failed("No eligible path remained after comparison or activation.")
		if err == nil {
			err = routechoice.ErrNoWinner
		}
		return err
	}
	c.mu.Lock()
	c.progress.Stage = "selected"
	c.progress.Complete = true
	c.progress.Execution = string(result.Winner.Execution)
	c.progress.DNSProven, c.progress.PublicExitIP = pairedExit != "", pairedExit
	c.mu.Unlock()
	if result.Winner.Execution == routechoice.Server {
		c.renew()
	}
	if c.requiresOpenVPNRemote() {
		c.watchOpenVPNRemote()
	}
	return nil
}
func (c *Controller) leaseFresh() bool {
	deadline := c.leaseDeadline.Load()
	return deadline != nil && time.Now().Before(*deadline)
}

func (c *Controller) Healthy() bool {
	if c.imported != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		return c.HealthyContext(ctx) == nil
	}
	c.mu.Lock()
	engine, identity, outcome := c.engine, c.engineID, c.progress.Execution
	complete := c.progress.Complete && c.progress.Stage == "selected"
	c.mu.Unlock()
	if !complete || engine == nil || identity == "" || (outcome != "local" && outcome != "server") || c.generation.Load() != 1 {
		return false
	}
	tag := LocalTag
	if outcome == "server" {
		tag = ServerTag
	}
	// Do not call the native engine while holding the state mutex: callbacks
	// may invalidate this same controller. Recheck the outcome after readback.
	if engine.Identity() != identity || engine.Selected() != tag || !c.openVPNRemoteHealthy(tag) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation.Load() == 1 && c.progress.Complete && c.progress.Stage == "selected" && c.progress.Execution == outcome && (outcome != "server" || c.leaseFresh())
}
func (c *Controller) Close() error {
	c.invalidate()
	c.mu.Lock()
	if c.renewCancel != nil {
		c.renewCancel()
	}
	if c.openvpnRemoteCancel != nil {
		c.openvpnRemoteCancel()
	}
	runDone := c.runDone
	c.mu.Unlock()
	wait := func(done chan struct{}) error {
		if done != nil {
			select {
			case <-done:
			case <-time.After(12 * time.Second):
				return errors.New("mobile comparison teardown is still pending")
			}
		}
		return nil
	}
	if err := wait(runDone); err != nil {
		return err
	}
	// Run may have reached its final publication boundary while cancellation
	// began. Capture and cancel every worker after Run has finished creating them.
	c.mu.Lock()
	if c.renewCancel != nil {
		c.renewCancel()
	}
	if c.openvpnRemoteCancel != nil {
		c.openvpnRemoteCancel()
	}
	renewDone, remoteDone := c.renewDone, c.openvpnRemoteDone
	c.mu.Unlock()
	for _, done := range []chan struct{}{renewDone, remoteDone} {
		if err := wait(done); err != nil {
			return err
		}
	}
	return c.release()
}

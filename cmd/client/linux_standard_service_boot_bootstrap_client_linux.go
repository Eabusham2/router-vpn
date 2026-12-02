//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/standardengine"
)

type linuxStandardBootBootstrapClient struct {
	mu                  sync.Mutex
	app                 *app
	parent              *desktopLinuxNodeParentCapture
	operation           context.Context
	image, namespace    os.FileInfo
	peer                *linuxStandardServicePeer
	protection          *linuxStandardServiceProtectionClient
	session             string
	request             linuxStandardBootBootstrapRequest
	attempted           bool
	complete            bool
	cleanupAcknowledged bool
	parentReleased      bool
	cleanupAnnounced    bool
	consumed            atomic.Bool
	closed              atomic.Bool
	addresses           []netip.Addr
}

var linuxStandardBootBootstraps sync.Map // *app -> exact original conversation
func (b *linuxStandardBootBootstrapClient) rpc(ctx context.Context, action string) (linuxStandardServiceResponse, error) {
	if action != "boot-bootstrap-ack" {
		if e := b.parent.retirementCurrent(ctx); e != nil {
			return linuxStandardServiceResponse{}, e
		}
	}
	request := linuxStandardServiceRequest{Schema: 1, Action: action, Session: b.session, Bootstrap: &b.request}
	before := func() { b.attempted = true }
	if b.protection != nil {
		p := b.protection
		if e := desktopnetwork.LockContext(ctx, &p.mu); e != nil {
			return linuxStandardServiceResponse{}, e
		}
		defer p.mu.Unlock()
		if p.peer != b.peer || p.controller != b.parent.controller {
			return linuxStandardServiceResponse{}, errors.New("bootstrap lost its captured service protection peer")
		}
		response, err := linuxStandardServiceRPC(ctx, b.image, b.namespace, &p.peer, request, nil, before)
		if response.Recovery != nil && response.authenticatedPeer == p.peer && p.peer != nil && p.peer.recovery != nil {
			b.peer = p.peer
		}
		return response, err
	}
	return linuxStandardServiceRPC(ctx, b.image, b.namespace, &b.peer, request, nil, before)
}
func (b *linuxStandardBootBootstrapClient) forget(ctx context.Context) error {
	if b.consumed.Load() || b.closed.Load() {
		return nil
	}
	if original, ok := linuxStandardBootBootstraps.Load(b.app); !ok || original != b {
		return errors.New("bootstrap original registration changed before retirement")
	}
	if !b.parentReleased {
		if e := b.releaseParent(ctx); e != nil {
			return e
		}
		b.parentReleased = true
	}
	if b.cleanupAcknowledged && b.attempted && !b.cleanupAnnounced && b.peer != nil {
		// The original local dependency and token are already retired. Losing
		// this informational reply cannot undo the authenticated Clean result.
		ack, done := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		_, _ = b.rpc(ack, "boot-bootstrap-ack")
		done()
		b.cleanupAnnounced = true
	}
	if b.peer != nil && b.protection == nil {
		if e := b.peer.CloseContext(ctx); e != nil {
			return e
		}
		b.peer = nil
	} else if b.peer != nil && b.peer.recovery != nil && b.peer.recovery.Session == b.session {
		p := b.protection
		if err := desktopnetwork.LockContext(ctx, &p.mu); err != nil {
			return err
		}
		if p.peer != b.peer {
			p.mu.Unlock()
			return errors.New("bootstrap cleanup replaced its original shared peer")
		}
		err := p.peer.CloseContext(ctx)
		if err == nil {
			p.peer, b.peer = nil, nil
		}
		p.mu.Unlock()
		if err != nil {
			return err
		}
	}
	if !linuxStandardBootBootstraps.CompareAndDelete(b.app, b) {
		return errors.New("bootstrap original registration changed")
	}
	b.closed.Store(true)
	return nil
}
func (b *linuxStandardBootBootstrapClient) cleanup(ctx context.Context) error {
	if b == nil || b.consumed.Load() || b.closed.Load() {
		return nil
	}
	if e := desktopnetwork.LockContext(ctx, &b.mu); e != nil {
		return e
	}
	defer b.mu.Unlock()
	if b.consumed.Load() || b.closed.Load() {
		return nil
	}
	if !b.attempted || b.cleanupAcknowledged {
		return b.forget(ctx)
	}
	response, e := b.rpc(ctx, "boot-bootstrap-cleanup")
	if e != nil {
		return e
	}
	if response.Bootstrap == nil || response.Bootstrap.ID != b.request.ID || !response.Bootstrap.Clean || len(response.Bootstrap.Addresses) != 0 {
		return errors.New("bootstrap cleanup lacks exact service acknowledgement")
	}
	b.cleanupAcknowledged = true
	return b.forget(ctx)
}
func captureLinuxBootBootstrapClient(ctx context.Context, a *app, parent *desktopLinuxNodeParentCapture, operation context.Context, profile common.RouterProfile, mode, network string) (*linuxStandardBootBootstrapClient, error) {
	return captureLinuxBootBootstrapClientRequest(ctx, a, parent, operation, linuxStandardBootBootstrapRequest{ProfileID: profile.ID,
		ProfileRevision: desktopOwnedNodeProfileToken(profile), Mode: mode, Hostname: profile.Endpoint, NetworkID: network})
}

func captureLinuxBootBootstrapClientRequest(ctx context.Context, a *app, parent *desktopLinuxNodeParentCapture, operation context.Context, query linuxStandardBootBootstrapRequest) (*linuxStandardBootBootstrapClient, error) {
	if previous, ok := linuxStandardBootBootstraps.Load(a); ok {
		p, ok := previous.(*linuxStandardBootBootstrapClient)
		if !ok || p == nil {
			return nil, errors.New("bootstrap original registration malformed")
		}
		if e := p.cleanup(ctx); e != nil {
			return nil, e
		}
	}
	if e := parent.Current(ctx); e != nil {
		return nil, e
	}
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return nil, errors.Join(ctx.Err(), errors.New("bootstrap omitted its original deadline"))
	}
	p := parent.parent
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.gate:
	}
	e := p.currentLocked(false)
	var ns os.FileInfo
	if e == nil {
		ns, e = p.networkNamespace.Stat()
	}
	image := p.imageInfo
	p.gate <- struct{}{}
	if e != nil {
		return nil, e
	}
	id, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	session, e := randomHex(16)
	if e != nil {
		return nil, e
	}
	// The service RPC's millisecond budget rounds down; retain a slightly earlier
	// absolute work stamp once, rather than extending it on subsequent calls.
	stamp := deadline.Add(-2 * time.Millisecond)
	if !time.Now().Before(stamp) {
		return nil, context.DeadlineExceeded
	}
	query.ID, query.DeadlineNS = id, stamp.UnixNano()
	b := &linuxStandardBootBootstrapClient{app: a, parent: parent, operation: operation, image: image, namespace: ns, session: session, request: query}
	if raw, ok := linuxStandardServiceProtectionClients.Load(a); ok {
		client, ok := raw.(*linuxStandardServiceProtectionClient)
		if !ok || client == nil || client.controller != parent.controller {
			return nil, errors.New("bootstrap found another protection client")
		}
		if e = desktopnetwork.LockContext(ctx, &client.mu); e != nil {
			return nil, e
		}
		if client.peer != nil {
			b.protection = client
			b.peer = client.peer
		}
		client.mu.Unlock()
	}
	// Publish the cleanup dependency while original parent admission is fenced.
	// Shutdown snapshots these owners before canceling the native parent.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.gate:
	}
	defer func() { p.gate <- struct{}{} }()
	if e := p.currentLocked(true); e != nil {
		return nil, e
	}
	if _, loaded := linuxStandardBootBootstraps.LoadOrStore(a, b); loaded {
		return nil, errors.New("bootstrap cannot replace original registration")
	}
	if p.dependents == nil {
		p.dependents = make(map[ownedDesktopNodeParent]struct{})
	}
	p.dependents[b] = struct{}{}
	return b, nil
}

// A hostname compile consumes only this bounded query's returned addresses.
// Its original helper and native resolver grants are joined before compiling
// the destination; the later native transfer obtains its own exact capability.
func lookupDesktopLinuxBootEndpoint(ctx context.Context, a *app, selected common.RouterProfile, mode, hostname string, standard *desktopStandardExternalSelection) (addresses []netip.Addr, handled bool, failure error) {
	if a == nil || ctx == nil {
		return nil, true, errors.New("boot endpoint lookup lost its original caller")
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return nil, true, err
	}
	controller, operation := a.localController, a.connectionContext
	profile, exists := a.profileByIDLocked(selected.ID)
	profile = cloneRouterProfile(profile)
	a.mu.Unlock()
	if controller == nil || controller.nodeParent == nil {
		return nil, false, nil
	}
	if !exists || operation == nil || operation.Err() != nil || a.checkCapturedConnectionOperation(operation) != nil {
		return nil, true, errors.New("boot endpoint lookup changed its original saved selection")
	}
	parent, err := captureDesktopLinuxNodeParentContext(ctx, a)
	if err != nil {
		return nil, true, err
	}
	network, err := physicalNetworkIdentityContext(ctx)
	if err != nil {
		return nil, true, err
	}
	query := linuxStandardBootBootstrapRequest{ProfileID: profile.ID, ProfileRevision: desktopOwnedNodeProfileToken(profile), Mode: mode, Hostname: hostname, NetworkID: network}
	if standard != nil {
		if _, err := standard.source(profile, standard.entry); err != nil {
			return nil, true, err
		}
		query.StandardExitID, query.StandardExitSHA256 = standard.exit.ID, standardengine.SHA256(standard.raw)
	}
	if answers, owned, err := lookupDesktopLinuxClosedEndpoint(ctx, a, parent, operation, query); owned || err != nil {
		return answers, owned, err
	}
	b, err := captureLinuxBootBootstrapClientRequest(ctx, a, parent, operation, query)
	if err != nil {
		return nil, true, err
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		failure = errors.Join(failure, b.cleanup(cleanup), ctx.Err())
		if failure != nil {
			addresses, handled = nil, true
		}
	}()
	addresses, handled, failure = b.lookup(ctx, hostname)
	if failure != nil {
		return nil, true, failure
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return nil, true, err
	}
	current, exists := a.profileByIDLocked(profile.ID)
	valid := exists && desktopOwnedNodeProfileToken(current) == query.ProfileRevision && a.checkCapturedConnectionOperationLocked(operation) == nil
	a.mu.Unlock()
	observed, err := physicalNetworkIdentityContext(ctx)
	if !valid || err != nil || observed != network {
		return nil, true, errors.Join(err, errors.New("boot endpoint lookup outlived its original source or physical network"))
	}
	return addresses, handled, ctx.Err()
}

// A disconnected Node keeps its actual predecessor transaction. The query
// borrows only that creator's bounded resolver methods while both original
// session and transaction gates exclude admission, transfer and release.
type desktopLinuxNodeBootstrap struct {
	session      *desktopLinuxNodeSession
	transaction  *desktopLinuxNodeTransaction
	operation    context.Context
	request      context.Context
	query        linuxStandardBootBootstrapRequest
	id           string
	resolver     *linuxBootResolver
	lease        *legacyExitMutationLease
	native       *legacyExitNativeProtection
	nativeClosed bool
}

func lookupDesktopLinuxClosedEndpoint(ctx context.Context, a *app, parent *desktopLinuxNodeParentCapture, operation context.Context, query linuxStandardBootBootstrapRequest) (addresses []netip.Addr, handled bool, failure error) {
	if ctx == nil || parent == nil || parent.parent == nil || parent.app != a {
		return nil, true, errors.New("Node endpoint lookup lost its original parent")
	}
	p := parent.parent
	select {
	case <-ctx.Done():
		return nil, true, ctx.Err()
	case <-p.gate:
	}
	s := p.session
	p.gate <- struct{}{}
	if s == nil {
		return nil, false, nil
	}
	if err := s.enter(ctx); err != nil {
		return nil, true, err
	}
	defer func() { s.gate <- struct{}{} }()
	if err := s.currentLocked(ctx); err != nil {
		return nil, true, err
	}
	if s.active != nil || s.predecessor == nil {
		return nil, false, nil // An active original tunnel may serve the normal captured resolver.
	}
	if s.off != nil || s.stopCompletion != nil || s.journalErr != nil || s.journal == nil || !sameDesktopLinuxParentCapture(s.parent, parent) {
		return nil, true, errors.New("Node endpoint lookup has unfinished original protection cleanup")
	}
	t := s.predecessor
	if err := t.enter(ctx); err != nil {
		return nil, true, err
	}
	defer func() { t.gate <- struct{}{} }()
	if !t.complete || !t.retired || !t.engineJoined || !t.nativeCommitted || t.closed || t.released || t.superseded || t.successor != nil ||
		t.pending != nil || t.off != nil || t.baseline == nil || t.baselineReleased || t.journal != s.journal ||
		!sameDesktopLinuxParentCapture(t.parent, parent) || t.head.Record.Phase != "settled" || t.head.Record.Committed.Engine != nil || t.head.Record.Committed.Target == nil {
		return nil, true, errors.New("Node endpoint lookup lost its actual joined closed predecessor")
	}
	if err := t.checkHead(ctx); err != nil {
		return nil, true, err
	}
	if err := t.baseline.ObserveClosed(ctx); err != nil {
		return nil, true, err
	}
	if t.selection.Policy == "off" {
		return nil, false, nil
	}
	profile, err := currentLinuxBootBootstrapProfile(ctx, a, query)
	if err != nil {
		return nil, true, err
	}
	deadline, bounded := ctx.Deadline()
	if !bounded || operation == nil || operation.Err() != nil {
		return nil, true, errors.New("Node endpoint lookup lost its original bounded request")
	}
	id, err := randomHex(16)
	if err != nil {
		return nil, true, err
	}
	query.ID, query.DeadlineNS = id, deadline.UnixNano()
	b := &desktopLinuxNodeBootstrap{session: s, transaction: t, operation: ctx, request: operation, query: query, id: id}
	t.endpointBootstrap = b // Retain every partial helper, grant and lease before acquiring it.
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		failure = errors.Join(failure, t.cleanupEndpointBootstrapLocked(cleanup), ctx.Err())
		if failure != nil {
			addresses = nil
		}
	}()
	b.lease, err = acquireLegacyExitMutationLease(ctx, linuxOwnedControllerRoot)
	if err != nil {
		return nil, true, err
	}
	borrowed, err := t.baseline.BeginClosedBootstrap(ctx, b.lease.lock)
	if borrowed != nil {
		b.native = &legacyExitNativeProtection{borrowed}
	}
	if err != nil || b.native == nil {
		return nil, true, errors.Join(err, errors.New("Node endpoint lookup has no original bounded resolver capability"))
	}
	b.resolver, err = captureLinuxBootResolver(ctx, query.Hostname)
	if err != nil {
		return nil, true, err
	}
	if err = b.current(ctx); err != nil {
		return nil, true, err
	}
	answers, err := b.resolver.policy.ResolveIPv6(ctx, &linuxBootBootstrapExchange{operation: b.operation, node: b, lease: b.lease, native: b.native}, profile.IPv6Mode != "off")
	if err == nil {
		err = b.current(ctx)
	}
	if err != nil {
		return nil, true, err
	}
	if len(answers.Addresses) == 0 || len(answers.Addresses) > 32 {
		return nil, true, errors.New("Node bootstrap returned no bounded usable addresses")
	}
	return append([]netip.Addr(nil), answers.Addresses...), true, nil
}

// Current runs under the original session and transaction gates, and never
// reacquires them from a resolver worker holding the native grant group.
func (b *desktopLinuxNodeBootstrap) current(ctx context.Context) error {
	if b == nil || b.session == nil || b.transaction == nil || b.native == nil || b.nativeClosed || b.lease == nil ||
		b.transaction.endpointBootstrap != b || b.session.predecessor != b.transaction || b.session.active != nil ||
		b.operation == nil || b.operation.Err() != nil || b.request == nil || b.request.Err() != nil || time.Now().UnixNano() >= b.query.DeadlineNS {
		return errors.New("Node bootstrap lost its original closed owner or deadline")
	}
	t, s := b.transaction, b.session
	if err := s.currentLocked(ctx); err != nil {
		return err
	}
	if err := t.checkHead(ctx); err != nil {
		return err
	}
	if err := b.lease.Current(); err != nil {
		return err
	}
	if _, err := currentLinuxBootBootstrapProfile(ctx, s.parent.app, b.query); err != nil {
		return err
	}
	a := s.parent.app
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return err
	}
	valid := a.cmd == nil && !a.state.Connected && a.checkCapturedConnectionOperationLocked(b.request) == nil
	a.mu.Unlock()
	if !valid {
		return errors.New("Node bootstrap cannot borrow another running connection")
	}
	if b.resolver != nil {
		if err := b.resolver.current(ctx); err != nil {
			return err
		}
	}
	return b.native.Current(ctx, b.lease.lock)
}

// Every later original transaction entry joins failed query cleanup before it
// can inspect, transfer or remove the closed source. Cleanup never reissues DNS.
func (t *desktopLinuxNodeTransaction) cleanupEndpointBootstrapLocked(ctx context.Context) error {
	b := t.endpointBootstrap
	if b == nil {
		return nil
	}
	if b.transaction != t || b.session == nil || b.session.predecessor != t || t.parent == nil {
		return errors.New("Node resolver cleanup lost its original retained transaction")
	}
	if err := t.parent.retirementCurrent(ctx); err != nil {
		return err
	}
	if b.resolver != nil {
		if err := b.resolver.closeDNSSECChildren(ctx); err != nil {
			return err
		}
	}
	if b.native != nil && !b.nativeClosed {
		if b.lease == nil {
			return errors.New("Node resolver cleanup lost its original lease")
		}
		if err := b.native.CleanupBootstrap(ctx, b.lease.lock); err != nil {
			return err
		}
	}
	if b.resolver != nil {
		if err := b.resolver.closeContext(ctx); err != nil {
			return err
		}
	}
	if b.native != nil && !b.nativeClosed {
		if err := b.native.Close(ctx); err != nil {
			return err
		}
		b.nativeClosed = true
	}
	if t.baseline != nil {
		if err := t.baseline.ObserveClosed(ctx); err != nil {
			return err
		}
	}
	if b.lease != nil {
		b.lease.Close()
	}
	t.endpointBootstrap = nil
	return ctx.Err()
}
func (b *linuxStandardBootBootstrapClient) lookup(ctx context.Context, name string) (addresses []netip.Addr, handled bool, failure error) {
	if e := desktopnetwork.LockContext(ctx, &b.mu); e != nil {
		return nil, true, e
	}
	defer b.mu.Unlock()
	if b.closed.Load() || b.consumed.Load() || b.cleanupAcknowledged || name != b.request.Hostname || b.operation.Err() != nil {
		return nil, true, errors.New("bootstrap changed original outer hostname or operation")
	}
	work, cancel := context.WithDeadline(ctx, time.Unix(0, b.request.DeadlineNS))
	defer cancel()
	// Keep the transport envelope deadline at ctx's original bound: the inner
	// immutable work stamp remains earlier despite millisecond wire rounding.
	response, e := b.rpc(ctx, "boot-bootstrap")
	if e != nil && b.unsentAbsent(response, e) {
		return nil, false, b.forget(ctx)
	}
	if e != nil {
		return nil, true, e
	}
	r := response.Bootstrap
	if r == nil || r.ID != b.request.ID || !r.Clean {
		return nil, true, errors.New("bootstrap lacks original clean response")
	}
	if r.NoBoot {
		if len(r.Addresses) != 0 {
			return nil, true, errors.New("missing boot reply supplied addresses")
		}
		b.cleanupAcknowledged = true
		return nil, false, b.forget(ctx)
	}
	if len(r.Addresses) == 0 || len(r.Addresses) > 32 {
		return nil, true, errors.New("bootstrap answer bounds changed")
	}
	seen := map[netip.Addr]bool{}
	for _, raw := range r.Addresses {
		ip, e := netip.ParseAddr(raw)
		if e != nil || ip.String() != raw || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.Is4In6() || ip.Zone() != "" || seen[ip] {
			return nil, true, errors.New("bootstrap returned an unusable or repeated address")
		}
		seen[ip] = true
		addresses = append(addresses, ip)
	}
	if e = work.Err(); e != nil {
		return nil, true, e
	}
	b.complete = true
	b.addresses = append([]netip.Addr(nil), addresses...)
	return addresses, true, nil
}

func (b *linuxStandardBootBootstrapClient) bindTransferLocked(ctx context.Context, h *desktopLinuxNodeHost, source *linuxStandardServiceBootTransferSource) (*linuxStandardBootBootstrapBinding, error) {
	if b == nil || b.closed.Load() || b.consumed.Load() || b.cleanupAcknowledged || !b.complete || b.peer == nil || b.parent != h.parent || b.operation != h.operation || b.request.ProfileID != h.launch.profileID || b.request.ProfileRevision != h.revision || time.Now().UnixNano() >= b.request.DeadlineNS {
		return nil, errors.New("boot transfer lost its original completed hostname bootstrap")
	}
	if raw, ok := linuxStandardBootBootstraps.Load(b.app); !ok || raw != b {
		return nil, errors.New("bootstrap registration changed before transfer")
	}
	if e := b.peer.Current(ctx); e != nil {
		return nil, e
	}
	network, e := physicalNetworkIdentityContext(ctx)
	if e != nil || network != b.request.NetworkID {
		return nil, errors.Join(e, errors.New("bootstrap physical path changed before transfer"))
	}
	address, e := netip.ParseAddr(h.launch.endpoint)
	if e != nil {
		return nil, e
	}
	found := false
	for _, ip := range b.addresses {
		found = found || ip == address
	}
	if !found {
		return nil, errors.New("transfer adopted an uncaptured bootstrap address")
	}
	source.peer = b.peer
	source.protection = b.protection
	return &linuxStandardBootBootstrapBinding{ID: b.request.ID, Address: address.String()}, nil
}
func (b *linuxStandardBootBootstrapClient) consumeTransferLocked(ctx context.Context) error {
	if !linuxStandardBootBootstraps.CompareAndDelete(b.app, b) {
		return errors.New("bootstrap transfer lost original registration")
	}
	b.consumed.Store(true)
	return b.releaseParent(ctx)
}

// Close joins only this original bootstrap before parent cancellation. After
// transfer consumption the successor owns the peer; only detach our dependency.
func (b *linuxStandardBootBootstrapClient) Close(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if e := b.cleanup(ctx); e != nil {
		return e
	}
	if b.consumed.Load() {
		return b.releaseParent(ctx)
	}
	return nil
}
func (b *linuxStandardBootBootstrapClient) unsentAbsent(response linuxStandardServiceResponse, failure error) bool {
	if b.attempted || b.peer != nil || response.unconnectedSocket == "" {
		return false
	}
	operation, ok := failure.(*net.OpError)
	if !ok || operation.Op != "dial" || operation.Net != "unixpacket" {
		return false
	}
	address, ok := operation.Addr.(*net.UnixAddr)
	if !ok || address.Name != response.unconnectedSocket || address.Net != "unixpacket" {
		return false
	}
	call, ok := operation.Err.(*os.SyscallError)
	return ok && call.Syscall == "connect" && call.Err == syscall.ENOENT
}

func (b *linuxStandardBootBootstrapClient) releaseParent(ctx context.Context) error {
	if b == nil || b.parent == nil || b.parent.parent == nil {
		return errors.New("bootstrap lost its original parent dependency")
	}
	return b.parent.parent.releaseDependent(ctx, b)
}

package hopmeasure

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testEngine struct {
	mu           sync.Mutex
	generation   string
	servers      map[string]*httptest.Server
	destinations map[string]string
	requests     map[string]int
	lanes        map[string]string
	size         int
	wrongToken   bool
	badAck       bool
	dialContext  func(context.Context, string, string) (net.Conn, error)
}

func (e *testEngine) Identity() string { e.mu.Lock(); defer e.mu.Unlock(); return e.generation }
func (e *testEngine) Dial(ctx context.Context, tag, address string) (net.Conn, error) {
	e.mu.Lock()
	server, wanted, dial := e.servers[tag], e.destinations[tag], e.dialContext
	e.requests[tag]++
	e.mu.Unlock()
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, errors.New("native measurement requires the original request deadline")
	}
	if server == nil || address != wanted {
		return nil, fmt.Errorf("unexpected native dial tag/destination")
	}
	if dial != nil {
		return dial(ctx, "tcp", server.Listener.Addr().String())
	}
	target := server.Listener.Addr().String()
	if e.lanes != nil {
		target = e.lanes[tag]
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", target)
	if err == nil {
		// A native transport may retain this context while the socket is in use.
		context.AfterFunc(ctx, func() { connection.Close() })
	}
	return connection, err
}
func fixture(t *testing.T) (*Service, *testEngine) {
	t.Helper()
	e := &testEngine{
		generation: "generation-one:local", servers: map[string]*httptest.Server{}, requests: map[string]int{},
		destinations: map[string]string{}, size: 65536,
	}
	hops := []Hop{
		{ID: "one", Role: "entry", Tag: "routervpn-chain-0-0123456789ab-node-0123456789ab", API: "http://10.77.0.1:8787", Token: "token-one", Proof: strings.Repeat("a", 64)},
		{ID: "middle", Role: "intermediate", Tag: "routervpn-chain-1-123456789abc-node-123456789abc", API: "http://10.79.0.1:8787", Token: "token-middle", Proof: strings.Repeat("c", 64)},
		{ID: "two", Role: "exit", Tag: "routervpn-chain-2-23456789abcd-node-23456789abcd", API: "http://10.88.0.1:8787", Token: "token-two", Proof: strings.Repeat("b", 64)},
	}
	var lanes [][2]int
	if raw, ok := os.LookupEnv("ROUTERVPN_SMOKE_HOP_PORTS"); ok {
		if json.Unmarshal([]byte(raw), &lanes) != nil || len(lanes) != len(hops) {
			t.Fatal("native smoke requires a listener and HTTP service port for each original hop")
		}
		e.lanes, e.size = make(map[string]string), MaxBytes
	}
	for i, h := range hops {
		e.destinations[h.Tag] = strings.TrimPrefix(h.API, "http://")
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			e.mu.Lock()
			wrongToken := r.Header.Get("Authorization") != "Bearer "+h.Token
			e.wrongToken = e.wrongToken || wrongToken
			badAck := e.badAck && h.Role == "exit"
			e.mu.Unlock()
			if wrongToken {
				http.Error(w, "wrong hop credential", http.StatusForbidden)
				return
			}
			switch r.URL.Path {
			case "/health":
				json.NewEncoder(w).Encode(map[string]any{"ok": true, "node_id": h.Proof, "proof": "router-vpn-private-agent-v1"})
			case "/api/benchmark/download":
				var n int
				if _, err := fmt.Sscanf(r.URL.Query().Get("bytes"), "%d", &n); err != nil || n != e.size {
					t.Error("unexpected download size")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(n))
				w.Header().Set("X-Routervpn-Benchmark", "download-v1")
				w.Header().Set("X-Routervpn-Benchmark-Bytes", fmt.Sprint(n))
				w.Write(make([]byte, n))
			case "/api/benchmark/upload":
				n, err := io.Copy(io.Discard, r.Body)
				if err != nil {
					return
				}
				if badAck {
					n--
				}
				json.NewEncoder(w).Encode(map[string]any{"ok": true, "bytes": n, "direction": "upload", "server_receive_ms": 1, "peer": "10.77.0.2", "proof": "authenticated tunnel-peer private throughput sink"})
			default:
				t.Error("unexpected private API")
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		if lanes != nil {
			listen, service := lanes[i][0], lanes[i][1]
			if listen < 1 || listen > 65535 || service < 1 || service > 65535 || listen == service {
				t.Fatal("invalid native smoke ports")
			}
			server.Listener.Close()
			listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", service))
			if err != nil {
				t.Fatal(err)
			}
			server.Listener = listener
			e.lanes[h.Tag] = fmt.Sprintf("127.0.0.1:%d", listen)
		}
		server.Start()
		e.servers[h.Tag] = server
		t.Cleanup(server.Close)
	}
	s, err := NewOrderedContext(t.Context(), e, hops)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s, e
}
func status(t *testing.T, s *Service) Status {
	t.Helper()
	var result Status
	if err := json.Unmarshal([]byte(s.StatusJSON()), &result); err != nil {
		t.Fatal(err)
	}
	return result
}
func wait(t *testing.T, s *Service) Status {
	t.Helper()
	timeout := 6 * time.Second
	if _, native := os.LookupEnv("ROUTERVPN_SMOKE_HOP_PORTS"); native {
		timeout = RequestTimeout
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if result := status(t, s); result.Complete && result.Drained {
			return result
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("measurement did not terminate")
	return Status{}
}

func TestMeasuresActualSeparateHopBytesAndLatency(t *testing.T) {
	s, engine := fixture(t)
	id := strings.Repeat("1", 32)
	if err := s.Start(id, engine.size); err != nil {
		t.Fatal(err)
	}
	result := wait(t, s)
	if result.Request != id || len(result.Results) != len(s.hops) || result.Failure != "" {
		t.Fatal(result)
	}
	for i, row := range result.Results {
		if !row.Ready || row.ID != s.hops[i].ID || row.Role != s.hops[i].Role || row.Kind != "private-node" || row.Idle == nil || row.Idle.Samples != 6 || row.Download == nil || row.Upload == nil {
			t.Fatal(row)
		}
		if engine.lanes != nil {
			t.Logf("%s: %d authenticated responses, median %.3f ms, download %d bytes at %.2f Mbps, upload %d bytes at %.2f Mbps",
				row.Role, row.Idle.Samples, row.Idle.Median, row.Download.Bytes, row.Download.Mbps, row.Upload.Bytes, row.Upload.Mbps)
		}
		for _, transfer := range []*Transfer{row.Download, row.Upload} {
			if transfer.Bytes != int64(engine.size) || transfer.Seconds <= 0 ||
				transfer.Mbps != float64(transfer.Bytes)*8/transfer.Seconds/1e6 {
				t.Fatal("measured bytes/timing were lost or a rate was invented", transfer)
			}
		}
	}
	engine.mu.Lock()
	bad := engine.wrongToken
	for _, hop := range s.hops {
		bad = bad || engine.requests[hop.Tag] == 0
	}
	engine.mu.Unlock()
	if bad {
		t.Fatal("measurement substituted another hop or credential")
	}
	for _, secret := range []string{"token-one", "token-two", "10.77.0.1", "generation-one"} {
		if strings.Contains(s.StatusJSON(), secret) {
			t.Fatal("private control details leaked")
		}
	}
	read, stop := context.WithCancel(context.Background())
	stop()
	var unavailable Status
	if err := json.Unmarshal([]byte(s.StatusContextJSON(read)), &unavailable); err != nil {
		t.Fatal(err)
	}
	if unavailable.Request != id || unavailable.Stage != "observing" || unavailable.Complete || unavailable.Drained || len(unavailable.Results) != 0 {
		t.Fatal("expired reader published an unobserved result", unavailable)
	}
	if fresh := status(t, s); !fresh.Complete || !fresh.Drained || fresh.Stage != "complete" || len(fresh.Results) != len(s.hops) {
		t.Fatal("expired reader destroyed the original completed measurement", fresh)
	}
	id = strings.Repeat("3", 32)
	if err := s.StartOrderedResponseContext(context.Background(), id, PathResponseSamples); err != nil {
		t.Fatal(err)
	}
	live := wait(t, s)
	values, err := OrderedResponseLatencies(live, id, PathResponseSamples, s.hops, false)
	if err != nil || len(values) != len(s.hops) {
		t.Fatal("live responses did not measure every original prefix", live, err)
	}
	live.Results[1].ID = live.Results[0].ID
	if _, err := OrderedResponseLatencies(live, id, PathResponseSamples, s.hops, false); err == nil {
		t.Fatal("live responses accepted a substituted intermediate node")
	}
	// The legacy pair reuses its own retained entry and exit lanes.
	pairHops := []Hop{s.hops[0], s.hops[len(s.hops)-1]}
	for i, tag := range []string{"entry-wg", "proxy"} {
		old := pairHops[i].Tag
		engine.servers[tag], engine.destinations[tag] = engine.servers[old], engine.destinations[old]
		if engine.lanes != nil {
			engine.lanes[tag] = engine.lanes[old]
		}
		pairHops[i].Tag = tag
	}
	pair, err := NewContext(t.Context(), engine, pairHops)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	id = strings.Repeat("4", 32)
	if err := pair.StartPairResponseContext(t.Context(), id, PathResponseSamples); err != nil {
		t.Fatal(err)
	}
	if values, err := OrderedResponseLatencies(wait(t, pair), id, PathResponseSamples, pair.hops, false); err != nil || len(values) != 2 {
		t.Fatal("legacy pair lost its original entry or exit response", values, err)
	}
	public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != PublicHost || r.URL.Path != "/__down" || r.URL.Query().Get("bytes") != "1" {
			t.Error("public prefix changed the captured HTTPS endpoint")
		}
		w.Header().Set("Content-Length", "1")
		_, _ = w.Write([]byte("1"))
	}))
	defer public.Close()
	for i, imported := range []bool{false, true} {
		entry := pairHops[0]
		if imported {
			entry = Hop{ID: "ordinary", Role: "entry", Tag: "external-entry", Kind: "public-path"}
			engine.servers[entry.Tag], engine.destinations[entry.Tag] = public, PublicAddress
			if engine.lanes != nil {
				engine.lanes[entry.Tag] = public.Listener.Addr().String()
			}
		}
		engine.servers["custom-exit"], engine.destinations["custom-exit"] = public, PublicAddress
		if engine.lanes != nil {
			engine.lanes["custom-exit"] = public.Listener.Addr().String()
		}
		live, err := NewContext(t.Context(), engine, []Hop{entry, {ID: "public", Role: "exit", Tag: "custom-exit", Kind: "public-path"}})
		if err != nil {
			t.Fatal(err)
		}
		// Only this fixture uses its pinned local certificate; production always
		// verifies the fixed public hostname against the system trust store.
		live.publicTLS = &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
			if len(c.PeerCertificates) != 1 || !bytes.Equal(c.PeerCertificates[0].Raw, public.Certificate().Raw) {
				return errors.New("fixture certificate changed")
			}
			return nil
		}}
		if live.StartPublicPathResponse(strings.Repeat("5", 32), "other") == nil {
			t.Fatal("public response accepted another exit")
		}
		if err := live.StartPublicPathResponse(strings.Repeat(fmt.Sprint(5+i), 32), "public"); err != nil {
			t.Fatal(err)
		}
		rows := wait(t, live)
		if len(rows.Results) != 2 || rows.Failure != "" || !rows.Drained {
			t.Fatal("public pair did not drain both original lanes", rows)
		}
		for position, row := range rows.Results {
			if !row.Ready || row.ID != live.hops[position].ID || row.Response == nil || row.Response.Distribution.Samples != PathResponseSamples {
				t.Fatal("public pair lost an original prefix", row)
			}
		}
		if err := live.Close(); err != nil {
			t.Fatal(err)
		}
	}
	engine.mu.Lock()
	engine.generation = "different-original-owner"
	engine.mu.Unlock()
	if current := status(t, s); len(current.Results) != 0 || current.Stage != "invalidated" {
		t.Fatal("retired owner's results survived", current)
	}
}

// The documented custom-context hook holds the native child's cancellation
// after Done closes, so retirement must join the callback rather than observe
// cancellation alone. The real parent still supplies its deadline and lifetime.
type privateCallbackJoinParent struct {
	context.Context
	entered, release chan struct{}
	stops            atomic.Int64
	once             sync.Once
}

func (*privateCallbackJoinParent) Value(any) any { return nil }
func (c *privateCallbackJoinParent) AfterFunc(f func()) func() bool {
	stop := context.AfterFunc(c.Context, f)
	return func() bool {
		stopped := stop()
		c.stops.Add(1)
		c.once.Do(func() { close(c.entered) })
		<-c.release
		return stopped
	}
}

type privateCallbackJoinEngine struct {
	*testEngine
	observe func(context.Context) (string, error)
}

func (e *privateCallbackJoinEngine) IdentityContext(ctx context.Context) (string, error) {
	if e.observe != nil {
		return e.observe(ctx)
	}
	return e.Identity(), ctx.Err()
}

type privateCallbackJoinConn struct {
	net.Conn
	ctx             context.Context
	closed          chan struct{}
	once            sync.Once
	calls           atomic.Int64
	cancelledBefore atomic.Bool
}

func (c *privateCallbackJoinConn) Close() error {
	c.calls.Add(1)
	c.cancelledBefore.Store(errors.Is(c.ctx.Err(), context.Canceled))
	err := c.Conn.Close()
	c.once.Do(func() { close(c.closed) })
	return err
}

func TestFailedPrivateTransferNeverBecomesZeroSpeed(t *testing.T) {
	s, engine := fixture(t)
	engine.mu.Lock()
	engine.badAck = true
	engine.mu.Unlock()
	if err := s.Start(strings.Repeat("2", 32), 65536); err != nil {
		t.Fatal(err)
	}
	result := wait(t, s)
	if len(result.Results) != 3 || !result.Results[0].Ready || !result.Results[1].Ready || result.Results[2].Ready ||
		result.Results[2].Failure == "" || result.Results[2].Download != nil || result.Results[2].Upload != nil {
		t.Fatal("unproved transfer was retained as a measurement", result)
	}

	// The transport may return from Do while a native dial is still running.
	// The original request must cancel that dial and retain its late socket.
	native := make(chan context.Context, 1)
	release := make(chan struct{})
	socket, peer := net.Pipe()
	defer peer.Close()
	var unblock sync.Once
	finish := func() { unblock.Do(func() { close(release) }) }
	defer finish()
	engine.mu.Lock()
	engine.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		native <- ctx
		<-release
		return socket, nil
	}
	engine.mu.Unlock()
	id := strings.Repeat("3", 32)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := s.StartContext(ctx, id, 65536); err != nil {
		t.Fatal(err)
	}
	select {
	case call := <-native:
		cancel()
		select {
		case <-call.Done():
		case <-time.After(time.Second):
			t.Fatal("native dial outlived its cancelled private request")
		}
	case <-time.After(time.Second):
		t.Fatal("private request never reached its native dial")
	}
	if status(t, s).Drained {
		t.Fatal("private request released a native dial still in progress")
	}
	finish()
	if err := s.Drain(id); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("the late native socket survived request drain", err)
	}

	for _, boundary := range []string{"admission-refusal", "nil-native", "original-socket-close"} {
		t.Run("private-callback-join-"+boundary, func(t *testing.T) {
			service, native := fixture(t)
			request, cancelRequest := context.WithTimeout(t.Context(), 10*time.Second)
			callbackRelease := make(chan struct{})
			parent := &privateCallbackJoinParent{Context: request, entered: make(chan struct{}), release: callbackRelease}
			httpContext, cancelHTTP := context.WithCancel(t.Context())
			observeEntered, observeRelease := make(chan struct{}), make(chan struct{})
			dialEntered, dialRelease := make(chan context.Context, 1), make(chan struct{})
			local, peer := net.Pipe()
			socket := &privateCallbackJoinConn{Conn: local, closed: make(chan struct{})}
			engine := &privateCallbackJoinEngine{testEngine: native}
			if boundary == "admission-refusal" {
				engine.observe = func(ctx context.Context) (string, error) {
					close(observeEntered)
					<-observeRelease
					return engine.Identity(), ctx.Err()
				}
			}
			// This fresh three-hop fixture has not admitted any work.
			service.engine = engine
			native.mu.Lock()
			native.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				socket.ctx = ctx
				dialEntered <- ctx
				<-dialRelease
				if boundary == "original-socket-close" {
					return socket, nil
				}
				return nil, errors.New("held native dial returned no socket")
			}
			native.mu.Unlock()
			client := service.client(parent, service.hops[0])
			transport := client.Transport.(*privateMeasurementTransport)
			dialDone, retired := make(chan struct{}), make(chan struct{})
			var observeOnce, dialOnce, callbackOnce, retireOnce sync.Once
			releaseObserve := func() { observeOnce.Do(func() { close(observeRelease) }) }
			releaseDial := func() { dialOnce.Do(func() { close(dialRelease) }) }
			releaseCallback := func() { callbackOnce.Do(func() { close(callbackRelease) }) }
			retire := func() { retireOnce.Do(func() { go func() { client.CloseIdleConnections(); close(retired) }() }) }
			waitSignal := func(done <-chan struct{}, message string) {
				t.Helper()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal(message)
				}
			}
			t.Cleanup(func() {
				releaseObserve()
				releaseDial()
				releaseCallback()
				cancelHTTP()
				cancelRequest()
				retire()
				waitSignal(dialDone, "original private dial did not join cleanup")
				waitSignal(retired, "original private transport did not join cleanup")
				local.Close()
				peer.Close()
			})
			var result net.Conn
			var dialErr error
			go func() {
				result, dialErr = transport.dial(httpContext, "tcp", native.destinations[service.hops[0].Tag])
				close(dialDone)
			}()
			if boundary == "admission-refusal" {
				waitSignal(observeEntered, "original validity check never started")
			} else {
				select {
				case <-dialEntered:
				case <-time.After(3 * time.Second):
					t.Fatal("original native dial never started")
				}
			}
			cancelHTTP()
			waitSignal(parent.entered, "original cancellation callback never entered its held parent detach")
			// Done has closed, but the original cancellation callback is still
			// executing. Neither refusal nor a worker may retire on Done alone.
			releaseObserve()
			releaseDial()
			if boundary == "original-socket-close" {
				waitSignal(socket.closed, "original native socket Close never completed")
				transport.mu.Lock()
				retained := len(transport.connections) == 1
				for connection := range transport.connections {
					retained = retained && connection.Conn == socket
				}
				transport.mu.Unlock()
				if !retained || socket.calls.Load() != 1 || !socket.cancelledBefore.Load() {
					t.Fatal("original socket or existing cancel-before-Close ordering changed")
				}
			}
			retire()
			select {
			case <-dialDone:
				t.Fatal("private dial retired before its original cancellation callback joined")
			case <-retired:
				t.Fatal("private transport drained before its original cancellation callback joined")
			case <-time.After(50 * time.Millisecond):
			}
			releaseCallback()
			waitSignal(dialDone, "private dial failed to join its original cancellation callback")
			waitSignal(retired, "private transport failed to join its original cancellation callback")
			transport.mu.Lock()
			remaining := len(transport.connections)
			transport.mu.Unlock()
			native.mu.Lock()
			dials := native.requests[service.hops[0].Tag]
			native.mu.Unlock()
			wantDials := 1
			if boundary == "admission-refusal" {
				wantDials = 0
			}
			if result != nil || dialErr == nil || remaining != 0 || parent.stops.Load() != 1 || dials != wantDials || request.Err() != nil {
				t.Fatal("callback retirement changed the original request, native dial or socket ownership")
			}
		})
	}
}

type heldCandidateTestEngine struct {
	*testEngine
	held, blockObservation atomic.Bool
	observationFailure     atomic.Pointer[heldCandidateObservationFailure]
}

type heldCandidateObservationFailure struct{ err error }

func (e *heldCandidateTestEngine) IdentityContext(ctx context.Context) (string, error) {
	if e.blockObservation.Load() {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if failure := e.observationFailure.Swap(nil); failure != nil {
		return "", failure.err
	}
	return e.Identity(), ctx.Err()
}
func (e *heldCandidateTestEngine) VerifyMeasurement(ctx context.Context) error { return ctx.Err() }
func (e *heldCandidateTestEngine) BeginMeasurementContext(ctx context.Context) (func(), error) {
	if !e.held.CompareAndSwap(false, true) {
		return nil, ErrStale
	}
	return func() { e.held.Store(false) }, nil
}

type heldCandidateResponse struct {
	attempts            int
	entered, release    chan struct{}
	responding, proceed chan struct{}
	failAt              int
	responseError       error
	closeError          error
}

func (r *heldCandidateResponse) Respond(ctx context.Context, complete func() error) error {
	r.attempts++
	if r.attempts == 1 && r.responding != nil {
		close(r.responding)
		select {
		case <-r.proceed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if r.responseError != nil && r.attempts == r.failAt {
		return r.responseError
	}
	return errors.Join(ctx.Err(), complete())
}
func (r *heldCandidateResponse) Close() error {
	close(r.entered)
	<-r.release
	return r.closeError
}

func TestCandidateCancellationWaitsForOriginalTransportRetirement(t *testing.T) {
	engine := &heldCandidateTestEngine{testEngine: &testEngine{generation: "original"}}
	run := &heldCandidateResponse{entered: make(chan struct{}), release: make(chan struct{}), responding: make(chan struct{}), proceed: make(chan struct{})}
	target := CandidateTarget{ID: "replacement", SourceSHA256: strings.Repeat("1", 64), Address: "192.0.2.17:51820"}
	prefix := CandidatePrefix{ID: "entry", Tag: "routervpn-chain-0-123456789abc-node-123456789abc", CaptureSHA256: strings.Repeat("2", 64)}
	service, err := NewCapturedResponseRunContext(context.Background(), engine, prefix, []CandidateTarget{target}, CandidateInventoryBytes,
		func(_ context.Context, selected CandidateTarget) (CandidateResponseRun, error) {
			if selected != target {
				return nil, ErrStale
			}
			return run, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() { once.Do(func() { close(run.release) }) }
	t.Cleanup(func() {
		release()
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	id := strings.Repeat("3", 32)
	if err := service.Start(id, target.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-run.responding:
	case <-time.After(3 * time.Second):
		t.Fatal("candidate did not start its original response")
	}
	engine.blockObservation.Store(true)
	read, stop := context.WithTimeout(context.Background(), time.Second)
	var unavailable CandidateStatus
	readErr := json.Unmarshal([]byte(service.StatusContextJSON(read)), &unavailable)
	deadline := read.Err()
	stop()
	var expired CandidateStatus
	expiredErr := json.Unmarshal([]byte(service.StatusContextJSON(read)), &expired)
	engine.blockObservation.Store(false)
	close(run.proceed)
	if readErr != nil || deadline != nil || unavailable.Request != id ||
		!strings.HasPrefix(unavailable.Stage, "candidate:") || unavailable.Complete || unavailable.Drained || len(unavailable.Results) != 0 || !engine.held.Load() {
		t.Fatal("progress read blocked on native observation or published the original response worker", unavailable, readErr, deadline)
	}
	if expiredErr != nil || expired.Request != id || expired.Stage != "observing" || expired.Complete || expired.Drained || len(expired.Results) != 0 {
		t.Fatal("expired progress reader published an unobserved result", expired, expiredErr)
	}
	select {
	case <-run.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("candidate did not reach original transport retirement")
	}
	service.Cancel(strings.Repeat("9", 32))
	var blocked CandidateStatus
	if err := json.Unmarshal([]byte(service.StatusJSON()), &blocked); err != nil {
		t.Fatal(err)
	}
	if blocked.Request != id || blocked.Stage == "cancelled" || !engine.held.Load() || blocked.Drained || len(blocked.Results) != 0 {
		t.Fatal("original scope or result escaped blocked retirement")
	}
	if _, ok := service.FailureObservation(id); ok {
		t.Fatal("failure observation escaped the original transport retirement")
	}
	service.Cancel(id)
	release()
	if err := service.Drain(id); err != nil {
		t.Fatal(err)
	}
	var done CandidateStatus
	if err := json.Unmarshal([]byte(service.StatusJSON()), &done); err != nil {
		t.Fatal(err)
	}
	if !done.Drained || len(done.Results) != 0 || engine.held.Load() || run.attempts != LatencyBenchmarkSamples {
		t.Fatal("cancellation lost its exact response count or joined cleanup", done)
	}
	if observed, ok := service.FailureObservation(id); !ok || observed.Stage != "final-boundary" ||
		observed.CompletedSamples != LatencyBenchmarkSamples || !observed.Cause.Cancelled {
		t.Fatal("joined cancellation lost its original failed boundary", observed, ok)
	}
	cancelledRequest := id
	// A later completed candidate still requires a fresh owner observation.
	// Progress snapshots cannot turn the original worker's result into a cache.
	run = &heldCandidateResponse{entered: make(chan struct{}), release: make(chan struct{})}
	close(run.release)
	id = strings.Repeat("4", 32)
	if err := service.Start(id, target.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.Drain(id); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(service.StatusJSON()), &done); err != nil || !done.Complete || !done.Drained ||
		done.Stage != "complete" || done.CandidateID != target.ID || len(done.Results) != 1 || !done.Results[0].Ready ||
		run.attempts != LatencyBenchmarkSamples || engine.held.Load() {
		t.Fatal("original completed candidate lost its fresh observation or fifty responses", done, err)
	}
	if _, ok := service.FailureObservation(cancelledRequest); ok {
		t.Fatal("later successful request exposed a prior worker failure")
	}
	if _, ok := service.FailureObservation(id); ok {
		t.Fatal("successful candidate manufactured a failure observation")
	}
	engine.mu.Lock()
	engine.generation = "replacement-owner"
	engine.mu.Unlock()
	done = CandidateStatus{}
	if err := json.Unmarshal([]byte(service.StatusJSON()), &done); err != nil || done.Stage != "invalidated" || len(done.Results) != 0 || done.CandidateID != "" {
		t.Fatal("completed candidate survived a changed original owner", done, err)
	}

	const privateFailure = "original-private-token at 10.97.3.1:8787 source-owner"
	closed := errors.Join(errors.New(privateFailure), net.ErrClosed)
	for _, test := range []struct {
		name, stage                 string
		phaseError, responseError   error
		failAt, attempts, completed int
		cause                       CandidateFailureCause
		sample                      CandidateSampleFailure
	}{
		{"phase", "sample-phase", errors.Join(errors.New(privateFailure), context.DeadlineExceeded), nil, 0, 0, 0,
			CandidateFailureCause{Present: true, Deadline: true, Timeout: true}, CandidateSampleFailure{}},
		{"response", "sample-response", nil, errors.Join(errors.New(privateFailure), io.ErrUnexpectedEOF), 3, 3, 2,
			CandidateFailureCause{Present: true, UnexpectedEOF: true}, CandidateSampleFailure{ResponseError: true, InvalidElapsed: true}},
		{"retirement", "response-retirement", nil, nil, 0, LatencyBenchmarkSamples, LatencyBenchmarkSamples,
			CandidateFailureCause{Present: true, ClosedNetwork: true}, CandidateSampleFailure{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			engine := &heldCandidateTestEngine{testEngine: &testEngine{generation: "original-failure-owner"}}
			run := &heldCandidateResponse{entered: make(chan struct{}), release: make(chan struct{}),
				failAt: test.failAt, responseError: test.responseError, closeError: closed}
			originalRun := run
			armPhase := test.phaseError != nil
			service, err := NewCapturedResponseRunContext(context.Background(), engine, prefix, []CandidateTarget{target}, CandidateInventoryBytes,
				func(_ context.Context, selected CandidateTarget) (CandidateResponseRun, error) {
					if selected != target {
						return nil, ErrStale
					}
					if armPhase {
						engine.observationFailure.Store(&heldCandidateObservationFailure{test.phaseError})
						armPhase = false
					}
					return run, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(originalRun.release) }) }
			t.Cleanup(func() {
				release()
				if err := service.Close(); err != nil {
					t.Error(err)
				}
			})
			id := strings.Repeat("5", 32)
			if err := service.Start(id, target.ID); err != nil {
				t.Fatal(err)
			}
			select {
			case <-originalRun.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("failed response did not enter original transport retirement")
			}
			if _, ok := service.FailureObservation(id); ok || !engine.held.Load() {
				t.Fatal("failed response published before original transport and scope joined")
			}
			release()
			if err := service.Drain(id); err != nil {
				t.Fatal(err)
			}
			observed, ok := service.FailureObservation(id)
			if !ok || observed.Stage != test.stage || observed.CompletedSamples != test.completed ||
				observed.Cause != test.cause || observed.Sample != test.sample ||
				observed.Retirement != (CandidateFailureCause{Present: true, ClosedNetwork: true}) ||
				originalRun.attempts != test.attempts || engine.held.Load() {
				t.Fatal("first failure or later original retirement cause was replaced", observed, ok, originalRun.attempts)
			}
			if _, ok := service.FailureObservation(strings.Repeat("6", 32)); ok {
				t.Fatal("unrelated request obtained the original worker failure")
			}
			service.service.mu.Lock()
			_, availableWhileLocked := service.FailureObservation(id)
			service.service.mu.Unlock()
			if availableWhileLocked {
				t.Fatal("failure observer crossed a contended original owner")
			}
			encoded, err := json.Marshal(observed)
			public := service.StatusJSON()
			if err != nil || strings.Contains(string(encoded), privateFailure) || strings.Contains(public, privateFailure) ||
				strings.Contains(public, "completed_samples") || strings.Contains(public, "closed_network") {
				t.Fatal("failure diagnostics exposed private error text or entered public status", err)
			}
			var failed CandidateStatus
			if err := json.Unmarshal([]byte(public), &failed); err != nil || !failed.Complete || !failed.Drained ||
				len(failed.Results) != 1 || failed.Results[0].Ready || failed.Results[0].Benchmark != nil {
				t.Fatal("diagnostic observation changed the original no-score result", failed, err)
			}
			// A later original worker must neither inherit the diagnostic nor
			// recover a score without its own fifty joined responses.
			run = &heldCandidateResponse{entered: make(chan struct{}), release: make(chan struct{})}
			close(run.release)
			next := strings.Repeat("7", 32)
			if err := service.Start(next, target.ID); err != nil {
				t.Fatal(err)
			}
			if _, ok := service.FailureObservation(id); ok {
				t.Fatal("replacement request exposed a stale worker diagnostic")
			}
			if err := service.Drain(next); err != nil {
				t.Fatal(err)
			}
			if _, ok := service.FailureObservation(next); ok {
				t.Fatal("successful replacement retained the original failure")
			}
			var succeeded CandidateStatus
			if err := json.Unmarshal([]byte(service.StatusJSON()), &succeeded); err != nil || !succeeded.Complete || !succeeded.Drained ||
				len(succeeded.Results) != 1 || !succeeded.Results[0].Ready || run.attempts != LatencyBenchmarkSamples || engine.held.Load() {
				t.Fatal("failure observer changed later original successful measurement", succeeded, err)
			}
		})
	}
}

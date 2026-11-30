package common

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func dnsProbeTestServer(t *testing.T, network, address string, reply func([]byte) []byte) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			buf := make([]byte, 65536)
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			calls.Add(1)
			if response := reply(buf[:n]); response != nil {
				if _, err := conn.WriteTo(response, addr); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { conn.Close(); <-done })
	return conn.LocalAddr().String(), &calls
}

func TestDNSUDPProbeBindsOriginalQuestionAndResponse(t *testing.T) {
	for _, tc := range []struct {
		network, address string
		qtype            uint16
		corrupt          bool
	}{
		{"udp4", "127.0.0.1:0", 1, false},
		{"udp6", "[::1]:0", 28, false},
		{"udp4", "127.0.0.1:0", 1, true},
	} {
		endpoint, calls := dnsProbeTestServer(t, tc.network, tc.address, func(q []byte) []byte {
			if binary.BigEndian.Uint16(q[len(q)-4:len(q)-2]) != tc.qtype {
				t.Error("probe changed its original question type")
			}
			q[2] |= 128
			if tc.corrupt {
				q[0]++
			}
			return q
		})
		duration, err := ProbeDNSUDP(context.Background(), endpoint, tc.qtype, time.Second)
		// Protocol validity, not an invented positive minimum RTT, decides success.
		if (!tc.corrupt && (err != nil || duration < 0)) || (tc.corrupt && (err == nil || duration != 0)) {
			t.Fatalf("original response binding lost: duration=%s err=%v", duration, err)
		}
		if calls.Load() != 1 {
			t.Fatal("probe did not use exactly one owned query")
		}
	}
}

func TestDNSUDPProbeCancellationClosesTheOwnedSocket(t *testing.T) {
	started := make(chan struct{}, 1)
	endpoint, calls := dnsProbeTestServer(t, "udp4", "127.0.0.1:0", func(q []byte) []byte {
		select {
		case started <- struct{}{}:
		default:
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := ProbeDNSUDP(ctx, endpoint, 1, 5*time.Second); done <- err }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled probe retained socket until timeout")
	}
	if calls.Load() != 1 {
		t.Fatal("cancelled probe retried")
	}
	if _, err := ProbeDNSUDP(ctx, endpoint, 1, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled request=%v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("pre-cancelled probe issued traffic")
	}

	// Every DNS owner must retire its original cancellation callback, including
	// when multiple callers join an already-stopped registration.
	t.Run("DNS callback stopped before cancellation", func(t *testing.T) {
		owner, cancelOwner := context.WithCancel(context.Background())
		defer cancelOwner()
		called := make(chan struct{}, 1)
		join := AfterDNSCancellation(owner, func() { called <- struct{}{} })
		joined := make(chan struct{}, 2)
		for i := 0; i < 2; i++ {
			go func() { join(); joined <- struct{}{} }()
		}
		for i := 0; i < 2; i++ {
			select {
			case <-joined:
			case <-time.After(time.Second):
				t.Fatal("repeated stop waited for a callback that cannot start")
			}
		}
		join()
		cancelOwner()
		select {
		case <-called:
			t.Fatal("stopped DNS callback ran after retirement")
		case <-time.After(50 * time.Millisecond):
		}
	})
	for _, alreadyCancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("DNS callback joined after cancellation/already=%t", alreadyCancelled), func(t *testing.T) {
			owner, cancelOwner := context.WithCancel(context.Background())
			defer cancelOwner()
			entered, callbackDone, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			var releaseOnce sync.Once
			releaseCallback := func() { releaseOnce.Do(func() { close(release) }) }
			defer releaseCallback()
			if alreadyCancelled {
				cancelOwner()
			}
			join := AfterDNSCancellation(owner, func() {
				defer close(callbackDone)
				calls.Add(1)
				close(entered)
				<-release
			})
			cancelOwner()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("original DNS cancellation callback did not start")
			}
			joining, joined := make(chan struct{}, 2), make(chan struct{}, 2)
			completed := 0
			defer func() {
				releaseCallback()
				for completed < 2 {
					select {
					case <-joined:
						completed++
					case <-time.After(time.Second):
						t.Error("DNS callback join worker did not retire")
						return
					}
				}
			}()
			for i := 0; i < 2; i++ {
				go func() { joining <- struct{}{}; join(); joined <- struct{}{} }()
			}
			for i := 0; i < 2; i++ {
				select {
				case <-joining:
				case <-time.After(time.Second):
					t.Fatal("DNS callback join worker did not start")
				}
			}
			select {
			case <-joined:
				completed++
				t.Fatal("DNS retirement returned while the original callback was still blocked")
			case <-time.After(50 * time.Millisecond):
			}
			releaseCallback()
			for completed < 2 {
				select {
				case <-joined:
					completed++
				case <-time.After(time.Second):
					t.Fatal("DNS retirement did not join the released original callback")
				}
			}
			join()
			select {
			case <-callbackDone:
			default:
				t.Fatal("DNS retirement lost original callback completion")
			}
			if calls.Load() != 1 {
				t.Fatal("DNS retirement registered another callback")
			}
		})
	}

	// Cancellation may close a socket before its original owner drains it.
	// Only an entirely already-closed result may acknowledge that retirement.
	failure := errors.New("original socket close failed")
	var atLimit error = net.ErrClosed
	for i := 0; i < 31; i++ {
		atLimit = fmt.Errorf("owned close: %w", atLimit)
	}
	for _, tc := range []struct {
		name         string
		err          error
		pipe, closed bool
	}{
		{"nil", nil, false, false},
		{"closed", net.ErrClosed, false, true},
		{"wrapped", fmt.Errorf("owned close: %w", net.ErrClosed), false, true},
		{"joined-closed", errors.Join(net.ErrClosed, fmt.Errorf("owned close: %w", net.ErrClosed)), false, true},
		{"pipe-not-admitted", io.ErrClosedPipe, false, false},
		{"pipe-admitted", io.ErrClosedPipe, true, true},
		{"closed-and-pipe", errors.Join(net.ErrClosed, io.ErrClosedPipe), true, true},
		{"closed-and-refused-pipe", errors.Join(net.ErrClosed, io.ErrClosedPipe), false, false},
		{"failure", failure, true, false},
		{"mixed", errors.Join(net.ErrClosed, failure), false, false},
		{"reverse-mixed", errors.Join(failure, net.ErrClosed), false, false},
		{"nested-mixed", fmt.Errorf("owned close: %w", errors.Join(io.ErrClosedPipe, errors.Join(net.ErrClosed, failure))), true, false},
		{"context-mixed", errors.Join(net.ErrClosed, context.Canceled), true, false},
		{"is-masquerade", socketCloseTestIs{}, true, false},
		{"empty-join", socketCloseTestJoin{}, true, false},
		{"nil-leaf", socketCloseTestJoin{net.ErrClosed, nil}, true, false},
		{"cycle", &socketCloseTestCycle{}, true, false},
		{"at-bound", atLimit, false, true},
		{"over-bound", fmt.Errorf("owned close: %w", atLimit), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if actual := SocketClosedOnly(tc.err, tc.pipe); actual != tc.closed {
				t.Fatalf("closed-only=%t; want %t", actual, tc.closed)
			}
		})
	}
}

type socketCloseTestIs struct{}

func (socketCloseTestIs) Error() string { return "not an original closed sentinel" }
func (socketCloseTestIs) Is(error) bool { return true }

type socketCloseTestJoin []error

func (socketCloseTestJoin) Error() string     { return "malformed joined close" }
func (e socketCloseTestJoin) Unwrap() []error { return e }

type socketCloseTestCycle struct{}

func (*socketCloseTestCycle) Error() string   { return "cyclic close error" }
func (e *socketCloseTestCycle) Unwrap() error { return e }

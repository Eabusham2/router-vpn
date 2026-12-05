package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"router-vpn/internal/desktopnetwork"
)

// A captured tunnel implements only dialing. HTTP and TLS continue to own
// framing, certificate verification and the provider's public hostname.
type speedLabTunnelDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type speedLabTunnelDialerKey struct{}
type speedLabTunnelDialCapture struct{ dialer speedLabTunnelDialer }
type speedLabRequestContextKey struct{}

func withSpeedLabTunnelDialer(ctx context.Context, dialer speedLabTunnelDialer) context.Context {
	return context.WithValue(ctx, speedLabTunnelDialerKey{}, speedLabTunnelDialCapture{dialer})
}

// A Router path proof does not imply that this controller's sockets follow it:
// per-app routing may deliberately bypass the controller. Use the original
// native measurement transport or decline the measurement before any load.
func speedLabMeasurementPathContext(ctx context.Context, a *app, identity speedLabPathIdentity) (context.Context, error) {
	if ctx == nil || a == nil {
		return nil, errors.New("Speed Lab transport requires its original caller and app")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if identity.Standard != nil {
		return withSpeedLabTunnelDialer(ctx, identity.Standard), nil
	}
	if identity.GraphOK || identity.External != nil || identity.Tor != nil || identity.Imported != nil || identity.Ordered != nil {
		return ctx, nil // Existing non-Router execution lanes retain their own contracts.
	}
	if dialer, handled, err := captureSpeedLabPlatformTunnelDialer(ctx, a, identity); handled || err != nil {
		if err != nil {
			return nil, err
		}
		if dialer == nil {
			return nil, errors.New("Speed Lab captured no native Router transport")
		}
		return withSpeedLabTunnelDialer(ctx, dialer), nil
	}
	if identity.Node == nil || identity.Node.pairedNode == nil || identity.Linux != nil {
		return nil, errors.New("Speed Lab Router measurement has no captured native HTTP transport; the connection is retained")
	}
	if err := desktopnetwork.LockContext(ctx, &a.mu); err != nil {
		return nil, err
	}
	st := a.state
	profile, found := a.profileByIDLocked(identity.RouterID)
	profile = cloneRouterProfile(profile)
	a.mu.Unlock()
	if !found {
		return nil, errors.New("Speed Lab Router transport lost its captured profile")
	}
	// Binding a socket to the retained TUN does not override process routing
	// inside that TUN. A final-outbound measurement lane is required for split
	// profiles; scoring the controller's excluded lane would be a bypass result.
	if desktopHasAppRouting(profile) {
		return nil, errors.New("Speed Lab per-app Router measurement requires a captured final-outbound transport; the connection is retained")
	}
	paired, err := captureDesktopPairedMeasurement(ctx, a, profile, st)
	if err != nil || paired == nil {
		return nil, errors.Join(err, errors.New("Speed Lab Router transport could not capture its original native reader"))
	}
	i := paired.identity
	if i.launch != identity.Node || i.command != identity.Command || i.profileID != identity.RouterID || i.session != identity.NodeSession || i.source != identity.NodeSource || i.network != identity.Network {
		return nil, errors.New("Speed Lab Router transport belongs to another process, source, session or network")
	}
	return withDesktopPairedMeasurement(ctx, paired), nil
}

// Reuse the one joined Speed Lab observer for the captured reader/receipt
// epoch as well as the existing session identity. There is no second monitor.
func validateSpeedLabMeasurementTransportContext(ctx context.Context) error {
	if ctx == nil {
		return errors.New("Speed Lab transport observation has no original caller")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if raw := ctx.Value(desktopPairedMeasurementContextKey{}); raw != nil {
		paired, ok := raw.(*desktopPairedMeasurementBinding)
		if !ok || paired == nil {
			return errors.New("Speed Lab transport lost its captured native binding")
		}
		return paired.current(ctx)
	}
	if capture, ok := ctx.Value(speedLabTunnelDialerKey{}).(speedLabTunnelDialCapture); ok {
		if current, ok := capture.dialer.(interface{ Current(context.Context) error }); ok {
			return current.Current(ctx)
		}
	}
	return ctx.Err()
}

type speedLabTunnelTransport struct {
	transport *http.Transport
	owner     context.Context
}

// Dial admission may end when DialContext returns. The successful socket
// remains owned by this request (and its captured path) until response closure.
func speedLabDialLifetime(ctx context.Context) context.Context {
	if lifetime, ok := ctx.Value(speedLabRequestContextKey{}).(context.Context); ok && lifetime != nil {
		return lifetime
	}
	return ctx
}

type speedLabResponseBody struct {
	io.ReadCloser
	finish func()
}

func (b *speedLabResponseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.finish()
	}
	return n, err
}
func (b *speedLabResponseBody) Close() error {
	err := b.ReadCloser.Close()
	b.finish()
	return err
}

func (t *speedLabTunnelTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	// http.Transport deliberately uses WithoutCancel when it dials. A value
	// retains this exact request context, including http.Client's shorter
	// timeout, through that transformation without changing its URL or Host.
	var lifetime context.Context
	var cancel context.CancelFunc
	if deadline, bounded := t.owner.Deadline(); bounded {
		lifetime, cancel = context.WithDeadline(request.Context(), deadline)
	} else {
		lifetime, cancel = context.WithCancel(request.Context())
	}
	stopOwner := context.AfterFunc(t.owner, func() {
		if t.owner.Err() != context.DeadlineExceeded {
			cancel()
		}
	})
	finish := func() { stopOwner(); cancel() }
	if err := errors.Join(t.owner.Err(), lifetime.Err()); err != nil {
		finish()
		return nil, err
	}
	ctx := context.WithValue(lifetime, speedLabRequestContextKey{}, lifetime)
	response, err := t.transport.RoundTrip(request.Clone(ctx))
	if err != nil {
		finish()
		return response, err
	}
	if response.Body == nil {
		finish()
	} else {
		response.Body = &speedLabResponseBody{ReadCloser: response.Body, finish: finish}
	}
	return response, nil
}
func (t *speedLabTunnelTransport) CloseIdleConnections() { t.transport.CloseIdleConnections() }

func newSpeedLabHTTPClientContext(ctx context.Context, timeout time.Duration) (*http.Client, error) {
	if ctx == nil {
		return nil, errors.New("Speed Lab HTTP requires its original caller")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if raw := ctx.Value(desktopPairedMeasurementContextKey{}); raw != nil {
		paired, ok := raw.(*desktopPairedMeasurementBinding)
		if !ok || paired == nil {
			return nil, errors.New("Speed Lab HTTP lost its captured native Router binding")
		}
		return paired.httpClient(ctx, timeout)
	}
	client := newSpeedLabHTTPClient(timeout)
	capture, present := ctx.Value(speedLabTunnelDialerKey{}).(speedLabTunnelDialCapture)
	if !present {
		return client, nil
	}
	transport := client.Transport.(*http.Transport)
	transport.Proxy = nil
	transport.DialTLS, transport.DialTLSContext = nil, nil
	if transport.TLSClientConfig != nil {
		// The cloned transport may have test/custom defaults. The URL's public
		// hostname and ordinary certificate validation remain authoritative.
		transport.TLSClientConfig.ServerName = ""
		transport.TLSClientConfig.InsecureSkipVerify = false
	}
	transport.DialContext = func(dialCtx context.Context, network, address string) (net.Conn, error) {
		requestCtx, ok := dialCtx.Value(speedLabRequestContextKey{}).(context.Context)
		if !ok || requestCtx == nil || capture.dialer == nil {
			return nil, errors.New("captured speed-test dial has no original request or tunnel")
		}
		var call context.Context
		var cancel context.CancelFunc
		if deadline, bounded := ctx.Deadline(); bounded {
			call, cancel = context.WithDeadline(requestCtx, deadline)
		} else {
			call, cancel = context.WithCancel(requestCtx)
		}
		stopOwner := context.AfterFunc(ctx, func() {
			// The same deadline already bounds call. Do not race its timer
			// by converting DeadlineExceeded into Cancelled.
			if ctx.Err() != context.DeadlineExceeded {
				cancel()
			}
		})
		stopDial := context.AfterFunc(dialCtx, cancel)
		defer func() { stopOwner(); stopDial(); cancel() }()
		if err := errors.Join(ctx.Err(), requestCtx.Err(), dialCtx.Err(), call.Err()); err != nil {
			return nil, err
		}
		call = context.WithValue(call, speedLabRequestContextKey{}, requestCtx)
		connection, err := capture.dialer.DialContext(call, network, address)
		err = errors.Join(err, ctx.Err(), requestCtx.Err(), dialCtx.Err(), call.Err())
		if err != nil {
			if connection != nil {
				err = errors.Join(err, connection.Close())
			}
			return nil, err
		}
		if connection == nil {
			return nil, errors.New("captured speed-test tunnel returned no connection")
		}
		return connection, nil
	}
	client.Transport = &speedLabTunnelTransport{transport: transport, owner: ctx}
	return client, nil
}

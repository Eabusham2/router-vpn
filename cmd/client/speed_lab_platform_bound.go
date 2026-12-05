//go:build linux || windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"router-vpn/internal/desktopnetwork"
	"router-vpn/internal/dnsmeasure"
)

// This local transport is a captured ordinary Router TUN, never an OS-default
// dialer. The existing joined Speed Lab observer calls Current around the run.
// Split/per-app graphs are not admitted by either platform capture.
type speedLabNativeBoundDialer struct {
	owner       context.Context
	processDone <-chan struct{}
	receipt     desktopnetwork.DesktopNetworkReceipt
	ipv6        bool
	current     func(context.Context) error
	source      func(context.Context) (string, error)
	bind        func(context.Context, string, syscall.RawConn) error
	kernel      func(context.Context) error
}

func (d *speedLabNativeBoundDialer) active(ctx context.Context) error {
	if d == nil || ctx == nil || d.owner == nil || d.processDone == nil || d.current == nil || d.bind == nil || d.kernel == nil || d.source == nil {
		return errors.New("Speed Lab lost its captured native socket owner")
	}
	if err := errors.Join(ctx.Err(), d.owner.Err()); err != nil {
		return err
	}
	select {
	case <-d.processDone:
		return errors.New("Speed Lab native process exited")
	default:
	}
	return nil
}

func (d *speedLabNativeBoundDialer) Current(ctx context.Context) error {
	if err := d.active(ctx); err != nil {
		return err
	}
	if err := d.current(ctx); err != nil {
		return err
	}
	if err := d.kernel(ctx); err != nil {
		return err
	}
	return d.active(ctx)
}

// Cache attribution consumes the sealed input retained by this same runtime,
// not whichever generated files happen to exist when the response completes.
func (d *speedLabNativeBoundDialer) PerformanceSource(ctx context.Context) (string, error) {
	if err := d.Current(ctx); err != nil {
		return "", err
	}
	value, err := d.source(ctx)
	if err != nil || value == "" {
		return "", errors.Join(err, errors.New("Speed Lab native source is unavailable"))
	}
	if err := d.Current(ctx); err != nil {
		return "", err
	}
	return value, nil
}

func speedLabNativeNetworkCurrent(ctx context.Context, captured desktopnetwork.DesktopNetworkReceipt) error {
	if err := captured.Validate(); err != nil {
		return err
	}
	iface, addresses, err := desktopnetwork.InterfaceContext(ctx, int(captured.Index))
	if err != nil || iface == nil || iface.Index != int(captured.Index) || iface.Name != captured.Name || iface.MTU != captured.MTU || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return errors.Join(err, errors.New("Speed Lab changed its captured kernel TUN"))
	}
	for _, expected := range captured.Addresses {
		found := false
		for _, actual := range addresses {
			if actual.String() == expected {
				found = true
				break
			}
		}
		if !found {
			return errors.New("Speed Lab TUN lost its captured source address")
		}
	}
	return ctx.Err()
}

func (d *speedLabNativeBoundDialer) local(ipv6 bool) (netip.Addr, error) {
	for _, value := range d.receipt.Addresses {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return netip.Addr{}, err
		}
		ip := prefix.Addr()
		if ip.Is6() == ipv6 && ip.IsValid() && !ip.Is4In6() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && ip.Zone() == "" {
			return ip, nil
		}
	}
	return netip.Addr{}, errors.New("Speed Lab has no captured TUN source for this family")
}

func (d *speedLabNativeBoundDialer) dialLiteral(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	if err := d.Current(ctx); err != nil {
		return nil, err
	}
	local, err := d.local(remote.Addr().Is6())
	if err != nil || remote.Addr().Is6() && !d.ipv6 {
		return nil, errors.Join(err, errors.New("Speed Lab address family is outside its captured TUN"))
	}
	network := "tcp4"
	if remote.Addr().Is6() {
		network = "tcp6"
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(local.AsSlice())}, ControlContext: func(call context.Context, actualNetwork, address string, raw syscall.RawConn) error {
		if actualNetwork != network || address != remote.String() {
			return errors.New("Speed Lab changed its bound socket target")
		}
		if err := d.Current(call); err != nil {
			return err
		}
		if err := d.bind(call, actualNetwork, raw); err != nil {
			return err
		}
		return d.Current(call)
	}}
	connection, err := dialer.DialContext(ctx, network, remote.String())
	if err != nil {
		return nil, err
	}
	actualLocal, localOK := connection.LocalAddr().(*net.TCPAddr)
	actualRemote, remoteOK := connection.RemoteAddr().(*net.TCPAddr)
	if !localOK || !remoteOK || actualLocal.AddrPort().Addr().Unmap() != local || actualRemote.AddrPort() != remote {
		_ = connection.Close()
		return nil, errors.New("Speed Lab socket source or peer escaped its captured TUN")
	}
	if err := d.Current(ctx); err != nil {
		_ = connection.Close()
		return nil, err
	}
	// DialContext's admission may end on return. Retain the original HTTP
	// request/timeout and native owner until the actual socket is closed.
	lifetime := speedLabDialLifetime(ctx)
	owned := &speedLabNativeBoundConn{Conn: connection, dialer: d, request: lifetime}
	owned.stopRequest = context.AfterFunc(lifetime, owned.closeOwned)
	owned.stopOwner = context.AfterFunc(d.owner, owned.closeOwned)
	if err := errors.Join(d.active(lifetime), lifetime.Err()); err != nil {
		_ = owned.Close()
		return nil, err
	}
	return owned, nil
}

const speedLabNativeDNSInjection = "198.18.0.53:53"

// DNS is injected as TCP into the original TUN, ahead of LAN/app routing in
// the sealed graph. The selected native DNS owner remains authoritative.
func (d *speedLabNativeBoundDialer) lookup(parent context.Context, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var addresses []netip.Addr
	for _, ipv6 := range []bool{false, true} {
		if ipv6 && !d.ipv6 {
			continue
		}
		query, err := dnsmeasure.TransportBootstrapQuery(name, ipv6)
		if err != nil {
			return nil, err
		}
		connection, err := d.dialLiteral(ctx, netip.MustParseAddrPort(speedLabNativeDNSInjection))
		if err != nil {
			return nil, err
		}
		answer, exchangeErr := func() ([]byte, error) {
			defer connection.Close()
			deadline, _ := ctx.Deadline()
			if err := connection.SetDeadline(deadline); err != nil {
				return nil, err
			}
			message := make([]byte, 2+len(query))
			binary.BigEndian.PutUint16(message, uint16(len(query)))
			copy(message[2:], query)
			for len(message) > 0 {
				n, err := connection.Write(message)
				if err != nil {
					return nil, err
				}
				if n <= 0 {
					return nil, io.ErrShortWrite
				}
				message = message[n:]
			}
			var size [2]byte
			if _, err := io.ReadFull(connection, size[:]); err != nil {
				return nil, err
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n < 12 || n > 16<<10 {
				return nil, errors.New("Speed Lab selected DNS reply exceeded its bound")
			}
			body := make([]byte, n)
			_, err := io.ReadFull(connection, body)
			return body, err
		}()
		if exchangeErr != nil {
			return nil, exchangeErr
		}
		values, err := dnsmeasure.TransportBootstrapAnswers(query, answer)
		if err != nil {
			return nil, err
		}
		for _, ip := range values {
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.Is4In6() && ip.Zone() == "" && (d.ipv6 || ip.Is4()) {
				addresses = append(addresses, ip)
			}
		}
		if err := d.Current(ctx); err != nil {
			return nil, err
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("Speed Lab selected DNS returned no usable provider address")
	}
	return addresses, nil
}

func (d *speedLabNativeBoundDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.Current(ctx); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || network != "tcp" || !strings.EqualFold(host, "speed.cloudflare.com") || port != "443" {
		return nil, errors.New("Speed Lab native transport refuses another HTTP authority")
	}
	ips, err := d.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	var failure error
	for _, ip := range ips {
		connection, err := d.dialLiteral(ctx, netip.AddrPortFrom(ip, 443))
		if err == nil {
			return connection, nil
		}
		failure = err
		if err := d.active(ctx); err != nil {
			return nil, err
		}
	}
	return nil, failure
}

type speedLabNativeBoundConn struct {
	net.Conn
	dialer                 *speedLabNativeBoundDialer
	request                context.Context
	stopRequest, stopOwner func() bool
	once                   sync.Once
	err                    error
}

func (c *speedLabNativeBoundConn) closeOwned() { c.once.Do(func() { c.err = c.Conn.Close() }) }
func (c *speedLabNativeBoundConn) Close() error {
	if c.stopRequest != nil {
		c.stopRequest()
	}
	if c.stopOwner != nil {
		c.stopOwner()
	}
	c.closeOwned()
	return c.err
}
func (c *speedLabNativeBoundConn) Read(p []byte) (int, error) {
	if err := c.dialer.active(c.request); err != nil {
		_ = c.Close()
		return 0, err
	}
	n, err := c.Conn.Read(p)
	if stale := c.dialer.active(c.request); stale != nil {
		_ = c.Close()
		return n, errors.Join(err, stale)
	}
	return n, err
}
func (c *speedLabNativeBoundConn) Write(p []byte) (int, error) {
	if err := c.dialer.active(c.request); err != nil {
		_ = c.Close()
		return 0, err
	}
	n, err := c.Conn.Write(p)
	if stale := c.dialer.active(c.request); stale != nil {
		_ = c.Close()
		return n, errors.Join(err, stale)
	}
	return n, err
}

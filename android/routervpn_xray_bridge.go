//go:build android

package libbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/experimental/libbox/routervpn/dnsmeasure"
	"github.com/sagernet/sing-box/experimental/libbox/routervpn/mobilemultihop"
	xray "github.com/xtls/libxray"
)

// BindVPN must bind the unopened socket to the captured Android VPN Network.
// ProtectFd has the opposite routing semantics and cannot satisfy this interface.
type RouterAndroidVPNBinder interface {
	BindVPN(fd int64) error
}

// RouterAndroidRawPairedExit verifies the configured plain-UDP resolver and
// observes the public exit using sockets bound to the same captured raw TUN.
func RouterAndroidRawPairedExit(binder RouterAndroidVPNBinder, resolver, expected string) (string, error) {
	ip, err := netip.ParseAddr(resolver)
	if binder == nil || err != nil || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return "", errors.New("the selected Android VPN resolver is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialer := &net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		var binding error
		if err := raw.Control(func(fd uintptr) { binding = binder.BindVPN(int64(fd)) }); err != nil {
			return err
		}
		return binding
	}}
	if err := routerAndroidDNSProof(ctx, dialer.DialContext, ip); err != nil {
		return "", err
	}
	return mobilemultihop.ObservePairedPublicIP(ctx, func(ctx context.Context, _ string, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", address)
	}, "proxy", expected)
}

func routerAndroidDNSProof(parent context.Context, dial func(context.Context, string, string) (net.Conn, error), resolver netip.Addr) (failure error) {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	query, err := dnsmeasure.NewUsableDNSQuery()
	if err != nil {
		return err
	}
	socket, err := dial(ctx, "udp", netip.AddrPortFrom(resolver, 53).String())
	if err != nil {
		return err
	}
	defer func() { failure = errors.Join(failure, socket.Close()) }()
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		return err
	}
	if n, err := socket.Write(query); err != nil || n != len(query) {
		return errors.New("the selected Android VPN DNS query could not be sent")
	}
	response := make([]byte, 16*1024+1)
	n, err := socket.Read(response)
	if err != nil {
		return err
	}
	return errors.Join(ctx.Err(), dnsmeasure.ValidateUsableDNSResponse(query, response[:n]))
}

// RouterXrayDialerController is deliberately defined in libbox so gomobile
// generates the controller interface in the same AAR/Go runtime as sing-box.
// This avoids loading two independent gomobile runtimes into one Android app.
type RouterXrayDialerController interface {
	ProtectFd(fd int64) bool
}

type routerXrayDialerAdapter struct {
	controller RouterXrayDialerController
}

func (a *routerXrayDialerAdapter) ProtectFd(fd int) bool {
	if a == nil || a.controller == nil {
		return false
	}
	return a.controller.ProtectFd(int64(fd))
}

// RouterXrayRegisterDialerController installs Android VpnService socket
// protection for Xray outbound dials.
func RouterXrayRegisterDialerController(controller RouterXrayDialerController) {
	if controller == nil {
		return
	}
	xray.RegisterDialerController(&routerXrayDialerAdapter{controller: controller})
}

// RouterXrayRegisterListenerController protects listener sockets created by
// Xray before they can recurse into the VPN TUN.
func RouterXrayRegisterListenerController(controller RouterXrayDialerController) {
	if controller == nil {
		return
	}
	xray.RegisterListenerController(&routerXrayDialerAdapter{controller: controller})
}

var (
	routerXrayResolverMu     sync.Mutex
	routerXrayResolverActive bool
	routerXraySavedResolver  *net.Resolver
)

// RouterXraySetDNS installs a temporary process resolver for Xray hostname
// bootstrap. The DNS server must already have been validated by the Android
// profile policy as a literal address. Every resolver socket is protected from
// the VPN TUN before it is used, avoiding DDNS bootstrap recursion.
// It returns an empty string on success or a bounded human-readable error.
func RouterXraySetDNS(controller RouterXrayDialerController, server string) string {
	if controller == nil {
		return "missing Android VPN socket protector"
	}
	ip := net.ParseIP(strings.TrimSpace(server))
	if ip == nil {
		return "Xray bootstrap DNS must be a literal IP address"
	}
	endpoint := net.JoinHostPort(ip.String(), "53")
	isV4 := ip.To4() != nil
	resolver := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			base := "udp"
			if strings.HasPrefix(strings.ToLower(network), "tcp") {
				base = "tcp"
			}
			if isV4 {
				base += "4"
			} else {
				base += "6"
			}
			dialer := net.Dialer{
				Timeout: 5 * time.Second,
				Control: func(_, _ string, raw syscall.RawConn) error {
					var protectErr error
					if err := raw.Control(func(fd uintptr) {
						if !controller.ProtectFd(int64(fd)) {
							protectErr = errors.New("Android VpnService refused to protect Xray DNS socket")
						}
					}); err != nil {
						return err
					}
					return protectErr
				},
			}
			return dialer.DialContext(ctx, base, endpoint)
		},
	}

	routerXrayResolverMu.Lock()
	defer routerXrayResolverMu.Unlock()
	if !routerXrayResolverActive {
		routerXraySavedResolver = net.DefaultResolver
	}
	net.DefaultResolver = resolver
	routerXrayResolverActive = true
	return ""
}

// RouterXrayResetDNS restores the resolver that existed before native Xray
// started. AI-Board-VPN never leaves the process-global resolver modified after
// the Xray core stops or fails.
func RouterXrayResetDNS() {
	routerXrayResolverMu.Lock()
	defer routerXrayResolverMu.Unlock()
	if !routerXrayResolverActive {
		return
	}
	if routerXraySavedResolver != nil {
		net.DefaultResolver = routerXraySavedResolver
	} else {
		net.DefaultResolver = &net.Resolver{}
	}
	routerXraySavedResolver = nil
	routerXrayResolverActive = false
}

// RouterXrayInvoke exposes libXray's bounded JSON command API without binding a
// second Go package/AAR. libXray itself caps requests/responses at 16 MiB.
func RouterXrayInvoke(requestJSON string) string {
	return xray.Invoke(requestJSON)
}

// RouterXrayBridgeRevision is a runtime/debug trust marker for the exact
// libXray source revision copied into the pinned combined mobile build.
func RouterXrayBridgeRevision() string {
	return "294fb37343205b9b0cb7b7b1b423d3d4b60d9998"
}

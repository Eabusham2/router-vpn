//go:build linux

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"

	"router-vpn/internal/mobiletor"
)

// The service gate and original mutation lease remain held throughout policy
// resolution. Callers receive typed answers, never a native socket or grant.
type linuxBootBootstrapExchange struct {
	operation    context.Context
	service      *linuxStandardService
	original     *linuxStandardServiceBootBootstrap
	lease        *legacyExitMutationLease
	native       *legacyExitNativeProtection
	resolvedName string
	node         *desktopLinuxNodeBootstrap
}

func (o *linuxBootBootstrapExchange) Current(ctx context.Context) error {
	if o != nil && o.node != nil {
		if o.service != nil || o.original != nil || o.native == nil || o.native != o.node.native || o.lease != o.node.lease || o.operation != o.node.operation {
			return errors.New("Node bootstrap mixed its original resolver ownership")
		}
		return o.node.current(ctx)
	}
	if o == nil || o.service == nil || o.original == nil || o.lease == nil || o.native == nil {
		return errors.New("bootstrap exchange lost original authority")
	}
	return o.service.bootstrapCurrentLocked(ctx, o.original, o.lease)
}

func (o *linuxBootBootstrapExchange) resolverCapture() *linuxBootResolver {
	if o.node != nil {
		return o.node.resolver
	}
	return o.original.resolver
}
func (o *linuxBootBootstrapExchange) sourceRoot() string {
	if o.node != nil {
		return linuxOwnedControllerRoot
	}
	return o.service.root
}
func (o *linuxBootBootstrapExchange) sessionID() string {
	if o.node != nil {
		return o.node.id
	}
	return o.original.session
}
func (o *linuxBootBootstrapExchange) Exchange(ctx context.Context, network string, server netip.AddrPort, question []byte) ([]byte, error) {
	if e := o.Current(ctx); e != nil {
		return nil, e
	}
	if o.resolverCapture().policy.ResolvedStub() {
		return o.exchangeResolved(ctx, network, server, question)
	}
	permitted := false
	for _, captured := range o.resolverCapture().policy.Servers() {
		permitted = permitted || captured == server
	}
	if !permitted || server.Port() != 53 || network != "udp" && network != "tcp" {
		return nil, errors.New("bootstrap exchange changed captured resolver or transport")
	}
	answer, e := o.native.BootstrapDNSExchangeScoped(o.operation, ctx, o.lease.lock, server.Addr(), network, question)
	if current := o.Current(ctx); current != nil {
		return nil, errors.Join(e, current)
	}
	return answer, e
}

var _ interface {
	BootstrapDNSExchangeNetwork(context.Context, *os.File, netip.Addr, string, []byte) ([]byte, error)
} = (*mobiletor.DesktopLinuxStandardProtection)(nil)

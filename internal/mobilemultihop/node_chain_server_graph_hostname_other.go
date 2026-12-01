//go:build !linux

package mobilemultihop

import (
	"context"
	"net/netip"
)

func resolveRegisteredFirstPeerContext(context.Context, context.Context, string, string, string, string, string) (netip.Addr, *NodeChainServerCarrier, error) {
	return netip.Addr{}, nil, nodeChainServerCarrierError
}

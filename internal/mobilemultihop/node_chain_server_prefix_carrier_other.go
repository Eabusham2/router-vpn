//go:build !linux

package mobilemultihop

import (
	"context"
	"router-vpn/internal/multihoprelay"
)

func captureNodeChainPrefixCarrier(context.Context, context.Context, string, string, PhysicalEgress) (*NodeChainServerCarrier, error) {
	return nil, nodeChainServerCarrierError
}

func NewNodeChainServerPrefixSessionContext(context.Context, context.Context, *NodeChainServerPrefixPolicy, multihoprelay.NodeChainPrefixCapture) (*NodeChainServerPrefixSession, error) {
	return nil, nodeChainServerCarrierError
}
func NewNodeChainServerPrefixCandidateTargetContext(context.Context, context.Context, *NodeChainServerPrefixSession, multihoprelay.NodeChainPrefixCandidateCapture) (*NodeChainServerPrefixCandidateTarget, error) {
	return nil, nodeChainServerCarrierError
}

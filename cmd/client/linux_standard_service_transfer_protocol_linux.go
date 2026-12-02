//go:build linux

package main

import (
	"os"

	"router-vpn/internal/linuxprocess"
	"router-vpn/internal/linuxprotection"
	"router-vpn/internal/mobiletor"
)

type linuxStandardServiceTransferRequest struct {
	Bootstrap       *linuxStandardBootBootstrapBinding          `json:"bootstrap,omitempty"`
	Boot            bool                                        `json:"boot,omitempty"`
	ID              string                                      `json:"id"`
	DeadlineNS      int64                                       `json:"deadline_ns"`
	Destination     linuxprotection.NodeSelection               `json:"destination"`
	ProfileID       string                                      `json:"profile_id"`
	ProfileRevision string                                      `json:"profile_revision"`
	Prepared        *linuxprotection.NodePreparedRecord         `json:"prepared,omitempty"`
	Snapshot        *mobiletor.DesktopLinuxNodeTransferSnapshot `json:"snapshot,omitempty"`
}
type linuxStandardServiceTransferHistory struct {
	acknowledged bool
	retirement   *os.File
	recovery     *linuxStandardRestartFrame
	guard        *linuxStandardRestartGuard
	Peer         linuxprocess.Observation
	Session      string
	Request      linuxStandardServiceTransferRequest
}
type linuxStandardServiceTransferResponse struct {
	history           *linuxStandardServiceTransferHistory
	Boot              bool                                 `json:"boot,omitempty"`
	NoBoot            bool                                 `json:"no_boot,omitempty"`
	Intent            linuxprotection.StandardNodeTransfer `json:"intent"`
	Phase             string                               `json:"phase"`
	DestinationSHA256 string                               `json:"destination_sha256,omitempty"`
	Committed         bool                                 `json:"committed"`
}

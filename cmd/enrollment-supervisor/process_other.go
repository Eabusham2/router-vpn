//go:build !linux

package main

import (
	"errors"
	"os"
	"router-vpn/internal/enrollment"
)

type commandSpec struct {
	executable string
	args       []string
	env        []string
}
type ownedProcess struct {
	pid     int
	startID string
	done    chan struct{}
	err     error
}

func platformInit() error {
	return errors.New("native enrollment supervision requires Linux process ownership and socket evidence")
}
func lockState(string) (*os.File, error)                            { return nil, platformInit() }
func recoverOwnedState(string) error                                { return platformInit() }
func startOwned(commandSpec, string, string) (*ownedProcess, error) { return nil, platformInit() }
func (*ownedProcess) running() bool                                 { return false }
func (*ownedProcess) stop() error                                   { return platformInit() }
func (*ownedProcess) ownsPorts([]enrollment.Port) bool              { return false }

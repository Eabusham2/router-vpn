//go:build windows

package main

// The packaged user's resident tray observes the persisted staged-update receipt
// and shows a nonmodal notification. Command-line checks print the staged path.
func notifyDesktopUpdate(_, _ string) {}

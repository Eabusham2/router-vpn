package main

import (
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"router-vpn/internal/common"
	"router-vpn/internal/mobiletor"
)

func TestDesktopTorCapturedDirectProtection(t *testing.T) {
	profile := common.RouterProfile{ID: "tor-node", NodeKind: "external", Name: "Tor",
		External: &common.ExternalNodeConfig{Protocol: "tor"}, IPv6Mode: "on", MTUPolicy: "auto",
		DNSMode: "custom", DNSProtocol: "tcp", DNSHost: "192.0.2.53", DNSPort: 5353}
	for _, target := range []string{"linux", "windows", "darwin"} {
		for _, protection := range []string{"off", "on-connect", "always"} {
			t.Run(target+"/"+protection, func(t *testing.T) {
				profile.KillSwitchPolicy = protection
				captured, err := normalizeTorBridgeImportPolicyForOS(profile, target)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := json.Marshal(captured)
				policy, err := mobiletor.NewDesktopBridgePolicy(string(body), strings.Repeat("a", 32), strings.Repeat("b", 64), target)
				if err != nil {
					t.Fatal(err)
				}
				meta := policy.Metadata()
				if policy.PhysicalBroker() != (target == "linux" || protection != "off") || meta.TargetOS != target || meta.KillSwitchPolicy != protection || meta.DNS.Address != profile.DNSHost || meta.DNS.Port != profile.DNSPort {
					t.Fatal("native policy changed protection, target or selected resolver")
				}
				if (policy.ValidateLinuxControlledAdmission() == nil) != (target == "linux") {
					t.Fatal("retained Linux admission borrowed another native platform")
				}
				if policy.PhysicalBroker() {
					destinations, err := policy.PhysicalDestinations()
					if err != nil || len(destinations) != 1 || destinations[0].Host != profile.DNSHost || destinations[0].Port != profile.DNSPort || destinations[0].Network != "tcp" {
						t.Fatal("physical bootstrap acquired a different resolver or transport", destinations, err)
					}
				}
				captured.MultihopEnabled, captured.MultihopEntryID, captured.MultihopExitID = true, "entry", captured.ID
				body, _ = json.Marshal(captured)
				if _, err := mobiletor.NewDesktopBridgePolicy(string(body), strings.Repeat("a", 32), strings.Repeat("b", 64), target); err == nil {
					t.Fatal("saved entry selection granted Direct execution without its captured predecessor")
				}
			})
		}
	}
	if _, err := normalizeTorBridgeImportPolicyForOS(profile, "android"); err == nil {
		t.Fatal("desktop importer granted another operating system's native owner")
	}
}

func TestWindowsTorArchitecturePolicy(t *testing.T) {
	calls := 0
	probe := func() (bool, error) { calls++; return true, nil }
	got, err := windowsTorArchitecture("amd64", probe)
	if err != nil || got != "x64 helpers" || calls != 0 {
		t.Fatalf("x64 must not require a Windows 11 API: %q %v calls=%d", got, err, calls)
	}
	got, err = windowsTorArchitecture("arm64", probe)
	if err != nil || !strings.Contains(got, "Windows emulation") || !strings.Contains(got, "ARM64 VPN engine and driver") || calls != 1 {
		t.Fatalf("ARM64 lost compatibility/native-driver distinction: %q %v", got, err)
	}
	for _, check := range []func() (bool, error){nil, func() (bool, error) { return false, nil }, func() (bool, error) { return false, errors.New("probe failed") }, func() (bool, error) { return true, errors.New("probe failed") }} {
		if mode, err := windowsTorArchitecture("arm64", check); err == nil || mode != "" {
			t.Fatal("unproved ARM64 helper execution accepted", mode, err)
		}
	}
	for _, arch := range []string{"", "386", "arm", "mips", "x64", "ARM64"} {
		if _, err := windowsTorArchitecture(arch, probe); err == nil {
			t.Fatal("unsupported architecture accepted", arch)
		}
	}
}

func TestWindowsTorHostCompatibilityNative(t *testing.T) {
	if runtime.GOOS != "windows" {
		if _, err := windowsTorHostCompatibility(); err == nil {
			t.Fatal("non-Windows host accepted")
		}
		if os.Getenv("ROUTER_VPN_REQUIRE_TOR_HELPERS") == "1" {
			t.Fatal("native Windows compatibility gate did not run on Windows")
		}
		return
	}
	mode, err := windowsTorHostCompatibility()
	if err != nil {
		if os.Getenv("ROUTER_VPN_REQUIRE_TOR_HELPERS") == "1" {
			t.Fatal(err)
		}
		t.Log("This Windows host does not offer x64 helper compatibility:", err)
		return
	}
	if runtime.GOARCH == "arm64" && !strings.Contains(mode, "Windows emulation") {
		t.Fatal("ARM64 helper execution was mislabelled", mode)
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Fatal("unimplemented architecture accepted")
	}
	t.Log("Verified native host capability:", mode)
}

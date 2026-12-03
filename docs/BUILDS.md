# AI-Board-VPN builds

GitHub Actions is the normal compile/test environment. The AI Board is not the routine cross-platform build farm; its bounded local toolchain exists only as a fallback for one requested generic client package when the matching artifact is unavailable, and only where the finished product can be assembled truthfully from same-image components.

## CI and release

[AI-Board-VPN CI](../.github/workflows/ci.yml) runs on `main` pushes. It checks
shared Go behavior, VPN policy, router and Setup Center security, and source syntax.

[AI-Board-VPN Release](../.github/workflows/release.yml) is a manual workflow. Leave
both optional inputs empty for a hosted build. It requires successful push CI
for the same commit. It produces ten client packages, builds nine ARM64 images,
runs the init/finalize preflight, and generates image-only Portainer Compose.
It publishes a regular GitHub release tagged with the full source SHA. The release
contains the packages, manifest and checksums. The manifest records the Android
signing identity and the iOS IPA requires signing and provisioning. The generated
Compose is a separate artifact in the package run. To combine the committed source and all published client downloads for offline use, run `./release-make-zip.sh /path/to/router-vpn.zip` from that release checkout. The script requires GitHub CLI, jq, zip, unzip and shasum.

Hosted macOS launches the extracted Intel and Apple Silicon applications on
their native architectures and verifies the app signatures. Whole-device PF
and utun tests change host routing and need an isolated Mac. Selecting
`isolated_macos` runs the protected connection, peer-loss and restoration checks
on dedicated `routervpn-isolated` Intel and ARM64 runners after publication.

To approve a candidate for a production update, dispatch Release on the same
commit and enter the previous successful package run ID in `production_run`.
This dispatch verifies that run and its published tag, downloads the published
Mac packages for protected connection checks, and leaves the binaries intact.
The `routervpn-release-evidence` runner must hold the exact-SHA manifest at
`/var/lib/routervpn-release/<sha>/manifest.json` with the operator's original
evidence files available. The approval job rehashes the receipts for all five
physical platforms, off-LAN methods and private server features. The update
controller requires that job to succeed. Package manifests record
`production_ready: false` at publication. Subsequent approval is recorded by
the separate workflow run.

## Desktop / Unix artifacts

The native desktop release package matrix contains:

- Windows x64
- Windows ARM64
- AI-Board-VPN Portable ZIP x64
- AI-Board-VPN Portable ZIP ARM64
- macOS Intel
- macOS Apple Silicon
- Linux x64
- Linux ARM64

The manual release also produces a separate `RouterVPN-Unix-helpers-<sha>` Actions artifact with controller, DNS and relay packages for Linux ARMv7, FreeBSD, OpenBSD, NetBSD, DragonFly BSD and illumos. These command-line packages have no native desktop UI. The job cross-compiles and verifies the archives. Running them on the target systems requires separate qualification.

**PortableApps.com / PAF is not produced.** Use the normal AI-Board-VPN Portable ZIP.

## Windows

Windows package CI builds the native WPF product and executes normal installed-package plus Portable amd64/arm64 self-test/relocation gates. The normal package includes `RouterVPN.exe`, Start Menu/icon integration and the WPF daily-use app. Windows source includes native full-device runtime paths; WSL is not counted as the native Windows VPN implementation.

The AI Board can assemble the complete requested Windows/Portable package from same-image prebuilt Go components plus the shipped WPF/runtime sources and deterministic AI-Board-VPN icons. If one supported Windows Go component is unexpectedly absent, only that requested component may be rebuilt with the bounded, patch-pinned Go 1.26.3 toolchain carried by the init image.

CI execution still does not replace physical Windows full-device routing, DNS/IPv4/IPv6, leak-negative, reconnect/network-change and custom-exit testing.

## Android

The APK is a real native `VpnService` application. Build/runtime-contract CI compiles WireGuard/AmneziaWG and the combined pinned Libbox/Xray runtime, including supported PQ, helper/composite and complete MAX graphs. It also packages native Tor/pluggable transports and the bounded userspace OpenVPN endpoint. Release checks install the packaged APK on an API 35 emulator and exercise its VPN, selected DNS, lockdown and disconnect behavior. Physical cellular and Wi-Fi transitions require device testing. See [NATIVE-APPS.md](NATIVE-APPS.md) and [MOBILE-OPENVPN.md](MOBILE-OPENVPN.md) for current boundaries.

The authoritative Android delivery selects a production-signed release when the complete persistent-key configuration is present, verifies the actual APK signer/version/source, and publishes its receipt. Missing optional configuration produces a labeled debug package; partial, invalid or required-but-missing production configuration fails. Routine CI does not produce an Android package. See [Android signing and upgrade delivery](../android/PRODUCTION-SIGNING.md). Availability of the owner's persistent key, a production-signed full package and real-device upgrade acceptance still need evidence. Physical VPN permission, lockdown, reconnect, DNS/IPv4/IPv6, custom-exit traffic and leak-negative tests also remain release gates; native-library/provenance verification does not close them.

## iOS / iPadOS

Release builds the SwiftUI app plus PacketTunnel with the pinned WireGuardKit/AmneziaWG and Libbox Apple bridge, including supported layered/multihop, Tor and bounded inline OpenVPN paths, then packages an unsigned re-signable IPA. Packaging checks the extension executable and the embedded provenance of both the app and its PacketTunnel.

A green unsigned build does not provide Apple signing/provisioning or physical-device proof. Legitimate signing plus real iPhone/iPad VPN permission, route-lockdown, reconnect, DNS/IPv4/IPv6, supported Libbox/custom-exit traffic and leak-negative validation remain release gates.

## macOS / Linux native apps

Release CI builds the native AppKit/MapKit macOS application for amd64/arm64 and native GTK Linux packages for amd64/arm64. Their source includes native routing/kill-switch/multihop/custom-exit paths as documented in `docs/CURRENT-STATUS.md`.

The AI Board runtime image intentionally does **not** contain AppKit or GTK native build SDK environments. Therefore if the matching same-SHA macOS/Linux native artifact is unavailable, the download broker fails closed with an exact reason instead of returning a controller-only archive pretending to be the finished native app. This is the deliberate “requested package only / where possible” boundary, not a loss of platform support.

Physical macOS/Linux networking, custom-exit and leak-negative validation remain separate. macOS Developer ID signing and notarization are optional. Physical iOS installation requires compatible signing and provisioning.

## Home Setup Center download policy

Generic platform packages are on demand:

```text
matching exact-SHA published GitHub Release asset
↓ if unavailable/unusable
matching same-SHA GitHub Actions native/package artifact
↓ if unavailable/unusable
Windows/Portable only: assemble the requested complete package from same-image components
↓ if needed: bounded Go build of a missing approved Windows component
↓ if a true native platform component cannot be produced on the AI Board: fail closed with exact reason
↓
validate/package the generic secret-free application
↓
READY: retain the package and owned workspace for 30 minutes
↓
download/retry without extending that deadline
↓
cleanup on expiry; Cancel/Delete now/shutdown clean immediately
```

Private node data is **not injected into the public generic package**. Link/import/pair private nodes separately after installation. Cleanup failure remains visible and is retried. The GitHub artifact retention window may be short; the AI Board does not keep every platform archive permanently and does not fabricate missing native AppKit/GTK products. Android and iOS are exact-SHA artifact-only and never use this local fallback.

## Server images

ARM64 images build alongside the client packages. After the package and image checks pass, the workflow promotes the tested registry digests to commit-SHA and development tags. Production Portainer must use the release-approved **exact-SHA image set**, never a moving branch tag and never a local source-build fallback.

## What CI proves

The hosted release checks installed and relocated Windows package launches,
Windows Filtering Platform enforcement, Linux nftables behavior after route
loss, the packaged GTK application, macOS launches, Android emulator VPN
behavior, iOS app and extension provenance, server initialization, exact-SHA
ARM64 image publication and generated Compose. Check the results for the
specific commit and job.

CI results apply only to the exact commit and jobs that actually passed. A successful build or published package does not complete an unsupported requested feature, and an older green release cannot certify later source changes.

CI cannot prove a specific physical device, ISP/firewall/WAN path, OS permission flow, DNS/IPv4/IPv6 leak-negative behavior, third-party client interoperability, Android production-signing/upgrade acceptance, Apple distribution credentials, rendered visual quality or the live production deployment. Those remain separate manual/live release gates.

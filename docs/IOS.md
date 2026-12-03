# iPhone and iPad

No home-router address is embedded in the app. Router nodes/profiles are linked or imported at runtime and stored per node.

## Native AI-Board-VPN app

The SwiftUI iOS/iPadOS app ships a real Packet Tunnel target. Current source includes:

- private home-LAN linking/import and per-node bundle storage
- exact selected-node identity proof
- native pinned WireGuardKit PacketTunnel for raw WireGuard
- pinned Libbox Apple bridge for supported AI-Board-VPN layered profiles
- external WireGuard, SOCKS5, Shadowsocks and Hysteria2 through the Libbox PacketTunnel path
- expected-public-exit proof before external Connected state
- strict NetworkExtension route-lockdown handling using `includeAllNetworks` + `enforceRoutes`
- on-demand reconnect and LAN-policy alignment for strict mode
- logical-mode/base selection with unsupported capabilities remaining unavailable
- node list/current-recent/last-used/name/measured-latency ordering
- no invented map coordinates for coordinate-less nodes

The app follows real NetworkExtension status. It does not mark itself Connected merely because tunnel startup was requested.

## Per-app routing

Personal iPhone/iPad installs use device-wide routing and cannot choose individual apps to include or exclude. Per-app VPN requires an MDM-installed AppLayerVPN profile and matching managed-app assignments. The app can use the installed include assignment for the selected node; it cannot create app exclusions.

Apple documents `NETestAppMapping` as a development-only testing facility that has no effect with Distribution provisioning. It does not provide personal per-app routing for a distributed build. See [Apple's per-app VPN configuration requirements](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager).

## Native modes and multihop

Raw WireGuard and AmneziaWG can use the pinned Apple WireGuard-family engine. Adaptive MTU uses a supported Libbox session; WireGuardKit has no in-place adaptive Retest. Supported Libbox paths include WG/AWG with Rosenpass, REALITY, Shadowsocks, Hysteria2, Naive and composite transports. Complete MAX TLS and MAX QUIC require the selected node’s packet, transport and Rosenpass assets.

The Multihop editor can combine paired nodes and compatible imports. Local runs the final transport on the device. Server and Compare require a paired entry with the credentials and authority to run the captured route. An ordinary imported entry can reach a paired final through Local execution. The selected carrier, Start Layers, DNS and MTU determine which combinations can run. External OpenVPN supports bounded inline `.ovpn` profiles. [Multihop combinations](MULTIHOP-EXECUTION.md) · [OpenVPN options](MOBILE-OPENVPN.md)

Saved connection profiles refer to private nodes by ID. Speed Lab can measure the current path or temporarily use another supported route and restore the prior connection. On supported ordered paths it measures routed latency and throughput at individual positions. The client checks the active NetworkExtension session and its captured route before adopting results. [Speed Lab](SPEED-LAB.md)

## Setup Center profiles

The private Setup Center can still provide compatible protocol material for independent/native apps when that is useful, including WireGuard and supported compatible-method profiles. These are alternative interoperability paths, not evidence that a AI-Board-VPN app capability passed its physical-device release gate.

## GitHub Actions IPA builds

Client/release CI builds the SwiftUI app and PacketTunnel target and packages an **unsigned re-signable IPA** from the exact source SHA. CI verifies the pinned WireGuardKit/Libbox build/runtime contract.

A successful unsigned build proves source/package readiness, not Apple distribution or live full-device behavior. Installation on a normal device requires legitimate signing/provisioning, and final release still requires physical-device validation.

## Build/sign on a Mac

```bash
brew install xcodegen
cd ios/RouterVPN
xcodegen generate
open RouterVPN.xcodeproj
```

Then:

1. Select the intended Apple Developer Team for the app and PacketTunnel targets.
2. Enable/verify the required Network Extension Packet Tunnel entitlement and matching provisioning. Both targets also require the `group.com.eabusham.routervpn` App Group in their signing profiles.
3. Build/archive the existing pinned WireGuardKit + Libbox implementation; do not replace it with the retired fail-closed preview stub.
4. Install to a real device and perform the physical validation matrix before treating the build as release-ready.

Bundle identifiers:

```text
com.eabusham.routervpn
com.eabusham.routervpn.PacketTunnel
```

The shared App Group stores only bounded DNS cleanup acknowledgements. The
PacketTunnel writes a receipt after the exact request's native workers and
sockets have drained. If a system disconnect removes provider messaging before
the app receives that acknowledgement, the app can validate the provider epoch,
native proof session, request nonce and selected node against the receipt and
release its measurement hold. Receipts contain no resolver timing results,
private node bundle or credentials; reading one cannot select DNS or mark a new
connection ready. Missing or mismatched evidence keeps cleanup pending. This
channel requires the same legitimate App Group entitlement on both targets;
the unsigned CI artifact does not establish that device provisioning.

## Required physical validation

Before final release on iPhone/iPad, prove on real hardware:

- VPN permission and PacketTunnel startup
- exact selected home-node proof
- real public-exit change
- tunneled DNS and IPv4/IPv6 behavior as applicable
- strict route-lockdown / leak-negative behavior
- disconnect/reconnect and network-change/on-demand behavior
- system disconnect during DNS comparison, with checked cleanup after provider messaging ends
- supported Libbox layered traffic
- supported external-exit traffic and exact expected-public-exit proof
- fail-closed behavior for unsupported/invalid paths
- legitimate signing/provisioning behavior

CI, simulator/source checks or a green UI alone do not satisfy this gate.

# AI-Board-VPN — Current Guide

This is the authoritative setup and product guide for the current `main` branch. Source/build success is not a substitute for the separate physical-device, off-LAN, leak-negative, signing, visual-QA and production-deploy release gates.

Throughout this guide, replace `AI_BOARD_IP` with your Docker host's private IPv4 address, `ROUTER_IP` with your router's LAN address, and `ROUTER_USER` with its SSH username. Sample subnets and DNS addresses must match your installation.

## 1. Architecture

AI-Board-VPN has two user-facing parts:

1. **Home Setup Center** on the home AI Board at private port `8786`.
2. **AI-Board-VPN app** for day-to-day VPN use.

The server keeps the established 20 raw runtime profiles internally for validation/AUTO compatibility, while the app presents **16 logical modes** so WireGuard vs AmneziaWG is a base choice instead of duplicate rows.

Normal development/release flow:

```text
source change
→ GitHub Actions
→ ARM64/runtime/client validation
→ exact-SHA server images + short-lived client artifacts
→ exact-SHA production compose materialization
→ physical/off-LAN/manual release gates
→ production
```

The **production Portainer stack stays exact-SHA image-only**. Router-local client fallback is **Windows/Portable only**: it can build only a requested Windows x64/ARM64 installed or Portable generic package when the matching same-SHA GitHub artifact is unavailable. macOS/Linux require matching same-SHA artifacts or source built in their proper native build environments, and Android/iOS/iPadOS never use router-local builds. This fallback never turns production into a moving source build.

## 2. Portainer deployment

The tracked file:

```text
server/portainer-current.yaml
```

is the image-only production **template/baseline**, not proof that its embedded SHA equals the newest `main`. Do not directly redeploy that tracked baseline as a newer release merely because the filename says `current`.

For an actual release, use the artifact from the GitHub Actions workflow:

```text
Exact-SHA production compose
→ RouterVPN-production-compose-<40-character-release-SHA>
→ RouterVPN-Portainer-<40-character-release-SHA>.yaml
```

The generated YAML must be for the exact verified `main` SHA, its checksum must pass, `Publish ARM64 Portainer images` must have succeeded for that same SHA, and every AI-Board-VPN custom image tag plus `ROUTER_VPN_GITHUB_SHA` in the generated file must equal that SHA. See `docs/PRODUCTION-RELEASE.md` for the release contract.

Example environment values (replace them with your own interface, LAN subnet and AdGuard DNS address):

```text
WAN_INTERFACE=eth0
LAN_CIDR=192.168.50.0/24
ADGUARD4=192.168.50.133
```

`ENDPOINT` is optional. Leave it unset/blank for public-endpoint auto-detection.

Expected one-shot containers:

```text
router-vpn-init       Exited (0)
router-vpn-finalize   Exited (0)
```

Expected long-running services:

```text
router-vpn-agent
router-vpn-wireguard
router-vpn-awg2
router-vpn-rosenpass
router-vpn-transports
router-vpn-xray
router-vpn-naive
router-vpn-ss-v2ray
router-vpn-aux
router-vpn-bundle-web
router-vpn-socks5
```

`router-vpn-bundle-web` is the dynamic authenticated Setup Center/download broker, not the retired BusyBox static ZIP server.

## 3. Setup Center

On the home LAN:

```text
http://AI_BOARD_IP:8786/
```

Health:

```text
http://AI_BOARD_IP:8786/healthz
```

Never WAN-forward Setup Center/control/private services `8786-8793`, SOCKS5 `1080`, internal OverTLS `14444`, DAITA-like UDP `45999`, Portainer, SSH, or AdGuard management.

Native proxy connection observation uses separate authenticated loopback APIs, normally on unused `8794`/`8795`. Setup selects other unused ports when an existing transport owns those numbers, preserves private API credentials, and reserves the actual controller ports from generic forwarding. Shared proxy credentials do not identify devices. Disconnect closes one native flow and permits reconnecting. Other proxy engines show established TCP activity with unknown authentication, and shared UDP sockets do not provide a client inventory.

For individual administration, open **Server → Individually enrolled devices**, enter a device name, and choose **Enroll device**. After the server verifies its independently owned native instances, download that device's **Private bundle** and use it as that device's home-node link in the existing AI-Board-VPN app. Replace the old shared node link on that device after verifying the named-device link. The generic app does not need reinstalling. Each enrollment receives separate ordinary and PQ WG/AWG peers and separate proxy credentials/listeners across the generated home protocol families; its captured compound/MAX sources use those same issued identities.

**Ban** pauses an enrollment and **Unban** restores its existing credentials. **Disconnect** closes/restarts only its owned sessions and allows reconnecting. **Revoke** permanently disables that enrollment and keeps a durable tombstone. Existing shared profiles remain working: a device that previously received shared material can still use that material. Named-device Revoke does not revoke legacy shared credentials. The UI supports at most 32 active enrollments; only active enrollments run native protocol processes.

The device row lists the exact additional **public** TCP/UDP ports that need router forwarding to the server's LAN address, using the same destination ports. These are allocated from unused candidates in `30000–31999`; forward only the issued ports shown for that device. The existing ASUS helper's original forwarding rules do not automatically prove or add these extra mappings. Keep enrollment internal services in `32000–33999` and the dynamically selected management/controller ports private. Native-owner readiness is local evidence. Verify the selected path, public exit and DNS from a network outside the home LAN after adding the required narrow mappings.

The Setup Center provides onboarding, Full Guide, private node linking/pairing data, platform downloads, Simple Methods, ASUS helper/status guidance, Connected Clients, forwarding controls, recovery/diagnostics and server-side AI Help.

### Client download policy

```text
exact-SHA GitHub Release asset
↓ when unavailable
matching same-SHA GitHub Actions artifact
↓ only for Windows x64/ARM64 installed/Portable when unavailable
bounded router-local build of that requested generic Windows package only
↓
validate/package the generic secret-free Windows application
↓
stream
↓
cleanup temporary build/output
```

macOS and Linux never use the AI Board as a substitute native build environment; they require matching same-SHA artifacts or source built in the correct native environment. Android and iOS/iPadOS never use router-local builds. Private node data is linked/imported separately after installation and is never baked into a public generic installer or Portable package. One installed app can link multiple nodes without reinstalling. PortableApps/PAF is retired; normal AI-Board-VPN Portable ZIP x64/ARM64 remains supported.

## 4. ASUS Merlin forwarding

Use:

```text
router/asus-merlin-router-vpn-forwards.sh
```

The helper is deliberately **fail-open for normal household Internet**. AI-Board-VPN never changes INPUT/FORWARD/OUTPUT policies, never flushes built-in chains, never adds DROP/REJECT rules, never touches IPv6, and never disables Runner/FlowCache/hardware acceleration. It adds only direct IPv4 parent-chain rules that already match the WAN interface + protocol + one exact AI-Board-VPN destination port. Unrelated WAN packets never enter a AI-Board-VPN catch-all chain.

Merlin checks forwarding readiness on installation, on its NAT and firewall hooks, and once per minute through its named cron job. The services-start hook restores that job after a reboot. The AI Board’s private `/forwarding-healthz` checks the unpaused router agent, its forwarding table, the running WG/AWG interfaces and configured Shadowsocks/Hysteria listeners. An unavailable board, a failed readiness check, or a failed rule verification withdraws AI-Board-VPN’s tagged IPv4 rules. A later successful check restores them. Setup Center liveness remains available at `/healthz`.

Default WAN → AI Board mapping:

```text
TCP      80      -> 18080
TCP      24443   -> 24443
UDP      585     -> 585
TCP+UDP  8388    -> 8388
TCP+UDP  8389    -> 8389
UDP      8443    -> 8443
TCP      10443   -> 10443
TCP      11443   -> 11443
TCP      12443   -> 12443
TCP+UDP  13443   -> 13443
TCP      14443   -> 14443
TCP+UDP  15443   -> 15443
UDP      51820   -> 51820
UDP      51822   -> 51822
```

`14443/TCP` (OverTLS) and `15443/TCP+UDP` (legacy SSR) remain because current source still publishes those services. Standard REALITY defaults to `24443/TCP` for fresh deployments. Existing installations retain their preserved port until an explicit opt-in migration; see [AdGuard block-page / REALITY coexistence](NETWORKING-REFERENCE.md#section-adguard-blockpage-reality). External TCP `80` maps to internal `18080` for ACME; never change it to `80 -> 80`.

Never WAN-expose:

```text
22/53   SSH / DNS management
1080    plain trusted-LAN/tunnel SOCKS5
3000    AdGuard UI
8786    Setup Center/download broker
8787    internal router API
8788-8793 internal client/control/update/health surfaces
9443    Portainer
14444   internal OverTLS backend
45999   private DAITA-like cover-traffic service
```

Every owned IPv4 rule carries `-m comment --comment ROUTER_VPN`. FORWARD rules are destination-scoped to the configured Docker host address, exact-port scoped, and `NEW` only; normal ASUS ESTABLISHED/RELATED handling remains in charge.

Current persistent Merlin hooks are deliberately identical and idempotent. Both `nat-start` and `firewall-start` call the full guarded helper so either Merlin event can restore the complete narrow rule set without depending on event ordering:

```text
router-vpn-forward.sh watch || true
```

The helper also provides:

```text
router-vpn-forward.sh apply
router-vpn-forward.sh status
router-vpn-forward.sh verify
router-vpn-forward.sh remove
```

`verify` rejects the retired broad `PREROUTING -> ROUTER_VPN_DNAT` / `FORWARD -> ROUTER_VPN_FWD` layout, forbidden ports, duplicates, LAN->WAN mutations, and AI-Board-VPN IPv6 rules. `remove` deletes only AI-Board-VPN-tagged/direct/legacy-owned rules and exact AI-Board-VPN hook lines; every unrelated line in `nat-start` / `firewall-start` is preserved.

Download **ASUS forwarding helper** in the signed-in Setup Center. From its download folder on your Mac or Linux machine, install it over SSH using your own LAN addresses.

```bash
ssh ROUTER_USER@ROUTER_IP 'set -e; helper=$(mktemp /tmp/router-vpn-forward.XXXXXX); trap "rm -f \"$helper\"" EXIT; cat > "$helper"; ROUTER_VPN_HOST=AI_BOARD_IP sh "$helper" install && /jffs/scripts/router-vpn-forward.sh verify' < ./asus-merlin-router-vpn-forwards.sh
```

Status/verification:

```bash
ssh ROUTER_USER@ROUTER_IP '/jffs/scripts/router-vpn-forward.sh status && /jffs/scripts/router-vpn-forward.sh verify'
```

Inspect current router state before reinstalling/updating hooks. Preserve unrelated JFFS scripts and ASUS/AT&T firewall behavior.

## 5. Logical modes

The app exposes 16 logical modes:

| Logical mode | Base choice |
|---|---|
| Raw tunnel | Auto / WireGuard / AmneziaWG |
| Base tunnel + Rosenpass PQ | Auto / WireGuard / AmneziaWG |
| AmneziaWG Strong | AmneziaWG only |
| Shadowsocks 2022 | native |
| VLESS + REALITY + Vision | native |
| Hysteria2 + QUIC + Salamander | native |
| PQ VLESS + REALITY + Vision | native |
| Shadowsocks + V2Ray TLS | native |
| Naive HTTPS HTTP/2 | native |
| Naive HTTPS HTTP/3 + QUIC | native |
| Dual Transport | native |
| PQ REALITY + XHTTP + FinalMask | native |
| PQ Dual Transport | native |
| MAX QUIC | Auto / WireGuard / AmneziaWG |
| MAX TLS | Auto / WireGuard / AmneziaWG |
| ALL | Auto / WireGuard / AmneziaWG |

If a preferred base fails and the alternate succeeds, the app reports the real fallback rather than claiming the original base stayed active.

### AUTO
Tries eligible modes from lightest/fastest upward and keeps the first proven healthy path.

### SMART AUTO
Connects first, remembers the last-good stack, tests safe simplifications, and restores the last-good stack if reduction fails.

### CUSTOM

New CUSTOM presets order one to eight complete native transports from application to outer network. Fixed protocol pieces stay together within each unit. The saved `custom_transports` sequence is compiled from the selected node’s private assets without solver fallback, with one VPN owner, the selected DNS and normal path proof. Invalid carrier/peer/MTU combinations remain unavailable. Older required-layer presets keep their earlier catalog-selection behavior.

### MAX / ALL
MAX retains Rosenpass, its WG/AWG base and Shadowsocks 2022 through V2Ray WebSocket/TLS in both branches. Versioned UDP-over-TCP keeps base and PQ datagrams inside that same authenticated stream. The outer branch is PQ REALITY/XHTTP/FinalMask or Hysteria2/QUIC. Existing MAX bundles from before this carrier repair must be refreshed from the same node after the server update; their keys are preserved. ALL health-tests strongest MAX TLS branches first and then MAX QUIC fallback branches. Incompatible outer transports are alternatives, not fake nested layers.

## 6. DNS

Choices include:

- Fastest measured public DNS
- Home AdGuard

AdGuard **Allowed Clients** semantics: an empty/blank Allowed Clients list already means unrestricted and should remain blank unless you intentionally want a restrictive allowlist. If you do use a restrictive allowlist, include the AI-Board-VPN client networks `10.77.0.0/24`, `10.78.0.0/24`, `fd77:77::/64`, and `fd78:78::/64`. Do not create a restrictive list merely to add those networks.
- Custom UDP/TCP
- DoT
- DoH
- DoH3
- DNS Rescue

Fastest uses real DNS query RTT, not ICMP ping. Active selection and primary/secondary addresses are shown where relevant and can be retested. DNS policy is not itself proof that DNS actually traversed the selected VPN path; live leak-negative validation remains required.

## 7. Simple Methods and compatibility services

Setup Center **Simple Methods** are interoperable external/native-compatible configurations. Complex AI-Board-VPN logical stacks stay in the AI-Board-VPN app.

Current Simple Methods:

- WireGuard Raw
- AmneziaWG 2
- Shadowsocks 2022
- Hysteria2 + QUIC
- SOCKS5 + TLS / OverTLS compatibility
- ShadowsocksR legacy compatibility
- private in-tunnel SOCKS5

Public import URLs/QRs are emitted only when the required public endpoint/config is actually known. Private SOCKS5 remains:

```text
192.168.50.133:1080
```

It is trusted LAN/tunnel only, no authentication, and must never be WAN-forwarded.

OverTLS:

```text
Public:   14443/TCP
Backend:  127.0.0.1:14444
```

Never expose `14444`.

ShadowsocksR legacy compatibility:

```text
15443/TCP+UDP
```

Prefer modern Shadowsocks 2022 for new setups.

External-app compatibility remains a **live off-LAN gate**: import → connect → tunneled DNS → HTTP → exact public-exit proof must succeed in a genuinely compatible external client.

## 8. Platforms and honest boundaries

Main first-class targets:

```text
iOS / iPadOS
Android
macOS ARM64 / x64
Windows x64 / ARM64
Linux x64 / ARM64
```

CI also compiles supported ARMv7/BSD/illumos controller targets where documented. CI/source success does not replace physical full-device validation.

### Windows

The daily-use app is native WPF. It includes native WireGuard, layered TUN paths, AI-Board-VPN DNS policy, Windows firewall ownership and supported multihop graphs. The retained native external path supports direct Local OpenVPN for the validated inline-profile subset with Start Layer Off and On-connect or Always protection, preserving ordered TCP/UDP remotes, TLS material, credentials and selected DNS. Its capability checks the verified bundled runtime; the older OpenVPN 2.7 executable/helper path has separate checks. Other imported families include WG/AWG, SOCKS5, HTTP(S) CONNECT, SS2022 and Hysteria2, subject to their captured graph checks. Expected public exit and selected DNS must be proved before Connected. WSL is not counted as native Windows execution.

**Release gate:** exact-SHA native WFP/Wintun and package checks, followed by physical Windows routing, DNS/IPv4/IPv6, leak-negative behavior, reconnect/network change, supported custom exits and installed/Portable variants. Source admission alone does not establish those results.

### macOS

The daily-use app is native AppKit/MapKit. Native routing, PF protection, supported multihop graphs and validated custom exits are implemented in source. The bundled OpenVPN endpoint preserves its validated inline profile and supported captured entry/final graph; the older OpenVPN 2.7 executable helpers retain their own transport limits. See [current status](CURRENT-STATUS.md) for the individual retained graph and native evidence boundaries.

**Release gate:** physical macOS networking/custom-exit/visual validation plus signing/notarization.

### Linux

The daily-use app is native GTK. Linux has native runtime coverage, nftables protection, supported multihop graphs, validated external imports, measured node sorting and a bundled OpenVPN endpoint for its bounded inline-profile subset. Each direct or hopped graph must preserve its actual native owner, selected DNS and expected-public-exit proof; the [current status](CURRENT-STATUS.md) identifies the implemented combinations and unfinished work.

**Release gate:** live distro/runtime/desktop integration and leak-negative/custom-exit validation.

### Android

Android uses one owned `VpnService` with WireGuard, AmneziaWG and the pinned combined Libbox/Xray runtime. Source includes AUTO/SMART/CUSTOM, Tor, supported layered/MAX and multihop graphs, selected-node/DNS proofs and validated external imports, including the [native OpenVPN inline-profile subset](MOBILE-OPENVPN.md). Imported SS2022 or Hysteria2 entries can use the [captured Local paired SS2022/Hysteria2 final](MULTIHOP-EXECUTION.md#section-mobile-imported-router-path). Other graph or execution choices retain their own readiness and remaining implementation obligations.

**Release gate:** physical Android VPN permission, lockdown, reconnect/network-change, DNS/IPv4/IPv6, custom-exit traffic and leak-negative tests.

### iOS / iPadOS

The SwiftUI app uses one owned PacketTunnel, pinned WireGuardKit for applicable raw WireGuard paths and the pinned Libbox/Xray integration for supported graphs. Source includes imported AmneziaWG, the [native OpenVPN inline-profile subset](MOBILE-OPENVPN.md), Tor, layered/MAX and multihop paths. Strict sessions require the captured NetworkExtension route-lockdown and LAN policy; ordinary external exits require selected DNS and expected-public-exit proof. Imported SS2022/Hysteria2 entries support the [captured Local paired-final path](MULTIHOP-EXECUTION.md#section-mobile-imported-router-path). Every graph still requires its real credentials, engine and proof; a MAX/ALL label does not grant readiness.

**Release gate:** physical iPhone/iPad permission, route lockdown, reconnect/network change, DNS/IPv4/IPv6, Libbox/external-exit traffic, leak-negative behavior and signing validation.

## 9. Nodes, maps, latency and custom exits

The app supports multiple linked/saved AI-Board-VPN nodes without reinstalling. Native node managers support current/recent, last-used, measured-latency and name ordering. Automatic lowest-latency selection is withheld until at least two usable nodes have real measurements. Node latency testing uses at least about 50 TCP handshake samples where practical, with real statistics rather than one-shot guesses.

Coordinates are displayed only when actually known. Coordinate-less nodes remain usable in lists and are never assigned invented locations.

Custom standard-protocol exits are separate from AI-Board-VPN `CUSTOM` transport selection and from Setup Center Methods. Current product capability:

- WireGuard — Windows/macOS/Linux/Android/iOS
- SOCKS5 — Windows/macOS/Linux/Android/iOS
- Shadowsocks — Windows/macOS/Linux/Android/iOS
- Hysteria2 — Windows/macOS/Linux/Android/iOS
- OpenVPN — Linux/macOS where the native OpenVPN 2.7 runtime and requested direct/hop policy are supported; Windows import/helper/adapter source remains a target but is unavailable until native strict lifecycle/leak validation passes

Private external-profile credentials stay private; public list/status APIs expose redacted summaries. Connected requires exact expected-public-exit proof.

## 10. LAN access / forwarding / public IP / MTU

LAN access is explicit. When LAN access is OFF, tunnel peers are blocked from ordinary access to both the AI Board's home-LAN address space and forwarded home-LAN destinations, while the private tunnel control path remains available for the minimum recovery/control plane.

Explicit inbound forwarding requested by a daily client is authenticated and peer-owned; clearing it removes only that peer's tagged rules. Broad **Protected DMZ** is an authenticated Setup Center/server-admin action, not a tunnel-peer shortcut. Its allowed ranges exclude reserved infrastructure ports and enabled explicit forwarding ranges.

Connected state shows the real public exit separately from private proxy addresses.

DAITA-like traffic padding is bounded cover traffic; it is not exact Mullvad DAITA/Maybenot.

MTU support includes catalog/default, manual, PMTU-safe auto selection, effective-MTU proof metadata, per-path memory and an explicit Jumbo `9000` policy where requested. The throughput-aware optimizer tests safe candidate MTUs only after the selected private path is proven and restores the original MTU on failure. Jumbo 9000 is not claimed to work Internet-wide.

## 11. AI Help

Setup Center AI Help is server-side. Supported adapters are OpenAI, Gemini, Anthropic/Claude, DeepSeek, xAI/Grok, Moonshot/Kimi and a restricted private/local OpenAI-compatible endpoint. Provider credentials stay server-side in private files; repository/runtime/page context is bounded and redacted. Web capability is optional and never grants arbitrary SSRF access.

Use `server/scripts/configure-ai-help.sh` locally on the AI-Board-VPN host to configure/disable it. Real-provider/local-endpoint operation remains a live release gate.

## 12. Automatic updates

Portainer's private `router-vpn-update-auto` scheduler checks the rollback-safe loopback controller after a bounded startup delay and then hourly by default. Only a fully gated exact-SHA target may be applied. Existing Portainer environment values are preserved, `Prune=false`, core health is proved before updater self-replacement, and failed deployments restore the previous exact compose or remain durably `rolling-back` for restart recovery.

Windows, macOS and Linux automatically check for a strict-descendant exact-SHA package on native app startup. The helper verifies `RouterVPN-RELEASE.json`, package size and SHA-256, stages without clobbering another file, records private durable state and notifies once. It never replaces the running application. Android and iOS/iPadOS verify equivalent release metadata before notification but keep package installation under Android/Apple signing and user-confirmation controls.

See `docs/AUTO-UPDATES.md` for configuration, trust boundaries and failure behavior.

## 13. Validation and update

Browser/source-safe checks include Setup Center load, `/healthz`, syntax/contracts, package generation/checksums, exact-SHA builds and endpoint metadata. Real VPN checks require actual VPN permission/handshake/TUN, route change, tunneled DNS, public-IP proof, IPv6 behavior, fail-closed/leak-negative transitions, off-LAN reachability and forwarding where applicable. A green page or CI job is not a green live VPN path.

For a Portainer production update, first choose one verified exact `main` SHA and require the exact-head build/release gates, including **Publish ARM64 Portainer images** and **Exact-SHA production compose**, to succeed for that same SHA. Download the `RouterVPN-production-compose-<sha>` artifact, verify its `.sha256`, verify all AI-Board-VPN custom image tags and `ROUTER_VPN_GITHUB_SHA` equal the selected SHA, then deliberately update the `router-vpn` stack using that generated YAML. Full procedure: `docs/PRODUCTION-RELEASE.md`.

Keep the existing environment unless a release explicitly adds a required variable. Production remains exact-SHA image-only. Do not deploy the tracked baseline, an older generated compose, or an old RC merely because it once passed.

After update verify:

```text
router-vpn-init       Exited (0)
router-vpn-finalize   Exited (0)
all long-running services Running
http://AI_BOARD_IP:8786/healthz = 200
running AI-Board-VPN custom images/provenance = selected release SHA
```

Do not reinstall the ASUS helper unless its AI-Board-VPN port/helper logic changed or the router lost its hooks; inspect current state first.

## 14. Diagnostics

AI Board/Docker host:

```bash
sudo bash server/scripts/doctor-current.sh
```

ASUS router:

```bash
/jffs/scripts/router-vpn-forward.sh status
```

If a mode is unavailable, inspect the real checker/runtime reason. Never force it green in UI only.

Use `docs/CURRENT-STATUS.md` for the current source-vs-live release boundary, `docs/NATIVE-APPS.md` for native application specifics, `docs/CLIENT.md` for linking/client notes, `docs/AUTO-UPDATES.md` for update trust/ownership, and `docs/PRODUCTION-RELEASE.md` for exact-SHA production materialization/deployment.

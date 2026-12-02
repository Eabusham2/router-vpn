# Current project status

Router VPN has a native map-first daily client and a private Setup Center. The
[binding requirements](CURRENT-REQUIREMENTS.md), [user guide](CURRENT-GUIDE.md),
[platform documentation](NATIVE-APPS.md), and [build instructions](BUILDS.md)
describe its existing behavior. Source support, packaged applications and real
device acceptance are separate results.

## Release and verification

The regular package run follows completion and review of the requested source
work and successful push CI for the final commit on `main`. Required device and
off-LAN checks then use the packages from that commit.
See [the release order](../AGENTS.md#source-consolidation).

There are exactly two workflows: [CI](../.github/workflows/ci.yml) for the small
routine behavioral suite, and [Release](../.github/workflows/release.yml) for a
manually selected, same-commit build and package run. The release workflow builds
the ten native application packages and matching ARM64 server images and Compose.
It retains platform and package smoke checks without the former generated native
qualification framework, repeated independent compilers or CPU-profiling system.

Hosted macOS runners compile, package, verify and launch the Intel and Apple
Silicon applications. The workflow publishes a regular exact-SHA release.
Protected full-device VPN testing requires a separately controlled isolated Mac
for PF, routing, DNS and kill-switch checks.

Production deployment requires a separate approval run for the same source
commit. That run checks the published packages on both isolated Macs and
verifies the operator’s original predeployment evidence. See
[AUTO-UPDATES.md](AUTO-UPDATES.md) for the migration and approval contract.

## Open completion work — before the final release

Keep this list in the existing status document; remove an item only when the
shipping implementation and appropriate evidence close it. Do not dispatch a
new regular release while required source functionality remains open.

- [ ] Finish recursive next-hop selection/measurement through the captured
  prefix (including unsaved drafts), compatible paired/imported and layered
  paths, and Local/authorized Server/Compare. Close missing native graph
  combinations without admitting incompatible carriers or weakening ownership.
- [ ] Complete live cumulative per-hop latency, total path latency and real
  routed throughput on legacy and ordered mobile/desktop routes; preserve
  cancellation, exact winner restoration and independent node identity.
- [ ] Complete raw iOS WireGuardKit Auto/Retest MTU with effective readback and
  rollback; preserve device-wide Fixed, configuration-specific retest and
  genuine Jumbo capability.
- [ ] Finish compatible parallel DNS coverage, desktop split tunneling with
  kill-switch protection, and managed Apple per-app VPN where supported.
  Personal iOS cannot promise arbitrary per-app interception. Preserve DNS,
  IPv6, LAN-Off and fail-closed enforcement throughout.
- [ ] Restore the explicitly requested V2Ray TLS carrier alongside Shadowsocks
  in MAX/ALL, including matching generators, server wiring and native graphs.
- [ ] Close remaining strict desktop Tor bridge paths, OverTLS interoperability
  and any legacy-to-native SMART transition defects; retain the agreed stacks,
  WG-first fallback, quantum filter and bounded padding.
- [ ] Review shipping map-first UI on every platform: reachable controls,
  Fastest eligibility, control order/flanking toggles, presets and complete
  profiles, actual coordinates, colored hops, packet animation and fresh
  measurements. Fix remaining functionality rather than count disabled controls.
- [ ] Review native/Setup Center functionality against
  [all binding requirements](CURRENT-REQUIREMENTS.md), including onboarding,
  third-party Methods, seven AI provider options, admin, updates/recovery,
  forwarding, download retention and household safety. Fix genuine source
  defects and record environmental acceptance separately.
- [ ] Review final source diff and run focused existing checks; keep main only,
  two workflows, approximately 20 small behavioral test files and no redundant
  source/docs. Commit working changes. Only after all source requirements are
  satisfied and same-SHA CI passes, dispatch the regular release workflow.

The working copy also contains unfinished integration for the items above.
Review, complete and commit those source edits; their presence is not acceptance.
The preceding `d553ac6c8` push CI passed, but does not validate these pending edits.

Physical VPN, signing/provisioning, off-LAN interoperability, live AI providers,
performance targets, production deployment and ASUS regression require real
environment evidence. Keep those acceptance gates open until observed; do not
manufacture evidence or weaken protection.

## Current source repairs

- Live latency on supported ordered routes measures every retained prefix on
  desktop, Android and iOS. Each result measures the cumulative route to that
  node, remains bound to its original session and expires before reuse.
- Setup Center sends authenticated Stop, Emergency Stop and Resume requests
  through the admin proxy. Update recovery matches the request ID and full
  commit SHA across a controller restart or a reload of the same browser tab.
  An already-deployed revision and a health-verified deployment have distinct results.
- Recursive candidate review retains each still-fresh result until its own
  deadline. The selected receipt is checked again at final adoption. Retiring
  a native packet candidate also cancels an admitted socket open and joins its
  cancellation owner before release. Android binds draft adoption and its next
  measurement continuation before the previous review can retire.
  Unix candidate cleanup restores the captured idle Home after its own command
  and graph join, so a measured draft can be adopted without changing another owner.
- Complete-route desktop measurements accept the native throughput envelope,
  retain cancellation ownership until cleanup finishes, and allow subsequent
  live latency updates to read past the previous throughput result.
- Mobile connection and saved-profile validation reuse the supported native
  route families, including mixed private/imported Shadowsocks and longer
  paired Hysteria2/Shadowsocks paths. Desktop base fallback now follows the
  saved setting; Auto and the AWG-only Strong mode retain their intended choices.
- Three-node Local WG/AWG routes can retain a paired Shadowsocks or Hysteria2
  middle and a WG/AWG final. Connected AWG final candidates retain their own
  separate standard-WG identity assets through measurement and proposal saving.
- Linux DNS settings retain entered values and display the reason when a save
  is rejected.
- Removed the generated qualification framework, repeated native test compilers
  and CPU-profile machinery. Routine CI retains 19 small Go/Python test files;
  the release retains real native artifact and protection checks.
- Repaired complete-route private measurements: Go's HTTP transport detached the
  dial context from the request deadline, so every native hop rejected its first
  measurement before transferring bytes. The private transport now retains the
  originating request's deadline and cancellation through socket cleanup. The
  existing behavioral test exercises three authenticated hops, distinct transfer
  results, cancellation and late socket cleanup, including under the race detector.
- Imported Local entries use the shared complete paired-final compiler, including
  composite, PQ and MAX owners. Mobile pickers, connection, temporary Speed Lab
  and PacketTunnel admission now consult that same capability and original assets.
- Protected Linux imported paths reuse the sealed physical broker and retain
  their independent layers, negotiated SOCKS UDP associations and connected
  OpenVPN remote. Parent preflight and child replay must agree on the captured
  physical destinations before firewall staging.
- Android settings preserve legacy strict kill-switch choices and bind edits to
  the original selected node. Stale or ambiguous explicit IDs cannot edit another
  profile; normal imports still select one eligible ordinary node by default.
- DNS benchmark failures produce no winner. Home AdGuard remains the default;
  Fastest requires an actual successful measurement. Mobile summaries show only
  the selected resolver's measured transport, not a different resolver's RTT.
- Native candidate adoption retains the captured paired/imported mode and private
  or public measurement contract for Local, Server and Compare. Imported
  Hysteria2 keeps its original transport without requiring a paired WG companion.
- Registered packet/PQ graphs allow independent client credentials and reserve
  their WG and KEM identities until native cleanup joins. Shared transport hashes
  retain remote policy while each private source retains its own credentials.
  Older sealed registrations affected by the normalization or missing KEM
  fingerprints must be regenerated from their original paired bundles.

## Verified native baseline

The latest package run for `da034755a7d68bc0c5984125e56ac56c870d7b4f`
failed iOS compilation: `IOSNodeCandidateAppendSource.swift` conditionally bound
a non-optional Libbox string. The binding was corrected in source; a fresh iOS
package build is still required. Android APK and VPN/lockdown checks, all six desktop
engines, Windows/Linux packages and macOS packages/launches passed. Publication
and matching server images did not run after the iOS failure.
[Release run 46774101685](https://github.com/Eabusham2/router-vpn/actions/runs/46774101685)

The package run for `859012d239a81c2c443585c3665f66fae8410d87` succeeded on
attempt 1. It published ten client packages and nine matching ARM64 server
images. The Linux amd64 engine transferred payloads in both directions through
WireGuard → Hysteria2 → WireGuard and WireGuard → SS2022 → WireGuard. Both paths
also completed six authenticated responses and 8 MiB in each direction at every
hop. The Android WireGuard emulator receipt confirms selected DNS, ordinary-app
tunnel traffic, peer-loss denial and restored connectivity. Windows installed
and Portable launches and WFP enforcement, macOS native package launches, and the
unsigned iOS/iPadOS app and PacketTunnel build passed. Physical acceptance and
the newer recursive-candidate source repairs remain separate.
[Release run 46503303728](https://github.com/Eabusham2/router-vpn/actions/runs/46503303728)

Current source validation on 2026-12-01 passed the routine core suite, the GTK
build and startup checks, Windows/Linux candidate behavior checks, and Android
Java compilation against SDK 36 and real generated Libbox bindings. Verified
Android Rosenpass JNI and Tor libraries cover all four ABIs; the actual
ARM64 combined Libbox/Xray archive passed its Java binding, ELF and Tor linkage
checks. Full APK and emulator acceptance remain part of the package run. Independently
prepared Linux desktop and server engines compiled and launched with the pinned
native PQ library; its existing exchange, rekey and handle-ownership tests passed.
These local engines are unsealed build checks. They do not establish packaged
or device acceptance. The current environment denied the netlink socket needed
for live VPN smoke and the Unix socket needed for a graphical display.

## Current interface behavior

The native map can show the device-to-first-node leg when both coordinates are
available, including on a single-node route. Fastest uses measured node results
and starts the selected connection. Update notices are nonblocking. Settings
include an optional quantum-resistance requirement that also applies to manual
mode selection.

Parallel DNS supports two to four explicitly configured resolvers on a supported
paired or ordinary imported node and at the final DNS owner of an ordered route.
Queries follow that captured tunnel and the first valid reply wins. Transport
restrictions still apply; Tor retains its separate circuit DNS policy.

Android can include or exclude installed apps with its system VPN service.
Windows, macOS and Linux provide native application pickers for public TCP and
UDP routing on supported paired, imported and ordered paths with kill switch Off.
A fresh native socket-owner check is required before bypass and remains attached
to the socket. DNS and unidentified applications stay on the VPN; LAN traffic
follows the saved LAN policy. Personal iOS installs use device-wide routing;
Apple per-app routing requires an administrator-managed VPN configuration.

Live ordered-route telemetry measures every retained prefix and expires with
its exact route. These cumulative HTTP/HTTPS responses are not isolated
router-to-router link RTTs. Legacy mobile pairs with a private final node now
reuse the retained native entry and exit measurement lanes, including supported
imported entries. Native compilation and device verification remain open.
Registered graph source includes paired and imported next-hop
candidates, independent Start Layers and captured hostname resolution for Local,
Server and Compare. Candidate adoption retains its original private-response or
public-HTTPS measurement identity. This source support still needs full native
protocol and device qualification.

Protected Linux imported-entry source includes negotiated SOCKS UDP and the
original connected OpenVPN remote; their live physical-path checks remain open.
On iOS, adaptive MTU and Retest require a supported Libbox session. Raw
WireGuardKit sessions have no adaptive MTU implementation.
[Multihop support by route](MULTIHOP-EXECUTION.md)

## Product behavior retained

The original 20 raw profiles and 16 logical choices remain canonical. SMART AUTO,
Base Auto, Home AdGuard, IPv6, MTU Auto, disabled optional filters and Start Layer
Off remain the defaults. MAX/ALL and WG/AWG stack choices are unchanged.

Native desktop, Android and iOS clients preserve saved node/profile operations,
map-first selection, Local/Server/Compare, selected-node/public-exit proof,
per-hop measurement, global Fixed MTU and exact prior-session restoration. Compare
uses `(last-node response + external response) / 2` for each execution against the
same endpoint, rejecting failed candidates. Durable node statistics retain their
fifty-sample requirement; lightweight live telemetry and Speed Lab throughput are
distinct measurements.

Selected-route measurement retains the complete node inventory and original Local
or Server winner. Each private hop has its own authenticated response/transfer
path. A missing metric has an unavailable reason, not invented zero throughput.
The request-lifecycle repair above addresses the original native-dial deadline
failure. Current source checks, native encrypted traffic and packaged device
acceptance remain distinct evidence.

## Imported and layered paths

WireGuard, AmneziaWG, SOCKS5, HTTP/HTTPS CONNECT, Shadowsocks, Hysteria2 and the
bounded inline OpenVPN family retain their platform-specific native owners and
private profile storage. Start Layers, mixed entries/finals and Local/Server
execution require a supported captured graph and its own selected DNS/exit proof.
SOCKS5, SS2022, Hysteria2, WireGuard, AmneziaWG and bounded OpenVPN entries can
compile all 19 paired final transports through the shared Local owner. Plain
HTTP/HTTPS CONNECT can carry the seven stream-compatible finals; it cannot carry
a UDP-dependent outer transport without a real compatible carrier. Independent
Start Layers, original credentials, DNS and MTU requirements are validated by the
actual transport owner. Protected Linux requires its sealed physical socket
owner and captured destinations. The [multihop execution guide](MULTIHOP-EXECUTION.md)
records these boundaries. Source presence and constructor checks do not establish
that every cross-product combination works on every device.

The accepted historical recursive cases, the repaired request lifecycle and a
current native payload result are distinct evidence. Physical VPN acceptance
still requires the exact packaged application on its intended operating system.

## Acceptance still requiring a real environment

- Physical iPhone/iPad installation requires legitimate signing/provisioning and
  actual VPN permission, route-lockdown, DNS/IPv4/IPv6, reconnect and leak checks.
  An unsigned IPA or simulator launch does not provide those results.
- macOS protected live connections require isolated Intel and Apple Silicon hosts
  with an independent control connection. Hosted build success is package evidence.
- Android emulator acceptance does not establish physical-device behavior,
  cellular handoff or production-key upgrade acceptance.
- Third-party Simple Methods still require off-LAN tests with compatible clients.
  In a Linux x64 TLS loopback test, two SOCKS5 associations through the patched
  OverTLS server received their own replies when the same UDP peer answered in
  reverse order. This passed on IPv4 and IPv6. The stock 0.3.12 client put its
  local socket address in the SOCKS5 reply header. The corrected reference
  client reported the remote peer.
- Production acceptance requires the matching image/Compose release, deliberate
  deployment, live smoke and relevant router-forwarding revalidation.

Checks blocked by hardware, credentials or runtime permissions remain open
after package publication. Never simulate missing evidence or weaken protection
to pass a check. Whole-project acceptance requires original evidence for every
live gate, including deployment and final regression. See the
[production release contract](PRODUCTION-RELEASE.md#section-current-certification).

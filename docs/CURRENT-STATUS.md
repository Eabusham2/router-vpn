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

## Source closeout and release execution

Keep this list in the existing status document. A completed source item does not
claim packaged or installed-device acceptance. Do not dispatch another regular
release while required source functionality remains open.

- [x] Complete Android's Fastest dropdown and live latency beside Disconnect,
  retaining node selection without connection and adapting the control width.
- [x] Complete native Settings forwarding controls across Windows, macOS,
  Linux, Android and iOS: peer-owned TCP/UDP rules, ranges, target-port mapping
  and clearing this peer's rules through the captured authenticated owner.
  Settings remains reachable while connected; macOS reuses one forwarding
  panel. The server rejects its own interface addresses as peer targets.
  Protected DMZ retains its separate Setup Center administrator authority.
- [x] Use the existing bounded private HTTP transport for Android forwarding
  and pair-route per-hop Speed Lab; global cleartext stays disabled. Remove
  duplicate transfer code and iOS's old ambient forwarding requests. Focused
  handler/ownership checks, a real loopback byte transfer, GTK compilation and
  native source parsing passed without adding test files or workflows.
- [x] Preserve exact ASUS firewall ownership during cleanup, conflict detection
  and verification. Complete quoted/unquoted comment and jump fields identify
  owned rules; foreign prefixes and option-like comment text remain untouched.
  Exact port matching keeps 4430 distinct from 443. The existing forwarding
  simulation passes for both fresh 24443 and legacy 443 deployments.
- [x] Complete the explicit Jumbo setting for ordinary imported proxy nodes.
  Windows, macOS, Linux, Android and iOS reuse the existing settings and native
  owners for a compatible 9000-byte virtual interface. Android whole profiles
  preserve the preference; idle native validation rejects incompatible graphs.
  Entry or final Jumbo rejects a conflicting device-wide Fixed MTU, and native
  Auto/Retest cannot silently lower the interface. This does not change the
  physical network MTU or add Jumbo support to raw packet exits.
- [x] Complete imported-node app selection in Windows, macOS, Linux and Android
  Settings, including Tor. Desktop editors reuse the existing picker and save
  the mode and applications together under the original profile/entry token.
  Android applies the verified final imported/Tor profile in VpnService and
  preserves app selection and Tor parallel DNS in whole-connection profiles.
  Android's system-lockdown restrictions and managed Apple per-app requirement
  remain explicit; no editor silently weakens protection.
- [x] Close the identified recursive draft and saved-route integration gaps:
  registered paired/imported members, independently layered candidates,
  public-first Local routes, authorized Server/Compare, exact DNS and MTU
  ownership, and source-bound candidate adoption. Incompatible carriers still
  fail with their actual reason.
- [x] Connect legacy and ordered per-hop telemetry to the retained native
  response/transfer owners. Public HTTPS and authenticated private responses
  keep distinct labels, expiry, cancellation and exact session identity.
- [x] Add raw WireGuardKit Auto/Retest MTU with effective readback, backend-lease
  invalidation and joined rollback. Strict manual WireGuard uses the existing
  Libbox owner so later strategy changes retain system VPN protection. Fixed
  policy remains device-wide; Jumbo requires a compatible native graph.
- [x] Complete the identified parallel-DNS, protected desktop per-app routing
  and managed Apple per-app integrations. Tor races selected TCP/DoT/DoH
  application resolvers inside its circuit. Personal iOS remains device-wide;
  administrator-managed per-app VPN uses the actual assigned configuration.
- [x] Integrate the V2Ray TLS/WebSocket carrier with Shadowsocks in complete
  MAX TLS/QUIC, including server generation, native graph validation and packet
  capacity. Check original, registered, layered, entry and middle forms.
- [x] Integrate strict desktop Tor socket owners and app routing across Linux,
  Windows and macOS; preserve the strongest captured entry/exit protection.
  Protected Linux SMART candidates use the retained native owner. OverTLS UDP
  response ownership has passed the documented IPv4/IPv6 loopback check.
- [x] Correct the identified map, route-label, Fastest, forwarding-control and
  whole-profile integrations. Review Setup Center onboarding, Methods, seven
  AI provider options, authenticated administration, recovery and retention
  against their existing source. Native rendering and private live services
  still require the environment checks below.
- [x] Complete Linux standard-service same-boot recovery when its creator
  crashes during an active session or an unfinished transition. Systemd retains
  the original native journal, namespace, listener, state, child and transition
  capabilities. Recovery joins active children, settles captured MTU,
  forward/reverse and image operations, and compacts acknowledged history.
  Recovery grants cleanup authority only; fresh connections still require
  their own native admission and live proof. See the
  [service contract](PLATFORM-INTEGRATION.md#section-linux-standard-owner-service).
- [x] Complete retained Linux boot and adapter succession for the older
  standard-exit API, ordinary imported/Router Local routes and Tor. A fresh
  closed boot guard binds the exact saved selections and strongest protection;
  temporary hostname resolution uses that original owner or the actual closed
  Node predecessor. Independent SOCKS entry/exit layers retain their actual
  lower transport. Tor admits its native protection before launching its child;
  an early failure closes only with positive original no-admission evidence.

The release ordering remains explicit: finish source work, review and commit it,
pass same-SHA CI, then dispatch the regular release. There are two workflows and
20 conventional Go/Python test files (19 in routine CI); this closeout extends
existing behavioral checks and introduces no test framework or generated audit inventory.
Delivery requires successful CI and a regular Release run for the final commit,
covering all ten packages and matching images/Compose. The earlier failed iOS
run and older successful packages cannot validate this source generation.

The imported-settings corrections passed the shared Go suite, an actual
controller save/reload with stale and invalid request rejection, the Windows
PowerShell parser and sixteen payload/readback cases, and the Linux GTK build
and existing self-test. The six edited Android classes passed Java syntax
parsing. The Jumbo follow-up passed controller persistence/conflict checks,
six native entry/final MTU cases and Android policy/profile preservation checks;
its edited Java and Swift files passed syntax parsing. These focused checks
added no tracked test files. Native package compilation and acceptance remain
part of the same-commit release and device gates.

The shared Go suite, all eight routine Python suites, tracked source syntax and
focused process, policy, MTU/response and ownership race checks passed. Native
option parsing, Box construction and physical preparation passed 86 complete
ordinary external graphs and 18 direct/predecessor Tor cases. Nineteen focused
SOCKS cases cover independent layers and TCP-only OpenVPN carriers. Separate
isolated TCP/UDP checks exercise authenticated SOCKS associations and exact
retirement; their modeled OS-permit seam is not installed firewall evidence.
Temporary constructor checks also cover extended registered prefixes,
imported-first Local routes and unauthorized Server refusal.
A native MAX middle-carrier check transferred TCP and IPv4/IPv6 UDP through
authenticated Shadowsocks, TLS/WebSocket and UoT-v2; wrong keys and TLS identity
failed without delivering payload. These checks add no tracked files and do
not certify the complete outer PQ/WG/Xray/Hysteria path on a device.

The source closeout above replaces the earlier idle-only recovery limitation.
Its original unfinished list remains recorded in commit
`64443e8dd62e70f530b9018e2e0e39ca33391e5f`; the subsequent exact-SHA Actions runs
establish CI and package results independently of these source checkboxes.

Physical VPN, signing/provisioning, off-LAN interoperability, live AI providers,
performance targets, production deployment and ASUS regression require real
environment evidence. Keep those acceptance gates open until observed.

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

The regular release for `e3a3e9b42686523fc56f049af826dd13a7a716e9` succeeded,
publishing all ten client packages, nine ARM64 server images and matching
production Compose. Its CI, native engine builds and mandatory packaged checks
passed. This is the baseline before the imported-node settings correction above;
that correction needs its own same-commit CI and release.
[Release run 46850665503](https://github.com/Eabusham2/router-vpn/actions/runs/46850665503)

The run for `63eb041b7b33abd828fd57c29574e936014fe4a1` passed all ten client
packages and their embedded source provenance, all six native engines, both
Windows installed/Portable lifecycle checks, both Linux GTK package/runtime
jobs, both macOS native launches, the iOS app/PacketTunnel build, and Android
APK plus App VPN/OS lockdown checks. Eight ARM64 server images also passed,
including init and finalizer end-to-end checks. The agent's native core compiled,
but its offline registry gate rejected two obsolete MAX examples that omitted
the mandatory V2Ray TLS and UoT-v2 middle carrier. Those existing examples now
match the production generator; the validator and all release gates remain
unchanged. Publication requires a successful regular run for the corrected
source commit.
[Release run 46841016834](https://github.com/Eabusham2/router-vpn/actions/runs/46841016834)

Windows ARM64 startup now samples file identity after retaining the original
code pin instead of relying on directory-listing metadata. Its original object,
ACL, reparse and hardlink checks remain active. The full installed/Portable
connection, peer-loss and restoration gates above passed with this correction.
Temporary CI diagnostics were removed; the original compact CI is restored.
The earlier GTK statement-format, macOS transformation-anchor and Swift scope
corrections also passed their affected stages in that run.

The earlier Tor preparation failure is corrected: the shared source now
relocates SIP003 imports and includes the three existing network receipt files
needed by standalone server FD11 history. Fresh standalone preparation and the
native builds above passed. Earlier failed package attempts remain in Actions
and commit history; they do not establish delivery of newer source.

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

Earlier local validation on 2026-12-01 passed the routine core suite, the GTK
build and startup checks, Windows/Linux candidate behavior checks, and Android
Java compilation against SDK 36 and real generated Libbox bindings. Verified
Android Rosenpass JNI and Tor libraries cover all four ABIs; the actual
ARM64 combined Libbox/Xray archive passed its Java binding, ELF and Tor linkage
checks. Full APK and emulator acceptance remain part of the package run. Independently
prepared Linux desktop and server engines compiled and launched with the pinned
native PQ library; its existing exchange, rekey and handle-ownership tests passed.
Those results predate this integration and do not validate its newer edits.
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
restrictions still apply. Tor races selected TCP, DoT or DoH application
resolvers through its circuit; bootstrap retains the first selected resolver
on the captured entry or underlay.

Android can include or exclude installed apps with its system VPN service.
Windows, macOS and Linux provide native application pickers for public TCP and
UDP routing on supported paired, imported and ordered paths with Off, On-connect
or Always protection.
A fresh native socket-owner check is required before bypass and remains attached
to the socket. DNS and unidentified applications stay on the VPN; LAN traffic
follows the saved LAN policy. Personal iOS installs use device-wide routing;
Apple per-app routing uses the matching administrator-managed VPN configuration;
an inactive personal configuration does not prevent its selection or status.

Live ordered-route telemetry measures every retained prefix and expires with
its exact route. These cumulative HTTP/HTTPS responses are not isolated
router-to-router link RTTs. Legacy mobile pairs reuse the retained native entry
and exit measurement lanes, including supported imported entries and public
finals. Private authenticated and public HTTPS proofs remain distinct.
Native compilation and device verification remain open.
Registered graph source includes paired and imported next-hop
candidates, independent Start Layers and captured hostname resolution for Local,
Server and Compare. Candidate adoption retains its original private-response or
public-HTTPS measurement identity. This source support still needs full native
protocol and device qualification.

Protected Linux imported-entry source includes negotiated SOCKS UDP and the
original connected OpenVPN remote; their live physical-path checks remain open.
On iOS, applicable raw WireGuardKit and Libbox sessions own Auto/Retest MTU,
effective interface readback and checked rollback. Raw WireGuard mutations retain
the original backend lease and network-settings owner; a backend replacement
invalidates that lease. Jumbo uses a compatible native graph with a validated
packet envelope.
[Multihop support by route](MULTIHOP-EXECUTION.md)

## Product behavior retained

The original 20 raw profiles and 16 logical choices remain canonical. SMART AUTO,
Base Auto, Home AdGuard, IPv6, MTU Auto, disabled optional filters and Start Layer
Off remain the defaults. MAX/ALL retains TLS-first selection with QUIC fallback;
the complete branches now preserve their V2Ray TLS carrier alongside Shadowsocks.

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

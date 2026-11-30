# Current project status

Router VPN has a native map-first daily client and a private Setup Center. The
[binding requirements](CURRENT-REQUIREMENTS.md), [user guide](CURRENT-GUIDE.md),
[platform documentation](NATIVE-APPS.md), and [build instructions](BUILDS.md)
describe its existing behavior. Source support, packaged applications and real
device acceptance are separate results.

## Release and verification

There are exactly two workflows: [CI](../.github/workflows/ci.yml) for the small
routine behavioral suite, and [Release](../.github/workflows/release.yml) for a
manually selected, same-commit build and package run. The release workflow builds
the ten native application packages and matching ARM64 server images and Compose.
It retains platform and package smoke checks without the former generated native
qualification framework, repeated independent compilers or CPU-profiling system.

Hosted macOS runners compile, package, verify and launch both native applications.
Protected full-device VPN testing requires a separately controlled isolated host;
that acceptance is optional for downloadable preview packages and mandatory before
claiming that physical networking passed. Runtime PF, route, DNS and kill-switch
protection are unchanged.

A successful package run is not automatic server deployment approval. The renamed
workflow prevents older controllers from accepting a new package-only run through
the former `build-all.yml` identity. Updated controllers also require the explicit
production-approval job in the same source commit and workflow attempt. See
[AUTO-UPDATES.md](AUTO-UPDATES.md) for the migration and approval contract.

## Current source repairs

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
- Protected Linux imported paths now reuse the existing sealed physical broker
  for compatible static entries and their independent layers. Parent preflight
  and child replay must agree on the exact physical destinations before firewall
  staging; negotiated SOCKS UDP and OpenVPN require their separate native owners.
- Android settings preserve legacy strict kill-switch choices and bind edits to
  the original selected node. Stale or ambiguous explicit IDs cannot edit another
  profile; normal imports still select one eligible ordinary node by default.
- DNS benchmark failures produce no winner. Home AdGuard remains the default;
  Fastest requires an actual successful measurement. Mobile summaries show only
  the selected resolver's measured transport, not a different resolver's RTT.

The native Linux builder includes one bounded WireGuard → Hysteria2 → WireGuard
bidirectional payload smoke using its newly compiled engine. The source workspace
can validate its configurations but cannot create the required network sockets;
the release runner owns the actual encrypted traffic result. Source tests do not
replace that result or physical-device acceptance.

## Last completed native run

The following results belong to source
[`02a42053`](https://github.com/Eabusham2/router-vpn/commit/02a42053d3cabde81fff16621268cb2ca97fc6e3)
and [run 46331347758](https://github.com/Eabusham2/router-vpn/actions/runs/46331347758).
They do not certify later changes.

| Component | Observed result |
| --- | --- |
| Native engines | All six Windows/macOS/Linux architecture builds passed. |
| Windows | Installed and Portable packages, launch and native checks passed on x64 and ARM64. |
| Linux | Native GTK package and connection checks passed on x64 and ARM64. |
| Android | APK build and API35 emulator VPN/OS-lockdown checks passed. |
| iOS/iPadOS | App and PacketTunnel builds, unsigned IPA and simulator launches passed. |
| macOS | Intel/Apple Silicon package and launch checks passed; protected connections refused the unsuitable hosted environment. |
| Recursive candidate measurements | All 24 cases passed, with 2,400 authenticated responses. |
| Complete-route measurements | The first Local WireGuard → Hysteria2 → WireGuard case failed final validation; subsequent complete/MAX/PQ groups did not run. |
| Published release | None from this run; aggregate acceptance failed. |

The old qualifier's full receipts, failure analysis and implementation journal are
[retained in Git history](https://github.com/Eabusham2/router-vpn/blob/76ddda679022308e5db051597e1dac8a6b3f3df7/docs/CURRENT-STATUS.md).
Current results are available in [Actions](https://github.com/Eabusham2/router-vpn/actions)
and [Releases](https://github.com/Eabusham2/router-vpn/releases).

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
The request-lifecycle repair above addresses the retained failure. The subsequent
[`76ddda67` diagnostic run](https://github.com/Eabusham2/router-vpn/actions/runs/46338686707)
showed all three native dials losing their request deadline, with no download or
upload attempted; that superseded run was stopped after retaining its evidence.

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
actual transport owner. Protected Linux additionally requires one sealed static
physical carrier. The [multihop execution guide](MULTIHOP-EXECUTION.md)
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
- Third-party Simple Methods need actual compatible-client, off-LAN operation.
- Production acceptance requires the matching image/Compose release, deliberate
  deployment, live smoke and relevant router-forwarding revalidation.

Unavailable hardware or credentials must remain visible in release notes; they
must not be simulated, relabeled as passing or replaced with weaker protection.

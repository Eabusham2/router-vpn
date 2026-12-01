# Router VPN Current Requirements

This file indexes the surviving requirements. The latest explicit user
correction refines earlier requests; shorter assistant handoffs cannot remove
uncancelled scope. Current source and exact-SHA results establish implementation
and delivery evidence, not a different requirement set.

## Binding product

- Native map-first daily app on Windows, macOS, Linux, Android, iPhone and iPad.
- Separate private Setup Center for deployment, downloads, administration, update and recovery.
- One selected node by default; SMART AUTO default; Connect/Disconnect, Multihop, Settings, Mode and DNS in the expandable control surface.
- Real-coordinate VPN map/globe, truthful role colors, route lines, packet animation, node/path RTT and real speed tests.
- Whole-connection profile Add/Load/Update/Delete without duplicating secrets.
- Home AdGuard by default, with explicit alternative resolvers and no silent public-DNS substitution.
- Auto/Fixed/Retest MTU; IPv6 On; AUTO encryption/obfuscation requirements Off by default; capability-gated kill switch, forwarding, Jumbo and DAITA-like padding.
- External nodes and bridges need a real native dataplane. Start Layer choices remain Off, AES-256-GCM, and AES-256-GCM + XOR whitening. XOR is obfuscation alongside authenticated encryption, never a replacement cipher.

## Original UI details recovered on November 19, 2026

The August 10–13 and August 19 user messages remain the authority for these
details. The earlier concise lists did not cancel them.

- Fastest appears beside Connect only when multiple eligible nodes can actually be compared. Router TCP and external HTTPS measurements retain their separate meanings.
- Kill switch and the available forwarding master flank Connect. The expanded sheet keeps Connect, Multihop, Settings, Mode and DNS in that order.
- The custom globe shows every chosen hop with role colors, route segments and packet animation. Unknown coordinates leave a gap; device location comes from an explicitly requested OS fix.
- Choosing the first hop measures the next candidates through that hop. Choosing another repeats the measurement through the selected prefix. Draft measurement must not implicitly save or replace the user's connection profile.
- The multihop surface shows a fresh measured total response through the actual connection, in addition to the main control's live response. It must not sum unrelated hop measurements or show an old connection's result.
- Controls must remain reachable at supported screen sizes, orientations and accessibility text sizes. Source audits are separate from rendered native acceptance.
- The MTU wording was "in settings u set it fixed for all" while Retest tests "that config". The device-wide preference is separate from per-profile Auto/Fixed/Retest and must be applied and read back by the actual client-tunnel owner. The November 19 implementation record identifies the new runtime/UI integration and its verification boundaries; a saved setting alone does not satisfy this requirement.
- No original acceptance of eight as the final maximum hop count was recovered. The implementation's current protocol, source and ownership bounds describe capability, not a cancellation of the wider ordered-hop request. The [extended original execution record](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-implementation-2026-11-22-extended-execution) documents the qualified longer Local/Server/Compare family and its verification; it does not establish support for every protocol combination.
- macOS Developer ID signing/notarization is optional distribution polish when practical. Legitimate iOS provisioning and truthful package identity remain required.

The implementation and validation records for this continuation are
[November 19 implementation status](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-implementation-2026-11-19) and
[November 21 repairs and independent imported paths](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-implementation-2026-11-21).

## Package delivery

Exact-SHA GitHub Release first, then exact-SHA Actions artifact, then one bounded locally supported desktop/Portable build. Mobile is artifact-only. The completed package and its owned build workspace are retained for exactly 30 minutes from READY for retry/re-download; delivery does not extend the deadline; cancel/delete/shutdown removes them immediately.

## Canceled/superseded

No branches/PRs for routine work, no browser/PWA daily client, no WSL-as-native, no PortableApps/PAF, no moving-latest artifact fallback, no fake readiness/proof/location/speed/forwarding, no homemade cryptography, and no broad ASUS rules that can own ordinary household traffic.


---

<a id="section-requirements-reconciled"></a>

# Router VPN reconciled product and release contract

This file records the newest surviving requirement set after reconciling the original Router VPN user passages, `mm.md`, the recovered historical audit indexed 1–356, corrections C1–C7, the later UI/product prompt, transaction and durability corrections, and subsequent user overrides. The numbered audit is an assistant's historical organization of the requirements, not 356 verbatim user messages. Its full scope remains binding alongside the original sources and later corrections.

## Authority and superseded directions

The latest explicit user correction refines the original requirements. Earlier
requirements remain binding unless the user cancels or replaces them. An
assistant's shorter handoff cannot remove scope.

Current source and exact-SHA evidence establish what is implemented, tested,
built or published. They do not supersede the required product. Historical
status text may lag newer implementation; physical-device and deployment
acceptance require separate observations.

The following older directions are superseded or canceled:

- Development changes land directly on `main`; do not create feature branches or pull requests for routine continuation work.
- The old tab-heavy/debug-console daily UI is retired. The native map-first product is authoritative.
- Temporary package output is **not** deleted immediately after a successful or interrupted browser delivery. It is retained for 30 minutes from READY for repeat download/retry; delivery does not extend that deadline. Explicit cancellation, Delete now, or service shutdown cleans it immediately.
- Start Layer choices are Off, AES-256-GCM, and AES-256-GCM + XOR whitening. The later explicit whitening choice supersedes older shorthand forbidding all XOR. Whitening is obfuscation alongside vetted authenticated encryption, never a replacement cipher. Capture entry and exit Start Layers separately and preserve their exact credentials and routing owners. Require an encrypted inner tunnel when a bridge/proxy is not itself an authenticated full VPN.
- Unsupported platform functionality remains disabled/unavailable with a precise reason. Parity never permits fake controls, fake Connected state, fake public exit, fake location, fake Mbps, or fake multihop. These are safety rules for unfinished capabilities, not permission to count platform exclusions as delivered. The later all-device requirement remains open until the actual capability is implemented and verified on each requested platform.
- No moving `latest`, `main`, `/releases/latest`, or newest-artifact fallback may certify or feed an exact-SHA release.
- Android/iOS packages remain exact-SHA artifact-only; the Linux AI Board does not pretend to build or sign native mobile applications.
- The AI Board is the production/private Setup Center host and a bounded requested desktop-package fallback, not the routine cross-platform compile farm.

## Canonical requirement basis

The binding implementation basis is:

```text
Original user requirements, indexed by the recovered 356-item historical audit
+ C1–C7 corrections
+ latest product/breakage items
+ the later map-first UI prompt
+ still-agreed mm.md and named-chat requirements
+ external node/hop/exit requirements
+ all later security, session-transaction, durable-state, shipping and release corrections
```

## Native daily product

All five native products—Windows, macOS, Linux, Android, and iOS/iPadOS—share the same product meaning while using native platform controls.

- Open on a custom VPN map/vector-globe surface, not a browser/PWA or generic maps product.
- Startup/onboarding overlays are hidden or dismissible and may not cover the primary controls.
- Exactly one ordinary node is selected by default when eligible nodes exist.
- Router VPN and custom/external nodes share the catalog, map and path model; users can add, import, select, remove and relink nodes without reinstalling.
- Real stored node coordinates only. Device location appears only from a permission-approved OS location fix. No IP-derived synthetic location.
- Role-colored Router, selected, bridge, entry, intermediate, custom/external, exit and device markers; colored hop lines; animated packet; node/path RTT labels.
- Desktop uses a bottom dock/card; touch devices use a draggable/swipe-up sheet ordered:

```text
Connect / Disconnect
Multihop (when enabled)
Settings
Mode
DNS
```

- One primary button changes between Connect and Disconnect.
- Fastest appears beside Connect when multiple eligible nodes can be compared. Choosing Fastest measures the candidates, selects the winner and starts its connection. Selecting a node directly leaves it selected until the user chooses Connect.
- Compact kill-switch control and capability-gated forwarding-master control flank the primary connection action where supported.
- Connected requires the actual tunnel/engine, frozen selected graph, route, DNS and public-exit proof—not process start.

### Modes and profiles

- SMART AUTO is the normalized default; AUTO is first-class.
- All logical modes remain visible with readiness, reason, layers, overhead, actual runtime/base and fallback truth.
- Saved CUSTOM presets appear in Mode. New CUSTOM opens a visual builder with save, edit, delete and Save & Connect. Impossible graphs fail closed.
- Whole-connection profiles support Add, Load, Update and Delete for node, mode/CUSTOM, DNS, LAN, kill switch, IPv6, MTU, AUTO requirements, base/fallback and multihop choices.
- Profiles reference private node/exit credentials; they never duplicate keys, passwords or administrator tokens.
- Profile mutation/load is idle-only, validated and transactional with complete rollback on failure.

### Settings, DNS, MTU and telemetry

- IPv6 On by default.
- MTU Auto by default, plus Fixed and Retest. Auto/Retest is tied to the current node/profile/mode/runtime/base/path identity; stale measurements cannot be adopted.
- Preserve the August 19 device-wide Fixed MTU request ("fixed for all") separately from per-profile storage. A global choice must affect the actual client tunnel, respect each graph's bounds and never rewrite independent peer credentials or claim an impossible MTU.
- Require encrypted AUTO candidates and Require obfuscation for AUTO candidates are both Off by default.
- Expose kill switch, LAN policy, base/fallback, startup/autoconnect, bounded DAITA-like padding, Jumbo where real, forwarding/Protected DMZ entry, diagnostics and updates.
- Home AdGuard is the default. DNS also offers Fastest measured, Custom UDP/TCP, DoT, DoH, DoH3 where enforceable, and explicit Rescue. A path that cannot reach the selected resolver must explain the missing path or ask for an explicit alternative; it cannot silently substitute public DNS. Benchmark means DNS-query RTT and may not overwrite a newer saved policy.
- Keep live RTT, durable 50-sample node statistics, current-path Mbps, routed-hop Mbps and MTU-optimizer throughput separate.
- Multihop candidate X→Y/X→Z measurements must actually traverse X; no direct-cache substitution and no RTT-to-Mbps conversion.
- Repeat next-node measurements as each selected prefix grows, including an unsaved draft where supported by an original measurement owner. A forced profile save is not the complete requested recursive interaction. Show fresh measured total-path response in the multihop surface as well as beside Disconnect.

### External paths and bridges

Supported imports are capability-gated per platform and may include WireGuard, AmneziaWG, SOCKS5, HTTP CONNECT, HTTPS CONNECT with TLS/SNI verification, Shadowsocks 2022, Hysteria2, Tor bridge, and OpenVPN only where a real native dataplane/lifecycle/leak contract exists.

A bridge or plaintext proxy cannot be advertised as encrypted transport by itself. It must sit outside an authenticated encrypted inner path when confidentiality is required.

## Setup Center and package delivery

Setup Center remains a separate private deployment/admin/recovery product. It is never intentionally WAN exposed and does not replace the native daily app.

Package resolution order is:

```text
immutable exact-SHA GitHub Release asset
→ matching exact-SHA GitHub Actions artifact
→ bounded requested local desktop/Portable fallback where technically real
```

All packages are generic and secret-free; private node linking is separate.

A completed package and its owned build workspace are retained for 30 minutes from READY. Repeat download and interrupted-delivery retry use the same retained job and do not extend the deadline. A reaper deletes package and workspace at expiry. Explicit Cancel/Delete now and service shutdown clean immediately. Cleanup failure is reported as cleanup-pending and retried; it is never silently called complete.

## Exact-SHA release and production

One source generation must prove source/security, recovered requirements, native session/UI/durability contracts, Windows installed and Portable x64/ARM64, macOS Intel/Apple Silicon, Linux x64/ARM64, Android APK, real iOS build/IPA, ARM64 images, Portainer preflight, exact production-compose materialization, archive parity, provenance and checksums.

`server/portainer-current.yaml` is a reviewed tracked baseline/template. Release workflows create a separate generated exact-SHA compose; they do not overwrite the tracked template merely because `main` moved.

GitHub completion and whole-project release are distinct. After exact-head repository/artifact proof, continue through physical devices, selected-path/leak/network transitions, off-LAN paths, visual/DPI QA, private server features, live AI providers, applicable Apple provisioning/distribution, one deliberate exact-SHA production deployment, ASUS fail-open revalidation and final regression. macOS Developer ID signing/notarization remains optional polish when practical, as qualified in the original requirement; it cannot become a newly invented mandatory release gate. Legitimate iOS provisioning and truthful signing status remain required.
Use [the live evidence recorder](../deploy/live-release-evidence.py) and [the production release contract](PRODUCTION-RELEASE.md#section-current-certification) to bind those post-GitHub results to the same exact SHA; the tool refuses PASS without hashed live evidence and refuses whole-project final validation until every required live gate passes.

## ASUS household safety

Router VPN exposure uses exact tagged per-port IPv4 DNAT/FORWARD rules only. It never owns normal household LAN→WAN traffic, DNS, DHCP, ordinary IPv6, built-in-chain policy, Runner/FlowCache/hardware acceleration, or unrelated JFFS hooks. Failure of Router VPN or the AI Board withdraws only Router VPN exposure and remains fail-open for ordinary household Internet. Foreign same-port DNAT wins. Private/admin ports remain private.


---

<a id="section-requirements-reconciliation"></a>

# Router VPN Requirements Reconciliation

This document records the current requirement precedence used by the source and release gates.

1. Later explicit user corrections refine the original requirements; shorter assistant handoffs cannot remove uncancelled scope.
2. Verified current source and exact-SHA evidence determine what is implemented, tested, built and published. They do not redefine what the user requested.
3. Requirements remain binding when they were never explicitly cancelled or replaced.
4. The final repository workflow is direct commits to `main`; old branch/PR instructions are cancelled.
5. The native Router VPN app is the map-first daily product. Setup Center remains private deployment, administration, download, recovery, and update infrastructure.
6. Source presence, shipping composition, native compilation, packaged artifacts, physical runtime, selected-path proof, and production deployment are separate evidence gates.

The reconciled scope includes the original 356 requirements, corrections C1–C7, later product/breakage additions, the unified map-first UI request, external node/hop/exit support where real, session and durable-state transaction corrections, exact-SHA release/update/recovery requirements, and ASUS fail-open household-network safety.

Setup Center package delivery is exact-SHA GitHub Release first, same-SHA Actions artifact second, then only a bounded local desktop/Portable fallback that the server can genuinely build. Android and iOS remain exact-SHA artifact-only. A generated package and its owned temporary build workspace are retained for retry for exactly 30 minutes from READY, without extending the deadline after download, then deleted. Explicit cancel/delete and shutdown clean them immediately.

Unsupported platform capabilities are disabled with a truthful reason; no UI may fake a working dataplane, route, DNS policy, exit proof, forwarding operation, multihop graph, or encryption layer.
Those capabilities remain unfinished requirements. A passing source audit,
successful build or published release does not establish all-device or private
deployment acceptance.

## November 15 continuation evidence

[The November 15 ledger](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-15) records recovery
of the complete historical 1–311 index, original August 11/13/14 user
passages, published repairs and feature units through `dd9a608b`, current native
failure evidence, Linux/Windows Off source, Android runtime/profile verification
and macOS public prefix-candidate preparation and controls. The bounded
Linux/Windows Local ordinary OpenVPN-entry to independent SS2022-final addition
and its published macOS adoption address the original August 13/14
custom-node request while preserving the
separate existing imported-OpenVPN to paired-Router-final path. Other positions,
finals, layers, remote inventories and execution/platform combinations remain
accountable. This continuation's macOS Off source retains the captured native
owner across ordinary ordered and typed SOCKS/CONNECT paths, including execution
preparation derived from the ordinary policy, without expanding their protocol
shapes. Published `00ba8a23` separately admits aggregate Off to idle saved-prefix
preparation on the three desktops while retaining full saved-graph protection,
closed application/DNS authority and original-owner retirement. This change
preserves the strongest actual entry/final protection across ordinary external
capture, public selection, restoration and temporary testing. Darwin verifies
the original individual members before applying an external or saved-prefix
aggregate; its legacy cleanup compatibility cannot authorize a new owner.
Supported ordinary external all-Off paths now enter the installed retained
native host, with exact original member/source capture, isolated engine ownership,
missing-controller refusal and required cleanup/traffic witnesses. Actual native
acceptance remains separate from that source integration. The ledger preserves
the original identifiers and separates source, native execution, publication
and live acceptance. macOS Off kernel/packaged acceptance, broader requested
graph integration, current release convergence and live acceptance remain
separately accountable.

## November 12 current evidence refresh

The current [November 12 ledger](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-12)
supersedes the earlier AES-256-only and missing-encrypted-middle status. All
three original single-PSK SS2022 methods now have published mobile/desktop
source adoption and a distinct nine-path encrypted native witness. Tight-MTU
codec/fragment evidence, retained-prefix candidate capture/bridge/encrypted
witness and the Android connected view/sort increment have separately bounded
receipts. Concurrent ordered Server discovery, leases, trial/restore runtime,
application/DNS ingress and mandatory encrypted architecture gates are
preserved; their publication is not itself passing hosted or remote acceptance.

The original #214–224, addendum #336 and August 19 custom-node/map wording still
require actual selected-prefix candidate latency, independently chosen hops,
per-hop/final information and the all-device product. The current candidate
slice means fifty TCP connections through an already-proved WG/AWG prefix to
literal Off SS2022 candidates. Android now validates and saves a named next-connection profile from the fresh
receipt; normal Load after disconnect applies its complete builder choices.
This does not close equivalent adoption on other hosts at their individual
source cutoffs, pre-connect measurement, every map/chooser surface,
broader protocols/layers/prefixes or physical/package acceptance. The original
Local/Server/Compare score remains `(last_node + same external endpoint) / 2`;
this TCP measurement does not replace either response-time term.

All remaining native/platform/protection, Setup Center, profile/default,
release, physical/private, signing/distribution and ASUS household-safety
requirements remain in the full ledger. Historical dated evidence below keeps
its own source cutoff. No completion percentage or reduced denominator follows
from the newer source or test counts.

## November 10 original-source recovery and current boundaries

The [November 10 evidence ledger](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-10)
rechecks `mm.md`, the audit/addendum, the full later 32-topic request, and the
August 13/14 external-node and August 19 map-first user passages. The 1–311
list is an organized audit index embedded in conversation; it is not relabeled
as 311 verbatim user statements. The 312–356/C1–C7 addendum and later direct
user wording remain separate, overlapping sources. This recovery preserves
the original identifiers and numerical/default contracts without inventing a
completion percentage.

At source cutoff `885fb23c935b4006d8766e9a0b184bd4184063c5`, the named checked DNS/RTT,
Compare and throughput changes and the bounded literal Naive H2 CONNECT/Home
UDP path are published. The ledger records their actual local/native component
checks without converting them into exact-head package or device acceptance.
Linux imported physical/child prerequisites are published; the parent/host
integration is unfinished, and the unavailable execution environment prevents
verification of its latest uncommitted state. Its admission remains closed.

Additional independently selected hops and broader protected Unix graphs remain
open. No numeric hop maximum was recovered from the original repeated-hop
wording. The earlier blanket assertion that an ordinary imported entry must
offer Server/Compare despite lacking remote execution authority was an
inference, not recovered exact wording. Preserve both that unresolved scope
question and the existing authenticated eligibility rules. Do not silently
remove a recovered requirement, invent remote credentials, or count a refused
combination as completed delivery.

The [recovery record](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-recovery-2026-11-10) names the published
baseline, inaccessible pending files and remaining validation. It cannot
substitute for a byte-exact patch or actual restored-workspace inspection.

## November 6 imported-layer increment through `a08d7d6f`

Published [`a08d7d6f`](https://github.com/Eabusham2/router-vpn/commit/a08d7d6f387c3b55b3139de54ef567bd67e841f9)
preserves all 215 previously published mobile imported-entry graph names and
adds twenty both-enabled SOCKS entry/final layer combinations. The 235-case
inventory now includes all 45 SOCKS combinations to paired SS/Hysteria2/WG/AWG
Fast/Strong finals in Local execution. All 354 prior core and 155 entry-only
native verdicts remain. Final evidence comprises 397 core and 651 native peer
verdicts, Android 17,565 checks/five causal controls/472 native parser verdicts,
and Apple 5,466 checks/236 native parser verdicts over its 235 actual exports.
The [product evidence ledger](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-06-product)
records exact source identities and execution boundaries.

This closes the identified independent SOCKS layer source gap, not the complete
external-node requirement. HTTP/HTTPS CONNECT imported entries, other paired
final families, and Server/Compare for this direction remain implementation
work, alongside separate native/device/release acceptance. Their exact current
admission and TCP/UDP/DNS constraints are recorded under
[open graph requirements](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/MOBILE-IMPORTED-ROUTER-PATH.md#open-graph-requirements).
The dated 190-case checkpoint below remains historical evidence.

## November 6 reconciliation through `7f801312`

Original user passages were recovered from `mm.md`, the audit/addendum, the later
32-item request, and the August 13/14 and August 19 external-node/map-first
messages. The historical 356-item audit is an organized index; it must not be
represented as 356 verbatim user sentences. Overlapping lists are not added into
a completion denominator. See the [source and evidence ledger](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-06).

| Required behavior | Current implementation and remaining evidence |
|---|---|
| External/custom nodes in both hop roles; native owned graphs | Android and Apple now retain 190 imported-entry/paired-final combinations, including 54 nested WG/AWG packet combinations. Shared, actual Java and actual Swift exports reach the pinned native parser; encrypted peers exercise positive and negative paths. Other protocol families, Server/Compare for this direction and physical-device acceptance remain open. |
| Original #229–240 MTU controls and later packet-envelope correction | Complete nested data/control/junk/Start Layer envelopes bound the configured final capacity. Auto derives a fitting cap and Fixed rejects conflicts. Requested and effective values remain distinct; neither compilation nor configured capacity is fresh physical PMTU evidence. |
| Original #200–224 and #337 protection, multihop and lifecycle | Windows Local SS2022 entry to SS/HTTP/HTTPS/Hysteria2 final now has independent sources, proofs, physical-entry ownership, exit DNS and complete restoration. Actual native WFP cases are mandatory on AMD64/ARM64; compilation and portable tests do not close native or physical acceptance. Broader graphs/layers/execution choices remain required. |
| Selected DNS and original connection ownership | Original-daemon local-only preflight, finite owned bootstrap grants, exact ports/TLS/link, longest-suffix selection and parallel equal-best scope caller are published. Original helper lifetime and joined exact-grant retirement preserve ownership through adoption. Active trust anchors and a pinned validator ABI are prerequisites; full DNSSEC is not shipping. Opportunistic transport and its installed startup adapter are published in `7f801312`, with original frame/deadline ownership preserved. Privileged installed/kernel acceptance remains open; public-resolver substitution and queries before policy proof remain forbidden. |
| macOS/Linux retained SS2022 entry to Hysteria2 final | Host admission is published in `a2e4f201` with independent original sources. Native PF/TUN, DNS, cancellation and restoration acceptance remain required; provider/source success does not close them. |
| Original operation cancellation and exact generated source | Latency/DNS cancellation now joins original mailbox retirement (`199e62e8`), with both old-code red cases reproduced and corrected focused race checks passing. Server native preparation includes the exact standardengine dependency (`58f6b0de`) and retains missing/foreign-source rejection. Fresh native execution remains required. |
| Original #335 | Favorites are optional; latency and last-used ordering remain required. This identifier is not an MTU or Speed Lab identifier. Earlier measurement rows' erroneous #335 citations are corrected without removing their measurement requirements. |
| Full original and later scope | Setup Center/native separation, map-first UI, complete profiles, 50-sample measurements, exact Compare scoring, Start Layers, retention, all requested platforms, Methods, signing, live/off-LAN/visual and private deployment remain binding. No safe refusal, source gate or historical release closes those obligations. |

The published-source cutoff is `7f80131297c2a350d9f297fc2388c6f99c7b2adf`.
At the single exact-`58f6b0de` Actions observation on November 6 at 02:57:56 UTC,
24 push workflows were returned, all attempt 1 and none complete; release
42153553151 was pending. Earlier projection failures are connected to their
published correction, not relabeled as passes. The evidence ledger preserves
source, local checks, native execution, packages and deployment as separate gates.

The older source limits below describe their dated cutoffs. In particular,
136-case mobile coverage and the missing nested-packet/Windows-entry statements
are superseded by the November 6 increment. Original acceptance requirements
are preserved.

## Historical November 5 mobile imported-entry source increment

The original August 19 Router/custom choice for each hop now has a mobile
reverse direction with Local execution. Imported SS2022 or Hysteria2 entries
can reach independently paired Router Shadowsocks, Hysteria2, WireGuard,
AmneziaWG Fast or AmneziaWG Strong finals. Imported WireGuard and AmneziaWG
entries currently support paired Shadowsocks or Hysteria2 finals. The source
preserves distinct public-entry/private-final proof, independent Start Layers,
complete captured policy, selected DNS, typed measurements/MTU, permission
ownership and exact restoration. See [MOBILE-IMPORTED-ROUTER-PATH.md](MULTIHOP-EXECUTION.md#section-mobile-imported-router-path)
for source paths, mandatory graph/peer gates and their acceptance boundaries.

The original 76 graphs remain, with sixty additional proxy-entry/packet-final
graphs. The Hysteria2 final retains its original TLS/password/trust parameters;
WG/AWG endpoints retain their exact credentials, packet MTU and obfuscation
parameters. Optional final AES wrapping uses that final's own raw SS assets.
Shared race tests pass 218 verdicts; actual encrypted peers pass 59, including
seventeen new packet-final verdicts. Negative controls reject wrong keys, PSK,
AWG parameters, certificate identity/trust, routing, selected DNS and private or
public identities. Native source/config equality, parsing and typed MTU plans
pass for both 136-case shared/Android matrices (274 exact native verdicts),
including the copied policy tests after full native preparation. Retuning the application TUN
must not rewrite a captured packet endpoint or claim fresh physical path evidence.

The packet-native test exposed a pre-existing stack delivery/teardown race;
`d7bff4ae` fixes and causally tests that separate runtime issue. Profile source
rollback (`799a6f30`) and forward apply (`5c06b361`) retain exact byte ownership
under the shared node lock. `39c8d7fa` extends ownership to the shared preference
and selected-node transaction, including automatic selection during refresh.
Its 57 focused checks/ten cases and seven causal controls pass; the strict audit
passes twelve tests with 45 source/order mutants. `3ef453c1` preserves the complete
MTU dependency closure when preparing native multihop/relay packages.

The remaining ledger includes ordinary packet-entry to paired packet-final
envelopes, other imported protocols/final families, Server/Compare, and complete
requested-platform coverage. Safe refusal leaves those requirements unfinished.
Local Android/helper and pinned native graph results do not close the original
full profile regression that hit its unchanged local watchdog, Apple native
execution, exact-SHA mobile packages, physical/off-LAN/visual acceptance, signing
or deployment. Those remain separate gates; this increment does not reduce the
original requirement set.

## Implementation reconciliation through 14dc92e3

The verified source cutoff is [14dc92e3](https://github.com/Eabusham2/router-vpn/commit/14dc92e32f788387b5f24b8c0ef505df9e50372a).
The [November 3 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-03) records fifty-three
published implementation/verification units without converting them into a
requirements completion percentage.

| Recovered scope | Current reconciliation |
|---|---|
| Original minimum of 50 node samples, robust middle statistics and later Fastest placement | Main Router Fastest and explicit all-Router comparison now require 50 complete owned samples and trimmed ranking. Background current-path liveness remains a distinct measurement. Legacy saved-statistics eligibility and explicit via-entry candidate Fastest require separate reconciliation; their scope is not waived by this milestone. |
| #112, #200–213, #337 and native external execution | Windows HY2 AES/AES+XOR now reaches the public retained host and actual encrypted reference tests. Native WFP acceptance remains pending. Linux lower policy and public retained HY2 layer host are now published; installed TUN layer acceptance remains separate work. Mac native sealed-bundle acceptance is now an explicit mandatory CI gate for four On-connect protocols, with actual execution pending. Broader graphs, layers, predecessors and Server/Compare remain required. |
| #141–148, #222–223 and measurements/restoration | Actual generated Linux TUN execution passes both architectures at b4f59bf4. Linux Compare preserves the captured graph startup budget and original generic timeout boundary. Complete GTK interaction/cancellation passes; physical device and off-LAN behavior are separate. |
| Native lifecycle, protection and delivery | APFS owned-directory growth preserves strict file/credential pins. Native ARM reaches a distinct final-frame fixture mismatch now corrected in abbda3e2; the Tor final-response/drain race is repaired in 59831c67 with deterministic and repeated race evidence. Current native workflows and full exact-SHA publication have not converged. |
| Original 356, C1–C7 and later full scope | No uncancelled requirement/default is removed. The release remains 745b3e41; complete original all-device graphs, Methods/recovery, signing, physical/visual/accessibility, providers and authorized ASUS/Portainer acceptance remain accountable. |

## Earlier implementation reconciliation through 9f779cf0

The verified source cutoff is [9f779cf0](https://github.com/Eabusham2/router-vpn/commit/9f779cf05766bf232d7ff13ee4697cd073b41671).
[The November 3 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-03) records thirty-eight
published implementation/verification units. The full original requirements
and their distinct source/native/device/deployment acceptance remain binding.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and native external execution | The retained macOS direct Local SS/HTTP/HTTPS/Hysteria2 host is published for Start Layer Off and On-connect/Always. Actual inherited-child and sealed-bundle PF/utun acceptance remain open. Windows Hysteria2 AES/AES+XOR sealed policy is published; its host/runtime integration remains source work. Broader families, layers, predecessors and Server/Compare remain required. |
| Selected DNS, Home LAN and captured ownership | Linux retained SOCKS inventory is implemented. Both newer Windows WFP architectures pass the positive SOCKS cases including Home LAN Off. The separate refusal and cached-DNS retirement fixtures now preserve independent terminal/grant evidence and require the next new authenticated association; their latest native rerun is still required. Production DNS retry behavior is unchanged. |
| #141–148, #222–223 and measurements/restoration | Actual generated Linux TUN acceptance passes both architectures again at 66c53d3a after the automatic IPv6 LOCAL repair. Windows packet/OpenVPN WFP acceptance is not inferred from preceding SOCKS successes. Exact fifty-sample measurement, MTU rollback, original Compare formula and captured winner restoration remain unchanged. |
| Native lifecycle, protection and delivery | The macOS child ownership failure remains diagnosed only to a generic pin; precise diagnostics are published. PF/account readback now shares its original deadline. Windows test partitions preserve full inventories and individual bounds. Their native outcomes, current release publication, signing and device/private-target acceptance remain separate obligations. |
| Original 356, C1–C7 and later full scope | No uncancelled scope or default is removed. The latest release remains 745b3e41. Original map-first product, all-device graphs, Methods/recovery, physical/off-LAN/visual/accessibility, provider and authorized ASUS/Portainer requirements are not closed by these milestones. |

## Earlier implementation reconciliation through 32b36a63

The verified source cutoff is [32b36a63](https://github.com/Eabusham2/router-vpn/commit/32b36a63952d92b70b10fb69f701aa8757ae6493).
[The November 3 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-03) now records
twenty-nine published implementation/verification units. These rows supersede
the earlier pending statements for the same changes; they do not close broader
platform, graph or physical-device requirements.

| Recovered scope | Current reconciliation |
|---|---|
| Selected DNS, Home LAN policy and captured session ownership | The DNS fixture explicitly retires its original retained SOCKS association. Linux's complete retained running-inventory integration is published and passes actual namespace tests; every negotiated relay must join its selected TCP control, expiry and exact native policy. A distinct Windows refusal-observation failure remains under investigation. |
| #141–148, #222–223 and MTU/restoration | The automatic IPv6 LOCAL route race is repaired in `ce53fca5`; actual generated-command/TUN acceptance passed on both Linux architectures. Windows OpenVPN WFP tests now require real selected DNS, fifty samples, Wintun MTU replacement/rollback and original restoration; their native execution remains pending. The original Compare formula and captured winner are unchanged. |
| Native installation and lifecycle | The inherited macOS GUI socket uses XNU readiness semantics while filesystem pins retain their exact permission/owner checks. Race tests and both application/generated package builds pass; the actual failed controller-child case requires rerun. Full retained Darwin host/PF integration remains source work. |
| #112, #200–213, #337 and native external execution | Published Windows OpenVPN acceptance covers all three ordered transport forms and both target architectures at compilation level. Darwin Hysteria2 now has a sealed lower policy with complete graph preservation; public retained host admission remains dependent on unfinished lifecycle integration. Broader retained Start Layers, predecessors and Server/Compare remain required. |
| Original 356, C1–C7 and later full scope | No scope or numerical/default contract is removed. The latest release remains `745b3e41`; current complete publication, original all-device acceptance, Methods/recovery, signing, private providers and authorized ASUS/Portainer deployment are not established by these source and native milestones. |

## Earlier implementation reconciliation through cea693a0

The source cutoff is [cea693a0](https://github.com/Eabusham2/router-vpn/commit/cea693a04faa9915430c3babffd6ebda8cd25199).
[The November 3 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-03) preserves the
original recovered scope and records twenty-three implementation/verification
units. Later drafts are not included in this cutoff.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and native external execution | Retained Windows direct Local, Start Layer Off and On-connect/Always now includes bounded OpenVPN as well as WG/AWG, SOCKS, SS, HTTP/HTTPS and HY2. Application, exact captured policy and native startup are wired. New Windows WFP protocol fixtures and complete retained Darwin PF-host integration remain separate unfinished work. |
| Selected DNS, LAN policy and owned connection state | The Windows selected-private SOCKS relay exception preserves Home LAN Off without widening shared policy. All authenticated numeric relays retain the original TCP lifetime. Linux now independently proves original TCP state/descriptor, native nft expiry and joined UDP retirement; its complete retained running-inventory path is still being integrated. The Windows DNS fixture must explicitly retire its valid cached association before requiring zero grants. |
| #141–148, #222–223 and measurements/restoration | Actual OpenVPN, WG/AWG and SOCKS encrypted/proof/MTU/fifty-sample cases preserve original profile, selected DNS, ordered remotes and restoration. Native build evidence is not physical-device acceptance. The original Local/Server/Compare formula, same endpoint, invalid-candidate exclusion and captured winner remain unchanged. Linux's newest MTU failure is narrowed to the captured automatic IPv6 LOCAL route; its source correction is not yet published. |
| Native installation and lifecycle | macOS first/legacy capture, same-PID bootstrap, retained application session and authenticated runtime-child foundations are implemented. Intel full-host installer acceptance passed. ARM exposed an invalid re-signed arm64e fixture, now corrected with ordinary architecture compilation. Windows actual child lifecycles and ordinary controls passed at 0cc0f8d9; the later aggregate CI timeout is addressed with four complete mandatory suites, pending native rerun. |
| Real route/protection and native evidence | Both full Darwin PF/socket/utun architectures passed at 99a87e31. Exact-run Windows bootstrap/controller/installed/Portable and Linux generated-TUN successes remain bounded to their source and cases. Source, native compilation, publication, deployment and physical acceptance are never interchangeable. |
| Original 356, C1–C7 and later full scope | All uncancelled platforms/architectures, map-first UI, full modes/graphs, generic installation/private linking, setup/admin/Methods/recovery, DNS/protection, signing and physical/off-LAN/visual/accessibility/private-target requirements remain binding. Current release has not converged; latest verified published prerelease remains 745b3e41. No safe refusal or smaller closure gate closes the full scope. |

## Earlier implementation reconciliation through ec25dc63

The source cutoff is [ec25dc63](https://github.com/Eabusham2/router-vpn/commit/ec25dc63ac517c8edae228ed6b72e61a3cebc40e).
[The November 3 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-03) distinguishes
published implementation, actual local execution, foreign-target compilation,
native CI and release/device evidence. The original sources were recovered
again for this continuation without replacing their scope or adding overlapping
lists into a completion denominator.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and native external execution | Retained Windows direct Local SOCKS5, WireGuard and AWG fast/strong join SS/HTTP/HTTPS/Hysteria2 for Start Layer Off and On-connect/Always. Public application, eager endpoint, protection and restoration paths are wired. Linux encrypted execution and Windows builds passed; actual new SOCKS/WG/AWG WFP evidence remains required. Home LAN Off still needs the narrow selected-private-SOCKS-relay exception. Broader graphs and complete Darwin captured child/PF transition remain code work; existing generic Darwin execution is not erased. |
| Complete profiles, selected DNS, #141–148, #222–223 | Actual generated SOCKS/WG/AWG traffic, selected DNS/TLS/exit proof, MTU rollback, exact fifty-sample measurements and stale/cancel/replacement negatives pass on Linux. Public packet-path application race tests reject changed keys, peer, PSK, DNS and AWG parameters while retaining original protection/restoration. Windows compilation is separate from native traffic acceptance. The original Compare formula, same endpoint, invalid-candidate exclusion and captured winner restoration remain unchanged. |
| Native installation and lifecycle | macOS current/incoming image captures, legacy revalidation and same-PID trusted Python bootstrap are implemented. The original native application parent/session now joins dependents before releasing borrowed locks; isolated race tests and both complete target builds pass. Full-host native installation/session acceptance is pending. Windows real child launch still has an unresolved native deadline failure; later pending cancellation is not acceptance. |
| Real route/protection and native evidence | Darwin LOCAL routes remain observed; PF parallel readback keeps the original four-command cap/deadline, and first-loss diagnostics retain the failed phase without changing authority. ARM64 full PF/socket/utun passed at `99a87e31`, with full Intel pending. Both Linux generated-TUN targets passed at `bba34c46`; all six Windows bootstrap/encrypted-Node/startup jobs passed at `67028f29`, and the controller including actual PowerShell 5.1/7 passed at `bba34c46`. These exact-run results do not establish unrelated graphs or physical devices. |
| Setup teaching and defaults | Actual generated Apple guidance and known legacy page repairs now agree with current supported native paths. First connection recommends SMART AUTO. Unsupported combinations remain visible unfinished work; corrected guidance is not runtime acceptance. |
| Original 356, C1–C7 and later full scope | All uncancelled native platforms/architectures, map-first UI, full modes/graphs, generic installation/private linking, setup/admin/Methods/recovery, DNS/protection, signing and physical/off-LAN/visual/accessibility/private-target requirements remain binding. Current release publication has not converged; latest verified published prerelease remains 745b3e41. No percentage or smaller closure gate substitutes for full delivery. |

## Earlier implementation reconciliation through 60d91297

The verified source cutoff is [60d91297](https://github.com/Eabusham2/router-vpn/commit/60d9129777d453bfe8e98238c8b49316090d0c8c).
[The current evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02) preserves source,
actual local execution, compilation, native CI and publication separately.
Original requirements are already recovered for the recorded collection.
These rows refine their evidence without shrinking scope or inventing a
completion denominator.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and retained native external execution | Windows direct Local Hysteria2 now joins retained SS/HTTP/HTTPS with Start Layer Off and On-connect/Always. Its lazy UDP socket uses the existing captured process/Job/journal and native protection owner. Linux OpenVPN/SOCKS and older families retain their existing evidence. Broader Windows protocols, Start Layers, predecessors, multihop and Server/Compare remain required. |
| Complete profiles, selected DNS and measurements/restoration | Actual local HY2 encrypted DNS/HTTPS, fifty response-time samples, MTU rollback, wrong credential/trust/DNS/exit and cancellation controls pass. The already-proved Local selection and original profile/controller are retained during restoration. All eight final Windows app/component images cross-compile; the real scoped WFP fixture compiles separately. None is relabeled as Windows installed/off-LAN/device networking. |
| Native route and lifecycle integrity | Darwin DUMP2 admits only an original private idle-cache proof bound to all public fields and an exact unique parent. Notifications and JSON cannot borrow it. New Linux TUN CI passed ARM64 but again rejected AMD64 MTU rollback at 37ddfe02; 60d91297 records missing owner/route fields and preserves the refusal. Prior exact-run Linux successes are not erased or generalized. |
| Native installation and delivery | The macOS bootstrap five-module layout and retained directory capture are fixed with actual import/help/negative execution and both target compiles; first/legacy activation remains open. Windows d4096487 Tor WPF passed both PowerShell versions, and 2471342e installed/Portable Session passed on the elevated fixture desktop. Its separate initial PowerShell pipe connection failed and remains under investigation. Current release publication has not converged. |
| Original 356, C1–C7 and all later product requirements | Preserve every uncancelled request, including all devices/architectures, map-first UI, full mode/graph execution, generic installation/private linking, setup/admin/Methods, recovery, selected DNS/protection, signing and real physical/off-LAN/visual/accessibility/private-target acceptance. Latest published release remains 745b3e41. No safe refusal, test count or prior release establishes full completion. |

## Earlier implementation reconciliation through d4096487

The current published evidence cutoff is [d4096487](https://github.com/Eabusham2/router-vpn/commit/d40964870c1277c5b420cfdac70c03bbbc0a47f1).
[The November 2 evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02) records the
retained Linux OpenVPN/SOCKS units, Windows SS/HTTP/HTTPS integration, native
route and lifecycle repairs, and exact delivery limits. Original-source
recovery is complete for the recorded collection; these rows update evidence,
not the full requirement denominator or acceptance criteria.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and native external execution | Linux retained direct Local execution now includes the recorded OpenVPN and SOCKS additions. Windows SS/HTTP/HTTPS direct Local, Start Layer Off and On-connect/Always now have a coherent retained application/native journal path. Windows preserves the existing generic Off route with independently compiled policy checks. Other protocols, predecessors, multihop, Server/Compare, Start Layers and platforms remain required; older protected generic paths are not erased from history. |
| Complete connection profiles, selected DNS and asynchronous ownership | Windows stages before stopping the old path, authenticates its actual inherited parent/journal before private input, preserves distinct original/physical identities, joins child/Job before BFE settlement and restores the captured host with the proved Local choice. Earlier 403 app-model verdicts remain bounded prior evidence; the added Off cases, current 146 command and 157 physical verdicts, guard mutants and eight cross-builds supply separate current evidence. They do not establish native Windows networking. |
| #141–148, #222–223 and measurements/restoration | The original exact-50 measurements, two-probe average, same external endpoint, failed-candidate exclusion and exact original/winner restoration rules remain unchanged. Linux SOCKS has 400 real routed HTTPS samples across its complete bounded Box gate. Windows source integrates its captured DNS and restoration owner; actual corresponding Windows measurement/traffic acceptance remains required. |
| MTU, protection and lifecycle | The f34 generated-TUN workflow passed six cases on both Linux architectures. A separate earlier cancellation race was reproduced and repaired without an EOF or ownership waiver; all ten actual generated no-TUN control cases then passed. Darwin scope derivation accepts only justified exact-parent flags and still requires native acceptance. Windows parser uniqueness, build-handle retention and strict missing-member rejection remain enforced. |
| Native installer, build and delivery | Windows source validation has its full 1,800-second aggregate while retaining all inner bounds and controls. macOS first/legacy ownership and PF acceptance, new Windows native completion and the original Tor editor deadline remain open. The diagnostic counter regression is fixed with actual PowerShell/Go execution on Linux, separately bounded from native WPF. Exact current packages, server images, compose, checksums and publication have not converged; the latest published application prerelease remains 745b3e41. |
| Original 356, C1–C7 and later full product scope | Every uncancelled requirement retains its original authority and evidence gate, including all requested devices/architectures, map-first UI, full modes/graphs, private generic linking, DNS, setup/admin/Methods, recovery, signing, physical/off-LAN/visual/accessibility checks, live providers, ASUS forwarding/JFFS and deliberate exact-SHA image-only deployment. Disabled capability, compilation and a prior release are not all-product completion. |

## Earlier implementation reconciliation through f2e750aa

The current published implementation cutoff is
[f2e750aa](https://github.com/Eabusham2/router-vpn/commit/f2e750aa458050106a9b7f509e2f08bba5580c8e).
[The evidence record](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02) preserves the new
WireGuard unit `a276af2c` and source units `6cff6226`, `ed8640dd`,
`ae43c489`, `bd3df93c`, `8e5a8b57`, `09f4dce1` and `f2e750aa`.
These units extend evidence and runtime coverage;
the original 356 requirements, C1–C7, later product/breakage, map-first,
external-node and lifecycle corrections retain their full authority.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and retained Linux ordinary external transitions | Direct Local WireGuard joins SS/HTTP/HTTPS/Hysteria2 for Start Layer Off and On-connect/Always protection. Public Connect/Speed Lab use the same retained host, session, journal, sole process waiter and complete original Router restoration. Captured private/public keys, PSK, AllowedIPs, MTU and keepalive remain exact; selected UDP DNS and HTTPS exit proof traverse one physical UDP peer. Further retained host coverage for other families, predecessors, Server/Compare, external Start Layers, unprotected admission and other platforms remains separately accountable. |
| Native policy ownership, selected DNS and asynchronous lifecycle | The actual WG handshake exposed pre-activation startup ordering. Only the sealed Linux WG lower tuple becomes eligible after the authenticated factory and deny baseline; ordered stages and full activation remain required for proof/TUN/measurement readiness. No keepalive, proof timeout or validation was relaxed. The actual five-family encrypted Box suite passes 76 subtest verdicts, including wrong peer/PSK, DNS/TLS/IP/truncated-response and cancellation/MTU-restoration cases. Its OS/TUN fixtures remain distinct from kernel and installed acceptance. |
| Complete profiles, public Connect persistence and temporary restoration | The installed inventory preserves all 317 earlier cases and adds eight WG cases, for 325. The exact peer compiles; 19 runner checks and the full readiness classification pass, preserving 87 original rejection cases. Public Connect persistence, source observation, On-connect/Always journal ownership, cancellation/replacement and exact original Router restoration remain actual installed assertions. Missing local TUN leaves those new scenarios unexecuted. |
| #141–148, #222–223 and real measurements | All five admitted Box families now complete the actual exact-50 routed HTTPS benchmark against owned local responders, with selected DNS and source/session negatives. `ae43c489` retains safe fixed failure stages without raw private errors and does not change the scoring formula, sample count, metric label or no-score behavior. The latest Windows native50 logs report a combined duration/owner failure from after response validation; their older traffic counters describe the initial path proof, not individual benchmark samples. `8e5a8b57` supplies a genuine Windows QPC clock with exact integer deltas and separate duration/owner failure reasons; full shared race tests and both Windows checkptr compilations pass. A zero elapsed interval was not directly logged, and successful native Windows execution remains unproved. |
| Native MTU and delivery evidence | `bd3df93c` repairs deterministic exact-owner shutdown during heartbeat receipt readback; wrong Stop/source and malformed active evidence remain rejected. The latest exact bd3df93c generated-TUN CI passes six cases on both architectures, while the earlier intermittent active-receipt cause remains undetermined. `ed8640dd` adds diagnostics without replacing a failed verdict. The 74bd942a Linux native aggregate timed out at 900 seconds after baseline suites and before any compiled control verdict; that is distinct from failed native assertions or a green release. Published `09f4dce1` gives the complete Linux source gate 1,800 seconds, preserving serial execution, all 19 baseline suites and 48 compiled controls, every individual deadline and every required verdict. Windows keeps its 1,200-second source-gate bound. The two-test regression passes in 86.182 seconds across six targets and injected failure/timeout propagation; a new complete native gate result remains required. `f2e750aa` similarly raises only the two Windows diagnostic job aggregates to 30 minutes; all inner limits and required cases remain. Thirteen workflow contract checks pass, while actual completed jobs remain required. |
| All original and later requirements | Full installed acceptance, broader graphs/platforms/recovery, macOS image ownership, exact-SHA packages/images/compose/publication, signing, real upgrades, private targets, ASUS forwarding/JFFS, deliberate deployment and physical/off-LAN/visual/accessibility checks retain their own gates. Source, actual local traffic, kernel tests, compilation, runtime bundles, publication and live deployment are separate states. No percentage, reduced denominator or full-product completion is claimed. |


## Earlier implementation reconciliation through 55d9f285

The current published implementation cutoff is
[55d9f285](https://github.com/Eabusham2/router-vpn/commit/55d9f285ff6bae4c9f2d50ba4960ecd7c35020d4).
[The evidence record](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02) records this unit, Hysteria2 in `74bd942a`, and
`1720180d`, `90ffcbd2`, `296461bd` and `c7b03676`. These changes extend the existing
reconciled scope; they do not replace original sources, change defaults or
create a smaller completion denominator.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and retained Linux ordinary external transitions | Direct Local Hysteria2 now joins the published SS/HTTP/HTTPS retained app/session/journal path for Start Layer Off and On-connect/Always protection. Password/TLS identity, the sole physical UDP destination, selected UDP DNS, HTTPS exit proof, captured MTU and original Router restoration remain bound to the same owner. Other external families, predecessors, multihop/Server/Compare, ordinary external Start Layers, unprotected admission and other platform integrations keep their own unfinished requirements. |
| Complete connection state, selected policy and asynchronous ownership | Public Connect persistence and temporary Speed Lab restoration share the captured external owner. The installed inventory preserves all previous 310 cases and adds seven Hysteria2 cases, for 317. Wrong key/trust, DNS failure and cancellation must never report Connected or overwrite the original/replacement owner. The local absence of a genuine TUN leaves the new installed cases unexecuted. |
| Real graph execution and proof integrity | Actual encrypted peers exposed two pinned Hysteria2 EOF/close-contract defects. The repaired transport preserves literal EOF and only the same stream's typed remote code-zero close; all other reset/authentication/cancellation failures stay errors. Normal public-proof validation, truncated-body rejection and joined cleanup remain intact. Final Box and normal/low-memory transport race tests pass; the six-case real kernel lifecycle evidence uses unchanged lifecycle source from before these transport repairs. |
| Native build and fixture integrity | Shared launch-guard checks, Tor IPC observation time, exact routing-image staging and IPv6 veth readiness are repaired without changing production proof/routing acceptance. Five non-host transport targets compile; the local production-tag Linux AMD64 runtime bundle verifies against the 74bd942a feature source. The 55d9f285 network-cohort fixture additionally preserves exact-image/private-directory/namespace/deadline ownership and passes all eight actual network-event cases plus ten runner checks. The latest generated TUN CI alternates the MTU-rollback receipt failure between architectures at 296461bd and c7b03676; its cause remains under investigation. Compilation, runtime bundle verification, installed execution and application release publication stay separate. |
| All original and later requirements | Original 356-item scope, C1–C7, later product/breakage, map-first, external-node and lifecycle corrections remain binding. Broader graph/platform/recovery gaps, full 317-case installed acceptance, macOS ownership, current exact-SHA packages/images/compose/publication, signing, deployment and physical/off-LAN checks remain separately accountable. No complete current release or all-device acceptance is claimed. |

## Earlier implementation reconciliation through 34f65cb8

Original user passages, the complete addendum and later corrections were
recovered again from the available private source documents. Personal-context
retrieval was unavailable during this attempt; that does not remove an older
requirement or establish complete conversation access. The current source
cutoff is [34f65cb8](https://github.com/Eabusham2/router-vpn/commit/34f65cb827bd20e8681bfc2e003d77d883a5848e);
[the evidence record](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02) identifies all eleven
published units and their exact tests.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and retained Linux external transitions | Direct Local SS/HTTP/HTTPS now use the public app/session/journal bridge, preserving separate external and Router proof authorities, selected policy, original process ownership and captured restoration. The installed inventory contains 310 cases, preserving 299 originals and adding eleven. Local controller/native-command checks and a complete bundle pass; missing local TUN prevented all eleven new installed cases from running. Other families, multihop/Server/Compare, Always/torn/legacy recovery and physical acceptance remain open. |
| Selected DNS, complete connection state and asynchronous ownership | The new external DNS observer validates captured credentials/options and final application state. Stop/measurement/restore retain the same native session. Android fixture repairs exercise the actual production capture and statistics types; the public-SDK snapshot rejects incomplete copies. Existing benchmark sample counts, score formula, resolver defaults and winner-restoration rules are unchanged. |
| Native build and test integrity | Windows exact source closure and UTF-8 output, Linux namespace launch, Darwin watcher admission and complete bounded PF readback are repaired with executable negative controls. The Linux verdict runner now fits its original budget without deleting any of 1,482 missing-line checks. Local fixes are not blanket native package acceptance. |
| All remaining original and later requirements | The six existing generated Linux TUN cases passed both architectures at 11d4c86c, before the new public external bridge. Current exact-SHA release publication, macOS installer inventory, broader retained graphs, signing, deployment and physical/off-LAN acceptance retain their distinct unfinished status. No percentage or reduced requirement denominator is introduced. |

## Earlier implementation reconciliation through bbd684f8

Original requirement recovery remains complete for the recorded source
collection. The latest published source cutoff is
[`bbd684f8`](https://github.com/Eabusham2/router-vpn/commit/bbd684f860a4956e9f9d27d5c7c5d2faeeefb4c6);
[the continuation evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02)
records the exact changes, tests and native CI. These updates refine evidence,
not the original requirement denominator or acceptance criteria.

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and retained Linux transitions | The generated protected-TUN gate now passes all six cases on both architectures at `9b53dbcf`; the earlier MTU routing-receipt failure is closed. `c318a79d` adds the distinct typed external native lifecycle, with real SS/HTTP/HTTPS namespace succession and retained-protection checks. The public app/session/journal transition remains unfinished. All 299 installed scenarios, broader graphs, Always/torn/legacy recovery and physical acceptance still need their own evidence. |
| #141–148, #222–223, measurements and durable state | Existing captured fifty-sample external comparisons remain published. `cc72da36` repairs cancellation during the durable Router benchmark's save lock; `7b2eabab` preserves a private target replaced during final save admission. Exact original/winner restoration and successful rename semantics remain intact. `0248dfb0` handles validated atomic status replacement within the original owner/deadline; `00063c98` repairs only canonical fixture roots. Quick Router samples, durable TCP metrics, routed HTTPS metrics and the two-probe score remain separate. |
| Native observer and Windows launch evidence | Linux read-only observation and both generated TUN architectures pass at `9b53dbcf`. `bbd684f8` repairs the later namespace fixture launch without changing host policy or weakening native assertions. Actual Windows `49df6051` passes mandatory protected-global creation/cancellation and genuine Limited/normal runas Full lifetime checks. The exploratory GLOBALROOT no-child observation gives no launch authority. Full MAX, package composition, interactive/cross-account use and physical devices remain separate. |
| All original and later requirements | Preserve every uncancelled requirement and its existing source/native/live evidence. Current release publication, signing, private deployment and full physical acceptance are not established. Native prerequisites, truthful refusal and green individual jobs are not universal product completion. Stopped unpublished PQ work remains preserved and excluded. |

The actual `49df6051` installed/Portable Session gate additionally passes on
the elevated fixture desktop; normal Medium-user and interactive/cross-account
product acceptance remain distinct. The `bbd684f8` durable-state gate has a new
Darwin watcher retirement/startup errno-11 failure. Its cause is not yet proved,
and the gate remains required.

## Earlier implementation reconciliation through f103637f

The following table preserves its historical checkpoint. Current conclusions
above supersede the old unresolved-failure wording without erasing its evidence.

The original sources below have already been recovered. Continue their actual
implementation and acceptance work without replacing their scope or repeating
recovery. Published source through
[`f103637f`](https://github.com/Eabusham2/router-vpn/commit/f103637f63235872ba2c144dd87135d6a1832615)
and exact local/native boundaries are recorded in
[the current continuation evidence](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-02).

| Recovered scope | Current reconciliation |
|---|---|
| #112, #200–213, #337 and later Start Layers | Retained Linux SS, Hysteria2, WG, AWG2 Fast/Strong and SS-V2Ray support Off/AES/AES+XOR. Preserve eleven AWG parameters, separate original/relay/outer sources, final-protocol DNS/proof and concrete composite cover ownership. Actual encrypted peer and rejection controls pass. Saved Off, settled-empty and complete same-boot On-connect release-intent recovery remain published. The installed gate now requires 299 scenarios; invalid older fixture MTU inputs were repaired without changing validators. The newer generated six-case gate fails MTU rollback's current receipt on both architectures at ce557096. Broader graphs, retained Node → external succession, Always/torn/legacy recovery and physical acceptance remain open. |
| #141–148, #222–223 and August 10/19 node requests | Mobile and all three desktop apps now expose captured external comparison with fifty routed HTTPS measurements, metric-specific history, exact original restoration and fresh proof of the already-measured execution winner. Desktop native network observers and owned route/TUN receipts are published; focused race/action/namespace tests pass, with real MTU rollback failure retained separately. Quick live Router Fastest is distinct from the required durable 50–200 TCP benchmark and never writes its fields; the earlier blanket sample-count gap conflated the two. Quick samples do not satisfy durable benchmarking. Exact native packages, physical paths and unsupported retained transitions remain separate requirements. |
| #19–21, #26–30, #33–35, #265–269, selected DNS and Methods | Complete Hysteria CA/profile delivery now joins unchanged-client Shadowsocks, OverTLS TCP, SSR/Mihomo and manual SOCKS evidence. Preserve exact trust/auth/policy and real download bytes. Stock OverTLS UDP, finalized ARM64, C1 simple AWG and original off-LAN/device requirements remain. |
| Tor native composition and fixture integrity | 60de6b39 fixes test receipt timestamp ordering without changing production validation. Actual mobile Server Tor 28 subcases and desktop eight groups/21 subcases pass under race. Desktop Tor selected-path fifty-sample measurement and joined cancellation are now published. The updated ownership audit passes 42 regressions and the full local orchestration gate. Exact-SHA packaged, public-network and device acceptance remain separate. |
| Mobile UI and restoration gates | The comparison actions, terminal Apple native capture and moved Android dialogs retain their published source/compiled negative controls. b38a53be repairs the actual Swift 6.1.2 Sendable error; the old failure is reproduced and the repaired 433-check composition passes. Newer Swift passes 353 comparison checks and six compiled controls. Xcode/IPA and APK results remain separate. |
| Native macOS and Windows | Windows bootstrap's earlier two-architecture evidence remains historical. New real-account CI starts the genuine Limited primary and normal runas Full workers, then exposes a fixture's incorrect primary requirement for a linked identity observation. f103637f uses the retained authenticated parent's actual primary token, exact object/incarnation and private lifetime for the access test; all original cases remain and real retained-parent lifecycle is mandatory. Six policy groups/88 subcases, seven compiled defects and both pointer-check builds pass. The actual f103637f job then passed the genuine Limited/Full lifecycle and all original native cases, preserving the real denied elevated-thread access result. It later failed the separate GLOBALROOT file-not-found/zero-callback probe. Full MAX/Portable/5.1, interactive consent, cross-account product use and current release acceptance remain unproved. macOS first/legacy inventory and Intel managed CodeDirectory still fail; ARM64 managed inventory passed its bounded negatives. Signing and actual devices remain open. |
| All other original and later requirements | Retain their existing source/native/live evidence. No percentage, reduced denominator, full-release claim or physical deployment follows from these units. The stopped unpublished PQ fixture work remains preserved and excluded. |

## Original-source recovery refreshed November 1, 2026

The continuation recovered all 356 unique historical audit identifiers and
read the complete addendum containing 312–356 and C1–C7. These are an
assistant's historical organization of requirements, not 356 verbatim user
messages, and their old Done/Partial/Missing labels are not current verdicts.
Original user passages were also retrieved; the shorter handoffs were not used
as their replacement. The source dates below are those recorded in the copied
documents, without inventing a missing message date or timezone.

| Source | Original material recovered |
|---|---|
| `mm.md` | Audit identifiers 1–311 and the August 11 native application/product request. |
| `router_vpn_chat_audit_addendum_v2` (retrieved duplicate filename) | Complete August 11 addendum, identifiers 312–356 and C1–C7, including multiline platform details. |
| `Continue Storage Diagnostics.md` | August 10 original onboarding, Setup Center controls, multiple nodes, DNS and at-least-50-sample measurement request. |
| `Router VPN Handoff Audit.md` | August 12 original native/all-device, breakage, methods and separate generic installation/node-linking request. The distinct shorter `(1)` document was not assumed newer because of its suffix. |
| `Router VPN Progress Update.md` | August 19 original map-first layout, settings, measured paths, complete Add/Load/Update/Delete profiles and external-node request. |
| `Pasted text(20261019-065229)` | Original Local/Server/Compare request and surrounding same-endpoint/reproof rules. The copied passage does not retain an original message date beside it. |

Project/personal context was actively queried as a continuity index and the
original files were retrieved separately. This does not claim access to every
historical conversation. Current source and exact-SHA native/release evidence
are recorded separately in [the November 1 continuation](https://github.com/Eabusham2/router-vpn/blob/13b7624cda832920ce0b4f647d7552e07f0bf083/docs/AI-DEVELOPMENT-HISTORY.md#note-continuation-evidence-2026-11-01).
Private transcripts and account/file identifiers are not reproduced here.

### Corrections retained during implementation

| Reference | Surviving contract |
|---|---|
| C1 / #17 | The simple AWG method still needs real off-LAN third-party interoperability evidence. |
| C2 / #91 | Onboarding continues until completion, stores progress/completion and offers a permanent rerun. Setup Center and the native app teach their own tasks. |
| C3 / #63 | Multiple administrator accounts are optional; authentication and authorization for sensitive changes remain required. |
| C4 / #169 | A blank AdGuard Allowed Clients list is unrestricted. Never create a restrictive list just to add VPN subnets; an existing restrictive list must be read before changing it. |
| C5 / #101; C7 | Generic installed/Portable applications remain separate from private node bundles/pairing and support multiple nodes without reinstalling. |
| C6 | Production is exact-SHA, image-only deployment without the Docker socket. A bounded desktop-package fallback does not authorize building the production stack on the AI Board. |
| #324–325 | Portable relocation and clean exit must join owned processes and release their files. |
| #337 | Manual Disconnect and failure/reconnect protection have distinct ownership and release semantics. |
| #340–342 | MAX may not downgrade silently; ALL uses validated candidates; cover/padding remains bounded, private and non-amplifying. |
| Later comparison correction | Compare uses `(last_node_response_time + external_server_response_time) / 2`, one shared randomly selected external endpoint, each candidate's actual route and repeat proof. Invalid or stale candidates receive no score. |
| Later Start Layer correction | Off / AES-256-GCM / AES-256-GCM + XOR whitening; whitening supplements authenticated encryption. Capture entry and exit independently. |
| Later download correction | Keep the completed package and its owned workspace for 30 minutes from READY; repeat downloads do not extend it, and Cancel/Delete/shutdown clean immediately. |

The checked configuration still preserves SMART AUTO, IPv6 On, Home AdGuard,
Auto MTU and AUTO encryption/obfuscation requirements Off. No earlier default
was restored merely because it appeared in an old transcript. Older qualified
Unix/BSD requests and all required desktop/mobile architectures remain in the
scope even where their acceptance differs from the core native products.

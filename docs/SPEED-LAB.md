# AI-Board-VPN Speed Lab

AI-Board-VPN includes a dedicated **Speed Lab** for full path testing. It is separate from lightweight live telemetry and from the Auto-MTU optimizer.

Speed Lab measures real public Internet transfer performance and latency. It never converts RTT into Mbps and never copies one hop's result onto another hop.

## Results

A completed test reports:

- idle latency: min, median, average, p90, max, jitter, successful/failed probes;
- real download Mbps;
- download-loaded latency and download bufferbloat delta;
- real upload Mbps;
- upload-loaded latency and upload bufferbloat delta;
- transfer duration/rounds and whether Auto stopped after throughput stabilized;
- exact path identity used for the result;
- for supported multihop paths, independently measured entry/exit response times and download/upload Mbps, labeled by the actual node or public endpoint measured.

Public transfer measurement uses AI-Board-VPN's built-in HTTPS Speed Lab against Cloudflare's fixed speed-test edge. Requests disable caching/compression, refuse provider redirects, verify byte counts, and use multiple adaptive transfer streams so fast paths are not artificially capped by one TCP flow.

Loaded latency is sampled independently while the corresponding download or upload traffic is running. The reported Mbps value is always computed from transferred bytes and transfer time.

## Current config — default

**Current config** is the default test mode.

If AI-Board-VPN is connected, Speed Lab measures the path that is actually running. It captures the live session/node/runtime/base/multihop graph and re-validates that identity between measurement phases. Selecting another node in the UI does not relabel the current path.

If the active session or graph changes during the test, the result is discarded instead of being attributed to the wrong path.

If AI-Board-VPN is disconnected, Current config measures the raw system Internet path.

## Temporary config

Desktop, Android and iPhone/iPad can capture the original connection, pause it,
and create a temporary test-only path. A disconnected starting state stays
disconnected after restoration. Depending on the platform's real dataplane,
choices include:

- system direct;
- one AI-Board-VPN node;
- AI-Board-VPN multihop;
- direct external/custom exit;
- AI-Board-VPN entry to a supported external exit;
- logical mode including SMART AUTO, AUTO and CUSTOM;
- WireGuard/AmneziaWG base choice where applicable;
- multihop exit transport where supported;
- CUSTOM required layers;
- DAITA-like, Jumbo and AUTO encrypted/obfuscation requirements where that dataplane supports them.

Temporary tests are transactions, not profile edits. The exact original
session and private configuration are captured before suspension. The test
path is built and proved, measurement runs, test traffic drains, and the owned
temporary path is torn down. The original runtime is then restored with fresh
proof while its captured owner remains current. A user's Disconnect keeps the
application disconnected; a newer connection or profile choice takes priority
over restoration. An already-proved Local/Server execution is restored directly
without rerunning Compare both.

Temporary Speed Lab suppresses durable ranking/startup/usage side effects.
Persistence, cleanup and reproof failures are surfaced instead of being
described as a successful restore. Cancel joins the owned traffic and cleanup
before the transaction completes.

The desktop controller also restores the previous private profile store before measurement so the test-only selection cannot become the user's saved selection.

### Desktop path choices

Windows, macOS and Linux load the entry-mode and execution catalogs from the
controller. For a AI-Board-VPN entry to an external exit, the form retains the
saved raw entry mode and offers Local, Server and Compare both. Server/Compare
requires the exit's valid pairing and response-proof configuration. A direct
external path or an ordinary external entry uses its supported Local execution;
a Router entry mode is not attached to either path. AI-Board-VPN multihop has its
own execution selector. For an original imported entry to a paired Router final,
that selector offers Local only and the entry selector offers the exact original
protocol. Its complete graph, final-owned policy, physical sockets and native
preflight are captured before suspension. A retained protection owner that
cannot transfer into the multihop runtime is still rejected by the existing
transition guard; completing that handoff remains required. See
[DESKTOP-IMPORTED-ROUTER-PATH.md](MULTIHOP-EXECUTION.md#section-desktop-imported-router-path).

A saved node, entry mode or execution that is no longer valid remains visibly
unavailable and cannot silently select another route. Current path and System
direct requests omit unrelated entry/exit and execution fields. Cancel or
closing the window cancels that window's owned request; stale completions cannot
update a replacement window or start another connection.

Native ordinary-node, compatible AI-Board-VPN multihop and external paths capture
the live effective system-TUN MTU before a temporary test. Auto-MTU is held
while Speed Lab owns the path, and the captured value is restored and re-proved
with the original execution. For AI-Board-VPN multihop this changes only the
system TUN: independent entry values, both nodes, DNS and credentials stay in
the captured graph. A historical saved MTU or the initial configuration's MTU
is not substituted for that live readback. Holds that interrupt Auto before
request registration still resume it after the temporary transaction drains.
See [DESKTOP-MTU.md](NETWORKING-REFERENCE.md#section-desktop-mtu).

### iPhone/iPad

iOS/iPadOS has a native Speed Lab for the actual PacketTunnel path plus supported temporary system-direct, AI-Board-VPN and external paths. It also has a private recovery journal so interrupted temporary tests can restore persistent state on next launch.

**Saved multihop graph** tests the saved entry mode, exit and execution choice,
including supported external and Tor exits. The runner uses the same
`multihop-libbox` or `external-libbox` PacketTunnel as the normal connection,
and requires its node, DNS and exit/circuit proof before measuring. An ordinary
one-node test rejects a graph-enabled node rather than silently measuring extra
hops. Restoration retains the exact captured native runtime and already-proved
execution choice. The separately exposed routed-hop measurement action is
described below. Native build, physical-device networking and off-LAN acceptance
remain separate requirements; see `docs/IOS.md`.

## Auto/default and custom time

Default timing is **Auto**:

```text
minimum 4 seconds / direction
maximum 12 seconds / direction
```

After the minimum, Speed Lab can stop early when recent throughput rounds are stable. Otherwise it continues to the maximum.

Choose **Custom** to set independent Min and Max sliders:

```text
1 second <= Min <= Max <= 60 seconds
```

Longer windows are useful when testing unstable high-speed paths, long multihop chains, or behavior that ramps slowly. Shorter windows reduce test traffic.

## Multihop per-hop proof

AI-Board-VPN nodes normally reuse private addresses such as `10.77.0.1`, so an ordinary request to an entry node's `10.77.0.1` and an exit node's `10.77.0.1` is **not enough to prove which hop answered**. Speed Lab therefore uses two loopback-only proof lanes inside the already-running multihop dataplane:

```text
127.0.0.1:1098  -> entry-only lane
127.0.0.1:1099  -> exit-only lane
```

These are local runtime inbounds, not WAN services and not user-facing forwarding ports. On Linux, the entry lane is routed through the existing private entry SOCKS hop while the exit lane is routed through the final exit proxy. On Windows/macOS and Android, the entry lane uses a dedicated private SOCKS outbound whose dial is detoured through the `entry-wg` endpoint; the exit lane uses the final `proxy` outbound. Normal TUN traffic keeps its existing route behavior.

Before accepting a paired-node HTTP response time or Mbps, AI-Board-VPN requests that hop's private `/health` endpoint through the corresponding lane and validates the exact cryptographic AI-Board-VPN node identity (`node_id` + proof kind derived from the saved WireGuard server identity). Throughput is then measured against the same hop's authenticated private benchmark service through that same lane, and the node is proved again after loaded transfer. This prevents two nodes with identical private IPs from being mislabeled as separate hop measurements.

An ordinary imported desktop entry has no private Router API. Its independent
entry measurement instead uses the original entry-only lane to the existing
fixed public HTTPS Speed Lab endpoint. The UI labels its four response samples
**Entry-routed HTTP response** and its separate 8 MiB download/upload transfers
**Entry-routed HTTPS transfer**. The imported expected public exit is proved
before sampling, before transfer and after load. The paired final continues to
use its authenticated private-node measurement. A public entry-routed response
is not a measurement to the entry server itself, and neither HTTP measurement
is an ICMP ping.

For every hop AI-Board-VPN re-checks the original live session, source profiles,
graph and caller before and after measurement. Entry and exit values are
independent observations; replacement or cancellation discards the old result.

AI-Board-VPN does **not**:

- subtract pings to invent hop latency;
- copy exit Mbps to the entry;
- identify a hop merely because its private IP/token happened to answer;
- use configured/saved preferences as proof of the running graph;
- preserve a result after session/path identity changes.

If one optional hop metric is unavailable, the UI reports the reason instead of displaying a fake zero. A valid end-to-end public Speed Lab result can remain useful while an optional private hop benchmark is unavailable.

## Relationship to other performance data

Keep these separate:

- **live RTT** — lightweight current-path telemetry;
- **durable node latency** — larger saved node benchmark;
- **Speed Lab** — dedicated public throughput + idle/loaded latency test;
- **per-hop Speed Lab metrics** — authenticated private-node response/transfer measurements, or explicitly labeled public entry-routed HTTPS measurements for ordinary imported entries, through the exact captured hop lane;
- **Auto-MTU optimizer throughput** — bounded candidate comparison used only for MTU selection.

None of those measurements is relabeled as another.

## Safety rules

Speed Lab must always preserve these invariants:

1. Current results belong to the exact running path, not the mutable selected node.
2. Temporary choices do not become saved preferences.
3. Temporary path cleanup is mandatory and cleanup failures are visible.
4. In-flight results are rejected if session/profile/graph identity changes.
5. Throughput is measured from real bytes/time, never inferred from latency.
6. Per-hop measurements use distinct local hop lanes, exact node proof and independent transfers.
7. Unsupported platform graphs stay unavailable rather than showing cosmetic success.


## Native mobile routed-hop measurement action

The iPhone/iPad and Android Speed Lab surfaces additionally expose an explicit
**Measure entry and exit** action for an already-proved supported multihop graph.
The shared Go service runs inside the retained Libbox engine. It opens each
request through that hop's actual outbound, with no ambient HTTP proxy, normal
network dialer, DNS bootstrap or direct-exit fallback. The entry and exit API
identities and credentials come from the frozen node bundles, not the UI request.

The entry result measures device → entry; the exit result measures device →
entry → exit. These are cumulative path rates, not inferred segment bandwidth.
The action sends 8 MiB in each direction to each node (32 MiB total), uses six
independent idle samples per node, and records available concurrently sampled
loaded latency and bufferbloat. A fast transfer that finishes before a loaded
sample completes reports that statistic unavailable instead of inventing zero.
Download and upload use the authenticated private `/api/benchmark` endpoints;
byte counts, framing and node identity must pass before a result is accepted.

A changed native instance, selected execution path, physical-network notification,
Disconnect, view cancellation or expired request invalidates in-flight results.
The extension/service serializes requests and exposes only a bounded redacted
status object. No settings, route, selected node or saved profile are changed.
This measurement action does not extend the currently supported graph families
or satisfy the separate arbitrary-hop/PQ/Tor implementation requirements.

### Ordinary external measurement ownership

The ordinary external Android/iOS hop factory retains its original StartedService,
native instance, successful proof, source strings and session. One constructor
caller covers native-instance observation, source/configuration verification and
measurement publication. Later identity, activity and dial observations use each
measurement operation's own caller. Cancelling a completed constructor does not
cancel a returned service; cancelling an observation does not revoke a healthy
original VPN proof. A demonstrated graph or connected OpenVPN remote replacement
still invalidates the captured proof through the existing path verification.

Activity acquisition shares the native MTU exclusion lock. Cancellation while
that lock is held cannot admit a measurement afterward. A connection returned
after cancellation, identity replacement or a dial error is closed by its original
measurement owner before failure is returned. Source, selected DNS, public/private
hop identity and the original sealed desktop configuration checks remain required.

Shared race tests execute the compiler, retained proof and measurement lifecycle;
their prior network proof is an explicit test model. The mandatory native fixture
uses the actual pinned Box, managers, StartedService and locks, with only its OS
TUN and prior successful network proof modeled. Its native verdicts require
matching-host execution; source projection is not native execution or device
acceptance. Tor's resident, padding and Server proof chain remains a separate
context-propagation requirement and is unchanged by this ordinary external unit.

The ordinary external proof constructor also retains one caller through the
initial StartedService read, every configured native TUN/outbound/DNS/service
capture, final graph identity recheck and request publication. Its returned
request is tied to the Box/VPN lifetime, not the temporary constructor deadline.
Construction does not run or waive selected-DNS, entry or exit proof, and a new
request cannot inherit an earlier successful request's state. Cancelled or
replaced captures discard only their unpublished request; the replacement graph
and earlier independently retained request remain owned by their own lifetimes.
Proof execution now also retains the original operation through native host
admission, graph confirmation, connected OpenVPN observation, required entry
proof, selected DNS, public exit and final delivery. Comparison capture checks
the proof's original graph identity before starting candidates. Admission waits
for the proof/controller mutexes are cancellable; cancellation revokes that
proof's authority immediately and Close joins its own workers and lease.
Comparison keeps its existing budget, followed by the separate 45-second
network-proof allowance. A caller deadline can shorten both, but callbacks
cannot replace it. Later health, path and execution observations use one bounded
caller; an observation timeout leaves a healthy VPN retained, while actual
owner or path replacement revokes proof authority. Trial and final selector
mutations now retain that caller through original-owner validation and native
selection admission. Their serialized native commit preserves cache writes,
connection interruption and history notification. Cancellation before commit
causes no mutation; cancellation during commit joins the exact original work
and cannot publish a successful retained path. Native cache persistence,
connection closure and later history contention are not interruptible once
entered, so this does not claim a hard native-side-effect deadline. The real
bbolt writer, close-callback history update, exact interruption filter and
original replacement/cancellation boundaries are mandatory native tests.

The ordinary external mobile DNS comparison constructor now keeps the same
caller through successful-proof and current-path verification, exact source and
selected-resolver metadata, native instance/graph observation and publication.
Its idle service does not inherit the temporary constructor deadline and does
not start queries or manufacture measurements during capture. The selected DNS
address, port, transport, server name, path and route remain those of the proved
configuration; the public comparison catalog does not replace that selection.
The context-aware shared constructor requires a real identity observer and
rechecks its captured identity before returning. Existing contextless APIs remain
available, and Tor's separate constructor is unchanged.

Ordinary external DNS operations now publish a pending admission owner before
reading native state. Cancel and Close can retire that caller while it waits for
an identity or MTU-exclusion lock, and Drain retains the admission until its own
callback and activity release join. Native reads run outside the service mutex.
The shared watcher and result checks use the current operation's context; a late
status read cannot invalidate a replacement request. A failed status observation
reports an unavailable or changed path without claiming actual replacement.

The ordinary native adapter explicitly carries each caller through activity,
path verification, selected-DNS exchange and catalog-only final-route dials.
The 1,500 ms path-observation allowance includes its first identity read; DNS
requests, samples and drains retain their existing 75-second, 5-second and
5-second bounds. Every late/error socket remains owned by the shared drain,
including a native Close that must be retried, and native error details remain
sanitized. Original proof, selected resolver and replacement VPN owners are not
revoked merely because an observation is cancelled. The native manager/activity
fixtures retain explicit OS-TUN and prior-proof models; they require real hosted
native execution before they count as native evidence. Desktop callers that
still supply legacy boolean callbacks and Tor's resident/padding/Server chain
remain separate context-propagation work; these tests are not device acceptance.

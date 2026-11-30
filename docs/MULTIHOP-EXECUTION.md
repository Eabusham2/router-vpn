# Local and server-side multihop execution

Select the entry, final node and transport in traffic order. **Local** runs the final tunnel on the client and is the default for existing profiles. **Server** runs an isolated final engine on the paired entry server, which receives its own final credentials and can see decrypted inner traffic. **Compare both** tests each eligible execution and retains the winner. A saved choice takes effect only after the runtime proves the selected path. [Binding requirements](CURRENT-REQUIREMENTS.md) · [Speed Lab](SPEED-LAB.md)

## Scoring and failure handling

Compare uses **(last-node routed response time + external routed response time) / 2**. Both candidates use the same randomly selected approved literal HTTPS endpoint. The last-node probe authenticates the final Router agent or uses the external provider's explicitly configured HTTPS response endpoint. The external probe carries no node token. Selected DNS, the expected exit and both timed responses must succeed through the candidate. A timeout, invalid identity, changed session or network change excludes it. Both probes run again on the winner before activation. When cleanup cannot confirm an engine has stopped, the client keeps ownership and blocks activation of a replacement.

## Measuring the next node in an unfinished route

With an ordered draft open, measure eligible next nodes through the selected prefix. The client takes fifty fresh authenticated responses for each measured private candidate. After cleanup it can adopt the selected next node if the original draft, network, node inventory and registration are still current. The next measurement uses the longer prefix. Local, Server and Compare retain their own execution, measurements and restoration state.

The private Server/Compare prefix plan contains `schema`, `purpose`, `entry_node_id`, `entry`, `members` and `candidates`. The following forms preserve the source order. Here “packet” means paired WG or AWG Fast/Strong, and “SS” means Shadowsocks 2022.

| Schema | Captured prefix | Next candidate |
| --- | --- | --- |
| 1 | Paired packet nodes | Literal SS |
| 2 | Packet nodes followed by literal SS nodes | Literal SS |
| 3 | Paired packet nodes | WG, AWG Fast or AWG Strong in one captured mode |
| 4 | Packet entry, then packet/SS nodes including SS | Packet, or SS after a retained packet follows SS |
| 5 | Packet entry and packet/SS/Hysteria2 nodes, with packet nodes before Hysteria2 | Hysteria2, or SS after retained Hysteria2 |
| 6 | Packet entry with retained Hysteria2 and optional packet/SS nodes | Packet, or SS/Hysteria2 after a packet continuation beyond Hysteria2 |
| 7 | Paired SS/Hysteria2 entry and packet/proxy members in their captured order | WG, AWG Fast, AWG Strong, SS or Hysteria2 in one captured mode |

These registered prefix forms require literal transport addresses and Start Layer Off. Each packet or Hysteria2 candidate retains its paired Local source and independent `server_peer` bundle and profile ID. A paired proxy entry must be co-located with its authenticated private Router API. Feed the operator-owned plan through stdin, store the private output under its digest in the privileged prefix registry and publish only its public `reference` for discovery.

```sh
router-vpn-agent compile-server-node-chain-prefix-plan < private-plan.json > private-prefix.json
```

## Complete-route measurements

Measure the saved or currently selected route to obtain results for its original ordered nodes. Each private node uses its own authenticated response and transfer lane. A public imported entry uses its own entry-routed HTTPS measurement. Results distinguish a missing transfer measurement from zero throughput. Durable node statistics require fifty valid samples. Live telemetry and a throughput transfer have separate meanings.

The native release check exercises the shared measurement service through WG → Hysteria2 → WG and WG → Shadowsocks 2022 → WG. Each hop requires its own authenticated responses and an 8 MiB upload and download. Private dials retain the original request deadline and cancellation; late retirement retains ownership until cleanup finishes. The desktop mailbox accepts the original complete result before a subsequent latency operation. [Current results](CURRENT-STATUS.md)

Three-node paired Local routes also support WG/AWG → Shadowsocks 2022 or Hysteria2 → WG/AWG. A connected final-node replacement keeps the same selected packet mode. AWG Fast and Strong candidates carry their own independently paired standard-WG identity assets; missing, swapped or shared companions are rejected. This connected replacement does not grant a temporary or Server/Compare candidate owner.

<a id="section-desktop-imported-router-path"></a>
<a id="section-mobile-imported-router-path"></a>

## Imported entry to a paired Router VPN final

On Windows, macOS, Linux, Android or iOS, select the independently paired Router VPN final as the main node. In multihop choose the original imported entry, the same paired final, **Local** and the final transport. The native compiler checks the captured credentials, original paired files, selected DNS, Start Layers and transport capacity. The matrix describes the shared compiler for this two-hop direction.

Protected Linux uses the existing sealed physical broker for WireGuard, AmneziaWG, SS2022, Hysteria2 and HTTP/HTTPS CONNECT entries with compatible finals and independent layers. SOCKS5 requires a fixed physical carrier: a TCP-only direct path or its captured authenticated SS Start Layer. The parent and native child must derive identical physical destinations and one original outer carrier before firewall staging. Negotiated SOCKS UDP and imported OpenVPN remain outside this static owner; they need their own remote-observation lifecycle. The existing entry/public-exit, final/private-node, selected-DNS and firewall-monitor proofs remain required.

| Original imported entry | Paired final modes |
| --- | --- |
| SOCKS5 with UDP capability, Shadowsocks 2022, Hysteria2, WireGuard, AmneziaWG, or supported inline OpenVPN | All 19 raw final modes listed below |
| HTTP CONNECT or HTTPS CONNECT | `shadowsocks`, `reality-vision`, `reality-pq-vision`, `reality-xhttp`, `naive-h2`, `max-tls-wg`, `max-tls-awg` |

| Final family | Raw final modes |
| --- | --- |
| Proxy | `shadowsocks`, `hysteria2`, `naive-h2`, `naive-h3` |
| Packet | `wg`, `awg2-fast`, `awg2-strong` |
| REALITY | `reality-vision`, `reality-pq-vision`, `reality-xhttp` |
| Composite | `ss-v2ray`, `split`, `max` |
| Packet with Rosenpass | `wg-pq`, `awg2-pq` |
| Complete MAX with Rosenpass | `max-tls-wg`, `max-tls-awg`, `max-quic-wg`, `max-quic-awg` |

The actual service determines what each CONNECT stream carries. A paired Shadowsocks final can serve TCP, DoT or DoH with final Start Layer Off. Its own authenticated UoT-v2 service enables datagrams and a final AES or AES+XOR layer. REALITY retains its VLESS transport settings, including Vision's UDP-443 policy. Naive H2 provides its own authenticated H2/UoT path. Complete MAX TLS carries both the inner WG/AWG data and its mandatory PQ exchange through its authenticated TLS stream. A UDP-dependent final such as Hysteria2, Naive H3, raw WG/AWG or MAX QUIC cannot use plain CONNECT for its datagrams.

### Imported entry and exit Start Layers

Each node owns its Off, AES-256-GCM or AES-256-GCM + XOR choice. The imported node's `external.start_layer` contains its selected `mode`, private `api` target with explicit port, and complete same-node SS2022 AES-256-GCM `transport`. The provisioned XOR listener uses port 8389. The entry layer owns the permitted physical transport tuple. The paired final's outer transport runs through the entry. Complete MAX embeds its own layer and uses a literal final endpoint behind an import. Other layered paired finals consume that paired node's own SS2022 start asset, including the separate source for composite and standalone PQ finals.

The entry proves its saved expected public address. The final proves its independently paired private node identity, then proves selected DNS through the complete chain. Resolver transport, TLS identity, bootstrap, IPv6 and LAN policy stay with the captured source. Only entry transport roots receive physical-interface permission. An imported entry has no Router API or server-side lease authority, so its two-hop paired-final path requires Local execution. A saved setup refers to private nodes and their original layers. Editing or replacing one invalidates stale captures.

Packet entries must fit the complete nested data, handshake, layer and AWG overhead. Fixed MTU overflow fails before startup. A configured capacity is an upper bound. Effective MTU readback and path measurements require the active owner. Bounded imported OpenVPN keeps its inline credentials, native connected remote, generation and negotiated capacity. Desktop admission can be narrower than the underlying provider parser. [OpenVPN profile and remote restrictions](MOBILE-OPENVPN.md)

## Provisioning a server-owned exit

Use an operator-owned private maintenance or staging directory writable to the agent tools. The production config mount is read-only. Supply the actual saved client exit ID, the entry's private tunnel IP and the independently authorized exit bundle. Keep private files in owned directories and mode 0600. Publish the validated configuration through the normal deployment procedure, then deliberately restart the agent.

```sh
router-vpn-relay-pair \
  --bundle /private/exit/router-vpn-bundle.json \
  --exit-id EXIT_ID_AS_STORED_IN_THE_CLIENT \
  --agent-config /private/stage/router-agent.json \
  --registry /private/stage/multihop-relays.json \
  --listen-ip ENTRY_PRIVATE_TUNNEL_IP
```

The command locks and atomically updates the registry after validating the actual bundled native configuration. Other exits are preserved. Router WG/AWG Server execution needs its own authorized client key on the exit so the device and entry cannot cause peer roaming. Desktop acquisition and renewal bind `expected_packet_public_key` to the authenticated discovery and registry. Private lease listeners occupy ports 26240–26271. The lease binds its entry, exit, source peer, session, credentials and requested listener. Disconnect verifies deletion. Expiry retires abandoned leases and failed cleanup retains the original owner.

## Desktop Tor bridge Server execution

A desktop Tor bridge Server path needs a paired Router entry, its exact bridge/source and selected-DNS hashes, and a per-client lease. The native SOCKS front traverses the encrypted entry. The client verifies DNS and the dynamic Tor public exit through its own final. On disconnect it retains the authenticated entry until the lease deletion is confirmed. Restoration repeats the saved winner's proofs. Tor Compare requires an independently measurable last node. A Tor exit-check response supplies only the public-exit observation.

## Provisioning a private server Tor source

Store a mode-0600 source with the actual IDs, saved DNS addresses and authorized bridge lines. For plain Tor select `tor` and omit `tor_bridge`. Custom DNS includes the selected transport, address, port, TLS server name and HTTP path where applicable. Home uses the entry's private AdGuard addresses. Fastest requires a measured resolver selection. Optional outgoing cell cover is bound into both source selections. [Tor padding settings and limits](TOR-PADDING.md)

```json
{
  "schema": 1, "id": "saved-tor", "entry_node_id": "EXACT_64_HEX_ENTRY_NODE_ID",
  "mode": "tor-bridge", "dns": {"mode": "home"}, "adguard_ipv4": "192.168.50.133",
  "tor_bridge": {"transport": "obfs4", "bridges": ["AUTHORIZED_BRIDGE_LINE"]}
}
```

```sh
router-vpn-relay-pair \
  --tor-source /private/selected-tor-source.json --exit-id saved-tor \
  --agent-config /private/stage/router-agent.json --registry /private/stage/multihop-relays.json \
  --tor-sources /private/stage/tor-sources --listen-ip ENTRY_PRIVATE_TUNNEL_IP \
  --dry-run /private/review/tor-pairing-plan.json
```

Review the private plan. Repeat without `--dry-run` to publish after fresh validation. The agent validates the installed Tor package and stores each complete source under its digest in a private `tor-sources` directory. Keep bridge lines, resolver credentials and the review plan private.

## Provisioning an ordered Server path from private bundles

Create a mode-0600 plan. The paired plan form admits two through eight nodes, with a WG/AWG entry, zero through six WG/AWG intermediates and a paired Shadowsocks final. Each suffix requires its own server peer bundle with an independent public identity and assigned address. The final bundle also supplies its standard WG identity. Capture original DNS bootstrap in an optional `dns_bootstrap_file` next to its bundle selection.

```json
{
  "schema": 1,
  "entry": {"bundle_file": "entry-client.json", "profile_id": "home-entry", "mode": "wg"},
  "members": [
    {"paired": {"bundle_file": "middle-client.json", "profile_id": "middle", "mode": "awg2-strong"},
     "server_peer": {"bundle_file": "middle-server.json", "profile_id": "middle-server"}},
    {"paired": {"bundle_file": "exit-client.json", "profile_id": "exit", "mode": "shadowsocks"},
     "server_peer": {"bundle_file": "exit-server.json", "profile_id": "exit-server"}}
  ]
}
```

```sh
router-vpn-relay-pair \
  --node-chain-plan /private/ordered-path.json --agent-config /private/stage/router-agent.json \
  --registry /private/stage/multihop-relays.json --tor-sources /private/stage/tor-sources \
  --node-chain-sources /private/stage/node-chain-sources --listen-ip ENTRY_PRIVATE_TUNNEL_IP \
  --dry-run /private/review/ordered-pairing-plan.json
```

Paths can be relative to the private plan or absolute. Inputs must be owned mode-0600 regular files with no symlinks or hard links. Limits are 64 KiB per plan, 32 MiB per bundle, 16 KiB per DNS bootstrap and 40 MiB for the resolved input. Review the private output, then repeat without `--dry-run`. The command rechecks the original identities, parses the native graph and publishes the immutable source before its registry reference. The combined registry limit is 64 entries. A complete private source can also be supplied with `--node-chain-source FILE`.

For the three-node imported-middle form, use a paired WG/AWG entry, one literal unlayered imported SS2022 middle and a paired Shadowsocks final. Replace the middle object with `{"imported":{"capture_file":"original-imported-capture.json"}}`. Disconnect, open the saved import and choose **Export private capture**. Select a new private file and transfer it under owner-only permissions. On iOS choose the folder and filename, then select **Save private capture**. macOS requires a private folder without extended ACLs. Preserve the two original strings, `config` and `capture`, which include private transport credentials.

A three-node CONNECT/HTTPS CONNECT middle uses schema 4, a paired WG/AWG entry and independent paired SS2022 final with its UoT-v2 service and Start Layer Off. Preserve the import's literal endpoint, public proof, authentication, TLS and device policy. Client Server/Compare requires matching typed discovery, an owned lease and selected-path proofs for that captured graph.

Check the staged registry before deployment. Supply a private empty Tor directory in the third position when only ordered sources are present.

```sh
router-vpn-agent check-multihop-registry /private/stage/multihop-relays.json \
  /private/stage/router-agent.json /private/stage/tor-sources /private/stage/node-chain-sources
```

## Router entry to a paired external proxy exit

A paired Router predecessor can carry a privately captured external Shadowsocks, Hysteria2, SOCKS5, HTTP CONNECT or HTTPS CONNECT exit. Server/Compare requires the external profile, expected public exit IP and a response endpoint at the same public literal IP as the provider. Add `"response_probe":{"url":"https://203.0.113.20/node-response","server_name":"node.example"}` inside `external`, using the actual IP and certificate name. Omit `server_name` if the certificate verifies the literal IP. The bounded HTTPS probe rejects redirects, credentials in URLs and unrelated targets. SOCKS5/CONNECT Server acquisition requires the paired username and password. Use the ordinary exit pairing command with the saved external node's exit ID.

The public catalog exposes the endpoint/proof fingerprint and expected egress. The private registry holds credentials. Acquiring a lease binds a fresh challenge from the authenticated entry to its observed tunnel peer, boot epoch, random attempt and 60-second acquisition deadline. Cancellation and expiry retire the attempt. Compare measures a complete HTTPS response from the provider and approved external endpoint for each candidate. It verifies selected DNS and the expected public exit before retaining the winner.

### External WireGuard and AmneziaWG peers

Provision two client peers on the same provider. Keep the Local private key/PSK in the client bundle and a distinct private server peer on the entry. Both retain the provider endpoint, public key, routes and AWG parameters. The assigned addresses must differ and cover the same address families. Canonical X25519 client public keys must differ. In a private file with `protocol` and the complete `wireguard` or `amneziawg` block, store the server client's key, addresses, routes, MTU, PSK/keepalive and provider parameters. Generate its public descriptor and put the result into the client node's `external.server_peer`.

```sh
router-vpn-agent describe-external-packet-peer \
  < /private/server-peer.json > /private/server-peer.public.json
```

The public descriptor contains the server client's `public_key`, `addresses`, explicit `mtu` (1280–9000) and optional `persistent_keepalive_interval` (0–65535). Run the ordinary pairing command with the client bundle and `--server-peer-profile /private/server-peer.json`. The registry retains the server private profile and both public descriptions. The lease binds both peer identities, endpoint/proof, expected exit and independently selected layer. A shared TUN must fit the captured peer capacities.

### External OpenVPN provider sessions

Server/Compare needs independently authorized provider sessions for the device and entry. Keep the client's original inline `external.openvpn` profile. Provision an independent server client certificate/public identity, username or both according to provider authentication. Each side also needs a separate random 32-byte base64 X25519 pairing key. The private server input contains `protocol: openvpn`, the original `openvpn` object with `config` and required provider credentials, and `pairing_private_key`. Generate its public descriptor.

```sh
router-vpn-agent describe-external-openvpn-peer \
  < /private/server-openvpn-peer.json > /private/server-openvpn-peer.public.json
```

Put the Local pairing key in `external.openvpn_pairing.private_key` and the server descriptor under `external.openvpn_pairing.server`. Run the ordinary pairing command with `--server-peer-profile /private/server-openvpn-peer.json`. The agent checks both sources. Each private provider profile stays with its owner.

A single-host pairing uses its `response_probe`. For two through sixteen distinct literal remote hosts, supply `external.openvpn_response_probes` keyed by every original public host. Each value has its own HTTPS `url` and optional `server_name`. These profiles require the entry's `fresh-connected-transport-v1` capability. The native endpoint records the actual connected tuple and transport generation. A failover or reconnect requires fresh measurement and proof.

For a layered multi-host provider, `external.openvpn_start_layers` must cover exactly the same hosts. Each value supplies its selected `mode`, private `api` and authenticated `transport`. The mapping requires `captured-per-remote-v1` and cannot coexist with a singular layer or response probe. The original remote order, UDP/TCP fallback, credential material and TLS policy remain with the profile. A userspace provider on the entry leaves the entry's system route intact. [OpenVPN details](MOBILE-OPENVPN.md)

<a id="section-android-proxy-entries"></a>

## Mobile LAN-Off enforcement

Android runs one owned VpnService. iOS runs one PacketTunnel. On each paired node, disabling `home_lan_access` denies ordinary TUN traffic to its captured private LAN ranges. An empty list uses RFC1918 and IPv6 ULA. The selected exit's exact TCP Router API receives the control exception. IPv6-Off still takes precedence. Apple local-network exclusion requires both nodes to permit it. Paired proxy-entry paths retain their own original TLS/trust and packet/data capabilities through the protected tunnel.

<a id="section-ios-owned-strategies"></a>

## Native controls and saved setups

The native clients expose supported Local, Server and Compare selections with saved profiles. Android retains the original source through VPN permission. iOS obtains progress from its PacketTunnel and keeps full-device hold settings during candidate transitions. Each iOS trial closes the previous runtime, creates a fresh runtime generation, and proves private identity and selected DNS before reporting Connected. Disconnect stops on-demand reconnection and verifies the terminal VPN state. Saved modes and winning executions need fresh proof after restoration.

<a id="section-native-execution-tun-readback"></a>
<a id="section-native-pq-dial-observations"></a>

## Verification boundaries

MTU and restoration capture the live TUN reader, interface, generation and effective MTU. Retirement requires the original engine's joined shutdown, closed application gate and successful native close. A changed owner invalidates its receipts. PQ peers retain bounded, cancellable dial admission. A late or failed socket closes before the peer can install a key.

Source graph tests can construct and restore original captures and refuse missing credentials, unsupported carriers or insufficient MTU. The release workflow builds the shipping packages. Hosted macOS builds, signs and launches both architectures. Protected macOS networking needs isolated hardware. Physical iOS requires a signed/provisioned app and extension, VPN permission and observation of routing, DNS, fail-closed transitions and teardown. The current candidate's native traffic and physical-device results are tracked separately. [Current status](CURRENT-STATUS.md) · [Builds and acceptance](BUILDS.md)

Earlier qualification receipts, per-commit counts, timings, diagnostic pins and detailed historical provisioning examples are preserved with their exact source. [Historical execution guide](https://github.com/Eabusham2/router-vpn/blob/76ddda679022308e5db051597e1dac8a6b3f3df7/docs/MULTIHOP-EXECUTION.md)

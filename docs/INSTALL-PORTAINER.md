# Install AI-Board-VPN through Portainer

Replace `AI_BOARD_IP`, `ROUTER_IP` and `ROUTER_USER` below with your Docker host's private IPv4 address, router LAN address and router SSH username. The examples do not refer to a public service.

## 1. Exact release source

The tracked repository file:

```text
server/portainer-current.yaml
```

is the reproducible image-only production **template/baseline**. It is not the deploy target for a newer `main` commit merely because its filename says `current`.

For production, choose one verified exact `main` SHA. Require its normal release gates to pass, including the **Build and publish ARM64 images** and **Materialize exact-head production compose** jobs in the manual [AI-Board-VPN Release workflow](../.github/workflows/release.yml).

Then download the `RouterVPN-production-compose-<sha>` artifact, verify the included `.sha256`, and verify all AI-Board-VPN custom image tags plus `ROUTER_VPN_GITHUB_SHA` equal that exact SHA. Use the generated `RouterVPN-Portainer-<sha>.yaml` as the Portainer stack definition. Full contract: `docs/PRODUCTION-RELEASE.md`.

The repository is public, so Git repository authentication is normally off for source browsing; the generated release YAML itself is the deliberate production input.

## 2. Environment

Example values (replace them with the values for your network):

```text
WAN_INTERFACE=eth0
LAN_CIDR=192.168.50.0/24
ADGUARD4=192.168.50.133
```

`ENDPOINT` may be omitted/blank for auto-detection. Listener variables already have defaults. Keep the existing production environment unless a release explicitly adds a required variable.

## 3. Deploy

Update the `router-vpn` stack with the verified generated exact-SHA YAML only after the exact release SHA has passed its source/build/image/materialization gates and the deployment change is deliberate.

The production Portainer compose is **image-only**. Router-local compilation is not a Portainer server-image fallback; the only approved production-host client build fallback is the bounded requested **Windows x64/ARM64 installed/Portable** generic package path.

Expected one-shots:

```text
router-vpn-init       Exited (0)
router-vpn-finalize   Exited (0)
```

Expected long-running services include agent, WireGuard, AWG, Rosenpass, transports, Xray, Naive, SS-V2Ray, aux, Setup Center broker and SOCKS5.

After deploy verify container state first, exact running image/provenance SHAs second, then verify:

```text
http://AI_BOARD_IP:8786/healthz = 200
```

Do not treat a successful pull as a successful live VPN deployment by itself.

## 4. Setup Center

On the LAN:

```text
http://AI_BOARD_IP:8786/
```

Do not WAN-forward `8786`.

Generic client-package download policy is:

```text
exact-SHA GitHub Release asset
↓ when unavailable
matching same-SHA GitHub Actions artifact
↓ only for Windows x64/ARM64 installed/Portable when unavailable
bounded local build of that requested generic Windows package only
↓
validate/package secret-free generic Windows app
↓
stream
↓
retain for 30 minutes from READY (cancel/delete/shutdown clean immediately)
```

macOS and Linux require matching same-SHA artifacts or source built in their proper native build environments; the AI Board never substitutes for those native environments. Android and iOS/iPadOS never use router-local builds. Private node data is linked/imported/paired **separately after installation**. It is not baked into the public generic installer or Portable ZIP.

## 5. ASUS forwarding

Use the Setup Center's `asus-merlin-router-vpn-forwards.sh`. The current helper is fail-open for ordinary household Internet: it installs only direct IPv4 WAN-interface + protocol + exact-port DNAT rules and matching destination-scoped NEW-only FORWARD rules, all tagged `ROUTER_VPN`. It does not use a broad WAN catch-all chain, change built-in policies, add DROP/REJECT, modify IPv6, touch unrelated ASUS/AT&T rules, or disable hardware acceleration.

Merlin checks forwarding readiness on installation, on its NAT and firewall hooks, and once per minute through its named cron job. The services-start hook restores that job after a reboot. The AI Board’s private `/forwarding-healthz` checks the unpaused router agent, its forwarding table, the running WG/AWG interfaces and configured Shadowsocks/Hysteria listeners. An unavailable board, a failed readiness check, or a failed rule verification withdraws AI-Board-VPN’s tagged IPv4 rules. A later successful check restores them. Setup Center liveness remains available at `/healthz`.

Default public listeners:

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

Standard REALITY defaults to `24443/TCP` on fresh installations; existing deployments preserve 443 until opt-in migration, documented in [AdGuard block-page / REALITY coexistence](NETWORKING-REFERENCE.md#section-adguard-blockpage-reality). External TCP `80` maps to internal `18080` for ACME. Current source still uses public OverTLS `14443/TCP` and legacy SSR `15443/TCP+UDP`. Never expose `22/53`, `1080`, `3000`, `8786-8793`, `9443`, `14444`, `45999`, SSH, Portainer or AdGuard management.

The helper supports `status`, `apply`, `verify`, `remove`, and `uninstall`. Both persistent Merlin hooks call the same guarded `watch || true`; `remove` withdraws only AI-Board-VPN rules/hooks while preserving the helper/config for recovery, and `uninstall` additionally removes the helper/config. Every unrelated line in `nat-start` and `firewall-start` is preserved.

Download **ASUS forwarding helper** in the signed-in Setup Center, then run this from the download folder with your LAN addresses.

```bash
ssh ROUTER_USER@ROUTER_IP 'set -e; helper=$(mktemp /tmp/router-vpn-forward.XXXXXX); trap "rm -f \"$helper\"" EXIT; cat > "$helper"; ROUTER_VPN_HOST=AI_BOARD_IP sh "$helper" install && /jffs/scripts/router-vpn-forward.sh verify' < ./asus-merlin-router-vpn-forwards.sh
```

## 6. Release/live validation

After the server is healthy, live release work still includes the relevant physical-device VPN tests, off-LAN Simple Method interoperability, exact selected-node/public-exit proof, DNS/IPv4/IPv6 and leak-negative behavior, native visual QA, Apple signing/notarization where applicable, production smoke tests and ASUS forwarding revalidation.

For the complete app/mode/DNS/testing guide, use `docs/CURRENT-GUIDE.md` and `docs/CURRENT-STATUS.md`.

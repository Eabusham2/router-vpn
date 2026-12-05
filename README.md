# AI-Board-VPN

Previously named Router VPN. Existing app identifiers, command names, package filenames and configuration paths remain compatible with earlier installations.

Run a VPN and proxy server on an ARM64 Docker host and connect to it from Windows, macOS, Linux, Android, iPhone or iPad. The native apps let you link multiple nodes, choose a route on a map and measure the connection. The private **Setup Center** manages your server, pairing, downloads and recovery.

**[Install the server](docs/INSTALL-PORTAINER.md) · [Download the apps](https://github.com/Eabusham2/AI-Board-VPN/releases) · [User guide](docs/CURRENT-GUIDE.md) · [Platform support](docs/CURRENT-STATUS.md)**

## Get started

1. **Prepare the host.** Use an ARM64 Linux Docker host with Portainer and a reachable public endpoint. An ASUS AI Board is one supported setup. Use your own LAN, DNS and interface settings. If your ISP uses carrier-grade NAT, forwarding ports on your router alone will not make the server reachable.
2. **Install the server.** A published client release isn’t server approval. Check [production approval for the exact commit](docs/PRODUCTION-RELEASE.md) before deploying. Download its generated Compose file and checksum, check the commit and deploy its matching images. Follow the [Portainer installation guide](docs/INSTALL-PORTAINER.md) or [terminal installation guide](docs/INSTALL-SSH.md).
3. **Open Setup Center** at `http://AI_BOARD_IP:8786/` on your LAN and sign in using the server's setup token. Choose a compatible third-party method or download the native app. Keep this management port private.
4. **Link a node.** Install the app for your device and import a private node bundle or pair through your LAN. You can add more nodes to the same installation. Select a node and connect using SMART AUTO, then check the path, selected DNS and public exit.

## Choose a client

| Device | Download |
| --- | --- |
| Windows x64 or ARM64 | Installed or Portable ZIP. Pick the architecture that matches Windows. |
| macOS Intel or Apple Silicon | `darwin-amd64` for Intel or `darwin-arm64` for Apple Silicon. |
| Linux x64 or ARM64 | GTK package for your CPU architecture. |
| Android | APK. Check the release manifest for its signing identity before upgrading. |
| iPhone or iPad | Re-signable IPA with compatible Apple provisioning. Personal installs are device-wide; per-app routing requires managed app assignments. |

The project is a development preview. Each release includes package checksums. Device permissions, system integration and the transport you choose affect which features work. [Native app installation](docs/NATIVE-APPS.md) · [Windows Portable](docs/WINDOWS-PORTABLE.md)

## Connections

- **Modes.** Choose WireGuard or AmneziaWG, use automatic selection, match required CUSTOM layers or order complete native transports. Protocol internals keep their defined order, and each stack must pass carrier and path checks. The catalog includes Rosenpass, Shadowsocks, Hysteria2, REALITY, XHTTP, Naive and Tor options. [Mode reference](docs/MODES.md)
- **Nodes and routes.** Save connection profiles, import compatible external nodes and compare local and server-side multihop. The route guide lists supported combinations. [Multihop](docs/MULTIHOP-EXECUTION.md)
- **DNS and performance.** Home AdGuard is the default. Choose a resolver, inspect node latency, retest MTU or measure upload, download and loaded latency. [Networking reference](docs/NETWORKING-REFERENCE.md) · [Speed Lab](docs/SPEED-LAB.md)
- **Forwarding.** Eligible tunnel peers can use explicit forwarding rules. Administrators manage the forwarding policy and Protected DMZ through Setup Center. ASUSWRT-Merlin users can install the optional narrow forwarding helper. [Forwarding setup](docs/INSTALL-PORTAINER.md#5-asus-forwarding)
- **Device administration.** Issue a private bundle with separate credentials for a named device, inspect available protocol activity and disconnect, ban or revoke that enrollment. Individual controls apply to that enrollment; previously held shared credentials retain their access. [Server guide](docs/CURRENT-GUIDE.md)

## Operation and support

Use the [user guide](docs/CURRENT-GUIDE.md) for pairing, setup methods, port selection and recovery. The [update guide](docs/AUTO-UPDATES.md) covers client updates and server rollback. [Optional AI Help](docs/AI-HELP.md) explains diagnostics with an operator-configured provider.

For a reproducible problem, [open an issue](https://github.com/Eabusham2/AI-Board-VPN/issues) with your app version, operating system, mode and what happened. Remove private keys, tokens and node bundles from diagnostics. Follow the [security policy](SECURITY.md) for sensitive reports. Contributors can find the native toolchains and focused test commands in the [build guide](docs/BUILDS.md).

## Related home-network projects

These independent projects address other parts of a home network. They are not prerequisites for AI-Board-VPN; check each project's compatibility and release status before using it.

| Project | Purpose |
| --- | --- |
| [FlowCache Doctor](https://github.com/Eabusham2/asuswrt-merlin-flowcache-doctor) | Diagnostics and targeted Broadcom FlowCache recovery for the documented ASUS GT-BE19000AI / Asuswrt-Merlin setup. |
| [Asuswrt DynBQ v3](https://github.com/Eabusham2/asuswrt-dynbq-v3) | Experimental Broadcom queue-control source that requires a kernel module built for the exact router firmware. |
| [AdGuard Home Block Page](https://github.com/Eabusham2/adguard-home-blockpage) | An optional Docker-hosted HTTP explanation page for DNS-blocked domains in an existing AdGuard Home installation. |

## License

[MIT](LICENSE). Packaged components include their [third-party notices](THIRD-PARTY.md).

<details>
<summary>Project keywords</summary>

Keywords describe the project scope; platform and mode availability is documented above.

`ai-board-vpn`, `vpn`, `vpn-gateway`, `vpn-client`, `self-hosted`, `home-networking`,
`home-router`, `asus-router`, `asuswrt-merlin`, `asus-ai-board`, `wireguard`, `amneziawg`,
`socks5`, `proxy`, `multi-hop`, `split-tunneling`, `wireguard-go`, `rosenpass`,
`post-quantum`, `vless`, `reality`, `shadowsocks`, `shadowsocks-2022`, `hysteria2`,
`quic`, `xhttp`, `naiveproxy`, `openvpn`, `tor`, `ipv4`, `ipv6`, `adguard-home`,
`encrypted-dns`, `kill-switch`, `mtu`, `pmtu`, `port-forwarding`, `docker`,
`docker-compose`, `portainer`, `arm64`, `windows`, `macos`, `linux`, `android`,
`ios`, `ipados`, `setup-center`, `vpn-gui`

</details>

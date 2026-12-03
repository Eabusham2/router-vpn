# Platform support

AI-Board-VPN is a development preview. Each release identifies its source commit, the available client packages and the Android signing identity. See the [release downloads](https://github.com/Eabusham2/AI-Board-VPN/releases) and [native build results](https://github.com/Eabusham2/AI-Board-VPN/actions/workflows/release.yml) for the revision you plan to use.

| Platform | Package | What to verify on your device |
| --- | --- | --- |
| Windows x64 and ARM64 | Installed app or Portable ZIP | Full-device routing, DNS, kill switch and reconnect. For Portable, disconnect and exit before removing the drive. |
| macOS Intel and Apple Silicon | Native app archive | Network permissions, route and DNS restoration, and protected reconnect on an isolated Mac. Check the distribution signature of your release. |
| Linux x64 and ARM64 | Native GTK app archive | Service permissions, tunnel and firewall integration on your distribution. |
| Android | APK with signing details in the manifest | VPN permission, system lockdown, Wi-Fi/cellular handoff and upgrade compatibility with your installed APK. |
| iPhone and iPad | Unsigned IPA containing the app and PacketTunnel extension | Sign and provision both targets for your device. Check VPN permission, route restoration, DNS and network changes. |

## Connections and measurements

SMART AUTO, Home AdGuard, IPv6 and automatic MTU are the defaults. The map uses stored node coordinates and, with permission, the device's location. The mode picker groups 20 runtime profiles into 16 logical choices. Availability depends on the native engine, the linked node and its credentials. [Mode reference](MODES.md)

Local and server-side multihop support depends on the transport at each hop. A plain HTTP CONNECT entry can carry stream-compatible protocols. A UDP-dependent final needs a compatible carrier. Route comparisons measure the same destination through each candidate. Speed Lab measures transferred bytes, elapsed time and loaded latency. [Supported routes](MULTIHOP-EXECUTION.md) · [Speed Lab](SPEED-LAB.md)

## Server deployment

The regular release builds client packages and ARM64 server images and generates a matching Portainer Compose file. A separate production approval uses isolated macOS tests and operator evidence for the same commit. Check that approval before upgrading the server. Confirm third-party client access from outside the LAN and verify any ASUS forwarding changes on the router. [Production release procedure](PRODUCTION-RELEASE.md)

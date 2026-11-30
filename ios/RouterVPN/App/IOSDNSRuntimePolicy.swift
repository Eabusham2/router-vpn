import Foundation
import Network

struct IOSResolvedDNSPolicy: Hashable {
    let mode: String
    let type: String
    let host: String
    let port: Int
    let serverName: String
    let path: String

    var wireGuardCompatible: Bool {
        type == "udp" && port == 53 && (IPv4Address(host) != nil || IPv6Address(host) != nil)
    }
}

enum IOSDNSRuntimePolicy {
    static let modeIDs = ["home", "fastest", "custom", "dot", "doh", "doh3", "rescue"]
    private static let helperAssets: Set<String> = [
        "xray.json", "outer-xray.json", "sslocal.json", "middle-sing-box.json", "chain.env",
        "wg.conf", "wg-socks.conf", "awg.conf", "awg-socks.conf"
    ]
    private static let loopbackHosts: Set<String> = ["127.0.0.1", "::1", "localhost"]

    static func selectedProfile(in bundle: ClientBundle) -> RouterProfile? {
        let selected = bundle.selectedRouterID.trimmingCharacters(in: .whitespacesAndNewlines)
        if selected.isEmpty { return bundle.routerProfiles.count == 1 ? bundle.routerProfiles.first : nil }
        let matches = bundle.routerProfiles.filter { $0.id == selected }
        return matches.count == 1 ? matches[0] : nil
    }

    static func resolve(_ profile: RouterProfile) throws -> IOSResolvedDNSPolicy? {
        let values = profile.dnsUpstreams ?? []
        try IOSDNSUpstream.validate(values, parallel: profile.dnsParallel == true)
        if profile.dnsParallel == true, let first = values.first {
            guard profile.dnsMode == "custom", profile.dnsProtocol == first.transport, profile.dnsHost == first.host,
                  profile.dnsPort == first.port, (profile.dnsServerName ?? "") == (first.serverName ?? ""),
                  (profile.dnsPath ?? "") == (first.path ?? "") else {
                throw error("The selected resolver no longer matches the parallel DNS list. Save the DNS list again.")
            }
            return IOSResolvedDNSPolicy(mode: "custom", type: first.transport, host: first.host, port: first.port,
                                        serverName: first.serverName ?? "", path: first.path ?? "")
        }
        let mode = clean(profile.dnsMode).lowercased()
        guard !mode.isEmpty else { return nil }
        guard modeIDs.contains(mode) else { throw error("Unsupported iOS DNS policy \(mode).") }
        var type = "udp", host = "", port = 53, serverName = clean(profile.dnsServerName), path = clean(profile.dnsPath)
        switch mode {
        case "home":
            let home = try IOSHomeDNSPolicy.resolve(adGuardIPv4: profile.adGuardIPv4, adGuardIPv6: profile.adGuardIPv6,
                ipv6Mode: clean(profile.ipv6Mode), protocolName: clean(profile.dnsProtocol), host: clean(profile.dnsHost),
                port: profile.dnsPort ?? 0, serverName: serverName, path: path)
            type = home.type; host = home.host; port = home.port; serverName = home.serverName; path = home.path
        case "fastest":
            host = fastestHost(profile)
            guard !host.isEmpty else { throw error("Fastest DNS is selected but this node has no measured working resolver.") }
        case "custom":
            host = clean(profile.dnsHost); type = clean(profile.dnsProtocol).lowercased()
            if type.isEmpty { type = "udp" }
            guard ["udp", "tcp"].contains(type) else { throw error("Custom DNS accepts explicit UDP or TCP only.") }
            port = profile.dnsPort ?? 53
        case "dot": type = "tls"; host = clean(profile.dnsHost); port = profile.dnsPort ?? 853
        case "doh": type = "https"; host = clean(profile.dnsHost); port = profile.dnsPort ?? 443; if path.isEmpty { path = "/dns-query" }
        case "doh3": type = "h3"; host = clean(profile.dnsHost); port = profile.dnsPort ?? 443; if path.isEmpty { path = "/dns-query" }
        case "rescue":
            if let https = try IOSPairedRescueHTTPS.resolve(protocolName: clean(profile.dnsProtocol), host: clean(profile.dnsHost),
                port: profile.dnsPort ?? 0, serverName: serverName, path: path) {
                return IOSResolvedDNSPolicy(mode: mode, type: "https", host: https.host, port: https.port, serverName: https.serverName, path: https.path)
            }
            host = fastestHost(profile); if host.isEmpty { host = "1.1.1.1" }
        default: break
        }
        guard !host.isEmpty else { throw error("DNS policy \(mode) has no resolver host.") }
        guard (1...65535).contains(port) else { throw error("DNS policy \(mode) has an invalid port.") }
        if ["tls", "https", "h3"].contains(type) {
            if serverName.isEmpty, !isLiteralIP(host) { serverName = host }
            guard !serverName.isEmpty else { throw error("Encrypted DNS to an IP requires its TLS server name.") }
        }
        return IOSResolvedDNSPolicy(mode: mode, type: type, host: host, port: port, serverName: serverName, path: path)
    }

    static func requiresWireGuardLibbox(in bundle: ClientBundle) throws -> Bool {
        guard let profile = selectedProfile(in: bundle) else { throw error("Missing exact WireGuard node policy.") }
        let ipv6 = clean(profile.ipv6Mode).lowercased()
        guard ["", "on", "auto", "off"].contains(ipv6) else { throw error("Unknown saved IPv6 policy.") }
        let dns = try resolve(profile)
        let mtu = clean(profile.mtuPolicy).lowercased()
        guard ["", "auto", "default", "manual", "fixed"].contains(mtu) else { throw error("Unknown saved MTU policy.") }
        // Auto-MTU needs the process-owned TUN replacement and socket binding
        // callbacks. Preserve the exact WG/AWG mode and peer, not a protocol
        // fallback. Fixed/default MTU can still use the raw native adapter.
        let adaptiveMTU = (mtu.isEmpty || mtu == "auto") && profile.jumboTUN != true
        // The raw adapter cannot wrap a packet endpoint in an owned AES path.
        // IOSRuntimeSelector validates aliases and refuses standalone XOR first.
        let start = clean(profile.startLayer).lowercased()
        let layeredBase = !["", "off", "none", "disabled"].contains(start)
        return profile.dnsParallel == true || layeredBase || adaptiveMTU || dns?.wireGuardCompatible == false || profile.homeLANAccess == false || ipv6 == "off" || profile.daitaEnabled == true || profile.jumboTUN == true
    }

    static func validate(selection: IOSRuntimeSelection, in bundle: ClientBundle) throws {
        guard let profile = selectedProfile(in: bundle) else { throw error("The selected Router VPN profile is missing or ambiguous; another node's DNS policy was not substituted.") }
        guard profile.normalizedNodeKind == "router-vpn", let policy = try resolve(profile) else { return }
        if selection.engine == .wireGuard && (profile.dnsParallel == true || !policy.wireGuardCompatible) {
            throw error("\(policy.mode.uppercased()) DNS requires Libbox on iOS. The native WireGuard/AmneziaWG engine can only enforce plain IP DNS without pretending to provide TCP/DoT/DoH/DoH3 transport.")
        }
    }

    static func patch(_ source: ClientBundle) throws -> ClientBundle {
        guard let profile = selectedProfile(in: source) else { throw error("The selected Router VPN profile is missing or ambiguous; another node's DNS policy was not substituted.") }
        if profile.normalizedNodeKind == "router-vpn", let assets = source.profiles["shadowsocks"], assets["routervpn-ss-service.json"] != nil {
            let nested = profile.nodeProofID ?? ""
            let node = nested.isEmpty ? source.nodeProofID : nested
            guard node.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  source.nodeProofID.isEmpty || source.nodeProofID == node else {
                throw error("The configured SS source has no matching captured node identity.")
            }
            try IOSMultihopStartLayer.validateCapturedSSService(assets, node: node)
        }
        guard profile.normalizedNodeKind == "router-vpn", let policy = try resolve(profile) else { return source }
        var bundle = source
        var profiles = bundle.profiles
        if policy.wireGuardCompatible {
            for rawID in ["wg", "awg2-fast", "awg2-strong"] {
                let asset = rawID == "wg" ? "wg.conf" : "awg.conf"
                guard var native = profiles[rawID], let encoded = native[asset],
                      let data = Data(base64Encoded: encoded, options: []),
                      let text = String(data: data, encoding: .utf8) else { continue }
                native[asset] = Data(try patchWireGuard(text, policy: policy).utf8).base64EncodedString()
                profiles[rawID] = native
            }
        }
        let nativeIDs: Set<String> = ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq"]
        for rawID in Array(profiles.keys).filter({ !nativeIDs.contains($0) }) {
            guard var encodedFiles = profiles[rawID] else { continue }
            // The sidecar binds these exact original bytes, including DNS.
            // PacketTunnel applies the saved resolver to its runtime projection
            // after verifying the original source and captured node again.
            if rawID == "shadowsocks", encodedFiles["routervpn-ss-service.json"] != nil { continue }
            var nativeXray = false
            if encodedFiles["xray.json"] != nil && IOSNativeXrayProfile.modeIDs.contains(rawID) {
                var decoded: [String: Data] = [:]
                var valid = true, total = 0
                for (name, value) in encodedFiles {
                    guard value.utf8.count <= 6 * 1024 * 1024, let data = Data(base64Encoded: value, options: []), data.count <= 4 * 1024 * 1024 else { valid = false; break }
                    total += data.count
                    if total > 12 * 1024 * 1024 { valid = false; break }
                    decoded[name] = data
                }
                if valid, let composed = try? IOSNativeXrayProfile.compose(mode: rawID, files: decoded, homeDNS: profile.adGuardIPv4), let config = composed["sing-box.json"] {
                    encodedFiles["sing-box.json"] = config.base64EncodedString()
                    nativeXray = true
                }
            }
            var nativeSIP003 = false
            if rawID == IOSNativeSIP003Profile.modeID && encodedFiles["sslocal.json"] != nil {
                var decoded: [String: Data] = [:], valid = true
                var total = 0
                for (name, value) in encodedFiles {
                    guard value.utf8.count <= 6 * 1024 * 1024, let data = Data(base64Encoded: value, options: []), data.count <= 4 * 1024 * 1024 else { valid = false; break }
                    total += data.count; if total > 12 * 1024 * 1024 { valid = false; break }
                    decoded[name] = data
                }
                if valid, let composed = try? IOSNativeSIP003Profile.compose(files: decoded), let config = composed["sing-box.json"] {
                    encodedFiles["sing-box.json"] = config.base64EncodedString(); nativeSIP003 = true
                }
            }
            guard nativeXray || nativeSIP003 || isSelfContainedLibbox(encodedFiles), let encoded = encodedFiles["sing-box.json"],
                  let data = Data(base64Encoded: encoded, options: []), data.count <= 4 * 1024 * 1024 else { continue }
            var next = encodedFiles
            next["sing-box.json"] = try patchLibbox(data, policy: policy, profile: profile).base64EncodedString()
            if nativeSIP003 {
                var decoded: [String: Data] = [:]
                for (name, encoded) in next {
                    guard let data = Data(base64Encoded: encoded, options: []) else { throw error("Invalid native SIP003 asset.") }
                    decoded[name] = data
                }
                let compiled = try IOSNativeSIP003Profile.compose(files: decoded)
                next["sing-box.json"] = compiled["sing-box.json"]?.base64EncodedString()
            }
            profiles[rawID] = next
        }
        bundle.profiles = profiles
        return bundle
    }

    private static func patchWireGuard(_ text: String, policy: IOSResolvedDNSPolicy) throws -> String {
        var lines = text.components(separatedBy: .newlines)
        guard let start = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare("[Interface]") == .orderedSame }) else { throw error("WireGuard profile has no [Interface] section for DNS policy application.") }
        let end = ((start + 1)..<lines.count).first(where: { let value = lines[$0].trimmingCharacters(in: .whitespacesAndNewlines); return value.hasPrefix("[") && value.hasSuffix("]") }) ?? lines.count
        var dnsIndexes: [Int] = []
        if end > start + 1 { for index in (start + 1)..<end { let value = lines[index].trimmingCharacters(in: .whitespacesAndNewlines).lowercased(); if value.hasPrefix("dns") && value.contains("=") { dnsIndexes.append(index) } } }
        if let first = dnsIndexes.first { lines[first] = "DNS = \(policy.host)"; for index in dnsIndexes.dropFirst().reversed() { lines.remove(at: index) } }
        else { lines.insert("DNS = \(policy.host)", at: end) }
        return lines.joined(separator: "\n")
    }

    private static func patchLibbox(_ data: Data, policy: IOSResolvedDNSPolicy, profile: RouterProfile) throws -> Data {
        guard var root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw error("Libbox DNS patch requires a JSON object.") }
        let detour = try nativeDNSDetour(root, transport: policy.type)
        var server: [String: Any] = ["type": policy.type, "tag": "routervpn-selected-dns", "server": policy.host, "server_port": policy.port, "detour": detour]
        if ["tls", "https", "h3"].contains(policy.type) { server["tls"] = ["enabled": true, "server_name": policy.serverName] }
        if ["https", "h3"].contains(policy.type) { server["path"] = policy.path }

        var servers: [[String: Any]] = []
        if !isLiteralIP(policy.host) {
            let bootstrap = bootstrapHost(profile)
            servers.append([
                "type": "udp",
                "tag": "routervpn-bootstrap-dns",
                "server": bootstrap,
                "server_port": 53,
                "detour": try nativeDNSDetour(root, transport: "udp"),
            ])
            // sing-box 1.12+ new DNS transports require a domain_resolver for
            // hostname server addresses. The bootstrap DNS itself is a literal
            // IP and is detoured through the exact same non-direct VPN outbound,
            // so resolving an encrypted/custom resolver hostname cannot leak to
            // the underlay or recurse through itself.
            server["domain_resolver"] = "routervpn-bootstrap-dns"
        }
        servers.append(server)
        root["dns"] = ["servers": servers, "final": "routervpn-selected-dns"]

        var route = root["route"] as? [String: Any] ?? [:]
        var rules = route["rules"] as? [[String: Any]] ?? []
        rules.removeAll { ($0["action"] as? String) == "hijack-dns" || ($0["protocol"] as? String) == "dns" }
        rules.insert(["protocol": "dns", "action": "hijack-dns"], at: 0)
        route["rules"] = rules; root["route"] = route
        let patched = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        guard patched.count <= 4 * 1024 * 1024 else { throw error("DNS-patched Libbox profile exceeds 4 MiB.") }
        return patched
    }

    /// Split/MAX retains its real Hysteria2 datagram leg. Resolver traffic
    /// follows its actual transport; hostname bootstrap is also a UDP query.
    private static func nativeDNSDetour(_ root: [String: Any], transport: String) throws -> String {
        let final = try selectedDetour(root)
        let outbounds = root["outbounds"] as? [[String: Any]] ?? []
        guard outbounds.contains(where: { $0["type"] as? String == "routervpn-xray" && $0["tag"] as? String == final }),
              ["udp", "h3", "quic"].contains(transport) else { return final }
        let datagrams = outbounds.filter { $0["type"] as? String == "hysteria2" }
        guard !datagrams.isEmpty else { return final }
        guard datagrams.count == 1, let tag = datagrams[0]["tag"] as? String, !tag.isEmpty,
              let route = root["route"] as? [String: Any],
              let rules = route["rules"] as? [[String: Any]],
              rules.contains(where: {
                  Set($0.keys).isSubset(of: ["network", "action", "outbound"]) &&
                  $0["network"] as? String == "udp" && $0["outbound"] as? String == tag &&
                  ($0["action"] == nil || $0["action"] as? String == "route")
              }) else { throw error("Native Xray DNS has no unambiguous datagram route.") }
        return tag
    }

    private static func selectedDetour(_ root: [String: Any]) throws -> String {
        if let route = root["route"] as? [String: Any], let final = route["final"] as? String, !final.isEmpty {
            guard final != "direct" else { throw error("Libbox final route is direct; refusing DNS that could bypass the selected VPN exit.") }
            return final
        }
        for outbound in root["outbounds"] as? [[String: Any]] ?? [] { let tag = outbound["tag"] as? String ?? "", type = outbound["type"] as? String ?? ""; if !tag.isEmpty && type != "direct" { return tag } }
        throw error("Libbox profile has no non-direct outbound for selected DNS.")
    }

    private static func bootstrapHost(_ profile: RouterProfile) -> String {
        for candidate in [profile.fastestDNSHost, profile.adGuardIPv4, profile.adGuardIPv6, "1.1.1.1"] {
            let value = clean(candidate)
            if isLiteralIP(value) { return value }
        }
        return "1.1.1.1"
    }

    private static func isLiteralIP(_ value: String) -> Bool {
        IPv4Address(value) != nil || IPv6Address(value) != nil
    }

    private static func isSelfContainedLibbox(_ encoded: [String: String]) -> Bool {
        if helperAssets.contains(where: { encoded[$0] != nil }) { return false }
        guard let value = encoded["sing-box.json"], let data = Data(base64Encoded: value, options: []), let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
        for outbound in root["outbounds"] as? [[String: Any]] ?? [] { guard let server = outbound["server"] as? String else { continue }; if loopbackHosts.contains(server.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()) { return false } }
        return true
    }

    static func measuredUDPLatency(_ profile: RouterProfile, host: String) -> Double? {
        guard !host.isEmpty else { return nil }
        if let rows = profile.dnsResults, !rows.isEmpty {
            guard let result = rows.first(where: { $0.address.caseInsensitiveCompare(host) == .orderedSame }),
                  result.working, let value = result.latencyMs, value.isFinite, value > 0 else { return nil }
            return value
        }
        guard let fastest = profile.fastestDNSHost, fastest.caseInsensitiveCompare(host) == .orderedSame,
              let value = profile.fastestDNSLatencyMs, value.isFinite, value > 0 else { return nil }
        return value
    }

    private static func fastestHost(_ profile: RouterProfile) -> String {
        let saved = clean(profile.fastestDNSHost)
        if measuredUDPLatency(profile, host: saved) != nil { return saved }
        return (profile.dnsResults ?? []).filter { result in
            guard result.working, let latency = result.latencyMs else { return false }
            return latency.isFinite && latency > 0 && !result.address.isEmpty
        }.min(by: { $0.latencyMs! < $1.latencyMs! })?.address ?? ""
    }
    private static func clean(_ value: String?) -> String { (value ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
    private static func firstNonEmpty(_ values: String...) -> String { values.map { clean($0) }.first(where: { !$0.isEmpty }) ?? "" }
    private static func error(_ message: String) -> NSError { NSError(domain: "RouterVPN.IOSDNS", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }
}

import Foundation
import Network
import Libbox

enum RouterVPNExternalExitBuilder {
    static let ordinaryProtocols: Set<String> = ["wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "shadowsocks", "hysteria2", "openvpn"]
    /// Original standalone input, before the shared reverse compiler selects
    /// final-node DNS. Do not compile the entry as a complete standalone VPN:
    /// its saved Home DNS is not authority over the paired final's resolver.
    static func importedRouterSource(profile: [String: Any]) throws -> (config: String, capture: String) {
        guard profile["node_kind"] as? String == "external", profile["multihop_enabled"] as? Bool != true,
              let imported = profile["external"] as? [String: Any],
              let kind = imported["protocol"] as? String, ["wireguard", "amneziawg", "shadowsocks", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn"].contains(kind),
              let id = profile["id"] as? String, !id.isEmpty else { throw error("Imported Router entry lost its original standalone source.") }
        try IOSStartLayer.validateExternal(profile: profile)
        let expected = try publicLiteralIP(string(imported["expected_public_ip"]), label: "entry public proof IP")
        let transport = try customExit(external: imported, protocolName: kind)
        // Packet entries keep their captured native endpoint. Only the final
        // compiler adds the single VPN TUN and selects payload DNS.
        let packet = ["wireguard", "amneziawg", "openvpn"].contains(kind)
        let data = try rawConfiguration(external: imported, protocolName: kind,
                                        endpoints: packet ? [transport] : [],
                                        outbounds: packet ? [] : [transport])
        var original = profile
        let bootstrap = original.removeValue(forKey: "dns_bootstrap")
        var capture: [String: Any] = ["schema": 1, "exit_id": id, "protocol": kind,
                                      "expected_public_ip": expected, "profile": original]
        if let bootstrap {
            guard let value = bootstrap as? [String: Any], Set(value.keys) == ["server", "query"] else { throw error("Imported DNS capture is malformed.") }
            capture["dns_bootstrap"] = value
        }
        return (String(decoding: data, as: UTF8.self),
                String(decoding: try JSONSerialization.data(withJSONObject: capture, options: [.sortedKeys]), as: UTF8.self))
    }

    static func rawConfiguration(external: [String: Any], protocolName: String,
                                         endpoints: [[String: Any]], outbounds: [[String: Any]]) throws -> Data {
        let mtu = externalMTU(external: external, protocolName: protocolName)
        let tun: [String: Any] = [
            "type": "tun", "tag": "tun-in",
            "address": ["172.29.94.1/30", "fd29:94::1/126"],
            "mtu": mtu, "auto_route": true, "strict_route": true, "stack": "system"
        ]
        let route: [String: Any] = [
            "rules": [["protocol": "dns", "action": "hijack-dns"]],
            "final": "custom-exit", "auto_detect_interface": true
        ]
        let config: [String: Any] = [
            "log": ["level": "warn", "timestamp": true],
            "inbounds": [tun], "endpoints": endpoints, "outbounds": outbounds, "route": route
        ]
        let data = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])
        guard !data.isEmpty, data.count <= 4 * 1024 * 1024 else { throw error("iOS external Libbox config exceeds safety limit.") }
        return data
    }

    static func customExit(external: [String: Any], protocolName: String) throws -> [String: Any] {
        switch protocolName {
        case "openvpn":
            guard let ovpn = external["openvpn"] as? [String: Any], let config = ovpn["config"] as? String else { throw error("OpenVPN inline configuration is missing.") }
            // Do not trim secrets or use a separate process/Go runtime. The
            // resulting endpoint still routes only through the owned Libbox TUN.
            var failure: NSError?
            let encoded = LibboxRouterOpenVPNEndpoint(config, ovpn["username"] as? String ?? "", ovpn["password"] as? String ?? "", "custom-exit", "", &failure)
            if let failure { throw failure }
            guard let data = encoded.data(using: .utf8),
                  let endpoint = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  endpoint["type"] as? String == "openvpn-client", endpoint["system"] as? Bool == false,
                  endpoint["tag"] as? String == "custom-exit", endpoint["detour"] == nil else { throw error("OpenVPN native compiler returned an invalid owned endpoint.") }
            return endpoint
        case "wireguard", "amneziawg":
            guard let wg = external[protocolName] as? [String: Any] else { throw error("External \(protocolName) block is missing.") }
            let endpoint = string(wg["endpoint"])
            let (server, port) = try literalEndpoint(endpoint, defaultPort: 51820)
            let addresses = strings(wg["addresses"]), allowed = strings(wg["allowed_ips"])
            let privateKey = string(wg["private_key"]), publicKey = string(wg["peer_public_key"])
            guard !addresses.isEmpty, !allowed.isEmpty, !privateKey.isEmpty, !publicKey.isEmpty else { throw error("External WireGuard credentials/routes are incomplete.") }
            var peer: [String: Any] = ["address": server, "port": port, "public_key": publicKey, "allowed_ips": allowed]
            let psk = string(wg["preshared_key"]); if !psk.isEmpty { peer["pre_shared_key"] = psk }
            if let keepalive = wg["persistent_keepalive_interval"] { peer["persistent_keepalive_interval"] = keepalive }
            var value: [String: Any] = ["type": protocolName == "amneziawg" ? "routervpn-amneziawg" : "wireguard", "tag": "custom-exit", "address": addresses, "private_key": privateKey, "peers": [peer]]
            let mtu = int(wg["mtu"]); if mtu >= 1280 && mtu <= 9000 { value["mtu"] = mtu }
            if protocolName == "amneziawg" {
                // The shared compiler validates all eleven exact strings,
                // including header ranges, S4 padding and imported keepalive.
                // Never turn an imported policy into a Fast/Strong preset.
                guard let parameters = wg["parameters"] as? [String: String] else { throw error("External AmneziaWG parameters are missing or not strings.") }
                value["amnezia"] = parameters
                if value["mtu"] == nil { value["mtu"] = 1280 }
            }
            return value
        case "socks5":
            guard let socks = external["socks5"] as? [String: Any] else { throw error("External SOCKS5 block is missing.") }
            let server = try literalServer(string(socks["host"]), label: "SOCKS5 server"), port = try port(socks["port"])
            var value: [String: Any] = ["type": "socks", "tag": "custom-exit", "server": server, "server_port": port, "version": "5"]
            let user = socks["username"] as? String ?? "", pass = socks["password"] as? String ?? ""
            guard user.isEmpty == pass.isEmpty else { throw error("External SOCKS5 username/password must be supplied together.") }
            if !user.isEmpty { value["username"] = user; value["password"] = pass }
            return value
        case "http-connect", "https-connect":
            let secure = protocolName == "https-connect"
            let key = secure ? "https_connect" : "http_connect"
            guard let proxy = external[key] as? [String: Any] else { throw error("External \(secure ? "HTTPS" : "HTTP") CONNECT block is missing.") }
            let server = try literalServer(string(proxy["host"]), label: "\(secure ? "HTTPS" : "HTTP") CONNECT server"), p = try port(proxy["port"])
            let user = proxy["username"] as? String ?? "", pass = proxy["password"] as? String ?? ""
            guard user.isEmpty == pass.isEmpty else { throw error("External CONNECT username/password must be supplied together.") }
            var value: [String: Any] = ["type": "http", "tag": "custom-exit", "server": server, "server_port": p]
            if !user.isEmpty { value["username"] = user; value["password"] = pass }
            let sni = string(proxy["tls_server_name"])
            if secure {
                guard safeHostname(sni) else { throw error("External HTTPS CONNECT requires a safe TLS server name for certificate verification.") }
                value["tls"] = ["enabled": true, "server_name": sni]
            } else if !sni.isEmpty {
                throw error("Plain HTTP CONNECT cannot carry TLS metadata; use HTTPS CONNECT instead.")
            }
            return value
        case "shadowsocks":
            guard let ss = external["shadowsocks"] as? [String: Any] else { throw error("External Shadowsocks block is missing.") }
            let server = try literalServer(string(ss["server"]), label: "Shadowsocks server"), p = try port(ss["port"])
            let method = string(ss["method"]).lowercased(), password = ss["password"] as? String ?? ""
            let allowed = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"]
            guard allowed.contains(method), !password.isEmpty else { throw error("External Shadowsocks method/password is invalid.") }
            return ["type": "shadowsocks", "tag": "custom-exit", "server": server, "server_port": p, "method": method, "password": password]
        case "hysteria2":
            guard let hy = external["hysteria2"] as? [String: Any] else { throw error("External Hysteria2 block is missing.") }
            let server = try literalServer(string(hy["server"]), label: "Hysteria2 server"), p = try port(hy["port"])
            let password = hy["password"] as? String ?? "", sni = string(hy["tls_server_name"])
            guard !password.isEmpty, safeHostname(sni) else { throw error("External Hysteria2 password/TLS server name is invalid.") }
            return ["type": "hysteria2", "tag": "custom-exit", "server": server, "server_port": p, "password": password, "tls": ["enabled": true, "server_name": sni]]
        default: throw error("Unsupported external protocol.")
        }
    }

    static func externalMTU(external: [String: Any], protocolName: String) -> Int {
        if ["wireguard", "amneziawg"].contains(protocolName), let wg = external[protocolName] as? [String: Any] { let value = int(wg["mtu"]); if value >= 1280 && value <= 9000 { return value } }
        return 1280
    }
    static func literalEndpoint(_ value: String, defaultPort: Int) throws -> (String, Int) {
        let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("[") , let close = text.firstIndex(of: "]") {
            let host = String(text[text.index(after: text.startIndex)..<close]); let rest = text[text.index(after: close)...]
            let p = rest.hasPrefix(":") ? Int(rest.dropFirst()) ?? 0 : defaultPort
            return (try literalServer(host, label: "WireGuard server"), try port(p))
        }
        if let colon = text.lastIndex(of: ":"), !text[..<colon].contains(":") {
            let host = String(text[..<colon]), p = Int(text[text.index(after: colon)...]) ?? 0
            return (try literalServer(host, label: "WireGuard server"), try port(p))
        }
        return (try literalServer(text, label: "WireGuard server"), defaultPort)
    }
    static func literalServer(_ value: String, label: String) throws -> String {
        let text = value.trimmingCharacters(in: CharacterSet(charactersIn: " []\t\r\n"))
        guard IPv4Address(text) != nil || IPv6Address(text) != nil else { throw error("\(label) must be a literal IP so setup cannot leak pre-tunnel DNS.") }
        return text
    }
    static func publicLiteralIP(_ value: String, label: String) throws -> String {
        let text = try literalServer(value, label: label)
        if let ip = IPv4Address(text) { let b = [UInt8](ip.rawValue); guard b.count == 4 else { throw error("Invalid \(label).") }; let privateIP = b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || b[0] >= 224 || b == [0,0,0,0]; guard !privateIP else { throw error("\(label) must be public.") }; return text }
        if let ip = IPv6Address(text) { let b = [UInt8](ip.rawValue); guard b.count == 16 else { throw error("Invalid \(label).") }; let allZero = b.allSatisfy { $0 == 0 }, loopback = b.dropLast().allSatisfy { $0 == 0 } && b.last == 1, ula = (b[0] & 0xfe) == 0xfc, linkLocal = b[0] == 0xfe && (b[1] & 0xc0) == 0x80, multicast = b[0] == 0xff; guard !(allZero || loopback || ula || linkLocal || multicast) else { throw error("\(label) must be public.") }; return text }
        throw error("Invalid \(label).")
    }
    static func port(_ value: Any?) throws -> Int { let p = int(value); guard p >= 1 && p <= 65535 else { throw error("External server port is invalid.") }; return p }
    static func int(_ value: Any?) -> Int { if let i = value as? Int { return i }; if let n = value as? NSNumber { return n.intValue }; if let s = value as? String { return Int(s) ?? 0 }; return 0 }
    static func string(_ value: Any?) -> String { (value as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines) }
    static func strings(_ value: Any?) -> [String] { (value as? [String] ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty } }
    static func safeHostname(_ value: String) -> Bool { !value.isEmpty && value.count <= 253 && value.range(of: "^[A-Za-z0-9.-]+$", options: .regularExpression) != nil && !value.hasPrefix(".") && !value.hasSuffix(".") }
    static func error(_ message: String) -> NSError { NSError(domain: "RouterVPN.ExternalExit", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }
}

import Foundation
import CoreFoundation
#if canImport(Libbox)
import Libbox
#endif
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

enum IOSPairedExit {
    /// Accept only a public literal reported by the retained tunnel witness.
    static func accepts(_ address: String) -> Bool {
        guard !address.isEmpty, address.utf8.count <= 45, !address.utf8.contains(0) else { return false }
        let ipv6 = address.contains(":")
        let family = ipv6 ? AF_INET6 : AF_INET
        var bytes = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
        guard inet_pton(family, address, &bytes) == 1 else { return false }
        if ipv6 {
            guard bytes[0] & 0xe0 == 0x20 else { return false }
        } else {
            guard bytes[0] != 0, bytes[0] != 10, bytes[0] != 127, bytes[0] < 224,
                  !(bytes[0] == 169 && bytes[1] == 254), !(bytes[0] == 172 && (16...31).contains(bytes[1])),
                  !(bytes[0] == 192 && bytes[1] == 168), !(bytes[0] == 100 && (64...127).contains(bytes[1])) else { return false }
        }
        return true
    }
}

enum IOSOrderedLastBounds {
    static let ordinary = 16 * 1024
    static let maximum = 512 * 1024

    static func record(registered: Bool, members: Int) -> Int {
        guard registered, (9...96).contains(members) else { return ordinary }
        return min(64 * 1024, max(ordinary, 1024 + 640 * members))
    }

    static func envelope(_ recordLimit: Int) -> Int {
        recordLimit > ordinary ? 4096 + 2 * recordLimit : 20 * 1024
    }

    // Storage and the incoming provider message have no live owner. An
    // extended byte allowance only permits the original native Last replay.
    static func stored(_ raw: String) -> Bool {
        let size = raw.utf8.count
        guard size > 0, size <= maximum else { return false }
        #if canImport(Libbox)
        return size <= Int(LibboxRouterNodeChainStoredLastLimit(raw))
        #else
        if size <= ordinary { return true }
        guard let frame = try? JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any],
              let descriptor = frame["descriptor"] as? [String: Any],
              let schema = descriptor["schema"] as? Int, let suffix = descriptor["members"] as? [[String: Any]],
              (8...95).contains(suffix.count) else { return false }
        let registered = schema == 8 && descriptor["external_final"] is [String: Any] ||
            schema == 6 && registeredPrivateSuffix(descriptor, suffix)
        return size <= record(registered: registered, members: suffix.count + 1)
        #endif
    }

    private static func registeredPrivateSuffix(_ descriptor: [String: Any], _ suffix: [[String: Any]]) -> Bool {
        let memberFields = Set(["position","profile_id","node_id","mode","start_layer"])
        let publicFields = memberFields.union(["node_kind","proof_kind","source_sha256","expected_public_ip"])
        func proof(_ value: Any?) -> Bool {
            guard let raw = value as? String, raw.utf8.count == 64 else { return false }
            return raw.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
        let descriptorFields = Set(["schema","entry_id","entry_node_id","entry_mode","source_sha256","dns_policy_sha256","members"])
        guard Set(descriptor.keys) == descriptorFields, let entry = descriptor["entry_mode"] as? String,
              ["wg","awg2-fast","awg2-strong"].contains(entry), let entryID = descriptor["entry_id"] as? String, !entryID.isEmpty,
              let entryNode = descriptor["entry_node_id"] as? String, proof(entryNode),
              proof(descriptor["source_sha256"]), proof(descriptor["dns_policy_sha256"]), let last = suffix.last,
              Set(last.keys) == memberFields, let paired = last["node_id"] as? String, proof(paired), paired != entryNode else { return false }
        var ids: Set<String> = [entryID], sources = Set<String>()
        for (offset, row) in suffix.enumerated() {
            guard row["position"] as? Int == offset + 1, row["mode"] as? String == "shadowsocks",
                  row["start_layer"] as? String == "off", let id = row["profile_id"] as? String,
                  !id.isEmpty, ids.insert(id).inserted else { return false }
            if offset == suffix.count - 1 { continue }
            guard Set(row.keys) == publicFields, row["node_id"] as? String == "", row["node_kind"] as? String == "external",
                  row["proof_kind"] as? String == "public-path", let digest = row["source_sha256"] as? String,
                  proof(digest),
                  sources.insert(digest).inserted, let address = row["expected_public_ip"] as? String, !address.utf8.contains(0) else { return false }
            var v4 = in_addr(), v6 = in6_addr()
            guard inet_pton(AF_INET, address, &v4) == 1 || inet_pton(AF_INET6, address, &v6) == 1 else { return false }
        }
        return true
    }

    static func envelope(forStored raw: String?) -> Int {
        guard let raw, raw.utf8.count > ordinary, stored(raw) else { return envelope(ordinary) }
        return envelope(raw.utf8.count)
    }
}

enum IOSCustomPresetName {
    static func suffix(in mode: String) -> String? {
        // A name starting with a combining mark can share a grapheme with the colon.
        let prefix = "custom:".unicodeScalars
        let scalars = mode.unicodeScalars
        guard String(scalars.prefix(prefix.count)).lowercased() == "custom:" else { return nil }
        return String(scalars.dropFirst(prefix.count))
    }

    static func index(of name: String, in names: [String]) throws -> Int? {
        let matches = names.indices.filter { names[$0].utf8.elementsEqual(name.utf8) }
        guard matches.count <= 1 else { throw issue("More than one CUSTOM preset uses the exact same name.") }
        return matches.first
    }

    static func requireFreeName(_ name: String, in names: [String], excluding original: Int? = nil) throws {
        guard !names.indices.contains(where: { $0 != original && names[$0].caseInsensitiveCompare(name) == .orderedSame }) else {
            throw issue("A CUSTOM preset already uses that name. Edit that preset or choose a different name.")
        }
    }

    static func issue(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.CustomPreset", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }

    static func normalized(_ value: String) -> String? {
        let name = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.unicodeScalars.count <= 64,
              name.unicodeScalars.allSatisfy({ $0.value >= 0x20 && !(0x7f...0x9f).contains($0.value) })
        else { return nil }
        return name
    }
}

struct VPNMode: Identifiable, Codable, Hashable {
    let id: String
    let name: String
    let protection: String
    let pingMinMs: Double
    let pingMaxMs: Double
    let trafficMinPct: Double
    let trafficMaxPct: Double
    let speedLossMinPct: Double
    let speedLossMaxPct: Double
    let daitaSupported: Bool?
    let jumboSupported: Bool?

    enum CodingKeys: String, CodingKey {
        case id, name, protection
        case pingMinMs = "ping_min_ms", pingMaxMs = "ping_max_ms"
        case trafficMinPct = "traffic_min_pct", trafficMaxPct = "traffic_max_pct"
        case speedLossMinPct = "speed_loss_min_pct", speedLossMaxPct = "speed_loss_max_pct"
        case daitaSupported = "daita_supported", jumboSupported = "jumbo_supported"
    }
}

struct LogicalMode: Identifiable, Codable, Hashable {
    let id: String
    let name: String
    let description: String
    let baseSelector: Bool
    let fallback: Bool
    let variants: [String: String]

    enum CodingKeys: String, CodingKey {
        case id, name, description, fallback, variants
        case baseSelector = "base_selector"
    }
}

struct DNSBenchmarkResult: Codable, Hashable {
    var name: String
    var address: String
    var family: String?
    var latencyMs: Double?
    var working: Bool

    enum CodingKeys: String, CodingKey {
        case name, address, family, working
        case latencyMs = "latency_ms"
    }
}

/// An explicit resolver used only to look up a selected DNS hostname. Its
/// literal transport and query options stay together in saved node policy.
struct ExternalDNSBootstrap: Codable, Hashable {
    var server: Server
    var query: Query

    struct Server: Codable, Hashable {
        var type: String
        var tag: String = "external-dns-bootstrap"
        var server: String
        var serverPort: Int
        var detour: String = "custom-exit"
        var tls: TLS? = nil
        var path: String? = nil
        enum CodingKeys: String, CodingKey {
            case type, tag, server, detour, tls, path
            case serverPort = "server_port"
        }
        init(type: String, server: String, serverPort: Int) {
            self.type = type; self.server = server; self.serverPort = serverPort
        }
        init(from decoder: Decoder) throws {
            try ExternalDNSBootstrap.only(decoder, ["type", "tag", "server", "server_port", "detour", "tls", "path"])
            let c = try decoder.container(keyedBy: CodingKeys.self)
            type = try c.decode(String.self, forKey: .type); tag = try c.decode(String.self, forKey: .tag)
            server = try c.decode(String.self, forKey: .server); serverPort = try c.decode(Int.self, forKey: .serverPort)
            detour = try c.decode(String.self, forKey: .detour)
            tls = try c.decodeIfPresent(TLS.self, forKey: .tls); path = try c.decodeIfPresent(String.self, forKey: .path)
        }
    }
    struct TLS: Codable, Hashable {
        var enabled: Bool = true
        var serverName: String
        enum CodingKeys: String, CodingKey { case enabled; case serverName = "server_name" }
        init(serverName: String) { self.serverName = serverName }
        init(from decoder: Decoder) throws {
            try ExternalDNSBootstrap.only(decoder, ["enabled", "server_name"])
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try c.decode(Bool.self, forKey: .enabled); serverName = try c.decode(String.self, forKey: .serverName)
        }
    }
    struct Query: Codable, Hashable {
        var server: String = "external-dns-bootstrap"
        var strategy: String? = nil
        var timeout: String? = nil
        var disableCache: Bool? = nil
        var disableOptimisticCache: Bool? = nil
        var rewriteTTL: UInt32? = nil
        var clientSubnet: String? = nil
        enum CodingKeys: String, CodingKey {
            case server, strategy, timeout
            case disableCache = "disable_cache", disableOptimisticCache = "disable_optimistic_cache"
            case rewriteTTL = "rewrite_ttl", clientSubnet = "client_subnet"
        }
        init() {}
        init(from decoder: Decoder) throws {
            try ExternalDNSBootstrap.only(decoder, ["server", "strategy", "timeout", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "client_subnet"])
            let c = try decoder.container(keyedBy: CodingKeys.self)
            server = try c.decode(String.self, forKey: .server)
            strategy = try c.decodeIfPresent(String.self, forKey: .strategy); timeout = try c.decodeIfPresent(String.self, forKey: .timeout)
            disableCache = try c.decodeIfPresent(Bool.self, forKey: .disableCache)
            disableOptimisticCache = try c.decodeIfPresent(Bool.self, forKey: .disableOptimisticCache)
            rewriteTTL = try c.decodeIfPresent(UInt32.self, forKey: .rewriteTTL)
            clientSubnet = try c.decodeIfPresent(String.self, forKey: .clientSubnet)
        }
    }
    init(server: Server, query: Query = Query()) { self.server = server; self.query = query }
    init(from decoder: Decoder) throws {
        try Self.only(decoder, ["server", "query"])
        let c = try decoder.container(keyedBy: CodingKeys.self)
        server = try c.decode(Server.self, forKey: .server); query = try c.decode(Query.self, forKey: .query)
    }
    private enum CodingKeys: String, CodingKey { case server, query }
    private struct Key: CodingKey {
        var stringValue: String
        var intValue: Int? { nil }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { return nil }
    }
    private static func only(_ decoder: Decoder, _ allowed: Set<String>) throws {
        let keys = try decoder.container(keyedBy: Key.self).allKeys.map(\.stringValue)
        guard Set(keys).isSubset(of: allowed) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "DNS bootstrap contains an unknown transport or query owner."))
        }
    }
}

struct ExternalWireGuardConfig: Codable, Hashable {
    var privateKey: String
    var addresses: [String]
    var peerPublicKey: String
    var presharedKey: String?
    var endpoint: String
    var allowedIPs: [String]
    var dns: [String]?
    var mtu: Int?
    var persistentKeepaliveInterval: Int?

    enum CodingKeys: String, CodingKey {
        case addresses, endpoint, dns, mtu
        case privateKey = "private_key"
        case peerPublicKey = "peer_public_key"
        case presharedKey = "preshared_key"
        case allowedIPs = "allowed_ips"
        case persistentKeepaliveInterval = "persistent_keepalive_interval"
    }
}

struct ExternalAmneziaWGConfig: Codable, Hashable {
    var privateKey: String
    var addresses: [String]
    var peerPublicKey: String
    var presharedKey: String?
    var endpoint: String
    var allowedIPs: [String]
    var dns: [String]?
    var mtu: Int?
    var persistentKeepaliveInterval: Int?
    var parameters: [String: String]

    enum CodingKeys: String, CodingKey {
        case addresses, endpoint, dns, mtu, parameters
        case privateKey = "private_key"
        case peerPublicKey = "peer_public_key"
        case presharedKey = "preshared_key"
        case allowedIPs = "allowed_ips"
        case persistentKeepaliveInterval = "persistent_keepalive_interval"
    }
}

struct ExternalOpenVPNConfig: Codable, Hashable {
    var config: String
    var username: String?
    var password: String?
}

struct ExternalShadowsocksConfig: Codable, Hashable {
    var server: String
    var port: Int
    var method: String
    var password: String
}

/// A node-owned HTTPS response target. The literal destination remains the
/// imported external server; the optional name only verifies its TLS cert.
struct ExternalResponseProbe: Codable, Hashable {
    var url: String
    var serverName: String?

    init(url: String, serverName: String? = nil) {
        self.url = url
        self.serverName = serverName
    }

    init(from decoder: Decoder) throws {
        let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
        let keys = Set(raw.allKeys.map(\.stringValue))
        guard keys.contains("url"), keys.isSubset(of: ["url", "server_name"]) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "A response endpoint accepts only its HTTPS URL and optional certificate name."))
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        url = try c.decode(String.self, forKey: .url)
        serverName = c.contains(.serverName) ? try c.decode(String.self, forKey: .serverName) : nil
    }

    enum CodingKeys: String, CodingKey {
        case url
        case serverName = "server_name"
    }
}

struct ExternalSOCKS5Config: Codable, Hashable {
    var host: String
    var port: Int
    var username: String?
    var password: String?
}

struct ExternalHTTPConnectConfig: Codable, Hashable {
    var host: String
    var port: Int
    var username: String?
    var password: String?
    var tlsServerName: String?

    enum CodingKeys: String, CodingKey {
        case host, port, username, password
        case tlsServerName = "tls_server_name"
    }
}

struct ExternalHysteria2Config: Codable, Hashable {
    var server: String
    var port: Int
    var password: String
    var tlsServerName: String

    enum CodingKeys: String, CodingKey {
        case server, port, password
        case tlsServerName = "tls_server_name"
    }
}

struct ExternalTorBridgeConfig: Codable, Hashable {
    var transport: String?
    var bridges: [String]
    var socksPort: Int?
    enum CodingKeys: String, CodingKey {
        case transport, bridges
        case socksPort = "socks_port"
    }
}

private struct ExternalLayerKey: CodingKey {
    let stringValue: String
    let intValue: Int? = nil
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { return nil }
}

/// Provisioned credentials remain in the private node. Connection profiles
/// capture only the separately selected Start Layer mode.
struct ExternalStartLayerTransport: Codable, Hashable {
    var type: String
    var tag: String
    var server: String
    var serverPort: Int
    var method: String
    var password: String

    enum CodingKeys: String, CodingKey, CaseIterable {
        case type, tag, server, method, password
        case serverPort = "server_port"
    }
    init(from decoder: Decoder) throws {
        let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
        guard Set(raw.allKeys.map(\.stringValue)) == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "External Start Layer transport requires its exact provisioned fields."))
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        type = try c.decode(String.self, forKey: .type); tag = try c.decode(String.self, forKey: .tag)
        server = try c.decode(String.self, forKey: .server); serverPort = try c.decode(Int.self, forKey: .serverPort)
        method = try c.decode(String.self, forKey: .method); password = try c.decode(String.self, forKey: .password)
    }
}

struct ExternalStartLayer: Codable, Hashable {
    var mode: String
    var api: String
    var transport: ExternalStartLayerTransport
    enum CodingKeys: String, CodingKey, CaseIterable { case mode, api, transport }
    init(from decoder: Decoder) throws {
        let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
        guard Set(raw.allKeys.map(\.stringValue)) == Set(CodingKeys.allCases.map(\.rawValue)) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "External Start Layer requires mode, API and transport together."))
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(String.self, forKey: .mode); api = try c.decode(String.self, forKey: .api)
        transport = try c.decode(ExternalStartLayerTransport.self, forKey: .transport)
    }
}

struct ExternalStartLayerUpdate {
    let expectedMode: String
    let mode: String
    let layer: ExternalStartLayer?
}

/// Public identity of the independently provisioned client peer on the entry
/// server. Its private key and preshared key never belong in a client bundle.
struct ExternalServerPeer: Codable, Hashable {
    var publicKey: String
    var addresses: [String]
    var mtu: Int
    var persistentKeepaliveInterval: Int?

    enum CodingKeys: String, CodingKey, CaseIterable {
        case addresses, mtu
        case publicKey = "public_key"
        case persistentKeepaliveInterval = "persistent_keepalive_interval"
    }
    init(from decoder: Decoder) throws {
        let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
        let keys = Set(raw.allKeys.map(\.stringValue))
        guard Set(["public_key", "addresses", "mtu"]).isSubset(of: keys),
              keys.isSubset(of: Set(CodingKeys.allCases.map(\.rawValue))) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Server peer accepts only its public key, addresses, MTU and optional keepalive."))
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        publicKey = try c.decode(String.self, forKey: .publicKey)
        addresses = try c.decode([String].self, forKey: .addresses)
        mtu = try c.decode(Int.self, forKey: .mtu)
        persistentKeepaliveInterval = c.contains(.persistentKeepaliveInterval) ? try c.decode(Int.self, forKey: .persistentKeepaliveInterval) : nil
        guard let key = Data(base64Encoded: publicKey), key.count == 32, key.base64EncodedString() == publicKey,
              (1...2).contains(addresses.count), addresses.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 }),
              (1280...9000).contains(mtu), (0...65535).contains(persistentKeepaliveInterval ?? 0) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Server peer requires a canonical public key, assigned addresses and explicit valid MTU."))
        }
        // The shared native compiler proves distinct X25519 identities and
        // canonical, disjoint assigned addresses before save or connection.
    }
}

struct ExternalServerPeerUpdate {
    let peer: ExternalServerPeer?
}

/// Opaque typed JSON retains every provisioned transport field for the native
/// validator. Unknown transport fields are never silently discarded by Codable.
indirect enum ExternalOpenVPNJSON: Codable, Hashable {
    case string(String), number(Double), bool(Bool), array([ExternalOpenVPNJSON]), object([String: ExternalOpenVPNJSON]), null
    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let value = try? c.decode(Bool.self) { self = .bool(value) }
        else if let value = try? c.decode(String.self) { self = .string(value) }
        else if let value = try? c.decode(Double.self), value.isFinite { self = .number(value) }
        else if let value = try? c.decode([ExternalOpenVPNJSON].self) { self = .array(value) }
        else { self = .object(try c.decode([String: ExternalOpenVPNJSON].self)) }
    }
    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let value): try c.encode(value)
        case .number(let value): try c.encode(value)
        case .bool(let value): try c.encode(value)
        case .array(let value): try c.encode(value)
        case .object(let value): try c.encode(value)
        case .null: try c.encodeNil()
        }
    }
}

struct ExternalOpenVPNPairing: Codable, Hashable {
    struct Server: Codable, Hashable {
        let pairingPublicKey: String
        let transport: [String: ExternalOpenVPNJSON]
        let providerIdentity: [String: String]
        enum CodingKeys: String, CodingKey { case pairingPublicKey = "pairing_public_key", transport, providerIdentity = "provider_identity" }
        init(from decoder: Decoder) throws {
            let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
            guard Set(raw.allKeys.map(\.stringValue)) == ["pairing_public_key", "transport", "provider_identity"] else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN server descriptor contains unowned fields."))
            }
            let c = try decoder.container(keyedBy: CodingKeys.self)
            pairingPublicKey = try c.decode(String.self, forKey: .pairingPublicKey)
            transport = try c.decode([String: ExternalOpenVPNJSON].self, forKey: .transport)
            providerIdentity = try c.decode([String: String].self, forKey: .providerIdentity)
            guard !providerIdentity.isEmpty, Set(providerIdentity.keys).isSubset(of: ["public_key_sha256", "common_name", "username"]) else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN server provider identity must not contain its secrets."))
            }
        }
    }
    let privateKey: String
    let server: Server
    enum CodingKeys: String, CodingKey { case privateKey = "private_key", server }
    init(from decoder: Decoder) throws {
        let raw = try decoder.container(keyedBy: ExternalLayerKey.self)
        guard Set(raw.allKeys.map(\.stringValue)) == ["private_key", "server"] else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN pairing contains unowned fields."))
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        privateKey = try c.decode(String.self, forKey: .privateKey)
        server = try c.decode(Server.self, forKey: .server)
        for value in [privateKey, server.pairingPublicKey] {
            guard let key = Data(base64Encoded: value), key.count == 32, key.base64EncodedString() == value else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN pairing keys require canonical 32-byte Base64."))
            }
        }
    }
}

struct ExternalOpenVPNPairingUpdate {
    let pairing: ExternalOpenVPNPairing?
}

struct ExternalOpenVPNResponseProbesUpdate {
    let probes: [String: ExternalResponseProbe]?
}

struct ExternalOpenVPNStartLayersUpdate {
    let layers: [String: ExternalStartLayer]?
}

struct ExternalNodeConfig: Codable, Hashable {
    var protocolName: String
    var expectedPublicIP: String
    var wireGuard: ExternalWireGuardConfig?
    var amneziaWG: ExternalAmneziaWGConfig?
    var openVPN: ExternalOpenVPNConfig?
    var shadowsocks: ExternalShadowsocksConfig?
    var socks5: ExternalSOCKS5Config?
    var httpConnect: ExternalHTTPConnectConfig?
    var httpsConnect: ExternalHTTPConnectConfig?
    var hysteria2: ExternalHysteria2Config?
    var torBridge: ExternalTorBridgeConfig?
    var responseProbe: ExternalResponseProbe?
    var startLayer: ExternalStartLayer?
    var serverPeer: ExternalServerPeer?
    var openVPNPairing: ExternalOpenVPNPairing?
    var openVPNResponseProbes: [String: ExternalResponseProbe]?
    var openVPNStartLayers: [String: ExternalStartLayer]?

    static let packetProtocols: Set<String> = ["wireguard", "amneziawg"]
    static let serverExecutionProtocols: Set<String> = ["wireguard", "amneziawg", "shadowsocks", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn"]
    var packetConfiguration: ExternalWireGuardConfig? {
        if protocolName == "wireguard" { return wireGuard }
        guard protocolName == "amneziawg", let value = amneziaWG else { return nil }
        return ExternalWireGuardConfig(privateKey: value.privateKey, addresses: value.addresses, peerPublicKey: value.peerPublicKey,
            presharedKey: value.presharedKey, endpoint: value.endpoint, allowedIPs: value.allowedIPs, dns: value.dns,
            mtu: value.mtu, persistentKeepaliveInterval: value.persistentKeepaliveInterval)
    }
    var packetEndpoint: (host: String, port: Int)? {
        guard let text = packetConfiguration?.endpoint, !text.isEmpty,
              text == text.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        let host: String, portText: String
        if text.hasPrefix("[") {
            guard let end = text.firstIndex(of: "]") else { return nil }
            host = String(text[text.index(after: text.startIndex)..<end])
            let suffix = String(text[text.index(after: end)...])
            guard suffix.isEmpty || suffix.hasPrefix(":") else { return nil }
            portText = suffix.isEmpty ? "51820" : String(suffix.dropFirst())
        } else if text.filter({ $0 == ":" }).count == 1, let colon = text.firstIndex(of: ":") {
            host = String(text[..<colon]); portText = String(text[text.index(after: colon)...])
        } else { host = text; portText = "51820" }
        guard !host.isEmpty, host.rangeOfCharacter(from: CharacterSet.whitespacesAndNewlines.union(.controlCharacters).union(CharacterSet(charactersIn: "[]/%?#@"))) == nil,
              let port = Int(portText), (1...65535).contains(port) else { return nil }
        return (host, port)
    }
    var serverExecutionHost: String? {
        switch protocolName {
        case "wireguard", "amneziawg": return packetEndpoint?.host
        case "shadowsocks": return shadowsocks?.server
        case "hysteria2": return hysteria2?.server
        case "socks5": return socks5?.host
        case "http-connect": return httpConnect?.host
        case "https-connect": return httpsConnect?.host
        default: return nil
        }
    }
    var authenticatedServerExecution: Bool {
        switch protocolName {
        case "wireguard", "amneziawg": return serverPeer != nil && !(packetConfiguration?.privateKey ?? "").isEmpty && !(packetConfiguration?.peerPublicKey ?? "").isEmpty
        case "openvpn": return openVPNPairing != nil && !(openVPN?.config ?? "").isEmpty
        case "shadowsocks": return !(shadowsocks?.password ?? "").isEmpty
        case "hysteria2": return !(hysteria2?.password ?? "").isEmpty
        case "socks5": return !(socks5?.username ?? "").isEmpty && !(socks5?.password ?? "").isEmpty
        case "http-connect": return !(httpConnect?.username ?? "").isEmpty && !(httpConnect?.password ?? "").isEmpty
        case "https-connect": return !(httpsConnect?.username ?? "").isEmpty && !(httpsConnect?.password ?? "").isEmpty
        default: return false
        }
    }

    func matchesStartLayer(_ selected: String?) -> Bool {
        let mode = selected ?? "off"
        if mode.isEmpty || mode == "off" { return startLayer == nil && openVPNStartLayers == nil }
        if let layers = openVPNStartLayers {
            guard protocolName == "openvpn", startLayer == nil, responseProbe == nil,
                  let probes = openVPNResponseProbes, (2...16).contains(layers.count),
                  Set(layers.keys) == Set(probes.keys),
                  ["aes-256-gcm", "aes-256-gcm+xor-whitening"].contains(mode) else { return false }
            return layers.allSatisfy { host, layer in
                layer.mode == mode && !layer.api.isEmpty && layer.api.utf8.count <= 4096 &&
                layer.transport.type == "shadowsocks" && layer.transport.server == host &&
                layer.transport.method == "2022-blake3-aes-256-gcm" && !layer.transport.tag.isEmpty &&
                (1...65535).contains(layer.transport.serverPort) && !layer.transport.password.isEmpty &&
                layer.transport.password.utf8.count <= 4096 && !layer.transport.password.contains("\0")
            }
        }
        guard Self.serverExecutionProtocols.contains(protocolName),
              let layer = startLayer, ["aes-256-gcm", "aes-256-gcm+xor-whitening"].contains(mode),
              layer.mode == mode, !layer.api.isEmpty, layer.api.utf8.count <= 4096,
              layer.transport.type == "shadowsocks", !layer.transport.server.isEmpty,
              (protocolName == "openvpn" || layer.transport.server == serverExecutionHost),
              layer.transport.method == "2022-blake3-aes-256-gcm", !layer.transport.tag.isEmpty,
              (1...65535).contains(layer.transport.serverPort), !layer.transport.password.isEmpty,
              layer.transport.password.utf8.count <= 4096, !layer.transport.password.contains("\0") else { return false }
        // The shared compiler validates the private API, canonical key and
        // exact wrapped endpoint before granting a runnable native graph.
        return true
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        protocolName = try c.decode(String.self, forKey: .protocolName)
        expectedPublicIP = try c.decode(String.self, forKey: .expectedPublicIP)
        wireGuard = try c.decodeIfPresent(ExternalWireGuardConfig.self, forKey: .wireGuard)
        amneziaWG = try c.decodeIfPresent(ExternalAmneziaWGConfig.self, forKey: .amneziaWG)
        openVPN = try c.decodeIfPresent(ExternalOpenVPNConfig.self, forKey: .openVPN)
        shadowsocks = try c.decodeIfPresent(ExternalShadowsocksConfig.self, forKey: .shadowsocks)
        socks5 = try c.decodeIfPresent(ExternalSOCKS5Config.self, forKey: .socks5)
        httpConnect = try c.decodeIfPresent(ExternalHTTPConnectConfig.self, forKey: .httpConnect)
        httpsConnect = try c.decodeIfPresent(ExternalHTTPConnectConfig.self, forKey: .httpsConnect)
        hysteria2 = try c.decodeIfPresent(ExternalHysteria2Config.self, forKey: .hysteria2)
        torBridge = try c.decodeIfPresent(ExternalTorBridgeConfig.self, forKey: .torBridge)
        responseProbe = c.contains(.responseProbe) ? try c.decode(ExternalResponseProbe.self, forKey: .responseProbe) : nil
        // Explicit null must not turn a rejected imported layer into absence.
        startLayer = c.contains(.startLayer) ? try c.decode(ExternalStartLayer.self, forKey: .startLayer) : nil
        serverPeer = c.contains(.serverPeer) ? try c.decode(ExternalServerPeer.self, forKey: .serverPeer) : nil
        openVPNPairing = c.contains(.openVPNPairing) ? try c.decode(ExternalOpenVPNPairing.self, forKey: .openVPNPairing) : nil
        openVPNResponseProbes = c.contains(.openVPNResponseProbes) ? try c.decode([String: ExternalResponseProbe].self, forKey: .openVPNResponseProbes) : nil
        openVPNStartLayers = c.contains(.openVPNStartLayers) ? try c.decode([String: ExternalStartLayer].self, forKey: .openVPNStartLayers) : nil
        if let probes = openVPNResponseProbes {
            guard protocolName == "openvpn", (2...16).contains(probes.count), responseProbe == nil, startLayer == nil else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN remote response endpoints require 2–16 hosts and no single response endpoint or single-server layer."))
            }
        }
        if let layers = openVPNStartLayers {
            guard protocolName == "openvpn", (2...16).contains(layers.count),
                  let probes = openVPNResponseProbes, Set(layers.keys) == Set(probes.keys),
                  responseProbe == nil, startLayer == nil else {
                throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN per-remote layers require their exact private response map."))
            }
        }
        guard openVPNPairing == nil || protocolName == "openvpn" else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "OpenVPN pairing belongs only to its private OpenVPN node."))
        }
        guard serverPeer == nil || Self.packetProtocols.contains(protocolName) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "A server peer belongs only to its saved WireGuard or AmneziaWG node."))
        }
    }

    enum CodingKeys: String, CodingKey {
        case wireGuard = "wireguard"
        case amneziaWG = "amneziawg"
        case openVPN = "openvpn"
        case httpConnect = "http_connect"
        case httpsConnect = "https_connect"
        case shadowsocks, socks5, hysteria2
        case torBridge = "tor_bridge"
        case responseProbe = "response_probe"
        case startLayer = "start_layer"
        case serverPeer = "server_peer"
        case openVPNPairing = "openvpn_pairing"
        case openVPNResponseProbes = "openvpn_response_probes"
        case openVPNStartLayers = "openvpn_start_layers"
        case protocolName = "protocol"
        case expectedPublicIP = "expected_public_ip"
    }
}

// Optional provenance; historical scalar statistics remain readable without it.
struct IOSNodeLatencyReceipt: Codable, Hashable, Sendable {
    let schema: Int
    let measurement: String
    let attempts: Int
    let failed: Int
    let sourceToken: String
    let networkMetadata: String
    enum CodingKeys: String, CodingKey {
        case schema, measurement, attempts, failed
        case sourceToken = "source_token"
        case networkMetadata = "network_metadata"
    }
}

// Ordered references contain no private transport material. Each member's
// complete source remains in its original linked bundle.
struct IOSMultihopNodeSelection: Codable, Hashable {
    var id: String
    var mode: String

    static let maximumNodes = 8
    // Keep this host-side input bound in step with the native traversal budget.
    static let physicalTraversalDepth = 96

    static func extendedLocalModes(_ modes: [String], execution: String?) -> Bool {
        execution == "local" && (maximumNodes + 1...physicalTraversalDepth).contains(modes.count) &&
            modes.first == "wg" && modes.dropFirst().allSatisfy { $0 == "shadowsocks" }
    }

    static func extendedSelectedModeShape(_ modes: [String]) -> Bool {
        (maximumNodes + 1...physicalTraversalDepth).contains(modes.count) &&
            supportsNativePrefix(modes.first ?? "") && modes.dropFirst().allSatisfy { $0 == "shadowsocks" }
    }

    static func extendedPairedModes(_ modes: [String], execution: String?) -> Bool {
        execution == "local" && (maximumNodes + 1...physicalTraversalDepth).contains(modes.count) &&
            modes.last == "shadowsocks" && modes.dropLast().allSatisfy { $0 == "wg" }
    }

    static func extendedMixedPacketCount(_ modes: [String], execution: String?) -> Int {
        guard execution == "local", (maximumNodes + 1...physicalTraversalDepth).contains(modes.count), modes.last == "shadowsocks" else { return 0 }
        let prefix = modes.prefix(while: supportsNativePrefix).count
        guard prefix > 0, prefix < modes.count - 1, prefix > 1 || modes[0] != "wg",
              modes.dropFirst(prefix).allSatisfy({ $0 == "shadowsocks" }) else { return 0 }
        return prefix
    }

    static func pairedProxyPacketFinalModes(_ modes: [String], execution: String?) -> Bool {
        execution == "local" && modes.count == 3 && supportsNativePrefix(modes[0]) &&
            nativeFinalModes.contains(modes[1]) && supportsNativePrefix(modes[2])
    }

    /// Complete Local family only; the native source getter is authoritative.
    static func pairedHysteriaLocalModes(_ modes: [String], execution: String?) -> Bool {
        execution == "local" && (3...physicalTraversalDepth).contains(modes.count) &&
            supportsNativePrefix(modes.first ?? "") && (nativeFinalModes.contains(modes.last ?? "") || pairedProxyPacketFinalModes(modes, execution: execution)) &&
            modes.dropFirst().dropLast().contains(where: { nativeFinalModes.contains($0) }) &&
            modes.dropFirst().dropLast().allSatisfy { supportsNativePrefix($0) || nativeFinalModes.contains($0) }
    }

    static func pairedHysteriaLocalSource(_ nodes: [Self], execution: String?, profiles: [RouterProfile]) -> Bool {
        guard pairedHysteriaLocalModes(nodes.map(\.mode), execution: execution) else { return false }
        if pairedProxyPacketFinalModes(nodes.map(\.mode), execution: execution) {
            let middle = profiles.filter { $0.id == nodes[1].id }
            guard middle.count == 1, IOSImportedShadowsocksSource.literal(middle[0].endpoint) else { return false }
        }
        return nodes.allSatisfy { node in
            let matches = profiles.filter { $0.id == node.id }
            guard matches.count == 1, let profile = matches.first else { return false }
            return profile.normalizedNodeKind == "router-vpn" && profile.external == nil && [nil, "", "off"].contains(profile.startLayer)
        }
    }

    /// A distinct complete Local owner; mode shape alone grants no native authority.
    static func pairedProxyEntryLocalModes(_ modes: [String], execution: String?) -> Bool {
        execution == "local" && (2...physicalTraversalDepth).contains(modes.count) &&
            nativeFinalModes.contains(modes.first ?? "") && nativeFinalModes.contains(modes.last ?? "") &&
            modes.allSatisfy { supportsNativePrefix($0) || nativeFinalModes.contains($0) }
    }
    static func pairedProxyEntryMember(_ profile: RouterProfile, mode: String) -> Bool {
        profile.normalizedNodeKind == "router-vpn" && profile.external == nil && [nil, "", "off"].contains(profile.startLayer) &&
            (supportsNativePrefix(mode) || nativeFinalModes.contains(mode) && IOSImportedShadowsocksSource.literal(profile.endpoint))
    }
    static func pairedProxyEntryLocalSource(_ nodes: [Self], execution: String?, profiles: [RouterProfile]) -> Bool {
        guard pairedProxyEntryLocalModes(nodes.map(\.mode), execution: execution) else { return false }
        return nodes.allSatisfy { node in
            let matches = profiles.filter { $0.id == node.id }
            return matches.count == 1 && pairedProxyEntryMember(matches[0], mode: node.mode)
        }
    }

    static func extendedOriginalModes(_ modes: [String], execution: String?) -> Bool {
        modes.count > maximumNodes && (pairedHysteriaLocalModes(modes, execution: execution) || pairedProxyEntryLocalModes(modes, execution: execution)) ||
            extendedPairedModes(modes, execution: execution) || extendedMixedPacketCount(modes, execution: execution) > 0 ||
            extendedLocalModes(modes, execution: execution) || ["server", "auto"].contains(execution ?? "") && extendedSelectedModeShape(modes)
    }

    static func supportsExternalExitEntry(_ profile: RouterProfile) -> Bool {
        profile.normalizedNodeKind == "router-vpn" && profile.external == nil &&
            [nil, "", "off", "aes-256-gcm", "aes-256-gcm+xor-whitening"].contains(profile.startLayer)
    }

    static func externalExitReferences(_ nodes: [Self], controlID: String, execution: String?) -> Bool {
        ["local", "server", "auto"].contains(execution ?? "") && (3...physicalTraversalDepth).contains(nodes.count) &&
            nodes.first?.id == controlID && nodes.last?.id != controlID && supportsNativePrefix(nodes.first?.mode ?? "") &&
            nodes.dropFirst().allSatisfy { $0.mode == "shadowsocks" }
    }

    static func extendedLocalSource(_ schema: Int?, execution: String?, count: Int, identities: [String]?, allowPairedStreams: Bool = false, selectedPrivateStream: Bool = false) -> Bool {
        guard execution == "local", (maximumNodes + 1...physicalTraversalDepth).contains(count),
              let identities, identities.count == count else { return false }
        if schema == 1 { return identities.allSatisfy { !$0.isEmpty } }
        if schema == 8 { return !identities[0].isEmpty && identities.dropFirst().allSatisfy { $0.isEmpty } }
        let prefix = identities.dropLast().prefix(while: { !$0.isEmpty }).count
        return schema == 6 && prefix > 0 && prefix < count - 1 && !identities[count - 1].isEmpty &&
            (allowPairedStreams || identities.dropFirst(prefix).dropLast().allSatisfy { $0.isEmpty } ||
                selectedPrivateStream && prefix == 1)
    }
    static let pairedModes = ["wg","awg2-fast","awg2-strong","wg-pq","awg2-pq","shadowsocks","hysteria2","reality-vision",
                              "reality-pq-vision","reality-xhttp","naive-h2","naive-h3","ss-v2ray","split","max",
                              "max-tls-wg","max-tls-awg","max-quic-wg","max-quic-awg"]
    static let nativePrefixModes = ["wg", "awg2-fast", "awg2-strong"]
    static let nativeFinalModes = ["shadowsocks", "hysteria2"]
    static let xrayFinalModes = ["reality-vision", "reality-pq-vision", "reality-xhttp"]
    static func xrayPrefix(_ modes: [String]) -> Bool {
        (1..<maximumNodes).contains(modes.count) && modes.allSatisfy(supportsNativePrefix)
    }
    static func xrayFinal(_ modes: [String]) -> Bool {
        xrayFinalModes.contains(modes.last ?? "") && xrayPrefix(Array(modes.dropLast()))
    }

    static func supportsLocalPacketRoute(_ nodes: [Self], execution: String?) -> Bool {
        execution == "local" && (2...maximumNodes).contains(nodes.count) && nodes.allSatisfy { supportsNativePrefix($0.mode) }
    }

    static func supportsNativePrefix(_ mode: String) -> Bool {
        nativePrefixModes.contains(mode)
    }

    /// Position availability only; the original native compiler remains authoritative.
    static func supportsImportedMiddle(_ mode: String, position: Int, count: Int) -> Bool {
        guard (3...maximumNodes).contains(count), position == count - 2 else { return false }
        if ["socks5", "http-connect", "https-connect", "openvpn"].contains(mode) { return true }
        return mode == "shadowsocks"
    }

    /// Local schema six owns each literal Shadowsocks interior independently.
    /// Legacy single-penultimate and typed source contracts remain separate.
    static func supportsLocalImportedNode(_ mode: String, position: Int, count: Int, importedEntry: Bool = false) -> Bool {
        if importedEntry { return count == 3 && (0...1).contains(position) && mode == "shadowsocks" }
        return (3...physicalTraversalDepth).contains(count) && position > 0 && position < count - 1 && mode == "shadowsocks"
    }

    static func usesLocalImportedEntry(_ nodes: [Self]) -> Bool {
        nodes.count == 3 && nodes.allSatisfy { $0.mode == "shadowsocks" }
    }

    static func requiresImportedNodesSource(_ nodes: [Self]) -> Bool {
        let positions = nodes.dropLast().indices.filter { nodes[$0].mode == "shadowsocks" }
        return !positions.isEmpty && (positions.count != 1 || positions[0] != nodes.count - 2 || extendedMixedPacketCount(nodes.map(\.mode), execution: "local") > 0)
    }

    /// Count the original packet prefix before the independent stream positions.
    static func independentHostnamePosition(_ nodes: [Self], execution: String?) -> Int? {
        guard execution == "local", (4...physicalTraversalDepth).contains(nodes.count),
              requiresImportedNodesSource(nodes) else { return nil }
        let packets = nodes.prefix { supportsNativePrefix($0.mode) }.count
        guard packets > 0, packets < nodes.count - 1,
              nodes.dropFirst(packets).allSatisfy({ $0.mode == "shadowsocks" }) else { return nil }
        return packets
    }

    // A provisional hostname position still needs the complete source layout.
    static func permitsHostnamePosition(_ nodes: [Self], execution: String?, position: Int) -> Bool {
        guard let packets = independentHostnamePosition(nodes, execution: execution) else { return false }
        return position == packets || packets == 1 && position > packets && position < nodes.count-1
    }

    static func hasIndependentHostname(_ nodes: [Self], profiles: [RouterProfile]) -> Bool {
        requiresImportedNodesSource(nodes) && profiles.contains { profile in
            IOSImportedShadowsocksSource.hasHostnameTransport(profile) && nodes.contains { $0.id == profile.id }
        }
    }

    /// Validate the visible sources for a complete Local stream route. The
    /// native compiler and resolver verify credentials and resolved addresses.
    static func localStreamLayout(_ nodes: [Self], execution: String?, profiles: [RouterProfile]) -> (paired: Set<Int>, hostname: Int?)? {
        guard ["local", "server", "auto"].contains(execution ?? ""), let packets = independentHostnamePosition(nodes, execution: "local"),
              Set(nodes.map(\.id)).count == nodes.count else { return nil }
        var privateStreams = Set<Int>(), proofs = Set<String>()
        var hasImport = false, hostname: Int?
        for (index, node) in nodes.enumerated() {
            let matches = profiles.filter { $0.id == node.id }
            guard matches.count == 1, let profile = matches.first, [nil, "", "off"].contains(profile.startLayer) else { return nil }
            if profile.normalizedNodeKind == "router-vpn", profile.external == nil, let proof = profile.nodeProofID, !proof.isEmpty {
                guard proofs.insert(proof).inserted else { return nil }
                if index >= packets && index < nodes.count - 1 { privateStreams.insert(index) }
            } else {
                guard index >= packets, index < nodes.count - 1,
                      IOSImportedShadowsocksSource.eligible(profile) else { return nil }
                if IOSImportedShadowsocksSource.hasHostnameTransport(profile) {
                    guard hostname == nil, permitsHostnamePosition(nodes, execution: execution, position: index) else { return nil }
                    hostname = index
                }
                hasImport = true
            }
        }
        if let hostname, hostname != packets, !privateStreams.isEmpty { return nil }
        if execution != "local" {
            guard packets == 1, supportsNativePrefix(nodes[0].mode), hostname == nil,
                  !privateStreams.contains(1) else { return nil }
        }
        return hasImport ? (privateStreams, hostname) : nil
    }

    static func pairedStreamPositions(_ nodes: [Self], execution: String?, profiles: [RouterProfile]) -> Set<Int> {
        localStreamLayout(nodes, execution: execution, profiles: profiles)?.paired ?? []
    }

    static func compareResponsePositions(_ nodes: [Self], profiles: [RouterProfile]) -> [Int] {
        guard supportsNativePrefix(nodes.first?.mode ?? ""), nodes.dropFirst().allSatisfy({ $0.mode == "shadowsocks" }),
              let layout = localStreamLayout(nodes, execution: "local", profiles: profiles),
              layout.hostname == nil, !layout.paired.contains(1) else { return [] }
        let finalPrefix = nodes.count - 2
        return nodes.count < physicalTraversalDepth ? Array(1...finalPrefix) : [finalPrefix]
    }

    static func transportName(_ mode: String) -> String {
        switch mode {
        case "wg": return "WireGuard"
        case "awg2-fast": return "AWG2 Fast"
        case "awg2-strong": return "AWG2 Strong"
        case "shadowsocks": return "Shadowsocks 2022"
        case "socks5": return "SOCKS5"
        case "http-connect": return "HTTP CONNECT"
        case "https-connect": return "HTTPS CONNECT"
        case "openvpn": return "OpenVPN"
        case "reality-vision": return "REALITY Vision"
        case "reality-pq-vision": return "REALITY PQ Vision"
        case "reality-xhttp": return "REALITY XHTTP"
        case "hysteria2": return "Hysteria2"
        default: return "Saved transport: \(mode)"
        }
    }

    /// Public choice only; full private source compilation owns admission.
    static func supportsOpenVPNExecution(_ nodes: [Self]) -> Bool {
        guard (3...maximumNodes).contains(nodes.count), nodes.last?.mode == "shadowsocks",
              nodes[nodes.count - 2].mode == "openvpn" else { return false }
        return nodes.dropLast(2).allSatisfy({ supportsNativePrefix($0.mode) })
    }

    static func supportsCONNECTExecution(_ nodes: [Self]) -> Bool {
        guard (3...maximumNodes).contains(nodes.count), nodes.last?.mode == "shadowsocks" else { return false }
        return nodes.dropLast(2).allSatisfy({ supportsNativePrefix($0.mode) }) &&
            ["http-connect", "https-connect"].contains(nodes[nodes.count - 2].mode)
    }

    /// The shared compiler accepts paired prefixes and a Shadowsocks or
    /// Hysteria2 final with its independently captured Start Layer. An imported
    /// Shadowsocks middle retains its Shadowsocks final. Private source and policy checks run at Save and Connect.
    static func supportsGenericExecution(_ nodes: [Self]) -> Bool {
        guard (2...maximumNodes).contains(nodes.count), ["shadowsocks", "hysteria2"].contains(nodes.last?.mode ?? "") else { return false }
        return nodes.dropLast().allSatisfy({ supportsNativePrefix($0.mode) }) ||
            nodes.last?.mode == "shadowsocks" && nodes.count >= 3 && nodes.dropLast(2).allSatisfy({ supportsNativePrefix($0.mode) }) && nodes[nodes.count - 2].mode == "shadowsocks"
    }

    static func supportsSOCKSExecution(_ nodes: [Self]) -> Bool {
        guard (3...maximumNodes).contains(nodes.count), nodes.last?.mode == "shadowsocks",
              nodes[nodes.count - 2].mode == "socks5" else { return false }
        return nodes.dropLast(2).allSatisfy({ supportsNativePrefix($0.mode) })
    }

    static func supportsMultipleImportedExecution(_ nodes: [Self]) -> Bool {
        guard (3...maximumNodes).contains(nodes.count) || extendedSelectedModeShape(nodes.map(\.mode)), let first = nodes.first, supportsNativePrefix(first.mode),
              nodes.last?.mode == "shadowsocks", requiresImportedNodesSource(nodes) else { return false }
        return nodes.dropLast().allSatisfy { supportsNativePrefix($0.mode) || $0.mode == "shadowsocks" }
    }

    static func usesIndependentImports(_ nodes: [Self], execution: String?) -> Bool {
        execution == "local" ? requiresImportedNodesSource(nodes) :
            ["server", "auto"].contains(execution ?? "") && supportsMultipleImportedExecution(nodes)
    }

    static func supportsServerExecution(_ nodes: [Self]) -> Bool {
        supportsMultipleImportedExecution(nodes) || supportsGenericExecution(nodes) || supportsCONNECTExecution(nodes) || supportsSOCKSExecution(nodes) || supportsOpenVPNExecution(nodes)
    }

    static func validate(_ nodes: [Self], execution: String?, entryID: String?, entryMode: String?,
                         exitID: String?, exitMode: String?, controlID: String? = nil) throws {
        guard (2...physicalTraversalDepth).contains(nodes.count), ["local","server","auto"].contains(execution ?? ""),
              [entryID, entryMode, exitID, exitMode].allSatisfy({ $0 == nil || $0 == "" }) else {
            throw issue("The ordered path needs a complete sequence, an execution choice and its original control.")
        }
        var seen = Set<String>()
        for node in nodes {
            guard node.id.range(of: "\\A[A-Za-z0-9_-]{1,64}\\z", options: .regularExpression) != nil,
                  pairedModes.contains(node.mode) || RouterVPNExternalExitBuilder.ordinaryProtocols.contains(node.mode),
                  seen.insert(node.id).inserted else {
                throw issue("Each ordered position needs a distinct linked node and its exact transport.")
            }
        }
        if let controlID, nodes.last?.id != controlID, nodes.first?.id != controlID {
            throw issue("The selected Router node must be the final node of this ordered chain.")
        }
    }

    static func issue(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.NodeChain", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}

struct IOSDNSUpstream: Codable, Hashable {
    var transport: String
    var host: String
    var port: Int
    var serverName: String?
    var path: String?

    static func validate(_ values: [Self], parallel: Bool) throws {
        guard values.count <= 4, !parallel || values.count >= 2, Set(values).count == values.count else {
            throw invalid("Choose two to four distinct resolvers for parallel DNS.")
        }
        for value in values {
            var v4 = in_addr(), v6 = in6_addr()
            let secured = ["tls", "https", "h3"].contains(value.transport)
            let http = ["https", "h3"].contains(value.transport)
            let sni = value.serverName ?? "", path = value.path ?? ""
            guard ["udp", "tcp", "tls", "https", "h3"].contains(value.transport),
                  (1...65535).contains(value.port), !value.host.utf8.contains(0),
                  inet_pton(AF_INET, value.host, &v4) == 1 || inet_pton(AF_INET6, value.host, &v6) == 1,
                  secured ? (!sni.isEmpty && sni.utf8.count <= 253 &&
                    sni.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 46 })) : sni.isEmpty,
                  http ? (path.hasPrefix("/") && path.utf8.count <= 2048 &&
                    path.utf8.allSatisfy({ $0 >= 33 && $0 <= 126 && $0 != 35 && $0 != 63 })) : path.isEmpty else {
                throw invalid("Each resolver needs a literal IP and valid port. TLS requires a server name and HTTPS/HTTP3 requires a DNS path.")
            }
        }
    }
    static func invalid(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.DNSPolicy", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }

    enum CodingKeys: String, CodingKey {
        case transport = "protocol"
        case host, port, path
        case serverName = "server_name"
    }
}

private struct IOSRouterOnlyFieldCapture: Decodable {
    enum CodingKeys: String, CodingKey { case nodeKind="node_kind", external, customTransports="custom_transports", customLayers="custom_layers", startLayerPort="start_layer_port" }
    init(from decoder: Decoder) throws {
        let c=try decoder.container(keyedBy: CodingKeys.self)
        let kind=(try c.decodeIfPresent(String.self,forKey:.nodeKind) ?? "router-vpn").trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
        if c.contains(.customTransports) {
            guard ["","router-vpn"].contains(kind), !c.contains(.external), !c.contains(.customLayers) else { throw IOSOrderedCustom.issue("Ordered CUSTOM is Router-only and cannot contain legacy layers.") }
            _=try IOSOrderedCustom.validate(c.decode([String].self,forKey:.customTransports))
        }
        if c.contains(.startLayerPort) {
            guard ["","router-vpn"].contains(kind), !c.contains(.external) else { throw IOSOrderedCustom.issue("Start Layer listener port belongs to its original Router node.") }
            let port=try c.decode(Int.self,forKey:.startLayerPort)
            guard port==0 || (1024...65535).contains(port) else { throw IOSOrderedCustom.issue("Start Layer listener port is outside 1024–65535.") }
        }
    }
}

enum IOSRouterStartLayerPort {
    static func captured(_ profile: [String: Any]) throws -> Int? {
        guard let raw=profile["start_layer_port"] else { return nil }
        guard (profile["node_kind"] as? String ?? "router-vpn") == "router-vpn", profile["external"] == nil,
              let number=raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue == Double(number.intValue), number.intValue == 0 || (1024...65535).contains(number.intValue) else {
            throw IOSOrderedCustom.issue("Start Layer listener port requires its captured Router node and an integer from 1024 through 65535.")
        }
        return number.intValue == 0 ? nil : number.intValue
    }
}

/// One ordered sequence of complete, private Router transport assets.
/// Duplicate proxy rows are retained; native compilation rejects reused packet peers.
enum IOSOrderedCustom {
    static let modes = ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2",
        "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "ss-v2ray", "split", "max",
        "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg"]
    static func validate(_ values: [String]) throws -> [String] {
        guard (1...8).contains(values.count), values.allSatisfy({ modes.contains($0) }) else {
            throw issue("CUSTOM requires 1–8 canonical complete transport units in application-to-network order.")
        }
        return values
    }
    static func requireMode(rawProfileID: String?, automatic: Bool, logicalModeID: String) throws {
        guard rawProfileID == "custom" || rawProfileID == nil && !automatic && logicalModeID == "custom" else {
            throw issue("The requested mode cannot use the saved ordered CUSTOM source. Select that mode while disconnected before connecting.")
        }
    }
    static func requireStartup(_ mode: String, lastRaw: String?) throws {
        guard mode == "last", lastRaw == "custom" else {
            throw issue("The requested startup strategy cannot use a saved CUSTOM preference. Choose an ordinary mode, or an exact proven CUSTOM Last runtime.")
        }
    }
    static func capture(root: [String: Any], profile original: [String: Any], nodeID: String) throws -> (files: String, profile: String, start: String, bootstrap: String) {
        guard (original["node_kind"] as? String ?? "router-vpn") == "router-vpn", original["external"] == nil,
              original["custom_layers"] == nil, original["multihop_enabled"] as? Bool != true,
              let values = original["custom_transports"] as? [String],
              let assets = root["profiles"] as? [String: [String: String]] else {
            throw issue("Ordered CUSTOM requires one captured Router node and no legacy layer selection.")
        }
        let order = try validate(values)
        let units: [[String: Any]] = try order.map { mode in
            guard let files = assets[mode], !files.isEmpty else { throw issue("CUSTOM transport assets are missing: \(mode).") }
            return ["mode": mode, "files": try json(files, maximum: 32 * 1024 * 1024)]
        }
        let envelope = try JSONSerialization.data(withJSONObject: ["schema": 1, "units": units], options: [.sortedKeys])
        guard envelope.count <= 32 * 1024 * 1024 else { throw issue("CUSTOM assets exceed the private capture limit.") }
        var profile = original
        profile["node_kind"] = "router-vpn"; profile["node_proof_id"] = nodeID
        let layer = profile["start_layer"] as? String ?? "off"
        let start: String
        if ["", "off"].contains(layer) { start = "" }
        else {
            guard let original = assets["shadowsocks"] else { throw issue("CUSTOM Start Layer lost its original Shadowsocks source.") }
            start = try json(original, maximum: 16 * 1024 * 1024)
        }
        return (try json(["custom.json": envelope.base64EncodedString()], maximum: 48 * 1024 * 1024),
                try json(profile, maximum: 256 * 1024), start,
                try profile["dns_bootstrap"].map { try json($0, maximum: 16384) } ?? "")
    }
    private static func json(_ object: Any, maximum: Int) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard !data.isEmpty, data.count <= maximum else { throw issue("CUSTOM capture exceeds its private size limit.") }
        return String(decoding: data, as: UTF8.self)
    }
    static func issue(_ text: String) -> NSError { NSError(domain: "RouterVPN.OrderedCustom", code: 1, userInfo: [NSLocalizedDescriptionKey: text]) }
}

struct RouterProfile: Identifiable, Codable, Hashable {
    static func requireAppRouting(mode: String?, apps: [String]?, installed: [String]?) throws {
        let requested = mode ?? "off"
        let wanted = apps ?? []
        if requested == "off", wanted.isEmpty, installed == nil { return }
        guard requested == "include", !wanted.isEmpty, wanted.count <= 64, let installed,
              wanted.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 }),
              Set(wanted).count == wanted.count, Set(installed) == Set(wanted) else {
            throw NSError(domain: "RouterVPN.ManagedApps", code: 1, userInfo: [NSLocalizedDescriptionKey:
                "Per-app VPN requires a matching device-management assignment for the selected apps. This iOS tunnel cannot create app exclusions."])
        }
    }

    static func requireMultihopPolicy(_ profile: [String: Any], mode: String, final: Bool = false) throws {
        guard final || profile["dns_parallel"] as? Bool != true else {
            throw IOSMultihopNodeSelection.issue("Set parallel DNS on the final node for this route.")
        }
        guard profile["auto_require_pq"] as? Bool != true || hasPQ(mode) else {
            throw IOSMultihopNodeSelection.issue("A selected node requires a transport with post-quantum key exchange.")
        }
    }

    static func hasPQ(_ raw: String) -> Bool {
        ["wg-pq", "awg2-pq", "reality-pq-vision", "reality-xhttp", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg"].contains(raw)
    }

    static func requestsRouteLockdown(flag: Bool?, policy: String?) -> Bool {
        flag == true || ["on-connect", "strict", "always", "enabled", "on", "lockdown"].contains(
            (policy ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    var requestsRouteLockdown: Bool { Self.requestsRouteLockdown(flag: killSwitch, policy: killSwitchPolicy) }

    var schemaVersion: Int?
    var id: String
    var name: String
    var nodeKind: String?
    var external: ExternalNodeConfig?
    var nodeProofID: String?
    var endpoint: String
    var routerAPI: String
    var apiToken: String
    var adGuardIPv4: String
    var adGuardIPv6: String
    var socksHost: String
    var socksPort: Int
    var socksUsername: String
    var socksPassword: String
    var daitaEnabled: Bool?
    var jumboTUN: Bool?
    var socksEnabled: Bool?
    var daitaHost: String?
    var daitaPort: Int?
    var daitaRateKbps: Int?
    var baseTunnel: String?
    var baseFallback: Bool?
    var startLayer: String?
    var startLayerPort: Int?
    var customLayers: [String]?
    var customTransports: [String]?
    var homeLANAccess: Bool?
    var homeLANCIDRs: [String]?
    var killSwitch: Bool?
    var killSwitchPolicy: String?
    var ipv6Mode: String?
    var startupMode: String?
    var autoConnect: Bool?
    var autoRequireEncrypted: Bool?
    var autoRequireObfuscation: Bool?
    var autoRequirePQ: Bool?
    var splitTunnelMode: String?
    var splitTunnelApps: [String]?
    var dnsUpstreams: [IOSDNSUpstream]?
    var dnsParallel: Bool?
    var multihopEnabled: Bool?
    var multihopEntryID: String?
    var multihopEntryMode: String?
    var multihopExitID: String?
    var multihopExitMode: String?
    var multihopExecution: String?
    var multihopNodes: [IOSMultihopNodeSelection]?
    var mtuPolicy: String?
    var manualMTU: Int?
    var effectiveMTU: Int?
    var effectiveMTUSource: String?
    var effectiveMTUPathKey: String?
    var effectiveUnderlayPMTU: Int?
    var effectiveMTUTestedAt: String?
    var effectiveMTUNetworkFingerprint: String?
    var effectiveMTUProfileFingerprint: String?
    var effectiveMTUMbps: Double?
    var effectiveMTUMedianRTTMs: Double?
    var effectiveMTUSuccessRatio: Double?
    var diagnosticsEnabled: Bool?
    var diagnosticsRetentionDays: Int?
    var shareDiagnostics: Bool?
    var telemetryEnabled: Bool?
    var pathProbeURL: String?
    var location: String?
    var latitude: Double?
    var longitude: Double?
    var useCount: Int?
    var lastUsedAt: String?
    var latencyReceipt: IOSNodeLatencyReceipt?
    var latencySamples: Int?
    var latencyMinMs: Double?
    var latencyMedianMs: Double?
    var latencyTrimmedMeanMs: Double?
    var latencyAverageMs: Double?
    var latencyP90Ms: Double?
    var latencyMaxMs: Double?
    var latencyLastTest: String?
    var publicIP: String?
    var dnsMode: String?
    var dnsProtocol: String?
    var dnsHost: String?
    var dnsPort: Int?
    var dnsServerName: String?
    var dnsPath: String?
    var dnsBootstrap: ExternalDNSBootstrap?
    var fastestDNSHost: String?
    var fastestDNSName: String?
    var fastestDNSLatencyMs: Double?
    var dnsResults: [DNSBenchmarkResult]?

    var normalizedNodeKind: String {
        let value = (nodeKind ?? "router-vpn").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return value.isEmpty ? "router-vpn" : value
    }

    enum CodingKeys: String, CodingKey {
        case id, name, endpoint, location, latitude, longitude, external
        case schemaVersion = "schema_version"
        case nodeKind = "node_kind"
        case nodeProofID = "node_proof_id"
        case routerAPI = "router_api"
        case apiToken = "api_token"
        case adGuardIPv4 = "adguard_ipv4"
        case adGuardIPv6 = "adguard_ipv6"
        case socksHost = "socks_host"
        case socksPort = "socks_port"
        case socksUsername = "socks_username"
        case socksPassword = "socks_password"
        case daitaEnabled = "daita_enabled"
        case jumboTUN = "jumbo_tun"
        case socksEnabled = "socks_enabled"
        case daitaHost = "daita_host"
        case daitaPort = "daita_port"
        case daitaRateKbps = "daita_rate_kbps"
        case baseTunnel = "base_tunnel"
        case baseFallback = "base_fallback"
        case startLayer = "start_layer"
        case startLayerPort = "start_layer_port"
        case customLayers = "custom_layers"
        case customTransports = "custom_transports"
        case homeLANAccess = "home_lan_access"
        case homeLANCIDRs = "home_lan_cidrs"
        case killSwitch = "kill_switch"
        case killSwitchPolicy = "kill_switch_policy"
        case ipv6Mode = "ipv6_mode"
        case startupMode = "startup_mode"
        case autoConnect = "auto_connect"
        case autoRequireEncrypted = "auto_require_encrypted"
        case autoRequireObfuscation = "auto_require_obfuscation"
        case autoRequirePQ = "auto_require_pq"
        case splitTunnelMode = "split_tunnel_mode"
        case splitTunnelApps = "split_tunnel_apps"
        case dnsUpstreams = "dns_upstreams"
        case dnsParallel = "dns_parallel"
        case multihopEnabled = "multihop_enabled"
        case multihopEntryID = "multihop_entry_id"
        case multihopEntryMode = "multihop_entry_mode"
        case multihopExitID = "multihop_exit_id"
        case multihopExitMode = "multihop_exit_mode"
        case multihopExecution = "multihop_execution"
        case multihopNodes = "multihop_nodes"
        case mtuPolicy = "mtu_policy"
        case manualMTU = "manual_mtu"
        case effectiveMTU = "effective_mtu"
        case effectiveMTUSource = "effective_mtu_source"
        case effectiveMTUPathKey = "effective_mtu_path_key"
        case effectiveUnderlayPMTU = "effective_underlay_pmtu"
        case effectiveMTUTestedAt = "effective_mtu_tested_at"
        case effectiveMTUNetworkFingerprint = "effective_mtu_network_fingerprint"
        case effectiveMTUProfileFingerprint = "effective_mtu_profile_fingerprint"
        case effectiveMTUMbps = "effective_mtu_mbps"
        case effectiveMTUMedianRTTMs = "effective_mtu_median_rtt_ms"
        case effectiveMTUSuccessRatio = "effective_mtu_success_ratio"
        case diagnosticsEnabled = "diagnostics_enabled"
        case diagnosticsRetentionDays = "diagnostics_retention_days"
        case shareDiagnostics = "share_diagnostics"
        case telemetryEnabled = "telemetry_enabled"
        case pathProbeURL = "path_probe_url"
        case useCount = "use_count"
        case lastUsedAt = "last_used_at"
        case latencyReceipt = "latency_receipt"
        case latencySamples = "latency_samples"
        case latencyMinMs = "latency_min_ms"
        case latencyMedianMs = "latency_median_ms"
        case latencyTrimmedMeanMs = "latency_trimmed_mean_ms"
        case latencyAverageMs = "latency_average_ms"
        case latencyP90Ms = "latency_p90_ms"
        case latencyMaxMs = "latency_max_ms"
        case latencyLastTest = "latency_last_test"
        case publicIP = "public_ip"
        case dnsMode = "dns_mode"
        case dnsProtocol = "dns_protocol"
        case dnsHost = "dns_host"
        case dnsPort = "dns_port"
        case dnsServerName = "dns_server_name"
        case dnsPath = "dns_path"
        case dnsBootstrap = "dns_bootstrap"
        case fastestDNSHost = "fastest_dns_host"
        case fastestDNSName = "fastest_dns_name"
        case fastestDNSLatencyMs = "fastest_dns_latency_ms"
        case dnsResults = "dns_results"
    }
}

struct ClientBundle: Codable {
    var bundleVersion: Int
    var profileSchemaVersion: Int
    var nodeProofID: String
    var endpoint: String
    var apiToken: String
    var routerAPI: String
    var adGuardIPv4: String
    var adGuardIPv6: String
    var socks5Host: String
    var socks5Port: Int
    var socks5Username: String
    var socks5Password: String
    var routerProfiles: [RouterProfile]
    var selectedRouterID: String
    var logicalModes: [LogicalMode]
    var modes: [VPNMode]
    var profiles: [String: [String: String]]

    // A new value for each caller avoids a shared non-Sendable model instance.
    static var empty: ClientBundle { ClientBundle(
        bundleVersion: 4,
        profileSchemaVersion: 4,
        nodeProofID: "",
        endpoint: "",
        apiToken: "",
        routerAPI: "http://10.77.0.1:8787",
        adGuardIPv4: "10.77.0.1",
        adGuardIPv6: "fd77:77::1",
        socks5Host: "10.77.0.1",
        socks5Port: 1080,
        socks5Username: "",
        socks5Password: "",
        routerProfiles: [],
        selectedRouterID: "",
        logicalModes: [],
        modes: [],
        profiles: [:]
    ) }

    enum CodingKeys: String, CodingKey {
        case bundleVersion, profileSchemaVersion, endpoint, apiToken, routerAPI, adGuardIPv4, adGuardIPv6
        case nodeProofID = "nodeProofId"
        case socks5Host, socks5Port, socks5Username, socks5Password
        case routerProfiles, selectedRouterID, logicalModes, modes, profiles
    }

    init(
        bundleVersion: Int,
        profileSchemaVersion: Int,
        nodeProofID: String,
        endpoint: String,
        apiToken: String,
        routerAPI: String,
        adGuardIPv4: String,
        adGuardIPv6: String,
        socks5Host: String,
        socks5Port: Int,
        socks5Username: String,
        socks5Password: String,
        routerProfiles: [RouterProfile],
        selectedRouterID: String,
        logicalModes: [LogicalMode],
        modes: [VPNMode],
        profiles: [String: [String: String]]
    ) {
        self.bundleVersion = bundleVersion
        self.profileSchemaVersion = profileSchemaVersion
        self.nodeProofID = nodeProofID
        self.endpoint = endpoint
        self.apiToken = apiToken
        self.routerAPI = routerAPI
        self.adGuardIPv4 = adGuardIPv4
        self.adGuardIPv6 = adGuardIPv6
        self.socks5Host = socks5Host
        self.socks5Port = socks5Port
        self.socks5Username = socks5Username
        self.socks5Password = socks5Password
        self.routerProfiles = routerProfiles
        self.selectedRouterID = selectedRouterID
        self.logicalModes = logicalModes
        self.modes = modes
        self.profiles = profiles
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        bundleVersion = try values.decodeIfPresent(Int.self, forKey: .bundleVersion) ?? 1
        profileSchemaVersion = try values.decodeIfPresent(Int.self, forKey: .profileSchemaVersion) ?? 1
        guard profileSchemaVersion <= 4 else {
            throw DecodingError.dataCorruptedError(forKey: .profileSchemaVersion, in: values, debugDescription: "Router profile schema is newer than this app supports")
        }
        nodeProofID = try values.decodeIfPresent(String.self, forKey: .nodeProofID) ?? ""
        endpoint = try values.decodeIfPresent(String.self, forKey: .endpoint) ?? ""
        apiToken = try values.decodeIfPresent(String.self, forKey: .apiToken) ?? ""
        routerAPI = try values.decodeIfPresent(String.self, forKey: .routerAPI) ?? "http://10.77.0.1:8787"
        adGuardIPv4 = try values.decodeIfPresent(String.self, forKey: .adGuardIPv4) ?? "10.77.0.1"
        adGuardIPv6 = try values.decodeIfPresent(String.self, forKey: .adGuardIPv6) ?? "fd77:77::1"
        socks5Host = try values.decodeIfPresent(String.self, forKey: .socks5Host) ?? "10.77.0.1"
        socks5Port = try values.decodeIfPresent(Int.self, forKey: .socks5Port) ?? 1080
        socks5Username = try values.decodeIfPresent(String.self, forKey: .socks5Username) ?? ""
        socks5Password = try values.decodeIfPresent(String.self, forKey: .socks5Password) ?? ""
        _ = try values.decodeIfPresent([IOSRouterOnlyFieldCapture].self, forKey: .routerProfiles)
        routerProfiles = try values.decodeIfPresent([RouterProfile].self, forKey: .routerProfiles) ?? []
        for profile in routerProfiles where profile.startLayerPort != nil {
            guard profile.normalizedNodeKind == "router-vpn", profile.external == nil,
                  profile.startLayerPort == 0 || (1024...65535).contains(profile.startLayerPort!) else { throw IOSOrderedCustom.issue("Start Layer listener port is owned by its Router node.") }
        }
        for profile in routerProfiles where profile.customTransports != nil {
            guard profile.normalizedNodeKind == "router-vpn", profile.external == nil, profile.customLayers == nil,
                  profile.multihopEnabled != true else { throw IOSOrderedCustom.issue("CUSTOM transports are Router-only and cannot be combined with legacy layers or multihop.") }
            _ = try IOSOrderedCustom.validate(profile.customTransports!)
        }
        selectedRouterID = try values.decodeIfPresent(String.self, forKey: .selectedRouterID) ?? ""
        logicalModes = try values.decodeIfPresent([LogicalMode].self, forKey: .logicalModes) ?? []
        modes = try values.decodeIfPresent([VPNMode].self, forKey: .modes) ?? []
        profiles = try values.decodeIfPresent([String: [String: String]].self, forKey: .profiles) ?? [:]

        let requestedID = selectedRouterID.trimmingCharacters(in: .whitespacesAndNewlines)
        let selected: RouterProfile?
        if requestedID.isEmpty {
            selected = routerProfiles.first
            if let selected { selectedRouterID = selected.id }
        } else {
            guard let exact = routerProfiles.first(where: { $0.id == requestedID }) else {
                throw DecodingError.dataCorruptedError(forKey: .selectedRouterID, in: values, debugDescription: "Selected AI-Board-VPN profile is not present in this bundle")
            }
            selected = exact
            selectedRouterID = requestedID
        }
        if let selected {
            if endpoint.isEmpty { endpoint = selected.endpoint }
            // Only AI-Board-VPN nodes may populate the privileged/control-plane
            // compatibility fields. An external node can coexist in the same
            // profile model without inheriting AI-Board-VPN admin credentials.
            if selected.normalizedNodeKind == "router-vpn" {
                routerAPI = selected.routerAPI
                apiToken = selected.apiToken
                adGuardIPv4 = selected.adGuardIPv4
                adGuardIPv6 = selected.adGuardIPv6
                socks5Host = selected.socksHost
                socks5Port = selected.socksPort
                let nested = (selected.nodeProofID ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if !nested.isEmpty && nested.range(of: "^[0-9a-f]{64}$", options: .regularExpression) == nil {
                    throw DecodingError.dataCorruptedError(forKey: .nodeProofID, in: values, debugDescription: "Router profile node proof id is invalid")
                }
                if nodeProofID.isEmpty {
                    nodeProofID = nested
                } else if !nested.isEmpty && nested != nodeProofID {
                    throw DecodingError.dataCorruptedError(forKey: .nodeProofID, in: values, debugDescription: "Router bundle node proof ids disagree")
                }
            }
        }
        nodeProofID = nodeProofID.trimmingCharacters(in: .whitespacesAndNewlines)
        if !nodeProofID.isEmpty && nodeProofID.range(of: "^[0-9a-f]{64}$", options: .regularExpression) == nil {
            throw DecodingError.dataCorruptedError(forKey: .nodeProofID, in: values, debugDescription: "Router node proof id is invalid")
        }
        socks5Username = ""
        socks5Password = ""
    }
}

/// Original standalone imported SS source, shared by ordinary and ordered
/// producers. It carries external authority only, never a paired Router proof.
enum IOSImportedShadowsocksSource {
    static func eligible(_ profile: RouterProfile) -> Bool {
        guard profile.normalizedNodeKind == "external", let external = profile.external,
              external.protocolName == "shadowsocks", let ss = external.shadowsocks,
              let keySize = ["2022-blake3-aes-128-gcm":16, "2022-blake3-aes-256-gcm":32, "2022-blake3-chacha20-poly1305":32][ss.method],
              !ss.password.contains(":"), let key = Data(base64Encoded: ss.password),
              key.count == keySize, key.base64EncodedString() == ss.password,
              external.startLayer == nil, [nil,"","off"].contains(profile.startLayer),
              profile.nodeProofID == nil || profile.nodeProofID == "", profile.routerAPI.isEmpty, profile.apiToken.isEmpty else { return false }
        if literal(ss.server) { return true }
        // A hostname is source authority for the ordered middle only. Its
        // explicitly selected TCP resolver is bound to the preceding prefix
        // by the shared compiler; eligibility performs no device DNS lookup.
        guard hostname(ss.server), profile.endpoint == ss.server,
              profile.dnsMode == "custom", profile.dnsProtocol == "tcp",
              let resolver = profile.dnsHost, canonicalLiteral(resolver),
              let port = profile.dnsPort, (1...65535).contains(port),
              profile.dnsBootstrap == nil, [nil,""].contains(profile.dnsServerName),
              [nil,""].contains(profile.dnsPath) else { return false }
        return true
    }
    static func eligibleLiteral(_ profile: RouterProfile) -> Bool {
        eligible(profile) && profile.external?.shadowsocks.map { literal($0.server) } == true
    }
    static func eligibleIndependent(_ profile: RouterProfile, position: Int, hostnamePosition: Int?) -> Bool {
        position == hostnamePosition ? eligible(profile) : eligibleLiteral(profile)
    }
    static func hasHostnameTransport(_ profile: RouterProfile) -> Bool {
        guard profile.external?.protocolName == "shadowsocks", let host = profile.external?.shadowsocks?.server else { return false }
        return !literal(host)
    }
    private static func hostname(_ host: String) -> Bool {
        let bytes = Array(host.utf8), labels = host.split(separator:".",omittingEmptySubsequences:false)
        guard bytes.count <= 253, labels.count >= 2,
              bytes.contains(where:{(65...90).contains($0) || (97...122).contains($0)}),
              host.lowercased() != "localhost", !host.lowercased().hasSuffix(".localhost") else { return false }
        return labels.allSatisfy { label in
            let part = Array(label.utf8)
            return !part.isEmpty && part.count <= 63 && part.first != 45 && part.last != 45 &&
                part.allSatisfy { $0 == 45 || (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }
        }
    }
    private static func canonicalLiteral(_ host: String) -> Bool {
        guard !host.utf8.contains(0) else { return false }
        var v4 = in_addr(), v6 = in6_addr()
        var buffer = [CChar](repeating:0,count:Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET,host,&v4) == 1 {
            return inet_ntop(AF_INET,&v4,&buffer,socklen_t(buffer.count)) != nil && String(cString:buffer) == host
        }
        if !host.contains("."), inet_pton(AF_INET6,host,&v6) == 1 {
            return inet_ntop(AF_INET6,&v6,&buffer,socklen_t(buffer.count)) != nil && String(cString:buffer) == host
        }
        return false
    }
    static func literal(_ host: String) -> Bool {
        guard !host.utf8.contains(0), !host.contains("%"), !host.contains("["), !host.contains("]") else { return false }
        // Darwin accepts zero-prefixed IPv4 octets that the shared Go parser
        // rejects. Check decimal spelling before libc, including IPv4 tails in
        // IPv6, while retaining valid noncanonical IPv6 source spelling.
        if !host.contains(":") || host.contains(".") {
            let dotted = host.split(separator: ":", omittingEmptySubsequences: false).last ?? ""
            let octets = dotted.split(separator: ".", omittingEmptySubsequences: false)
            guard octets.count == 4, octets.allSatisfy({ octet in
                let bytes = Array(octet.utf8)
                return !bytes.isEmpty && bytes.count <= 3 &&
                    (bytes.count == 1 || bytes.first != 48) &&
                    bytes.allSatisfy { (48...57).contains($0) } &&
                    (Int(octet) ?? 256) <= 255
            }) else { return false }
        }
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1
    }
    static func capture(_ profile: RouterProfile) throws -> (config: String, capture: String) {
        guard let external=profile.external, external.protocolName=="shadowsocks", let ss=external.shadowsocks else { throw IOSMultihopNodeSelection.issue("The original imported Shadowsocks source is missing.") }
        let outbound:[String:Any] = ["tag":"custom-exit","type":"shadowsocks","server":ss.server,"server_port":ss.port,"method":ss.method,"password":ss.password]
        let config:[String:Any] = ["inbounds":[["type":"tun","tag":"tun-in","address":["172.29.94.1/30","fd29:94::1/126"],"mtu":1280,"auto_route":true,"strict_route":true,"stack":"system"]],"endpoints":[],"outbounds":[outbound],"route":["final":"custom-exit","auto_detect_interface":true]]
        let encoder=JSONEncoder();encoder.outputFormatting=[.sortedKeys]
        let frozen=try JSONSerialization.jsonObject(with:encoder.encode(profile))
        let selected:[String:Any] = ["schema":1,"exit_id":profile.id,"protocol":external.protocolName,"expected_public_ip":external.expectedPublicIP,"profile":frozen]
        return (String(decoding:try JSONSerialization.data(withJSONObject:config,options:[.sortedKeys]),as:UTF8.self),String(decoding:try JSONSerialization.data(withJSONObject:selected,options:[.sortedKeys]),as:UTF8.self))
    }
}

/// Source eligibility only. The typed compiler and native owner still validate
/// the complete graph before a SOCKS intermediate can carry any traffic.
enum IOSImportedSOCKSSource {
    static func eligible(_ profile: RouterProfile) -> Bool {
        guard profile.normalizedNodeKind == "external", let external = profile.external,
              external.protocolName == "socks5", let socks = external.socks5,
              external.startLayer == nil, [nil, "", "off"].contains(profile.startLayer),
              [nil, ""].contains(profile.nodeProofID), profile.routerAPI.isEmpty, profile.apiToken.isEmpty,
              profile.endpoint == socks.host, (1...65535).contains(socks.port),
              (socks.username ?? "").isEmpty == (socks.password ?? "").isEmpty,
              (socks.username ?? "").utf8.count <= 255, (socks.password ?? "").utf8.count <= 255,
              IOSImportedShadowsocksSource.literal(socks.host) else { return false }
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, socks.host, &v4) == 1 {
            let bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return bytes.contains(where: { $0 != 0 }) && !(224...239).contains(bytes[0])
        }
        guard inet_pton(AF_INET6, socks.host, &v6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        return bytes.contains(where: { $0 != 0 }) && bytes[0] != 255 &&
            !(bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255)
    }

    static func capture(_ profile: RouterProfile) throws -> (config: String, capture: String) {
        guard eligible(profile), let external = profile.external, let socks = external.socks5 else {
            throw IOSMultihopNodeSelection.issue("The original literal SOCKS5 intermediate is unavailable.")
        }
        var outbound: [String: Any] = ["tag": "custom-exit", "type": "socks", "version": "5", "server": socks.host, "server_port": socks.port]
        if let username = socks.username, !username.isEmpty { outbound["username"] = username; outbound["password"] = socks.password! }
        let config: [String: Any] = ["inbounds": [["type": "tun", "tag": "tun-in", "address": ["172.29.94.1/30", "fd29:94::1/126"], "mtu": 1280, "auto_route": true, "strict_route": true, "stack": "system"]], "endpoints": [], "outbounds": [outbound], "route": ["final": "custom-exit", "auto_detect_interface": true]]
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let frozen = try JSONSerialization.jsonObject(with: encoder.encode(profile))
        let selected: [String: Any] = ["schema": 1, "exit_id": profile.id, "protocol": "socks5", "expected_public_ip": external.expectedPublicIP, "profile": frozen]
        return (String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self),
                String(decoding: try JSONSerialization.data(withJSONObject: selected, options: [.sortedKeys]), as: UTF8.self))
    }
}

/// Exact literal HTTP/HTTPS CONNECT intermediate; shared compilation remains authoritative.
enum IOSImportedCONNECTSource {
    static func eligible(_ profile: RouterProfile) -> Bool {
        guard profile.normalizedNodeKind == "external", let external = profile.external,
              ["http-connect", "https-connect"].contains(external.protocolName),
              let socks = external.protocolName == "https-connect" ? external.httpsConnect : external.httpConnect,
              external.startLayer == nil, [nil, "", "off"].contains(profile.startLayer),
              [nil, ""].contains(profile.nodeProofID), profile.routerAPI.isEmpty, profile.apiToken.isEmpty,
              profile.endpoint == socks.host, (1...65535).contains(socks.port),
              (socks.username ?? "").isEmpty == (socks.password ?? "").isEmpty,
              (socks.username ?? "").utf8.count <= 4096, (socks.password ?? "").utf8.count <= 4096,
              external.protocolName != "https-connect" || (!(socks.tlsServerName ?? "").isEmpty && (socks.tlsServerName ?? "").utf8.count <= 253 && !(socks.tlsServerName ?? "").contains("\0")),
              IOSImportedShadowsocksSource.literal(socks.host) else { return false }
        var v4 = in_addr(), v6 = in6_addr()
        if inet_pton(AF_INET, socks.host, &v4) == 1 {
            let bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return bytes.contains(where: { $0 != 0 }) && !(224...239).contains(bytes[0])
        }
        guard inet_pton(AF_INET6, socks.host, &v6) == 1 else { return false }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        return bytes.contains(where: { $0 != 0 }) && bytes[0] != 255 &&
            !(bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 255 && bytes[11] == 255)
    }

    static func capture(_ profile: RouterProfile) throws -> (config: String, capture: String) {
        guard eligible(profile), let external = profile.external, let socks = external.protocolName == "https-connect" ? external.httpsConnect : external.httpConnect else {
            throw IOSMultihopNodeSelection.issue("The original literal HTTP/HTTPS CONNECT intermediate is unavailable.")
        }
        var outbound: [String: Any] = ["tag": "custom-exit", "type": "http", "server": socks.host, "server_port": socks.port]
        if let username = socks.username, !username.isEmpty { outbound["username"] = username; outbound["password"] = socks.password! }
        if external.protocolName == "https-connect" { outbound["tls"] = ["enabled": true, "server_name": socks.tlsServerName!] }
        let config: [String: Any] = ["inbounds": [["type": "tun", "tag": "tun-in", "address": ["172.29.94.1/30", "fd29:94::1/126"], "mtu": 1280, "auto_route": true, "strict_route": true, "stack": "system"]], "endpoints": [], "outbounds": [outbound], "route": ["final": "custom-exit", "auto_detect_interface": true]]
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let frozen = try JSONSerialization.jsonObject(with: encoder.encode(profile))
        let selected: [String: Any] = ["schema": 1, "exit_id": profile.id, "protocol": external.protocolName, "expected_public_ip": external.expectedPublicIP, "profile": frozen]
        return (String(decoding: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]), as: UTF8.self),
                String(decoding: try JSONSerialization.data(withJSONObject: selected, options: [.sortedKeys]), as: UTF8.self))
    }
}

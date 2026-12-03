import Foundation
import WireGuardKit

/// Narrow wg-quick parser for the AI-Board-VPN generated client profile.
/// It accepts only keys the native iOS WireGuard engine can faithfully apply.
enum RouterVPNWireGuardConfig {
    enum ParseError: LocalizedError {
        case malformed(String)
        var errorDescription: String? {
            switch self {
            case .malformed(let message): return message
            }
        }
    }

    static func parse(_ text: String, name: String = "AI-Board-VPN", amnezia: Bool = false) throws -> TunnelConfiguration {
        guard text.utf8.count <= 1024 * 1024 else { throw ParseError.malformed("WireGuard profile exceeds the 1 MiB safety limit.") }

        var interfaceValues: [String: [String]] = [:]
        var peerSections: [[String: [String]]] = []
        var currentSection = ""
        var sawInterface = false

        for (index, rawLine) in text.split(whereSeparator: { $0.isNewline }).enumerated() {
            var line = String(rawLine)
            if let hash = line.firstIndex(of: "#") { line = String(line[..<hash]) }
            if let semi = line.firstIndex(of: ";") { line = String(line[..<semi]) }
            line = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                let section = String(line.dropFirst().dropLast()).lowercased()
                guard section == "interface" || section == "peer" else {
                    throw ParseError.malformed("Unsupported WireGuard section [\(section)] at line \(index + 1).")
                }
                if section == "interface" {
                    guard !sawInterface, peerSections.isEmpty else {
                        throw ParseError.malformed("A WireGuard-family profile must contain exactly one initial interface section.")
                    }
                    sawInterface = true
                } else {
                    guard sawInterface else { throw ParseError.malformed("WireGuard peer appears before the interface.") }
                    peerSections.append([:])
                }
                currentSection = section
                continue
            }
            guard let equals = line.firstIndex(of: "=") else {
                throw ParseError.malformed("Malformed WireGuard line \(index + 1).")
            }
            guard !currentSection.isEmpty else {
                throw ParseError.malformed("WireGuard key appears before a section at line \(index + 1).")
            }
            let key = line[..<equals].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty && !value.isEmpty else { throw ParseError.malformed("Empty WireGuard key/value at line \(index + 1).") }
            if currentSection == "interface" {
                interfaceValues[key, default: []].append(value)
            } else {
                guard !peerSections.isEmpty else { throw ParseError.malformed("Peer key appears without [Peer].") }
                peerSections[peerSections.count - 1][key, default: []].append(value)
            }
        }

        let allowedInterfaceKeys: Set<String> = [
            "privatekey", "address", "listenport", "mtu", "dns",
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"
        ]
        for key in interfaceValues.keys where !allowedInterfaceKeys.contains(key) {
            throw ParseError.malformed("Unsupported WireGuard interface key \(key); scripts/hooks are never executed by AI-Board-VPN.")
        }
        try rejectDuplicateScalars(interfaceValues, allowingLists: ["address", "dns"])
        guard let privateKeyText = one(interfaceValues, "privatekey"), let privateKey = PrivateKey(base64Key: privateKeyText) else {
            throw ParseError.malformed("WireGuard PrivateKey is missing or invalid.")
        }
        var interface = InterfaceConfiguration(privateKey: privateKey)
        interface.addresses = try csv(interfaceValues["address"]).map {
            guard let range = IPAddressRange(from: $0) else { throw ParseError.malformed("Invalid WireGuard Address: \($0)") }
            return range
        }
        guard !interface.addresses.isEmpty else { throw ParseError.malformed("WireGuard Address is required.") }
        if let listen = one(interfaceValues, "listenport") {
            guard let port = UInt16(listen), port > 0 else { throw ParseError.malformed("Invalid WireGuard ListenPort.") }
            interface.listenPort = port
        }
        if let mtuText = one(interfaceValues, "mtu") {
            guard let mtu = UInt16(mtuText), mtu >= 1280 && mtu <= 9000 else { throw ParseError.malformed("WireGuard MTU must be 1280…9000.") }
            interface.mtu = mtu
        }
        interface.dns = try csv(interfaceValues["dns"]).map {
            guard let dns = DNSServer(from: $0) else { throw ParseError.malformed("Only literal IPv4/IPv6 DNS servers are supported in native iOS WireGuard/AmneziaWG: \($0)") }
            return dns
        }

        let awgKeys: Set<String> = ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"]
        let awgPresent = Set(interfaceValues.keys).intersection(awgKeys)
        guard amnezia || awgPresent.isEmpty else {
            throw ParseError.malformed("AmneziaWG parameters cannot run under a plain WireGuard mode label.")
        }
        if amnezia {
            guard awgPresent == awgKeys else {
                throw ParseError.malformed("AmneziaWG profile is incomplete; AI-Board-VPN requires Jc/Jmin/Jmax/S1-S4/H1-H4 together.")
            }
            interface.junkPacketCount = try requiredUInt16(interfaceValues, "jc", label: "Jc")
            interface.junkPacketMinSize = try requiredUInt16(interfaceValues, "jmin", label: "Jmin")
            interface.junkPacketMaxSize = try requiredUInt16(interfaceValues, "jmax", label: "Jmax")
            guard let jmin = interface.junkPacketMinSize, let jmax = interface.junkPacketMaxSize, jmin <= jmax else {
                throw ParseError.malformed("AmneziaWG Jmin must not exceed Jmax.")
            }
            interface.initPacketJunkSize = try requiredUInt16(interfaceValues, "s1", label: "S1")
            interface.responsePacketJunkSize = try requiredUInt16(interfaceValues, "s2", label: "S2")
            interface.cookieReplyPacketJunkSize = try requiredUInt16(interfaceValues, "s3", label: "S3")
            interface.transportPacketJunkSize = try requiredUInt16(interfaceValues, "s4", label: "S4")
            interface.initPacketMagicHeader = try magicHeader(interfaceValues, "h1", label: "H1")
            interface.responsePacketMagicHeader = try magicHeader(interfaceValues, "h2", label: "H2")
            interface.underloadPacketMagicHeader = try magicHeader(interfaceValues, "h3", label: "H3")
            interface.transportPacketMagicHeader = try magicHeader(interfaceValues, "h4", label: "H4")
        }

        guard !peerSections.isEmpty else { throw ParseError.malformed("WireGuard profile has no peers.") }
        guard peerSections.count <= 16 else { throw ParseError.malformed("WireGuard profile has too many peers.") }
        let allowedPeerKeys: Set<String> = ["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"]
        var peers: [PeerConfiguration] = []
        for values in peerSections {
            try rejectDuplicateScalars(values, allowingLists: ["allowedips"])
            for key in values.keys where !allowedPeerKeys.contains(key) {
                throw ParseError.malformed("Unsupported WireGuard peer key \(key).")
            }
            guard let publicKeyText = one(values, "publickey"), let publicKey = PublicKey(base64Key: publicKeyText) else {
                throw ParseError.malformed("WireGuard peer PublicKey is missing or invalid.")
            }
            var peer = PeerConfiguration(publicKey: publicKey)
            if let pskText = one(values, "presharedkey") {
                guard let psk = PreSharedKey(base64Key: pskText) else { throw ParseError.malformed("WireGuard PresharedKey is invalid.") }
                peer.preSharedKey = psk
            }
            peer.allowedIPs = try csv(values["allowedips"]).map {
                guard let range = IPAddressRange(from: $0) else { throw ParseError.malformed("Invalid WireGuard AllowedIPs entry: \($0)") }
                return range
            }
            guard !peer.allowedIPs.isEmpty else { throw ParseError.malformed("WireGuard peer AllowedIPs is required.") }
            if let endpointText = one(values, "endpoint") {
                guard let endpoint = Endpoint(from: endpointText) else { throw ParseError.malformed("WireGuard peer Endpoint is invalid.") }
                peer.endpoint = endpoint
            }
            if let keepaliveText = one(values, "persistentkeepalive") {
                guard UInt16(keepaliveText) != nil else { throw ParseError.malformed("WireGuard PersistentKeepalive is invalid.") }
                peer.persistentKeepAlive = keepaliveText
            }
            guard !peers.contains(where: { $0.publicKey == peer.publicKey }) else {
                throw ParseError.malformed("Duplicate WireGuard server peer identity.")
            }
            peers.append(peer)
        }
        return TunnelConfiguration(name: name, interface: interface, peers: peers)
    }

    private static func requiredUInt16(_ values: [String: [String]], _ key: String, label: String) throws -> UInt16 {
        guard let raw = one(values, key), let value = UInt16(raw) else {
            throw ParseError.malformed("AmneziaWG \(label) is invalid.")
        }
        return value
    }

    private static func magicHeader(_ values: [String: [String]], _ key: String, label: String) throws -> String {
        guard let raw = one(values, key),
              raw.range(of: "^[0-9]{1,10}(-[0-9]{1,10})?$", options: .regularExpression) != nil else {
            throw ParseError.malformed("AmneziaWG \(label) is invalid.")
        }
        let pieces = raw.split(separator: "-", maxSplits: 1)
        let parts = pieces.compactMap { UInt32($0) }
        guard parts.count == pieces.count, !parts.isEmpty,
              parts.count == 1 || parts[0] <= parts[1] else {
            throw ParseError.malformed("AmneziaWG \(label) range is invalid.")
        }
        return raw
    }

    private static func rejectDuplicateScalars(_ values: [String: [String]], allowingLists: Set<String>) throws {
        for (key, entries) in values where entries.count != 1 && !allowingLists.contains(key) {
            throw ParseError.malformed("Duplicate WireGuard-family scalar field: \(key).")
        }
    }

    private static func one(_ values: [String: [String]], _ key: String) -> String? {
        guard let entries = values[key], entries.count == 1 else { return nil }
        return entries[0]
    }

    private static func csv(_ entries: [String]?) throws -> [String] {
        guard let entries else { return [] }
        var output: [String] = []
        for entry in entries {
            for item in entry.split(separator: ",", omittingEmptySubsequences: false) {
                let value = item.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !value.isEmpty else { throw ParseError.malformed("WireGuard list contains an empty item.") }
                output.append(value)
                if output.count > 256 { throw ParseError.malformed("WireGuard list exceeds the 256-item safety limit.") }
            }
        }
        return output
    }
}

import Foundation
import CoreFoundation
#if canImport(Libbox)
import Libbox
#endif

enum IOSStartLayer {
    static let off = "off"
    static let aes = "aes-256-gcm"
    static let aesXOR = "aes-256-gcm+xor-whitening"
    static let aesMethod = "2022-blake3-aes-256-gcm"
    static let aesTag = "start-layer-aes"
    static let nativeWhiteningType = "routervpn-aes-xor"
    static let whiteningPort = 8389

    private static let supportedRawModes: Set<String> = ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "ss-v2ray", "hysteria2", "naive-h2", "naive-h3", "reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max"]
    private static let maxJSONBytes = 4 * 1024 * 1024

    static func selectedMode(profile: [String: Any]) throws -> String {
        if let raw = profile["start_layer"] {
            guard let text = raw as? String else { throw error("Start Layer policy must be a string.") }
            return try normalize(text)
        }
        return off
    }

    static func validateWireGuard(profile: [String: Any]) throws {
        let mode = try selectedMode(profile: profile)
        guard mode == off else {
            throw error("Start Layer \(mode) has no proved iOS WireGuard composition path; AI-Board-VPN refuses to ignore it.")
        }
    }

    static func validateExternal(profile: [String: Any]) throws {
        guard let external = profile["external"] as? [String: Any] else { throw error("External Start Layer has no captured private node.") }
        let raw = profile["start_layer"]
        guard raw == nil || raw is String else { throw error("External Start Layer selection must be text.") }
        let mode = raw as? String ?? off
        if let captured = external["openvpn_start_layers"] {
            guard [aes, aesXOR].contains(mode), external["protocol"] as? String == "openvpn",
                  external["start_layer"] == nil, external["response_probe"] == nil,
                  let original = external["openvpn"] as? [String: Any],
                  let probes = external["openvpn_response_probes"] as? [String: Any],
                  let layers = captured as? [String: Any] else {
                throw error("Per-remote OpenVPN Start Layers require their complete private response map and exact selected mode.")
            }
            // Validate the same captured provider identities used by the app.
            // The shared compiler will construct and own the native mapper;
            // this gate must never flatten it to a single private destination.
            #if canImport(Libbox)
            let source = String(decoding: try JSONSerialization.data(withJSONObject: original), as: UTF8.self)
            let responses = String(decoding: try JSONSerialization.data(withJSONObject: probes), as: UTF8.self)
            let provision = String(decoding: try JSONSerialization.data(withJSONObject: layers), as: UTF8.self)
            var failure: NSError?
            let valid = LibboxRouterValidateExternalOpenVPNStartLayers(source, responses, provision, mode, &failure)
            if let failure { throw failure }
            guard valid else { throw error("The native per-remote OpenVPN Start Layer validator rejected this capture.") }
            return
            #else
            throw error("Per-remote OpenVPN Start Layers require the pinned native validator.")
            #endif
        }
        if mode.isEmpty || mode == off {
            guard external["start_layer"] == nil else { throw error("The provisioned external Start Layer needs its exact selected mode.") }
            return
        }
        guard [aes, aesXOR].contains(mode),
              ["wireguard", "amneziawg", "shadowsocks", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn"].contains(external["protocol"] as? String ?? ""),
              let layer = external["start_layer"] as? [String: Any], Set(layer.keys) == Set(["mode", "api", "transport"]),
              layer["mode"] as? String == mode, layer["api"] is String,
              let transport = layer["transport"] as? [String: Any],
              Set(transport.keys) == Set(["type", "tag", "server", "server_port", "method", "password"]) else {
            throw error("External Start Layer requires its exact selected mode and private provisioned transport.")
        }
        // Keep the original graph intact here. The shared compiler validates
        // and owns the exit wrapper for Local, Server and Compare together.
    }

    static func apply(
        root: [String: Any],
        selectedProfile: [String: Any],
        files: [String: Data],
        rawProfileID: String,
        nativeBaseCompiler: ((String, String, String) throws -> String)? = nil,
        nativeSIPCompiler: ((String, String, String, String) throws -> String)? = nil,
        nativeXrayCompiler: ((String, String, String, String, String) throws -> String)? = nil
    ) throws -> [String: Data] {
        let start = try selectedMode(profile: selectedProfile)
        guard start != off else { return files }

        var kind = (selectedProfile["node_kind"] as? String ?? "router-vpn").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if kind.isEmpty { kind = "router-vpn" }
        guard kind == "router-vpn" else {
            throw error("Start Layer is owned by AI-Board-VPN home-node profiles; external nodes keep their own transport security.")
        }

        let rawMode = rawProfileID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard supportedRawModes.contains(rawMode) else {
            throw error("\(rawMode) has no proved iOS Start Layer composition path.")
        }
        guard start == aes || start == aesXOR else { throw error("Unsupported iOS Start Layer \(start).") }
        // XOR is obfuscation only; the native outbound always uses authenticated
        // Shadowsocks 2022 AES. No local listener, second VPN, or helper process.
        let whitening = start == aesXOR
        if ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "ss-v2ray", "reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max"].contains(rawMode) {
            guard let config = files["sing-box.json"], !config.isEmpty, config.count <= maxJSONBytes,
                  let configText = String(data: config, encoding: .utf8),
                  let profiles = root["profiles"] as? [String: Any],
                  let source = profiles["shadowsocks"] as? [String: Any],
                  let encoded = source["sing-box.json"] as? String,
                  !encoded.isEmpty, encoded.utf8.count <= 6 * 1024 * 1024,
                  let data = Data(base64Encoded: encoded, options: []),
                  !data.isEmpty, data.count <= maxJSONBytes,
                  data.base64EncodedString() == encoded,
                  let sourceText = String(data: data, encoding: .utf8),
                  let routerAPI = selectedProfile["router_api"] as? String else {
                throw error("Native WG/AWG Start Layer requires its exact bounded AES profile and private node address.")
            }
            var captured: [String: Any] = ["mode": start, "raw_mode": rawMode,
                                              "node_kind": kind, "router_api": routerAPI]
            if let port=try IOSRouterStartLayerPort.captured(selectedProfile) { captured["start_layer_port"]=port }
            let policy = String(decoding: try JSONSerialization.data(withJSONObject: captured), as: UTF8.self)
            let composed: String
            if ["reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max"].contains(rawMode) {
                guard let original = files["xray.json"], !original.isEmpty, original.count <= maxJSONBytes,
                      let text = String(data: original, encoding: .utf8) else {
                    throw error("Xray Start Layer requires the exact bounded native protocol profile.")
                }
                if let nativeXrayCompiler {
                    composed = try nativeXrayCompiler(rawMode, configText, text, sourceText, policy)
                } else {
                    #if canImport(Libbox)
                    var failure: NSError?
                    let output: String? = LibboxRouterComposeXrayStartLayer(rawMode, configText, text, sourceText, policy, &failure)
                    if let failure { throw failure }
                    guard let output, !output.isEmpty else { throw error("The native Xray Start Layer compiler returned no graph.") }
                    composed = output
                    #else
                    throw error("Native Xray Start Layer requires its pinned compiler.")
                    #endif
                }
            } else if rawMode == "ss-v2ray" {
                guard let rawProfile = profiles[rawMode] as? [String: Any],
                      let helper64 = rawProfile["sslocal.json"] as? String,
                      !helper64.isEmpty, helper64.utf8.count <= 6 * 1024 * 1024,
                      let helper = Data(base64Encoded: helper64, options: []),
                      !helper.isEmpty, helper.count <= maxJSONBytes, helper.base64EncodedString() == helper64,
                      let helperText = String(data: helper, encoding: .utf8) else {
                    throw error("SIP003 Start Layer requires its exact bounded helper profile.")
                }
                if let nativeSIPCompiler {
                    composed = try nativeSIPCompiler(configText, helperText, sourceText, policy)
                } else {
                    #if canImport(Libbox)
                    var failure: NSError?
                    let result: String? = LibboxRouterComposeSIP003StartLayer(configText, helperText, sourceText, policy, &failure)
                    if let failure { throw failure }
                    guard let result, !result.isEmpty else { throw error("The native SIP003 Start Layer compiler returned no graph.") }
                    composed = result
                    #else
                    throw error("Native SIP003 Start Layer requires the pinned Libbox compiler.")
                    #endif
                }
            } else if let nativeBaseCompiler {
                composed = try nativeBaseCompiler(configText, sourceText, policy)
            } else {
                #if canImport(Libbox)
                var failure: NSError?
                let result: String? = LibboxRouterComposeNativeBaseStartLayer(configText, sourceText, policy, &failure)
                if let failure { throw failure }
                guard let result, !result.isEmpty else { throw error("The native Start Layer compiler returned no graph.") }
                composed = result
                #else
                throw error("Native WG/AWG Start Layer requires the pinned Libbox compiler.")
                #endif
            }
            guard !composed.isEmpty, composed.utf8.count <= maxJSONBytes,
                  let graph = try JSONSerialization.jsonObject(with: Data(composed.utf8)) as? [String: Any],
                  (!["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq"].contains(rawMode) || graph["endpoints"] is [[String: Any]]), graph["outbounds"] is [[String: Any]] else {
                throw error("The native Start Layer compiler returned an invalid or oversized graph.")
            }
            var result = files
            result["sing-box.json"] = Data(composed.utf8)
            return result
        }

        guard let targetData = files["sing-box.json"], !targetData.isEmpty, targetData.count <= maxJSONBytes,
              var target = try JSONSerialization.jsonObject(with: targetData) as? [String: Any],
              var outbounds = target["outbounds"] as? [[String: Any]] else {
            throw error("Selected iOS raw profile has no valid bounded sing-box outbounds for Start Layer composition.")
        }

        try requireUniqueTags(outbounds)
        if rawMode == "shadowsocks" {
            let index = try exactlyOneIndex(type: "shadowsocks", in: outbounds, label: "selected Shadowsocks mode")
            try requireAESOutbound(outbounds[index])
            guard whitening else { return files }
            outbounds[index] = try nativeWhitening(outbounds[index], port: try IOSRouterStartLayerPort.captured(selectedProfile) ?? whiteningPort)
            target["outbounds"] = outbounds
            return try replacingConfig(target, in: files)
        }
        guard !outbounds.contains(where: { ($0["tag"] as? String) == aesTag }) else {
            throw error("Start Layer route tag already belongs to an outbound; refusing to replace its owner.")
        }

        guard let profiles = root["profiles"] as? [String: Any],
              let shadowsocks = profiles["shadowsocks"] as? [String: Any],
              let encoded = shadowsocks["sing-box.json"] as? String,
              !encoded.isEmpty,
              let sourceData = Data(base64Encoded: encoded, options: []),
              !sourceData.isEmpty, sourceData.count <= maxJSONBytes,
              let source = try JSONSerialization.jsonObject(with: sourceData) as? [String: Any],
              let sourceOutbounds = source["outbounds"] as? [[String: Any]] else {
            throw error("Generated Shadowsocks 2022 profile is missing or invalid for iOS Start Layer.")
        }

        let aesIndex = try exactlyOneIndex(type: "shadowsocks", in: sourceOutbounds, label: "generated Shadowsocks profile")
        var aesOutbound = sourceOutbounds[aesIndex]
        try requireAESOutbound(aesOutbound)
        if whitening { aesOutbound = try nativeWhitening(aesOutbound, port: try IOSRouterStartLayerPort.captured(selectedProfile) ?? whiteningPort) }
        aesOutbound["tag"] = aesTag

        let proxyIndexes = outbounds.indices.filter { (outbounds[$0]["tag"] as? String ?? "") == "proxy" }
        guard proxyIndexes.count == 1, let proxyIndex = proxyIndexes.first else {
            throw error("\(rawMode) must expose exactly one proxy outbound for iOS Start Layer composition.")
        }
        let existingDetour = outbounds[proxyIndex]["detour"] as? String
        guard outbounds[proxyIndex]["detour"] == nil || existingDetour == "" else {
            throw error("\(rawMode) proxy outbound already owns a detour; Start Layer will not overwrite it.")
        }

        // The inner service is on the same AI-Board-VPN node. The authenticated
        // Shadowsocks-2022 outbound reaches that node first, then the node dials
        // this loopback destination after decrypting the outer Start Layer.
        outbounds[proxyIndex]["server"] = "127.0.0.1"
        outbounds[proxyIndex]["detour"] = aesTag
        outbounds.append(aesOutbound)
        target["outbounds"] = outbounds

        return try replacingConfig(target, in: files)
    }

    private static func replacingConfig(_ target: [String: Any], in files: [String: Data]) throws -> [String: Data] {
        let composed = try JSONSerialization.data(withJSONObject: target, options: [.sortedKeys])
        guard !composed.isEmpty, composed.count <= maxJSONBytes else {
            throw error("Composed iOS Start Layer profile exceeds the bounded sing-box config size.")
        }
        var result = files
        result["sing-box.json"] = composed
        return result
    }

    private static func requireUniqueTags(_ outbounds: [[String: Any]]) throws {
        var tags = Set<String>()
        for outbound in outbounds {
            guard let tag = outbound["tag"] as? String, !tag.isEmpty, tags.insert(tag).inserted else {
                throw error("Start Layer requires unique, nonempty outbound ownership tags.")
            }
        }
    }

    private static func nativeWhitening(_ outbound: [String: Any], port: Int) throws -> [String: Any] {
        try requireAESOutbound(outbound)
        let allowed: Set<String> = ["type", "tag", "method", "password", "server", "server_port"]
        guard Set(outbound.keys).isSubset(of: allowed), outbound["type"] as? String == "shadowsocks",
              outbound["method"] as? String == aesMethod,
              let password = outbound["password"] as? String, (16...4096).contains(password.utf8.count),
              !password.contains("\0"), let server = outbound["server"] as? String,
              !server.isEmpty, server == server.trimmingCharacters(in: .whitespacesAndNewlines) else {
            throw error("Native AES+XOR cannot silently discard a plugin, detour, socket policy, or invalid key.")
        }
        var native = outbound
        native["type"] = nativeWhiteningType
        native["server_port"] = port
        return native
    }

    private static func exactlyOneIndex(type: String, in outbounds: [[String: Any]], label: String) throws -> Int {
        let indexes = outbounds.indices.filter {
            (outbounds[$0]["type"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == type
        }
        guard indexes.count == 1, let index = indexes.first else {
            throw error("\(label) must contain exactly one \(type) outbound.")
        }
        return index
    }

    private static func requireAESOutbound(_ outbound: [String: Any]) throws {
        let method = (outbound["method"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let password = outbound["password"] as? String ?? ""
        let server = (outbound["server"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let number = outbound["server_port"] as? NSNumber
        let port = number?.intValue ?? 0
        guard let number, CFGetTypeID(number) != CFBooleanGetTypeID(),
              number.doubleValue.isFinite, number.doubleValue == Double(port) else {
            throw error("Start Layer AES port must be an exact integer, not a Boolean or fraction.")
        }
        guard method == aesMethod, !password.isEmpty else {
            throw error("Start Layer requires authenticated Shadowsocks 2022 BLAKE3 AES-256-GCM.")
        }
        guard !server.isEmpty, !server.contains("\n"), !server.contains("\r"), port >= 1, port <= 65535 else {
            throw error("Start Layer AES outbound has an invalid server/port.")
        }
    }

    private static func normalize(_ value: String) throws -> String {
        let raw = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().replacingOccurrences(of: "_", with: "-").replacingOccurrences(of: " ", with: "")
        switch raw {
        case "", "off", "none", "disabled": return off
        case "aes", "aes256", "aes-256", "aes-gcm", "aes256-gcm", aes: return aes
        case "aes+xor", "xor+aes", "aes-256-gcm+xor", "xor+aes-256-gcm", aesXOR: return aesXOR
        case "xor", "xor-only", "xor-whitening":
            throw error("XOR whitening is obfuscation only and requires authenticated AES-256-GCM.")
        default: throw error("Unsupported iOS Start Layer \(raw).")
        }
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "RouterVPN.IOSStartLayer", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

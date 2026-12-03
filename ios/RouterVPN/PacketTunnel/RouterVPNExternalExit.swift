import Foundation
import CoreFoundation
import Network
import Libbox
#if canImport(CryptoKit)
import CryptoKit
#endif

/// The native compiler freezes both transport bytes and saved policy. This
/// record describes that configuration; it is never a successful live proof.
struct RouterVPNExternalPolicy: Sendable {
    let sourceConfig: String
    let capture: String
    let config: String
    let metadata: String
    let sourceSHA256: String

    var executionRequested: String? {
        (try? JSONSerialization.jsonObject(with: Data(metadata.utf8)) as? [String: Any])?["execution"] as? String
    }

    static func compile(config: String, profile: [String: Any], protocolName: String,
                        expectedPublicIP: String, entry: [String: Any]? = nil,
                        entryTag: String? = nil, predecessorConfig: String? = nil,
                        restoredExecution: String? = nil) throws -> RouterVPNExternalPolicy {
        guard let exitID = profile["id"] as? String, !exitID.isEmpty,
              (entry == nil) == (entryTag == nil) else { throw issue() }
        var frozenProfile = profile
        let bootstrap = frozenProfile.removeValue(forKey: "dns_bootstrap")
        var selected: [String: Any] = ["schema": 1, "exit_id": exitID, "protocol": protocolName,
            "expected_public_ip": expectedPublicIP, "profile": frozenProfile]
        if let bootstrap {
            guard let owned = bootstrap as? [String: Any], Set(owned.keys) == ["server", "query"] else { throw issue() }
            selected["dns_bootstrap"] = owned
        }
        if let entry, let entryTag { selected["entry"] = entry; selected["entry_tag"] = entryTag }
        if let predecessorConfig {
            guard entry != nil, entryTag == "external-entry", !predecessorConfig.isEmpty,
                  predecessorConfig.utf8.count <= 4 * 1024 * 1024 else { throw issue() }
            selected["predecessor_config"] = predecessorConfig
        }
        let selection = String(decoding: try JSONSerialization.data(withJSONObject: selected, options: [.sortedKeys]), as: UTF8.self)
        var failure: NSError?
        // Freeze the one lease proposal before graph compilation. Every proof,
        // measurement and MTU operation reuses these exact captured bytes.
        let capture = LibboxRouterPrepareExternalExecutionCapture(config, selection, restoredExecution ?? "", &failure)
        if let failure { throw failure }
        guard !capture.isEmpty, capture.utf8.count <= 8 * 1024 * 1024 else { throw issue() }
        let encoded = LibboxRouterCompileExternalPolicy(config, capture, &failure)
        if let failure { throw failure }
        return try adopt(encoded, source: config, capture: capture, exitID: exitID,
                         protocolName: protocolName, expectedPublicIP: expectedPublicIP,
                         entryID: entry?["id"] as? String, entryTag: entryTag)
    }

    static func adopt(_ encoded: String, source: String, capture: String, exitID: String,
                      protocolName: String, expectedPublicIP: String, entryID: String?, entryTag: String?) throws -> RouterVPNExternalPolicy {
        guard encoded.utf8.count <= 8 * 1024 * 1024,
              let envelope = try JSONSerialization.jsonObject(with: Data(encoded.utf8)) as? [String: Any],
              Set(envelope.keys) == ["schema", "source_sha256", "config_json", "metadata_json"],
              envelope["schema"] as? Int == 1,
              let config = envelope["config_json"] as? String, !config.isEmpty, config.utf8.count <= 4 * 1024 * 1024,
              let metadata = envelope["metadata_json"] as? String, metadata.utf8.count <= 65536,
              let values = try JSONSerialization.jsonObject(with: Data(metadata.utf8)) as? [String: Any],
              values["schema"] as? Int == 1,
              let sourceHash = envelope["source_sha256"] as? String,
              sourceHash == (try sourceDigest(source: source, capture: capture)),
              values["source_sha256"] as? String == sourceHash,
              values["config_sha256"] as? String == digest(Data(config.utf8)),
              values["exit_id"] as? String == exitID, values["policy_id"] as? String == exitID,
              values["protocol"] as? String == protocolName,
              values["expected_public_ip"] as? String == expectedPublicIP,
              values["entry_id"] as? String == entryID, values["entry_tag"] as? String == entryTag,
              values["final_tag"] as? String == "custom-exit",
              values["dns_proof"] as? String == "required", values["public_exit_proof"] as? String == "required",
              ["not-requested", "unmeasured"].contains(values["auto_mtu"] as? String ?? "") else { throw issue() }
        let selected = try JSONSerialization.jsonObject(with: Data(capture.utf8)) as? [String: Any]
        if let predecessor = selected?["predecessor_config"] as? String {
            guard values["predecessor_sha256"] as? String == digest(Data(predecessor.utf8)) else { throw issue() }
        } else { guard values["predecessor_sha256"] == nil else { throw issue() } }
        if let execution = selected?["execution"] as? [String: Any] {
            guard let requested = execution["selection"] as? String, ["local", "server", "auto"].contains(requested),
                  values["execution"] as? String == requested,
                  values["last_node_measurement"] as? String == "https-response-time",
                  ["wireguard", "amneziawg", "shadowsocks", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn"].contains(protocolName), entryID != nil else { throw issue() }
        } else {
            guard selected?["execution"] == nil, values["execution"] == nil, values["last_node_measurement"] == nil else { throw issue() }
        }
        return RouterVPNExternalPolicy(sourceConfig: source, capture: capture, config: config,
                                       metadata: metadata, sourceSHA256: sourceHash)
    }

    func validateProof(_ result: String, sessionID: String, began: Date) throws {
        guard result.utf8.count <= 8192,
              let value = try JSONSerialization.jsonObject(with: Data(result.utf8)) as? [String: Any],
              let selected = try JSONSerialization.jsonObject(with: Data(capture.utf8)) as? [String: Any],
              let schema = value["schema"] as? NSNumber, CFGetTypeID(schema) != CFBooleanGetTypeID(), schema.intValue == 1, schema.doubleValue == 1,
              value["session_id"] as? String == sessionID,
              value["source_sha256"] as? String == sourceSHA256,
              value["config_sha256"] as? String == Self.digest(Data(config.utf8)),
              value["exit_id"] as? String == selected["exit_id"] as? String,
              let dns = value["dns_proven"] as? NSNumber, CFGetTypeID(dns) == CFBooleanGetTypeID(), dns.boolValue,
              let entryProven = value["entry_proven"] as? NSNumber, CFGetTypeID(entryProven) == CFBooleanGetTypeID(),
              let ip = value["ip"] as? String, let expected = selected["expected_public_ip"] as? String,
              Self.sameIP(ip, expected),
              let timestamp = value["checked_at"] as? NSNumber, CFGetTypeID(timestamp) != CFBooleanGetTypeID(),
              timestamp.doubleValue.isFinite, timestamp.doubleValue.rounded() == timestamp.doubleValue else { throw Self.issue() }
        let entry = selected["entry"] as? [String: Any]
        guard entryProven.boolValue == (entry != nil),
              (value["entry_id"] as? String ?? "") == (entry?["id"] as? String ?? ""),
              (value["entry_node_id"] as? String ?? "") == (entry?["node_proof_id"] as? String ?? "") else { throw Self.issue() }
        if let requested = executionRequested {
            guard let execution = value["execution"] as? String, ["local", "server"].contains(execution),
                  requested == "auto" || requested == execution else { throw Self.issue() }
        } else { guard value["execution"] == nil else { throw Self.issue() } }
        let checked = Date(timeIntervalSince1970: timestamp.doubleValue / 1000)
        guard checked >= began.addingTimeInterval(-2), checked <= Date().addingTimeInterval(5) else { throw Self.issue() }
    }

    private static func sameIP(_ lhs: String, _ rhs: String) -> Bool {
        guard lhs == lhs.trimmingCharacters(in: .whitespacesAndNewlines), !lhs.contains("%") else { return false }
        if let left = IPv4Address(lhs), let right = IPv4Address(rhs) { return left.rawValue == right.rawValue }
        if let left = IPv6Address(lhs), let right = IPv6Address(rhs) { return left.rawValue == right.rawValue }
        return false
    }

    private static func sourceDigest(source: String, capture: String) throws -> String {
        // encoding/json hashes the exact UTF-8 strings, including its HTML and
        // U+2028/U+2029 escaping. Do not hash a reserialized source dictionary.
        let data = try JSONSerialization.data(withJSONObject: ["routervpn-external-policy-v1", source, capture], options: [.withoutEscapingSlashes])
        let text = String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "&", with: "\\u0026")
            .replacingOccurrences(of: "<", with: "\\u003c")
            .replacingOccurrences(of: ">", with: "\\u003e")
            .replacingOccurrences(of: "\u{2028}", with: "\\u2028")
            .replacingOccurrences(of: "\u{2029}", with: "\\u2029")
        return digest(Data(text.utf8))
    }
    private static func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private static func issue() -> NSError { NSError(domain: "RouterVPN.ExternalPolicy", code: 1, userInfo: [NSLocalizedDescriptionKey: "External policy does not belong to the exact captured node, graph and preferences."]) }
}

struct RouterVPNExternalExitRuntime {
    let protocolName: String
    let expectedPublicIP: String
    let files: [String: Data]
    var torSessionID: String? = nil
    var torPredecessorProfile: String? = nil
    var torProfileJSON: String? = nil
    var torSourceProfileJSON: String? = nil
    var torExecution: String? = nil
    var policy: RouterVPNExternalPolicy? = nil
}

extension RouterVPNExternalExitBuilder {
    static let torEntryModes: Set<String> = Set(RouterVPNMultihopGraph.supportedExitModes).union(IOSNativeMAXProfile.modeIDs)
    /// Keep final transport and optional outer AES assets in separate original
    /// maps. The native node compiler owns certificate inlining and layering.
    static func importedRouterFinalSource(profile: [String: Any], profiles: [String: [String: String]]) throws -> (mode: String, files: String, start: String) {
        guard let mode = profile["multihop_exit_mode"] as? String,
              let entry = profile["multihop_entry_mode"] as? String,
              (profile["multihop_execution"] as? String ?? "local") == "local",
              IOSImportedEntryMultihop.supports(entry: entry, final: mode) else {
            throw error("The captured imported entry cannot carry the selected paired final.")
        }
        let source = try IOSImportedEntryMultihop.finalSource(mode: mode, profile: profile, profiles: profiles)
        return (mode, source.files, source.start)
    }

    static func build(profile: [String: Any], predecessorFiles: [String: Data] = [:], predecessorProfile: [String: Any]? = nil,
                      restoredExecution: String? = nil) throws -> RouterVPNExternalExitRuntime {
        let kind = string(profile["node_kind"]).lowercased()
        guard kind == "external", let external = profile["external"] as? [String: Any] else {
            throw error("Selected profile is not an external custom node.")
        }
        let protocolName = string(external["protocol"]).lowercased()
        if protocolName == "tor" || protocolName == "tor-bridge" {
            let throughEntry = profile["multihop_enabled"] as? Bool ?? false
            let requested = string(profile["multihop_execution"]).isEmpty ? "local" : string(profile["multihop_execution"])
            let execution = restoredExecution ?? requested
            guard ["local", "server", "auto"].contains(requested), ["local", "server"].contains(execution),
                  execution != "server" || throughEntry,
                  requested != "auto" || (throughEntry && predecessorProfile?["node_kind"] as? String == "router-vpn"),
                  restoredExecution == nil || (throughEntry && (requested == "auto" || restoredExecution == requested)) else {
                throw error("Tor Compare requires its captured private entry and an owned concrete candidate; restoration must match the saved path.")
            }
            let sourceProfile = String(decoding: try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys]), as: UTF8.self)
            let profile = try IOSMultihopExecution.torLeaf(profile, execution: execution)
            guard throughEntry == (predecessorProfile != nil), throughEntry || predecessorFiles.isEmpty else { throw error("Tor entry graph does not match the frozen node selection.") }
            var predecessor = ""
            var predecessorTag: String?
            var proofProfile: String?
            var ordinaryPredecessor = false
            if let predecessorProfile {
                guard string(profile["multihop_exit_id"]) == string(profile["id"]),
                      string(profile["multihop_exit_mode"]) == protocolName,
                      string(profile["multihop_entry_id"]) == string(predecessorProfile["id"]),
                      string(predecessorProfile["id"]) != string(profile["id"]) else {
                    throw error("Tor entry graph belongs to another captured node or transport.")
                }
                if predecessorProfile["node_kind"] as? String == "external" {
                    guard execution == "local", predecessorFiles.isEmpty,
                          let imported = predecessorProfile["external"] as? [String: Any],
                          let kind = imported["protocol"] as? String, ordinaryProtocols.contains(kind),
                          profile["multihop_entry_mode"] as? String == kind else {
                        throw error("An ordinary Tor entry requires Local execution and its exact imported protocol.")
                    }
                    try IOSStartLayer.validateExternal(profile: predecessorProfile)
                    _ = try publicLiteralIP(string(imported["expected_public_ip"]), label: "entry public proof IP")
                    let custom = try customExit(external: imported, protocolName: kind)
                    let endpoint = ["wireguard", "amneziawg", "openvpn"].contains(kind)
                    // Retain the original transport graph. The typed native
                    // constructor validates and compiles this entry's saved
                    // DNS, bootstrap, MTU and device policy independently.
                    let original = try rawConfiguration(external: imported, protocolName: kind,
                                                        endpoints: endpoint ? [custom] : [], outbounds: endpoint ? [] : [custom])
                    predecessor = String(decoding: original, as: UTF8.self)
                    predecessorTag = "custom-exit"; ordinaryPredecessor = true
                } else {
                    guard predecessorProfile["node_kind"] as? String == "router-vpn",
                          string(predecessorProfile["node_proof_id"]).range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                          let source = predecessorFiles["sing-box.json"], let text = String(data: source, encoding: .utf8),
                          let config = try JSONSerialization.jsonObject(with: source) as? [String: Any],
                          let final = (config["route"] as? [String: Any])?["final"] as? String, !final.isEmpty else {
                        throw error("Tor requires the selected entry's complete graph and private node identity.")
                    }
                    predecessor = text; predecessorTag = final
                }
                // A single system TUN cannot obey two conflicting fixed sizes.
                // Preserve the entry's already validated MTU unless Tor explicitly
                // selects a compatible value; never reuse saved measurement history.
                let entryPolicy = string(predecessorProfile["mtu_policy"])
                let exitPolicy = string(profile["mtu_policy"])
                if ["manual", "fixed"].contains(entryPolicy), ["manual", "fixed"].contains(exitPolicy),
                   int(predecessorProfile["manual_mtu"]) != int(profile["manual_mtu"]) { throw error("Tor and its entry select different fixed sizes for the same VPN interface.") }
                proofProfile = String(decoding: try JSONSerialization.data(withJSONObject: predecessorProfile, options: [.sortedKeys]), as: UTF8.self)
            }
            let sessionID = UUID().uuidString.lowercased()
            let source = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
            let capturedSource = String(decoding: source, as: UTF8.self)
            var failure: NSError?
            let encoded: String
            if execution == "server" {
                encoded = LibboxRouterCompileServerTorProfileWithPredecessor(capturedSource, sessionID, predecessor, proofProfile ?? "", &failure)
            } else if ordinaryPredecessor {
                encoded = LibboxRouterCompileTorProfileWithExternalPredecessor(capturedSource, sessionID, predecessor, proofProfile ?? "", &failure)
            } else {
                encoded = LibboxRouterCompileTorProfileWithPredecessor(capturedSource, sessionID, predecessor, proofProfile ?? "", &failure)
            }
            if let failure { throw failure }
            guard let data = encoded.data(using: .utf8), !data.isEmpty, data.count <= 4 * 1024 * 1024,
                  let config = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let inbounds = config["inbounds"] as? [[String: Any]], inbounds.count == 1, inbounds[0]["type"] as? String == "tun",
                  let outbounds = config["outbounds"] as? [[String: Any]],
                  outbounds.filter({ ["routervpn-tor", "routervpn-server-tor"].contains($0["type"] as? String ?? "") }).count == 1,
                  let tor = outbounds.first(where: { $0["type"] as? String == (execution == "server" ? "routervpn-server-tor" : "routervpn-tor") }),
                  tor["tag"] as? String == "routervpn-tor-exit",
                  tor["session_id"] as? String == sessionID,
                  (config["route"] as? [String: Any])?["final"] as? String == "routervpn-tor-exit" else {
                throw error("Tor compiler lost the selected session or final route.")
            }
            if execution == "server" {
                guard Set(tor.keys) == Set(["type", "tag", "profile", "session_id", "entry_config", "entry_profile"]),
                      tor["profile"] as? String == capturedSource,
                      tor["entry_config"] as? String == predecessor,
                      tor["entry_profile"] as? String == proofProfile else {
                    throw error("Tor Server compiler changed the captured profile or private entry.")
                }
            } else if tor["detour"] as? String != predecessorTag {
                throw error("Tor compiler changed the captured predecessor route.")
            }
            if ordinaryPredecessor {
                guard tor["external_tor_profile"] as? String == capturedSource,
                      try sameJSON(tor["external_predecessor_profile"] as? String, proofProfile),
                      try sameJSON(tor["external_predecessor_config"] as? String, predecessor) else {
                    throw error("Tor compiler changed the captured ordinary entry source or preferences.")
                }
            }
            var files = predecessorFiles; files["sing-box.json"] = data
            return RouterVPNExternalExitRuntime(protocolName: protocolName, expectedPublicIP: "", files: files, torSessionID: sessionID, torPredecessorProfile: proofProfile, torProfileJSON: capturedSource, torSourceProfileJSON: sourceProfile, torExecution: throughEntry ? execution : nil)
        }
        guard ordinaryProtocols.contains(protocolName) else {
            throw error("Unsupported iOS external protocol \(protocolName).")
        }
        guard (profile["multihop_enabled"] as? Bool ?? false) == (predecessorProfile != nil) else {
            throw error("The external graph does not match the captured entry selection.")
        }
        let expected = try publicLiteralIP(string(external["expected_public_ip"]), label: "expected public exit IP")
        var custom = try customExit(external: external, protocolName: protocolName)

        var endpoints: [[String: Any]] = []
        var outbounds: [[String: Any]] = []
        var entryTag: String?
        var predecessorConfig: String?
        if let predecessorProfile {
            guard ordinaryProtocols.contains(protocolName),
                  profile["multihop_entry_id"] as? String == predecessorProfile["id"] as? String,
                  predecessorProfile["id"] as? String != profile["id"] as? String,
                  profile["multihop_exit_id"] as? String == profile["id"] as? String,
                  profile["multihop_exit_mode"] as? String == protocolName,
                  ["", "local", "server", "auto"].contains(string(profile["multihop_execution"])) else {
                throw error("The external graph belongs to another entry, exit or execution selection.")
            }
            let tag = "external-entry"
            if predecessorProfile["node_kind"] as? String == "external" {
                guard predecessorFiles.isEmpty, let imported = predecessorProfile["external"] as? [String: Any],
                      ["", "local"].contains(string(profile["multihop_execution"])), restoredExecution == nil,
                      let kind = imported["protocol"] as? String, ordinaryProtocols.contains(kind),
                      profile["multihop_entry_mode"] as? String == kind else {
                    throw error("The external entry must retain its exact native imported protocol.")
                }
                try IOSStartLayer.validateExternal(profile: predecessorProfile)
                _ = try publicLiteralIP(string(imported["expected_public_ip"]), label: "entry public proof IP")
                var entry = try customExit(external: imported, protocolName: kind); entry["tag"] = tag
                if ["wireguard", "amneziawg", "openvpn"].contains(kind) { endpoints.append(entry) } else { outbounds.append(entry) }
                custom["detour"] = tag
            } else {
                guard predecessorProfile["node_kind"] as? String == "router-vpn",
                      let mode = profile["multihop_entry_mode"] as? String, torEntryModes.contains(mode),
                      string(predecessorProfile["node_proof_id"]).range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                      let data = predecessorFiles["sing-box.json"],
                      !data.isEmpty, data.count <= 4 * 1024 * 1024, let source = String(data: data, encoding: .utf8),
                      let graph = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let inbounds = graph["inbounds"] as? [[String: Any]], inbounds.count == 1, inbounds[0]["type"] as? String == "tun",
                      let route = graph["route"] as? [String: Any], let final = route["final"] as? String, !final.isEmpty else {
                    throw error("The AI-Board-VPN entry requires its complete captured native graph.")
                }
                // The shared compiler imports and namespaces the whole graph.
                // Do not extract one endpoint and discard its Start Layer,
                // PQ handshake, transport lanes, DNS bootstrap or services.
                predecessorConfig = source
            }
            entryTag = tag
        } else if !predecessorFiles.isEmpty { throw error("External startup cannot discard an unowned predecessor graph.") }
        if ["wireguard", "amneziawg", "openvpn"].contains(protocolName) { endpoints.append(custom) } else { outbounds.append(custom) }

        let data = try rawConfiguration(external: external, protocolName: protocolName, endpoints: endpoints, outbounds: outbounds)
        let policy = try RouterVPNExternalPolicy.compile(config: String(decoding: data, as: UTF8.self), profile: profile,
                                                        protocolName: protocolName, expectedPublicIP: expected,
                                                        entry: predecessorProfile, entryTag: entryTag, predecessorConfig: predecessorConfig,
                                                        restoredExecution: restoredExecution)
        var files = predecessorFiles; files["sing-box.json"] = Data(policy.config.utf8)
        return RouterVPNExternalExitRuntime(protocolName: protocolName, expectedPublicIP: expected,
                                            files: files, policy: policy)
    }

    private static func sameJSON(_ captured: String?, _ original: String?) throws -> Bool {
        guard let captured, let original,
              let lhs = try JSONSerialization.jsonObject(with: Data(captured.utf8)) as? [String: Any],
              let rhs = try JSONSerialization.jsonObject(with: Data(original.utf8)) as? [String: Any] else { return false }
        return try JSONSerialization.data(withJSONObject: lhs, options: [.sortedKeys]) == JSONSerialization.data(withJSONObject: rhs, options: [.sortedKeys])
    }


}

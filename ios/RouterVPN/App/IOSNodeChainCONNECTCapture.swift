import Foundation
import Libbox

/// A distinct schema-four source and native owner. This never becomes an
/// ordinary NodeChain, projection or candidate owner. Typed execution keeps
/// this source-only capture separate from its sole forwarding owner.
final class IOSNodeChainCONNECTCapture {
    let plan: LibboxRouterNodeChainCONNECT
    let source: String
    let config: String
    let selectionExecution: String
    var sourceSHA256: String { plan.sourceSHA256() }
    let members: [IOSNodeChainCapture.Member]
    let strict: Bool
    let homeLANAccess: Bool
    var finalProfile: [String: Any] { members[members.count - 1].profile }
    var startupTimeout: TimeInterval { 75 }
    static let providerKey = "nodeChainCONNECTSource"

    static func compile(bundles: [Data]) throws -> IOSNodeChainCONNECTCapture {
        try compile(bundles: bundles, selectionExecution: "local")
    }

    static func compileOriginalForExecution(bundles: [Data], requested: String) throws -> IOSNodeChainCONNECTCapture {
        guard ["server", "auto"].contains(requested),
              (3...IOSMultihopNodeSelection.maximumNodes).contains(bundles.count) else { throw issue() }
        return try compile(bundles: bundles, selectionExecution: requested)
    }

    private static func compile(bundles: [Data], selectionExecution: String) throws -> IOSNodeChainCONNECTCapture {
        guard (3...IOSMultihopNodeSelection.maximumNodes).contains(bundles.count),
              ["local", "server", "auto"].contains(selectionExecution) else { throw issue() }
        var inputs: [String] = [], identities: [String] = []
        for (position, data) in bundles.enumerated() {
            let root = try object(data, maximum: 32 * 1024 * 1024)
            guard let id = root["selectedRouterID"] as? String,
                  let profiles = root["routerProfiles"] as? [[String: Any]],
                  profiles.filter({ $0["id"] as? String == id }).count == 1,
                  let profile = profiles.first(where: { $0["id"] as? String == id }),
                  let assets = root["profiles"] as? [String: [String: String]] else { throw issue() }
            let final = try object(bundles[bundles.count - 1], maximum: 32 * 1024 * 1024)
            guard let finalID = final["selectedRouterID"] as? String,
                  let finals = final["routerProfiles"] as? [[String: Any]],
                  finals.filter({ $0["id"] as? String == finalID }).count == 1,
                  let control = finals.first(where: { $0["id"] as? String == finalID }),
                  let selected = control["multihop_nodes"] as? [[String: Any]], selected.count == bundles.count,
                  selected[position]["id"] as? String == id, let mode = selected[position]["mode"] as? String else { throw issue() }
            let nativeProfile = selectionExecution == "local" ? profile : IOSNodeChainCapture.executionProfile(profile)
            var failure: NSError?
            if position == bundles.count - 2 {
                let typed = try JSONDecoder().decode(RouterProfile.self, from: Data(json(nativeProfile).utf8))
                guard mode == typed.external?.protocolName, IOSImportedCONNECTSource.eligible(typed) else { throw issue() }
                let original = try IOSImportedCONNECTSource.capture(typed)
                let input: String? = LibboxRouterNodeChainImportedCONNECTMemberInput(original.config, original.capture, &failure)
                guard let input, failure == nil, !input.isEmpty else { throw failure ?? issue() }
                inputs.append(input); identities.append("")
            } else {
                guard profile["node_kind"] as? String == "router-vpn", profile["external"] == nil,
                      position < bundles.count - 2 ? IOSMultihopNodeSelection.supportsNativePrefix(mode) : mode == "shadowsocks",
                      let files = assets[mode], !files.isEmpty, let identity = assets["wg"], !identity.isEmpty else { throw issue() }
                guard position != bundles.count - 1 || files["routervpn-ss-service.json"]?.isEmpty == false else {
                    throw IOSMultihopNodeSelection.issue("CONNECT requires the paired final node’s original SS UoT-v2 service declaration.")
                }
                // Every paired node keeps its selected layer. The typed shared
                // compiler binds the final layer to this original UoT-v2 service.
                let layer = try IOSMultihopStartLayer.capture(profile: profile, profiles: assets)
                var start = ""
                if layer.mode != "off", mode != "shadowsocks" {
                    guard let source = layer.source,
                          let captured = try object(Data(source.utf8), maximum: IOSMultihopStartLayer.maximumBytes)["profile"] as? [String: String] else { throw issue() }
                    start = try json(captured)
                }
                let bootstrap = try profile["dns_bootstrap"].map { try json($0) } ?? ""
                let input: String? = LibboxRouterNodeChainMemberInput(mode, try json(files), try json(nativeProfile), start, bootstrap, &failure)
                guard let input, failure == nil, !input.isEmpty else { throw failure ?? issue() }
                inputs.append(input); identities.append(try json(identity))
            }
        }
        return try open(json(["schema": 4, "execution": "local", "nodes": inputs, "identity_sources": identities]), selectionExecution: selectionExecution)
    }

    static func reopen(_ source: String, selectedProfile: [String: Any]) throws -> IOSNodeChainCONNECTCapture {
        let result = try open(source)
        do {
            guard result.source == source, try json(selectedProfile) == json(result.finalProfile) else { throw issue() }
            return result
        } catch { try? result.plan.close(); throw error }
    }

    static func open(_ source: String, selectionExecution: String = "local") throws -> IOSNodeChainCONNECTCapture {
        guard !source.isEmpty, source.utf8.count <= IOSNodeChainCapture.maximumInputBytes else { throw issue() }
        var failure: NSError?
        let returned = LibboxNewRouterNodeChainCONNECT(source, &failure)
        guard let plan = returned, failure == nil else { try? returned?.close(); throw failure ?? issue() }
        do { return try IOSNodeChainCONNECTCapture(plan: plan, selectionExecution: selectionExecution) }
        catch { try? plan.close(); throw error }
    }

    private init(plan: LibboxRouterNodeChainCONNECT, selectionExecution: String) throws {
        guard ["local", "server", "auto"].contains(selectionExecution) else { throw Self.issue() }
        var failure: NSError?
        let original: String? = plan.source(&failure)
        guard failure == nil, let original else { throw failure ?? Self.issue() }
        let graph: String? = plan.config(&failure)
        guard failure == nil, let graph, !graph.isEmpty, graph.utf8.count <= 4 * 1024 * 1024 else { throw failure ?? Self.issue() }
        let root = try Self.object(Data(original.utf8), maximum: IOSNodeChainCapture.maximumInputBytes)
        guard Set(root.keys) == Set(["schema", "execution", "nodes", "identity_sources"]),
              root["schema"] as? Int == 4, root["execution"] as? String == "local",
              let nodes = root["nodes"] as? [String], (3...IOSMultihopNodeSelection.maximumNodes).contains(nodes.count),
              let identities = root["identity_sources"] as? [String], identities.count == nodes.count,
              identities.enumerated().allSatisfy({ $0.offset == nodes.count - 2 ? $0.element.isEmpty : !$0.element.isEmpty }) else { throw Self.issue() }
        var members: [IOSNodeChainCapture.Member] = []
        for (position, input) in nodes.enumerated() {
            let node = try Self.object(Data(input.utf8), maximum: IOSNodeChainCapture.maximumInputBytes)
            let profile: [String: Any], mode: String, files: String
            if position == nodes.count - 2 {
                guard node["kind"] as? String == "routervpn-node-chain-connect-member", node["schema"] as? Int == 1,
                      let raw = node["capture"] as? String, let config = node["config"] as? String,
                      let saved = try Self.object(Data(raw.utf8), maximum: 8 * 1024 * 1024)["profile"] as? [String: Any] else { throw Self.issue() }
                let typed = try JSONDecoder().decode(RouterProfile.self, from: Data(Self.json(saved).utf8))
                guard IOSImportedCONNECTSource.eligible(typed) else { throw Self.issue() }
                profile = saved; mode = typed.external!.protocolName; files = config
            } else {
                guard node["kind"] as? String == "routervpn-node-launch-input", node["schema"] as? Int == 1,
                      let raw = node["profile_json"] as? String, let selected = node["mode"] as? String,
                      let assets = node["files"] as? String,
                      position < nodes.count - 2 ? IOSMultihopNodeSelection.supportsNativePrefix(selected) : selected == "shadowsocks" else { throw Self.issue() }
                profile = try Self.object(Data(raw.utf8), maximum: 256 * 1024)
                guard profile["node_kind"] as? String == "router-vpn", profile["external"] == nil else { throw Self.issue() }
                mode = selected; files = assets
            }
            try RouterProfile.requireMultihopPolicy(profile, mode: mode, final: position == nodes.count - 1)
            guard let id = profile["id"] as? String else { throw Self.issue() }
            members.append(.init(id: id, mode: mode, profileJSON: try Self.json(profile), filesJSON: files, profile: profile, startFilesJSON: node["start"] as? String))
        }
        let final = try JSONDecoder().decode(RouterProfile.self, from: Data(members[members.count - 1].profileJSON.utf8))
        _ = try IOSMultihopStartLayer.selected(members[members.count - 1].profile)
        guard final.multihopEnabled == true, final.multihopExecution == selectionExecution, let selected = final.multihopNodes,
              selected == members.map({ .init(id: $0.id, mode: $0.mode) }) else { throw Self.issue() }
        try IOSMultihopNodeSelection.validate(selected, execution: "local",
            entryID: final.multihopEntryID, entryMode: final.multihopEntryMode,
            exitID: final.multihopExitID, exitMode: final.multihopExitMode, controlID: final.id)
        let metadata = try Self.object(Data(plan.metadata().utf8), maximum: 65536)
        guard metadata["kind"] as? String == "routervpn-node-chain-connect-source", metadata["schema"] as? Int == 1,
              metadata["source_sha256"] as? String == plan.sourceSHA256(), metadata["config_sha256"] as? String == plan.configSHA256(),
              plan.sourceSHA256().range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              plan.configSHA256().range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let devices = metadata["devices"] as? [[String: Any]], devices.count == members.count else { throw Self.issue() }
        var strict = false, lan = true
        for (position, device) in devices.enumerated() {
            guard device["position"] as? Int == position, device["profile_id"] as? String == members[position].id,
                  let policy = device["kill_switch_policy"] as? String, ["off", "on-connect", "always"].contains(policy),
                  let allowsLAN = device["home_lan_access"] as? Bool else { throw Self.issue() }
            strict = strict || policy != "off"; lan = lan && allowsLAN
        }
        self.plan = plan; self.source = original; self.config = graph; self.members = members
        self.strict = strict; self.homeLANAccess = lan; self.selectionExecution = selectionExecution
    }

    static func reopenProvider(_ configuration: [String: Any]) throws -> IOSNodeChainCONNECTCapture {
        guard configuration["engine"] as? String == "multihop-libbox",
              [IOSNodeChainSOCKSCapture.providerKey, IOSNodeChainProviderCapture.key, IOSNodeChainProviderCapture.executionKey, "entryBundle", "external_entry_bundle", "external_entry_mode", "tor_entry_bundle", "tor_entry_mode", "strategy", "strategy_catalog", "max_source_sha256"].allSatisfy({ configuration[$0] == nil }),
              let source = configuration[providerKey] as? String,
              let data = configuration["bundle"] as? Data else { throw issue() }
        let root = try object(data, maximum: 32 * 1024 * 1024)
        guard let id = root["selectedRouterID"] as? String, let profiles = root["routerProfiles"] as? [[String: Any]],
              profiles.filter({ $0["id"] as? String == id }).count == 1,
              let profile = profiles.first(where: { $0["id"] as? String == id }) else { throw issue() }
        let capture = try reopen(source, selectedProfile: profile)
        do {
            let final = capture.members[capture.members.count - 1]
            guard final.id == id, configuration["mode"] as? String == final.mode,
                  configuration["rawProfileID"] as? String == final.mode,
                  configuration["modeCandidates"] as? [String] == [final.mode],
                  let assets = root["profiles"] as? [String: [String: String]], let selected = assets[final.mode],
                  let original = try JSONSerialization.jsonObject(with: Data(final.filesJSON.utf8)) as? [String: String], selected == original else { throw issue() }
            return capture
        } catch { try? capture.plan.close(); throw error }
    }

    private static func object(_ data: Data, maximum: Int) throws -> [String: Any] {
        guard !data.isEmpty, data.count <= maximum, let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw issue() }
        return value
    }
    private static func json(_ value: Any) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
        guard !data.isEmpty, data.count <= IOSNodeChainCapture.maximumInputBytes else { throw issue() }
        return String(decoding: data, as: UTF8.self)
    }
    static func issue() -> NSError { IOSMultihopNodeSelection.issue("The original ordered CONNECT source, policy or native owner changed.") }
}

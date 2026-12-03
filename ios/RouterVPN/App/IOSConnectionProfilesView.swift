import Foundation
import Network
import SwiftUI

private let iosConnectionProfilesKey = "routervpn.connection-profiles.v1"
private let iosConnectionProfilesFile = "connection-profiles.json"
private let iosConnectionProfilesSchemaVersion = 9
private let iosConnectionProfilesMaximumBytes = 512 * 1024
private let iosConnectionModeKey = "routervpn.unified.mode.v1"
private let iosConnectionCustomPresetsKey = "routervpn.unified.custom-presets.v1"

private struct IOSConnectionCustomPresetMirror: Codable {
    var name: String
    var layers: [String] = []
    var transports: [String]? = nil
    enum CodingKeys: String, CodingKey { case name, layers, transports }
    init(name: String, layers: [String], transports: [String]? = nil) { self.name=name;self.layers=layers;self.transports=transports }
    init(from decoder: Decoder) throws {
        let c=try decoder.container(keyedBy: CodingKeys.self)
        name=try c.decode(String.self,forKey: .name);layers=try c.decodeIfPresent([String].self,forKey: .layers) ?? []
        transports=try c.decodeIfPresent([String].self,forKey: .transports)
        if let transports { guard !c.contains(.layers) else { throw IOSOrderedCustom.issue("CUSTOM transports and legacy layers cannot be combined.") };_=try IOSOrderedCustom.validate(transports) }
    }
    func encode(to encoder: Encoder) throws {
        var c=encoder.container(keyedBy: CodingKeys.self);try c.encode(name,forKey: .name)
        if let transports { try c.encode(transports,forKey: .transports) } else { try c.encode(layers,forKey: .layers) }
    }
}

private struct IOSConnectionSafePreferences: Codable, Hashable {
    static let routerHopModes: Set<String> = ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg", "naive-h2", "naive-h3", "ss-v2ray", "split", "max"]
    static let ordinaryExternalModes: Set<String> = ["wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "shadowsocks", "hysteria2", "openvpn"]
    static let torModes: Set<String> = ["tor", "tor-bridge"]
    static let externalModes = ordinaryExternalModes.union(torModes)
    var homeLANAccess: Bool
    // nil is a legacy record that did not capture ranges. New snapshots use
    // an empty array for the default ranges, so Load can restore that choice.
    var homeLANCIDRs: [String]? = nil
    var killSwitch: Bool
    var killSwitchPolicy: String
    var ipv6Mode: String
    var baseTunnel: String
    var baseFallback: Bool
    var startLayer: String
    var autoRequireEncrypted: Bool
    var autoRequireObfuscation: Bool
    var autoRequirePQ: Bool? = nil
    var splitTunnelMode: String? = nil
    var splitTunnelApps: [String]? = nil
    var dnsUpstreams: [IOSDNSUpstream]? = nil
    var dnsParallel: Bool? = nil
    var mtuPolicy: String
    var manualMTU: Int
    var daitaEnabled: Bool = false
    // nil denotes a legacy snapshot. New snapshots capture zero for an unset
    // rate so Load restores the default choice instead of a later saved rate.
    var daitaRateKbps: Int? = nil
    var jumboTUN: Bool = false
    var startupMode: String
    var autoConnect: Bool
    var dnsMode: String
    var dnsProtocol: String
    var dnsHost: String
    var dnsPort: Int
    var dnsServerName: String
    var dnsPath: String
    var homeDNSCaptured: Bool = false
    var dnsBootstrap: ExternalDNSBootstrap? = nil
    var multihopEnabled: Bool = false
    var multihopEntryID: String? = nil
    var multihopEntryMode: String? = nil
    var multihopExitID: String? = nil
    var multihopExitMode: String? = nil
    var multihopExecution: String? = nil
    var multihopNodes: [IOSMultihopNodeSelection]? = nil

    enum CodingKeys: String, CodingKey {
        case homeLANAccess, homeLANCIDRs, killSwitch, killSwitchPolicy, ipv6Mode, baseTunnel, baseFallback, startLayer
        case autoRequirePQ, splitTunnelMode, splitTunnelApps, dnsUpstreams, dnsParallel
        case autoRequireEncrypted, autoRequireObfuscation, mtuPolicy, manualMTU, startupMode, autoConnect, daitaEnabled, daitaRateKbps, jumboTUN
        case dnsMode, dnsProtocol, dnsHost, dnsPort, dnsServerName, dnsPath, dnsBootstrap, homeDNSCaptured
        case multihopEnabled, multihopEntryMode, multihopEntryID, multihopExitID, multihopExitMode, multihopExecution, multihopNodes
    }
}

private extension IOSConnectionSafePreferences {
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        homeLANAccess = try c.decodeIfPresent(Bool.self, forKey: .homeLANAccess) ?? true
        homeLANCIDRs = try c.decodeIfPresent([String].self, forKey: .homeLANCIDRs)
        killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? false
        killSwitchPolicy = try c.decodeIfPresent(String.self, forKey: .killSwitchPolicy) ?? (killSwitch ? "always" : "off")
        ipv6Mode = try c.decodeIfPresent(String.self, forKey: .ipv6Mode) ?? "on"
        baseTunnel = try c.decodeIfPresent(String.self, forKey: .baseTunnel) ?? "auto"
        baseFallback = try c.decodeIfPresent(Bool.self, forKey: .baseFallback) ?? false
        startLayer = try c.decodeIfPresent(String.self, forKey: .startLayer) ?? "off"
        autoRequirePQ = try c.decodeIfPresent(Bool.self, forKey: .autoRequirePQ)
        splitTunnelMode = try c.decodeIfPresent(String.self, forKey: .splitTunnelMode)
        splitTunnelApps = try c.decodeIfPresent([String].self, forKey: .splitTunnelApps)
        dnsUpstreams = try c.decodeIfPresent([IOSDNSUpstream].self, forKey: .dnsUpstreams)
        dnsParallel = try c.decodeIfPresent(Bool.self, forKey: .dnsParallel)
        autoRequireEncrypted = try c.decodeIfPresent(Bool.self, forKey: .autoRequireEncrypted) ?? false
        autoRequireObfuscation = try c.decodeIfPresent(Bool.self, forKey: .autoRequireObfuscation) ?? false
        mtuPolicy = try c.decodeIfPresent(String.self, forKey: .mtuPolicy) ?? "auto"
        manualMTU = try c.decodeIfPresent(Int.self, forKey: .manualMTU) ?? 0
        daitaEnabled = try c.decodeIfPresent(Bool.self, forKey: .daitaEnabled) ?? false
        daitaRateKbps = try c.decodeIfPresent(Int.self, forKey: .daitaRateKbps)
        jumboTUN = try c.decodeIfPresent(Bool.self, forKey: .jumboTUN) ?? false
        startupMode = try c.decodeIfPresent(String.self, forKey: .startupMode) ?? "smart-auto"
        autoConnect = try c.decodeIfPresent(Bool.self, forKey: .autoConnect) ?? false
        dnsMode = try c.decodeIfPresent(String.self, forKey: .dnsMode) ?? "home"
        dnsProtocol = try c.decodeIfPresent(String.self, forKey: .dnsProtocol) ?? "udp"
        dnsHost = try c.decodeIfPresent(String.self, forKey: .dnsHost) ?? ""
        dnsPort = try c.decodeIfPresent(Int.self, forKey: .dnsPort) ?? 0
        dnsServerName = try c.decodeIfPresent(String.self, forKey: .dnsServerName) ?? ""
        dnsPath = try c.decodeIfPresent(String.self, forKey: .dnsPath) ?? ""
        homeDNSCaptured = try c.decodeIfPresent(Bool.self, forKey: .homeDNSCaptured) ?? false
        dnsBootstrap = try c.decodeIfPresent(ExternalDNSBootstrap.self, forKey: .dnsBootstrap)
        multihopEnabled = try c.decodeIfPresent(Bool.self, forKey: .multihopEnabled) ?? false
        multihopEntryID = try c.decodeIfPresent(String.self, forKey: .multihopEntryID)
        multihopEntryMode = try c.decodeIfPresent(String.self, forKey: .multihopEntryMode)
        guard Self.routerHopModes.union(Self.ordinaryExternalModes).contains(multihopEntryMode ?? "wg") else { throw DecodingError.dataCorruptedError(forKey: .multihopEntryMode, in: c, debugDescription:"Unknown multihop entry transport") }
        multihopExitID = try c.decodeIfPresent(String.self, forKey: .multihopExitID)
        multihopExitMode = try c.decodeIfPresent(String.self, forKey: .multihopExitMode)
        if let mode = multihopExitMode {
            guard Self.routerHopModes.union(Self.externalModes).contains(mode) else {
                throw DecodingError.dataCorruptedError(forKey: .multihopExitMode, in: c, debugDescription: "Unknown multihop exit transport")
            }
        }
        multihopExecution = try c.decodeIfPresent(String.self, forKey: .multihopExecution)
        guard ["local", "server", "auto"].contains(multihopExecution ?? "local") else { throw DecodingError.dataCorruptedError(forKey: .multihopExecution, in: c, debugDescription: "Unknown multihop execution") }
        multihopNodes = try c.decodeIfPresent([IOSMultihopNodeSelection].self, forKey: .multihopNodes)
        if let nodes = multihopNodes {
            try IOSMultihopNodeSelection.validate(nodes, execution: multihopExecution,
                entryID: multihopEntryID, entryMode: multihopEntryMode, exitID: multihopExitID, exitMode: multihopExitMode)
        }
    }
}

private struct IOSConnectionEntryCapture: Codable, Hashable {
    var nodeID: String
    var nodeKind: String
    var nodeProofID: String?
    var externalProtocol: String?
    var externalPublicIP: String?
    var preferences: IOSConnectionSafePreferences
}

private struct IOSConnectionProfileRecord: Identifiable, Codable, Hashable {
    var id: String
    var name: String
    var nodeID: String
    var nodeKind: String
    var mode: String
    var customLayers: [String]
    var preferences: IOSConnectionSafePreferences?
    var updatedAt: Date
    var customTransports: [String]? = nil
    // These public identifiers bind new external snapshots to the imported
    // exit. Tor explicitly retains an empty fixed IP and uses fresh dynamic
    // exit proof when connecting. Bridge lines, keys, private files and tokens
    // remain in the linked node's private store.
    var externalProtocol: String? = nil
    var externalPublicIP: String? = nil
    var entryPolicy: IOSConnectionEntryCapture? = nil
    var chainPolicies: [IOSConnectionEntryCapture]? = nil

    var autoRequirementsSummary: String {
        guard let preferences else { return "AUTO n/a" }
        if preferences.autoRequirePQ == true {
            return (["Post-quantum"] + (preferences.autoRequireEncrypted ? ["encrypted AUTO"] : []) +
                (preferences.autoRequireObfuscation ? ["obfuscated AUTO"] : [])).joined(separator: " · ")
        }
        if preferences.autoRequireEncrypted && preferences.autoRequireObfuscation { return "AUTO Encrypted+Obfuscation" }
        if preferences.autoRequireEncrypted { return "AUTO Encrypted" }
        if preferences.autoRequireObfuscation { return "AUTO Obfuscation" }
        return "AUTO Off"
    }
}

private struct IOSConnectionProfileEnvelope: Codable {
    var schemaVersion: Int
    var profiles: [IOSConnectionProfileRecord]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case profiles
    }
}

@MainActor
private enum IOSConnectionProfileStore {
    private(set) static var lastStoreError = ""

    static func all() -> [IOSConnectionProfileRecord] {
        do {
            let values = try loadAll()
            lastStoreError = ""
            return values
        } catch {
            lastStoreError = error.localizedDescription
            return []
        }
    }

    private static func loadAll() throws -> [IOSConnectionProfileRecord] {
        let decoder = JSONDecoder()
        if let data = try IOSPrivateJSONStore.read(
            iosConnectionProfilesFile,
            maximumBytes: iosConnectionProfilesMaximumBytes
        ) {
            if let envelope = try? decoder.decode(IOSConnectionProfileEnvelope.self, from: data) {
                guard envelope.schemaVersion >= 1, envelope.schemaVersion <= iosConnectionProfilesSchemaVersion else {
                    throw issue("Unsupported connection profile store schema \(envelope.schemaVersion).")
                }
                let values = try validateStoredProfiles(envelope.profiles)
                if envelope.schemaVersion < iosConnectionProfilesSchemaVersion { try persist(values) }
                return sorted(values)
            }
            // The pre-v4 private store was a raw array. Treat that exact shape as
            // known schema v1, validate it fully, then atomically rewrite v8.
            let values = try validateStoredProfiles(decoder.decode([IOSConnectionProfileRecord].self, from: data))
            try persist(values)
            return sorted(values)
        }

        guard let legacy = UserDefaults.standard.data(forKey: iosConnectionProfilesKey) else { return [] }
        guard !legacy.isEmpty, legacy.count <= iosConnectionProfilesMaximumBytes else {
            throw issue("Legacy connection profile store has an invalid size.")
        }
        let values = try validateStoredProfiles(decoder.decode([IOSConnectionProfileRecord].self, from: legacy))
        try persist(values)
        UserDefaults.standard.removeObject(forKey: iosConnectionProfilesKey)
        return sorted(values)
    }

    static func snapshot(model: RouterVPNModel, name rawName: String, id: String? = nil) throws -> IOSConnectionProfileRecord {
        guard !model.profileMutationBlocked else { throw issue("Disconnect or let the active VPN transition finish before saving or updating a connection profile.") }
        let name = try cleanName(rawName)
        guard let selected = model.selectedNodeProfile else { throw issue("Select a linked Router or Custom node first.") }
        let selection: (mode: String, layers: [String])
        if selected.normalizedNodeKind == "external" {
            // External protocols belong to the imported node, independently
            // of whichever Router mode or CUSTOM preset was last selected.
            selection = ("external", [])
        } else {
            let mode = try normalizeMode(UserDefaults.standard.string(forKey: iosConnectionModeKey) ?? "smart-auto")
            selection = (mode, try customLayers(for: mode))
        }
        let completeExternal = selected.normalizedNodeKind == "external" && IOSConnectionSafePreferences.externalModes.contains(selected.external?.protocolName ?? "")
        let torExternal = completeExternal && IOSConnectionSafePreferences.torModes.contains(selected.external?.protocolName ?? "")
        if completeExternal && selected.external?.matchesStartLayer(selected.startLayer) != true { throw issue("The selected external Start Layer no longer matches its private node settings.") }
        let prefs: IOSConnectionSafePreferences?
        if selected.normalizedNodeKind == "router-vpn" || completeExternal {
            prefs = try capturePreferences(selected)
        } else {
            prefs = nil
        }
        var record = IOSConnectionProfileRecord(id: id ?? UUID().uuidString.lowercased(), name: name, nodeID: selected.id,
                                          nodeKind: selected.normalizedNodeKind, mode: selection.mode,
                                          customLayers: selection.layers, preferences: prefs, updatedAt: Date(),
                                          externalProtocol: completeExternal ? selected.external?.protocolName : nil,
                                          externalPublicIP: completeExternal ? selected.external?.expectedPublicIP : nil)
        if selected.normalizedNodeKind == "router-vpn" {
            record.customTransports = try customTransports(for: selection.mode)
            if record.customTransports != nil, selected.multihopEnabled == true { throw issue("Ordered CUSTOM requires one Router node.") }
        }
        if selected.multihopNodes != nil, let source = model.bundle {
            let members = try model.iosNodeChainBundles(for: source)
            guard let nodes = selected.multihopNodes, nodes.count == members.count else { throw issue("The complete ordered selection changed.") }
            record.chainPolicies = try members.enumerated().map { position, member in
                guard member.routerProfiles.filter({ $0.id == nodes[position].id }).count == 1,
                      let profile = member.routerProfiles.first(where: { $0.id == nodes[position].id }) else {
                    throw issue("The selected ordered chain lost a captured node.")
                }
                return IOSConnectionEntryCapture(nodeID: profile.id, nodeKind: profile.normalizedNodeKind,
                    nodeProofID: profile.nodeProofID, externalProtocol: profile.external?.protocolName, externalPublicIP: profile.external?.expectedPublicIP,
                    preferences: try capturePreferences(profile))
            }
        } else if selected.multihopEnabled == true, let source = model.bundle {
            let entryBundle = try model.iosMultihopEntryBundle(for: source)
            guard let entryID = selected.multihopEntryID,
                  entryBundle.routerProfiles.filter({ $0.id == entryID }).count == 1,
                  let entry = entryBundle.routerProfiles.first(where: { $0.id == entryID }) else {
                throw issue("The selected entry no longer has one linked private source.")
            }
            record.entryPolicy = IOSConnectionEntryCapture(nodeID: entry.id, nodeKind: entry.normalizedNodeKind,
                nodeProofID: entry.nodeProofID, externalProtocol: entry.external?.protocolName,
                externalPublicIP: entry.external?.expectedPublicIP, preferences: try capturePreferences(entry))
        }
        let validated = try validateStoredProfiles([record])[0]
        if torExternal, let captured = validated.preferences {
            // Run the shipping Tor parser on the exact normalized preferences
            // that will be saved, without starting a circuit or claiming proof.
            try IOSExternalExecution.validateDeviceDraft(applying(captured, to: selected))
        }
        return validated
    }

    private static func capturePreferences(_ selected: RouterProfile) throws -> IOSConnectionSafePreferences {
        // Native source selection already treats an absent or blank layer as
        // Off. Persist that canonical choice without rewriting the private node.
        let startLayer = (selected.startLayer ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var preferences = IOSConnectionSafePreferences(
                homeLANAccess: selected.homeLANAccess ?? true,
                homeLANCIDRs: selected.homeLANCIDRs ?? [],
                killSwitch: selected.killSwitch ?? false,
                killSwitchPolicy: (selected.killSwitchPolicy ?? (selected.killSwitch == true ? "always" : "off")).lowercased(),
                ipv6Mode: (selected.ipv6Mode ?? "on").lowercased(),
                baseTunnel: (selected.baseTunnel ?? "auto").lowercased(),
                baseFallback: selected.baseFallback ?? false,
                startLayer: startLayer.isEmpty ? "off" : startLayer,
                autoRequireEncrypted: selected.autoRequireEncrypted ?? false,
                autoRequireObfuscation: selected.autoRequireObfuscation ?? false,
                autoRequirePQ: selected.autoRequirePQ ?? false,
                splitTunnelMode: selected.splitTunnelMode ?? "off", splitTunnelApps: selected.splitTunnelApps ?? [],
                dnsUpstreams: selected.dnsUpstreams ?? [], dnsParallel: selected.dnsParallel ?? false,
                mtuPolicy: (selected.mtuPolicy ?? "auto").lowercased(),
                manualMTU: selected.manualMTU ?? 0,
                daitaEnabled: selected.daitaEnabled ?? false,
                daitaRateKbps: selected.daitaRateKbps ?? 0,
                jumboTUN: selected.jumboTUN ?? false,
                startupMode: (selected.startupMode ?? "smart-auto").lowercased(),
                autoConnect: selected.autoConnect ?? false,
                dnsMode: (selected.dnsMode ?? "home").lowercased(),
                dnsProtocol: (selected.dnsProtocol ?? "udp").lowercased(),
                dnsHost: selected.dnsHost ?? "",
                dnsPort: selected.dnsPort ?? 0,
                dnsServerName: selected.dnsServerName ?? "",
                dnsPath: selected.dnsPath ?? "",
                dnsBootstrap: selected.dnsBootstrap,
                multihopEnabled: selected.multihopEnabled ?? false,
                multihopEntryID: selected.multihopEntryID,
                multihopEntryMode: selected.multihopNodes == nil ? selected.multihopEntryMode ?? "wg" : selected.multihopEntryMode,
                multihopExitID: selected.multihopExitID,
                multihopExitMode: selected.multihopExitMode,
                multihopExecution: selected.multihopNodes == nil ? selected.multihopExecution ?? "local" : selected.multihopExecution,
                multihopNodes: selected.multihopNodes
            )
        if selected.normalizedNodeKind == "router-vpn", preferences.dnsMode == "home" {
            let home = try IOSHomeDNSPolicy.resolve(adGuardIPv4: selected.adGuardIPv4, adGuardIPv6: selected.adGuardIPv6,
                ipv6Mode: preferences.ipv6Mode, protocolName: preferences.dnsProtocol, host: preferences.dnsHost,
                port: preferences.dnsPort, serverName: preferences.dnsServerName, path: preferences.dnsPath)
            preferences.homeDNSCaptured = true
            preferences.dnsProtocol = home.type; preferences.dnsHost = home.host; preferences.dnsPort = home.port
            preferences.dnsServerName = home.serverName; preferences.dnsPath = home.path
        }
        return preferences
    }

    static func add(model: RouterVPNModel, name: String) throws -> IOSConnectionProfileRecord {
        var values = try loadAll(); guard values.count < 64 else { throw issue("Connection profile limit reached.") }
        let value = try snapshot(model: model, name: name); values.append(value); try persist(values); return value
    }

    static func appendCandidate(name: String, profiles: [RouterProfile], current: () throws -> Void) throws -> IOSConnectionProfileRecord {
        try current()
        let publicExit = profiles.last?.normalizedNodeKind == "external"
        guard (2...IOSMultihopNodeSelection.physicalTraversalDepth).contains(profiles.count),
              let final = publicExit ? profiles.first : profiles.last, final.normalizedNodeKind == "router-vpn",
              let nodes = final.multihopNodes, !publicExit || final.multihopExecution == "local" && IOSMultihopNodeSelection.externalExitReferences(nodes, controlID: final.id, execution: final.multihopExecution),
              nodes.count == profiles.count, nodes.last?.mode == "shadowsocks",
              let execution = final.multihopExecution, ["local", "server", "auto"].contains(execution),
              nodes.map(\.id) == profiles.map(\.id) else { throw issue("The proposed future chain lost its complete original policies.") }
        try IOSMultihopNodeSelection.validate(nodes, execution: execution, entryID: nil, entryMode: nil,
            exitID: nil, exitMode: nil, controlID: final.id)
        var record = IOSConnectionProfileRecord(id: UUID().uuidString.lowercased(), name: try cleanName(name),
            nodeID: final.id, nodeKind: "router-vpn", mode: publicExit ? nodes[0].mode : "shadowsocks", customLayers: [],
            preferences: try capturePreferences(final), updatedAt: Date())
        record.chainPolicies = try profiles.map { profile in
            IOSConnectionEntryCapture(nodeID: profile.id, nodeKind: profile.normalizedNodeKind,
                nodeProofID: profile.nodeProofID, externalProtocol: profile.external?.protocolName,
                externalPublicIP: profile.external?.expectedPublicIP, preferences: try capturePreferences(profile))
        }
        record = try validateStoredProfiles([record])[0]
        var values = try loadAll(); guard values.count < 64 else { throw issue("Connection profile limit reached.") }
        values.append(record)
        try current() // Final fresh source/receipt observation immediately before atomic profile write.
        try persist(values)
        return record
    }

    static func update(model: RouterVPNModel, id: String, name: String) throws -> IOSConnectionProfileRecord {
        var values = try loadAll(); guard let index = values.firstIndex(where: { $0.id == id }) else { throw issue("Connection profile was not found.") }
        let value = try snapshot(model: model, name: name, id: id); values[index] = value; try persist(values); return value
    }

    static func delete(model: RouterVPNModel, id: String) throws {
        guard !model.profileMutationBlocked else { throw issue("Disconnect or let the active VPN transition finish before deleting a connection profile.") }
        var values = try loadAll(); let before = values.count; values.removeAll { $0.id == id }; guard values.count != before else { throw issue("Connection profile was not found.") }; try persist(values)
    }

    static func load(model: RouterVPNModel, id: String) throws -> IOSConnectionProfileRecord {
        guard !model.profileMutationBlocked else { throw issue("Disconnect or let the active VPN transition finish before loading a connection profile.") }
        guard let saved = try loadAll().first(where: { $0.id == id }) else { throw issue("Connection profile was not found.") }
        let linkedNodes = model.allNodeProfiles.filter { $0.id == saved.nodeID }
        guard linkedNodes.count == 1, let linked = linkedNodes.first, linked.normalizedNodeKind == saved.nodeKind else {
            throw issue("The linked node referenced by this connection profile is missing or changed type.")
        }
        guard let nodeData = IOSNodeBundleStore.shared.bundleData(containing: saved.nodeID, current: model.bundle),
              var bundle = try? JSONDecoder().decode(ClientBundle.self, from: nodeData),
              bundle.routerProfiles.filter({ $0.id == saved.nodeID }).count == 1,
              let index = bundle.routerProfiles.firstIndex(where: { $0.id == saved.nodeID }) else { throw issue("Linked node bundle could not be loaded.") }

        if saved.nodeKind == "external" {
            guard bundle.routerProfiles[index].normalizedNodeKind == "external" else { throw issue("The saved external node changed type in its linked bundle.") }
            if let prefs = saved.preferences {
                var profile = bundle.routerProfiles[index]
                guard let selected = profile.external, selected.protocolName == saved.externalProtocol,
                      selected.expectedPublicIP == saved.externalPublicIP,
                      linked.external?.protocolName == saved.externalProtocol,
                      linked.external?.expectedPublicIP == saved.externalPublicIP else {
                    throw issue("The saved external connection references a different imported exit protocol or public identity.")
                }
                profile = applying(prefs, to: profile)
                guard profile.external?.matchesStartLayer(profile.startLayer) == true else { throw issue("The saved Start Layer no longer matches this private external node. Restore its provisioned layer or update the connection profile.") }
                if IOSConnectionSafePreferences.torModes.contains(profile.external?.protocolName ?? "") {
                    try IOSExternalExecution.validateDeviceDraft(profile)
                }
                bundle.routerProfiles[index] = profile
                bundle.selectedRouterID = saved.nodeID
                bundle.profileSchemaVersion = max(bundle.profileSchemaVersion, 4)
                bundle.endpoint = profile.endpoint
            }
            // Old external records deliberately contain no preference snapshot.
            // They retain selection-only behavior; new records restore policy.
            bundle.selectedRouterID = saved.nodeID
            do { try applySavedPath(saved, selected: bundle, original: nodeData, model: model) }
            catch { throw issue("Could not select the saved Custom/external node: \(error.localizedDescription)") }
            UserDefaults.standard.set("smart-auto", forKey: iosConnectionModeKey)
            return saved
        }

        guard let prefs = saved.preferences else { throw issue("Router connection profile is missing its non-secret preference snapshot.") }
        let effectiveMode = try normalizeMode(saved.mode)
        let preparedPreset = try preparedCustomPresetData(mode: effectiveMode, layers: saved.customLayers, transports: saved.customTransports)
        var profile = applying(prefs, to: bundle.routerProfiles[index])
        profile.customTransports = saved.customTransports
        profile.customLayers = saved.customTransports == nil && !saved.customLayers.isEmpty ? saved.customLayers : nil
        bundle.routerProfiles[index] = profile
        if saved.customTransports != nil { _ = try IOSRuntimeSelector.selectCustom(bundle: bundle) }
        bundle.selectedRouterID = saved.nodeID
        bundle.profileSchemaVersion = max(bundle.profileSchemaVersion, 4)
        // Cross-node Load must switch the complete runtime bundle, not only its
        // visible id while retaining another home's keys and generated profiles.
        bundle.nodeProofID = profile.nodeProofID ?? bundle.nodeProofID
        bundle.endpoint = profile.endpoint
        bundle.apiToken = profile.apiToken
        bundle.routerAPI = profile.routerAPI
        bundle.adGuardIPv4 = profile.adGuardIPv4
        bundle.adGuardIPv6 = profile.adGuardIPv6
        do { try applySavedPath(saved, selected: bundle, original: nodeData, model: model) }
        catch { throw issue("Could not apply saved connection preferences: \(error.localizedDescription)") }
        UserDefaults.standard.set(effectiveMode, forKey: iosConnectionModeKey)
        if let preparedPreset { UserDefaults.standard.set(preparedPreset, forKey: iosConnectionCustomPresetsKey) }
        return saved
    }

    private static func applySavedPath(_ saved: IOSConnectionProfileRecord, selected: ClientBundle,
                                       original: Data, model: RouterVPNModel) throws {
        if let captures = saved.chainPolicies {
            try applySavedChain(saved, captures: captures, selected: selected, original: original, model: model)
            return
        }
        guard let capture = saved.entryPolicy else {
            // Historical snapshots did not capture entry settings. Keep their
            // reference-only behavior; never fabricate a captured entry policy.
            if saved.preferences?.multihopEnabled == true { _ = try model.iosMultihopEntryBundle(for: selected) }
            try model.importBundle(JSONEncoder().encode(selected))
            return
        }
        guard let entryData = IOSNodeBundleStore.shared.bundleData(containing: capture.nodeID, current: model.bundle),
              var entryBundle = try? JSONDecoder().decode(ClientBundle.self, from: entryData),
              entryBundle.routerProfiles.filter({ $0.id == capture.nodeID }).count == 1,
              let index = entryBundle.routerProfiles.firstIndex(where: { $0.id == capture.nodeID }) else {
            throw issue("The captured entry is no longer linked.")
        }
        let source = entryBundle.routerProfiles[index]
        guard source.normalizedNodeKind == capture.nodeKind, source.nodeProofID == capture.nodeProofID,
              source.external?.protocolName == capture.externalProtocol,
              source.external?.expectedPublicIP == capture.externalPublicIP else {
            throw issue("The captured entry's paired identity or external protocol/public identity changed. Update the saved connection profile.")
        }
        let restored = applying(capture.preferences, to: source)
        if restored.normalizedNodeKind == "external" {
            guard restored.external?.matchesStartLayer(restored.startLayer) == true else {
                throw issue("The saved entry Start Layer no longer matches its private provisioned transport.")
            }
        }
        entryBundle.routerProfiles[index] = restored
        entryBundle.selectedRouterID = capture.nodeID
        var selected = selected
        let replacements: [(original: Data, updated: ClientBundle)]
        if entryData == original {
            guard let index = selected.routerProfiles.firstIndex(where: { $0.id == capture.nodeID }) else {
                throw issue("The captured entry changed its private record.")
            }
            selected.routerProfiles[index] = restored
            replacements = [(original, selected)]
        } else { replacements = [(original, selected), (entryData, entryBundle)] }
        try model.restoreConnectionProfile(replacements, selectedID: saved.nodeID)
    }

    private static func applySavedChain(_ saved: IOSConnectionProfileRecord, captures: [IOSConnectionEntryCapture],
                                       selected: ClientBundle, original: Data, model: RouterVPNModel) throws {
        guard let nodes = saved.preferences?.multihopNodes, nodes.count == captures.count else {
            throw issue("The saved ordered chain lost one of its captured policies.")
        }
        let publicExit = IOSMultihopNodeSelection.externalExitReferences(nodes, controlID: saved.nodeID, execution: saved.preferences?.multihopExecution)
        let independentImports = !publicExit && IOSMultihopNodeSelection.usesIndependentImports(nodes, execution: saved.preferences?.multihopExecution)
        var replacements: [(original: Data, updated: ClientBundle)] = [(original, selected)]
        for (position, capture) in captures.enumerated() {
            guard nodes[position].id == capture.nodeID,
                  let data = IOSNodeBundleStore.shared.bundleData(containing: capture.nodeID, current: model.bundle),
                  let source = try? JSONDecoder().decode(ClientBundle.self, from: data),
                  source.routerProfiles.filter({ $0.id == capture.nodeID }).count == 1,
                  let profile = source.routerProfiles.first(where: { $0.id == capture.nodeID }),
                  profile.normalizedNodeKind == capture.nodeKind, profile.nodeProofID == capture.nodeProofID,
                  (profile.external == nil && capture.externalProtocol == nil && capture.externalPublicIP == nil ||
                   (publicExit ? position > 0 && IOSImportedShadowsocksSource.eligibleLiteral(profile) : independentImports ? IOSMultihopNodeSelection.supportsLocalImportedNode(nodes[position].mode, position: position, count: nodes.count, importedEntry: IOSMultihopNodeSelection.usesLocalImportedEntry(nodes)) && IOSImportedShadowsocksSource.eligibleIndependent(profile, position: position, hostnamePosition: IOSMultihopNodeSelection.permitsHostnamePosition(nodes, execution: saved.preferences?.multihopExecution, position: position) ? position : nil) : IOSMultihopNodeSelection.supportsImportedMiddle(nodes[position].mode, position: position, count: nodes.count)) && (nodes[position].mode == "shadowsocks" && IOSImportedShadowsocksSource.eligible(profile) || nodes[position].mode == "socks5" && IOSImportedSOCKSSource.eligible(profile) || nodes[position].mode == profile.external?.protocolName && (IOSImportedCONNECTSource.eligible(profile) || IOSImportedOpenVPNSource.eligible(profile))) && capture.externalProtocol == profile.external?.protocolName && capture.externalPublicIP == profile.external?.expectedPublicIP) else {
                throw issue("A saved chain member is missing or its original paired/external identity changed. Update the saved connection profile.")
            }
            if capture.nodeID == saved.nodeID {
                guard data == original, capture.preferences == saved.preferences else {
                    throw issue("The chain's final control policy no longer matches its original capture.")
                }
                continue
            }
            let restored = applying(capture.preferences, to: profile)
            let replacementIndex: Int
            if let index = replacements.firstIndex(where: { $0.original == data }) { replacementIndex = index }
            else {
                replacementIndex = replacements.count
                replacements.append((data, source))
            }
            guard let index = replacements[replacementIndex].updated.routerProfiles.firstIndex(where: { $0.id == capture.nodeID }) else {
                throw issue("The saved chain member moved to another private record.")
            }
            replacements[replacementIndex].updated.routerProfiles[index] = restored
            if data != original {
                replacements[replacementIndex].updated.selectedRouterID = restored.id
                replacements[replacementIndex].updated.nodeProofID = restored.nodeProofID ?? ""
                replacements[replacementIndex].updated.endpoint = restored.endpoint
                replacements[replacementIndex].updated.routerAPI = restored.routerAPI
                replacements[replacementIndex].updated.apiToken = restored.apiToken
                replacements[replacementIndex].updated.adGuardIPv4 = restored.adGuardIPv4
                replacements[replacementIndex].updated.adGuardIPv6 = restored.adGuardIPv6
            }
        }
        let packetFinal = saved.preferences?.multihopExecution == "local" && IOSMultihopNodeSelection.supportsNativePrefix(nodes.last?.mode ?? "")
        if independentImports || publicExit || packetFinal {
            // A complete staged graph is compiled before any durable write.
            // Read each member by its captured ID, including several members
            // that share one linked record. The store rechecks originals and
            // commits all replacements atomically after this preview.
            guard let proposed = replacements.first(where: { $0.original == original })?.updated else { throw issue("The final staged record is missing.") }
            let staged = try model.iosNodeChainBundles(for: proposed, capturedBundles: replacements.map(\.updated))
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
            let bundles = try staged.map { try encoder.encode($0) }
            if let requested = saved.preferences?.multihopExecution, ["server", "auto"].contains(requested) {
                let preview = try IOSNodeChainExecutionCapture.compile(bundles: bundles, requested: requested)
                try preview.close()
            } else {
                let preview = try IOSNodeChainCapture.compile(bundles: bundles)
                try preview.plan.close()
            }
        }
        try model.restoreConnectionProfile(replacements, selectedID: saved.nodeID)
    }

    private static func applying(_ prefs: IOSConnectionSafePreferences, to source: RouterProfile) -> RouterProfile {
        var profile = source
        profile.homeLANAccess = prefs.homeLANAccess
        if let ranges = prefs.homeLANCIDRs { profile.homeLANCIDRs = ranges }
        profile.killSwitch = prefs.killSwitch
        profile.killSwitchPolicy = prefs.killSwitchPolicy
        profile.ipv6Mode = prefs.ipv6Mode
        profile.baseTunnel = prefs.baseTunnel
        profile.baseFallback = prefs.baseFallback
        profile.startLayer = prefs.startLayer
        profile.autoRequireEncrypted = prefs.autoRequireEncrypted
        profile.autoRequireObfuscation = prefs.autoRequireObfuscation
        if let pq = prefs.autoRequirePQ { profile.autoRequirePQ = pq }
        if let split = prefs.splitTunnelMode { profile.splitTunnelMode = split; profile.splitTunnelApps = prefs.splitTunnelApps }
        if let upstreams = prefs.dnsUpstreams { profile.dnsUpstreams = upstreams; profile.dnsParallel = prefs.dnsParallel }
        profile.mtuPolicy = prefs.mtuPolicy
        profile.manualMTU = prefs.manualMTU
        profile.daitaEnabled = prefs.daitaEnabled
        if let rate = prefs.daitaRateKbps { profile.daitaRateKbps = rate }
        profile.jumboTUN = prefs.jumboTUN
        profile.startupMode = prefs.startupMode
        profile.autoConnect = prefs.autoConnect
        profile.dnsMode = prefs.dnsMode
        profile.dnsProtocol = prefs.dnsProtocol
        profile.dnsHost = prefs.dnsHost
        profile.dnsPort = prefs.dnsPort
        profile.dnsServerName = prefs.dnsServerName
        profile.dnsPath = prefs.dnsPath
        profile.dnsBootstrap = prefs.dnsBootstrap
        profile.multihopEnabled = prefs.multihopEnabled
        profile.multihopEntryID = prefs.multihopEntryID
        profile.multihopEntryMode = prefs.multihopNodes == nil ? prefs.multihopEntryMode ?? "wg" : prefs.multihopEntryMode
        profile.multihopExitID = prefs.multihopExitID
        profile.multihopExitMode = prefs.multihopExitMode
        profile.multihopExecution = prefs.multihopExecution ?? "local"
        profile.multihopNodes = prefs.multihopNodes
        return profile
    }

    private static func persist(_ values: [IOSConnectionProfileRecord]) throws {
        let validated = try validateStoredProfiles(values)
        let envelope = IOSConnectionProfileEnvelope(schemaVersion: iosConnectionProfilesSchemaVersion, profiles: validated)
        let data = try JSONEncoder().encode(envelope)
        try IOSPrivateJSONStore.write(
            data,
            filename: iosConnectionProfilesFile,
            maximumBytes: iosConnectionProfilesMaximumBytes
        )
    }

    private static func validateStoredProfiles(_ values: [IOSConnectionProfileRecord]) throws -> [IOSConnectionProfileRecord] {
        guard values.count <= 64 else { throw issue("Connection profile limit exceeded.") }
        var ids = Set<String>()
        var validated: [IOSConnectionProfileRecord] = []
        validated.reserveCapacity(values.count)
        for value in values {
            var record = value
            record.name = try cleanName(value.name)
            guard !value.id.isEmpty, value.id.count <= 128, ids.insert(value.id).inserted else {
                throw issue("Connection profile store contains an invalid or duplicate id.")
            }
            let nodeID = value.nodeID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard (value.nodeKind == "router-vpn" || value.nodeKind == "external"),
                  !nodeID.isEmpty, nodeID.count <= 128,
                  nodeID.unicodeScalars.allSatisfy({ CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-").contains($0) }) else {
                throw issue("Connection profile store contains an invalid node reference.")
            }
            record.nodeID = nodeID
            record.mode = try normalizeMode(value.mode)
            record.customLayers = try normalizeLayers(value.customLayers)
            if let transports = value.customTransports {
                guard record.customLayers.isEmpty, IOSCustomPresetName.suffix(in: record.mode) != nil,
                      value.preferences?.multihopEnabled != true else { throw issue("Saved ordered CUSTOM contains unrelated or legacy policy.") }
                record.customTransports = try IOSOrderedCustom.validate(transports)
            }
            if value.nodeKind == "router-vpn" {
                guard record.externalProtocol == nil, record.externalPublicIP == nil else { throw issue("Router connection profile contains external identity fields.") }
                guard let preferences = value.preferences else {
                    throw issue("Router connection profile is missing its non-secret preference snapshot.")
                }
                record.preferences = try validatePreferences(preferences)
                if let nodes = preferences.multihopNodes {
                    try IOSMultihopNodeSelection.validate(nodes, execution: preferences.multihopExecution,
                        entryID: preferences.multihopEntryID, entryMode: preferences.multihopEntryMode,
                        exitID: preferences.multihopExitID, exitMode: preferences.multihopExitMode, controlID: record.nodeID)
                } else if preferences.multihopEnabled, preferences.multihopExitID != record.nodeID {
                    throw issue("Saved multihop exit does not match the connection profile's node.")
                }
                if record.mode == "external" { throw issue("Router connection profile cannot use external mode.") }
            } else {
                guard record.customLayers.isEmpty, record.customTransports == nil, record.mode == "external" else {
                    throw issue("External connection profile contains Router-only saved policy.")
                }
                if let preferences = value.preferences {
                    guard let protocolName = record.externalProtocol, IOSConnectionSafePreferences.externalModes.contains(protocolName),
                          let address = record.externalPublicIP, address.count <= 64,
                          address == address.trimmingCharacters(in: .whitespacesAndNewlines), !address.contains("%") else {
                        throw issue("External connection profile has no exact imported protocol and public exit identity.")
                    }
                    let tor = IOSConnectionSafePreferences.torModes.contains(protocolName)
                    guard tor ? address.isEmpty : (IPv4Address(address) != nil || IPv6Address(address) != nil) else {
                        throw issue("External connection profile must retain its exact fixed or dynamic exit identity.")
                    }
                    record.preferences = try validatePreferences(preferences, external: true, tor: tor)
                    if record.preferences?.startLayer != "off" && !ExternalNodeConfig.serverExecutionProtocols.contains(protocolName) {
                        throw issue("Saved external Start Layer requires a supported provisioned exit transport.")
                    }
                    if preferences.multihopEnabled {
                        guard preferences.multihopExitID == record.nodeID, preferences.multihopExitMode == protocolName,
                              preferences.multihopEntryMode != nil,
                              ["local", "server", "auto"].contains(preferences.multihopExecution ?? "local"),
                              tor || (preferences.multihopExecution ?? "local") == "local" || ExternalNodeConfig.serverExecutionProtocols.contains(protocolName) else {
                            throw issue("Saved external multihop must retain this exact exit and a compatible execution choice.")
                        }
                    }
                } else {
                    guard record.externalProtocol == nil, record.externalPublicIP == nil else { throw issue("External identity cannot be detached from its saved policy.") }
                }
            }
            if let nodes = record.preferences?.multihopNodes {
                guard record.nodeKind == "router-vpn", record.entryPolicy == nil,
                      var captures = record.chainPolicies, captures.count == nodes.count else {
                    throw issue("Saved ordered chain policies are incomplete or mixed with a separate entry.")
                }
                let publicExit = IOSMultihopNodeSelection.externalExitReferences(nodes, controlID: record.nodeID, execution: record.preferences?.multihopExecution)
                let importedEntry = IOSMultihopNodeSelection.usesLocalImportedEntry(nodes) && captures.contains { $0.nodeKind == "external" }
                var proofs = Set<String>()
                for position in captures.indices {
                    var capture = captures[position]
                    if capture.nodeKind == "external" {
                        guard (publicExit ? position > 0 : IOSMultihopNodeSelection.usesIndependentImports(nodes, execution: record.preferences?.multihopExecution) ? IOSMultihopNodeSelection.supportsLocalImportedNode(nodes[position].mode, position: position, count: nodes.count, importedEntry: IOSMultihopNodeSelection.usesLocalImportedEntry(nodes)) : IOSMultihopNodeSelection.supportsImportedMiddle(nodes[position].mode, position: position, count: nodes.count)), capture.nodeID == nodes[position].id,
                              capture.nodeProofID == nil || capture.nodeProofID == "", capture.externalProtocol == nodes[position].mode, capture.externalPublicIP?.isEmpty == false,
                              capture.preferences.startLayer == "off" else { throw issue("The saved imported middle lost its original external identity.") }
                        capture.preferences = try validatePreferences(capture.preferences, external: true, orderedWireGuardEntry: publicExit)
                        captures[position] = capture; continue
                    }
                    guard (!publicExit || position == 0), !(importedEntry && position < 2), capture.nodeID == nodes[position].id, capture.nodeKind == "router-vpn",
                          let proof = capture.nodeProofID, proof.range(of: "\\A[0-9a-f]{64}\\z", options: .regularExpression) != nil,
                          proofs.insert(proof).inserted, capture.externalProtocol == nil, capture.externalPublicIP == nil else {
                        throw issue("Saved ordered chain member policy has another position or paired identity.")
                    }
                    capture.preferences = try validatePreferences(capture.preferences)
                    if position == (publicExit ? 0 : nodes.count - 1), capture.preferences != record.preferences {
                        throw issue("Saved ordered chain final policy does not match its control profile.")
                    }
                    captures[position] = capture
                }
                record.chainPolicies = captures
            } else if record.chainPolicies != nil {
                throw issue("Saved node policies cannot be detached from their ordered selection.")
            }
            if var entry = record.entryPolicy {
                guard record.preferences?.multihopEnabled == true,
                      record.preferences?.multihopEntryID == entry.nodeID,
                      entry.nodeID != record.nodeID,
                      entry.nodeID.range(of: "\\A[A-Za-z0-9._-]{1,128}\\z", options: .regularExpression) != nil else {
                    throw issue("Saved entry policy is not owned by this connection's exact graph.")
                }
                if entry.nodeKind == "router-vpn" {
                    guard let proof = entry.nodeProofID, proof.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                          entry.externalProtocol == nil, entry.externalPublicIP == nil else {
                        throw issue("Saved Router entry has no exact paired public identity.")
                    }
                    entry.preferences = try validatePreferences(entry.preferences)
                } else {
                    guard entry.nodeKind == "external", (entry.nodeProofID ?? "").isEmpty,
                          let proto = entry.externalProtocol, IOSConnectionSafePreferences.ordinaryExternalModes.contains(proto),
                          let address = entry.externalPublicIP, !address.contains("%"),
                          IPv4Address(address) != nil || IPv6Address(address) != nil else {
                        throw issue("Saved external entry has no exact protocol/public identity.")
                    }
                    entry.preferences = try validatePreferences(entry.preferences, external: true)
                }
                record.entryPolicy = entry
            }
            validated.append(record)
        }
        return validated
    }

    private static func validatePreferences(_ value: IOSConnectionSafePreferences, external: Bool = false, tor: Bool = false, orderedWireGuardEntry: Bool = false) throws -> IOSConnectionSafePreferences {
        var p = value
        if tor, let rate = p.daitaRateKbps, rate != 0 && !(32...192).contains(rate) {
            throw issue("Connection profile Tor cover rate must be 0 or 32–192 kbps.")
        }
        if let ranges = p.homeLANCIDRs {
            guard ranges.count <= 32, ranges.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 64 && !$0.unicodeScalars.contains(where: { $0.value < 0x21 || $0.value == 0x7f }) }) else {
                throw issue("Connection profile contains invalid saved LAN ranges.")
            }
        }
        p.killSwitchPolicy = p.killSwitchPolicy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["off", "on-connect", "always"].contains(p.killSwitchPolicy) || (external && p.killSwitchPolicy == "strict") else { throw issue("Connection profile contains an invalid kill-switch policy.") }
        // External startup also honors the independently imported Boolean.
        // A true flag with explicit Off must not lose protection on Load.
        if !external { p.killSwitch = p.killSwitchPolicy != "off" }

        p.ipv6Mode = p.ipv6Mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["on", "auto", "off"].contains(p.ipv6Mode) else { throw issue("Connection profile contains an invalid IPv6 policy.") }
        p.baseTunnel = p.baseTunnel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["auto", "wg", "awg"].contains(p.baseTunnel) else { throw issue("Connection profile contains an invalid WG/AWG base.") }
        p.startLayer = p.startLayer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["off", "aes-256-gcm", "aes-256-gcm+xor-whitening"].contains(p.startLayer) else { throw issue("Connection profile contains an invalid Start Layer preference.") }
        p.mtuPolicy = p.mtuPolicy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["auto", "manual", "fixed", "default"].contains(p.mtuPolicy) else { throw issue("Connection profile contains an invalid MTU policy.") }
        if ["manual", "fixed"].contains(p.mtuPolicy) {
            guard (1280...9000).contains(p.manualMTU) else { throw issue("Connection profile manual MTU must be 1280–9000.") }
        } else {
            p.manualMTU = 0
        }
        if let nodes = p.multihopNodes {
            guard !external else { throw issue("An ordered chain currently requires a paired Router control profile.") }
            try IOSMultihopNodeSelection.validate(nodes, execution: p.multihopExecution,
                entryID: p.multihopEntryID, entryMode: p.multihopEntryMode, exitID: p.multihopExitID, exitMode: p.multihopExitMode)
        } else if p.multihopEnabled {
            // Entry source kind is independent of the final node kind. Exact
            // graph support is checked by iosMultihopEntryBundle before adoption.
            guard let entry = p.multihopEntryID, let exit = p.multihopExitID, entry != exit,
                  [entry, exit].allSatisfy({ $0.range(of: "\\A[A-Za-z0-9._-]{1,128}\\z", options: .regularExpression) != nil }),
                  let mode = p.multihopExitMode,
                  (external ? IOSConnectionSafePreferences.externalModes : IOSConnectionSafePreferences.routerHopModes).contains(mode),
                  IOSConnectionSafePreferences.routerHopModes.union(IOSConnectionSafePreferences.ordinaryExternalModes).contains(p.multihopEntryMode ?? "wg") else {
                throw issue("Saved multihop requires distinct linked entry/exit ids and a supported exit transport.")
            }
        }
        p.startupMode = p.startupMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard ["smart-auto", "auto", "last", "manual"].contains(p.startupMode) else { throw issue("Connection profile contains an invalid startup policy.") }

        p.dnsMode = p.dnsMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if external && p.dnsMode.isEmpty { p.dnsMode = "home" }
        p.dnsProtocol = p.dnsProtocol.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        p.dnsHost = p.dnsHost.trimmingCharacters(in: .whitespacesAndNewlines)
        p.dnsServerName = p.dnsServerName.trimmingCharacters(in: .whitespacesAndNewlines)
        p.dnsPath = p.dnsPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard IOSDNSRuntimePolicy.modeIDs.contains(p.dnsMode) else { throw issue("Connection profile contains an invalid DNS mode.") }
        guard p.dnsHost.count <= 253, p.dnsServerName.count <= 253, p.dnsPath.count <= 2048 else { throw issue("Connection profile DNS fields are oversized.") }
        let invalidDNSScalar: (Unicode.Scalar) -> Bool = { $0.value < 0x21 || $0.value == 0x7f }
        guard !p.dnsHost.unicodeScalars.contains(where: invalidDNSScalar), !p.dnsServerName.unicodeScalars.contains(where: invalidDNSScalar) else {
            throw issue("Connection profile DNS host/server name contains invalid characters.")
        }
        try IOSDNSUpstream.validate(p.dnsUpstreams ?? [], parallel: p.dnsParallel == true)
        if p.dnsParallel == true, let first = p.dnsUpstreams?.first {
            guard !tor, p.dnsMode == "custom", p.dnsProtocol == first.transport, p.dnsHost == first.host,
                  p.dnsPort == first.port, p.dnsServerName == (first.serverName ?? ""), p.dnsPath == (first.path ?? "") else {
                throw issue("Saved parallel DNS does not match its primary resolver.")
            }
            return p
        }
        if external {
            guard ["", "udp", "tcp", "tls", "https", "h3", "dot", "doh", "doh3"].contains(p.dnsProtocol),
                  (0...65535).contains(p.dnsPort),
                  p.dnsPath.isEmpty || (p.dnsPath.hasPrefix("/") && !p.dnsPath.unicodeScalars.contains(where: { $0.value < 0x21 || $0.value == 0x7f })) else {
                throw issue("External connection profile contains an invalid captured DNS transport, port or path.")
            }
            if p.dnsMode == "home", !p.multihopEnabled, !tor, !orderedWireGuardEntry { throw issue("Home AdGuard requires a captured AI-Board-VPN entry for an ordinary external exit.") }
            if ["custom", "dot", "doh", "doh3"].contains(p.dnsMode), p.dnsHost.isEmpty { throw issue("External connection profile requires the selected resolver host.") }
            if p.dnsMode == "custom", p.dnsProtocol.isEmpty { throw issue("External Custom DNS requires its explicit saved transport.") }
            // The shared compiler owns preset defaults and actual DNS proof.
            // Keep custom/Home transports, ports and TLS identities unchanged.
            return p
        }
        if p.homeDNSCaptured {
            guard p.dnsMode == "home" else { throw issue("A captured Home DNS policy must retain Home mode.") }
            let home = try IOSHomeDNSPolicy.normalize(protocolName: p.dnsProtocol, host: p.dnsHost,
                port: p.dnsPort, serverName: p.dnsServerName, path: p.dnsPath)
            p.dnsProtocol = home.type; p.dnsHost = home.host; p.dnsPort = home.port
            p.dnsServerName = home.serverName; p.dnsPath = home.path
            return p
        }
        if p.dnsMode == "rescue", let https = try IOSPairedRescueHTTPS.resolve(protocolName: p.dnsProtocol,
            host: p.dnsHost, port: p.dnsPort, serverName: p.dnsServerName, path: p.dnsPath) {
            p.dnsProtocol = "https"; p.dnsHost = https.host; p.dnsPort = https.port
            p.dnsServerName = https.serverName; p.dnsPath = https.path
            return p
        }
        switch p.dnsMode {
        case "home", "fastest", "rescue":
            p.dnsProtocol = "udp"; p.dnsHost = ""; p.dnsPort = 53; p.dnsServerName = ""; p.dnsPath = ""
        case "custom":
            if p.dnsProtocol.isEmpty { p.dnsProtocol = "udp" }
            guard ["udp", "tcp"].contains(p.dnsProtocol) else { throw issue("Custom DNS in a connection profile must use UDP or TCP.") }
            guard !p.dnsHost.isEmpty else { throw issue("Custom DNS in a connection profile requires a resolver host.") }
            if p.dnsPort == 0 { p.dnsPort = 53 }
            p.dnsServerName = ""; p.dnsPath = ""
        case "dot":
            p.dnsProtocol = "tls"
            guard !p.dnsHost.isEmpty else { throw issue("DoT connection profile requires a resolver host.") }
            if p.dnsPort == 0 { p.dnsPort = 853 }
            p.dnsPath = ""
        case "doh":
            p.dnsProtocol = "https"
            guard !p.dnsHost.isEmpty else { throw issue("DoH connection profile requires a resolver host.") }
            if p.dnsPort == 0 { p.dnsPort = 443 }
            if p.dnsPath.isEmpty { p.dnsPath = "/dns-query" }
            guard p.dnsPath.hasPrefix("/") else { throw issue("DoH connection profile path must begin with /.") }
        case "doh3":
            p.dnsProtocol = "h3"
            guard !p.dnsHost.isEmpty else { throw issue("DoH3 connection profile requires a resolver host.") }
            if p.dnsPort == 0 { p.dnsPort = 443 }
            if p.dnsPath.isEmpty { p.dnsPath = "/dns-query" }
            guard p.dnsPath.hasPrefix("/") else { throw issue("DoH3 connection profile path must begin with /.") }
        default: break
        }
        guard (1...65535).contains(p.dnsPort) else { throw issue("Connection profile contains an invalid DNS port.") }
        if ["dot", "doh", "doh3"].contains(p.dnsMode) {
            let literal = IPv4Address(p.dnsHost) != nil || IPv6Address(p.dnsHost) != nil
            if p.dnsServerName.isEmpty, !literal { p.dnsServerName = p.dnsHost }
            if literal && p.dnsServerName.isEmpty { throw issue("Encrypted DNS to a literal IP requires a TLS server name.") }
        }
        return p
    }

    private static func sorted(_ values: [IOSConnectionProfileRecord]) -> [IOSConnectionProfileRecord] {
        values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func cleanName(_ value: String) throws -> String {
        let clean = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, clean.count <= 64, clean.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7f }) else { throw issue("Connection profile name must be 1–64 printable characters.") }
        return clean
    }

    private static func normalizeMode(_ value: String) throws -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if let suffix = IOSCustomPresetName.suffix(in: trimmed) {
            guard let name = IOSCustomPresetName.normalized(suffix) else {
                throw issue("Connection profile contains an invalid CUSTOM mode reference.")
            }
            return "custom:" + name
        }
        let clean = trimmed.lowercased()
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789._-")
        guard !clean.isEmpty, clean.count <= 80, clean.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw issue("Connection profile contains an invalid saved mode.")
        }
        return clean
    }

    private static func customLayers(for mode: String) throws -> [String] {
        guard let name = IOSCustomPresetName.suffix(in: mode) else { return [] }
        guard let data = UserDefaults.standard.data(forKey: iosConnectionCustomPresetsKey),
              let values = try? JSONDecoder().decode([IOSConnectionCustomPresetMirror].self, from: data) else {
            throw issue("The selected CUSTOM preset could not be read.")
        }
        guard let index = try IOSCustomPresetName.index(of: name, in: values.map(\.name)) else {
            throw issue("The selected CUSTOM preset needs one saved set of layers.")
        }
        if let transports = values[index].transports { _ = try IOSOrderedCustom.validate(transports); return [] }
        guard !values[index].layers.isEmpty else { throw issue("The selected legacy CUSTOM preset has no layers.") }
        return try normalizeLayers(values[index].layers)
    }

    private static func customTransports(for mode: String) throws -> [String]? {
        guard let name = IOSCustomPresetName.suffix(in: mode) else { return nil }
        guard let data = UserDefaults.standard.data(forKey: iosConnectionCustomPresetsKey) else { throw issue("The selected CUSTOM preset is unavailable.") }
        let values = try JSONDecoder().decode([IOSConnectionCustomPresetMirror].self, from: data)
        guard let index = try IOSCustomPresetName.index(of: name, in: values.map(\.name)) else { throw issue("The selected CUSTOM preset is unavailable.") }
        return try values[index].transports.map(IOSOrderedCustom.validate)
    }

    private static func normalizeLayers(_ values: [String]) throws -> [String] {
        guard values.count <= 32 else { throw issue("Too many CUSTOM layers in connection profile.") }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789._-")
        var unique = Set<String>()
        for raw in values {
            let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !clean.isEmpty, clean.count <= 64, clean.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { throw issue("Connection profile contains an invalid CUSTOM layer.") }
            unique.insert(clean)
        }
        return unique.sorted()
    }

    private static func preparedCustomPresetData(mode: String, layers: [String], transports: [String]?) throws -> Data? {
        guard let name = IOSCustomPresetName.suffix(in: mode) else { return nil }
        guard !layers.isEmpty || transports != nil else { throw issue("This connection profile has no saved CUSTOM transports or legacy layers.") }
        guard !name.isEmpty else { throw issue("CUSTOM connection profile name is invalid.") }
        let normalized = try normalizeLayers(layers)
        var values: [IOSConnectionCustomPresetMirror] = []
        if let data = UserDefaults.standard.data(forKey: iosConnectionCustomPresetsKey) {
            values = try JSONDecoder().decode([IOSConnectionCustomPresetMirror].self, from: data)
        }
        let names = values.map(\.name)
        let preset = IOSConnectionCustomPresetMirror(name: name, layers: normalized, transports: try transports.map(IOSOrderedCustom.validate))
        if let index = try IOSCustomPresetName.index(of: name, in: names) { values[index] = preset }
        else {
            try IOSCustomPresetName.requireFreeName(name, in: names)
            values.append(preset)
        }
        values.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        return try JSONEncoder().encode(values)
    }

    private static func issue(_ message: String) -> NSError { NSError(domain: "RouterVPN.ConnectionProfiles", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }
}

/// This path stores only a complete named future profile. It never calls Load,
/// writes a linked node, or changes the connected selection.
@MainActor enum IOSCandidateConnectionProfiles {
    static func save(name: String, profiles: [RouterProfile], current: () throws -> Void) throws -> String {
        try IOSConnectionProfileStore.appendCandidate(name: name, profiles: profiles, current: current).name
    }
}

@MainActor
struct IOSConnectionProfilesView: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var profiles: [IOSConnectionProfileRecord] = []
    @State private var name = ""
    @State private var selectedID: String?
    @State private var status = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Connection profile") {
                    Text("A connection profile stores the selected node ID plus non-secret Mode/CUSTOM transport order, home-LAN policy, DNS, kill switch, IPv6, WG/AWG base/fallback, Start Layer, AUTO encryption/obfuscation requirements, MTU, and startup/autoconnect choices. Router keys, API tokens, SOCKS credentials and external protocol secrets stay only in the linked node bundle/store.")
                        .font(.caption).foregroundStyle(.secondary)
                    TextField("Profile name", text: $name)
                    Picker("Saved profile", selection: $selectedID) {
                        Text("Select…").tag(String?.none)
                        ForEach(profiles) { profile in Text("\(profile.name) • \(profile.mode) • \(profile.nodeKind == "external" ? "Custom" : "Router") • \(profile.autoRequirementsSummary)").tag(Optional(profile.id)) }
                    }
                    Button("Add") { add() }.disabled(model.profileMutationBlocked)
                    Button("Load") { load() }.disabled(model.profileMutationBlocked || selectedID == nil)
                    Button("Update") { update() }.disabled(model.profileMutationBlocked || selectedID == nil)
                    Button("Delete", role: .destructive) { delete() }.disabled(model.profileMutationBlocked || selectedID == nil)
                    if model.profileMutationBlocked {
                        Text("Disconnect or let the active VPN transition finish before Add / Load / Update / Delete.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if !status.isEmpty { Text(status).font(.caption).foregroundStyle(.secondary) }
                }
                Section("Saved connections") {
                    Text("Profiles restore your selected nodes, mode, DNS and path settings. Keep both nodes linked to load a saved multihop connection. Each saved path is checked before it is applied.")
                        .font(.caption).foregroundStyle(.secondary)
                    if IOSConnectionSafePreferences.torModes.contains(model.selectedNodeProfile?.external?.protocolName ?? "") {
                        Text("Tor profiles save DNS, protection, MTU/Jumbo, startup and any selected Router entry. Bridge settings stay with the linked node. Older Tor profiles may contain only a node selection; load one, check your settings, then Update to capture them. Connecting still requires fresh entry, DNS and dynamic exit proof.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("Connection Profiles")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .onAppear { refresh() }
            .onChange(of: selectedID) { _, value in if let value, let p = profiles.first(where: { $0.id == value }) { name = p.name } }
        }
    }

    private func refresh() {
        profiles = IOSConnectionProfileStore.all()
        if !IOSConnectionProfileStore.lastStoreError.isEmpty {
            status = "Connection profile store failed closed: \(IOSConnectionProfileStore.lastStoreError)"
        }
        if let selectedID, !profiles.contains(where: { $0.id == selectedID }) {
            self.selectedID = nil
        }
    }
    private func add() { do { let p = try IOSConnectionProfileStore.add(model: model, name: name); status = "Added \(p.name) • \(p.mode) • \(p.autoRequirementsSummary)."; refresh(); selectedID = p.id } catch { status = error.localizedDescription } }
    private func update() { guard let selectedID else { return }; do { let p = try IOSConnectionProfileStore.update(model: model, id: selectedID, name: name); status = "Updated \(p.name) • \(p.mode) • \(p.autoRequirementsSummary)."; refresh() } catch { status = error.localizedDescription } }
    private func load() { guard let selectedID else { return }; do { let p = try IOSConnectionProfileStore.load(model: model, id: selectedID); status = "Loaded \(p.name) • \(p.mode) • \(p.autoRequirementsSummary). Connect separately to prove the path."; if p.preferences?.multihopEnabled == true && p.entryPolicy == nil && p.chainPolicies == nil { status += " Older profile: entry settings use the current linked node. Update to capture them." } } catch { status = error.localizedDescription } }
    private func delete() { guard let selectedID else { return }; do { try IOSConnectionProfileStore.delete(model: model, id: selectedID); status = "Deleted saved connection profile."; self.selectedID = nil; refresh() } catch { status = error.localizedDescription } }
}

// iOS connection-profile contract: Add / Load / Update / Delete complete non-secret choices supported by the current iOS profile model, including Start Layer preservation and visible AUTO encryption/obfuscation requirements.
// Supported two-hop graphs are non-secret entry/exit references; additional mixed-engine graphs remain unfinished.
// Profile mutation is blocked while connected or while NetworkExtension is connecting/reasserting/disconnecting.
// No RouterProfile/API token/private key/external secret payload is encoded into this store.

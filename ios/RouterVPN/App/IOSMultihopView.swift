import Foundation
import SwiftUI

@MainActor
extension RouterVPNModel {
    /// Capture every linked record in forwarding order. This validates saved
    /// references and source ownership; native admission separately compiles
    /// complete member inputs and proves the original running path.
    func iosNodeChainBundles(for selected: ClientBundle, capturedBundles: [ClientBundle]? = nil) throws -> [ClientBundle] {
        guard selected.routerProfiles.filter({ $0.id == selected.selectedRouterID }).count == 1,
              let control = selected.routerProfiles.first(where: { $0.id == selected.selectedRouterID }),
              control.normalizedNodeKind == "router-vpn", control.external == nil,
              let nodes = control.multihopNodes else {
            throw IOSMultihopNodeSelection.issue("The ordered chain has no exact selected Router source.")
        }
        try IOSMultihopNodeSelection.validate(nodes, execution: control.multihopExecution,
            entryID: control.multihopEntryID, entryMode: control.multihopEntryMode,
            exitID: control.multihopExitID, exitMode: control.multihopExitMode, controlID: control.id)
        let publicExit = IOSMultihopNodeSelection.externalExitReferences(nodes, controlID: control.id, execution: control.multihopExecution)
        let independentImports = !publicExit && IOSMultihopNodeSelection.usesIndependentImports(nodes, execution: control.multihopExecution)
        var hostname: Int?
        var result: [ClientBundle] = [], proofs = Set<String>()
        for (position, node) in nodes.enumerated() {
            var source: ClientBundle
            if node.id == control.id { source = selected }
            else if let capturedBundles {
                let matches = capturedBundles.filter { $0.routerProfiles.contains(where: { $0.id == node.id }) }
                guard matches.count == 1, let value = matches.first else {
                    throw IOSMultihopNodeSelection.issue("A captured chain member is missing or belongs to more than one private record.")
                }
                source = value
            } else {
                guard let data = IOSNodeBundleStore.shared.bundleData(containing: node.id, current: bundle),
                      !data.isEmpty, data.count <= 32 * 1024 * 1024 else {
                    throw IOSMultihopNodeSelection.issue("A selected chain node no longer has its linked private source.")
                }
                source = try JSONDecoder().decode(ClientBundle.self, from: data)
            }
            if let profile = source.routerProfiles.first(where: { $0.id == node.id }), profile.normalizedNodeKind == "external" {
                if independentImports && IOSImportedShadowsocksSource.hasHostnameTransport(profile) {
                    guard hostname == nil, IOSMultihopNodeSelection.permitsHostnamePosition(nodes, execution: control.multihopExecution, position: position) else {
                        throw IOSMultihopNodeSelection.issue("The imported hostname has no supported original position.")
                    }
                    hostname = position
                }
                guard source.routerProfiles.filter({ $0.id == node.id }).count == 1, (publicExit ? position > 0 && IOSImportedShadowsocksSource.eligibleLiteral(profile) : independentImports ? IOSMultihopNodeSelection.supportsLocalImportedNode(node.mode, position: position, count: nodes.count, importedEntry: IOSMultihopNodeSelection.usesLocalImportedEntry(nodes)) && IOSImportedShadowsocksSource.eligibleIndependent(profile, position: position, hostnamePosition: hostname) : IOSMultihopNodeSelection.supportsImportedMiddle(node.mode, position: position, count: nodes.count)),
                      (node.mode == "shadowsocks" && IOSImportedShadowsocksSource.eligible(profile) || node.mode == "socks5" && IOSImportedSOCKSSource.eligible(profile) || node.mode == profile.external?.protocolName && (IOSImportedCONNECTSource.eligible(profile) || IOSImportedOpenVPNSource.eligible(profile))) else {
                    throw IOSMultihopNodeSelection.issue("A custom middle requires its original supported Shadowsocks 2022, SOCKS5, HTTP/HTTPS CONNECT or OpenVPN source in its supported penultimate position before the paired final node.")
                }
                source.selectedRouterID = profile.id; source.nodeProofID = ""
                source.routerAPI = profile.routerAPI; source.apiToken = profile.apiToken; source.endpoint = profile.endpoint
                result.append(source); continue
            }
            guard (!publicExit || position == 0), source.routerProfiles.filter({ $0.id == node.id }).count == 1,
                  let profile = source.routerProfiles.first(where: { $0.id == node.id }),
                  profile.normalizedNodeKind == "router-vpn", profile.external == nil,
                  let proof = profile.nodeProofID, proof.range(of: "\\A[0-9a-f]{64}\\z", options: .regularExpression) != nil,
                  proofs.insert(proof).inserted,
                  let files = source.profiles[node.mode], !files.isEmpty else {
                throw IOSMultihopNodeSelection.issue("Each chain position needs its own paired Router identity and selected raw transport source.")
            }
            source.selectedRouterID = profile.id
            source.nodeProofID = proof; source.endpoint = profile.endpoint
            source.routerAPI = profile.routerAPI; source.apiToken = profile.apiToken
            source.adGuardIPv4 = profile.adGuardIPv4; source.adGuardIPv6 = profile.adGuardIPv6
            result.append(source)
        }
        if let hostname {
            let profiles = result.compactMap { bundle in bundle.routerProfiles.first { $0.id == bundle.selectedRouterID } }
            guard IOSMultihopNodeSelection.localStreamLayout(nodes, execution: control.multihopExecution, profiles: profiles)?.hostname == hostname else {
                throw IOSMultihopNodeSelection.issue("The hostname lost its packet prefix, literal predecessor or original resolver.")
            }
        }
        return result
    }

    static let ordinaryExternalHopProtocols: Set<String> = ["wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "shadowsocks", "hysteria2", "openvpn"]
    /// Picker availability uses the selected paired home's original raw assets.
    /// Save and Connect capture and validate those same sources again.
    func iosImportedRouterFinalModes(entryMode: String, exitID: String, entryProfile: RouterProfile? = nil) -> [String] {
        guard let data = IOSNodeBundleStore.shared.bundleData(containing: exitID, current: bundle),
              var selected = try? JSONDecoder().decode(ClientBundle.self, from: data),
              selected.routerProfiles.filter({ $0.id == exitID }).count == 1,
              let profile = selected.routerProfiles.first(where: { $0.id == exitID }),
              profile.normalizedNodeKind == "router-vpn",
              let encoded = try? JSONEncoder().encode(profile),
              let original = try? JSONSerialization.jsonObject(with: encoded) as? [String: Any] else { return [] }
        selected.selectedRouterID = exitID
        guard let first = entryProfile, first.normalizedNodeKind == "external",
              first.external?.protocolName == entryMode, first.id != exitID,
              first.external?.matchesStartLayer(first.startLayer) == true,
              let entryData = try? JSONEncoder().encode(first),
              let entry = try? JSONSerialization.jsonObject(with: entryData) as? [String: Any] else { return [] }
        if first.external?.startLayer != nil {
            do { try IOSExternalExecution.validateLayerDraft(first) } catch { return [] }
        }
        return selected.profiles.keys.sorted().filter { mode in
            guard IOSImportedEntryMultihop.supports(entry: entryMode, final: mode) else { return false }
            do {
                var candidate = original
                candidate["multihop_enabled"] = true
                candidate["multihop_entry_id"] = first.id
                candidate["multihop_entry_mode"] = entryMode
                candidate["multihop_exit_id"] = exitID
                candidate["multihop_exit_mode"] = mode
                candidate["multihop_execution"] = "local"
                try IOSImportedEntryMultihop.validate(entry: entry, final: candidate, profiles: selected.profiles)
                try IOSRuntimeSelector.validateImportedFinal(bundle: selected, mode: mode)
                return true
            } catch { return false }
        }
    }
    /// Return the complete entry bundle, never the selected exit's raw files
    /// with a different display id. Capture before suspension/start.
    func iosMultihopEntryBundle(for exitBundle: ClientBundle, capturedEntryData: Data? = nil) throws -> ClientBundle {
        if let selected = IOSDNSRuntimePolicy.selectedProfile(in: exitBundle), selected.normalizedNodeKind == "external",
           Self.ordinaryExternalHopProtocols.contains(selected.external?.protocolName ?? "") {
            return try iosOrdinaryExternalEntryBundle(for: exitBundle, capturedEntryData: capturedEntryData)
        }
        let selectedExit = IOSDNSRuntimePolicy.selectedProfile(in: exitBundle)
        let torExit = selectedExit?.normalizedNodeKind == "external" && ["tor", "tor-bridge"].contains(selectedExit?.external?.protocolName ?? "")
        guard let exit = IOSDNSRuntimePolicy.selectedProfile(in: exitBundle),
              (exit.normalizedNodeKind == "router-vpn" || torExit), exit.multihopEnabled == true,
              exit.multihopExitID == exit.id, let entryID = exit.multihopEntryID, entryID != exit.id,
              let mode = exit.multihopExitMode,
              (IOSRuntimeSelector.multihopModeIDs.contains(mode) || (torExit && mode == exit.external?.protocolName)),
              let data = capturedEntryData ?? IOSNodeBundleStore.shared.bundleData(containing: entryID, current: bundle),
              data.count <= 32 * 1024 * 1024 else {
            throw iosMultihopError("The saved multihop entry/exit is missing or no longer linked. Choose the graph again.")
        }
        if torExit {
            guard ["local", "server", "auto"].contains(exit.multihopExecution ?? "local"), exit.external?.expectedPublicIP.isEmpty == true else {
                throw iosMultihopError("This saved Tor circuit requires Local, Server or Compare both and its dynamic exit proof.")
            }
        }
        let entryMode = exit.multihopEntryMode ?? "wg"
        var entry = try JSONDecoder().decode(ClientBundle.self, from: data)
        if !torExit, entry.routerProfiles.filter({ $0.id == entryID }).count == 1,
           let imported = entry.routerProfiles.first(where: { $0.id == entryID }), imported.normalizedNodeKind == "external" {
            let original = try JSONSerialization.jsonObject(with: JSONEncoder().encode(imported)) as! [String: Any]
            let final = try JSONSerialization.jsonObject(with: JSONEncoder().encode(exit)) as! [String: Any]
            try IOSImportedEntryMultihop.validate(entry: original, final: final, profiles: exitBundle.profiles)
            guard imported.external?.matchesStartLayer(imported.startLayer) == true else { throw IOSImportedEntryMultihop.issue() }
            if imported.external?.startLayer != nil { try IOSExternalExecution.validateLayerDraft(imported) }
            try IOSRuntimeSelector.validateImportedFinal(bundle: exitBundle, mode: exit.multihopExitMode ?? "")
            entry.selectedRouterID = entryID
            entry.endpoint = imported.endpoint
            entry.nodeProofID = ""; entry.routerAPI = ""; entry.apiToken = ""
            entry.adGuardIPv4 = ""; entry.adGuardIPv6 = ""
            return entry
        }
        if torExit, entry.routerProfiles.filter({ $0.id == entryID }).count == 1,
           entry.routerProfiles.first(where: { $0.id == entryID })?.normalizedNodeKind == "external" {
            return try iosOrdinaryExternalEntryBundle(for: exitBundle, capturedEntryData: capturedEntryData)
        }
        guard IOSRuntimeSelector.multihopModeIDs.contains(entryMode) else { throw iosMultihopError("Unknown saved entry transport.") }
        let entryAsset = IOSNativeMAXProfile.modeIDs.contains(entryMode) ? (entryMode.hasSuffix("-awg") ? "awg.conf" : "wg.conf") : ["wg", "wg-pq"].contains(entryMode) ? "wg.conf" : (["awg2-fast", "awg2-strong", "awg2-pq"].contains(entryMode) ? "awg.conf" : (["reality-vision", "reality-pq-vision", "reality-xhttp"].contains(entryMode) ? "xray.json" : "sing-box.json"))
        guard entry.routerProfiles.filter({ $0.id == entryID }).count == 1,
              let profile = entry.routerProfiles.first(where: { $0.id == entryID }),
              profile.normalizedNodeKind == "router-vpn",
              let proof = profile.nodeProofID, !proof.isEmpty, proof != exit.nodeProofID,
              let raw = entry.profiles[entryMode]?[entryAsset],
              let config = Data(base64Encoded: raw), !config.isEmpty, config.count <= 4 * 1024 * 1024 else {
            throw iosMultihopError("Choose a different paired Router VPN entry with its own selected native entry profile.")
        }
        if IOSNativeMAXProfile.modeIDs.contains(entryMode) {
            _ = try IOSNativeMAXProfile.decode(mode: entryMode, encoded: entry.profiles[entryMode] ?? [:])
        } else if IOSNativePQProfile.modeIDs.contains(entryMode) {
            // Readiness inspects only this home's complete generated assets;
            // native protocol handles are created later inside PacketTunnel.
            _ = try IOSNativePQProfile.decode(mode: entryMode, encoded: entry.profiles[entryMode] ?? [:])
        }
        let capturedProfile = try JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as! [String: Any]
        let capturedExit = try JSONSerialization.jsonObject(with: JSONEncoder().encode(exit)) as! [String: Any]
        if IOSNativeMAXProfile.modeIDs.contains(entryMode) { _ = try IOSMultihopStartLayer.selected(capturedProfile) }
        else { _ = try IOSMultihopStartLayer.capture(profile: capturedProfile, profiles: entry.profiles) }
        if torExit {
            guard try IOSMultihopStartLayer.selected(capturedExit) == "off" else { throw iosMultihopError("Keep the selected entry's Start Layer on that entry; a Tor circuit cannot replace it.") }
        }
        else if IOSNativeMAXProfile.modeIDs.contains(mode) { _ = try IOSMultihopStartLayer.selected(capturedExit) }
        else { _ = try IOSMultihopStartLayer.capture(profile: capturedExit, profiles: exitBundle.profiles) }
        entry.selectedRouterID = profile.id
        entry.nodeProofID = proof
        entry.endpoint = profile.endpoint
        // Readiness of the exit is checked separately from existence of entry
        // data. PacketTunnel validates WG keys/routes and proves both nodes.
        if torExit { _ = try IOSRuntimeSelector.selectRaw(bundle: entry, rawProfileID: entryMode) }
        else { _ = try IOSRuntimeSelector.selectRaw(bundle: exitBundle, rawProfileID: mode) }
        return entry
    }

    private func iosOrdinaryExternalEntryBundle(for exitBundle: ClientBundle, capturedEntryData: Data? = nil) throws -> ClientBundle {
        let tor = ["tor", "tor-bridge"].contains(IOSDNSRuntimePolicy.selectedProfile(in: exitBundle)?.external?.protocolName ?? "")
        guard let exit = IOSDNSRuntimePolicy.selectedProfile(in: exitBundle), exit.normalizedNodeKind == "external",
              let exitMode = exit.external?.protocolName, tor || Self.ordinaryExternalHopProtocols.contains(exitMode),
              exit.multihopEnabled == true, exit.multihopExitID == exit.id, exit.multihopExitMode == exitMode,
              (tor ? ["local"] : ["local", "server", "auto"]).contains(exit.multihopExecution ?? "local"),
              exit.external?.expectedPublicIP.isEmpty == tor,
              let entryID = exit.multihopEntryID, entryID != exit.id, let mode = exit.multihopEntryMode,
              let data = capturedEntryData ?? IOSNodeBundleStore.shared.bundleData(containing: entryID, current: bundle),
              data.count <= 32 * 1024 * 1024 else {
            throw iosMultihopError("Choose distinct linked entry and external exit nodes with their exact saved transports.")
        }
        var entry = try JSONDecoder().decode(ClientBundle.self, from: data)
        guard entry.routerProfiles.filter({ $0.id == entryID }).count == 1,
              let profile = entry.routerProfiles.first(where: { $0.id == entryID }) else {
            throw iosMultihopError("The captured entry bundle no longer selects exactly one linked node.")
        }
        if tor {
            guard profile.normalizedNodeKind == "external", (profile.nodeProofID ?? "").isEmpty,
                  profile.routerAPI.isEmpty, profile.apiToken.isEmpty,
                  !["", "home"].contains(profile.dnsMode ?? "home"), !["", "home"].contains(exit.dnsMode ?? "home") else {
                throw iosMultihopError("An ordinary Tor entry uses Local execution and its own public proof. Choose explicit DNS for both nodes; Home AdGuard and Server require a paired Router VPN entry.")
            }
        } else { try IOSExternalExecution.require(selection: exit.multihopExecution ?? "local", entry: profile, exit: exit) }
        let capturedEntry = try JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as! [String: Any]
        guard exit.external?.matchesStartLayer(exit.startLayer) == true else {
            throw iosMultihopError("The selected external exit layer no longer matches its private provisioned transport.")
        }
        entry.selectedRouterID = entryID
        entry.endpoint = profile.endpoint
        if profile.normalizedNodeKind == "external" {
            guard Self.ordinaryExternalHopProtocols.contains(mode), profile.external?.protocolName == mode,
                  profile.external?.expectedPublicIP.isEmpty == false,
                  profile.external?.matchesStartLayer(profile.startLayer) == true else {
                throw iosMultihopError("Choose the external entry's exact imported protocol and public proof address.")
            }
            if profile.external?.startLayer != nil || profile.external?.serverPeer != nil { try IOSExternalExecution.validateLayerDraft(profile) }
            entry.nodeProofID = ""
            entry.routerAPI = ""; entry.apiToken = ""; entry.adGuardIPv4 = ""; entry.adGuardIPv6 = ""
        } else {
            guard profile.normalizedNodeKind == "router-vpn", IOSRuntimeSelector.multihopModeIDs.contains(mode),
                  let proof = profile.nodeProofID, proof.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                throw iosMultihopError("The Router VPN entry requires its exact native mode and paired private identity.")
            }
            entry.nodeProofID = proof
            entry.routerAPI = profile.routerAPI; entry.apiToken = profile.apiToken
            entry.adGuardIPv4 = profile.adGuardIPv4; entry.adGuardIPv6 = profile.adGuardIPv6
            if IOSNativeMAXProfile.modeIDs.contains(mode) {
                _ = try IOSNativeMAXProfile.decode(mode: mode, encoded: entry.profiles[mode] ?? [:])
                _ = try IOSMultihopStartLayer.selected(capturedEntry)
            } else if IOSNativePQProfile.modeIDs.contains(mode) {
                _ = try IOSNativePQProfile.decode(mode: mode, encoded: entry.profiles[mode] ?? [:])
                _ = try IOSMultihopStartLayer.capture(profile: capturedEntry, profiles: entry.profiles)
            } else { _ = try IOSMultihopStartLayer.capture(profile: capturedEntry, profiles: entry.profiles) }
            _ = try IOSRuntimeSelector.selectRaw(bundle: entry, rawProfileID: mode)
        }
        return entry
    }

    func saveIOSMultihop(enabled: Bool, entryID: String, exitID: String, exitMode: String, execution: String = "local", entryMode: String = "wg") throws {
        guard IOSRuntimeSelector.multihopModeIDs.contains(entryMode) || Self.ordinaryExternalHopProtocols.contains(entryMode) else { throw iosMultihopError("Choose an exact native entry transport.") }
        guard ["local", "server", "auto"].contains(execution) else { throw iosMultihopError("Choose Local, Server, or Compare both.") }
        guard !profileMutationBlocked else { throw iosMultihopError("Disconnect before changing the active graph.") }
        if !enabled {
            guard var value = bundle,
                  let index = value.routerProfiles.firstIndex(where: { $0.id == value.selectedRouterID }) else {
                throw iosMultihopError("Select a Router VPN node first.")
            }
            value.routerProfiles[index].multihopEnabled = false
            try importBundle(JSONEncoder().encode(value))
            message = "Multihop disabled. The next Connect uses the selected normal mode."
            return
        }
        guard (IOSRuntimeSelector.multihopModeIDs.contains(exitMode) || ["tor", "tor-bridge"].contains(exitMode) || Self.ordinaryExternalHopProtocols.contains(exitMode)), entryID != exitID,
              let data = IOSNodeBundleStore.shared.bundleData(containing: exitID, current: bundle) else {
            throw iosMultihopError("Choose two different linked Router VPN nodes and an exit transport.")
        }
        var value = try JSONDecoder().decode(ClientBundle.self, from: data)
        guard value.routerProfiles.filter({ $0.id == exitID }).count == 1,
              let index = value.routerProfiles.firstIndex(where: { $0.id == exitID }),
              value.routerProfiles[index].normalizedNodeKind == "router-vpn" ||
                (value.routerProfiles[index].normalizedNodeKind == "external" && (["tor", "tor-bridge"].contains(exitMode) || Self.ordinaryExternalHopProtocols.contains(exitMode)) && value.routerProfiles[index].external?.protocolName == exitMode) else {
            throw iosMultihopError("Choose a Router VPN exit or the external node's exact imported protocol.")
        }
        value.selectedRouterID = exitID
        value.routerProfiles[index].multihopEnabled = true
        value.routerProfiles[index].multihopEntryID = entryID
        value.routerProfiles[index].multihopEntryMode = entryMode
        value.routerProfiles[index].multihopExitID = exitID
        value.routerProfiles[index].multihopExitMode = exitMode
        value.routerProfiles[index].multihopExecution = execution
        value.routerProfiles[index].multihopNodes = nil
        let exit = value.routerProfiles[index]
        value.nodeProofID = exit.nodeProofID ?? value.nodeProofID
        value.endpoint = exit.endpoint
        value.routerAPI = exit.routerAPI
        value.apiToken = exit.apiToken
        value.adGuardIPv4 = exit.adGuardIPv4
        value.adGuardIPv6 = exit.adGuardIPv6
        value.socks5Host = exit.socksHost
        value.socks5Port = exit.socksPort
        if exit.normalizedNodeKind == "router-vpn" { value = try IOSDNSRuntimePolicy.patch(value) }
        _ = try iosMultihopEntryBundle(for: value)
        // Store the old home before selecting the new exit. Node secrets remain
        // in the existing per-node store; connection profiles only reference ids.
        try linkNodeBundle(JSONEncoder().encode(value))
        message = "Saved \(entryMode) entry → \(exitMode) exit. Press Connect to start and prove both nodes."
    }

    private func iosMultihopError(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.Multihop", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}

struct IOSMultihopView: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var enabled = false
    @State private var entryID = ""
    @State private var entryMode = "wg"
    @State private var exitID = ""
    @State private var exitMode = "shadowsocks"
    @State private var execution = "local"
    @State private var detail = ""
    @State private var editingPair = false
    @StateObject private var viaEntry = IOSViaEntryLatency()
    @StateObject private var activeCandidates = IOSNodeCandidates()
    @ObservedObject private var telemetry = IOSUnifiedTelemetry.shared
    @ObservedObject private var externalLive = IOSExternalLiveTelemetry.shared

    private var totalResponse: String {
        guard model.connected, !model.iosCandidateTesting else { return "Connect to measure" }
        let value = IOSExternalLiveTelemetry.supported(model) ? externalLive.currentMilliseconds(model: model) : telemetry.currentMilliseconds(model: model)
        let publicExit = model.iosVisibleMapPath?.last?.kind == "external" || model.unifiedSelectedProfile?.normalizedNodeKind == "external"
        return value.map { String(format: "%.1f ms • %@", $0, publicExit ? "public HTTPS" : "final node HTTP") } ?? "Awaiting a current response"
    }
    private var nodes: [RouterProfile] {
        model.allNodeProfiles.filter { $0.normalizedNodeKind == "router-vpn" ||
            ($0.normalizedNodeKind == "external" && ((ordinaryExitProtocol != nil || torExitProtocol != nil) ? RouterVPNModel.ordinaryExternalHopProtocols.contains($0.external?.protocolName ?? "") : (["wireguard", "amneziawg", "hysteria2", "socks5", "http-connect", "https-connect", "openvpn"].contains($0.external?.protocolName ?? "") || ($0.external?.protocolName == "shadowsocks" && IOSImportedEntryMultihop.methods.contains($0.external?.shadowsocks?.method ?? ""))))) }
    }
    private var exitNodes: [RouterProfile] {
        model.allNodeProfiles.filter { $0.normalizedNodeKind == "router-vpn" ||
            ($0.normalizedNodeKind == "external" && (["tor", "tor-bridge"].contains($0.external?.protocolName ?? "") || RouterVPNModel.ordinaryExternalHopProtocols.contains($0.external?.protocolName ?? ""))) }
    }
    private var torExitProtocol: String? {
        guard let node = exitNodes.first(where: { $0.id == exitID }), node.normalizedNodeKind == "external",
              let kind = node.external?.protocolName, ["tor", "tor-bridge"].contains(kind) else { return nil }
        return kind
    }
    private var ordinaryExitProtocol: String? {
        guard let node = exitNodes.first(where: { $0.id == exitID }), node.normalizedNodeKind == "external",
              let kind = node.external?.protocolName, RouterVPNModel.ordinaryExternalHopProtocols.contains(kind) else { return nil }
        return kind
    }
    private var externalEntryProtocol: String? {
        guard let node = nodes.first(where: { $0.id == entryID }), node.normalizedNodeKind == "external" else { return nil }
        return node.external?.protocolName
    }
    private var importedFinalModes: [String] {
        model.iosImportedRouterFinalModes(entryMode: externalEntryProtocol ?? "", exitID: exitID, entryProfile: nodes.first(where: { $0.id == entryID }))
    }
    private var externalExecutionEligible: Bool {
        guard let entry = nodes.first(where: { $0.id == entryID }),
              let exit = exitNodes.first(where: { $0.id == exitID }) else { return false }
        return IOSExternalExecution.eligible(entry: entry, exit: exit)
    }

    var body: some View {
        NavigationStack {
            Form {
                if model.selectedNodeProfile?.multihopEnabled == true {
                    Section("Complete route") {
                        LabeledContent("Live total response", value: totalResponse)
                            .monospacedDigit()
                    }
                }
                Section("Ordered route") {
                    if model.connected, !model.iosCandidateTesting, model.iosVisibleOrderedNodePath != nil {
                        NavigationLink("Compare next nodes through this route") {
                            ScrollView { IOSNodeCandidatesCard(probe: activeCandidates, otherTestRunning: viaEntry.running).padding() }
                                .navigationTitle("Next node")
                        }
                    }
                    NavigationLink("Add or reorder nodes") { IOSNodeChainEditorView() }
                        .disabled(model.profileMutationBlocked || viaEntry.running)
                    if let saved = model.selectedNodeProfile?.multihopNodes {
                        Text("Saved: \(saved.count) nodes • \(model.selectedNodeProfile?.multihopExecution == "server" ? "Server" : model.selectedNodeProfile?.multihopExecution == "auto" ? "Compare both" : "Local") execution").font(.caption)
                        Button("Edit an entry and exit pair") { editingPair = true }
                            .disabled(model.profileMutationBlocked || viaEntry.running)
                        if model.selectedNodeProfile?.multihopEnabled == true {
                            Button("Disable multihop") {
                                do { try model.saveIOSMultihop(enabled: false, entryID: "", exitID: "", exitMode: "shadowsocks"); dismiss() }
                                catch { detail = error.localizedDescription }
                            }.disabled(model.profileMutationBlocked || viaEntry.running)
                        }
                    }
                }
                if model.selectedNodeProfile?.multihopNodes == nil || editingPair {
                Section("Entry → exit") {
                    Toggle("Use multihop", isOn: $enabled)
                    Picker("Entry node", selection: Binding(get: { entryID }, set: { chooseEntry(id: $0, mode: entryMode) })) {
                        Text("Choose entry").tag("")
                        ForEach(nodes) { node in Text(node.name.isEmpty ? node.id : node.name).tag(node.id) }
                    }
                    Text("Choosing a Router VPN entry measures exit response times through a temporary VPN, then returns to Disconnected.")
                        .font(.caption).foregroundStyle(.secondary)
                    if let externalEntryProtocol {
                        LabeledContent("Entry transport", value: externalEntryProtocol)
                    } else {
                    Picker("Entry transport", selection: Binding(get: { entryMode }, set: { chooseEntry(id: entryID, mode: $0) })) {
                        Text("WireGuard").tag("wg")
                        Text("AmneziaWG Fast").tag("awg2-fast")
                        Text("AmneziaWG Strong").tag("awg2-strong")
                        Text("WireGuard + Rosenpass PQ").tag("wg-pq")
                        Text("AmneziaWG + Rosenpass PQ").tag("awg2-pq")
                        Text("Shadowsocks").tag("shadowsocks")
                        Text("Hysteria2").tag("hysteria2")
                        Text("Naive HTTP/2").tag("naive-h2")
                        Text("Naive HTTP/3").tag("naive-h3")
                        Text("Shadowsocks + WebSocket / Hysteria2").tag("ss-v2ray")
                        Text("Split TLS / QUIC").tag("split")
                        Text("MAX TLS / QUIC").tag("max")
                        Text("REALITY Vision").tag("reality-vision")
                        Text("PQ REALITY Vision").tag("reality-pq-vision")
                        Text("REALITY XHTTP").tag("reality-xhttp")
                        Text("MAX TLS — WG + PQ").tag("max-tls-wg")
                        Text("MAX TLS — AWG + PQ").tag("max-tls-awg")
                        Text("MAX QUIC — WG + PQ").tag("max-quic-wg")
                        Text("MAX QUIC — AWG + PQ").tag("max-quic-awg")
                    }
                    }
                    Picker("Exit node", selection: Binding(get: { exitID }, set: { chooseExit(id: $0) })) {
                        Text("Choose exit").tag("")
                        ForEach(exitNodes) { node in
                            Text(viaEntry.receipt?.values.first(where: { $0.id == node.id })?.label ?? (node.name.isEmpty ? node.id : node.name)).tag(node.id)
                        }
                    }
                    if let torExitProtocol {
                        LabeledContent("Exit transport", value: torExitProtocol == "tor" ? "Tor" : "Tor with saved bridges")
                        Picker("Execution", selection: $execution) {
                            Text("Local — Tor on this device").tag("local")
                            if externalEntryProtocol == nil {
                                Text("Server — Tor on entry node").tag("server")
                                Text("Compare both — lower valid average").tag("auto")
                            }
                            if !(externalEntryProtocol == nil ? ["local", "server", "auto"] : ["local"]).contains(execution) {
                                Text(externalEntryProtocol == nil ? "Choose Local, Server or Compare both" : "Saved choice requires a Router VPN entry").tag(execution)
                            }
                        }
                        Text("Tor connects through the selected entry. The app verifies that entry and the current Tor circuit before completing the connection. Tor carries TCP traffic; choose TCP, DoT or DoH for its exit DNS.")
                            .font(.caption).foregroundStyle(.secondary)
                        if externalEntryProtocol == nil {
                            Text("Compare uses (last-relay HTTP response time + external HTTPS response time) / 2 on each candidate's retained circuit. Both candidates use one randomly selected external endpoint. A failed probe rejects that candidate; the winner repeats both probes before connection completes.")
                                .font(.footnote).foregroundStyle(.secondary)
                        }
                        Text("Ordinary imported entries use Local and explicit DNS on both nodes. Home AdGuard and Server require a paired Router VPN entry; Server and Compare also require matching Tor and DNS settings there.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else if let ordinaryExitProtocol {
                        LabeledContent("Exit transport", value: ordinaryExitProtocol)
                        Picker("Execution", selection: $execution) {
                            Text("Local — exit on this device").tag("local")
                            if externalExecutionEligible {
                                Text("Server — exit on entry node").tag("server")
                                Text("Compare both — lower valid average").tag("auto")
                            } else if execution != "local" {
                                Text("Saved choice needs a compatible paired exit").tag(execution)
                            }
                        }
                        if externalExecutionEligible {
                            Text("Compare measures routed HTTPS responses from this node and the same random external endpoint through each candidate: (node response + external response) / 2. Both probes repeat before keeping the lowest valid result. Server uses a private expiring relay on the entry; this authenticated exit must already be paired there.")
                                .font(.caption).foregroundStyle(.secondary)
                        } else {
                            Text("Server and Compare currently require a Router VPN entry and a paired authenticated Shadowsocks, Hysteria2 or SOCKS5/HTTP(S) exit with an HTTPS response endpoint. Add that endpoint in Edit Node. Other external paths use Local.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Text("The imported exit connects through the selected entry. The native tunnel proves both nodes and the selected DNS before Connected. Home AdGuard requires a paired Router VPN entry; HTTP CONNECT paths require TCP, DoT or DoH DNS.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                    if externalEntryProtocol != nil {
                        let allowed = Set(importedFinalModes)
                        Picker("Exit transport", selection: $exitMode) {
                            if !allowed.contains(exitMode) {
                                Text("Choose a supported final for this imported entry").tag(exitMode)
                            }
                            if allowed.contains("shadowsocks") { Text("Shadowsocks 2022").tag("shadowsocks") }
                            if allowed.contains("hysteria2") { Text("Hysteria2").tag("hysteria2") }
                            if allowed.contains("reality-vision") { Text("REALITY Vision").tag("reality-vision") }
                            if allowed.contains("reality-pq-vision") { Text("PQ REALITY Vision").tag("reality-pq-vision") }
                            if allowed.contains("reality-xhttp") { Text("REALITY XHTTP").tag("reality-xhttp") }
                            if allowed.contains("naive-h2") { Text("Naive HTTP/2").tag("naive-h2") }
                            if allowed.contains("naive-h3") { Text("Naive HTTP/3").tag("naive-h3") }
                            if allowed.contains("wg") { Text("WireGuard").tag("wg") }
                            if allowed.contains("awg2-fast") { Text("AmneziaWG Fast").tag("awg2-fast") }
                            if allowed.contains("awg2-strong") { Text("AmneziaWG Strong").tag("awg2-strong") }
                            if allowed.contains("wg-pq") { Text("WireGuard + Rosenpass PQ").tag("wg-pq") }
                            if allowed.contains("awg2-pq") { Text("AmneziaWG + Rosenpass PQ").tag("awg2-pq") }
                            if allowed.contains("ss-v2ray") { Text("Shadowsocks + WebSocket / Hysteria2").tag("ss-v2ray") }
                            if allowed.contains("split") { Text("Split TLS / QUIC").tag("split") }
                            if allowed.contains("max") { Text("MAX TLS / QUIC").tag("max") }
                            if allowed.contains("max-tls-wg") { Text("MAX TLS — WG + PQ").tag("max-tls-wg") }
                            if allowed.contains("max-tls-awg") { Text("MAX TLS — AWG + PQ").tag("max-tls-awg") }
                            if allowed.contains("max-quic-wg") { Text("MAX QUIC — WG + PQ").tag("max-quic-wg") }
                            if allowed.contains("max-quic-awg") { Text("MAX QUIC — AWG + PQ").tag("max-quic-awg") }
                        }
                        LabeledContent("Execution", value: "Local")
                        if ["http-connect", "https-connect"].contains(externalEntryProtocol ?? "") {
                            Text("HTTP/HTTPS CONNECT can use SS2022, REALITY, Naive HTTP/2, or a complete MAX TLS final. MAX TLS carries the packet and Rosenpass exchange through its authenticated stream. REALITY carries TCP and UDP and keeps the final node's independent Start Layer; Vision requires its UDP 443 option for QUIC or DoH3 on port 443. With SS2022, a captured Router UoT-v2 service enables UDP and final AES or AES+XOR; otherwise SS2022 is TCP-only with the final layer Off and selected DNS must use TCP, DoT or DoH. Resolver hostnames retain their saved bootstrap through the same final. Saved DNS is never changed automatically.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Text("The imported entry keeps its own public-address proof and Start Layer. The paired final node keeps its private identity, DNS and independent Start Layer.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                    Picker("Exit transport", selection: $exitMode) {
                        Text("WireGuard").tag("wg")
                        Text("AmneziaWG Fast").tag("awg2-fast")
                        Text("AmneziaWG Strong").tag("awg2-strong")
                        Text("WireGuard + Rosenpass PQ").tag("wg-pq")
                        Text("AmneziaWG + Rosenpass PQ").tag("awg2-pq")
                        Text("Shadowsocks 2022").tag("shadowsocks")
                        Text("Hysteria2").tag("hysteria2")
                        Text("Naive HTTP/2").tag("naive-h2")
                        Text("Naive HTTP/3").tag("naive-h3")
                        Text("Shadowsocks + WebSocket / Hysteria2").tag("ss-v2ray")
                        Text("Split TLS / QUIC").tag("split")
                        Text("MAX TLS / QUIC").tag("max")
                        Text("REALITY Vision").tag("reality-vision")
                        Text("PQ REALITY Vision").tag("reality-pq-vision")
                        Text("REALITY XHTTP").tag("reality-xhttp")
                        Text("MAX TLS — WG + PQ").tag("max-tls-wg")
                        Text("MAX TLS — AWG + PQ").tag("max-tls-awg")
                        Text("MAX QUIC — WG + PQ").tag("max-quic-wg")
                        Text("MAX QUIC — AWG + PQ").tag("max-quic-awg")
                    }
                    Picker("Execution", selection: $execution) {
                        Text("Local — exit on this device").tag("local")
                        Text("Server — exit on entry node").tag("server")
                        Text("Compare both — lower valid average").tag("auto")
                    }
                    Text("Compare uses (last-node response time + one random external-server response time) / 2. Either timeout rejects the candidate. Server execution explicitly trusts the entry node with the exit tunnel; paired exit credentials must already be provisioned there.")
                        .font(.caption).foregroundStyle(.secondary)
                    }
                    Text("One PacketTunnel owns both hops. Exit transport traffic goes through the entry, DNS goes through the exit, and each node is proved separately before Connected.")
                        .font(.caption).foregroundStyle(.secondary)
                    }
                }.disabled(model.profileMutationBlocked || viaEntry.running)
                if !entryID.isEmpty && externalEntryProtocol == nil {
                    Section("Response time through entry") {
                        if viaEntry.running {
                            ProgressView(viaEntry.progress)
                            Button("Cancel and restore", role: .cancel) { viaEntry.cancel() }
                        } else {
                            Button(viaEntry.receipt == nil ? "Measure exit candidates" : "Retest through entry") {
                                viaEntry.start(model: model, entryID: entryID, mode: entryMode, candidates: exitNodes)
                            }.disabled(model.profileMutationBlocked)
                            if let receipt = viaEntry.receipt {
                                ForEach(receipt.values) { value in
                                    VStack(alignment: .leading, spacing: 3) {
                                        Text(value.label).monospacedDigit()
                                        if !value.eligible { Text(value.reason).font(.caption).foregroundStyle(.secondary) }
                                    }
                                }
                                if let fastest = receipt.fastest {
                                    Button("Select fastest measured exit") {
                                        do {
                                            try receipt.requireCurrent(model: model, entryID: entryID, entryMode: entryMode)
                                            exitID = fastest.id
                                            detail = "Selected \(fastest.name) from responses through \(receipt.capture.entryName). Save graph, then Connect when ready."
                                        } catch { detail = error.localizedDescription; viaEntry.cancel() }
                                    }.disabled(model.profileMutationBlocked)
                                }
                            }
                            if !viaEntry.progress.isEmpty { Text(viaEntry.progress).font(.caption) }
                        }
                        if !viaEntry.error.isEmpty { Text(viaEntry.error).font(.caption).foregroundStyle(.secondary) }
                        Text("Measures 50 TCP connection responses per reachable exit through a temporary, proved entry using the selected transport. The temporary VPN stops before results appear. Only complete zero-failure results enter automatic selection, ranked by the 10% trimmed mean with stable node-ID ties. These values are separate from direct-node tests and do not start the saved multihop graph.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Section("Connection requirements") {
                    if externalEntryProtocol != nil && torExitProtocol == nil && ordinaryExitProtocol == nil {
                        Text("Link an imported WireGuard, AmneziaWG, Shadowsocks 2022, Hysteria2, SOCKS5, HTTP/HTTPS CONNECT or OpenVPN entry and one different paired Router VPN final node. SOCKS5 and OpenVPN entries use the final node's encrypted Shadowsocks, Hysteria2, WireGuard or AmneziaWG Fast/Strong transport. WireGuard, AmneziaWG, OpenVPN, SOCKS5, Shadowsocks 2022, Hysteria2 and HTTP/HTTPS CONNECT entries can also use its captured REALITY Vision, PQ REALITY Vision or XHTTP transport. Each node can use Off or its separately provisioned AES or AES+XOR Start Layer; this imported-entry path uses Local execution. Other imported entries can also use its captured WireGuard or AmneziaWG Fast/Strong transport when its complete configured packet budget fits. Each hop retains its original credentials and independent Start Layer. The final node supplies Home AdGuard or the selected custom DNS policy; DNS stays inside the final path. Both nodes' LAN-Off and IPv6-Off policies are enforced. The app owns one TUN. A packet entry keeps its original captured MTU. For a packet final, Auto may derive a smaller endpoint MTU before native startup, including its independent Start Layer and handshake limits; a conflicting Fixed value is refused. The raw final settings remain captured. This configured bound does not measure physical path MTU. Native startup and both original proof paths must pass before Connected.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                    Text("Link at least two Router VPN homes. This path uses a full-route WireGuard, native AmneziaWG Fast/Strong, WireGuard/AmneziaWG with Rosenpass PQ, Shadowsocks, Hysteria2, Naive HTTP/2 or HTTP/3, or native REALITY/PQ/XHTTP entry and a WireGuard/AmneziaWG (with or without Rosenpass PQ), self-contained Shadowsocks, Hysteria2, Naive HTTP/2 or HTTP/3, or native REALITY/PQ/XHTTP exit. Transport endpoints are literal IP addresses. Custom UDP/TCP, DoT, DoH and DoH3 DNS stay inside the exit; resolver hostnames use a saved literal bootstrap over that same path. Both nodes' LAN-Off and IPv6-Off policies are enforced. An entry AES or AES+XOR Start Layer stays on the captured entry for Local, Server and Compare. Exit AES or AES+XOR uses the same captured exit in Local, Server and Compare; Server requires matching private relay provisioning. Bounded padding is available per node; Jumbo applies only to a compatible proxy exit, not a raw entry.")
                        .font(.caption).foregroundStyle(.secondary)
                    }
                    Text("Saving selects the exit node without connecting. The stronger kill-switch requirement of either node is used for the connection. Saved graph choices do not prove a live path.")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Save graph") {
                        do { try model.saveIOSMultihop(enabled: enabled, entryID: entryID, exitID: exitID, exitMode: torExitProtocol ?? ordinaryExitProtocol ?? exitMode, execution: (externalEntryProtocol != nil && torExitProtocol == nil && ordinaryExitProtocol == nil ? "local" : execution), entryMode: externalEntryProtocol ?? entryMode); dismiss() }
                        catch { detail = error.localizedDescription }
                    }.disabled(model.profileMutationBlocked || viaEntry.running || (enabled && (entryID.isEmpty || exitID.isEmpty || entryID == exitID)))
                    if !detail.isEmpty { Text(detail).font(.caption) }
                }
                }
                if model.selectedNodeProfile?.multihopNodes != nil && !editingPair && !detail.isEmpty {
                    Section { Text(detail).font(.caption) }
                }
            }
            .task { await refreshIOSVisiblePathResponses(model) }
            .navigationTitle("Multihop")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() }.disabled(viaEntry.running) } }
            .interactiveDismissDisabled(viaEntry.running)
            .onDisappear { viaEntry.cancel() }
            .task {
                while !Task.isCancelled {
                    viaEntry.invalidateIfStale(model: model, entryID: entryID, mode: entryMode)
                    do { try await Task.sleep(for: .seconds(1)) } catch { return }
                }
            }
            .onAppear {
                let profile = model.selectedNodeProfile
                enabled = profile?.multihopEnabled ?? false
                entryID = profile?.multihopEntryID ?? ""
                entryMode = profile?.multihopEntryMode ?? "wg"
                exitID = profile?.multihopExitID ?? (profile?.id ?? "")
                exitMode = profile?.multihopExitMode ?? "shadowsocks"
                execution = profile?.multihopExecution ?? "local"
            }
        }
    }

    private func chooseEntry(id: String, mode: String) {
        guard id != entryID || mode != entryMode else { return }
        viaEntry.cancel()
        entryID = id; entryMode = mode
        guard !id.isEmpty, nodes.first(where: { $0.id == id })?.normalizedNodeKind == "router-vpn" else { return }
        let candidates = exitNodes
        viaEntry.start(model: model, entryID: id, mode: mode, candidates: candidates)
    }

    private func chooseExit(id: String) {
        if let receipt = viaEntry.receipt, receipt.values.contains(where: { $0.id == id && $0.medianMS != nil }) {
            do { try receipt.requireCurrent(model: model, entryID: entryID, entryMode: entryMode) }
            catch { detail = error.localizedDescription; viaEntry.cancel(); return }
        }
        exitID = id
    }
}


@MainActor
func refreshIOSVisiblePathResponses(_ model: RouterVPNModel) async {
    while !Task.isCancelled {
        await IOSUnifiedTelemetry.shared.refreshLivePath(model: model)
        guard !Task.isCancelled else { return }
        await IOSExternalLiveTelemetry.shared.refresh(model: model)
        do { try await Task.sleep(for: .seconds(2)) } catch { return }
    }
}

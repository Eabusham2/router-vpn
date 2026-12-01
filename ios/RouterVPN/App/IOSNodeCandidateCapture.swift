import Foundation
import Libbox

/// Compile original saved sources once. The live callback observes their
/// publication and bytes; it never recompiles or guesses a candidate endpoint.
@MainActor struct IOSNodeCandidateCapture {
    struct Row { let id: String; let name: String; let input: String; let reason: String }
    let source: IOSCandidateCatalogPublication.Capture
    let records: [String: Data]
    let rows: [Row]
    let prefix: IOSNodeCandidatePrefix
    let chainSource: String
    let chainConfig: String

    static func make(request: String, prefixPosition: Int, proofs: [IOSNodeCandidatePrefix],
                     chainSource: String, chainConfig: String, selectedResponse: Bool = false, originalLaunch: Data? = nil, preparedResponse: Bool = false,
                     selectedPacket: IOSNodeChainExecutionCapture? = nil, selectedWinner: String? = nil,
                     appendExecution: String = "local") throws -> Self {
        let snapshot = try IOSNodeBundleStore.shared.candidateSnapshot()
        let compiled = try compile(records: snapshot.records, stamp: snapshot.stamp,
                                   prefixPosition: prefixPosition, proofs: proofs, selectedResponse: selectedResponse, originalLaunch: originalLaunch, preparedResponse: preparedResponse, selectedPacket: selectedPacket, selectedWinner: selectedWinner, appendExecution: appendExecution)
        guard IOSCandidateCatalogPublication.isDigest(chainSource), IOSCandidateCatalogPublication.isDigest(chainConfig) else { throw issue() }
        let published = try IOSCandidateCatalogPublication.shared.capture(request: request, inventory: compiled.inventory, expected: snapshot.stamp)
        let result = Self(source: published, records: snapshot.records, rows: compiled.rows,
            prefix: proofs[prefixPosition], chainSource: chainSource, chainConfig: chainConfig)
        do { try result.requireCurrent(); return result }
        catch { try? IOSCandidateCatalogPublication.shared.remove(published); throw error }
    }
    func requireCurrent() throws {
        let now = try IOSNodeBundleStore.shared.candidateSnapshot()
        guard now.records == records, now.stamp == source.stamp,
              IOSCandidateCatalogPublication.shared.current(source) else { throw Self.issue() }
    }
    static func compile(records: [String: Data], stamp: IOSCandidateCatalogPublication.Stamp,
                        prefixPosition: Int, proofs: [IOSNodeCandidatePrefix], selectedResponse: Bool = false, originalLaunch: Data? = nil, preparedResponse: Bool = false,
                        selectedPacket: IOSNodeChainExecutionCapture? = nil, selectedWinner: String? = nil,
                        appendExecution: String = "local") throws -> (inventory: Data, rows: [Row]) {
        let appendResponse = proofs.indices.contains(prefixPosition) && proofs[prefixPosition].appendResponse(in: proofs)
        let appendSource: IOSNodeCandidateAppendSource?
        var appendInputs: [String] = []
        if appendResponse {
            guard preparedResponse, !selectedResponse, let originalLaunch else { throw issue() }
            let captured = try IOSNodeCandidateAppendSource(input: String(decoding: originalLaunch, as: UTF8.self))
            guard captured.prefixes == proofs else { throw issue() }
            try captured.requireDeviceCurrent()
            if appendExecution != "local" { try captured.requireExecution(appendExecution) }
            guard let record = try JSONSerialization.jsonObject(with: Data(captured.source.utf8)) as? [String: Any],
                  let nodes = record["nodes"] as? [String], nodes.count == proofs.count else { throw issue() }
            appendInputs = nodes
            appendSource = captured
        } else {
            guard appendExecution == "local", proofs.allSatisfy({ $0.purpose == nil && $0.candidate_kind == nil }) else { throw issue() }
            appendSource = nil
        }
        guard stamp.ready, stamp.sources_sha256 == (try IOSCandidateCatalogPublication.sourcesDigest(records)),
              proofs.indices.contains(prefixPosition), selectedResponse ? proofs[prefixPosition].selectedResponse(in: proofs) : proofs[prefixPosition].supported(in: proofs),
              proofs.enumerated().allSatisfy({ $0.offset == $0.element.position }),
              appendResponse || (2...8).contains(proofs.count) || IOSMultihopNodeSelection.extendedOriginalModes(proofs.map(\.mode), execution: "local") else { throw issue() }
        let publicResponse = proofs[prefixPosition].metric == "routed-public-candidate-response"
        let pairedFinalResponse = proofs[prefixPosition].pairedFinalResponse
        let connectedStream = proofs[prefixPosition].connectedStreamResponse(in: proofs)
        guard !connectedStream || !selectedResponse && !preparedResponse else { throw issue() }
        guard !selectedResponse || (!preparedResponse && (!pairedFinalResponse || selectedPacket != nil)) else { throw issue() }
        let candidateMode = proofs[prefixPosition].candidate_mode ?? "shadowsocks"
        let companionInventory = appendSource?.plan.requiresCandidateGraphIdentity() == true || candidateMode == "hysteria2" && (!appendResponse || appendSource?.nextKind == "router-vpn" && ["server", "auto"].contains(appendExecution)) ||
            !appendResponse && !selectedResponse && !preparedResponse && proofs[prefixPosition].needsConnectedFinalIdentity(in: proofs)
        let packetResponse = proofs[prefixPosition].packetSuccessorResponse(in: proofs)
        if let selectedPacket, let selectedWinner {
            guard selectedResponse, !preparedResponse, !appendResponse, packetResponse,
                  selectedPacket.packetResponseMode(at: prefixPosition, winner: selectedWinner) == candidateMode,
                  selectedPacket.candidatePrefixes(for: selectedWinner) == proofs else { throw issue() }
        } else {
            guard selectedPacket == nil, selectedWinner == nil, !selectedResponse || !packetResponse else { throw issue() }
        }
        let packetPlan = (pairedFinalResponse || connectedStream) && !selectedResponse ?
            try responseSourcePlan(originalLaunch, proofs: proofs, position: prefixPosition, mode: connectedStream ? "" : candidateMode, prepared: preparedResponse) : nil
        defer { if let packetPlan { try? packetPlan.close() } }
        let completeSource = publicResponse || selectedResponse || pairedFinalResponse || appendResponse || connectedStream
        let excludedMembers = proofs.prefix(completeSource ? proofs.count : prefixPosition + 1)
        let excluded = Set(excludedMembers.map(\.profile_id))
        let paired = Set(excludedMembers.map(\.node_id).filter { !$0.isEmpty })
        var originals = completeSource ? Dictionary(uniqueKeysWithValues: proofs.map { ($0.profile_id, $0) }) : [:]
        var rows: [Row] = [], seen = Set<String>(), inputs: [String] = [], identitySources: [String] = []
        for key in records.keys.sorted() {
            guard let data = records[key], data.count <= 32 * 1024 * 1024,
                  let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let profiles = root["routerProfiles"] as? [[String: Any]], let files = root["profiles"] as? [String: [String: String]] else { throw issue() }
            for profile in profiles.sorted(by: { ($0["id"] as? String ?? "") < ($1["id"] as? String ?? "") }) {
                guard let id = profile["id"] as? String, !id.isEmpty, seen.insert(id).inserted else { throw issue() }
                if let original = originals.removeValue(forKey: id) {
                    let saved = try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: profile))
                    let layerAllowed: Bool
                    if appendResponse {
                        guard appendInputs.indices.contains(original.position),
                              try IOSNodeCandidateAppendSource.memberInput(profile: profile, assets: files, mode: original.mode,
                                registered: saved.normalizedNodeKind == "external") == appendInputs[original.position] else { throw issue() }
                        layerAllowed = true
                    } else if (packetResponse && original.position <= prefixPosition ||
                        selectedResponse && proofs[prefixPosition].typedImportedResponse && original.position < prefixPosition) &&
                       IOSMultihopNodeSelection.supportsNativePrefix(original.mode) {
                        _ = try IOSMultihopStartLayer.capture(profile: profile, profiles: files)
                        layerAllowed = true
                    } else {
                        layerAllowed = publicResponse && original.position == 0 ? IOSMultihopNodeSelection.supportsExternalExitEntry(saved) : [nil, "", "off"].contains(saved.startLayer)
                    }
                    let importedAllowed: Bool
                    if selectedResponse && proofs[prefixPosition].typedImportedResponse && original.position == prefixPosition {
                        switch original.mode {
                        case "socks5": importedAllowed = IOSImportedSOCKSSource.eligible(saved)
                        case "http-connect", "https-connect": importedAllowed = saved.external?.protocolName == original.mode && IOSImportedCONNECTSource.eligible(saved)
                        case "openvpn": importedAllowed = IOSImportedOpenVPNSource.eligible(saved)
                        default: importedAllowed = false
                        }
                    } else if appendResponse {
                        importedAllowed = original.position > 0 && original.mode == saved.external?.protocolName && RouterVPNExternalExitBuilder.ordinaryProtocols.contains(original.mode)
                    } else { importedAllowed = IOSImportedShadowsocksSource.eligibleLiteral(saved) }
                    guard (saved.nodeProofID ?? "") == original.node_id, layerAllowed,
                          original.node_id.isEmpty ? importedAllowed :
                            saved.normalizedNodeKind == "router-vpn" && saved.external == nil else { throw issue() }
                }
                if excluded.contains(id) || (profile["node_proof_id"] as? String).map({ paired.contains($0) }) == true { continue }
                let name = profile["name"] as? String ?? id
                var input = "", reason = "This saved transport or Start Layer cannot supply this measurement"
                do {
                    var identitySource = ""
                    if let appendSource { guard profile["node_kind"] as? String == appendSource.nextKind else { throw issue() } }
                    if companionInventory {
                        if appendSource == nil, candidateMode == "hysteria2", !IOSImportedShadowsocksSource.literal(profile["endpoint"] as? String ?? "") { throw issue() }
                        guard let identity = files["wg"], !identity.isEmpty else { throw issue() }
                        let original = try JSONSerialization.data(withJSONObject: identity, options: [.sortedKeys])
                        guard original.count <= 16 * 1024 * 1024 else { throw issue() }
                        identitySource = String(decoding: original, as: UTF8.self)
                    }
                    input = try appendSource == nil ? member(profile: profile, files: files, mode: candidateMode) : IOSNodeCandidateAppendSource.memberInput(profile:profile,assets:files,mode:candidateMode,registered:profile["node_kind"] as? String == "external")
                    if let appendSource {
                        guard try appendSource.fits(input) else { throw issue() }
                    } else if let selectedPacket {
                        guard selectedPacket.plan.selectedPacketCandidateInputFitsSource(Int32(prefixPosition), input: input) else { throw issue() }
                    } else if preparedResponse && pairedFinalResponse {
                        guard let packetPlan, LibboxRouterNodeChainPreparedCandidateInputFitsSource(packetPlan, Int32(prefixPosition), input) else { throw issue() }
                    } else if packetResponse {
                        guard let packetPlan, LibboxRouterNodeChainPacketSuccessorCandidateInputSupported(input, candidateMode),
                              LibboxRouterNodeChainPacketSuccessorCandidateFitsSource(packetPlan, Int32(prefixPosition), input) else { throw issue() }
                    } else if pairedFinalResponse {
                        guard let packetPlan else { throw issue() }
                        let fits = companionInventory ?
                            LibboxRouterNodeChainConnectedFinalCandidateFitsSourceWithIdentity(packetPlan, Int32(prefixPosition), input, identitySource) :
                            LibboxRouterNodeChainConnectedFinalCandidateFitsSource(packetPlan, Int32(prefixPosition), input)
                        guard fits else { throw issue() }
                    } else {
                        guard LibboxRouterNodeChainCandidateInputSupported(input) else { throw issue() }
                    }
                    if !appendResponse && !pairedFinalResponse && (publicResponse || proofs[prefixPosition].metric == "routed-candidate-response") {
                        guard LibboxRouterNodeChainCandidateInputSupportedForMeasurement(input, proofs[prefixPosition].metric) else { throw issue() }
                    }
                    if companionInventory {
                        identitySources.append(identitySource)
                    }
                    reason = ""; inputs.append(input)
                } catch { input = "" }
                rows.append(Row(id: id, name: name, input: input, reason: reason))
            }
        }
        guard originals.isEmpty, !inputs.isEmpty else { throw issue() }
        var offered: [String: Any] = ["schema": 1, "revision": stamp.revision, "inputs": inputs]
        if pairedFinalResponse || appendResponse { offered["response_mode"] = candidateMode }
        if companionInventory { offered["identity_sources"] = identitySources }
        let inventory = try JSONSerialization.data(withJSONObject: offered, options: [.sortedKeys])
        guard inventory.count <= IOSCandidateCatalogPublication.maximumInventoryBytes else { throw issue() }
        // Append inventories are admitted as a whole by their original native
        // preparation; complete-public filtering requires a different full source.
        guard publicResponse && !appendResponse else { return (inventory, rows) }
        guard let launch = originalLaunch, launch.count <= IOSNodeChainCapture.maximumInputBytes,
              let record = try JSONSerialization.jsonObject(with: launch) as? [String: Any],
              record["kind"] as? String == "routervpn-node-chain-launch-input", record["schema"] as? Int == 8,
              record["execution"] as? String == "local" else { throw issue() }
        let original = record.filter { ["schema", "execution", "nodes", "identity_sources"].contains($0.key) }
        let source = try JSONSerialization.data(withJSONObject: original, options: [.sortedKeys])
        var failure: NSError?
        let filtered: String? = LibboxRouterNodeChainFilterPublicCandidateInventory(String(decoding: source, as: UTF8.self),
            Int32(prefixPosition), String(decoding: inventory, as: UTF8.self), &failure)
        guard failure == nil, let filtered, !filtered.isEmpty else { throw failure ?? issue() }
        let data = Data(filtered.utf8)
        guard data.count <= IOSCandidateCatalogPublication.maximumInventoryBytes,
              let filteredInventory = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              filteredInventory["schema"] as? Int == 1, filteredInventory["revision"] as? String == stamp.revision,
              let retained = filteredInventory["inputs"] as? [String], !retained.isEmpty else { throw issue() }
        let eligible = Set(retained)
        guard eligible.count == retained.count, inputs.filter({ eligible.contains($0) }) == retained else { throw issue() }
        return (data, rows.map { row in
            if row.input.isEmpty || eligible.contains(row.input) { return row }
            return Row(id: row.id, name: row.name, input: "", reason: "This source shares an endpoint or credentials with another route member or candidate")
        })
    }
    static func member(profile: [String: Any], files: [String: [String: String]], mode: String = "shadowsocks") throws -> String {
        guard IOSNodeCandidateAppendSource.supportsNext(kind: "router-vpn", mode: mode) else { throw issue() }
        guard profile["start_layer"] == nil || profile["start_layer"] is String else { throw issue() }
        let layer = profile["start_layer"] as? String ?? "off"
        guard ["", "off", "aes-256-gcm", "aes-256-gcm+xor-whitening"].contains(layer),
              profile["node_kind"] as? String != "external" || layer.isEmpty || layer == "off" else { throw issue() }
        guard mode == "shadowsocks" || profile["node_kind"] as? String == "router-vpn" && (layer.isEmpty || layer == "off") else { throw issue() }
        var failure: NSError?
        let result: String?
        if profile["node_kind"] as? String == "external" {
            let typed = try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: profile))
            if typed.external?.protocolName == "openvpn" {
                let original = try IOSImportedOpenVPNSource.capture(typed)
                result = LibboxRouterNodeChainImportedOpenVPNMemberInput(original.config, original.capture, &failure)
            } else if typed.external?.protocolName == "socks5" {
                let original = try IOSImportedSOCKSSource.capture(typed)
                result = LibboxRouterNodeChainImportedSOCKSMemberInput(original.config, original.capture, &failure)
            } else if ["http-connect", "https-connect"].contains(typed.external?.protocolName ?? "") {
                let original = try IOSImportedCONNECTSource.capture(typed)
                result = LibboxRouterNodeChainImportedCONNECTMemberInput(original.config, original.capture, &failure)
            } else {
                let original = try IOSImportedShadowsocksSource.capture(typed)
                result = LibboxRouterNodeChainImportedMemberInput(original.config, original.capture, &failure)
            }
        } else {
            guard profile["node_kind"] as? String == "router-vpn", profile["external"] == nil,
                  let original = files[mode], !original.isEmpty else { throw issue() }
            func json(_ value: Any) throws -> String { String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self) }
            let bootstrap = try profile["dns_bootstrap"].map { try json($0) } ?? ""
            result = LibboxRouterNodeChainMemberInput(mode, try json(original), try json(profile), "", bootstrap, &failure)
        }
        guard let result, !result.isEmpty, failure == nil else { throw failure ?? issue() }; return result
    }
    private static func responseSourcePlan(_ input: Data?, proofs: [IOSNodeCandidatePrefix], position: Int, mode: String, prepared: Bool) throws -> LibboxRouterNodeChain {
        guard let input, input.count <= IOSNodeChainCapture.maximumInputBytes,
              let launch = try JSONSerialization.jsonObject(with: input) as? [String: Any],
              launch["schema"] as? Int == 1 || launch["schema"] as? Int == 6,
              launch["execution"] as? String == "local" else { throw issue() }
        var failure: NSError?
        guard let plan = LibboxRouterNodeChainLaunch(String(decoding: input, as: UTF8.self), &failure), failure == nil else { throw failure ?? issue() }
        do {
            let original = try IOSNodeChainCapture(plan: plan)
            let retained = IOSNodeCandidateOriginalCapture.ordinary(original)
            let expected = prepared ? retained.preparedCandidatePrefixes : retained.connectedCandidatePrefixes
            if mode.isEmpty {
                guard !prepared, retained.connectedStreamResponse(at: position) else { throw issue() }
            }
            let nativeMode = prepared ? LibboxRouterNodeChainPreparedCandidateResponseMode(plan, Int32(position)) :
                position == original.members.count - 2 ? LibboxRouterNodeChainConnectedFinalCandidateResponseMode(plan, Int32(position)) :
                LibboxRouterNodeChainConnectedPacketSuccessorCandidateMode(plan, Int32(position))
            guard original.launchInput == String(decoding: input, as: UTF8.self),
                  original.sourceSHA256 == launch["source_sha256"] as? String,
                  original.configSHA256 == launch["config_sha256"] as? String,
                  expected == proofs, nativeMode == mode else { throw issue() }
            return plan
        } catch { try? plan.close(); throw error }
    }
    static func issue() -> NSError { NSError(domain: "RouterVPN.CandidateCapture", code: 1, userInfo: [NSLocalizedDescriptionKey: "The saved sources or selected prefix cannot supply a current candidate inventory."]) }
}

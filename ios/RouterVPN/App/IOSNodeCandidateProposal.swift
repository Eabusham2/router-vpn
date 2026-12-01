import Foundation
import Libbox

/// A future source graph only. Compilation does not run a VPN, alter the live
/// plan, or write a node record. The caller retains the measured receipt owner.
@MainActor struct IOSNodeCandidateProposal {
    let description: String
    let profiles: [RouterProfile]
    let launchInput: String
    let replacesPacketSuccessor: Bool
    var appendedNodes: [IOSMultihopNodeSelection]? = nil
    var appendsPacketNode: Bool { appendedNodes != nil }
    var orderedNodes: [IOSMultihopNodeSelection]? {
        if let appendedNodes { return appendedNodes }
        let control = profiles.last?.normalizedNodeKind == "external" ? profiles.first : profiles.last
        return control?.multihopNodes
    }

    static func compile(original: IOSNodeChainCapture, records: [String: Data], position: Int,
                        candidateID: String, measuredInput: String) throws -> Self {
        try compile(original: .ordinary(original), records: records, position: position,
                    candidateID: candidateID, measuredInput: measuredInput)
    }

    static func compile(original: IOSNodeCandidateOriginalCapture, records: [String: Data], position: Int,
                        candidateID: String, measuredInput: String, retainFinal: Bool = false, connectedLocal: Bool = false, preparedMode: String? = nil) throws -> Self {
        try compileCaptured(original: original, records: records, position: position,
            candidateID: candidateID, measuredInput: measuredInput, selectedExecution: false, retainFinal: retainFinal, connectedLocal: connectedLocal, preparedMode: preparedMode)
    }

    /// A prospective prefix append has no complete route, selected final or
    /// named-profile authority. Only the same in-memory editor may adopt it.
    static func compileAppend(original: IOSNodeCandidateAppendSource, records: [String: Data], position: Int,
                              candidateID: String, measuredInput: String) throws -> Self {
        try original.requireDeviceCurrent()
        guard position == original.members.count - 1, !original.members.contains(where: { $0.id == candidateID }),
              let record = try JSONSerialization.jsonObject(with: Data(original.source.utf8)) as? [String: Any],
              let originals = record["nodes"] as? [String], originals.count == original.members.count else { throw IOSNodeCandidateCapture.issue() }
        var profiles: [RouterProfile] = []
        for (index, member) in original.members.enumerated() {
            let captured = try IOSNodeCandidateAppendSource.saved(member.id, records: records)
            guard try IOSNodeCandidateAppendSource.memberInput(profile: captured.profile, assets: captured.assets,
                mode: member.mode, registered: captured.profile["node_kind"] as? String == "external") == originals[index] else {
                throw IOSNodeCandidateCapture.issue()
            }
            profiles.append(try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: captured.profile)))
        }
        let candidate = try IOSNodeCandidateAppendSource.saved(candidateID, records: records)
        let typed = try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: candidate.profile))
        guard typed.normalizedNodeKind == original.nextKind,
              IOSNodeCandidateAppendSource.prefixModes(typed, position: original.members.count).contains(original.nextMode)
        else { throw IOSNodeCandidateCapture.issue() }
        if original.nextKind == "router-vpn" {
            guard candidate.profile["node_kind"] as? String == "router-vpn", candidate.profile["external"] == nil else {
                throw IOSNodeCandidateCapture.issue()
            }
            // Validate the actual saved WG identity companion independently of
            // the measured proxy transport; retain the original asset map in records.
            _ = try IOSNodeCandidateAppendSource.memberInput(profile: candidate.profile, assets: candidate.assets, mode: "wg")
        }
        guard try IOSNodeCandidateAppendSource.memberInput(profile: candidate.profile, assets: candidate.assets,
                mode: original.nextMode, registered: original.nextKind == "external") == measuredInput,
              try original.fits(measuredInput) else { throw IOSNodeCandidateCapture.issue() }
        profiles.append(try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: candidate.profile)))
        let nodes = original.members.map { IOSMultihopNodeSelection(id: $0.id, mode: $0.mode) } +
            [.init(id: candidateID, mode: original.nextMode)]
        return Self(description: "Append the measured \(original.nextMode) node to this unfinished prefix. Choose a real final node before saving.",
            profiles: profiles, launchInput: original.source, replacesPacketSuccessor: false, appendedNodes: nodes)
    }

    static func selectedPositions(input: Data, bundle: Data, proofs: [IOSNodeCandidatePrefix],
                                  source: String, config: String, winner: String = "") throws -> [Int] {
        guard let record = try JSONSerialization.jsonObject(with: bundle) as? [String: Any],
              let id = record["selectedRouterID"] as? String, let profiles = record["routerProfiles"] as? [[String: Any]],
              let final = profiles.first(where: { $0["id"] as? String == id }),
              profiles.filter({ $0["id"] as? String == id }).count == 1 else { throw IOSNodeCandidateCapture.issue() }
        let retained = try IOSNodeChainExecutionCapture.reopen(String(decoding: input, as: UTF8.self), selectedProfile: final)
        defer { try? retained.close() }
        let expected = retained.candidatePrefixes(for: winner)
        guard retained.sourceSHA256 == source, retained.configSHA256 == config,
              proofs == expected else { throw IOSNodeCandidateCapture.issue() }
        return retained.candidatePositions(for: winner)
    }

    /// Recompile only a future profile from the captured ordinary launch. The
    /// active Server/Compare controller is never run, restored or reselected.
    static func compileConnectedExecution(_ input: String, selectedProfile: [String: Any],
                        sourceSHA256: String, configSHA256: String, records: [String: Data], position: Int,
                        candidateID: String, measuredInput: String, winner: String = "", retainFinal: Bool = false) throws -> Self {
        let execution = try IOSNodeChainExecutionCapture.reopen(input, selectedProfile: selectedProfile)
        defer { try? execution.close() }
        guard execution.sourceSHA256 == sourceSHA256, execution.configSHA256 == configSHA256 else { throw IOSNodeCandidateCapture.issue() }
        guard execution.candidatePositions(for: winner).contains(position) else { throw IOSNodeCandidateCapture.issue() }
        let packetMode = execution.packetResponseMode(at: position, winner: winner)
        if packetMode != nil {
            guard !retainFinal, execution.plan.selectedPacketCandidateInputFitsSource(Int32(position), input: measuredInput) else {
                throw IOSNodeCandidateCapture.issue()
            }
        }
        let original: IOSNodeCandidateOriginalCapture
        switch execution.local {
        case .ordinary(let value), .openvpn(let value): original = .ordinary(value)
        case .multipleImported(let value), .externalFinal(let value): original = .ordinary(value)
        case .socks(let value): original = .socks(value)
        case .connect(let value): original = .connect(value)
        }
        return try compileCaptured(original: original, records: records, position: position,
            candidateID: candidateID, measuredInput: measuredInput, selectedExecution: true, multipleImported: execution.isMultipleImported,
            selectedResponse: execution.responsePositions(for: winner).contains(position), selectedPublic: execution.isExternalFinal && position > 0,
            selectedFinalResponse: execution.plan.supportsSelectedFinalResponseCandidate(Int32(position)),
            selectedPacketMode: packetMode, retainFinal: retainFinal)
    }

    private static func compileCaptured(original: IOSNodeCandidateOriginalCapture, records: [String: Data], position: Int,
            candidateID: String, measuredInput: String, selectedExecution: Bool, multipleImported: Bool = false, selectedResponse: Bool = false, selectedPublic: Bool = false, selectedFinalResponse: Bool = false, selectedPacketMode: String? = nil, retainFinal: Bool = false, connectedLocal: Bool = false, preparedMode: String? = nil) throws -> Self {
        guard !original.isAppend else { throw IOSNodeCandidateCapture.issue() }
        let prefixes = preparedMode != nil ? original.preparedCandidatePrefixes : connectedLocal ? original.connectedCandidatePrefixes : original.candidatePrefixes
        if let preparedMode {
            guard !connectedLocal, !selectedExecution, !retainFinal, original.selectionExecution == "local",
                  prefixes.indices.contains(position), prefixes[position].candidate_mode == preparedMode,
                  prefixes[position].pairedFinalResponse, prefixes[position].supported(in: prefixes),
                  case .ordinary(let captured) = original,
                  LibboxRouterNodeChainPreparedCandidateResponseMode(captured.plan, Int32(position)) == preparedMode else { throw IOSNodeCandidateCapture.issue() }
        }
        if let selectedPacketMode {
            guard selectedExecution, selectedResponse, !selectedPublic, !selectedFinalResponse, !connectedLocal,
                  preparedMode == nil, !retainFinal, position >= 0, position < original.members.count - 2,
                  IOSMultihopNodeSelection.supportsNativePrefix(selectedPacketMode),
                  original.members[position + 1].mode == selectedPacketMode else { throw IOSNodeCandidateCapture.issue() }
        }
        let connectedStream = connectedLocal && !selectedExecution && preparedMode == nil &&
            original.connectedStreamResponse(at: position)
        let finalResponse = selectedExecution && selectedResponse && selectedFinalResponse ||
            (connectedLocal || preparedMode != nil) && !selectedExecution && original.selectionExecution == "local" &&
            prefixes.indices.contains(position) && prefixes[position].connectedFinalResponse(in: prefixes)
        let pairedFinalResponse = prefixes.indices.contains(position) && prefixes[position].pairedFinalResponse
        let packetResponse = selectedPacketMode != nil || (connectedLocal || preparedMode != nil) && !selectedExecution && original.selectionExecution == "local" && prefixes.indices.contains(position) &&
            prefixes[position].packetSuccessorResponse(in: prefixes) && prefixes[position].supported(in: prefixes)
        guard !pairedFinalResponse || (connectedLocal || preparedMode != nil) && !selectedExecution && (finalResponse || packetResponse),
              !packetResponse || !retainFinal else { throw IOSNodeCandidateCapture.issue() }
        guard !selectedExecution || ["server", "auto"].contains(original.selectionExecution),
              selectedExecution || !original.requiresIndependentPrefix || original.selectionExecution == "local",
              original.members.indices.contains(position),
              finalResponse || position < original.members.count - (original.requiresIndependentPrefix && !selectedExecution ? 2 : 1),
              !finalResponse || !retainFinal && position == original.members.count - 2,
              selectedResponse || multipleImported || finalResponse || connectedStream || !selectedExecution && original.canPreparePrefix(at: position) || original.members.prefix(position + 1).allSatisfy({ ["wg", "awg2-fast", "awg2-strong"].contains($0.mode) }),
              !measuredInput.isEmpty else { throw IOSNodeCandidateCapture.issue() }
        func source(_ id: String) throws -> (root: [String: Any], profile: [String: Any], files: [String: [String: String]]) {
            var found: ([String: Any], [String: Any], [String: [String: String]])?
            for data in records.values {
                guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let profiles = root["routerProfiles"] as? [[String: Any]], let files = root["profiles"] as? [String: [String: String]] else { throw IOSNodeCandidateCapture.issue() }
                for profile in profiles where profile["id"] as? String == id {
                    guard found == nil else { throw IOSNodeCandidateCapture.issue() }; found = (root, profile, files)
                }
            }
            guard let found else { throw IOSNodeCandidateCapture.issue() }; return found
        }
        let candidate = try source(candidateID)
        let pairedMode = selectedPacketMode ?? prefixes[position].candidate_mode ?? "shadowsocks"
        guard try IOSNodeCandidateCapture.member(profile: candidate.profile, files: candidate.files, mode: pairedMode) == measuredInput else { throw IOSNodeCandidateCapture.issue() }
        let publicResponse = selectedPublic || !selectedExecution && prefixes[position].metric == "routed-public-candidate-response"
        if publicResponse {
            guard original.members.count < IOSMultihopNodeSelection.physicalTraversalDepth else {
                throw NSError(domain: "RouterVPN.CandidateProposal", code: 3, userInfo: [NSLocalizedDescriptionKey:
                    "This route has 96 nodes. Remove a node before inserting the measured public candidate."])
            }
            guard case .ordinary(let source) = original, source.sourceSchema == 8, selectedPublic ? selectedExecution && selectedResponse : source.selectionExecution == "local",
                  selectedPublic || prefixes[position].supported(in: prefixes),
                  !original.members.contains(where: { $0.id == candidateID }),
                  LibboxRouterNodeChainCandidateInputSupportedForMeasurement(measuredInput, "routed-public-candidate-response") else { throw IOSNodeCandidateCapture.issue() }
        }
        if selectedResponse && !publicResponse {
            guard let proof = candidate.profile["node_proof_id"] as? String, !proof.isEmpty,
                  !original.members.contains(where: { $0.id == candidateID || $0.profile["node_proof_id"] as? String == proof }) else { throw IOSNodeCandidateCapture.issue() }
        }
        if !publicResponse && (selectedResponse || !selectedExecution && prefixes[position].metric == "routed-candidate-response") {
            let supported: Bool
            if selectedPacketMode != nil {
                // The original selected execution's full-source FitsSource
                // already admitted this exact input before entering this helper.
                supported = pairedMode == original.members[position + 1].mode &&
                    LibboxRouterNodeChainPacketSuccessorCandidateInputSupported(measuredInput, pairedMode)
            } else if preparedMode != nil && pairedFinalResponse, case .ordinary(let captured) = original {
                supported = pairedMode == original.members[position + 1].mode &&
                    LibboxRouterNodeChainPreparedCandidateInputFitsSource(captured.plan, Int32(position), measuredInput)
            } else if packetResponse, case .ordinary(let captured) = original {
                supported = pairedMode == original.members[position + 1].mode &&
                    LibboxRouterNodeChainPacketSuccessorCandidateFitsSource(captured.plan, Int32(position), measuredInput)
            } else if prefixes[position].needsConnectedFinalIdentity(in: prefixes), case .ordinary(let captured) = original {
                guard let identity = candidate.files["wg"], !identity.isEmpty else { throw IOSNodeCandidateCapture.issue() }
                let companion = try JSONSerialization.data(withJSONObject: identity, options: [.sortedKeys])
                guard companion.count <= 16 * 1024 * 1024 else { throw IOSNodeCandidateCapture.issue() }
                supported = LibboxRouterNodeChainConnectedFinalCandidateFitsSourceWithIdentity(captured.plan, Int32(position),
                    measuredInput, String(decoding: companion, as: UTF8.self))
            } else {
                supported = pairedFinalResponse ? LibboxRouterNodeChainResponseCandidateInputSupported(measuredInput, pairedMode) :
                    LibboxRouterNodeChainCandidateInputSupportedForMeasurement(measuredInput, "routed-candidate-response")
            }
            guard supported else {
                throw IOSNodeCandidateCapture.issue()
            }
        }
        let candidateMode: String
        if candidate.profile["node_kind"] as? String == "external" {
            let typed = try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: candidate.profile))
            guard let mode = typed.external?.protocolName, ["shadowsocks", "socks5", "http-connect", "https-connect", "openvpn"].contains(mode) else { throw IOSNodeCandidateCapture.issue() }
            candidateMode = mode
        } else { candidateMode = pairedMode }
        let replacement = position + 1
        let execution = original.selectionExecution
        guard original.members.indices.contains(replacement), ["local", "server", "auto"].contains(execution) else {
            throw IOSNodeCandidateCapture.issue()
        }
        // The measured target is the next hop reached through this prefix.
        // Preserve the rest of the complete saved path; its compiler decides
        // whether the replacement can occupy this exact role.
        var selected = original.members.map { (id: $0.id, mode: $0.mode) }
        let response = selectedResponse || !selectedExecution && prefixes[position].metric == "routed-candidate-response"
        guard !retainFinal || response || publicResponse else { throw IOSNodeCandidateCapture.issue() }
        let insertStream = !packetResponse && (publicResponse || response && (retainFinal || replacement < selected.count - 1))
        if insertStream {
            guard execution == "local" || selectedResponse && ["server", "auto"].contains(execution), selected.count < IOSMultihopNodeSelection.physicalTraversalDepth,
                  publicResponse ? candidate.profile["node_kind"] as? String == "external" && candidateMode == "shadowsocks" : candidate.profile["node_kind"] as? String == "router-vpn" && candidate.profile["external"] == nil,
                  connectedStream || original.members[replacement].mode == "shadowsocks" else { throw IOSNodeCandidateCapture.issue() }
            selected.insert((candidateID, candidateMode), at: replacement)
        } else {
            selected[replacement] = (candidateID, candidateMode)
        }
        guard (2...8).contains(selected.count) || IOSMultihopNodeSelection.extendedOriginalModes(selected.map { $0.mode }, execution: execution), Set(selected.map(\.id)).count == selected.count else { throw IOSNodeCandidateCapture.issue() }
        let references = selected.map { ["id": $0.id, "mode": $0.mode] }
        var bundles: [Data] = [], savedProfiles: [RouterProfile] = []
        var proofs = Set<String>()
        for (index, member) in selected.enumerated() {
            var captured = try source(member.id)
            if let proof = captured.profile["node_proof_id"] as? String, !proof.isEmpty {
                guard proofs.insert(proof).inserted else { throw IOSNodeCandidateCapture.issue() }
            }
            if index == (publicResponse ? 0 : selected.count - 1) {
                captured.profile["multihop_enabled"] = true
                captured.profile["multihop_execution"] = execution
                captured.profile["multihop_nodes"] = references
                for key in ["multihop_entry_id", "multihop_entry_mode", "multihop_exit_id", "multihop_exit_mode"] { captured.profile.removeValue(forKey: key) }
            }
            savedProfiles.append(try JSONDecoder().decode(RouterProfile.self, from: JSONSerialization.data(withJSONObject: captured.profile)))
            let profiles = captured.root["routerProfiles"] as! [[String: Any]]
            captured.root["routerProfiles"] = profiles.map { $0["id"] as? String == member.id ? captured.profile : $0 }
            captured.root["selectedRouterID"] = member.id
            bundles.append(try JSONSerialization.data(withJSONObject: captured.root, options: [.sortedKeys]))
        }
        let preview: (members: [IOSNodeChainCapture.Member], launchInput: String, close: () throws -> Void)
        do {
            if execution != "local" {
                let captured = try IOSNodeChainExecutionCapture.compile(bundles: bundles, requested: execution)
                preview = (captured.members, captured.local.launchInput, { try captured.close() })
            } else if selected.contains(where: { $0.mode == "socks5" }) {
                let captured = try IOSNodeChainSOCKSCapture.compile(bundles: bundles)
                preview = (captured.members, captured.source, { try captured.plan.close() })
            } else if selected.contains(where: { ["http-connect", "https-connect"].contains($0.mode) }) {
                let captured = try IOSNodeChainCONNECTCapture.compile(bundles: bundles)
                preview = (captured.members, captured.source, { try captured.plan.close() })
            } else {
                let captured = try IOSNodeChainCapture.compile(bundles: bundles)
                if pairedFinalResponse && !packetResponse && (preparedMode == nil ? LibboxRouterNodeChainConnectedFinalCandidateResponseMode(captured.plan, Int32(position)) :
                    LibboxRouterNodeChainPreparedFinalCandidateResponseMode(captured.plan, Int32(position))) != pairedMode {
                    try captured.plan.close(); throw IOSNodeCandidateCapture.issue()
                }
                preview = (captured.members, captured.launchInput, { try captured.plan.close() })
            }
        }
        catch {
            if candidateMode == "shadowsocks", candidate.profile["node_kind"] as? String == "router-vpn",
               let encoded = candidate.files["shadowsocks"]?["sing-box.json"], let data = Data(base64Encoded: encoded),
               let graph = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let outbounds = graph["outbounds"] as? [[String: Any]] {
                let ss = outbounds.filter { $0["type"] as? String == "shadowsocks" }
                if ss.count == 1, ss[0]["method"] as? String != "2022-blake3-aes-256-gcm" {
                    throw NSError(domain: "RouterVPN.CandidateProposal", code: 2, userInfo: [NSLocalizedDescriptionKey:
                        "This route requires a paired AES-256 Shadowsocks 2022 final node. The candidate’s measured score remains available until it expires."])
                }
            }
            throw error
        }
        defer { try? preview.close() }
        let unchangedPrefixStart = publicResponse ? 1 : 0
        guard let prior = try JSONSerialization.jsonObject(with: Data(original.launchInput.utf8)) as? [String: Any],
              let after = try JSONSerialization.jsonObject(with: Data(preview.launchInput.utf8)) as? [String: Any],
              let priorNodes = prior["nodes"] as? [String], let afterNodes = after["nodes"] as? [String],
              let priorIdentities = prior["identity_sources"] as? [String], let afterIdentities = after["identity_sources"] as? [String],
              priorNodes.count == original.members.count, priorIdentities.count == priorNodes.count,
              afterNodes.count == selected.count, afterIdentities.count == selected.count,
              priorNodes[unchangedPrefixStart...position].elementsEqual(afterNodes[unchangedPrefixStart...position]),
              Array(priorIdentities.prefix(position + 1)) == Array(afterIdentities.prefix(position + 1)) else {
            throw IOSNodeCandidateCapture.issue()
        }
        func expectedControl(_ originalIndex: Int) throws -> String {
            guard let before = try JSONSerialization.jsonObject(with: Data(priorNodes[originalIndex].utf8)) as? [String: Any],
                  let mode = before["mode"] as? String, let files = before["files"] as? String,
                  let start = before["start"] as? String, let bootstrap = before["dns_bootstrap"] as? String else {
                throw IOSNodeCandidateCapture.issue()
            }
            var expected = original.members[originalIndex].profile
            expected["multihop_enabled"] = true; expected["multihop_execution"] = execution; expected["multihop_nodes"] = references
            for key in ["multihop_entry_id", "multihop_entry_mode", "multihop_exit_id", "multihop_exit_mode"] { expected.removeValue(forKey: key) }
            let profileJSON = String(decoding: try JSONSerialization.data(withJSONObject: expected, options: [.sortedKeys]), as: UTF8.self)
            var failure: NSError?
            let input: String? = LibboxRouterNodeChainMemberInput(mode, files, profileJSON, start, bootstrap, &failure)
            guard failure == nil, let input else { throw failure ?? IOSNodeCandidateCapture.issue() }
            return input
        }
        if publicResponse {
            guard after["schema"] as? Int == 8, try afterNodes[0] == expectedControl(0),
                  afterNodes[replacement] == measuredInput, afterIdentities[replacement].isEmpty else { throw IOSNodeCandidateCapture.issue() }
        }
        for index in selected.indices where index > replacement {
            let originalIndex = insertStream ? index - 1 : index
            guard priorIdentities[originalIndex] == afterIdentities[index] else { throw IOSNodeCandidateCapture.issue() }
            if publicResponse && index == selected.count - 1 {
                // The final capture also binds the first control's exact source.
                // Rebind the same independently imported exit to its new ordered references.
                let member = original.members[originalIndex]
                let input = try IOSNodeCandidateCapture.member(profile: member.profile, files: [:])
                var failure: NSError?
                let before: String? = LibboxRouterNodeChainExternalFinalFromEntry(priorNodes[0], input, &failure)
                guard failure == nil, before == priorNodes[originalIndex] else { throw failure ?? IOSNodeCandidateCapture.issue() }
                let after: String? = LibboxRouterNodeChainExternalFinalFromEntry(afterNodes[0], input, &failure)
                guard failure == nil, after == afterNodes[index] else { throw failure ?? IOSNodeCandidateCapture.issue() }
            } else if index == selected.count - 1 {
                guard try expectedControl(originalIndex) == afterNodes[index] else { throw IOSNodeCandidateCapture.issue() }
            } else {
                guard priorNodes[originalIndex] == afterNodes[index] else { throw IOSNodeCandidateCapture.issue() }
            }
        }
        return Self(description: selected.map { "\($0.id) (\($0.mode))" }.joined(separator: " → "), profiles: savedProfiles, launchInput: preview.launchInput, replacesPacketSuccessor: preparedMode != nil && packetResponse)
    }
}

import CryptoKit
import Foundation
import Security

@MainActor
final class IOSNodeBundleStore {
    static let shared = IOSNodeBundleStore()
    private let legacyDefaultsKey = "router-vpn.ios.node-bundles.v1"
    private let legacyBundleKeychainService = "com.eabusham.routervpn.private-node-bundles"
    private let legacyBundleKeychainAccount = "linked-bundles-v1"
    private let keychainService = "com.eabusham.routervpn.private-node-key"
    private let keychainAccount = "bundle-encryption-key-v1"
    private let encryptedStoreName = "private-node-bundles-v2.sealed"
    private let maxEncryptedStoreBytes = 192 * 1024 * 1024
    private let storeAAD = Data("router-vpn-ios-private-node-store-v2".utf8)
    private var records: [String: Data] = [:]
    private var storageError: Error?
    private(set) var revision: UInt64 = 0

    private init() {
        // A process restart also advances the durable publication; an older
        // extension candidate cannot reuse a prior app's source generation.
        defer { if storageError == nil { try? IOSCandidateCatalogPublication.shared.publish(records) } }
        do {
            if try encryptedStoreExists() {
                records = try readEncryptedRecords()
                cleanupLegacyStoresBestEffort()
                return
            }
            if let legacy = try keychainData(service: legacyBundleKeychainService, account: legacyBundleKeychainAccount) {
                guard let decoded = try? JSONDecoder().decode([String: Data].self, from: legacy) else {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 90, userInfo: [NSLocalizedDescriptionKey: "Legacy private linked-node Keychain data is corrupt; refusing to replace it with weaker fallback storage"])
                }
                records = decoded
                try persist()
                cleanupLegacyStoresBestEffort()
                return
            }
            if let legacy = UserDefaults.standard.data(forKey: legacyDefaultsKey) {
                guard let decoded = try? JSONDecoder().decode([String: Data].self, from: legacy) else {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 91, userInfo: [NSLocalizedDescriptionKey: "Legacy linked-node data is corrupt; refusing automatic migration"])
                }
                records = decoded
                try persist()
                cleanupLegacyStoresBestEffort()
            }
        } catch {
            records = [:]
            storageError = error
        }
    }

    func link(_ incomingData: Data, preserving current: ClientBundle?,
              prepare: (ClientBundle) throws -> ClientBundle) throws -> (bundle: ClientBundle, data: Data) {
        try ensureStorageReady()
        try IOSExternalExecution.validatePrivateNodeJSON(incomingData)
        let incoming = try JSONDecoder().decode(ClientBundle.self, from: incomingData)
        return try store(incoming, replaceExistingRecord: true, preserving: current, prepare: prepare)
    }

    /// Only an explicit, durable model save may replace a linked bundle.
    /// Inventory and selection reads must never persist a temporary test path.
    func save(_ source: ClientBundle) throws {
        _ = try store(source, replaceExistingRecord: true)
    }

    /// Prepare every captured original record before one durable commit. A
    /// saved pair or ordered chain must not expose partially restored settings
    /// or overwrite a concurrently relinked node.
    func restoreConnectionProfile(
        _ replacements: [(original: Data, updated: ClientBundle)], selectedID: String,
        current: ClientBundle?, prepare: (ClientBundle) throws -> ClientBundle,
        validate: (ClientBundle, [ClientBundle]) throws -> Void
    ) throws -> (bundle: ClientBundle, data: Data) {
        try ensureStorageReady()
        let selectedSources = replacements.compactMap { replacement in
            replacement.updated.routerProfiles.first { $0.id == selectedID && replacement.updated.selectedRouterID == selectedID }
        }
        let extended = selectedSources.count == 1 && selectedSources[0].multihopNodes?.count == replacements.count &&
            IOSMultihopNodeSelection.extendedOriginalModes(selectedSources[0].multihopNodes?.map(\.mode) ?? [], execution: selectedSources[0].multihopExecution)
        guard (1...IOSMultihopNodeSelection.maximumNodes).contains(replacements.count) || extended else { throw profileRestoreError() }
        let originalRecords = records
        let available = readableRecords(current: current)
        var next = available, seen = Set<String>(), prepared: [ClientBundle] = []
        var selected: (bundle: ClientBundle, data: Data)?
        for replacement in replacements {
            let owners = available.filter { $0.value == replacement.original }
            guard owners.count == 1, let key = owners.keys.first, seen.insert(key).inserted else {
                throw profileRestoreError()
            }
            let original = try decodeStoredBundle(replacement.original)
            guard replacement.updated.profiles == original.profiles else { throw profileRestoreError() }
            let candidate = try prepare(normalizedBundle(replacement.updated))
            guard Set(candidate.routerProfiles.map(\.id)) == Set(original.routerProfiles.map(\.id)),
                  candidate.routerProfiles.count == original.routerProfiles.count,
                  try owningRecordKey(candidate, in: available) == key else { throw profileRestoreError() }
            for profile in candidate.routerProfiles {
                guard let prior = original.routerProfiles.first(where: { $0.id == profile.id }),
                      profile.nodeProofID == prior.nodeProofID,
                      profile.normalizedNodeKind == prior.normalizedNodeKind,
                      profile.external == prior.external,
                      profile.apiToken == prior.apiToken else { throw profileRestoreError() }
            }
            let data = try JSONEncoder().encode(candidate)
            next[key] = data
            prepared.append(candidate)
            if candidate.selectedRouterID == selectedID {
                guard selected == nil else { throw profileRestoreError() }
                selected = (candidate, data)
            }
        }
        guard let selected else { throw profileRestoreError() }
        try validate(selected.bundle, prepared)
        guard records == originalRecords else { throw profileRestoreError() }
        try commitRecords(next)
        return selected
    }

    private func profileRestoreError() -> NSError {
        NSError(domain: "RouterVPN.NodeStore", code: 6, userInfo: [NSLocalizedDescriptionKey:
            "A linked node changed while restoring the saved connection. Its current credentials and settings were preserved."])
    }

    func profiles(current: ClientBundle?) -> [RouterProfile] {
        guard storageError == nil else { return [] }
        let available = readableRecords(current: current)
        var result: [RouterProfile] = []
        var seen = Set<String>()
        for key in available.keys.sorted() {
            guard let data = available[key],
                  let bundle = try? decodeStoredBundle(data) else { continue }
            for profile in bundle.routerProfiles where seen.insert(profile.id).inserted {
                result.append(profile)
            }
        }
        return result.sorted {
            if $0.normalizedNodeKind != $1.normalizedNodeKind { return $0.normalizedNodeKind < $1.normalizedNodeKind }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    func bundleData(containing profileID: String, current: ClientBundle?) -> Data? {
        guard storageError == nil else { return nil }
        let available = readableRecords(current: current)
        let wanted = canonicalProfileID(profileID, current: current)
        for key in available.keys.sorted() {
            guard let data = available[key],
                  let bundle = try? decodeStoredBundle(data),
                  bundle.routerProfiles.contains(where: { $0.id == wanted }) else { continue }
            return data
        }
        return nil
    }

    /// Compare the exact saved source immediately before the one atomic write.
    /// A relink/edit/removal or another benchmark cannot accept this old result.
    func recordLatency(_ result: IOSLatencyResult, network: UInt64, expectedRecord: Data,
                       current: ClientBundle?) throws -> (bundle: ClientBundle, data: Data) {
        try ensureStorageReady()
        let available = readableRecords(current: current)
        for key in available.keys.sorted() {
            guard let data = available[key], data == expectedRecord,
                  var bundle = try? decodeStoredBundle(data),
                  bundle.routerProfiles.filter({ $0.id == result.id }).count == 1,
                  let index = bundle.routerProfiles.firstIndex(where: { $0.id == result.id }) else { continue }
            bundle.routerProfiles[index] = try result.applying(to: bundle.routerProfiles[index], network: network)
            let replacement = try JSONEncoder().encode(bundle)
            var next = records; next[key] = replacement
            try commitRecords(next)
            return (bundle, replacement)
        }
        throw IOSLatencyResult.issue("The saved node changed during its benchmark; the result was discarded.")
    }

    func remove(profileID: String, current: ClientBundle?) throws -> Data? {
        try ensureStorageReady()
        let available = readableRecords(current: current)
        let wanted = canonicalProfileID(profileID, current: current)
        for key in available.keys.sorted() {
            guard let data = available[key],
                  var bundle = try? decodeStoredBundle(data),
                  bundle.routerProfiles.contains(where: { $0.id == wanted }) else { continue }
            bundle.routerProfiles.removeAll(where: { $0.id == wanted })
            var next = records
            if bundle.routerProfiles.isEmpty {
                next.removeValue(forKey: key)
                try commitRecords(next)
                return firstBundleData()
            }
            if bundle.selectedRouterID == wanted { bundle.selectedRouterID = bundle.routerProfiles[0].id }
            let replacement = try JSONEncoder().encode(bundle)
            next[key] = replacement
            try commitRecords(next)
            return replacement
        }
        throw NSError(domain: "RouterVPN.NodeStore", code: 404, userInfo: [NSLocalizedDescriptionKey: "Linked node was not found in the iOS node store"])
    }

    func updateMetadata(
        profileID: String,
        current: ClientBundle?,
        name: String,
        location: String?,
        latitude: Double?,
        longitude: Double?,
        expectedExternal: ExternalNodeConfig? = nil,
        responseProbe: ExternalResponseProbe? = nil,
        startLayerUpdate: ExternalStartLayerUpdate? = nil,
        serverPeerUpdate: ExternalServerPeerUpdate? = nil,
        openVPNPairingUpdate: ExternalOpenVPNPairingUpdate? = nil,
        openVPNResponseProbesUpdate: ExternalOpenVPNResponseProbesUpdate? = nil,
        openVPNStartLayersUpdate: ExternalOpenVPNStartLayersUpdate? = nil
    ) throws -> Data {
        try ensureStorageReady()
        let available = readableRecords(current: current)
        guard (startLayerUpdate == nil && serverPeerUpdate == nil && openVPNPairingUpdate == nil && openVPNResponseProbesUpdate == nil && openVPNStartLayersUpdate == nil) || expectedExternal != nil else { throw IOSExternalExecution.issue() }
        let wanted = canonicalProfileID(profileID, current: current)
        for key in available.keys.sorted() {
            guard let data = available[key],
                  var bundle = try? decodeStoredBundle(data),
                  let index = bundle.routerProfiles.firstIndex(where: { $0.id == wanted }) else { continue }
            if let expectedExternal {
                guard bundle.routerProfiles[index].normalizedNodeKind == "external",
                      ExternalNodeConfig.serverExecutionProtocols.contains(expectedExternal.protocolName),
                      bundle.routerProfiles[index].external == expectedExternal else {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 6, userInfo: [NSLocalizedDescriptionKey: "The external node changed while its editor was open. Reopen Edit Node before saving."])
                }
                if let openVPNStartLayersUpdate {
                    guard expectedExternal.protocolName == "openvpn" else { throw IOSExternalExecution.issue() }
                    bundle.routerProfiles[index].external?.openVPNStartLayers = openVPNStartLayersUpdate.layers
                }
                if let openVPNResponseProbesUpdate {
                    guard expectedExternal.protocolName == "openvpn" else { throw IOSExternalExecution.issue() }
                    bundle.routerProfiles[index].external?.openVPNResponseProbes = openVPNResponseProbesUpdate.probes
                }
                guard responseProbe == nil || bundle.routerProfiles[index].external?.openVPNResponseProbes == nil else { throw IOSExternalExecution.issue() }
                if responseProbe == nil, bundle.routerProfiles[index].external?.openVPNResponseProbes == nil,
                   bundle.routerProfiles[index].multihopEnabled == true,
                   ["server", "auto"].contains(bundle.routerProfiles[index].multihopExecution ?? "local") {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 7, userInfo: [NSLocalizedDescriptionKey: "Choose Local in Multihop before removing the response endpoints used by Server or Compare."])
                }
                bundle.routerProfiles[index].external?.responseProbe = responseProbe
                if let serverPeerUpdate {
                    guard ExternalNodeConfig.packetProtocols.contains(expectedExternal.protocolName) else { throw IOSExternalExecution.issue() }
                    if serverPeerUpdate.peer == nil, bundle.routerProfiles[index].multihopEnabled == true,
                       ["server", "auto"].contains(bundle.routerProfiles[index].multihopExecution ?? "local") {
                        throw NSError(domain: "RouterVPN.NodeStore", code: 8, userInfo: [NSLocalizedDescriptionKey: "Choose Local in Multihop before removing the separate server peer used by Server or Compare."])
                    }
                    bundle.routerProfiles[index].external?.serverPeer = serverPeerUpdate.peer
                }
                if let openVPNPairingUpdate {
                    guard expectedExternal.protocolName == "openvpn" else { throw IOSExternalExecution.issue() }
                    if openVPNPairingUpdate.pairing == nil, bundle.routerProfiles[index].multihopEnabled == true,
                       ["server", "auto"].contains(bundle.routerProfiles[index].multihopExecution ?? "local") {
                        throw NSError(domain: "RouterVPN.NodeStore", code: 8, userInfo: [NSLocalizedDescriptionKey: "Choose Local in Multihop before removing OpenVPN pairing used by Server or Compare."])
                    }
                    bundle.routerProfiles[index].external?.openVPNPairing = openVPNPairingUpdate.pairing
                }
                if let startLayerUpdate {
                    guard (bundle.routerProfiles[index].startLayer ?? "off") == startLayerUpdate.expectedMode else {
                        throw NSError(domain: "RouterVPN.NodeStore", code: 6, userInfo: [NSLocalizedDescriptionKey: "The external Start Layer changed while its editor was open. Reopen Edit Node before saving."])
                    }
                    bundle.routerProfiles[index].startLayer = startLayerUpdate.mode
                    bundle.routerProfiles[index].external?.startLayer = startLayerUpdate.layer
                }
                try IOSExternalExecution.validateImported(bundle)
            }
            bundle.routerProfiles[index].name = name
            bundle.routerProfiles[index].location = location
            bundle.routerProfiles[index].latitude = latitude
            bundle.routerProfiles[index].longitude = longitude
            let replacement = try JSONEncoder().encode(bundle)
            var next = records
            next[key] = replacement
            try commitRecords(next)
            return replacement
        }
        throw NSError(domain: "RouterVPN.NodeStore", code: 404, userInfo: [NSLocalizedDescriptionKey: "Linked node was not found in the iOS node store"])
    }

    /// Validate the original bytes before Codable can collapse duplicate host
    /// entries or other private credentials in an older linked record.
    private func decodeStoredBundle(_ data: Data) throws -> ClientBundle {
        try IOSExternalExecution.validatePrivateNodeJSON(data)
        return try JSONDecoder().decode(ClientBundle.self, from: data)
    }

    private func store(_ source: ClientBundle, replaceExistingRecord: Bool, preserving current: ClientBundle? = nil,
                       prepare: (ClientBundle) throws -> ClientBundle = { $0 }) throws -> (bundle: ClientBundle, data: Data) {
        try ensureStorageReady()
        // Run all import/runtime preparation before the one durable write.
        // The returned model and bytes are the exact committed selection.
        let bundle = try prepare(normalizedBundle(source))
        var next = readableRecords(current: current)
        let key = try owningRecordKey(bundle, in: next)
        let existingIDs = globalProfileIDs(in: next, excludingRecord: replaceExistingRecord ? key : nil)
        for profile in bundle.routerProfiles where existingIDs.contains(profile.id) {
            throw NSError(domain: "RouterVPN.NodeStore", code: 5, userInfo: [NSLocalizedDescriptionKey: "A different linked bundle already uses node id \(profile.id)"])
        }
        let normalized = try JSONEncoder().encode(bundle)
        next[key] = normalized
        try commitRecords(next)
        return (bundle, normalized)
    }

    /// Older installations may have a saved current bundle that has not yet
    /// been linked. Expose it without writing or replacing an existing record.
    private func readableRecords(current: ClientBundle?) -> [String: Data] {
        var available = records
        guard let current, let bundle = try? normalizedBundle(current),
              globalProfileIDs(in: records, excludingRecord: nil).isDisjoint(with: bundle.routerProfiles.map(\.id)),
              available[recordKey(bundle)] == nil,
              let data = try? JSONEncoder().encode(bundle) else { return available }
        available[recordKey(bundle)] = data
        return available
    }

    private func normalizedBundle(_ source: ClientBundle) throws -> ClientBundle {
        var bundle = source
        guard !bundle.routerProfiles.isEmpty else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 1, userInfo: [NSLocalizedDescriptionKey: "Node bundle contains no AI-Board-VPN or external profiles"])
        }
        var selectedID = bundle.selectedRouterID
        var localIDs = Set<String>()
        var chainAliases: [String: Set<String>] = [:]
        for index in bundle.routerProfiles.indices {
            var profile = bundle.routerProfiles[index]
            let oldID = profile.id
            if profile.normalizedNodeKind == "router-vpn" {
                let proof = (profile.nodeProofID?.isEmpty == false ? profile.nodeProofID! : bundle.nodeProofID).lowercased()
                guard isProofID(proof) else {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 2, userInfo: [NSLocalizedDescriptionKey: "AI-Board-VPN node bundle is missing its 64-hex selected-node proof identity"])
                }
                profile.id = deterministicRouterID(proof)
                profile.nodeProofID = proof
                if bundle.nodeProofID.isEmpty { bundle.nodeProofID = proof }
            } else {
                let trimmed = profile.id.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty, trimmed.count <= 96,
                      trimmed.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "_" || $0 == "-" }),
                      !trimmed.contains("..") else {
                    throw NSError(domain: "RouterVPN.NodeStore", code: 3, userInfo: [NSLocalizedDescriptionKey: "External node id is unsafe"])
                }
                profile.id = trimmed
                profile.nodeProofID = nil
                profile.routerAPI = ""
                profile.apiToken = ""
                profile.adGuardIPv4 = ""
                profile.adGuardIPv6 = ""
                profile.socksHost = ""
                profile.socksPort = 0
                profile.socksUsername = ""
                profile.socksPassword = ""
                profile.daitaHost = nil
                profile.daitaPort = nil
                // Tor cover is owned by its captured circuit, with no Router
                // sink address. Preserve its selected rate through relinking.
                if !["tor", "tor-bridge"].contains(profile.external?.protocolName ?? "") {
                    profile.daitaRateKbps = nil
                }
                profile.baseTunnel = nil
                profile.baseFallback = nil
                profile.pathProbeURL = nil
            }
            guard localIDs.insert(profile.id).inserted else {
                throw NSError(domain: "RouterVPN.NodeStore", code: 4, userInfo: [NSLocalizedDescriptionKey: "Node bundle contains duplicate node ids"])
            }
            if selectedID == oldID { selectedID = profile.id }
            chainAliases[oldID, default: []].insert(profile.id)
            bundle.routerProfiles[index] = profile
        }
        for index in bundle.routerProfiles.indices {
            guard var nodes = bundle.routerProfiles[index].multihopNodes else { continue }
            for position in nodes.indices {
                if let aliases = chainAliases[nodes[position].id] {
                    guard aliases.count == 1, let canonical = aliases.first,
                          !localIDs.contains(nodes[position].id) || canonical == nodes[position].id else {
                        throw IOSMultihopNodeSelection.issue("An ordered node reference has an ambiguous imported identity.")
                    }
                    nodes[position].id = canonical
                }
            }
            let profile = bundle.routerProfiles[index]
            guard profile.normalizedNodeKind == "router-vpn", profile.external == nil else {
                throw IOSMultihopNodeSelection.issue("An ordered chain requires a paired Router control profile.")
            }
            try IOSMultihopNodeSelection.validate(nodes, execution: profile.multihopExecution,
                entryID: profile.multihopEntryID, entryMode: profile.multihopEntryMode,
                exitID: profile.multihopExitID, exitMode: profile.multihopExitMode, controlID: profile.id)
            bundle.routerProfiles[index].multihopNodes = nodes
        }
        if !bundle.routerProfiles.contains(where: { $0.id == selectedID }) { selectedID = bundle.routerProfiles[0].id }
        bundle.selectedRouterID = selectedID
        if let selected = bundle.routerProfiles.first(where: { $0.id == selectedID }) {
            bundle.endpoint = selected.endpoint
            if selected.normalizedNodeKind == "router-vpn" {
                bundle.nodeProofID = selected.nodeProofID ?? bundle.nodeProofID
                bundle.apiToken = selected.apiToken
                bundle.routerAPI = selected.routerAPI
                bundle.adGuardIPv4 = selected.adGuardIPv4
                bundle.adGuardIPv6 = selected.adGuardIPv6
                bundle.socks5Host = selected.socksHost
                bundle.socks5Port = selected.socksPort
            } else {
                bundle.nodeProofID = ""
                bundle.apiToken = ""; bundle.routerAPI = ""; bundle.adGuardIPv4 = ""; bundle.adGuardIPv6 = ""
                bundle.socks5Host = ""; bundle.socks5Port = 0
            }
        }
        return bundle
    }

    /// A full private bundle keeps its original record when its selected node
    /// changes. A profile cannot acquire a second record or merge two owners.
    private func owningRecordKey(_ bundle: ClientBundle, in available: [String: Data]) throws -> String {
        let incomingIDs = Set(bundle.routerProfiles.map(\.id))
        let owners = available.compactMap { key, data -> String? in
            guard let saved = try? decodeStoredBundle(data),
                  !incomingIDs.isDisjoint(with: saved.routerProfiles.map(\.id)) else { return nil }
            return key
        }
        guard owners.count <= 1 else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 5, userInfo: [NSLocalizedDescriptionKey: "Node bundle spans different private linked records"])
        }
        return owners.first ?? recordKey(bundle)
    }

    private func canonicalProfileID(_ id: String, current: ClientBundle?) -> String {
        guard let current,
              let profile = current.routerProfiles.first(where: { $0.id == id }),
              profile.normalizedNodeKind == "router-vpn" else { return id }
        let proof = (profile.nodeProofID?.isEmpty == false ? profile.nodeProofID! : current.nodeProofID).lowercased()
        return isProofID(proof) ? deterministicRouterID(proof) : id
    }

    private func deterministicRouterID(_ proof: String) -> String {
        "rvpn-" + String(proof.prefix(16))
    }

    private func isProofID(_ value: String) -> Bool {
        value.count == 64 && value.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    }

    private func recordKey(_ bundle: ClientBundle) -> String {
        if isProofID(bundle.nodeProofID.lowercased()) {
            return "router-" + bundle.nodeProofID.lowercased()
        }
        return "bundle-" + bundle.selectedRouterID
    }

    private func globalProfileIDs(in available: [String: Data], excludingRecord: String?) -> Set<String> {
        var ids = Set<String>()
        for (key, data) in available where key != excludingRecord {
            guard let bundle = try? decodeStoredBundle(data) else { continue }
            for profile in bundle.routerProfiles { ids.insert(profile.id) }
        }
        return ids
    }

    private func firstBundleData() -> Data? {
        records.keys.sorted().compactMap { records[$0] }.first
    }

    private func ensureStorageReady() throws {
        if let storageError { throw storageError }
    }

    private func storeDirectory() throws -> URL {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 92, userInfo: [NSLocalizedDescriptionKey: "Application Support storage is unavailable"])
        }
        let directory = base.appendingPathComponent("RouterVPN", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
        )
        let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard values.isDirectory == true, values.isSymbolicLink != true else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 93, userInfo: [NSLocalizedDescriptionKey: "Private node storage directory is unsafe"])
        }
        return directory
    }

    private func encryptedStoreURL() throws -> URL {
        try storeDirectory().appendingPathComponent(encryptedStoreName, isDirectory: false)
    }

    private func encryptedStoreExists() throws -> Bool {
        let url = try encryptedStoreURL()
        guard FileManager.default.fileExists(atPath: url.path) else { return false }
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 94, userInfo: [NSLocalizedDescriptionKey: "Private linked-node store is not a regular file"])
        }
        let size = values.fileSize ?? 0
        guard size > 0, size <= maxEncryptedStoreBytes else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 95, userInfo: [NSLocalizedDescriptionKey: "Private linked-node store is empty or exceeds its safety limit"])
        }
        return true
    }

    private func readEncryptedRecords() throws -> [String: Data] {
        guard let key = try encryptionKey(createIfMissing: false) else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 96, userInfo: [NSLocalizedDescriptionKey: "Encrypted linked-node store exists but its ThisDeviceOnly Keychain key is missing"])
        }
        let url = try encryptedStoreURL()
        guard try encryptedStoreExists() else { return [:] }
        let encrypted = try Data(contentsOf: url, options: [.mappedIfSafe])
        let box = try AES.GCM.SealedBox(combined: encrypted)
        let clear = try AES.GCM.open(box, using: key, authenticating: storeAAD)
        guard let decoded = try? JSONDecoder().decode([String: Data].self, from: clear) else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 97, userInfo: [NSLocalizedDescriptionKey: "Encrypted linked-node store plaintext is corrupt"])
        }
        return decoded
    }

    private func writeEncryptedRecords(_ next: [String: Data]) throws {
        let clear = try JSONEncoder().encode(next)
        guard clear.count <= maxEncryptedStoreBytes else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 98, userInfo: [NSLocalizedDescriptionKey: "Linked-node store exceeds its bounded private-storage limit"])
        }
        guard let key = try encryptionKey(createIfMissing: true) else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 99, userInfo: [NSLocalizedDescriptionKey: "Could not create the private linked-node encryption key"])
        }
        let sealed = try AES.GCM.seal(clear, using: key, authenticating: storeAAD)
        guard let combined = sealed.combined, combined.count <= maxEncryptedStoreBytes else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 100, userInfo: [NSLocalizedDescriptionKey: "Encrypted linked-node store exceeds its safety limit"])
        }
        let url = try encryptedStoreURL()
        if FileManager.default.fileExists(atPath: url.path) {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true else {
                throw NSError(domain: "RouterVPN.NodeStore", code: 101, userInfo: [NSLocalizedDescriptionKey: "Refusing to replace an unsafe private linked-node store path"])
            }
        }
        try combined.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        let committed = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard committed.isRegularFile == true, committed.isSymbolicLink != true, (committed.fileSize ?? 0) == combined.count else {
            throw NSError(domain: "RouterVPN.NodeStore", code: 102, userInfo: [NSLocalizedDescriptionKey: "Private linked-node store commit could not be verified"])
        }
    }

    private func encryptionKey(createIfMissing: Bool) throws -> SymmetricKey? {
        if let raw = try keychainData(service: keychainService, account: keychainAccount) {
            guard raw.count == 32 else {
                throw NSError(domain: "RouterVPN.NodeStore", code: 103, userInfo: [NSLocalizedDescriptionKey: "Private linked-node encryption key has invalid length"])
            }
            return SymmetricKey(data: raw)
        }
        guard createIfMissing else { return nil }
        let key = SymmetricKey(size: .bits256)
        let raw = key.withUnsafeBytes { Data($0) }
        try writeKeychain(raw, service: keychainService, account: keychainAccount)
        return key
    }

    private func keychainQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    private func keychainData(service: String, account: String) throws -> Data? {
        var query = keychainQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw keychainError(status, action: "read private Keychain item")
        }
        return data
    }

    private func writeKeychain(_ data: Data, service: String, account: String) throws {
        let query = keychainQuery(service: service, account: account)
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess { return }
        if updateStatus != errSecItemNotFound {
            throw keychainError(updateStatus, action: "update private Keychain item")
        }
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(add as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw keychainError(addStatus, action: "create private Keychain item")
        }
    }

    private func deleteKeychain(service: String, account: String) throws {
        let status = SecItemDelete(keychainQuery(service: service, account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw keychainError(status, action: "delete legacy private Keychain item")
        }
    }

    private func keychainError(_ status: OSStatus, action: String) -> NSError {
        let detail = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
        return NSError(domain: "RouterVPN.NodeStore", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Could not \(action): \(detail)"])
    }

    private func cleanupLegacyStoresBestEffort() {
        try? deleteKeychain(service: legacyBundleKeychainService, account: legacyBundleKeychainAccount)
        UserDefaults.standard.removeObject(forKey: legacyDefaultsKey)
    }

    private func commitRecords(_ next: [String: Data]) throws {
        let publication = try IOSCandidateCatalogPublication.shared.beginChange()
        try writeEncryptedRecords(next)
        // Adopt RAM only after authenticated encryption + atomic protected-file commit.
        records = next
        revision &+= 1
        // Publication failure leaves candidates unavailable; the private
        // durable commit and its adopted RAM must still report success.
        try? IOSCandidateCatalogPublication.shared.finishChange(publication, records: records)
        cleanupLegacyStoresBestEffort()
    }

    func candidateSnapshot() throws -> (records: [String: Data], stamp: IOSCandidateCatalogPublication.Stamp) {
        try ensureStorageReady()
        guard try readEncryptedRecords() == records else { throw profileRestoreError() }
        return (records, try IOSCandidateCatalogPublication.shared.current(records: records))
    }

    /// The exact store instance and monotonic revision are retained across the
    /// native folder picker; the complete durable records are read again before
    /// creation/write/Close under the original publication lock.
    func withPrivateCaptureSource<T>(records original: [String: Data], revision originalRevision: UInt64,
                                     stamp: IOSCandidateCatalogPublication.Stamp,
                                     _ operation: () throws -> T) throws -> T {
        try ensureStorageReady()
        guard revision == originalRevision, records == original else { throw profileRestoreError() }
        return try IOSCandidateCatalogPublication.shared.withPrivateCapturePublication(records: original, expected: stamp) {
            guard try readEncryptedRecords() == original else { throw profileRestoreError() }
            return try operation()
        }
    }

    private func persist() throws {
        try commitRecords(records)
    }
}

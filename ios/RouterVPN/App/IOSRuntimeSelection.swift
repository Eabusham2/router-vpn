import Foundation
import Libbox

enum IOSRuntimeEngine: String, Codable, Hashable {
    case wireGuard = "wireguard"
    case libbox = "libbox"
    case multihop = "multihop-libbox"
}

struct IOSRuntimeSelection: Hashable {
    let engine: IOSRuntimeEngine
    let logicalModeID: String
    let rawProfileID: String
    let files: [String: Data]
    // Capture before suspension. A label must not read mutable saved settings
    // after an asynchronous connection attempt has selected another graph.
    let multihopEntryMode: String?
    // Private immutable launch bytes retain every ordered source across the
    // first system-preference lookup. This value is never profile metadata.
    let nodeChainInput: String?
    let nodeChainExecution: String?

    init(engine: IOSRuntimeEngine, logicalModeID: String, rawProfileID: String,
         files: [String: Data], multihopEntryMode: String? = nil, nodeChainInput: String? = nil, nodeChainExecution: String? = nil) {
        self.engine = engine
        self.logicalModeID = logicalModeID
        self.rawProfileID = rawProfileID
        self.files = files
        self.multihopEntryMode = multihopEntryMode
        self.nodeChainInput = nodeChainInput
        self.nodeChainExecution = nodeChainExecution
    }

    var displayName: String {
        if engine == .multihop {
            if nodeChainInput != nil {
                let execution = nodeChainExecution == "server" ? "Server" : nodeChainExecution == "auto" ? "Compare" : "Local"
                return "Ordered nodes • \(execution) • \(rawProfileID) final"
            }
            let entry = multihopEntryMode ?? "Unspecified"
            return "\(entry) entry → \(rawProfileID) exit"
        }
        if engine == .libbox {
            if rawProfileID == "custom" { return "CUSTOM ordered transports" }
            if rawProfileID == "wg-pq" { return "WireGuard + Rosenpass (Libbox)" }
            if rawProfileID == "awg2-pq" { return "AmneziaWG + Rosenpass (Libbox)" }
            return files["xray.json"] != nil ? "Xray 26.7.11 + Libbox 1.14.1" : "Libbox 1.14.1"
        }
        return rawProfileID.hasPrefix("awg2") ? "AmneziaWG native" : "WireGuardKit"
    }

    var configText: String? {
        guard let data = files["sing-box.json"] else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

enum IOSRuntimeSelectionError: LocalizedError {
    case missingLogicalMode
    case unsupportedMode(String)
    case invalidProfileName(String)
    case invalidAssetName(String)
    case invalidAssetEncoding(String)
    case assetTooLarge(String)
    case profileTooLarge
    case invalidSingBoxConfig

    var errorDescription: String? {
        switch self {
        case .missingLogicalMode: return "The selected logical mode is not present in this node bundle."
        case .unsupportedMode(let reason): return reason
        case .invalidProfileName(let name): return "Unsafe raw profile id: \(name)"
        case .invalidAssetName(let name): return "Unsafe libbox asset name: \(name)"
        case .invalidAssetEncoding(let name): return "The libbox asset \(name) is not valid base64."
        case .assetTooLarge(let name): return "The libbox asset \(name) exceeds the iOS safety limit."
        case .profileTooLarge: return "The selected iOS libbox profile exceeds the total safety limit."
        case .invalidSingBoxConfig: return "The selected profile does not contain a valid sing-box JSON object."
        }
    }
}

enum IOSRuntimeSelector {
    // One app-side catalog owns saved graph validation and Connect. Native
    // graph construction still validates the exact transport and both peers.
    static let multihopModeIDs: Set<String> = [
        "wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2",
        "reality-vision", "reality-pq-vision", "reality-xhttp",
        "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg", "naive-h2", "naive-h3", "ss-v2ray", "split", "max"
    ]
    static let maxAssetBytes = 4 * 1024 * 1024
    static let maxProfileBytes = 12 * 1024 * 1024
    static let rawProfilePattern = try! NSRegularExpression(pattern: "^[A-Za-z0-9._-]{1,96}$")
    static let assetPattern = try! NSRegularExpression(pattern: "^[A-Za-z0-9._-]{1,128}$")
    private static let unsupportedHelperAssets: Set<String> = [
        "xray.json", "outer-xray.json", "sslocal.json", "middle-sing-box.json", "chain.env",
        "wg.conf", "wg-socks.conf", "awg.conf", "awg-socks.conf"
    ]
    private static let loopbackHosts: Set<String> = ["127.0.0.1", "::1", "localhost"]
    private static let startLayerRawModes: Set<String> = ["wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "ss-v2ray", "hysteria2", "naive-h2", "naive-h3", "reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg"]
    private static let startLayerAES = "aes-256-gcm"
    private static let startLayerAESXOR = "aes-256-gcm+xor-whitening"

    static func runnableModes(in bundle: ClientBundle) -> [LogicalMode] {
        bundle.logicalModes.filter { mode in (try? select(bundle: bundle, logicalModeID: mode.id)) != nil }
    }

    static func select(bundle: ClientBundle, logicalModeID: String) throws -> IOSRuntimeSelection {
        guard let first = try candidates(bundle: bundle, logicalModeID: logicalModeID).first else {
            throw IOSRuntimeSelectionError.missingLogicalMode
        }
        return first
    }

    // Return ordered runnable alternatives, not just the first one. The caller
    // owns connect/proof/teardown and may only try another when policy allows it.
    static func candidates(bundle: ClientBundle, logicalModeID: String) throws -> [IOSRuntimeSelection] {
        guard let logical = bundle.logicalModes.first(where: { $0.id == logicalModeID }) else {
            throw IOSRuntimeSelectionError.missingLogicalMode
        }

        if logicalModeID == "all" {
            let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle)
            let base = (profile?.baseTunnel ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let preferred: String
            switch base {
            case "", "auto", "wg", "wireguard": preferred = "wg"
            case "awg", "awg2", "amneziawg": preferred = "awg"
            default: throw IOSRuntimeSelectionError.unsupportedMode("Unknown saved tunnel base; refusing a silent ALL fallback.")
            }
            let fallback = base.isEmpty || base == "auto" || (logical.fallback && profile?.baseFallback == true)
            let bases = fallback ? [preferred, preferred == "wg" ? "awg" : "wg"] : [preferred]
            let values = ["max-tls-", "max-quic-"].flatMap { prefix in
                bases.compactMap { try? selectRaw(bundle: bundle, rawProfileID: prefix + $0) }
            }
            guard !values.isEmpty else {
                throw IOSRuntimeSelectionError.unsupportedMode("ALL requires a complete MAX TLS or QUIC graph under the captured base and fallback policy.")
            }
            return values
        }

        var lastReason = "no validated native WireGuard/AmneziaWG or self-contained Libbox variant is present"
        var selections: [IOSRuntimeSelection] = []
        for rawID in try orderedVariantIDs(logical, bundle: bundle) {
            do {
                let selection = try selectRawCore(bundle: bundle, rawProfileID: rawID, logicalModeID: logical.id)
                try IOSDNSRuntimePolicy.validate(selection: selection, in: bundle)
                selections.append(selection)
            } catch {
                lastReason = error.localizedDescription
            }
        }
        if !selections.isEmpty { return selections }

        throw IOSRuntimeSelectionError.unsupportedMode(
            "This iOS build cannot run \(logical.name) from the imported node: \(lastReason). Unimplemented helper combinations and unsupported multihop combinations remain unavailable instead of faking Connected; native REALITY, PQ REALITY, XHTTP and dual-transport Xray graphs are supported. Each requested helper must be part of the owned Apple dataplane. OpenVPN is available through the native external TLS-client node path."
        )
    }

    static func selectCustom(bundle: ClientBundle) throws -> IOSRuntimeSelection {
        guard let selected = IOSDNSRuntimePolicy.selectedProfile(in: bundle), selected.normalizedNodeKind == "router-vpn",
              let root = try JSONSerialization.jsonObject(with: JSONEncoder().encode(bundle)) as? [String: Any],
              let profile = try JSONSerialization.jsonObject(with: JSONEncoder().encode(selected)) as? [String: Any] else {
            throw IOSOrderedCustom.issue("CUSTOM lost its exact selected Router source.")
        }
        let capture = try IOSOrderedCustom.capture(root: root, profile: profile, nodeID: bundle.nodeProofID)
        var failure: NSError?
        let config: String? = LibboxRouterCustomNodeConfig(capture.files, capture.profile, capture.start, capture.bootstrap, &failure)
        if let failure { throw failure }
        guard let config, !config.isEmpty, config.utf8.count <= 4 * 1024 * 1024 else { throw IOSOrderedCustom.issue("CUSTOM compiler returned no bounded tunnel graph.") }
        let selection = IOSRuntimeSelection(engine: .libbox, logicalModeID: "custom", rawProfileID: "custom", files: ["sing-box.json": Data(config.utf8)])
        try IOSDNSRuntimePolicy.validate(selection: selection, in: bundle)
        return selection
    }

    static func selectRaw(bundle: ClientBundle, rawProfileID: String) throws -> IOSRuntimeSelection {
        if rawProfileID == "custom" { return try selectCustom(bundle: bundle) }
        let selection = try selectRawCore(bundle: bundle, rawProfileID: rawProfileID, logicalModeID: logicalModeID(for: rawProfileID, in: bundle))
        do { try IOSDNSRuntimePolicy.validate(selection: selection, in: bundle) }
        catch { throw IOSRuntimeSelectionError.unsupportedMode(error.localizedDescription) }
        return selection
    }

    static func validateImportedFinal(bundle: ClientBundle, mode: String) throws {
        if IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.autoRequirePQ == true && !RouterProfile.hasPQ(mode) {
            throw IOSRuntimeSelectionError.unsupportedMode("The imported entry's final node requires post-quantum key exchange.")
        }
        guard let paired = IOSDNSRuntimePolicy.selectedProfile(in: bundle), paired.normalizedNodeKind == "router-vpn",
              var profile = try JSONSerialization.jsonObject(with: JSONEncoder().encode(paired)) as? [String: Any] else {
            throw IOSImportedEntryMultihop.issue()
        }
        // Older paired records have no explicit kind. Only normalize this
        // compiler copy; the tunnel still binds the complete original source.
        profile["node_kind"] = "router-vpn"
        let source = try IOSImportedEntryMultihop.finalSource(mode: mode, profile: profile, profiles: bundle.profiles)
        let capture = try JSONSerialization.data(withJSONObject: profile, options: [.sortedKeys])
        var bootstrap = ""
        if let original = profile["dns_bootstrap"] {
            guard let resolver = original as? [String: Any], Set(resolver.keys) == ["server", "query"] else {
                throw IOSImportedEntryMultihop.issue()
            }
            bootstrap = String(decoding: try JSONSerialization.data(withJSONObject: resolver, options: [.sortedKeys]), as: UTF8.self)
        }
        var failure: NSError?
        let compiled: String? = LibboxRouterCompileImportedFinalProfile(mode, source.files, String(decoding: capture, as: UTF8.self), source.start, bootstrap, &failure)
        guard let graph = compiled, failure == nil, !graph.isEmpty, graph.utf8.count <= 4 * 1024 * 1024 else {
            throw IOSImportedEntryMultihop.issue()
        }
        let selection = IOSRuntimeSelection(engine: .libbox, logicalModeID: logicalModeID(for: mode, in: bundle),
                                           rawProfileID: mode, files: ["sing-box.json": Data(graph.utf8)])
        try IOSDNSRuntimePolicy.validate(selection: selection, in: bundle)
    }

    static func selectMultihop(bundle: ClientBundle, rawProfileID: String?) throws -> IOSRuntimeSelection {
        if IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.multihopNodes != nil {
            throw IOSRuntimeSelectionError.unsupportedMode("An ordered graph must be selected with every original node source.")
        }
        guard rawProfileID == nil, let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle),
              profile.normalizedNodeKind == "router-vpn", profile.multihopEnabled == true,
              profile.multihopExitID == profile.id,
              let entryID = profile.multihopEntryID, !entryID.isEmpty, entryID != profile.id,
              let mode = profile.multihopExitMode, multihopModeIDs.contains(mode) else {
            throw IOSRuntimeSelectionError.unsupportedMode("Choose a valid multihop graph or disable multihop before selecting an individual raw mode.")
        }
        let entryMode = profile.multihopEntryMode ?? "wg"
        // Imported packet labels are not paired raw profile IDs. The model
        // captures their independent entry bundle before provider startup.
        let localImport = (profile.multihopExecution ?? "local") == "local" &&
            IOSImportedEntryMultihop.supports(entry: entryMode, final: mode)
        guard multihopModeIDs.contains(entryMode) || localImport else {
            throw IOSRuntimeSelectionError.unsupportedMode("Choose an exact native multihop entry transport.")
        }
        if localImport && (!multihopModeIDs.contains(entryMode) || IOSNativeCompositeMultihop.modeIDs.contains(mode)) {
            try validateImportedFinal(bundle: bundle, mode: mode)
        } else {
            _ = try selectRaw(bundle: bundle, rawProfileID: mode)
        }
        return IOSRuntimeSelection(engine: .multihop, logicalModeID: "multihop", rawProfileID: mode,
                                   files: [:], multihopEntryMode: entryMode)
    }

    static func logicalModeID(for rawProfileID: String, in bundle: ClientBundle) -> String {
        bundle.logicalModes.first(where: { $0.variants.values.contains(rawProfileID) })?.id ?? rawProfileID
    }

    private static func selectRawCore(bundle: ClientBundle, rawProfileID: String, logicalModeID: String) throws -> IOSRuntimeSelection {
        guard isSafe(rawProfileID, pattern: rawProfilePattern) else { throw IOSRuntimeSelectionError.invalidProfileName(rawProfileID) }
        if IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.autoRequirePQ == true && !RouterProfile.hasPQ(rawProfileID) {
            throw IOSRuntimeSelectionError.unsupportedMode("The selected node requires post-quantum key exchange.")
        }
        try validateStartLayer(bundle: bundle, rawProfileID: rawProfileID)
        if IOSNativeMAXProfile.modeIDs.contains(rawProfileID) {
            guard let encoded = bundle.profiles[rawProfileID] else { throw IOSRuntimeSelectionError.unsupportedMode("Complete MAX assets are missing.") }
            let files = try IOSNativeMAXProfile.decode(mode: rawProfileID, encoded: encoded)
            return IOSRuntimeSelection(engine: .libbox, logicalModeID: logicalModeID, rawProfileID: rawProfileID, files: files)
        }
        if IOSNativePQProfile.modeIDs.contains(rawProfileID) {
            guard let encoded = bundle.profiles[rawProfileID] else { throw IOSRuntimeSelectionError.unsupportedMode("Native PQ assets are missing.") }
            let files = try IOSNativePQProfile.decode(mode: rawProfileID, encoded: encoded)
            return IOSRuntimeSelection(engine: .libbox, logicalModeID: logicalModeID, rawProfileID: rawProfileID, files: files)
        }
        if ["wg", "awg2-fast", "awg2-strong"].contains(rawProfileID) {
            let asset = rawProfileID == "wg" ? "wg.conf" : "awg.conf"
            guard let encoded = bundle.profiles[rawProfileID],
                  let value = encoded[asset],
                  let data = Data(base64Encoded: value, options: []),
                  !data.isEmpty, data.count <= 1024 * 1024,
                  String(data: data, encoding: .utf8) != nil else {
                throw IOSRuntimeSelectionError.unsupportedMode("Raw runtime \(rawProfileID) has no bounded UTF-8 native WireGuard-family profile.")
            }
            // Preserve the original WG asset. The PacketTunnel validates its
            // paired peer and compiles DNS-aware WG inside the existing engine.
            if try IOSDNSRuntimePolicy.requiresWireGuardLibbox(in: bundle) {
                return IOSRuntimeSelection(engine: .libbox, logicalModeID: logicalModeID, rawProfileID: rawProfileID, files: [asset: data])
            }
            return IOSRuntimeSelection(engine: .wireGuard, logicalModeID: logicalModeID, rawProfileID: rawProfileID, files: [asset: data])
        }
        guard let encoded = bundle.profiles[rawProfileID], encoded["sing-box.json"] != nil || (IOSNativeXrayProfile.modeIDs.contains(rawProfileID) && encoded["xray.json"] != nil) else {
            throw IOSRuntimeSelectionError.unsupportedMode("Raw runtime \(rawProfileID) has no iOS-runnable sing-box profile.")
        }
        var files = try decodeProfile(encoded)
        let nativeXray = files["xray.json"] != nil && IOSNativeXrayProfile.modeIDs.contains(rawProfileID)
        if nativeXray {
            let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle)
            files = try IOSNativeXrayProfile.compose(mode: rawProfileID, files: files, homeDNS: profile?.adGuardIPv4 ?? "")
        }
        let nativeSIP003 = rawProfileID == IOSNativeSIP003Profile.modeID && files["sslocal.json"] != nil
        if nativeSIP003 { files = try IOSNativeSIP003Profile.compose(files: files) }
        if let helper = unsupportedHelperAssets.first(where: { files[$0] != nil && !(nativeXray && $0 == "xray.json") && !(nativeSIP003 && $0 == "sslocal.json") }) {
            throw IOSRuntimeSelectionError.unsupportedMode("Raw runtime \(rawProfileID) requires desktop helper asset \(helper), which the iOS PacketTunnel does not start.")
        }
        guard let config = files["sing-box.json"], let object = try? JSONSerialization.jsonObject(with: config) as? [String: Any] else {
            throw IOSRuntimeSelectionError.invalidSingBoxConfig
        }
        guard !usesUnsupportedLoopbackHelper(object) else {
            throw IOSRuntimeSelectionError.unsupportedMode("Raw runtime \(rawProfileID) depends on a localhost helper that is not part of the iOS PacketTunnel dataplane.")
        }
        return IOSRuntimeSelection(engine: .libbox, logicalModeID: logicalModeID, rawProfileID: rawProfileID, files: files)
    }

    private static func validateStartLayer(bundle: ClientBundle, rawProfileID: String) throws {
        let start = try normalizedStartLayer(in: bundle)
        if start == "off" { return }
        // Both choices are compiled by PacketTunnel; AES+XOR uses the pinned
        // routervpn-aes-xor outbound, never an unowned local helper.
        guard start == startLayerAES || start == startLayerAESXOR else {
            throw IOSRuntimeSelectionError.unsupportedMode("Unsupported iOS Start Layer \(start).")
        }
        let raw = rawProfileID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard startLayerRawModes.contains(raw) else {
            throw IOSRuntimeSelectionError.unsupportedMode("Start Layer AES-256-GCM requires an owned Libbox WG/AWG, Shadowsocks/SIP003, Hysteria2, Naive, or native REALITY/XHTTP/Split/MAX mode; \(raw) is not a proved composition path.")
        }
    }

    static func normalizedStartLayer(in bundle: ClientBundle) throws -> String {
        guard let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle) else {
            throw IOSRuntimeSelectionError.unsupportedMode("The selected AI-Board-VPN profile is missing or ambiguous.")
        }
        let raw = (profile.startLayer ?? "off").trimmingCharacters(in: .whitespacesAndNewlines).lowercased().replacingOccurrences(of: "_", with: "-").replacingOccurrences(of: " ", with: "")
        switch raw {
        case "", "off", "none", "disabled": return "off"
        case "aes", "aes256", "aes-256", "aes-gcm", "aes256-gcm", startLayerAES: return startLayerAES
        case "aes+xor", "xor+aes", "aes-256-gcm+xor", "xor+aes-256-gcm", startLayerAESXOR: return startLayerAESXOR
        case "xor", "xor-only", "xor-whitening":
            throw IOSRuntimeSelectionError.unsupportedMode("XOR whitening is obfuscation only and requires authenticated AES-256-GCM.")
        default: throw IOSRuntimeSelectionError.unsupportedMode("Unsupported iOS Start Layer \(raw).")
        }
    }

    private static func orderedVariantIDs(_ logical: LogicalMode, bundle: ClientBundle) throws -> [String] {
        var result: [String] = []
        let keys: [String]
        if logical.baseSelector {
            let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle)
            let base = (profile?.baseTunnel ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let preferred: String
            switch base {
            case "", "auto", "wg", "wireguard": preferred = "wg"
            case "awg", "awg2", "amneziawg": preferred = "awg"
            default: throw IOSRuntimeSelectionError.unsupportedMode("Unknown saved tunnel base; refusing a silent fallback.")
            }
            let fallback = base.isEmpty || base == "auto" || (logical.fallback && profile?.baseFallback == true)
            keys = fallback ? [preferred, preferred == "wg" ? "awg" : "wg"] : [preferred]
        } else {
            keys = ["native", "default", "auto", "wg", "awg", "awg2"] + logical.variants.keys.sorted()
        }
        for key in keys {
            if let value = logical.variants[key], !value.isEmpty, !result.contains(value) { result.append(value) }
        }
        return result
    }

    private static func decodeProfile(_ encoded: [String: String]) throws -> [String: Data] {
        var result: [String: Data] = [:]
        var total = 0
        for (name, value) in encoded {
            guard isSafe(name, pattern: assetPattern), name != ".", name != ".." else { throw IOSRuntimeSelectionError.invalidAssetName(name) }
            guard let data = Data(base64Encoded: value, options: []) else { throw IOSRuntimeSelectionError.invalidAssetEncoding(name) }
            guard data.count <= maxAssetBytes else { throw IOSRuntimeSelectionError.assetTooLarge(name) }
            total += data.count
            guard total <= maxProfileBytes else { throw IOSRuntimeSelectionError.profileTooLarge }
            result[name] = data
        }
        return result
    }

    private static func usesUnsupportedLoopbackHelper(_ object: [String: Any]) -> Bool {
        guard let outbounds = object["outbounds"] as? [[String: Any]] else { return false }
        for outbound in outbounds {
            guard let server = outbound["server"] as? String else { continue }
            let normalized = server.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
            if loopbackHosts.contains(normalized) { return true }
        }
        return false
    }

    private static func isSafe(_ value: String, pattern: NSRegularExpression) -> Bool {
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        return pattern.firstMatch(in: value, range: range)?.range == range && !value.contains("..")
    }
}

import Foundation
@preconcurrency import NetworkExtension
import SwiftUI

enum IOSStrategyCatalog {
    static let layers: [String: Set<String>] = [
        "wg": ["wireguard"],
        "awg2-fast": ["amneziawg2", "light-obfuscation"],
        "wg-pq": ["wireguard", "rosenpass-pq"],
        "shadowsocks": ["shadowsocks2022"],
        "awg2-strong": ["amneziawg2", "strong-obfuscation"],
        "awg2-pq": ["amneziawg2", "strong-obfuscation", "rosenpass-pq"],
        "reality-vision": ["vless", "tcp", "reality", "xtls-vision", "utls-chrome"],
        "hysteria2": ["hysteria2", "quic", "salamander"],
        "reality-pq-vision": ["vless-pq", "reality", "xtls-vision", "tcp"],
        "ss-v2ray": ["shadowsocks2022", "v2ray-plugin", "websocket", "tls", "hysteria2", "quic-udp-fallback"],
        "naive-h2": ["naive", "https", "http2", "udp-over-tcp"],
        "naive-h3": ["naive", "https", "http3", "quic"],
        "split": ["vless", "reality", "xtls-vision", "utls-chrome", "tcp", "hysteria2", "quic", "protocol-split"],
        "reality-xhttp": ["vless-pq", "reality", "xhttp", "finalmask", "utls-chrome"],
        "max": ["vless-pq", "reality", "xtls-vision", "utls-chrome", "tcp", "hysteria2", "quic", "protocol-split"],
        "max-quic-wg": ["wireguard", "rosenpass-pq", "shadowsocks2022", "v2ray-plugin", "websocket", "tls", "uot-v2", "hysteria2", "quic"],
        "max-quic-awg": ["amneziawg2", "strong-obfuscation", "rosenpass-pq", "shadowsocks2022", "v2ray-plugin", "websocket", "tls", "uot-v2", "hysteria2", "quic"],
        "max-tls-wg": ["wireguard", "rosenpass-pq", "shadowsocks2022", "v2ray-plugin", "websocket", "tls", "uot-v2", "vless-pq", "reality", "xhttp", "finalmask", "utls-chrome"],
        "max-tls-awg": ["amneziawg2", "strong-obfuscation", "rosenpass-pq", "shadowsocks2022", "v2ray-plugin", "websocket", "tls", "uot-v2", "vless-pq", "reality", "xhttp", "finalmask", "utls-chrome"]
    ]

    static let simplify: [String: [String]] = [
        "wg": [],
        "awg2-fast": ["wg"],
        "wg-pq": ["wg"],
        "shadowsocks": ["wg", "awg2-fast"],
        "awg2-strong": ["awg2-fast", "wg"],
        "awg2-pq": ["wg-pq", "awg2-strong", "awg2-fast", "wg"],
        "reality-vision": ["wg", "awg2-fast", "shadowsocks"],
        "hysteria2": ["wg", "awg2-fast", "reality-vision"],
        "reality-pq-vision": ["wg-pq", "reality-vision", "awg2-pq"],
        "ss-v2ray": ["shadowsocks", "reality-vision", "hysteria2"],
        "naive-h2": ["reality-vision", "ss-v2ray"],
        "naive-h3": ["hysteria2", "naive-h2", "reality-vision"],
        "split": ["reality-vision", "hysteria2"],
        "reality-xhttp": ["reality-pq-vision", "reality-vision"],
        "max": ["split", "reality-pq-vision", "hysteria2"],
        "max-quic-wg": ["wg-pq", "hysteria2", "shadowsocks", "max"],
        "max-quic-awg": ["awg2-pq", "wg-pq", "hysteria2", "max-quic-wg"],
        "max-tls-wg": ["reality-xhttp", "reality-pq-vision", "wg-pq", "max-quic-wg"],
        "max-tls-awg": ["max-tls-wg", "reality-xhttp", "awg2-pq", "max-quic-awg"]
    ]

    private static let encryptedLayers: Set<String> = [
        "wireguard", "amneziawg", "amneziawg2", "shadowsocks2022",
        "reality", "hysteria2", "tls", "https", "xtls-vision",
        "naive", "vless-pq", "rosenpass-pq"
    ]
    private static let obfuscationLayers: Set<String> = [
        "light-obfuscation", "strong-obfuscation", "reality", "salamander",
        "v2ray-plugin", "websocket", "utls-chrome", "finalmask", "xhttp",
        "naive", "https", "protocol-split"
    ]

    static func selectedLayers(rawID: String, profiles: [String: [String: String]]) -> Set<String>? {
        guard var result = layers[rawID] else { return nil }
        if rawID == "hysteria2" {
            result.remove("salamander")
            if let encoded = profiles[rawID]?["sing-box.json"], let data = Data(base64Encoded: encoded),
               let config = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let outbounds = config["outbounds"] as? [[String: Any]] {
                let proxies = outbounds.filter { $0["type"] as? String == "hysteria2" && $0["tag"] as? String == "proxy" }
                if proxies.count == 1, let obfs = proxies[0]["obfs"] as? [String: Any],
                   obfs["type"] as? String == "salamander", let password = obfs["password"] as? String, !password.isEmpty {
                    result.insert("salamander")
                }
            }
        }
        return result
    }

    static func autoRequirementFailure(rawID: String, profile: RouterProfile, bundle: ClientBundle) -> String? {
        let modeLayers = selectedLayers(rawID: rawID, profiles: bundle.profiles) ?? []
        if profile.autoRequirePQ == true && !RouterProfile.hasPQ(rawID) {
            return "\(rawID) filtered: this candidate has no post-quantum key exchange."
        }
        if profile.autoRequireEncrypted == true && modeLayers.isDisjoint(with: encryptedLayers) {
            return "\(rawID) filtered: Require encrypted is enabled and this runtime has no recognized encrypted tunnel/transport layer"
        }
        if profile.autoRequireObfuscation == true && modeLayers.isDisjoint(with: obfuscationLayers) {
            return "\(rawID) filtered: Require obfuscation is enabled and this runtime has no recognized camouflage/obfuscation layer"
        }
        return nil
    }
}

@MainActor struct IOSNamedCustomSelection {
    var source: Data
    let generation: UUID
    let presetIsCurrent: () -> Bool

    func admits(_ model: RouterVPNModel) -> Bool {
        guard !Task.isCancelled, !model.profileMutationBlocked, model.iosConnectGeneration == generation,
              presetIsCurrent(), let bundle = model.bundle, (try? model.iosStrategySource(bundle)) == source else {
            model.message = "The selected Router or CUSTOM preset changed. Choose it again before connecting."
            return false
        }
        return true
    }
}

private struct IOSLastRuntime: Codable {
    let routerID: String
    let rawProfileID: String
    let logicalModeID: String
    var customSource: String? = nil
}

@MainActor
extension RouterVPNModel {
    private var iosStrategyProfile: RouterProfile? {
        guard let bundle else { return nil }
        return IOSDNSRuntimePolicy.selectedProfile(in: bundle)
    }

    var iosStrategyStrictLockdown: Bool {
        guard let profile = iosStrategyProfile else { return false }
        return profile.requestsRouteLockdown
    }

    func iosAvailableCustomLayers() -> [String] {
        guard let bundle else { return [] }
        var values = Set<String>()
        for raw in bundle.modes.map(\.id) {
            guard IOSStrategyCatalog.layers[raw] != nil,
                  (try? IOSRuntimeSelector.selectRaw(bundle: bundle, rawProfileID: raw)) != nil else { continue }
            values.formUnion(IOSStrategyCatalog.selectedLayers(rawID: raw, profiles: bundle.profiles) ?? [])
        }
        return values.sorted()
    }

    func iosSavedCustomLayers() -> Set<String> {
        Set((iosStrategyProfile?.customLayers ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
    }

    private func connectIOSRawCandidate(_ rawID: String) async -> Bool {
        guard !connected, !tunnelTransitioning,
              let bundle, let selection = try? IOSRuntimeSelector.selectRaw(bundle: bundle, rawProfileID: rawID) else { return false }
        auto = false; selectedLogicalMode = selection.logicalModeID; selectedMode = rawID
        await connect(rawProfileID: rawID)
        return connected && activeRawProfile == rawID
    }

    func runIOSSmartAuto() async {
        guard await iosSpeedLabOwnership.admitConnection() else { return }
        do { try await IOSMTUControl.withHold(model: self) { await runIOSSmartAutoHeld() } }
        catch { message = "SMART AUTO MTU isolation failed: \(error.localizedDescription)" }
    }

    private func runIOSSmartAutoHeld() async {
        if selectedNodeProfile?.multihopEnabled == true { await connect(); return }
        guard let profile = iosStrategyProfile, profile.normalizedNodeKind == "router-vpn" else {
            message = "SMART AUTO requires a selected AI-Board-VPN node."; return
        }
        do {
            if !connected && !tunnelTransitioning { guard saveRouter() else { return } }
            let candidates = try iosStrategySelections(kind: .smart)
            var preferred = connected ? activeRawProfile : nil
            if preferred == nil,
               let data = UserDefaults.standard.data(forKey: "router-vpn.ios.last-runtime-v1"),
               let saved = try? JSONDecoder().decode(IOSLastRuntime.self, from: data), saved.routerID == profile.id {
                preferred = saved.rawProfileID
            }
            // The provider re-proves this remembered candidate, validates each
            // simplification edge and restores the captured last good on failure.
            if await runIOSOwnedStrategy(kind: .smart, selections: candidates, preferredRaw: preferred) {
                auto = false; recordIOSLastRuntime()
                message = "SMART AUTO connected • \(activeRawProfile) • selected-node proof passed • selected DNS proved inside the owned VPN."
            }
        } catch { message = error.localizedDescription }
    }

    func runIOSOrderedCustom(transports: [String], original: IOSNamedCustomSelection? = nil) async {
        guard original?.admits(self) != false, !profileMutationBlocked,
              await iosSpeedLabOwnership.admitConnection(), original?.admits(self) != false else { return }
        do {
            let order = try IOSOrderedCustom.validate(transports)
            guard var current = bundle, let selected = IOSDNSRuntimePolicy.selectedProfile(in: current),
                  selected.normalizedNodeKind == "router-vpn", selected.multihopEnabled != true,
                  let index = current.routerProfiles.firstIndex(where: { $0.id == selected.id }) else { throw IOSOrderedCustom.issue("Ordered CUSTOM requires one idle Router node.") }
            current.routerProfiles[index].customLayers = nil
            current.routerProfiles[index].customTransports = order
            _ = try IOSRuntimeSelector.selectCustom(bundle: current)
            try importBundle(JSONEncoder().encode(current))
            auto = false; selectedLogicalMode = "custom"; selectedMode = "custom"
            var committed=original
            if committed != nil { committed?.source=try iosStrategySource(current) }
            guard committed?.admits(self) != false else { return }
            await connect(rawProfileID: "custom", originalCustom: committed)
            if connected { message = "CUSTOM connected • \(order.joined(separator: " → ")) • selected node, DNS and public exit verified." }
        } catch { message = error.localizedDescription }
    }

    func clearIOSOrderedCustomSelection() -> Bool {
        guard !profileMutationBlocked else { return false }
        guard var current = bundle, let selected = IOSDNSRuntimePolicy.selectedProfile(in: current),
              selected.customTransports != nil, let index = current.routerProfiles.firstIndex(where: { $0.id == selected.id }) else { return true }
        current.routerProfiles[index].customTransports = nil
        do { try importBundle(JSONEncoder().encode(current)); return true }
        catch { message = error.localizedDescription; return false }
    }

    func runIOSCustom(layers requestedRaw: [String], original: IOSNamedCustomSelection? = nil) async {
        guard original?.admits(self) != false else { return }
        guard await iosSpeedLabOwnership.admitConnection() else { return }
        guard original?.admits(self) != false else { return }
        do { try await IOSMTUControl.withHold(model: self) { await runIOSCustomHeld(layers: requestedRaw, original: original) } }
        catch { message = "CUSTOM MTU isolation failed: \(error.localizedDescription)" }
    }

    private func runIOSCustomHeld(layers requestedRaw: [String], original: IOSNamedCustomSelection?) async {
        guard original?.admits(self) != false else { return }
        guard let profile = iosStrategyProfile, profile.normalizedNodeKind == "router-vpn", let bundle else {
            message = "CUSTOM requires a selected AI-Board-VPN node."
            return
        }
        let requested = Array(Set(requestedRaw.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })).sorted()
        guard !requested.isEmpty else { message = "CUSTOM requires at least one exact layer."; return }

        if profileMutationBlocked {
            guard iosSavedCustomLayers() == Set(requested) else {
                message = "This CUSTOM selection changes the captured policy. Save it while disconnected before running it."; return
            }
        } else {
            var current = bundle
            let matches = current.routerProfiles.indices.filter { current.routerProfiles[$0].id == current.selectedRouterID }
            guard matches.count == 1 else { message = "CUSTOM requires one exact selected profile."; return }
            current.routerProfiles[matches[0]].customTransports = nil
            current.routerProfiles[matches[0]].customLayers = requested
            do { try importBundle(JSONEncoder().encode(current)) }
            catch { message = "CUSTOM could not save its private layer selection: \(error.localizedDescription)"; return }
        }

        struct Candidate {
            let raw: String
            let extra: Int
            let basePenalty: Int
            let traffic: Double
            let ping: Double
        }
        let preferred = (profile.baseTunnel ?? "wg").lowercased()
        var candidates: [Candidate] = []
        for mode in modes {
            guard let refreshed = self.bundle,
                  let layers = IOSStrategyCatalog.selectedLayers(rawID: mode.id, profiles: refreshed.profiles), requested.allSatisfy(layers.contains),
                  (try? IOSRuntimeSelector.selectRaw(bundle: refreshed, rawProfileID: mode.id)) != nil else { continue }
            let hasWG = layers.contains("wireguard")
            let hasAWG = layers.contains("amneziawg2")
            let wantsAWG = preferred.hasPrefix("awg") || preferred.hasPrefix("amnezia")
            let penalty = wantsAWG ? (hasAWG ? 0 : (hasWG ? 1 : 0)) : (hasWG ? 0 : (hasAWG ? 1 : 0))
            candidates.append(Candidate(raw: mode.id, extra: layers.count - requested.count, basePenalty: penalty, traffic: mode.trafficMinPct, ping: mode.pingMinMs))
        }
        candidates.sort {
            if $0.extra != $1.extra { return $0.extra < $1.extra }
            if $0.basePenalty != $1.basePenalty { return $0.basePenalty < $1.basePenalty }
            if $0.traffic != $1.traffic { return $0.traffic < $1.traffic }
            if $0.ping != $1.ping { return $0.ping < $1.ping }
            return $0.raw < $1.raw
        }
        guard !candidates.isEmpty else {
            message = "CUSTOM found no iOS-runnable WireGuardKit/Libbox stack containing every requested layer: \(requested.joined(separator: ", "))."
            return
        }

        guard let captured = self.bundle else { return }
        let selections = candidates.compactMap { try? IOSRuntimeSelector.selectRaw(bundle: captured, rawProfileID: $0.raw) }
        // The layer save above is our own synchronous mutation. Bind the provider
        // admission to the committed source and retain the original tap/preset.
        var committed = original
        if committed != nil {
            do { committed?.source = try iosStrategySource(captured) }
            catch { message = "The saved CUSTOM source could not be captured."; return }
        }
        if await runIOSOwnedStrategy(kind: .custom, selections: selections, originalCustom: committed) {
            auto = false; recordIOSLastRuntime()
            message = "CUSTOM connected • \(activeRawProfile) • every requested layer present • selected-node proof passed and selected DNS proved."
        }
    }

    func recordIOSLastRuntime() {
        guard IOSSpeedLabContext.owner == nil, !IOSSpeedLabContext.restoringSelection,
              !iosSpeedLabOwnership.active, connected, let profile = iosStrategyProfile, profile.normalizedNodeKind == "router-vpn",
              !activeRawProfile.isEmpty else { return }
        let digest = activeRawProfile == "custom" ? (try? iosCustomLastSource()) : nil
        let value = IOSLastRuntime(routerID: profile.id, rawProfileID: activeRawProfile, logicalModeID: selectedLogicalMode, customSource: digest)
        if let data = try? JSONEncoder().encode(value) { UserDefaults.standard.set(data, forKey: "router-vpn.ios.last-runtime-v1") }
    }

    private func iosCustomLastSource() throws -> String {
        guard var source=bundle, let index=source.routerProfiles.firstIndex(where: { $0.id == source.selectedRouterID }) else { throw IOSOrderedCustom.issue("The captured CUSTOM node is missing.") }
        source.routerProfiles[index].startupMode=nil;source.routerProfiles[index].autoConnect=nil
        source.routerProfiles[index].useCount=nil;source.routerProfiles[index].lastUsedAt=nil
        return Self.iosStrategyDigest(try iosStrategySource(source))
    }

    func applyIOSStartupPolicyIfNeeded() async {
        guard iosStartupPolicy.claim(), !Task.isCancelled, !profileMutationBlocked,
              !iosSpeedLabOwnership.active, let initialProfile = iosStrategyProfile,
              initialProfile.autoConnect == true else { return }
        let profile=initialProfile
        let mode: String
        let captured: IOSStartupCapture
        let generation = iosConnectGeneration
        do {
            mode = try IOSStartupPolicy.mode(profile.startupMode)
            guard mode != "manual" else { return }
            captured = try iosStartupCapture()
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            guard iosStartupMatches(captured), managers.allSatisfy({
                $0.connection.status == .disconnected || $0.connection.status == .invalid
            }) else { return }
        } catch {
            guard !Task.isCancelled, !profileMutationBlocked,
                  iosConnectGeneration == generation, iosStrategyProfile == profile else { return }
            message = "Startup stayed disconnected: \(error.localizedDescription)"
            return
        }
        if profile.normalizedNodeKind == "external" {
            // An imported node owns its protocol and complete saved graph.
            // AUTO/SMART/Last never substitute Router modes or a different exit.
            await connectSelectedExternal(startupAdmission: { self.iosStartupMatches(captured) }, restoreLast: mode == "last")
            return
        }
        guard profile.normalizedNodeKind == "router-vpn" else {
            message = "The selected node has no supported startup path."
            return
        }
        let intent = IOSStartupIntent(captured)
        await IOSSpeedLabContext.$startupAdmission.withValue({ self.iosStartupMatches(intent) }) {
            await IOSSpeedLabContext.$startupClaimed.withValue({ intent.generation = $0 }) {
                await runIOSRouterStartup(mode: mode, profile: profile, intent: intent)
            }
        }
    }

    private func runIOSRouterStartup(mode: String, profile: RouterProfile, intent: IOSStartupIntent) async {
        guard iosStartupMatches(intent) else { return }
        if profile.customTransports != nil {
            do {
                guard mode == "last" else { throw IOSOrderedCustom.issue("Requested startup \(mode) cannot use the saved ordered CUSTOM source. Select that mode while disconnected before connecting.") }
                guard let data=UserDefaults.standard.data(forKey:"router-vpn.ios.last-runtime-v1"),
                      let last=try? JSONDecoder().decode(IOSLastRuntime.self,from:data),last.routerID==profile.id,
                      last.customSource == (try? iosCustomLastSource()) else { throw IOSOrderedCustom.issue("Startup has no matching proven ordered CUSTOM Last source; choose the requested mode while disconnected.") }
                try IOSOrderedCustom.requireStartup(mode,lastRaw:last.rawProfileID)
                await connect(rawProfileID:"custom")
            } catch { message="Startup stayed disconnected: \(error.localizedDescription)" }
            return
        }
        if profile.multihopNodes != nil {
            // The explicit ordered graph owns every transport. Startup modes
            // can request that saved path, but cannot substitute a raw member.
            await connect()
            return
        }
        switch mode {
        case "auto":
            auto = true
            await connect()
            if connected { recordIOSLastRuntime() }
        case "smart-auto":
            await runIOSSmartAuto()
        case "last":
            guard let data = UserDefaults.standard.data(forKey: "router-vpn.ios.last-runtime-v1"),
                  let last = try? JSONDecoder().decode(IOSLastRuntime.self, from: data),
                  last.routerID == profile.id,
                  await connectIOSRawCandidate(last.rawProfileID) else {
                guard iosStartupMatches(intent) else { return }
                message = "Last-mode auto-connect had no restorable proven iOS runtime; falling back to AUTO."
                auto = true
                await connect()
                if connected { recordIOSLastRuntime() }
                return
            }
            recordIOSLastRuntime()
            message = "Auto-connected last proven iOS runtime • \(last.rawProfileID) • selected-node proof passed."
        default:
            message = "Auto-connect is enabled but startup behavior is Manual/unsupported; iOS stayed disconnected."
        }
    }

    private func iosStartupCapture() throws -> IOSStartupCapture {
        guard let bundle, let profile = iosStrategyProfile else { throw CancellationError() }
        let entry: Data?
        if profile.multihopNodes != nil {
            let chain = try captureIOSOrderedRoute(bundle)
            defer { try? chain.close() }
            return try IOSStartupCapture(bundle: bundle, entry: nil, generation: iosConnectGeneration,
                                         nodeChainSource: Data(chain.launchInput.utf8))
        }
        if profile.normalizedNodeKind == "external" {
            entry = try externalTorEntryData(source: bundle)
        } else if profile.multihopEnabled == true {
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
            entry = try encoder.encode(iosMultihopEntryBundle(for: bundle))
        } else { entry = nil }
        return try IOSStartupCapture(bundle: bundle, entry: entry, generation: iosConnectGeneration)
    }

    private func iosStartupMatches(_ captured: IOSStartupCapture) -> Bool {
        guard !Task.isCancelled, !profileMutationBlocked, !iosSpeedLabOwnership.active,
              !iosUserDisconnectInProgress else { return false }
        return (try? iosStartupCapture()) == captured
    }

    private func iosStartupMatches(_ intent: IOSStartupIntent) -> Bool {
        guard !Task.isCancelled, !profileMutationBlocked, !iosSpeedLabOwnership.active,
              !iosUserDisconnectInProgress, let current = try? iosStartupCapture() else { return false }
        return intent.matches(current)
    }
}

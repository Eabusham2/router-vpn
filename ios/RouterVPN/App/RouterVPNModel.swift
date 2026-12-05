import Libbox
import Combine
import Foundation
import Network
@preconcurrency import NetworkExtension

@MainActor
final class RouterVPNModel: ObservableObject {
    @Published var modes: [VPNMode] = []
    @Published var logicalModes: [LogicalMode] = []
    @Published var selectedMode = "wg"
    @Published var selectedLogicalMode = "base-raw"
    @Published var basePreference = "wg"
    @Published var baseFallback = false
    @Published var homeLANAccess = true
    @Published var homeLANCIDRs: [String] = []
    @Published var lanImportHost = ""
    @Published var lanPairingCode = ""
    @Published var auto = true
    @Published var daita = false
    @Published var jumbo = false
    @Published var connected = false
    @Published var tunnelTransitioning = false
    @Published var message = "Import a router bundle from Files or pair from your home LAN"
    @Published var multihopProgressText = ""
    @Published var orderedMapProofs: IOSOrderedMapProofs?
    var multihopProgressGeneration = UUID()
    var multihopProgressInFlight: UUID?
    var multihopProgressDeadline: TimeInterval = 0
    @Published var activeEngine = "none"
    @Published var activeRawProfile = ""
    private(set) var activePairedExitIP: String?
    private(set) var activeSessionIdentity: IOSSessionIdentity? {
        didSet {
            if activeSessionIdentity == nil || activeSessionIdentity != oldValue { activePairedExitIP = nil; iosSmartManagerReadback = nil }
            if activeSessionIdentity != orderedExecutionObservation?.identity { orderedExecutionObservation = nil }
        }
    }
    private(set) var orderedExecutionObservation: (identity: IOSSessionIdentity, requested: String, selected: String)?
    private var userDisconnectInProgress = false
    var iosConnectGeneration = UUID()
    let iosStartupPolicy = IOSStartupPolicy()
    let iosSpeedLabOwnership = IOSSpeedLabOwnership()
    var iosStrategyTaskActive = false
    var iosSmartOptimizationTask: Task<Void, Never>?
    var iosSmartOptimizationID: UUID?
    let iosSmartPerformance = IOSSmartPerformanceCache()
    private(set) var iosSmartManagerReadback: IOSSmartManagerReadback?
    private(set) var iosStrategyStatus: IOSStrategyStatus?
    var iosUserDisconnectInProgress: Bool { userDisconnectInProgress }
    @Published var routerName = "Home Router"
    @Published var endpoint = ""
    @Published var routerAPI = "http://10.77.0.1:8787"
    @Published var apiToken = ""
    @Published var socksHost = "10.77.0.1"
    @Published var socksPort = "1080"
    @Published var socksUsername = ""
    @Published var socksPassword = ""

    private(set) var bundle: ClientBundle?
    private let bundleKey = "router-vpn.bundle"
    private let lanImportKey = "router-vpn.lan-import-host"

    // Reuse only the explicit successful LAN pairing location. It is global,
    // not proof of the selected node, and never carries an administrator token.
    var savedSetupCenterURL: URL? {
        guard let raw = UserDefaults.standard.string(forKey: lanImportKey)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty, raw.utf8.count <= 512,
              raw.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              !raw.contains("%"),
              var url = URLComponents(string: raw.contains("://") ? raw : "http://\(raw)"),
              ["http", "https"].contains(url.scheme ?? ""), url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil, url.path.isEmpty || url.path == "/",
              url.port == nil || url.port == 8786, let rawHost = url.host else { return nil }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        let privateHost: Bool
        if let address = IPv4Address(host) {
            let bytes = [UInt8](address.rawValue)
            privateHost = bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) || (bytes[0] == 192 && bytes[1] == 168)
        } else if let address = IPv6Address(host) { privateHost = address.rawValue.first.map { ($0 & 0xfe) == 0xfc } ?? false }
        else { privateHost = host.range(of: "^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+local$", options: .regularExpression) != nil }
        guard privateHost else { return nil }
        url.port = 8786; url.path = ""
        return url.url
    }

    /// Linking another node may preserve the durable selection, never the
    /// temporary bundle currently installed by a Speed Lab transaction.
    var persistedNodeBundle: ClientBundle? {
        guard let data = UserDefaults.standard.data(forKey: bundleKey) else { return nil }
        return try? JSONDecoder().decode(ClientBundle.self, from: data)
    }

    init() {
        let defaults = UserDefaults.standard
        lanImportHost = defaults.string(forKey: lanImportKey) ?? ""
        if let data = defaults.data(forKey: bundleKey),
           let saved = try? JSONDecoder().decode(ClientBundle.self, from: data) {
            apply(saved)
            message = "Saved router profile loaded"
        }
        Task { await refreshTunnelStatus() }
    }

    var socksSummary: String {
        guard !socksHost.isEmpty else { return "Configure your home router first" }
        return "\(socksHost):\(socksPort) • no authentication • tunnel/LAN only"
    }

    var currentLogicalMode: LogicalMode? {
        logicalModes.first(where: { $0.id == selectedLogicalMode })
    }

    var iosRunnableLogicalModes: [LogicalMode] {
        guard let bundle else { return [] }
        return IOSRuntimeSelector.runnableModes(in: bundle)
    }

    var iosManualModeSupported: Bool {
        guard let bundle else { return false }
        return (try? IOSRuntimeSelector.select(bundle: bundle, logicalModeID: selectedLogicalMode)) != nil
    }

    var baseSelectorEnabled: Bool { currentLogicalMode?.baseSelector == true }
    var profileMutationBlocked: Bool { connected || tunnelTransitioning || userDisconnectInProgress }

    func runtimeLabel(for mode: LogicalMode) -> String {
        guard let bundle,
              let selection = try? IOSRuntimeSelector.select(bundle: bundle, logicalModeID: mode.id)
        else { return "Unavailable" }
        switch selection.engine {
        case .wireGuard:
            return selection.rawProfileID.hasPrefix("awg2") ? "AmneziaWG • native" : "WireGuardKit"
        case .libbox: return selection.files["xray.json"] != nil ? "Xray + Libbox • \(selection.rawProfileID)" : "Libbox • \(selection.rawProfileID)"
        case .multihop: return "Multihop • \(selection.displayName)"
        }
    }

    func runtimeReason(for mode: LogicalMode) -> String {
        guard let bundle else { return "Import a node bundle first." }
        do {
            let selection = try IOSRuntimeSelector.select(bundle: bundle, logicalModeID: mode.id)
            if selection.engine == .wireGuard {
                return selection.rawProfileID.hasPrefix("awg2")
                    ? "Pinned native Apple AmneziaWG PacketTunnel with exact private selected-node proof."
                    : "Native WireGuardKit PacketTunnel with exact selected-node proof."
            }
            return "Pinned Libbox 1.14.1 PacketTunnel using imported raw profile \(selection.rawProfileID), with exact selected-node proof forced through the engine."
        } catch {
            return error.localizedDescription
        }
    }

    private var selectedRouterProfile: RouterProfile? {
        guard let bundle else { return nil }
        return IOSDNSRuntimePolicy.selectedProfile(in: bundle)
    }

    private var strictKillSwitchEnabled: Bool {
        guard let profile = selectedRouterProfile else { return false }
        return profile.requestsRouteLockdown
    }

    func importBundle(_ data: Data) throws {
        guard iosSpeedLabOwnership.admit(.profile) else { throw CancellationError() }
        multihopProgressGeneration = UUID(); multihopProgressText = ""
        guard data.count <= 32 * 1024 * 1024 else { throw URLError(.dataLengthExceedsMaximum) }
        try IOSExternalExecution.validatePrivateNodeJSON(data)
        let decoded = try JSONDecoder().decode(ClientBundle.self, from: data)
        try IOSExternalExecution.validateImported(decoded)
        let prepared = try IOSDNSRuntimePolicy.patch(decoded)
        let previous = bundle
        apply(prepared)
        guard saveRouter() else {
            let failure = message
            apply(previous ?? ClientBundle.empty)
            if previous == nil { bundle = nil }
            throw NSError(domain: "RouterVPN.ProfileSave", code: 1, userInfo: [NSLocalizedDescriptionKey: failure])
        }
        message = "Router bundle imported • \(iosRunnableLogicalModes.count) iOS runtime mode(s) available"
    }

    /// A link validates its normalized source before one atomic private-store
    /// commit. Adopting those exact bytes must not perform a second, fallible
    /// private save after the first has already made the node durable.
    func commitLinkedNodeBundle(_ data: Data) throws {
        guard IOSSpeedLabContext.owner == nil else { throw CancellationError() }
        guard data.count <= 32 * 1024 * 1024 else { throw URLError(.dataLengthExceedsMaximum) }
        let linked = try IOSNodeBundleStore.shared.link(data, preserving: persistedNodeBundle) { normalized in
            try IOSExternalExecution.validateImported(normalized)
            var prepared = normalized
            prepared.endpoint = prepared.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !prepared.endpoint.isEmpty else {
                throw NSError(domain: "RouterVPN.ProfileSave", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Enter the home router public IP or hostname"])
            }
            prepared.socks5Username = ""; prepared.socks5Password = ""
            if prepared.logicalModes.isEmpty { prepared.logicalModes = legacyLogicalModes(prepared.modes) }
            return try IOSDNSRuntimePolicy.patch(prepared)
        }
        apply(linked.bundle)
        UserDefaults.standard.set(linked.data, forKey: bundleKey)
        UserDefaults.standard.set(lanImportHost, forKey: lanImportKey)
        multihopProgressGeneration = UUID(); multihopProgressText = ""
    }

    func restoreIOSSpeedLabBundle(_ data: Data?) throws {
        guard let owner = IOSSpeedLabContext.owner,
              iosSpeedLabOwnership.mayRestoreSelection(owner), !profileMutationBlocked else { throw CancellationError() }
        if let data { try importBundle(data) }
        else {
            apply(ClientBundle.empty)
            bundle = nil
        }
    }

    func restoreConnectionProfile(
        _ replacements: [(original: Data, updated: ClientBundle)], selectedID: String
    ) throws {
        guard !profileMutationBlocked, iosSpeedLabOwnership.admit(.profile) else { throw CancellationError() }
        let committed = try IOSNodeBundleStore.shared.restoreConnectionProfile(
            replacements, selectedID: selectedID, current: persistedNodeBundle,
            prepare: { value in
                try IOSExternalExecution.validateImported(value)
                return try IOSDNSRuntimePolicy.patch(value)
            },
            validate: { selected, prepared in
                if IOSDNSRuntimePolicy.selectedProfile(in: selected)?.multihopNodes != nil {
                    _ = try self.iosNodeChainBundles(for: selected, capturedBundles: prepared)
                    return
                }
                guard let profile = IOSDNSRuntimePolicy.selectedProfile(in: selected),
                      let entryID = profile.multihopEntryID,
                      let entry = prepared.first(where: { $0.routerProfiles.contains(where: { $0.id == entryID }) }) else {
                    throw CancellationError()
                }
                _ = try self.iosMultihopEntryBundle(for: selected, capturedEntryData: JSONEncoder().encode(entry))
            })
        apply(committed.bundle)
        UserDefaults.standard.set(committed.data, forKey: bundleKey)
        multihopProgressGeneration = UUID(); multihopProgressText = ""
    }

    /// Measurement commits use the same atomic node store as explicit edits.
    /// Never call import/save again after the durable commit already succeeded.
    func commitNodeLatency(_ result: IOSLatencyResult, network: UInt64, expectedRecord: Data,
                           expectedSelection: Data, owner: UUID) throws {
        try iosSpeedLabOwnership.require(owner)
        guard !profileMutationBlocked, let bundle, bundle.selectedRouterID == result.id else { throw CancellationError() }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        guard try encoder.encode(bundle) == expectedSelection,
              try encoder.encode(JSONDecoder().decode(ClientBundle.self, from: expectedRecord)) == expectedSelection else { throw CancellationError() }
        let committed = try IOSNodeBundleStore.shared.recordLatency(result, network: network, expectedRecord: expectedRecord, current: persistedNodeBundle)
        self.bundle = committed.bundle
        UserDefaults.standard.set(committed.data, forKey: bundleKey)
    }

    func importFromLAN() async {
        let raw = lanImportHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { message = "Enter the AI Board LAN IP or hostname"; return }
        let code = lanPairingCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard code.count == 6, code.allSatisfy(\.isNumber) else {
            message = "Enter the 6-digit one-time pairing code shown by the authenticated Setup Center"
            return
        }
        let host = raw.replacingOccurrences(of: "http://", with: "").replacingOccurrences(of: "https://", with: "").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !host.contains("/"), let url = URL(string: "http://\(host):8786/api/pairing/redeem") else { message = "Invalid LAN host"; return }
        do {
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.timeoutInterval = 12
            req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: ["code": code])
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
            guard http.statusCode == 200 else {
                if http.statusCode == 401 || http.statusCode == 403 { throw NSError(domain: "RouterVPN.Pairing", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "Pairing code is invalid, expired, already used, or this request is not from the home LAN"]) }
                throw URLError(.badServerResponse)
            }
            try importBundle(data)
            lanPairingCode = ""
            UserDefaults.standard.set(raw, forKey: lanImportKey)
            message = "Paired securely with \(host) over the home LAN • \(iosRunnableLogicalModes.count) iOS runtime mode(s) available"
        } catch { message = "LAN pairing failed: \(error.localizedDescription)" }
    }

    @discardableResult
    func saveRouter() -> Bool {
        guard iosSpeedLabOwnership.admit(.profile) else { return false }
        // Startup reconnects the captured saved bundle. It must not turn
        // transient form fields into a new connection policy during launch.
        if IOSSpeedLabContext.startupAdmission != nil { return true }
        guard !endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { message = "Enter the home router public IP or hostname"; return false }
        var current = bundle ?? ClientBundle.empty
        current.endpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        current.apiToken = apiToken
        current.routerAPI = routerAPI
        current.socks5Host = socksHost
        current.socks5Port = Int(socksPort) ?? 1080
        current.socks5Username = ""
        current.socks5Password = ""
        current.modes = modes
        current.logicalModes = logicalModes
        do { current = try IOSDNSRuntimePolicy.patch(current) }
        catch { message = "DNS policy is not runnable on this iOS node: \(error.localizedDescription)"; return false }
        guard let data = try? JSONEncoder().encode(current) else { message = "Router profile could not be encoded"; return false }
        if IOSSpeedLabContext.owner == nil {
            do {
                if !current.routerProfiles.isEmpty { try IOSNodeBundleStore.shared.save(current) }
            } catch {
                message = "Private node profile could not be saved: \(error.localizedDescription)"
                return false
            }
            UserDefaults.standard.set(data, forKey: bundleKey)
            UserDefaults.standard.set(lanImportHost, forKey: lanImportKey)
        }
        bundle = current
        message = IOSSpeedLabContext.owner == nil ? "Router profile saved on this device" : "Temporary test profile prepared"
        return true
    }

    private func apply(_ decoded: ClientBundle) {
        bundle = decoded
        modes = decoded.modes
        logicalModes = decoded.logicalModes.isEmpty ? legacyLogicalModes(decoded.modes) : decoded.logicalModes
        endpoint = decoded.endpoint
        routerAPI = decoded.routerAPI
        apiToken = decoded.apiToken
        socksHost = decoded.socks5Host
        socksPort = String(decoded.socks5Port)
        socksUsername = ""
        socksPassword = ""
        basePreference = "auto"
        baseFallback = false
        homeLANAccess = true
        homeLANCIDRs = []
        if let selected = IOSDNSRuntimePolicy.selectedProfile(in: decoded) {
            basePreference = selected.baseTunnel ?? "auto"
            baseFallback = selected.baseFallback ?? false
            homeLANAccess = selected.homeLANAccess ?? true
            homeLANCIDRs = selected.homeLANCIDRs ?? []
        }
        let runnable = IOSRuntimeSelector.runnableModes(in: decoded)
        if !runnable.contains(where: { $0.id == selectedLogicalMode }) { selectedLogicalMode = runnable.first?.id ?? "base-raw" }
        selectedMode = selectedLogicalMode
    }

    private func legacyLogicalModes(_ oldModes: [VPNMode]) -> [LogicalMode] {
        oldModes.map { LogicalMode(id: $0.id, name: $0.name, description: $0.protection, baseSelector: false, fallback: false, variants: ["native": $0.id]) }
    }

    func modeCandidates() -> [String] {
        guard let bundle,
              let selection = try? IOSRuntimeSelector.select(bundle: bundle, logicalModeID: selectedLogicalMode)
        else { return [] }
        return [selection.rawProfileID]
    }

    /// Temporary candidates launch the frozen saved graph without saving form
    /// values, choosing a new route, recording usage, or updating Last.
    func connectCandidatePreparation(_ capture: IOSNodeChainCapture, bundle: ClientBundle,
                                     current: @escaping @MainActor @Sendable () throws -> Void) async throws {
        try await connectCandidatePreparation(.ordinary(capture), bundle: bundle, current: current)
    }

    func connectCandidatePreparation(_ capture: IOSOrderedRouteCapture, bundle: ClientBundle, draft: IOSNodeCandidateDraftExecution? = nil,
                                     current: @escaping @MainActor @Sendable () throws -> Void) async throws {
        try current()
        guard IOSSpeedLabContext.owner != nil,
              !connected, !tunnelTransitioning, !userDisconnectInProgress else { throw CancellationError() }
        let expectsExecution: Bool
        switch capture {
        case .ordinary:
            guard draft == nil else { throw CancellationError() }
            expectsExecution = false
        case .execution:
            guard let draft else { throw CancellationError() }
            try draft.requireStaged(model: self, bundle: bundle, input: capture.launchInput)
            expectsExecution = true
        case .socks, .connect: throw CancellationError()
        }
        let selection = try IOSRuntimeSelector.selectNodeChain(capture)
        let generation = UUID(); iosConnectGeneration = generation; tunnelTransitioning = true
        defer { if iosConnectGeneration == generation { tunnelTransitioning = false } }
        let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
        }
        try current()
        guard iosConnectGeneration == generation, !userDisconnectInProgress else { throw CancellationError() }
        let manager = try IOSManagedAppRouting.personalManager(managers) ?? NETunnelProviderManager()
        guard manager.connection.status == .disconnected || manager.connection.status == .invalid,
              !manager.isOnDemandEnabled else { throw CancellationError() }
        let success = try await IOSSpeedLabContext.$candidateAdmission.withValue(current) {
            try await start(manager: manager, bundle: bundle, selection: selection, candidateDraft: draft)
        }
        try current()
        guard success, iosConnectGeneration == generation, !userDisconnectInProgress else { throw CancellationError() }
        activeEngine = selection.engine.rawValue; activeRawProfile = selection.rawProfileID
        await refreshTunnelStatus()
        try current()
        guard connected, let identity = activeSessionIdentity, iosConnectGeneration == generation else { throw CancellationError() }
        let input = Data(capture.launchInput.utf8)
        if expectsExecution {
            guard identity.nodeChainExecutionSource == input, identity.nodeChainSource == nil else { throw CancellationError() }
        } else {
            guard identity.nodeChainSource == input, identity.nodeChainExecutionSource == nil else { throw CancellationError() }
        }
        message = "Testing ordered path"
    }

    func connect() async { await connect(rawProfileID: nil) }

    // Exact raw attempts are used by CUSTOM, SMART reductions and last-good
    // rollback. Resolving them through the logical picker would silently turn
    // an AWG Fast attempt into the preferred WG variant of the same mode.
    func connect(rawProfileID: String?, originalCustom: IOSNamedCustomSelection? = nil) async {
        guard originalCustom?.admits(self) != false, await iosSpeedLabOwnership.admitConnection(), originalCustom?.admits(self) != false else { return }
        multihopProgressGeneration = UUID(); multihopProgressText = ""
        var rawSelection: IOSRuntimeSelection?
        if selectedRouterProfile?.customTransports != nil {
            do {
                try IOSOrderedCustom.requireMode(rawProfileID:rawProfileID,automatic:auto,logicalModeID:selectedLogicalMode)
                guard selectedRouterProfile?.multihopEnabled != true else { throw IOSOrderedCustom.issue("Standalone CUSTOM requires multihop to be disabled.") }
                guard !connected, !tunnelTransitioning, saveRouter(), let bundle else { return }
                rawSelection = try IOSRuntimeSelector.selectCustom(bundle: bundle)
            } catch { message = error.localizedDescription; return }
        } else if selectedRouterProfile?.multihopEnabled != true {
            do {
                if !connected && !tunnelTransitioning { guard saveRouter() else { return } }
                let kind: IOSStrategyPlan.Kind = rawProfileID != nil ? .manual :
                    (auto ? .automatic : (selectedLogicalMode == "all" ? .all : .logical))
                let candidates = try iosStrategySelections(kind: kind, rawProfileID: rawProfileID)
                if !connected, !tunnelTransitioning, !iosStrategyTaskActive, !userDisconnectInProgress,
                   IOSSpeedLabContext.owner == nil, IOSSpeedLabContext.startupAdmission == nil,
                   kind == .manual, candidates.count == 1, candidates[0].engine == .wireGuard {
                    rawSelection = candidates[0]
                } else {
                    _ = await runIOSOwnedStrategy(kind: kind, selections: candidates)
                    return
                }
            } catch { message = error.localizedDescription; return }
        }
        guard !connected, !tunnelTransitioning, !userDisconnectInProgress else {
            message = "Disconnect the current VPN before replacing its multihop graph."; return
        }
        let generation = UUID(); iosConnectGeneration = generation
        IOSSpeedLabContext.startupClaimed?(generation)
        guard rawSelection != nil || saveRouter(), let bundle else { return }
        tunnelTransitioning = true
        do {
            let selection: IOSRuntimeSelection
            if let rawSelection { selection = rawSelection }
            else if IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.multihopNodes != nil {
                guard rawProfileID == nil else { throw IOSMultihopNodeSelection.issue("Connect the saved ordered graph or disable multihop before choosing one raw transport.") }
                let capture = try captureIOSOrderedRoute(bundle)
                defer { try? capture.close() }
                selection = try IOSRuntimeSelector.selectNodeChain(capture)
            } else { selection = try IOSRuntimeSelector.selectMultihop(bundle: bundle, rawProfileID: rawProfileID) }
            let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
            }
            guard iosConnectGeneration == generation, !userDisconnectInProgress else { return }
            let manager = try IOSManagedAppRouting.personalManager(managers) ?? NETunnelProviderManager()
            guard manager.connection.status == .disconnected || manager.connection.status == .invalid,
                  self.bundle?.selectedRouterID == bundle.selectedRouterID,
                  self.bundle?.routerProfiles == bundle.routerProfiles, self.bundle?.profiles == bundle.profiles else {
                throw IOSRuntimeSelectionError.unsupportedMode("The selected node or VPN owner changed before native startup.")
            }
            guard originalCustom?.presetIsCurrent() != false else { throw IOSOrderedCustom.issue("The selected CUSTOM preset changed before launch.") }
            let success = try await start(manager: manager, bundle: bundle, selection: selection, customAdmission: originalCustom?.presetIsCurrent)
            guard iosConnectGeneration == generation, !userDisconnectInProgress else { return }
            if success {
                let usageIdentity = captureIOSNodeUsageOwner(manager)
                await refreshTunnelStatus()
                guard iosConnectGeneration == generation, !userDisconnectInProgress, connected else { return }
                selectedLogicalMode = selection.logicalModeID; selectedMode = selection.rawProfileID
                if selection.rawProfileID == "custom" { recordIOSLastRuntime() }
                let checks = activePairedExitIP == nil ? "selected-node proof passed" : "node, DNS and public exit verified"
                let transportOrder = selection.rawProfileID == "custom" ? (IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.customTransports?.joined(separator: " → ") ?? "CUSTOM") : engineName(selection)
                message = "Connected • \(transportOrder) • \(checks)"
                if connected, selection.engine == .multihop, IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.multihopNodes == nil,
                   IOSSpeedLabContext.owner == nil, !iosSpeedLabOwnership.active {
                    do {
                        let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
                        try await rememberIOSMultihopExecution(manager: manager, source: bundle,
                                                              entry: configuration?["entryBundle"] as? Data, generation: generation)
                    } catch {
                        guard iosConnectGeneration == generation, connected, !userDisconnectInProgress else { return }
                        message += " • previous execution could not be saved for Last"
                    }
                }
                recordIOSNodeUsage(manager: manager, source: bundle, generation: generation, expected: usageIdentity)
            } else {
                connected = false
                message = "The tunnel did not complete its selected-node proof."
                await refreshTunnelStatus()
            }
        } catch {
            guard iosConnectGeneration == generation, !userDisconnectInProgress else { return }
            connected = false; activeSessionIdentity = nil
            let failure = error.localizedDescription
            await refreshTunnelStatus()
            guard iosConnectGeneration == generation, !userDisconnectInProgress else { return }
            message = "VPN startup was not completed: \(failure)"
        }
    }

    private func start(manager: NETunnelProviderManager, bundle: ClientBundle, selection: IOSRuntimeSelection, candidateDraft: IOSNodeCandidateDraftExecution? = nil, customAdmission: (() -> Bool)? = nil) async throws -> Bool {
        let generation = iosConnectGeneration
        guard let sourceProfile = IOSDNSRuntimePolicy.selectedProfile(in: bundle) else { throw CancellationError() }
        try IOSManagedAppRouting.requireAppLaunch(profile: sourceProfile, manager: manager)
        var launchBundle = bundle
        if selection.engine == .libbox && selection.files["xray.json"] != nil {
            // Carry the exact compiled wrapper, including legacy XHTTP imports,
            // into the extension. Do not merely update a host readiness label.
            guard let wrapperData = selection.files["sing-box.json"], let originalData = selection.files["xray.json"],
                  let wrapper = String(data: wrapperData, encoding: .utf8), let original = String(data: originalData, encoding: .utf8) else {
                throw IOSRuntimeSelectionError.unsupportedMode("The native Xray selection lost its owned graph.")
            }
            let mode = selection.rawProfileID
            let startLayer = try IOSRuntimeSelector.normalizedStartLayer(in: bundle)
            var aesInput: String?
            var startPolicy: String?
            if startLayer != "off" {
                guard let selected = IOSDNSRuntimePolicy.selectedProfile(in: bundle),
                      let encoded = bundle.profiles["shadowsocks"]?["sing-box.json"],
                      !encoded.isEmpty, encoded.utf8.count <= 6 * 1024 * 1024,
                      let bytes = Data(base64Encoded: encoded, options: []),
                      !bytes.isEmpty, bytes.count <= 4 * 1024 * 1024,
                      bytes.base64EncodedString() == encoded,
                      let text = String(data: bytes, encoding: .utf8) else {
                    throw IOSRuntimeSelectionError.unsupportedMode("Xray Start Layer requires its exact AES node profile.")
                }
                aesInput = text
                var metadata: [String: Any] = ["mode": startLayer, "raw_mode": mode,
                                "node_kind": selected.nodeKind ?? "router-vpn", "router_api": selected.routerAPI]
                if let port=selected.startLayerPort,port != 0 { metadata["start_layer_port"]=port }
                startPolicy = String(decoding: try JSONSerialization.data(withJSONObject: metadata), as: UTF8.self)
            }
            // Immutable captured strings may cross the asynchronous boundary;
            // live settings/credentials must be rechecked before publication.
            let capturedAES = aesInput, capturedPolicy = startPolicy
            let resolved = try await Task.detached(priority: .userInitiated) {
                var failure: NSError?
                let output: String?
                if let capturedAES, let capturedPolicy {
                    output = LibboxRouterResolveXrayStartLayerProfile(mode, wrapper, original, capturedAES, capturedPolicy, &failure)
                } else {
                    output = LibboxRouterResolveXrayProfile(mode, wrapper, original, &failure)
                }
                if let failure { throw failure }
                guard let output, output.utf8.count <= 12 * 1024 * 1024 else {
                    throw IOSRuntimeSelectionError.unsupportedMode("Native Xray endpoint preparation failed.")
                }
                return output
            }.value
            guard !Task.isCancelled, iosConnectGeneration == generation, !userDisconnectInProgress,
                  self.bundle?.selectedRouterID == bundle.selectedRouterID,
                  self.bundle?.routerProfiles == bundle.routerProfiles,
                  self.bundle?.profiles == bundle.profiles,
                  manager.connection.status == .disconnected || manager.connection.status == .invalid else {
                throw IOSRuntimeSelectionError.unsupportedMode("The selected node or VPN ownership changed during endpoint preparation.")
            }
            let replacements = try JSONDecoder().decode([String: Data].self, from: Data(resolved.utf8))
            let expectedFiles: Set<String> = startLayer == "off" ? ["sing-box.json", "xray.json"] : ["sing-box.json", "xray.json", "start-layer-source.json"]
            guard Set(replacements.keys) == expectedFiles, replacements.values.allSatisfy({ !$0.isEmpty && $0.count <= 4 * 1024 * 1024 }) else {
                throw IOSRuntimeSelectionError.unsupportedMode("Native Xray preparation returned an invalid asset set.")
            }
            var launchFiles = selection.files
            // Keep the original SS source and its service declaration intact.
            // PacketTunnel consumes this candidate's resolved AES projection.
            for (name, data) in replacements { launchFiles[name] = data }
            launchBundle.profiles[selection.rawProfileID] = launchFiles.mapValues { $0.base64EncodedString() }
            launchBundle = try IOSDNSRuntimePolicy.patch(launchBundle)
        }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "com.eabusham.routervpn.PacketTunnel"
        proto.serverAddress = bundle.endpoint
        let deviceMTU = try IOSDeviceMTUPreference.current()
        var configuration: [String: Any] = [
            "engine": selection.engine.rawValue,
            "mode": selection.rawProfileID,
            "modeCandidates": [selection.rawProfileID],
            "logicalMode": selection.logicalModeID,
            "basePreference": selection.rawProfileID.hasPrefix("awg2") ? "awg" : "wg",
            "baseFallback": baseFallback,
            "bundle": try JSONEncoder().encode(launchBundle)
        ]
        configuration[IOSDeviceMTUPreference.key] = deviceMTU.token
        configuration["rawProfileID"] = selection.rawProfileID
        var entryStrict = false
        var entryAllowsLAN = true
        var nodeChainSource: String?
        var nodeChainTimeout: TimeInterval?
        if selection.engine == .multihop {
            if IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.multihopNodes != nil {
                let capture = try captureIOSOrderedRoute(bundle)
                defer { try? capture.close() }
                guard capture.members.last?.mode == selection.rawProfileID,
                      selection.nodeChainInput == capture.launchInput else {
                    throw IOSMultihopNodeSelection.issue("The ordered source changed before startup, or its selected final transport differs.")
                }
                nodeChainSource = capture.launchInput; nodeChainTimeout = capture.startupTimeout
                configuration[capture.providerKey] = capture.launchInput
                entryStrict = capture.strict; entryAllowsLAN = capture.homeLANAccess
            } else {
                let entry = try iosMultihopEntryBundle(for: bundle)
                let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
                configuration["entryBundle"] = try encoder.encode(entry)
                if let profile = entry.routerProfiles.first(where: { $0.id == entry.selectedRouterID }) {
                    entryAllowsLAN = profile.homeLANAccess ?? true
                    entryStrict = profile.requestsRouteLockdown
                }
            }
        }
        let maxSources: [String: String]
        if nodeChainSource == nil {
            maxSources = try IOSMAXSourceSelection.sourceHashes(provider: configuration) { mode, assets, metadata in
                var failure: NSError?
                let digest: String? = LibboxRouterCheckMAXProfile(mode, assets, metadata, &failure)
                if let failure { throw failure }
                guard let digest else { throw IOSMAXSourceSelection.issue() }
                return digest
            }
        } else { maxSources = [:] }
        if !maxSources.isEmpty { configuration["max_source_sha256"] = maxSources }
        IOSSpeedLabContext.mark(&configuration)
        proto.providerConfiguration = configuration

        let strict = nodeChainSource == nil ? strictKillSwitchEnabled || entryStrict : entryStrict
        proto.includeAllNetworks = strict
        proto.enforceRoutes = strict
        // Excluding local networks sends them OUTSIDE the tunnel. LAN-Off must
        // never enable that bypass; either hop can request the stricter policy.
        let capturedLANExclusion = strict && entryAllowsLAN && (nodeChainSource != nil || homeLANAccess)
        proto.excludeLocalNetworks = capturedLANExclusion
        proto.excludeAPNs = false
        proto.excludeCellularServices = false

        manager.protocolConfiguration = proto
        manager.localizedDescription = routerName
        manager.isEnabled = true
        // The unsaved trial starts explicitly after its original preferences
        // are read back. Enabling On Demand here can start it during Save.
        if strict && candidateDraft == nil {
            manager.onDemandRules = [NEOnDemandRuleConnect()]
            manager.isOnDemandEnabled = true
        } else {
            manager.isOnDemandEnabled = false
            manager.onDemandRules = []
        }
        guard iosConnectGeneration == generation, !userDisconnectInProgress else { throw CancellationError() }
        guard customAdmission?() != false else { throw IOSOrderedCustom.issue("The selected CUSTOM preset changed during native launch.") }
        try IOSSpeedLabContext.candidateAdmission?()
        try await manager.saveToPreferences()
        guard iosConnectGeneration == generation, !userDisconnectInProgress else { throw CancellationError() }
        guard customAdmission?() != false else { throw IOSOrderedCustom.issue("The selected CUSTOM preset changed during native launch.") }
        try IOSSpeedLabContext.candidateAdmission?()
        try await manager.loadFromPreferences()
        guard iosConnectGeneration == generation, !userDisconnectInProgress else { throw CancellationError() }
        guard customAdmission?() != false else { throw IOSOrderedCustom.issue("The selected CUSTOM preset changed during native launch.") }
        try IOSSpeedLabContext.candidateAdmission?()
        if IOSSpeedLabContext.startupAdmission != nil {
            let available = try await NETunnelProviderManager.loadAllFromPreferences()
            guard iosConnectGeneration == generation, !userDisconnectInProgress, !Task.isCancelled,
                  !iosSpeedLabOwnership.active,
                  self.bundle?.selectedRouterID == bundle.selectedRouterID,
                  self.bundle?.routerProfiles == bundle.routerProfiles, self.bundle?.profiles == bundle.profiles,
                  let saved = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  saved.providerConfiguration?["bundle"] as? Data == configuration["bundle"] as? Data,
                  saved.providerConfiguration?["entryBundle"] as? Data == configuration["entryBundle"] as? Data,
                  saved.providerConfiguration?["rawProfileID"] as? String == selection.rawProfileID,
                  saved.providerConfiguration?["engine"] as? String == selection.engine.rawValue,
                  saved.includeAllNetworks == strict, saved.enforceRoutes == strict,
                  saved.excludeLocalNetworks == capturedLANExclusion,
                  available.allSatisfy({ $0.connection.status == .disconnected || $0.connection.status == .invalid }) else {
                throw CancellationError()
            }
            if let startupEntry = configuration["entryBundle"] as? Data {
                let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
                guard try encoder.encode(iosMultihopEntryBundle(for: bundle)) == startupEntry else { throw CancellationError() }
            }
        }
        if !maxSources.isEmpty {
            if let capturedEntry = configuration["entryBundle"] as? Data {
                let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
                guard try encoder.encode(iosMultihopEntryBundle(for: bundle)) == capturedEntry else { throw IOSMAXSourceSelection.issue() }
            }
            guard !Task.isCancelled,
                  self.bundle?.selectedRouterID == bundle.selectedRouterID,
                  self.bundle?.routerProfiles == bundle.routerProfiles, self.bundle?.profiles == bundle.profiles,
                  let saved = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  saved.providerConfiguration?["bundle"] as? Data == configuration["bundle"] as? Data,
                  saved.providerConfiguration?["entryBundle"] as? Data == configuration["entryBundle"] as? Data,
                  saved.providerConfiguration?["max_source_sha256"] as? [String: String] == maxSources,
                  saved.providerConfiguration?["rawProfileID"] as? String == selection.rawProfileID,
                  saved.providerConfiguration?["engine"] as? String == selection.engine.rawValue,
                  saved.includeAllNetworks == strict, saved.enforceRoutes == strict,
                  saved.excludeLocalNetworks == capturedLANExclusion,
                  manager.connection.status == .disconnected || manager.connection.status == .invalid else {
                throw IOSMAXSourceSelection.issue()
            }
        }
        if let nodeChainSource {
            if let candidateDraft {
                guard !manager.isOnDemandEnabled, (manager.onDemandRules ?? []).isEmpty else { throw CancellationError() }
                try candidateDraft.requireStaged(model: self, bundle: bundle, input: nodeChainSource)
            } else {
                guard self.bundle?.selectedRouterID == bundle.selectedRouterID,
                      self.bundle?.routerProfiles == bundle.routerProfiles, self.bundle?.profiles == bundle.profiles else { throw CancellationError() }
            }
            guard !Task.isCancelled,
                  let saved = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  let savedConfiguration = saved.providerConfiguration,
                  NSDictionary(dictionary: savedConfiguration).isEqual(to: configuration),
                  saved.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel",
                  saved.includeAllNetworks == strict, saved.enforceRoutes == strict,
                  saved.excludeLocalNetworks == capturedLANExclusion,
                  manager.connection.status == .disconnected || manager.connection.status == .invalid else { throw CancellationError() }
            try requireCurrentIOSNodeChain(nodeChainSource, selected: bundle)
        }
        let mtuHold = IOSMTUMeasurementGate.current
        var launchOptions: [String: NSObject] = mtuHold.isEmpty ? [:] : ["routervpn_mtu_hold": mtuHold as NSString]
        // Cold Startup Last keeps the previously proved execution separately
        // from the saved Compare preference. This historical choice grants no
        // live authority: PacketTunnel must create and prove a fresh graph.
        if nodeChainSource == nil, IOSSpeedLabContext.startupAdmission != nil,
           (try? IOSStartupPolicy.mode(IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.startupMode)) == "last",
           let saved = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
           (try? IOSMultihopExecution.requiresCapture(configuration: saved)) == true,
           let previous = try? IOSStartupLastChoice.restored(configuration: saved, digest: Self.iosStrategyDigest),
           let encoded = try? previous.encoded() {
            launchOptions[IOSMultihopExecution.startupLaunchKey] = String(decoding: encoded, as: UTF8.self) as NSString
        }
        if let nodeChainSource, selection.nodeChainExecution != nil, IOSSpeedLabContext.startupAdmission != nil,
           let selected = IOSDNSRuntimePolicy.selectedProfile(in: bundle),
           try IOSStartupPolicy.mode(selected.startupMode) == "last" {
            launchOptions.merge(try IOSNodeChainExecutionControl.startupLast(input: nodeChainSource, finalProfile: selected)) { _, captured in captured }
        }
        let options: [String: NSObject]? = launchOptions.isEmpty ? nil : launchOptions
        let startupTimeout: TimeInterval
        if let nodeChainTimeout { startupTimeout = nodeChainTimeout }
        else if selection.engine == .multihop {
            startupTimeout = try IOSMultihopExecution.startupTimeout(
                execution: IOSDNSRuntimePolicy.selectedProfile(in: bundle)?.multihopExecution ?? "local",
                entryMode: selection.multihopEntryMode ?? "wg", exitMode: selection.rawProfileID)
        } else if selection.rawProfileID == "custom" {
            let initialKeyModes = ["wg-pq", "awg2-pq", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg"]
            let units = sourceProfile.customTransports ?? []
            startupTimeout = units.contains(where: initialKeyModes.contains) ? 60 : 30
        } else { startupTimeout = 30 }
        guard customAdmission?() != false else { throw IOSOrderedCustom.issue("The selected CUSTOM preset changed during native launch.") }
        try IOSSpeedLabContext.candidateAdmission?()
        try deviceMTU.require((manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
        try manager.connection.startVPNTunnel(options: options)
        connected = false
        activeEngine = selection.engine.rawValue
        activeRawProfile = selection.rawProfileID
        return await waitForConnection(manager, timeout: startupTimeout)
    }

    private func waitForConnection(_ manager: NETunnelProviderManager, timeout: TimeInterval) async -> Bool {
        let generation = iosConnectGeneration
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        var sawConnecting = false
        while ProcessInfo.processInfo.systemUptime < deadline {
            guard iosConnectGeneration == generation, !userDisconnectInProgress, !Task.isCancelled else { return false }
            switch manager.connection.status {
            case .connected: return true
            case .invalid: return false
            case .disconnected:
                if sawConnecting { return false }
                try? await Task.sleep(for: .milliseconds(250))
            case .disconnecting: return false
            case .connecting, .reasserting:
                sawConnecting = true
                try? await Task.sleep(for: .milliseconds(250))
            @unknown default:
                try? await Task.sleep(for: .milliseconds(250))
            }
        }
        return iosConnectGeneration == generation && !userDisconnectInProgress && !Task.isCancelled && manager.connection.status == .connected
    }

    func iosInvalidateStrategyIdentity() {
        connected = false; activeSessionIdentity = nil
        tunnelTransitioning = true
    }

    func iosAdoptStrategyStatus(_ status: IOSStrategyStatus, manager: NETunnelProviderManager, bundleData: Data) throws {
        guard !userDisconnectInProgress, manager.connection.status == .connected,
              let connectedAt = manager.connection.connectedDate else { throw CancellationError() }
        let identity: IOSSessionIdentity?
        if status.isProven {
            try requirePairedExit(status.publicExitIP)
            identity = try IOSSessionIdentity(connectedAt: connectedAt, engine: "libbox", rawProfile: status.provenRaw,
                bundleData: bundleData, entryBundleData: nil, providerSession: status.providerSession, runtimeEpoch: status.runtimeEpoch,
                deviceMTU: IOSDeviceMTUPreference.decode((manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[IOSDeviceMTUPreference.key]))
        } else { identity = nil }
        iosStrategyStatus = status
        activeSessionIdentity = identity
        iosSmartManagerReadback = identity == nil ? nil : IOSSmartManagerReadback(manager: manager, status: status, bundleData: bundleData)
        activePairedExitIP = identity == nil ? nil : status.publicExitIP
        activeEngine = identity == nil ? "none" : "libbox"
        activeRawProfile = status.currentRaw
        message = status.message
        connected = identity != nil
        tunnelTransitioning = identity == nil
        if identity != nil {
            selectedMode = status.provenRaw
            selectedLogicalMode = status.kind == .all ? "all" : status.provenLogical
        }
    }

    private func modeName(_ id: String) -> String { logicalModes.first(where: { $0.id == id })?.name ?? id }
    private func engineName(_ selection: IOSRuntimeSelection) -> String {
        selection.displayName
    }

    private func requirePairedExit(_ address: String) throws {
        guard IOSPairedExit.accepts(address) else {
            throw IOSStrategyWire.failure("The running tunnel did not verify a public exit.")
        }
    }

    func refreshTunnelStatus() async {
        guard !userDisconnectInProgress else { return }
        let generation = iosConnectGeneration
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
            }
            guard !userDisconnectInProgress else { return }
            guard iosConnectGeneration == generation else { return }
            guard let manager = try IOSManagedAppRouting.activeManager(managers) else {
                connected = false; tunnelTransitioning = false; activeSessionIdentity = nil
                activeEngine = "none"; activeRawProfile = ""; iosStrategyStatus = nil; return
            }
            let status = manager.connection.status
            tunnelTransitioning = status == .connecting || status == .disconnecting || status == .reasserting
            if status == .connected {
                guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                      let configuration = proto.providerConfiguration,
                      let data = configuration["bundle"] as? Data,
                      let connectedAt = manager.connection.connectedDate else {
                    throw IOSRuntimeSelectionError.unsupportedMode("The connected tunnel did not provide its frozen session identity.")
                }
                if configuration[IOSNodeCandidatePrefixProviderCapture.key] != nil || configuration["engine"] as? String == IOSNodeCandidatePrefixProviderCapture.engine {
                    // NE connected means only the isolated prefix worker is
                    // prepared. No ordinary identity, telemetry or Last exists.
                    connected = false; activeSessionIdentity = nil; activeEngine = IOSNodeCandidatePrefixProviderCapture.engine; activeRawProfile = ""
                    iosStrategyStatus = nil
                    if !iosSpeedLabOwnership.active {
                        tunnelTransitioning = true
                        message = "A temporary prefix test needs cleanup. Disconnect to finish retiring it."
                    }
                    return
                }
                if configuration["strategy_catalog"] != nil {
                    connected = false
                    activeSessionIdentity = nil
                    guard let session = manager.connection as? NETunnelProviderSession else {
                        throw IOSStrategyWire.failure("The strategy tunnel has no owned provider session.")
                    }
                    let catalog = try IOSStrategyWire.catalog(configuration)
                    let digest = Self.iosStrategyDigest(data)
                    let reply = try await IOSStrategyTransport.send(session, request: ["operation": "strategy-status", "bundle_digest": digest])
                    guard iosConnectGeneration == generation, !userDisconnectInProgress,
                          session.status == .connected, session.connectedDate == connectedAt,
                          (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["bundle"] as? Data == data else { return }
                    let strategy = try IOSStrategyWire.status(reply, bundleDigest: digest, catalog: catalog)
                    try iosAdoptStrategyStatus(strategy, manager: manager, bundleData: data)
                    return
                }
                iosStrategyStatus = nil
                let engine = configuration["engine"] as? String ?? "wireguard"
                let raw = configuration["rawProfileID"] as? String ?? configuration["mode"] as? String ?? "wg"
                let identity = try IOSSessionIdentity(connectedAt: connectedAt, engine: engine, rawProfile: raw,
                    bundleData: data, configuration: configuration)
                if activeSessionIdentity != identity { activeSessionIdentity = nil; connected = false }
                var publicExit: String?
                if ["wireguard", "libbox", "multihop-libbox"].contains(engine) {
                    guard let session = manager.connection as? NETunnelProviderSession else { throw CancellationError() }
                    let request = ["operation": "paired-exit-status", "request_id": UUID().uuidString,
                                   "bundle_digest": Self.iosStrategyDigest(data), "raw_profile": raw]
                    let reply = try await IOSStrategyTransport.send(session, request: request)
                    guard iosConnectGeneration == generation, !userDisconnectInProgress,
                          session.status == .connected, session.connectedDate == connectedAt,
                          let now = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
                          NSDictionary(dictionary: now).isEqual(to: configuration) else { throw CancellationError() }
                    guard var fields = try JSONSerialization.jsonObject(with: reply) as? [String: String],
                          let address = fields.removeValue(forKey: "public_exit_ip"), fields == request else {
                        throw IOSStrategyWire.failure("The running tunnel did not return its current public exit.")
                    }
                    try requirePairedExit(address)
                    publicExit = address
                }
                if identity.nodeChainExecutionSource != nil {
                    guard let connection = manager.connection as? NETunnelProviderSession else { throw CancellationError() }
                    let source = try IOSNodeChainExecutionSession.Source.capture(identity)
                    let observed = try await IOSNodeChainExecutionControl.observe(source: source,
                        send: { try await IOSSpeedLabTunnel.sendOrdered(connection, data: $0) }, current: {
                            guard self.iosConnectGeneration == generation, !self.userDisconnectInProgress,
                                  connection.status == .connected, connection.connectedDate == connectedAt,
                                  let now = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
                                  NSDictionary(dictionary: now).isEqual(to: configuration) else { throw CancellationError() }
                        })
                    if IOSSpeedLabContext.owner == nil, !iosSpeedLabOwnership.active {
                        try IOSNodeChainExecutionLastStore.record(observed.last)
                    }
                    orderedExecutionObservation = (identity, source.requested, observed.selected)
                }
                activeEngine = engine; activeRawProfile = raw; activeSessionIdentity = identity
                activePairedExitIP = publicExit; connected = true
            } else {
                connected = false; activeSessionIdentity = nil
            }
        } catch {
            guard !userDisconnectInProgress else { return }
            guard iosConnectGeneration == generation else { return }
            // Failure to read preferences is UNKNOWN, not proof that the VPN is
            // down. Lock mutations and invalidate measurements until readback.
            activeSessionIdentity = nil
            connected = false
            tunnelTransitioning = true
            message = "Tunnel status is unverified: \(error.localizedDescription)"
        }
    }

    func disconnect() {
        guard iosSpeedLabOwnership.admit(.disconnect) else { return }
        multihopProgressGeneration = UUID(); multihopProgressText = ""
        guard !userDisconnectInProgress else { return }
        iosConnectGeneration = UUID(); iosStrategyTaskActive = false; iosStrategyStatus = nil
        userDisconnectInProgress = true
        tunnelTransitioning = true
        activeSessionIdentity = nil
        message = "Disconnecting…"
        Task { await completeUserDisconnect() }
    }

    private func completeUserDisconnect() async {
        defer { userDisconnectInProgress = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
            }
            let active = try IOSManagedAppRouting.activeManager(managers)
            let personal = managers.filter { $0.routingMethod != .sourceApplication }
            guard active != nil || personal.count <= 1 else { throw CancellationError() }
            if let manager = active ?? personal.first {
                let managed = manager.routingMethod == .sourceApplication
                var persistenceError: Error?
                do {
                    if managed {
                        guard !manager.isOnDemandEnabled else { throw IOSRuntimeSelectionError.unsupportedMode("Device management controls reconnection when an assigned app is active.") }
                    } else {
                        manager.isOnDemandEnabled = false
                        manager.onDemandRules = []
                        try await manager.saveToPreferences()
                    }
                    try await manager.loadFromPreferences()
                    guard !manager.isOnDemandEnabled, managed || (manager.onDemandRules ?? []).isEmpty else {
                        throw IOSRuntimeSelectionError.unsupportedMode("On-demand reconnect was not disabled by preference readback.")
                    }
                } catch { persistenceError = error }
                // Even when persistence fails, attempt to stop our own current
                // connection. Never stop a different provider or report success
                // while a saved on-demand policy could immediately reconnect.
                guard (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel" else {
                    throw IOSRuntimeSelectionError.unsupportedMode("VPN manager ownership changed during disconnect.")
                }
                manager.connection.stopVPNTunnel()
                for _ in 0..<24 {
                    if manager.connection.status == .disconnected || manager.connection.status == .invalid { break }
                    try await Task.sleep(for: .milliseconds(150))
                }
                if let persistenceError { throw persistenceError }
                try await manager.loadFromPreferences()
                guard (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel",
                      !manager.isOnDemandEnabled, managed || (manager.onDemandRules ?? []).isEmpty,
                      manager.connection.status == .disconnected || manager.connection.status == .invalid else {
                    throw IOSRuntimeSelectionError.unsupportedMode("The owned VPN session did not finish a verified stop.")
                }
            }
            connected = false
            activeSessionIdentity = nil
            activeEngine = "none"
            activeRawProfile = ""
            tunnelTransitioning = false
            message = "Disconnected"
        } catch {
            // Unknown teardown is not Disconnected. Keep mutations locked and
            // invalidate Speed Lab/forwarding identity until fresh system status.
            activeSessionIdentity = nil
            tunnelTransitioning = true
            message = "Disconnect is unverified: \(error.localizedDescription)"
        }
    }

}

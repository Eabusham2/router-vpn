import Foundation

struct IOSSpeedLabRunRequest: Hashable {
    enum Scope: String, CaseIterable, Identifiable {
        case current
        case temporary
        var id: String { rawValue }
    }

    enum Topology: String, CaseIterable, Identifiable {
        case systemDirect = "system-direct"
        case router
        case external
        case multihop
        var id: String { rawValue }
    }

    var scope: Scope = .current
    var topology: Topology = .systemDirect
    var nodeID: String = ""
    var mode: String = "smart-auto"
    var customLayers: [String] = []
    var customTransports: [String] = []
    var requireEncrypted = false
    var requireObfuscation = false
    var duration: IOSSpeedLabDuration = .automatic
}

struct IOSSpeedLabRunResult: Hashable {
    let path: String
    let temporary: Bool
    let measurement: IOSSpeedLabMeasurement

    var detail: String { "Path: \(path)\n\(measurement.detailedSummary)" }
}

@MainActor
final class IOSSpeedLabRunner: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var progress = "Ready"
    @Published private(set) var lastResult: IOSSpeedLabRunResult?
    @Published private(set) var lastError = ""
    private var activeTask: Task<IOSSpeedLabRunResult, Error>?

    private struct ModelSnapshot {
        let bundleData: Data?
        let selectedLogicalMode: String
        let selectedMode: String
        let auto: Bool
        let message: String
    }

    private struct PathToken: Equatable {
        let connected: Bool
        let nodeID: String
        let engine: String
        let rawProfile: String
        let transitioning: Bool
        let sessionIdentity: IOSSessionIdentity?
    }

    @MainActor private final class ReturnedOwner {
        let generation: UUID
        let path: PathToken
        init(_ generation: UUID, _ path: PathToken) { self.generation = generation; self.path = path }
    }

    func run(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel) async {
        guard !running else { lastError = "Another Speed Lab test is already running."; return }
        if !request.customTransports.isEmpty {
            guard request.scope == .temporary, request.topology == .router, request.mode == "custom", request.customLayers.isEmpty else { lastError="Ordered CUSTOM is a separate temporary Router graph."; return }
            do { _=try IOSOrderedCustom.validate(request.customTransports) } catch { lastError=error.localizedDescription;return }
        }
        running = true
        lastError = ""
        lastResult = nil
        defer { activeTask = nil; running = false }
        let worker = Task { @MainActor in
            switch request.scope {
            case .current:
                return try await IOSMTUControl.withHold(model: model) {
                    try await self.runCurrent(request, model: model)
                }
            case .temporary:
                return try await self.runTemporary(request, model: model)
            }
        }
        activeTask = worker
        do {
            let result = try await withTaskCancellationHandler { try await worker.value } onCancel: { worker.cancel() }
            try Task.checkCancellation()
            lastResult = result
            progress = "Complete"
        } catch is CancellationError {
            lastError = "Speed Lab was cancelled because the tested path changed."
            progress = "Cancelled"
        } catch {
            lastError = error.localizedDescription
            progress = "Failed"
        }
    }

    func cancel() {
        guard running else { return }
        progress = "Cancelling measurements and restoring the captured path…"
        activeTask?.cancel()
    }

    /// Other measurements use the same captured native owner, durable recovery
    /// and checked restoration as Speed Lab. The caller supplies actual work;
    /// no synthetic throughput result is created for a latency-only operation.
    func withTemporaryProvedPath<Value: Sendable>(model: RouterVPNModel,
        borrowing borrowedOwner: UUID? = nil, lease borrowedLease: String? = nil,
        onSuperseded: @escaping () -> Void,
        validateBeforeStart: @MainActor () throws -> Void,
        validateOriginal: @MainActor (IOSSpeedLabTunnel) throws -> Void = { _ in },
        didRestore: @escaping @MainActor () throws -> Void = {},
        retainOnSuccess: Bool = false,
        adoptionCommitted: (@MainActor () -> Bool)? = nil,
        retireAdoption: (@MainActor () async throws -> Void)? = nil,
        prepare: @escaping @MainActor () async throws -> Void,
        measure: @escaping @MainActor () async throws -> Value) async throws -> Value {
        await model.refreshTunnelStatus()
        try Task.checkCancellation()
        guard !model.tunnelTransitioning else { throw error("Wait for the current VPN transition before measuring a temporary path.") }
        try validateBeforeStart()
        let owner: UUID
        if let borrowedOwner {
            guard IOSSpeedLabContext.owner == borrowedOwner, let borrowedLease, !borrowedLease.isEmpty,
                  IOSMTUMeasurementGate.current == borrowedLease else { throw CancellationError() }
            try model.iosSpeedLabOwnership.require(borrowedOwner)
            guard !retainOnSuccess || adoptionCommitted != nil else { throw CancellationError() }
            owner = borrowedOwner
        } else {
            guard borrowedLease == nil, !retainOnSuccess else { throw CancellationError() }
            owner = try model.iosSpeedLabOwnership.begin {
                model.iosConnectGeneration = UUID()
                model.iosStrategyTaskActive = false
                onSuperseded()
            }
        }
        defer { if borrowedOwner == nil { model.iosSpeedLabOwnership.finish(owner) } }
        let snapshot = ModelSnapshot(bundleData: try model.bundle.map { try JSONEncoder().encode($0) },
            selectedLogicalMode: model.selectedLogicalMode, selectedMode: model.selectedMode,
            auto: model.auto, message: model.message)
        return try await IOSSpeedLabContext.$owner.withValue(owner) {
            let original = try await IOSSpeedLabTunnel.capture(model: model, owner: owner)
            try validateOriginal(original)
            if borrowedOwner != nil { try validateBeforeStart() }
            let originalToken = pathToken(model)
            let operation: @MainActor () async throws -> Value = { [self] in
                try model.iosSpeedLabOwnership.require(owner)
                guard pathToken(model) == originalToken else { throw CancellationError() }
                try IOSSpeedLabPersistenceJournal.begin(owner: owner)
                let outcome: Result<Value, Error>
                do {
                    try await Task { @MainActor in try await original.stopOriginal(model: model, owner: owner) }.value
                    try model.iosSpeedLabOwnership.require(owner)
                    try Task.checkCancellation()
                    try await prepare()
                    try model.iosSpeedLabOwnership.require(owner)
                    try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                    await model.refreshTunnelStatus()
                    let token = pathToken(model)
                    guard token.connected, token.sessionIdentity != nil, !token.transitioning else {
                        throw error("The temporary VPN did not prove its captured path.")
                    }
                    let value = try await guardedPathOperation(model: model, token: token,
                        committed: { retainOnSuccess && adoptionCommitted?() == true }, operation: measure)
                    if !retainOnSuccess {
                        try Task.checkCancellation()
                        try model.iosSpeedLabOwnership.require(owner)
                    }
                    outcome = .success(value)
                } catch { outcome = .failure(error) }
                // Only the explicit final-adoption callback may durably end
                // the recovery journal. Cancellation after that commit must
                // not undo the user's new selection or stop its proved path.
                if retainOnSuccess, adoptionCommitted?() == true { return try outcome.get() }
                // Join uncancelled retirement before releasing the MTU hold or
                // returning a result, including when the caller was cancelled.
                let returned = try await Task { @MainActor in
                    var captured: ReturnedOwner?
                    try await restore(snapshot, original: original, model: model, owner: owner,
                                      retireAdoption: retireAdoption, captureReturnedOwner: {
                        captured = ReturnedOwner(model.iosConnectGeneration, self.pathToken(model))
                    })
                    guard let captured else { throw CancellationError() }
                    return captured
                }.value
                try Task.checkCancellation()
                try model.iosSpeedLabOwnership.require(owner)
                guard model.iosConnectGeneration == returned.generation, pathToken(model) == returned.path else { throw CancellationError() }
                try didRestore()
                if retainOnSuccess, case .success = outcome {
                    throw error("The measured winner was not durably adopted; the original connection was restored.")
                }
                return try outcome.get()
            }
            if let borrowedLease {
                try await IOSMTUControl.holdCurrent(model, request: borrowedLease)
                guard IOSMTUMeasurementGate.current == borrowedLease else { throw CancellationError() }
                return try await operation()
            }
            return try await IOSMTUControl.withHold(model: model, operation: operation)
        }
    }

    private func guardedPathOperation<Value: Sendable>(model: RouterVPNModel, token: PathToken,
        committed: @escaping @MainActor () -> Bool = { false },
        operation: @escaping @MainActor () async throws -> Value) async throws -> Value {
        guard IOSMTUMeasurementGate.held else { throw error("MTU measurement lease is missing") }
        try await IOSMTUControl.holdCurrent(model, request: IOSMTUMeasurementGate.current)
        guard pathToken(model) == token else { throw CancellationError() }
        let worker = Task { @MainActor in try await operation() }
        let watcher = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(100))
                if Task.isCancelled { return }
                await model.refreshTunnelStatus()
                if self.pathToken(model) != token { worker.cancel(); return }
            }
        }
        do {
            let result = try await withTaskCancellationHandler { try await worker.value } onCancel: {
                worker.cancel(); watcher.cancel()
            }
            watcher.cancel(); _ = await watcher.result
            if committed() { return result }
            await model.refreshTunnelStatus()
            try Task.checkCancellation()
            guard pathToken(model) == token else { throw CancellationError() }
            return result
        } catch {
            worker.cancel(); watcher.cancel()
            _ = await worker.result; _ = await watcher.result
            throw error
        }
    }

    private func runCurrent(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel) async throws -> IOSSpeedLabRunResult {
        await model.refreshTunnelStatus()
        guard !model.tunnelTransitioning else { throw error("Wait for the VPN transition to finish before testing the current path.") }
        let token = pathToken(model)
        guard !token.connected || token.sessionIdentity != nil else {
            throw error("Current VPN session identity could not be verified.")
        }
        let path: String
        if token.connected {
            let node = model.selectedNodeProfile
            path = "Current VPN • \(node?.name ?? token.nodeID) • \(model.selectedLogicalMode) • \(token.engine) / \(token.rawProfile)"
        } else {
            path = "Current system direct • AI-Board-VPN disconnected"
        }
        progress = token.connected ? "Measuring current proven VPN path…" : "Measuring current system-direct path…"
        let measurement = try await guardedMeasurement(request.duration, model: model, token: token)
        return IOSSpeedLabRunResult(path: path, temporary: false, measurement: measurement)
    }

    private func runTemporary(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel) async throws -> IOSSpeedLabRunResult {
        await model.refreshTunnelStatus()
        try Task.checkCancellation()
        guard !model.tunnelTransitioning else { throw error("Wait for the current VPN transition before a temporary Speed Lab test.") }
        let owner = try model.iosSpeedLabOwnership.begin { [weak self, weak model] in
            model?.iosConnectGeneration = UUID()
            model?.iosStrategyTaskActive = false
            self?.activeTask?.cancel()
        }
        defer { model.iosSpeedLabOwnership.finish(owner) }
        let snapshot = ModelSnapshot(
            bundleData: try model.bundle.map { try JSONEncoder().encode($0) },
            selectedLogicalMode: model.selectedLogicalMode,
            selectedMode: model.selectedMode,
            auto: model.auto,
            message: model.message
        )
        // Capture before MTU quiescence; a reconnected session with identical
        // node/mode labels is a different owner and cannot be restored by this test.
        return try await IOSSpeedLabContext.$owner.withValue(owner) {
            let original = try await IOSSpeedLabTunnel.capture(model: model, owner: owner)
            let originalToken = pathToken(model)
            return try await IOSMTUControl.withHold(model: model) {
                try model.iosSpeedLabOwnership.require(owner)
                guard pathToken(model) == originalToken else { throw CancellationError() }
                return try await runTemporaryHeld(request, model: model, owner: owner, snapshot: snapshot, original: original)
            }
        }
    }

    private func runTemporaryHeld(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel, owner: UUID,
                                  snapshot: ModelSnapshot, original: IOSSpeedLabTunnel) async throws -> IOSSpeedLabRunResult {
        try IOSSpeedLabPersistenceJournal.begin(owner: owner)
        var path = ""
        let outcome: Result<IOSSpeedLabRunResult, Error>
        do {
            try Task.checkCancellation()
            progress = "Pausing the exact original VPN path…"
            // This stop must drain even when Cancel arrives during teardown.
            // A newer user action is still checked inside every native boundary.
            try await Task { @MainActor in try await original.stopOriginal(model: model, owner: owner) }.value
            try model.iosSpeedLabOwnership.require(owner)
            try Task.checkCancellation()
            switch request.topology {
            case .systemDirect:
                path = "Temporary system direct • AI-Board-VPN disconnected"
            case .multihop:
                guard !request.nodeID.isEmpty else { throw error("Choose an exit with a saved multihop graph.") }
                model.selectNode(request.nodeID)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                guard let selected = model.selectedNodeProfile, selected.id == request.nodeID,
                      selected.multihopEnabled == true, let saved = model.bundle else {
                    throw error("Save an entry/exit graph in Multihop before testing it temporarily.")
                }
                let external = selected.normalizedNodeKind == "external"
                if external && !model.selectedExternalSupportedOnIOS {
                    throw error("The saved external graph's transport is unavailable in this build.")
                }
                _ = try model.iosMultihopEntryBundle(for: saved)
                progress = "Proving temporary entry and exit through the owned PacketTunnel…"
                try Task.checkCancellation()
                if external { await model.connectSelectedExternal() }
                else { await model.connect() }
                try model.iosSpeedLabOwnership.require(owner)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                try Task.checkCancellation()
                guard model.connected, model.activeEngine == (external ? "external-libbox" : "multihop-libbox") else {
                    throw error("Temporary multihop failed both-node path proof: \(model.message)")
                }
                path = "Temporary multihop • \(selected.multihopEntryID ?? "") / \(selected.multihopEntryMode ?? "wg") → \(selected.id) • \(selected.multihopExecution ?? "local") • \(model.activeRawProfile)"
            case .router:
                guard !request.nodeID.isEmpty else { throw error("Choose a AI-Board-VPN node for the temporary test.") }
                model.selectNode(request.nodeID)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                try applyTemporaryAutoRequirements(request, model: model)
                guard let selected = model.selectedNodeProfile, selected.id == request.nodeID, selected.normalizedNodeKind == "router-vpn" else {
                    throw error("The requested temporary AI-Board-VPN node could not be selected.")
                }
                guard selected.multihopEnabled != true else {
                    throw error("This node has multihop enabled; choose the Multihop topology to test its saved graph.")
                }
                progress = "Starting temporary AI-Board-VPN path…"
                try await connectTemporaryRouter(request, model: model)
                try model.iosSpeedLabOwnership.require(owner)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                let filters = "encrypted=\(request.requireEncrypted ? "required" : "off") • obfuscation=\(request.requireObfuscation ? "required" : "off")"
                let chosen = request.mode == "custom" ? request.customTransports.joined(separator: " → ") : request.mode
                path = "Temporary AI-Board-VPN • \(selected.name) • \(chosen) • \(filters) • \(model.activeEngine) / \(model.activeRawProfile)"
            case .external:
                guard !request.nodeID.isEmpty else { throw error("Choose an external node for the temporary test.") }
                model.selectNode(request.nodeID)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                guard let selected = model.selectedNodeProfile, selected.id == request.nodeID, selected.normalizedNodeKind == "external" else {
                    throw error("The requested temporary external node could not be selected.")
                }
                guard selected.multihopEnabled != true else {
                    throw error("This external node has multihop enabled; choose Multihop to test its captured entry and exit.")
                }
                guard model.selectedExternalSupportedOnIOS else {
                    throw error("That external transport is unavailable in this build.")
                }
                progress = "Starting temporary external \(model.selectedExternalProtocol) exit…"
                await model.connectSelectedExternal()
                try model.iosSpeedLabOwnership.require(owner)
                try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
                try Task.checkCancellation()
                guard model.connected else { throw error("Temporary external path failed selected exit proof: \(model.message)") }
                path = "Temporary external direct • \(selected.name) • \(model.selectedExternalProtocol)"
            }

            await model.refreshTunnelStatus()
            try model.iosSpeedLabOwnership.require(owner)
            try Task.checkCancellation()
            let token = pathToken(model)
            if request.topology == .systemDirect {
                guard !token.connected else { throw error("AI-Board-VPN connected while the system-direct test was being prepared.") }
            } else {
                guard token.connected, token.sessionIdentity != nil, !token.transitioning else {
                    throw error("Temporary VPN path/session is not verified after proof.")
                }
            }
            progress = "Running idle, download-loaded and upload-loaded measurements…"
            let measurement = try await guardedMeasurement(request.duration, model: model, token: token)
            try Task.checkCancellation()
            try model.iosSpeedLabOwnership.require(owner)
            outcome = .success(IOSSpeedLabRunResult(path: path, temporary: true, measurement: measurement))
        } catch { outcome = .failure(error) }
        do {
            // Cleanup has its own uncancelled task and is joined. The UI worker
            // retains its MTU lease until HTTP work, native teardown and the
            // original path's fresh proof have actually completed.
            try await Task { @MainActor in
                try await restore(snapshot, original: original, model: model, owner: owner)
            }.value
        } catch {
            let failure = (try? outcome.get()).map { _ in "Measurement completed" } ?? "Measurement was cancelled or failed"
            throw self.error("\(failure); temporary-path cleanup failed: \(error.localizedDescription). Recovery journal retained for next launch.")
        }
        try Task.checkCancellation()
        try model.iosSpeedLabOwnership.require(owner)
        return try outcome.get()
    }

    private func applyTemporaryAutoRequirements(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel) throws {
        guard var current = model.bundle, current.selectedRouterID == request.nodeID,
              current.routerProfiles.filter({ $0.id == current.selectedRouterID }).count == 1,
              let index = current.routerProfiles.firstIndex(where: { $0.id == current.selectedRouterID }) else {
            throw error("Temporary Speed Lab Router node has no mutable profile.")
        }
        guard current.routerProfiles[index].normalizedNodeKind == "router-vpn" else {
            throw error("AUTO requirement overrides apply only to AI-Board-VPN nodes.")
        }
        current.routerProfiles[index].customTransports = nil
        current.routerProfiles[index].customLayers = nil
        current.routerProfiles[index].autoRequireEncrypted = request.requireEncrypted
        current.routerProfiles[index].autoRequireObfuscation = request.requireObfuscation
        try model.importBundle(JSONEncoder().encode(current))
        try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
    }

    private func connectTemporaryRouter(_ request: IOSSpeedLabRunRequest, model: RouterVPNModel) async throws {
        switch request.mode.lowercased() {
        case "smart-auto":
            await model.runIOSSmartAuto()
        case "auto":
            model.auto = true
            await model.connect()
        case "custom":
            guard request.customLayers.isEmpty else { throw error("Ordered CUSTOM cannot use legacy layers.") }
            let units=try IOSOrderedCustom.validate(request.customTransports)
            await model.runIOSOrderedCustom(transports: units)
        case "custom-legacy":
            guard request.customTransports.isEmpty, !request.customLayers.isEmpty else { throw error("Legacy CUSTOM Speed Lab requires saved layers only.") }
            await model.runIOSCustom(layers: request.customLayers)
        default:
            model.auto = false
            model.selectedLogicalMode = request.mode
            model.selectedMode = request.mode
            await model.connect()
        }
        guard model.connected else { throw error("Temporary AI-Board-VPN path did not pass selected-node proof: \(model.message)") }
    }

    /// SMART borrows the same guarded HTTP/MTU path; it creates no provider-side probes.
    func measureSmart(model: RouterVPNModel, owner: UUID, expected: IOSSessionIdentity,
                      route: IOSStrategyMeasurementRoute,
                      validate: @escaping @MainActor () throws -> Void) async throws -> IOSSpeedLabMeasurement {
        try validate(); try model.iosSpeedLabOwnership.require(owner)
        guard !running, model.connected, !model.tunnelTransitioning,
              model.activeSessionIdentity == expected else { throw CancellationError() }
        return try await IOSMTUControl.withHold(model: model) {
            try validate(); try model.iosSpeedLabOwnership.require(owner)
            let captured = pathToken(model)
            guard captured.connected, !captured.transitioning, captured.sessionIdentity == expected else { throw CancellationError() }
            let duration = try IOSSpeedLabDuration.normalized(mode: .custom, minSeconds: 2, maxSeconds: 2)
            let monitor = IOSSpeedLabRouteMonitor()
            let admission = IOSSpeedLabRouteAdmission(route: route, monitor: monitor)
            do {
                let measured = try await IOSSpeedLabRouteContext.$admission.withValue(admission) {
                    try await guardedMeasurement(duration, model: model, token: captured, extraCurrent: {
                        (try? validate()) != nil && model.iosStrategyStatus?.appMeasurementRoute == route
                    })
                }
                await monitor.drain()
                await model.refreshTunnelStatus()
                try validate(); try model.iosSpeedLabOwnership.require(owner)
                guard !monitor.failed, pathToken(model) == captured,
                      model.iosStrategyStatus?.appMeasurementRoute == route else { throw IOSSpeedLabRouteMonitor.failure() }
                return measured
            } catch {
                let cleanup = Task { await monitor.drain() }
                await cleanup.value
                if monitor.failed { throw IOSSpeedLabRouteMonitor.failure() }
                throw error
            }
        }
    }

    private func guardedMeasurement(_ duration: IOSSpeedLabDuration, model: RouterVPNModel, token: PathToken,
                                    extraCurrent: (@MainActor () -> Bool)? = nil) async throws -> IOSSpeedLabMeasurement {
        guard IOSMTUMeasurementGate.held else { throw error("MTU measurement lease is missing") }
        try await IOSMTUControl.holdCurrent(model, request: IOSMTUMeasurementGate.current)
        if extraCurrent != nil { await model.refreshTunnelStatus() }
        guard pathToken(model) == token, extraCurrent?() != false else { throw CancellationError() }
        let measurementTask = Task { try await IOSSpeedLabEngine.run(duration: duration) }
        let watcher = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(300))
                if Task.isCancelled { return }
                await model.refreshTunnelStatus()
                if self.pathToken(model) != token || extraCurrent?() == false {
                    measurementTask.cancel()
                    return
                }
            }
        }
        do {
            let value = try await withTaskCancellationHandler {
                try await measurementTask.value
            } onCancel: {
                measurementTask.cancel()
                watcher.cancel()
            }
            watcher.cancel()
            _ = await watcher.result
            await model.refreshTunnelStatus()
            try Task.checkCancellation()
            guard pathToken(model) == token, extraCurrent?() != false else { throw CancellationError() }
            return value
        } catch {
            watcher.cancel()
            _ = await watcher.result
            throw error
        }
    }

    private func restore(_ snapshot: ModelSnapshot, original: IOSSpeedLabTunnel,
                         model: RouterVPNModel, owner: UUID,
                         retireAdoption: (@MainActor () async throws -> Void)? = nil,
                         captureReturnedOwner: (@MainActor () throws -> Void)? = nil) async throws {
        progress = "Draining the temporary path and restoring the original selection…"
        while true {
            if model.iosSpeedLabOwnership.userDisconnected(owner) {
                await model.refreshTunnelStatus()
                if !model.connected && !model.tunnelTransitioning && !model.iosUserDisconnectInProgress { break }
                // Disconnect can outlive the ordinary native stop timeout.
                // This uncancelled cleanup task retains the lease until the
                // actual captured stop finishes; Cancel is never fake drain.
                progress = "Waiting for your Disconnect to finish before releasing the measurement hold…"
            } else {
                do {
                    try await retireAdoption?()
                    try await IOSSpeedLabTunnel.stopTemporary(model: model, owner: owner)
                    break
                } catch {
                    if model.iosSpeedLabOwnership.userDisconnected(owner) { continue }
                    guard IOSSpeedLabTunnel.retirementPending(error) else { throw error }
                    progress = "Waiting for the captured temporary VPN to finish shutdown; Disconnect remains available…"
                }
            }
            guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() }
            try await Task.sleep(for: .milliseconds(150))
        }
        guard model.iosSpeedLabOwnership.mayRestoreSelection(owner) else {
            // Newer node/profile/connection intent owns persistence. The
            // original journal must not overwrite that user's selected state.
            try IOSSpeedLabPersistenceJournal.abandon()
            return
        }
        try IOSSpeedLabContext.$restoringSelection.withValue(true) {
            try model.restoreIOSSpeedLabBundle(snapshot.bundleData)
        }
        try IOSSpeedLabPersistenceJournal.reassertOriginalPersistentState()
        var reconnect = model.iosSpeedLabOwnership.current(owner)
        var restoredIdentity: IOSSessionIdentity?
        var restoredGeneration: UUID?
        // Swift 6.1 does not infer Sendable for an actor-isolated local
        // function reference. Keep this callback explicitly on the same actor.
        let captureNative: @MainActor @Sendable (IOSSessionIdentity?, UUID) throws -> Void = { identity, generation in
            guard model.iosConnectGeneration == generation, model.activeSessionIdentity == identity,
                  model.connected == (identity != nil), !model.tunnelTransitioning else { throw CancellationError() }
            restoredIdentity = identity; restoredGeneration = generation
        }
        @MainActor func requireNative() throws {
            guard let restoredGeneration, model.iosConnectGeneration == restoredGeneration,
                  model.activeSessionIdentity == restoredIdentity, model.connected == (restoredIdentity != nil),
                  !model.tunnelTransitioning else { throw CancellationError() }
        }
        progress = reconnect && original.identity != nil ? "Re-proving the exact original VPN runtime…" : "Restoring the saved selection; staying disconnected…"
        do { try await original.restore(model: model, owner: owner, reconnect: reconnect, captureRestoredOwner: captureNative) }
        catch {
            guard model.iosSpeedLabOwnership.userDisconnected(owner) else { throw error }
            // Disconnect may arrive during the original's fresh proof or
            // reconnect-rule save. Join that stop, then confirm the captured
            // original preferences with On Demand disabled.
            while true {
                await model.refreshTunnelStatus()
                if !model.connected && !model.tunnelTransitioning && !model.iosUserDisconnectInProgress { break }
                try await Task.sleep(for: .milliseconds(100))
            }
            guard model.iosSpeedLabOwnership.mayRestoreSelection(owner) else { throw CancellationError() }
            reconnect = false
            try await original.restore(model: model, owner: owner, reconnect: false, captureRestoredOwner: captureNative)
        }
        guard model.iosSpeedLabOwnership.mayRestoreSelection(owner) else { throw CancellationError() }
        try requireNative()
        model.selectedLogicalMode = snapshot.selectedLogicalMode
        model.selectedMode = snapshot.selectedMode
        model.auto = snapshot.auto
        model.message = reconnect ? snapshot.message : "Disconnected • original Speed Lab selection restored"
        try IOSSpeedLabPersistenceJournal.finish()
        try requireNative()
        try captureReturnedOwner?()
    }

    private func pathToken(_ model: RouterVPNModel) -> PathToken {
        PathToken(
            connected: model.connected,
            nodeID: model.connected ? (model.selectedNodeProfile?.id ?? "") : "",
            engine: model.connected ? model.activeEngine : "none",
            rawProfile: model.connected ? model.activeRawProfile : "",
            transitioning: model.tunnelTransitioning,
            sessionIdentity: model.connected ? model.activeSessionIdentity : nil
        )
    }

    private func error(_ message: String) -> NSError {
        NSError(domain: "RouterVPN.SpeedLab", code: 20, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

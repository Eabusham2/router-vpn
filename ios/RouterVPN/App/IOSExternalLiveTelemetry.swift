import Combine
import Foundation
@preconcurrency import NetworkExtension

/// Read-only live responses on each captured prefix. This owner survives
/// sheet dismissal through native drain; it never changes or reconnects a node.
@MainActor final class IOSExternalLiveTelemetry: ObservableObject {
    static let shared = IOSExternalLiveTelemetry()
    @Published private(set) var milliseconds: Double?
    private var hopMilliseconds: [String: Double] = [:]
    @Published private(set) var running = false
    @Published private(set) var progress = ""
    private var transaction: IOSHopMeasurementTransaction?
    private var worker: Task<Double, Error>?
    private var generation: UInt64 = 0
    private var receipt: IOSDNSMeasurementCapture?
    private var legacyReceipt: IOSCurrentTelemetryCapture?
    private var receiptSource: Data?
    private var receiptAt: TimeInterval = 0
    private var lastRefresh: TimeInterval = -.infinity
    private var performanceVisible = false
    private var backgroundRefresh = false

    private static func legacyPairPath(_ model: RouterVPNModel) -> [IOSNodePathPoint]? {
        guard let identity = model.activeSessionIdentity, identity.engine == "multihop-libbox",
              identity.nodeChainSource == nil, identity.nodeChainExecutionSource == nil,
              let path = model.iosVisibleMapPath, path.count == 2, path.last?.kind == "router-vpn" else { return nil }
        return path
    }

    static func supported(_ model: RouterVPNModel) -> Bool {
        model.connected && !model.tunnelTransitioning && !model.iosCandidateTesting &&
            (IOSNodeChainPresentation.active(model.activeSessionIdentity) != nil || legacyPairPath(model) != nil ||
             (model.activeEngine == "external-libbox" && model.unifiedSelectedProfile?.normalizedNodeKind == "external"))
    }

    func showPerformance(_ visible: Bool) {
        performanceVisible = visible
        if !visible || backgroundRefresh { cancel() }
    }

    func cancel() {
        generation &+= 1
        transaction?.cancel(); worker?.cancel()
        if running { progress = "Cancelling live responses and waiting for the original native workers…" }
    }

    private func clear() { milliseconds = nil; hopMilliseconds = [:]; receipt = nil; legacyReceipt = nil; receiptSource = nil; receiptAt = 0 }

    func currentMilliseconds(model: RouterVPNModel) -> Double? {
        guard let receipt, let source = receiptSource, Self.supported(model),
              ProcessInfo.processInfo.systemUptime - receiptAt < 15,
              (try? receipt.requireCurrent(model: model)) != nil,
              Self.storedCurrent(node: receipt.nodeID, source: source, model: model) else { return nil }
        if let legacyReceipt, (try? legacyReceipt.requireCurrent(model)) == nil { return nil }
        return milliseconds
    }

    func currentHopMilliseconds(model: RouterVPNModel) -> [String: Double] {
        currentMilliseconds(model: model) == nil ? [:] : hopMilliseconds
    }

    func invalidate(model: RouterVPNModel) {
        if currentMilliseconds(model: model) == nil { clear() }
    }

    func refresh(model: RouterVPNModel) async {
        invalidate(model: model)
        let now = ProcessInfo.processInfo.systemUptime
        guard !performanceVisible, !running, Self.supported(model), !model.iosSpeedLabOwnership.active,
              !IOSMTUMeasurementGate.held, now - lastRefresh >= 5 else { return }
        lastRefresh = now; backgroundRefresh = true
        defer { backgroundRefresh = false }
        do { _ = try await measure(model: model) }
        catch { clear() }
    }

    func measure(model: RouterVPNModel) async throws -> Double {
        try Task.checkCancellation()
        guard !running, Self.supported(model), !model.iosSpeedLabOwnership.active, !IOSMTUMeasurementGate.held else {
            throw IOSTelemetryProtocol.issue("Wait for the current measurement and its native cleanup before measuring the path.")
        }
        let round = generation
        var capture = try IOSDNSMeasurementCapture(model: model)
        guard let stored = IOSNodeBundleStore.shared.bundleData(containing: capture.nodeID, current: model.persistedNodeBundle) else {
            throw CancellationError()
        }
        let ordered = capture.identity.selectedMeasurementSource.flatMap { $0.externalFinal ? $0 : nil }
        let local = capture.identity.localPublicResponseSource
        let legacyPath = Self.legacyPairPath(model)
        let orderedPath = IOSNodeChainPresentation.active(capture.identity) ?? legacyPath
        let responsePath = orderedPath ?? model.iosVisibleMapPath
        let pairSource: IOSMultihopExecution.Source?
        if legacyPath != nil, let entry = capture.identity.entryBundleData {
            pairSource = try IOSMultihopExecution.Source(configuration: ["engine": capture.identity.engine,
                "bundle": capture.identity.bundleData, "entryBundle": entry, "mode": capture.identity.rawProfile],
                digest: RouterVPNModel.iosStrategyDigest)
        } else { pairSource = nil }
        let privateSource = capture.identity.privateResponseSource
        let requested = try pairSource?.requested ?? privateSource?.requested ?? ordered?.requested ?? (orderedPath != nil ? "local" : IOSExternalNodeStatistics.requestedExecution(node: capture.nodeID, bundle: capture.identity.bundleData))
        running = true; progress = "Measuring three live responses through each proved prefix…"
        defer { running = false; transaction = nil; worker = nil }
        let task = Task { @MainActor [self] in
            let network = try await IOSViaEntryNetwork.shared.snapshot()
            capture.network = network
            try Task.checkCancellation(); try capture.requireCurrent(model: model)
            let legacy: IOSCurrentTelemetryCapture?
            if let legacyPath {
                guard Self.legacyPairPath(model) == legacyPath else { throw CancellationError() }
                let pair = try IOSCurrentTelemetryCapture(model: model, network: network)
                guard pair.source.identity == capture.identity else { throw CancellationError() }
                legacy = pair
            } else { legacy = nil }
            guard generation == round, !model.iosSpeedLabOwnership.active, !IOSMTUMeasurementGate.held,
                  Self.storedCurrent(node: capture.nodeID, source: stored, model: model) else { throw CancellationError() }
            let captured = capture
            let owner = try model.iosSpeedLabOwnership.begin { [weak self] in self?.cancel() }
            defer { model.iosSpeedLabOwnership.finish(owner) }
            let (value, measuredHops) = try await IOSSpeedLabContext.$owner.withValue(owner) {
                try await IOSMTUControl.withHold(model: model, idleOnly: true) {
                    try Task.checkCancellation(); try captured.requireCurrent(model: model)
                    try model.iosSpeedLabOwnership.require(owner)
                    let binding = try await IOSMTUControl.capture(model)
                    try captured.requireCurrent(model: model)
                    guard binding.identity == captured.identity, let network = captured.network else { throw CancellationError() }
                    let id = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
                    let data = try await IOSMTUControl.send(binding.connection, operation: "hop-measure-info", request: id, session: "")
                    let initial = try IOSHopMeasurementBinding.decode(data, request: id, mtuSession: binding.session)
                    func pairExecution() async throws -> IOSMultihopExecution.Capture? {
                        guard let pairSource else { return nil }
                        let data = try await IOSMTUControl.send(binding.connection, operation: "speed-lab-execution", request: id, session: "")
                        let receipt = try IOSMultihopExecution.Capture.decode(data, source: pairSource, request: id)
                        guard receipt.sessionID == initial.session_id else { throw CancellationError() }
                        return receipt
                    }
                    let originalPair = try await pairExecution()
                    let path: IOSExternalNodeStatistics.PathReceipt?
                    if legacy != nil {
                        guard originalPair != nil else { throw CancellationError() }
                        try legacy?.requireCurrent(model)
                        guard initial.node_id == nil, initial.execution == nil, initial.ordered_execution == nil,
                              initial.private_response == nil, initial.local_public_final == nil else { throw CancellationError() }
                        path = nil
                    } else if let local {
                        guard initial.node_id == nil, initial.execution == nil, initial.ordered_execution == nil, let binding = initial.local_public_final,
                              binding.source_sha256 == local.source, binding.config_sha256 == local.config else { throw CancellationError() }
                        path = nil
                    } else if let ordered {
                        guard initial.node_id == nil, initial.execution == nil, initial.local_public_final == nil, let execution = initial.ordered_execution, execution.source_sha256 == ordered.source,
                              execution.config_sha256 == ordered.config, execution.requested == requested,
                              execution.nodes == ordered.ids.count, ["local", "server"].contains(execution.selected),
                              requested == "auto" || requested == execution.selected else { throw CancellationError() }
                        path = nil
                    } else if let orderedPath {
                        guard initial.node_id == nil, initial.execution == nil, initial.local_public_final == nil else { throw CancellationError() }
                        if let privateSource {
                            guard let bound = initial.private_response ?? initial.ordered_execution,
                                  bound.source_sha256 == privateSource.source, bound.config_sha256 == privateSource.config,
                                  bound.requested == requested, ["local", "server"].contains(bound.selected),
                                  requested == "auto" || requested == bound.selected,
                                  requested == "local" ? bound.nodes == nil : bound.nodes == orderedPath.count else { throw CancellationError() }
                        } else {
                            // Local SOCKS/CONNECT retain a distinct native owner and raw typed launch source.
                            guard captured.identity.nodeChainSource != nil, initial.private_response == nil, initial.ordered_execution == nil,
                                  orderedPath.contains(where: { $0.kind == "external" && ["socks5", "http-connect", "https-connect"].contains($0.mode ?? "") })
                            else { throw CancellationError() }
                        }
                        path = nil
                    } else {
                        guard initial.node_id == captured.nodeID else { throw CancellationError() }
                        path = try IOSExternalNodeStatistics.PathReceipt(binding: initial, requested: requested, network: network)
                    }
                    let rowLimit = max(8, responsePath?.count ?? 1)
                    let owned = try IOSHopMeasurementTransaction(id: id, session: initial.session_id,
                        startOperation: "hop-measure-response-start", maximumRows: rowLimit, send: { operation in
                            try await IOSHopMeasurements.send(binding.connection, operation: operation, id: id, session: initial.session_id, maximumBytes: max(16384, 512 + 1536 * rowLimit))
                        })
                    transaction = owned
                    var completed: IOSHopMeasurementStatus?
                    try await owned.run(current: {
                        await model.refreshTunnelStatus()
                        guard self.generation == round,
                              Self.storedCurrent(node: captured.nodeID, source: stored, model: model) else { return false }
                        do { try captured.requireCurrent(model: model); try legacy?.requireCurrent(model); try model.iosSpeedLabOwnership.require(owner) }
                        catch { return false }
                        return IOSMTUControl.current(binding, model: model)
                    }, update: { completed = $0; self.progress = $0.stage })
                    let finalData = try await IOSMTUControl.send(binding.connection, operation: "hop-measure-info", request: id, session: "")
                    let final = try IOSHopMeasurementBinding.decode(finalData, request: id, mtuSession: binding.session)
                    guard try await pairExecution() == originalPair else { throw CancellationError() }
                    try Task.checkCancellation(); try captured.requireCurrent(model: model); try legacy?.requireCurrent(model)
                    try model.iosSpeedLabOwnership.require(owner)
                    guard generation == round, IOSMTUControl.current(binding, model: model),
                          Self.storedCurrent(node: captured.nodeID, source: stored, model: model),
                          final.session_id == initial.session_id,
                          let status = completed, status.complete, status.drained, status.stage == "complete", status.failure == nil,
                          let result = status.results.last,
                          result.role == "exit", result.kind == (responsePath?.last?.kind == "router-vpn" ? "private-node" : "public-path"), result.ready,
                          result.failure == nil, result.idle == nil, result.download == nil, result.upload == nil, result.benchmark == nil,
                          let response = result.response, response.valid(kind: result.kind) else { throw CancellationError() }
                    var measuredHops: [String: Double] = [:]
                    if let path {
                        guard final.node_id == captured.nodeID, result.node_id == captured.nodeID,
                              try IOSExternalNodeStatistics.PathReceipt(binding: final, requested: requested, network: network) == path else { throw CancellationError() }
                    }
                    if let responsePath {
                        guard final.ordered_execution == initial.ordered_execution, final.private_response == initial.private_response,
                              final.local_public_final == initial.local_public_final,
                              final.node_id == initial.node_id, final.execution == initial.execution, status.results.count == responsePath.count else { throw CancellationError() }
                        for (position, row) in status.results.enumerated() {
                            let point = responsePath[position]
                            guard row.node_id == point.id, row.kind == (point.kind == "external" ? "public-path" : "private-node"),
                                  row.role == (position == 0 ? "entry" : position == responsePath.count - 1 ? "exit" : "intermediate"),
                                  row.ready, row.failure == nil, row.idle == nil, row.download == nil, row.upload == nil, row.benchmark == nil,
                                  let response = row.response, response.valid(kind: row.kind) else { throw CancellationError() }
                            measuredHops[point.id] = response.distribution.median_ms
                        }
                    } else {
                        guard status.results.count == 1, path != nil else { throw CancellationError() }
                    }
                    return (response.distribution.median_ms, measuredHops)
                }
            }
            try Task.checkCancellation(); try captured.requireCurrent(model: model); try legacy?.requireCurrent(model)
            try model.iosSpeedLabOwnership.require(owner)
            guard generation == round, Self.storedCurrent(node: captured.nodeID, source: stored, model: model) else { throw CancellationError() }
            receipt = captured; legacyReceipt = legacy; receiptSource = stored; receiptAt = ProcessInfo.processInfo.systemUptime
            milliseconds = value; hopMilliseconds = measuredHops; progress = "Live responses through the captured path."
            return value
        }
        worker = task
        do { return try await withTaskCancellationHandler { try await task.value } onCancel: { task.cancel() } }
        catch { clear(); throw error }
    }

    private static func storedCurrent(node: String, source: Data, model: RouterVPNModel) -> Bool {
        guard let actual = IOSNodeBundleStore.shared.bundleData(containing: node, current: model.persistedNodeBundle) else { return false }
        if actual == source { return true }
        guard let expected = try? IOSNodeUsage.canonicalJSON(source), let current = try? IOSNodeUsage.canonicalJSON(actual) else { return false }
        return expected == current
    }
}

import SwiftUI
@preconcurrency import NetworkExtension

// HOP_RESULT_TYPES_BEGIN
struct IOSHopExecutionReceipt: Codable, Equatable {
    let requested: String
    let selected: String
    let config_sha256: String
    var valid: Bool {
        ["local", "server", "auto"].contains(requested) && ["local", "server"].contains(selected) &&
            (requested == "auto" || requested == selected) &&
            config_sha256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    }
}
struct IOSHopMeasurementBinding: Decodable {
    let request_id: String
    let session_id: String
    let mtu_session_id: String
    let node_id: String?
    let execution: IOSHopExecutionReceipt?
    struct OrderedExecution: Decodable, Equatable {
        let source_sha256: String, config_sha256: String, requested: String, selected: String
        let nodes: Int?
    }
    struct LocalPublicFinal: Decodable, Equatable {
        let source_sha256: String, config_sha256: String
    }
    let ordered_execution: OrderedExecution?
    let private_response: OrderedExecution?
    let local_public_final: LocalPublicFinal?

    static func decode(_ data: Data, request: String, mtuSession: String) throws -> Self {
        guard data.count <= 1024 else { throw CancellationError() }
        let value = try JSONDecoder().decode(Self.self, from: data)
        guard value.request_id == request, UUID(uuidString: value.session_id) != nil,
              value.mtu_session_id == mtuSession else { throw CancellationError() }
        return value
    }
}
struct IOSHopMeasurementStatus: Decodable {
    let request_id: String?
    let session_id: String
    let drained: Bool
    let stage: String
    let complete: Bool
    let failure: String?
    let results: [IOSHopMeasurementResult]

    func validateLocalThroughput(path: [(id: String, isPublic: Bool)]) throws {
        guard results.count <= path.count else { throw CancellationError() }
        if stage == "invalidated" || stage == "cancelled" {
            guard complete, results.isEmpty, !(failure ?? "").isEmpty else { throw CancellationError() }
            return
        }
        guard (failure ?? "").isEmpty, complete == (stage == "complete"), !drained || complete,
              !complete || results.count == path.count else { throw CancellationError() }
        for (position, result) in results.enumerated() {
            let original = path[position]
            let role = position == 0 ? "entry" : position == path.count - 1 ? "exit" : "intermediate"
            let label = "Cumulative path through " + (original.isPublic ? "custom " : "") +
                "node \(position + 1) of \(path.count)" + (original.isPublic ? " → Cloudflare edge" : "")
            guard result.node_id == original.id, result.role == role,
                  result.kind == (original.isPublic ? "public-path" : "private-node"), result.label == label,
                  result.benchmark == nil, result.response == nil else { throw CancellationError() }
            if result.ready {
                guard (result.failure ?? "").isEmpty, result.idle?.valid == true,
                      let down = result.download, let up = result.upload,
                      down.bytes == 8388608, up.bytes == 8388608, down.valid, up.valid else { throw CancellationError() }
            } else {
                guard !(result.failure ?? "").isEmpty, result.idle == nil,
                      result.download == nil, result.upload == nil else { throw CancellationError() }
            }
        }
    }

    func validateSelectedThroughput(ids: [String], winner: String, privateStreamPositions: Set<Int> = [], externalFinal: Bool = false) throws {
        guard complete && drained && stage == "complete" && (failure ?? "").isEmpty else {
            guard results.isEmpty else { throw CancellationError() }
            return
        }
        guard results.count == ids.count else { throw CancellationError() }
        for (position, result) in results.enumerated() {
            let entry = position == 0, final = position == ids.count - 1
            let interior = !entry && (!final || externalFinal) && !privateStreamPositions.contains(position)
            let label = "Cumulative \(winner) path through " + (interior ? "custom " : "") +
                "node \(position + 1) of \(ids.count)" + (interior ? " → Cloudflare edge" : "")
            guard result.node_id == ids[position], result.role == (entry ? "entry" : final ? "exit" : "intermediate"),
                  result.kind == (interior ? "public-path" : "private-node"), result.label == label,
                  result.ready, (result.failure ?? "").isEmpty, result.benchmark == nil, result.response == nil,
                  result.idle?.valid == true, let down = result.download, let up = result.upload,
                  down.bytes == 8388608, up.bytes == 8388608, down.valid, up.valid else { throw CancellationError() }
        }
    }
}
struct IOSHopMeasurementResult: Decodable {
    struct Response: Decodable {
        let schema: Int
        let measurement: String
        let endpoint: String
        let attempts: Int
        let distribution: Benchmark.Distribution
        func valid(kind: String) -> Bool {
            let d = distribution
            let values = [d.min_ms, d.median_ms, d.average_ms, d.p90_ms, d.max_ms, d.jitter_ms]
            let method = kind == "public-path" ? "routed-https-response-after-tls" : "routed-private-response-including-connection"
            let target = kind == "public-path" ? "https://speed.cloudflare.com/__down?bytes=1" : ""
            return ["public-path", "private-node"].contains(kind) && schema == 1 && measurement == method &&
                endpoint == target && attempts == 3 && d.samples == 3 &&
                values.allSatisfy { $0.isFinite && $0 >= 0 && $0 <= 10_000 } && d.min_ms > 0 &&
                d.min_ms <= d.median_ms && d.median_ms <= d.p90_ms && d.p90_ms <= d.max_ms &&
                d.min_ms <= d.average_ms && d.average_ms <= d.max_ms && d.jitter_ms <= d.max_ms - d.min_ms
        }
    }
    struct Benchmark: Codable, Equatable {
        struct Distribution: Codable, Equatable {
            let samples: Int
            let min_ms: Double
            let median_ms: Double
            let average_ms: Double
            let p90_ms: Double
            let max_ms: Double
            let jitter_ms: Double
        }
        let schema: Int
        let measurement: String
        let endpoint: String
        let attempts: Int
        let failed: Int
        let distribution: Distribution
        let trimmed_mean_ms: Double
        var valid: Bool {
            let d = distribution
            let values = [d.min_ms, d.median_ms, d.average_ms, d.p90_ms, d.max_ms, d.jitter_ms, trimmed_mean_ms]
            return schema == 1 && measurement == "routed-https-response-after-tls" &&
                endpoint == "https://speed.cloudflare.com/__down?bytes=1" && attempts == 50 && failed == 0 &&
                d.samples == 50 && values.allSatisfy { $0.isFinite && $0 >= 0 && $0 <= 60_000 } &&
                d.min_ms > 0 &&
                d.min_ms <= d.median_ms && d.median_ms <= d.p90_ms && d.p90_ms <= d.max_ms &&
                d.min_ms <= d.average_ms && d.average_ms <= d.max_ms &&
                d.min_ms <= trimmed_mean_ms && trimmed_mean_ms <= d.max_ms
        }
        var detail: String {
            let d = distribution
            return String(format: "50 routed HTTPS responses after TLS\nMedian %.2f ms • min %.2f • average %.2f • 10%% trimmed mean %.2f\np90 %.2f • max %.2f • jitter %.2f", d.median_ms, d.min_ms, d.average_ms, trimmed_mean_ms, d.p90_ms, d.max_ms, d.jitter_ms)
        }
    }
    struct Latency: Decodable {
        let samples: Int
        let min_ms: Double
        let median_ms: Double
        let average_ms: Double
        let p90_ms: Double
        let max_ms: Double
        let jitter_ms: Double
        var valid: Bool {
            guard (1...24).contains(samples) else { return false }
            let values: [Double] = [min_ms, median_ms, average_ms, p90_ms, max_ms, jitter_ms]
            return values.allSatisfy { $0.isFinite && $0 >= 0 }
        }
    }
    struct Transfer: Decodable {
        let bytes: Int64
        let seconds: Double
        let mbps: Double
        let loaded: Latency?
        let loaded_reason: String?
        let bufferbloat_ms: Double?
        var valid: Bool {
            guard (Int64(65536)...Int64(8388608)).contains(bytes), seconds.isFinite,
                  seconds > 0, mbps.isFinite, mbps > 0 else { return false }
            let calculated: Double = Double(bytes) * 8.0 / seconds / 1_000_000.0
            let tolerance: Double = max(0.000001, mbps * 0.000001)
            return abs(calculated - mbps) <= tolerance
        }
    }
    let node_id: String
    let role: String
    let kind: String
    let label: String
    let ready: Bool
    let failure: String?
    let idle: Latency?
    let download: Transfer?
    let upload: Transfer?
    let benchmark: Benchmark?
    let response: Response?
    var summary: String {
        let safeLabel = !label.isEmpty && label.utf8.count <= 160 && !label.contains(where: { $0.isNewline || $0 == "\0" })
        let heading = "\(role.capitalized) • \(node_id) • \(safeLabel ? label : "unverified path")"
        guard ready, safeLabel, benchmark == nil, response == nil, ["private-node", "public-path"].contains(kind),
              !node_id.isEmpty, node_id.utf8.count <= 128, ["entry", "intermediate", "exit"].contains(role), let idle, idle.valid,
              let download, download.valid, let upload, upload.valid else {
            return "\(heading): unavailable — \(failure ?? "unverified or incomplete result")"
        }
        let measurement = kind == "public-path" ? "HTTPS response" : "Private-node response"
        var text = String(format: "%@\n%@ %.1f ms • median %.1f • p90 %.1f • jitter %.1f\nDownload %.2f Mbps • Upload %.2f Mbps", heading, measurement, idle.average_ms, idle.median_ms, idle.p90_ms, idle.jitter_ms, download.mbps, upload.mbps)
        for (name, transfer) in [("Download", download), ("Upload", upload)] {
            if let loaded = transfer.loaded, loaded.valid, let delta = transfer.bufferbloat_ms, delta.isFinite {
                text += String(format: "\n%@ loaded %.1f ms • Δ %.1f ms (%d samples)", name, loaded.average_ms, delta, loaded.samples)
            } else { text += "\n\(name) loaded latency: unavailable — \(transfer.loaded_reason ?? "no complete sample")" }
        }
        return text
    }
}
// HOP_RESULT_TYPES_END

// A late reply or timeout resolves a continuation once, without capturing a
// SwiftUI object or a non-Sendable manager on Dispatch's background queue.
private final class IOSHopReply: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private let maximumBytes: Int
    init(_ continuation: CheckedContinuation<Data, Error>, maximumBytes: Int) {
        self.continuation = continuation
        self.maximumBytes = maximumBytes
    }
    func finish(_ data: Data?) {
        lock.lock(); let pending = continuation; continuation = nil; lock.unlock()
        guard let pending else { return }
        guard let data, data.count <= maximumBytes else {
            pending.resume(throwing: NSError(domain: "RouterVPN.HopMeasurement", code: 1, userInfo: [NSLocalizedDescriptionKey: "The owned VPN extension did not return a bounded measurement reply."]))
            return
        }
        pending.resume(returning: data)
    }
}

// HOP_TRANSACTION_BEGIN
// This transaction owns the native request through late IPC and native drain.
// Cleanup runs in an uncancelled task; its caller retains the MTU hold until
// this function returns, including cancellation, timeout and changed tunnels.
@MainActor final class IOSHopMeasurementTransaction {
    typealias Send = @MainActor (String) async throws -> Data
    private let id: String, session: String
    private let startOperation: String
    private let maximumRows: Int
    private var maximumBytes: Int { max(16384, 512 + 1536 * maximumRows) }
    private let send: Send
    private let pause: @MainActor () async -> Void
    private var cancelled = false
    private var cancellation: Task<IOSHopMeasurementStatus?, Never>?
    init(id: String, session: String, startOperation: String = "hop-measure-start", maximumRows: Int = 8, send: @escaping Send,
         pause: @escaping @MainActor () async -> Void = { try? await Task.sleep(for: .milliseconds(350)) }) throws {
        guard id.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil,
              UUID(uuidString: session) != nil,
              ["hop-measure-start", "hop-measure-latency-start", "hop-measure-response-start"].contains(startOperation) else { throw CancellationError() }
        guard (1...96).contains(maximumRows) else { throw CancellationError() }
        self.maximumRows = maximumRows
        self.id=id;self.session=session;self.startOperation=startOperation;self.send=send;self.pause=pause
    }
    private func status(_ operation: String) async throws -> IOSHopMeasurementStatus {
        let data = try await send(operation)
        guard !data.isEmpty, data.count <= maximumBytes else { throw CancellationError() }
        let status = try JSONDecoder().decode(IOSHopMeasurementStatus.self, from: data)
        guard status.request_id == id, status.session_id == session, status.results.count <= maximumRows else { throw CancellationError() }
        return status
    }
    func cancel() {
        cancelled = true
        guard cancellation == nil else { return }
        cancellation = Task { @MainActor in try? await self.status("hop-measure-cancel") }
    }
    private func drain() async {
        if let status = await cancellation?.value, status.complete && status.drained { return }
        while true {
            if let status = try? await status("hop-measure-cancel"), status.complete && status.drained { return }
            await pause()
        }
    }
    func run(validate: (IOSHopMeasurementStatus) throws -> Void = { _ in }, current: @MainActor () async -> Bool, update: @MainActor (IOSHopMeasurementStatus) -> Void) async throws {
        do {
            var operation = startOperation
            let deadline = ProcessInfo.processInfo.systemUptime + 100
            while !cancelled && !Task.isCancelled && ProcessInfo.processInfo.systemUptime < deadline {
                guard await current(), !cancelled, !Task.isCancelled else { throw CancellationError() }
                let result = try await status(operation)
                guard await current(), !cancelled, !Task.isCancelled else { throw CancellationError() }
                try validate(result)
                update(result)
                if result.complete && result.drained { return }
                operation = "hop-measure-status"
                await pause()
            }
            throw CancellationError()
        } catch {
            cancel()
            let cleanup = Task { @MainActor in await self.drain() }
            await cleanup.value
            throw error
        }
    }
}
// HOP_TRANSACTION_END

@MainActor final class IOSHopMeasurements: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var text = ""
    private var task: Task<Void, Never>?
    private var transaction: IOSHopMeasurementTransaction?
    private var generation = UUID()

    static func supported(_ model: RouterVPNModel) -> Bool {
        model.connected && ["multihop-libbox", "external-libbox"].contains(model.activeEngine)
    }
    func start(model: RouterVPNModel) {
        guard !running, Self.supported(model) else { return }
        let round = UUID(); generation = round
        let id = round.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let captured = model.activeSessionIdentity
        guard captured != nil else { text = "Current tunnel identity is unverified."; return }
        running = true; text = "Proving and measuring the captured routed paths…"
        task = Task { @MainActor [weak self, weak model] in
            guard let self, let model else { return }
            defer { if self.generation == round { self.running = false; self.task = nil; self.transaction = nil } }
            do {
                try await IOSMTUControl.withHold(model: model) {
                    let binding = try await IOSMTUControl.capture(model)
                    guard binding.identity == captured else { throw CancellationError() }
                    let connection = binding.connection, date = binding.connectedDate
                    let information = try await Self.send(connection, operation: "hop-measure-info", id: id, session: "")
                    let hop = try IOSHopMeasurementBinding.decode(information, request: id, mtuSession: binding.session)
                    try Task.checkCancellation()
                    guard IOSMTUControl.current(binding, model: model) else { throw CancellationError() }
                    let rowLimit = binding.identity.hopMeasurementRows
                    let original = binding.identity.selectedMeasurementSource
                    guard (original != nil) == (hop.ordered_execution != nil) else { throw CancellationError() }
                    if let original, let selected = hop.ordered_execution {
                        guard selected.source_sha256 == original.source, selected.config_sha256 == original.config,
                              selected.nodes == original.ids.count, selected.nodes == rowLimit,
                              selected.requested == original.requested, ["server", "local"].contains(selected.selected),
                              selected.requested == "auto" || selected.requested == selected.selected else { throw CancellationError() }
                    }
                    let localPath: [(id: String, isPublic: Bool)]?
                    if binding.identity.nodeChainSource != nil {
                        guard let points = IOSNodeChainPresentation.active(binding.identity),
                              (2...rowLimit).contains(points.count) else { throw CancellationError() }
                        localPath = try points.map { point in
                            guard ["external", "router-vpn"].contains(point.kind) else { throw CancellationError() }
                            return (point.id, point.kind == "external")
                        }
                    } else { localPath = nil }
                    let limit = max(16384, 512 + 1536 * rowLimit)
                    let owned = try IOSHopMeasurementTransaction(id: id, session: hop.session_id, maximumRows: rowLimit,
                        send: { operation in try await Self.send(connection, operation: operation, id: id, session: hop.session_id, maximumBytes: limit) })
                    self.transaction = owned
                    try await owned.run(validate: { status in
                        if let localPath {
                            try status.validateLocalThroughput(path: localPath)
                        } else if let original, let selected = hop.ordered_execution {
                            try status.validateSelectedThroughput(ids: original.ids, winner: selected.selected, privateStreamPositions: original.privateStreamPositions, externalFinal: original.externalFinal)
                        }
                    }, current: {
                        await model.refreshTunnelStatus()
                        return self.generation == round && model.connected && model.activeSessionIdentity == captured &&
                            connection.status == .connected && connection.connectedDate == date
                    }, update: { status in
                        self.text = (["Routed paths: \(status.stage)"] + status.results.map(\.summary) + (status.failure.map { [$0] } ?? [])).joined(separator: "\n\n")
                    })
                }
            } catch {
                if self.generation == round { self.text = "Measurement discarded: the request failed, timed out, or its tunnel changed." }
            }
        }
    }
    static func send(_ connection: NETunnelProviderSession, operation: String, id: String, session: String, maximumBytes: Int = 16384) async throws -> Data {
        let request = try JSONSerialization.data(withJSONObject: ["operation": operation, "request_id": id, "session_id": session])
        guard request.count <= 256 else { throw CancellationError() }
        return try await withCheckedThrowingContinuation { continuation in
            let reply = IOSHopReply(continuation, maximumBytes: maximumBytes)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3) { reply.finish(nil) }
            do { try connection.sendProviderMessage(request) { reply.finish($0) } } catch { reply.finish(nil) }
        }
    }
    func cancel() {
        guard running else { return }
        transaction?.cancel(); task?.cancel()
        // Keep the owner, task and MTU hold alive until the exact native request
        // reports drained. A second test cannot overlap its cancelled workers.
        text = "Cancelling measurement; waiting for the captured probes to drain…"
    }
}

struct IOSHopMeasurementsCard: View {
    @EnvironmentObject private var model: RouterVPNModel
    @ObservedObject var probe: IOSHopMeasurements
    let otherTestRunning: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Routed hop measurements", systemImage: "point.3.connected.trianglepath.dotted").font(.headline)
            Text("Measures each captured cumulative route with actual transferred bytes. AI-Board-VPN hops use their private node API; external and Tor paths use the labelled Cloudflare HTTPS endpoint. These response times include the named path, and do not infer a server-to-server link speed. Each measured path transfers 8 MiB in each direction while MTU adaptation is held.")
                .font(.caption).foregroundStyle(.secondary)
            Button(probe.running ? "Cancel hop measurements" : "Measure routed paths") {
                if probe.running { probe.cancel() } else { probe.start(model: model) }
            }.disabled(otherTestRunning || (!probe.running && !IOSHopMeasurements.supported(model)))
            if !probe.text.isEmpty { Text(probe.text).font(.caption.monospacedDigit()).textSelection(.enabled) }
        }
        .padding(16).background(.background, in: RoundedRectangle(cornerRadius: 18))
        .onChange(of: model.connected) { _ in probe.cancel() }
        .onChange(of: model.activeSessionIdentity) { _ in probe.cancel() }
        .onChange(of: model.multihopProgressText) { _ in if !model.connected { probe.cancel() } }
        .onChange(of: otherTestRunning) { active in if active { probe.cancel() } }
        .task {
            while !Task.isCancelled {
                await model.refreshTunnelStatus()
                try? await Task.sleep(for: .seconds(1))
            }
        }
        .onDisappear { probe.cancel() }
    }
}

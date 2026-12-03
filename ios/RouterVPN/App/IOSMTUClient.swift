import Foundation
import SwiftUI
@preconcurrency import NetworkExtension

@MainActor final class IOSMTUClient: ObservableObject {
    @Published private(set) var running = false
    @Published private(set) var optimizationAllowed = false
    @Published private(set) var text = "No fresh MTU measurement for this session."
    private var generation = UUID()
    private var task: Task<Void, Never>?
    private var binding: IOSMTUControl.Binding?
    private var ownedRequest = ""
    private var observedBinding: IOSMTUControl.Binding?
    @Published private(set) var observedRequest = ""

    func refresh(model: RouterVPNModel) async {
        guard !running else { return }
        let round = generation
        do {
            let captured = try await IOSMTUControl.capture(model)
            let request = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            let data = try await IOSMTUControl.message(captured, model: model, operation: "mtu-status", request: request)
            let status = try JSONDecoder().decode(IOSMTUStatus.self, from: data)
            guard generation == round, !running else { return }
            observedRequest = ""
            observedBinding = nil
            if status.running == true, status.session_id == captured.session, let request = status.request_id,
               request.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil {
                observedRequest = request; observedBinding = captured
            }
            optimizationAllowed = status.optimization_allowed == true && status.interface_readback_valid == true
            text = status.summary
        } catch { if generation == round, !running { observedRequest = ""; observedBinding = nil; optimizationAllowed = false; text = error.localizedDescription } }
    }
    func start(model: RouterVPNModel) {
        guard !running, observedRequest.isEmpty, optimizationAllowed, !IOSMTUMeasurementGate.held else { return }
        let round = UUID(); generation = round
        let request = round.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        running = true; text = "Capturing the current native TUN and proved exit…"
        task = Task { @MainActor [weak self, weak model] in
            guard let self, let model else { return }
            defer { if generation == round { running = false; task = nil; ownedRequest = ""; binding = nil } }
            do {
                let captured = try await IOSMTUControl.capture(model)
                try Task.checkCancellation()
                guard generation == round, !IOSMTUMeasurementGate.held else { throw CancellationError() }
                binding = captured; ownedRequest = request
                var operation = "mtu-start"
                let deadline = ProcessInfo.processInfo.systemUptime + IOSMTUControl.retestTimeout(captured)
                while ProcessInfo.processInfo.systemUptime < deadline {
                    try Task.checkCancellation()
                    guard generation == round, !IOSMTUMeasurementGate.held else { throw CancellationError() }
                    let data = try await IOSMTUControl.message(captured, model: model, operation: operation, request: request)
                    let status = try JSONDecoder().decode(IOSMTUStatus.self, from: data)
                    guard generation == round, status.session_id == captured.session,
                          status.request_id == request else { throw CancellationError() }
                    optimizationAllowed = status.optimization_allowed == true && status.interface_readback_valid == true
                    text = status.summary
                    if status.complete == true || status.running == false { return }
                    operation = "mtu-status"
                    try await Task.sleep(for: .milliseconds(250))
                }
                throw IOSMTUControl.failure("MTU Retest timed out; cancellation requested.")
            } catch {
                if generation == round { cancelRequest(); optimizationAllowed = false; text = "MTU result discarded: \(error.localizedDescription)" }
            }
        }
    }
    private func cancelRequest(observed: Bool = false) {
        let request = observed ? observedRequest : ownedRequest
        guard let binding = observed ? observedBinding : binding, !request.isEmpty, binding.connection.status == .connected,
              binding.connection.connectedDate == binding.connectedDate,
              let data = try? JSONSerialization.data(withJSONObject:
                ["operation": "mtu-cancel", "request_id": request, "session_id": binding.session]) else { return }
        try? binding.connection.sendProviderMessage(data) { _ in }
    }
    func cancel(includeObserved: Bool = false) {
        cancelRequest(observed: includeObserved && ownedRequest.isEmpty)
        observedBinding = nil; observedRequest = ""; generation = UUID(); task?.cancel(); task = nil
        ownedRequest = ""; binding = nil; running = false; optimizationAllowed = false
        text = "No new measurement adopted; refreshing current native status."
    }
}

struct IOSMTUCard: View {
    @EnvironmentObject private var model: RouterVPNModel
    @StateObject private var probe = IOSMTUClient()
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Live MTU / Retest").font(.headline)
            Text(probe.text).font(.caption.monospacedDigit()).textSelection(.enabled)
            let canCancel = probe.running || !probe.observedRequest.isEmpty
            Button(canCancel ? "Cancel MTU test" : "Retest current native MTU") {
                if canCancel { probe.cancel(includeObserved: true) } else { probe.start(model: model) }
            }.disabled(!model.connected || (!canCancel && (!probe.optimizationAllowed || IOSMTUMeasurementGate.held)))
            Text("AI-Board-VPN nodes use authenticated packets and transfers. External and Tor exits use HTTPS response and transfer tests through the actual system VPN interface, with native DNS and exit verification. Tor tests can take up to four minutes; Cancel stops the owned test. Saved values and restored settings are not fresh measurements. Manual and Jumbo policies do not enter Auto-MTU.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .task {
            while !Task.isCancelled {
                await probe.refresh(model: model)
                try? await Task.sleep(for: .seconds(1))
            }
        }
        .onChange(of: model.activeSessionIdentity) { _ in probe.cancel() }
        .onDisappear { probe.cancel() }
    }
}

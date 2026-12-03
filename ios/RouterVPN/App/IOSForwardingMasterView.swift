import SwiftUI
import Foundation
@preconcurrency import NetworkExtension

@MainActor
final class IOSForwardingMaster: ObservableObject {
    @Published private(set) var enabled: Bool?
    @Published private(set) var busy = false
    @Published private(set) var detail = "Connect a AI-Board-VPN node to read its forwarding master."
    @Published private(set) var ruleResult = ""
    private var sessionID: String?
    private var verifiedNodeID: String?
    private var generation = UUID()
    private var requestID: UUID?
    private var requestTask: Task<Void, Never>?

    // A confirmation belongs to the state shown when the dialog was opened,
    // never whichever server happens to be selected when Confirm is tapped.
    struct Intent: Sendable {
        fileprivate let generation: UUID
        fileprivate let nodeID: String
        fileprivate let sessionID: String
        let change: Change
    }

    enum Change: Sendable {
        case master(Bool), add(RouterVPNForwardingPolicy.Rule), clear
        var action: String {
            switch self { case .master: return "set"; case .add: return "add"; case .clear: return "clear" }
        }
        var enabled: Bool? { if case .master(let enabled) = self { return enabled }; return nil }
        var title: String {
            switch self {
            case .master(let enabled): return enabled ? "Enable existing forwarding" : "Disable existing forwarding"
            case .add: return "Add this peer's rule"
            case .clear: return "Clear this peer's rules"
            }
        }
    }

    func intent(model: RouterVPNModel, change: Change) -> Intent? {
        guard !busy, model.connected, !model.tunnelTransitioning,
              let node = model.unifiedSelectedProfile, node.normalizedNodeKind == "router-vpn",
              node.id == verifiedNodeID, let sessionID, self.enabled != nil else { return nil }
        return Intent(generation: generation, nodeID: node.id, sessionID: sessionID, change: change)
    }

    func invalidate() {
        generation = UUID(); sessionID = nil; verifiedNodeID = nil; enabled = nil
        ruleResult = ""
        requestID = nil; busy = false
        let previous = requestTask; requestTask = nil; previous?.cancel()
        detail = "Forwarding state is unknown until the active tunnel verifies it."
    }

    func request(model: RouterVPNModel, intent: Intent? = nil) async {
        guard !Task.isCancelled, !busy else { return }
        guard model.connected, !model.tunnelTransitioning,
              let node = model.unifiedSelectedProfile, node.normalizedNodeKind == "router-vpn" else {
            invalidate(); detail = "Connect a AI-Board-VPN node with a proved peer path to manage its forwarding."; return
        }
        if let intent {
            guard intent.generation == generation, intent.nodeID == node.id,
                  intent.nodeID == verifiedNodeID, intent.sessionID == sessionID else {
                detail = "The connection changed after confirmation was opened. Refresh and confirm again."; return
            }
        }
        let epoch = generation, id = UUID(), nodeID = node.id, nodeName = node.name
        requestID = id; busy = true
        if intent?.change.action == "add" || intent?.change.action == "clear" { ruleResult = "" }
        let task = Task { [weak self] in
            guard let self else { return }
            await execute(model: model, nodeID: nodeID, nodeName: nodeName, epoch: epoch, id: id, intent: intent)
        }
        requestTask = task
        await withTaskCancellationHandler {
            await task.value
        } onCancel: { task.cancel() }
        // Old completion must not clear a newer operation's busy state or task.
        if requestID == id {
            requestID = nil; requestTask = nil; busy = false
        }
    }

    private func execute(model: RouterVPNModel, nodeID: String, nodeName: String,
                         epoch: UUID, id: UUID, intent: Intent?) async {
        let requested = intent?.change.enabled, expectedSession = intent?.sessionID
        let action = intent?.change.action ?? "get"
        do {
            try Task.checkCancellation()
            guard requestID == id, epoch == generation else { return }
            let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
            }
            // Loading preferences suspends. Recheck the captured node and ticket
            // BEFORE sending a mutation, including when a view has disappeared.
            try Task.checkCancellation()
            guard requestID == id, epoch == generation,
                  model.connected, !model.tunnelTransitioning,
                  model.unifiedSelectedProfile?.id == nodeID else { return }
            guard let manager = try IOSManagedAppRouting.activeManager(managers),
                  let session = manager.connection as? NETunnelProviderSession, session.status == .connected,
                  let connectedAt = session.connectedDate,
                  let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  let data = proto.providerConfiguration?["bundle"] as? Data,
                  ["wireguard", "libbox", "multihop-libbox"].contains(proto.providerConfiguration?["engine"] as? String ?? "wireguard"),
                  let active = try? JSONDecoder().decode(ClientBundle.self, from: data),
                  active.selectedRouterID == nodeID,
                  active.routerProfiles.contains(where: { $0.id == nodeID && $0.normalizedNodeKind == "router-vpn" }) else {
                throw Self.issue("No single proved AI-Board-VPN tunnel owns this selected node.")
            }
            var message: [String: Any] = ["version": 1, "action": action, "node_id": nodeID]
            if let expectedSession { message["session_id"] = expectedSession }
            if let requested { message["enabled"] = requested }
            if let intent, case .add(let rule) = intent.change {
                message["rule"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rule))
            }
            let bytes = try JSONSerialization.data(withJSONObject: message)
            let response = try await Self.send(bytes, session: session)
            try Task.checkCancellation()
            guard requestID == id, epoch == generation else { return }
            guard response.count <= 4096 else { throw Self.issue("Invalid forwarding reply size.") }
            struct Reply: Decodable {
                let version: Int; let ok: Bool; let enabled: Bool?
                let node_id: String?; let session_id: String?; let error: String?; let action: String?
            }
            let reply = try JSONDecoder().decode(Reply.self, from: response)
            guard reply.version == 1, reply.ok else { throw Self.issue(reply.error ?? "Tunnel could not verify forwarding state.") }
            guard epoch == generation, model.connected, !model.tunnelTransitioning,
                  model.unifiedSelectedProfile?.id == nodeID, session.status == .connected,
                  session.connectedDate == connectedAt,
                  (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["bundle"] as? Data == data,
                  reply.node_id == nodeID, reply.action == action,
                  let lease = reply.session_id, UUID(uuidString: lease) != nil,
                  intent == nil || lease == expectedSession, let verified = reply.enabled,
                  requested == nil || verified == requested else {
                throw Self.issue("Tunnel changed before confirmation. Server state is unknown; refresh before retrying.")
            }
            sessionID = lease; verifiedNodeID = nodeID; enabled = verified
            detail = "Verified through the active tunnel to \(nodeName.isEmpty ? nodeID : nodeName)."
            if let intent {
                switch intent.change {
                case .add(let rule): ruleResult = "Server accepted \(rule.transport.uppercased()) \(rule.from)–\(rule.to) → \(rule.targetPort == 0 ? "same ports" : String(rule.targetPort)) for this peer."
                case .clear: ruleResult = "Server cleared this peer's explicit forwarding rules."
                case .master: break
                }
            }
        } catch {
            guard requestID == id, epoch == generation else { return }
            sessionID = nil; verifiedNodeID = nil; enabled = nil; detail = error.localizedDescription
        }
    }

    private static func send(_ bytes: Data, session: NETunnelProviderSession) async throws -> Data {
        let waiter = ReplyWaiter()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                waiter.install(continuation)
                guard !Task.isCancelled, session.status == .connected else {
                    waiter.finish(.failure(CancellationError())); return
                }
                do {
                    try session.sendProviderMessage(bytes) { data in
                        if let data { waiter.finish(.success(data)) }
                        else { waiter.finish(.failure(Self.issue("The tunnel did not return forwarding state."))) }
                    }
                } catch { waiter.finish(.failure(error)) }
                DispatchQueue.global().asyncAfter(deadline: .now() + 22) {
                    waiter.finish(.failure(Self.issue("Forwarding confirmation timed out. Refresh to learn the server's actual state.")))
                }
            }
        } onCancel: { waiter.finish(.failure(CancellationError())) }
    }

    nonisolated private static func issue(_ message: String) -> NSError {
        NSError(domain: "RouterVPN.Forwarding", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private final class ReplyWaiter: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Data, Error>?
        private var result: Result<Data, Error>?
        func install(_ continuation: CheckedContinuation<Data, Error>) {
            lock.lock()
            if let result { lock.unlock(); continuation.resume(with: result); return }
            self.continuation = continuation; lock.unlock()
        }
        func finish(_ result: Result<Data, Error>) {
            lock.lock()
            guard self.result == nil else { lock.unlock(); return }
            self.result = result; let continuation = self.continuation; self.continuation = nil; lock.unlock()
            continuation?.resume(with: result)
        }
    }
}

struct IOSForwardingView: View {
    @StateObject private var master = IOSForwardingMaster()
    var body: some View { IOSForwardingMasterPanel(master: master) }
}

struct IOSForwardingMasterButton: View {
    @EnvironmentObject var model: RouterVPNModel
    @StateObject private var master = IOSForwardingMaster()
    @State private var showing = false
    @State private var connectionRevision = UUID()
    var body: some View {
        Button { showing = true } label: {
            VStack(spacing: 2) {
                Image(systemName: "arrow.triangle.branch")
                Text(master.enabled.map { $0 ? "ON" : "OFF" } ?? "?").font(.caption2)
            }
        }
        .buttonStyle(.bordered)
        .accessibilityLabel("Server forwarding master")
        .accessibilityValue(master.enabled.map { $0 ? "On" : "Off" } ?? "Unknown")
        .sheet(isPresented: $showing) { IOSForwardingMasterPanel(master: master).environmentObject(model) }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            master.invalidate(); connectionRevision = UUID()
        }
        .task(id: "\(model.connected)-\(model.tunnelTransitioning)-\(model.unifiedSelectedProfile?.id ?? "")-\(connectionRevision)") {
            master.invalidate()
            guard model.connected, !model.tunnelTransitioning else { return }
            await master.request(model: model)
        }
        .onDisappear { master.invalidate() }
    }
}

struct IOSForwardingMasterPanel: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var master: IOSForwardingMaster
    @State private var proposed: IOSForwardingMaster.Intent?
    @State private var confirm = false
    @State private var transport = "both"
    @State private var from = ""
    @State private var to = ""
    @State private var target = ""
    @State private var connectionRevision = UUID()
    private var rule: RouterVPNForwardingPolicy.Rule? {
        guard let start = Int(from), let end = Int(to.isEmpty ? from : to),
              let targetPort = Int(target.isEmpty ? "0" : target) else { return nil }
        let rule = RouterVPNForwardingPolicy.Rule(transport: transport, from: start, to: end, targetPort: targetPort)
        return rule.isValid ? rule : nil
    }
    private var unavailable: Bool { master.busy || master.enabled == nil || !model.connected || model.tunnelTransitioning }

    var body: some View {
        NavigationStack {
            Form {
                Section("Live server state") {
                    LabeledContent("Forwarding master", value: master.enabled.map { $0 ? "On" : "Off" } ?? "Unknown")
                    if master.busy { ProgressView("Verifying through the tunnel…") }
                    Text(master.detail).font(.caption).foregroundStyle(.secondary)
                    Button("Refresh state") { Task { await master.request(model: model) } }
                        .disabled(master.busy || !model.connected || model.tunnelTransitioning)
                    if let enabled = master.enabled {
                        Button(enabled ? "Turn master off" : "Turn master on") {
                            proposed = master.intent(model: model, change: .master(!enabled))
                            confirm = proposed != nil
                        }
                            .disabled(master.busy || !model.connected || model.tunnelTransitioning)
                    }
                }
                Section("This tunnel peer's rules") {
                    Picker("Protocol", selection: $transport) {
                        Text("TCP + UDP").tag("both"); Text("TCP").tag("tcp"); Text("UDP").tag("udp")
                    }
                    TextField("External port / range start", text: $from).keyboardType(.numberPad)
                    TextField("Range end (blank for one port)", text: $to).keyboardType(.numberPad)
                    TextField("Target port (blank or 0 keeps the same ports)", text: $target).keyboardType(.numberPad)
                    Text("Ports must be 1–65535. A range must keep its target ports; the server rejects reserved or oversized ranges.").font(.caption).foregroundStyle(.secondary)
                    Button("Add rule") {
                        if let rule { proposed = master.intent(model: model, change: .add(rule)); confirm = proposed != nil }
                    }.disabled(unavailable || rule == nil)
                    Button("Clear this peer's rules", role: .destructive) {
                        proposed = master.intent(model: model, change: .clear); confirm = proposed != nil
                    }.disabled(unavailable)
                    if !master.ruleResult.isEmpty { Text(master.ruleResult).font(.caption) }
                    Text("The server forwards to this authenticated tunnel peer. Clearing leaves other peers and administrator-managed rules intact.").font(.caption).foregroundStyle(.secondary)
                }
                Section("Protected DMZ / administration") {
                    if let url = model.savedSetupCenterURL {
                        Link("Saved Setup Center — \(url.host ?? "home")", destination: url)
                    }
                    Text("Protected DMZ and persistent rule administration require signing in to the private home Setup Center. A saved pairing location may belong to a different node; check the server before changing it.").font(.caption).foregroundStyle(.secondary)
                }
                Section("Scope") {
                    Text("The forwarding master affects the server's existing forwarding, including other peers. Explicit rules target only this peer; a listening app and routable server ingress are still required.")
                    Text("Only the running VPN extension contacts the private agent. Rule changes require a server acknowledgement; the master is read back independently.").font(.caption).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Port forwarding")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .confirmationDialog("Change forwarding on \(model.unifiedSelectedProfile?.name ?? "this node")?", isPresented: $confirm, titleVisibility: .visible) {
                if let proposed {
                    Button(proposed.change.title, role: proposed.change.action == "clear" ? .destructive : nil) {
                        Task { await master.request(model: model, intent: proposed) }
                    }
                }
                Button("Cancel", role: .cancel) { }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                master.invalidate(); proposed = nil; confirm = false; connectionRevision = UUID()
            }
            .task(id: "\(model.connected)-\(model.tunnelTransitioning)-\(model.unifiedSelectedProfile?.id ?? "")-\(connectionRevision)") {
                master.invalidate(); proposed = nil; confirm = false
                while !Task.isCancelled {
                    await master.request(model: model)
                    do { try await Task.sleep(for: .seconds(5)) } catch { return }
                }
            }
            .onDisappear {
                proposed = nil; confirm = false
                if master.busy { master.invalidate() }
            }
        }
    }
}

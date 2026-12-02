import Foundation
@preconcurrency import NetworkExtension

/// Captures the actual proved native source, including compiled strategy assets
/// and both predecessor bundles. Restoration never reruns AUTO selection or
/// reloads a node from a mutable linked-node store.
@MainActor final class IOSSpeedLabTunnel {
    private static let provider = "com.eabusham.routervpn.PacketTunnel"
    static let ownerKey = IOSSpeedLabContext.ownerKey
    let identity: IOSSessionIdentity?
    private let savedProtocol: NETunnelProviderProtocol?
    private let savedRules: [NEOnDemandRule]
    private let savedOnDemand: Bool
    private let savedEnabled: Bool
    private let savedDescription: String?
    private let multihopExecution: IOSMultihopExecution.Capture?
    private let orderedExecution: IOSNodeChainExecutionControl?

    private init(identity: IOSSessionIdentity?, proto: NETunnelProviderProtocol?, manager: NETunnelProviderManager?, execution: IOSMultihopExecution.Capture? = nil, ordered: IOSNodeChainExecutionControl? = nil) throws {
        self.identity = identity
        multihopExecution = execution; orderedExecution = ordered
        savedProtocol = proto.map { $0.copy() as! NETunnelProviderProtocol }
        savedRules = (manager?.onDemandRules ?? []).map { $0.copy() as! NEOnDemandRule }
        // The app owns simple Connect rules. Do not silently flatten an unknown
        // system-edited evaluation rule into an unrestricted Connect rule.
        guard savedRules.allSatisfy({ $0 is NEOnDemandRuleConnect }) else {
            throw Self.issue("The saved native reconnect rule could not be captured exactly.")
        }
        savedOnDemand = manager?.isOnDemandEnabled ?? false
        savedEnabled = manager?.isEnabled ?? false
        savedDescription = manager?.localizedDescription
    }

    static func capture(model: RouterVPNModel, owner: UUID) async throws -> IOSSpeedLabTunnel {
        try model.iosSpeedLabOwnership.require(owner)
        try await IOSNodeChainExecutionControl.requireAvailable()
        try model.iosSpeedLabOwnership.require(owner)
        guard !model.tunnelTransitioning else { throw issue("Wait for the active VPN transition before testing a temporary path.") }
        let identity = model.activeSessionIdentity
        guard !model.connected || identity != nil else { throw issue("The original VPN runtime is not proved.") }
        let manager = try await ownedManager()
        try model.iosSpeedLabOwnership.require(owner)
        guard model.activeSessionIdentity == identity, !model.tunnelTransitioning else { throw CancellationError() }
        if let manager {
            guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  proto.providerBundleIdentifier == provider else { throw CancellationError() }
            if let identity {
                guard manager.connection.status == .connected,
                      manager.connection.connectedDate == identity.connectedAt,
                      proto.providerConfiguration?["bundle"] as? Data == identity.bundleData else { throw CancellationError() }
                let captured = try IOSSessionIdentity(connectedAt: identity.connectedAt, engine: identity.engine,
                    rawProfile: identity.rawProfile, bundleData: identity.bundleData,
                    configuration: proto.providerConfiguration ?? [:])
                guard captured.deviceMTU == identity.deviceMTU, captured.entryBundleData == identity.entryBundleData, captured.entryMode == identity.entryMode,
                      captured.nodeChainSource == identity.nodeChainSource,
                      captured.nodeChainExecutionSource == identity.nodeChainExecutionSource else { throw CancellationError() }
            } else {
                guard idle(manager), !model.connected, !manager.isOnDemandEnabled else { throw CancellationError() }
            }
            var execution: IOSMultihopExecution.Capture?
            if let identity, identity.nodeChainSource == nil, identity.nodeChainExecutionSource == nil,
               try IOSMultihopExecution.requiresCapture(configuration: proto.providerConfiguration ?? [:]) {
                execution = try await readExecution(manager, model: model, identity: identity, owner: owner)
            }
            var ordered: IOSNodeChainExecutionControl?
            if let identity, identity.nodeChainExecutionSource != nil {
                guard let connection = manager.connection as? NETunnelProviderSession else { throw CancellationError() }
                let source = try IOSNodeChainExecutionSession.Source.capture(identity)
                let expected = proto.copy() as! NETunnelProviderProtocol
                let control = IOSNodeChainExecutionControl(source: source, owner: owner,
                    send: { try await sendOrdered(connection, data: $0) }, current: {
                        try model.iosSpeedLabOwnership.require(owner)
                        guard model.connected, model.activeSessionIdentity == identity,
                              connection.status == .connected, connection.connectedDate == identity.connectedAt,
                              sameProtocol(manager.protocolConfiguration, expected) else { throw CancellationError() }
                    })
                try await control.capture(); ordered = control
            }
            do { return try IOSSpeedLabTunnel(identity: identity, proto: proto, manager: manager, execution: execution, ordered: ordered) }
            catch { try await ordered?.retire(); throw error }
        }
        guard identity == nil, !model.connected else { throw CancellationError() }
        return try IOSSpeedLabTunnel(identity: nil, proto: nil, manager: nil)
    }

    func requireRawStrategyRestart(requestedLockdown: Bool) throws {
        guard identity?.engine == "wireguard", let proto = savedProtocol,
              !requestedLockdown, !proto.includeAllNetworks, !proto.enforceRoutes, !savedOnDemand else {
            throw Self.issue("This WireGuard session uses system route protection. Disconnect it explicitly before starting a different strategy.")
        }
    }

    func stopOriginal(model: RouterVPNModel, owner: UUID) async throws {
        guard let identity else { return }
        try model.iosSpeedLabOwnership.require(owner)
        guard model.activeSessionIdentity == identity,
              let manager = try await Self.ownedManager(),
              let expected = savedProtocol else { throw CancellationError() }
        try model.iosSpeedLabOwnership.require(owner)
        guard manager.connection.status == .connected,
              manager.connection.connectedDate == identity.connectedAt, manager.isOnDemandEnabled == savedOnDemand,
              Self.sameRules(manager.onDemandRules ?? [], savedRules),
              Self.sameProtocol(manager.protocolConfiguration, expected) else { throw CancellationError() }
        try await orderedExecution?.verify()
        if let multihopExecution {
            let current = try await Self.readExecution(manager, model: model, identity: identity, owner: owner)
            guard current.source == multihopExecution.source, current.sessionID == multihopExecution.sessionID,
                  current.execution == multihopExecution.execution, current.pins == multihopExecution.pins else { throw IOSMultihopExecution.issue() }
        }
        try await Self.stop(manager, expected: expected, model: model, owner: owner)
    }

    /// A batch may receive a freshly proved original session after each trial,
    /// but it cannot adopt another source, route policy or execution as its new
    /// baseline. Runtime dates/proof epochs are the only renewed identities.
    func requireSameRestorationSource(as original: IOSSpeedLabTunnel, owner: UUID) throws {
        guard identity?.engine == original.identity?.engine,
              identity?.rawProfile == original.identity?.rawProfile,
              identity?.bundleData == original.identity?.bundleData,
              identity?.entryBundleData == original.identity?.entryBundleData,
              identity?.nodeChainSource == original.identity?.nodeChainSource,
              identity?.nodeChainExecutionSource == original.identity?.nodeChainExecutionSource,
              identity?.entryMode == original.identity?.entryMode else { throw CancellationError() }
        if original.savedProtocol == nil {
            guard identity == nil, !savedOnDemand,
                  savedProtocol == nil || savedProtocol?.providerConfiguration?[Self.ownerKey] as? String == owner.uuidString else {
                throw CancellationError()
            }
            return
        }
        guard let expected = try original.restorationProtocol(), let current = try restorationProtocol(),
              Self.sameProtocol(current, expected), savedEnabled == original.savedEnabled,
              savedOnDemand == original.savedOnDemand, savedDescription == original.savedDescription,
              Self.sameRules(savedRules, original.savedRules),
              multihopExecution?.source == original.multihopExecution?.source,
              multihopExecution?.execution == original.multihopExecution?.execution,
              multihopExecution?.pins == original.multihopExecution?.pins,
              orderedExecution?.source == original.orderedExecution?.source,
              orderedExecution?.restoration?.execution == original.orderedExecution?.restoration?.execution else { throw CancellationError() }
    }

    func requireMeasuredExecution(requested: String, selected: String) throws {
        guard ["local", "server", "auto"].contains(requested), ["local", "server"].contains(selected),
              requested == "auto" || requested == selected else { throw CancellationError() }
        if let orderedExecution {
            guard orderedExecution.source.requested == requested, orderedExecution.restoration?.execution == selected else { throw CancellationError() }
        } else if let multihopExecution {
            guard multihopExecution.source.requested == requested,
                  multihopExecution.execution == selected else { throw CancellationError() }
        } else {
            guard requested == "local", selected == "local" else { throw CancellationError() }
        }
    }

    /// Retains the exact just-proved winner across the final preference write.
    /// Removal of the temporary tag does not discard teardown authority: an
    /// unsuccessful selection commit may retire only these two exact protocol
    /// images and this native connection date, never a replacement session.
    @MainActor final class Adoption {
        let manager: NETunnelProviderManager
        let identity: IOSSessionIdentity
        let generation: UUID
        private let owner: UUID
        private let before: NETunnelProviderProtocol
        private let after: NETunnelProviderProtocol
        private let enabled: Bool, onDemand: Bool
        private let rules: [NEOnDemandRule]
        private let description: String?
        private var retirementPolicyWritten = false

        fileprivate init(model: RouterVPNModel, manager: NETunnelProviderManager, owner: UUID,
                         identity: IOSSessionIdentity, proto: NETunnelProviderProtocol) {
            self.manager = manager; self.owner = owner; self.identity = identity
            generation = model.iosConnectGeneration
            before = proto.copy() as! NETunnelProviderProtocol
            after = proto.copy() as! NETunnelProviderProtocol
            after.providerConfiguration?.removeValue(forKey: IOSSpeedLabTunnel.ownerKey)
            enabled = manager.isEnabled; onDemand = manager.isOnDemandEnabled
            rules = (manager.onDemandRules ?? []).map { $0.copy() as! NEOnDemandRule }
            description = manager.localizedDescription
        }

        func requireCurrent(model: RouterVPNModel, released: Bool = false) throws {
            try model.iosSpeedLabOwnership.require(owner)
            guard model.iosConnectGeneration == generation, model.activeSessionIdentity == identity,
                  model.connected, !model.tunnelTransitioning, !model.iosUserDisconnectInProgress,
                  manager.connection.status == .connected, manager.connection.connectedDate == identity.connectedAt,
                  manager.isEnabled == enabled, manager.isOnDemandEnabled == onDemand,
                  manager.localizedDescription == description,
                  IOSSpeedLabTunnel.sameRules(manager.onDemandRules ?? [], rules),
                  IOSSpeedLabTunnel.sameProtocol(manager.protocolConfiguration, after) ||
                    (!released && IOSSpeedLabTunnel.sameProtocol(manager.protocolConfiguration, before)) else {
                throw CancellationError()
            }
        }

        func releaseTemporaryMarker(model: RouterVPNModel, validate: @MainActor () throws -> Void) async throws {
            try Task.checkCancellation(); try requireCurrent(model: model); try validate()
            manager.protocolConfiguration = after.copy() as! NETunnelProviderProtocol
            try await manager.saveToPreferences()
            try Task.checkCancellation(); try requireCurrent(model: model); try validate()
            try await manager.loadFromPreferences()
            try Task.checkCancellation(); try requireCurrent(model: model, released: true); try validate()
        }

        func retire(model: RouterVPNModel) async throws {
            guard model.iosSpeedLabOwnership.owns(owner), !model.iosSpeedLabOwnership.userDisconnected(owner),
                  !model.iosUserDisconnectInProgress else { throw CancellationError() }
            do { try await manager.loadFromPreferences() }
            catch { throw IOSSpeedLabTunnel.pendingRetirement(error) }
            guard model.iosSpeedLabOwnership.owns(owner),
                  let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  IOSSpeedLabTunnel.sameProtocol(proto, before) || IOSSpeedLabTunnel.sameProtocol(proto, after),
                  IOSSpeedLabTunnel.idle(manager) || manager.connection.connectedDate == identity.connectedAt else {
                throw CancellationError()
            }
            try requireRetirementPolicy()
            if IOSSpeedLabTunnel.idle(manager), !manager.isOnDemandEnabled { return }
            do {
                try await IOSSpeedLabTunnel.stop(manager, expected: proto.copy() as! NETunnelProviderProtocol,
                    model: model, owner: owner, retiring: true, capturedAdoption: true,
                    requireCapturedPolicy: { try self.requireRetirementPolicy() },
                    capturedPolicyReleased: { self.retirementPolicyWritten = true })
            } catch is CancellationError { throw CancellationError() }
            catch { throw IOSSpeedLabTunnel.pendingRetirement(error) }
        }

        private func requireRetirementPolicy() throws {
            guard manager.isEnabled == enabled, manager.localizedDescription == description,
                  (manager.isOnDemandEnabled == onDemand && IOSSpeedLabTunnel.sameRules(manager.onDemandRules ?? [], rules)) ||
                    (retirementPolicyWritten && !manager.isOnDemandEnabled && (manager.onDemandRules ?? []).isEmpty) else {
                throw CancellationError()
            }
        }
    }

    static func captureAdoption(model: RouterVPNModel, owner: UUID, expected: IOSSpeedLabTunnel) async throws -> Adoption {
        try model.iosSpeedLabOwnership.require(owner)
        guard model.connected, !model.tunnelTransitioning, let identity = model.activeSessionIdentity else { throw CancellationError() }
        let generation = model.iosConnectGeneration
        guard let manager = try await ownedManager(), let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              expected.identity == identity, let frozen = expected.savedProtocol,
              sameProtocol(proto, frozen), manager.isEnabled == expected.savedEnabled,
              manager.isOnDemandEnabled == expected.savedOnDemand,
              manager.localizedDescription == expected.savedDescription,
              sameRules(manager.onDemandRules ?? [], expected.savedRules),
              proto.providerConfiguration?[ownerKey] as? String == owner.uuidString,
              proto.providerConfiguration?["bundle"] as? Data == identity.bundleData,
              model.iosConnectGeneration == generation, model.activeSessionIdentity == identity else { throw CancellationError() }
        let value = Adoption(model: model, manager: manager, owner: owner, identity: identity, proto: proto)
        try value.requireCurrent(model: model)
        return value
    }

    static func stopTemporary(model: RouterVPNModel, owner: UUID) async throws {
        guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() }
        let captured: NETunnelProviderManager?
        do { captured = try await ownedManager() }
        catch {
            // An unavailable or ambiguous preferences read cannot prove that
            // the temporary native owner retired. Keep its transaction and
            // MTU lease until a later read can identify and stop that owner.
            guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() }
            throw pendingRetirement(error)
        }
        guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() }
        guard let manager = captured else {
            // A removed manager must also clear the cached model before any
            // saved selection is restored. An unreadable second lookup is
            // still unknown and retains the same cleanup lease.
            await model.refreshTunnelStatus()
            guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() }
            guard !model.connected, !model.tunnelTransitioning, !model.iosUserDisconnectInProgress else {
                throw pendingRetirement(issue("Native status is still unverified after the captured manager disappeared."))
            }
            return
        }
        if idle(manager), !manager.isOnDemandEnabled { await model.refreshTunnelStatus(); return }
        guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              proto.providerConfiguration?[ownerKey] as? String == owner.uuidString else {
            throw issue("A newer VPN owner replaced the temporary Speed Lab path.")
        }
        let expected = proto.copy() as! NETunnelProviderProtocol
        do { try await stop(manager, expected: expected, model: model, owner: owner, retiring: true) }
        catch is CancellationError { throw CancellationError() }
        catch {
            // The last captured manager still belongs to this transaction.
            // A timed-out stop or unavailable preferences is not retirement.
            // Its caller retains the MTU hold and retries the same owner.
            guard sameProtocol(manager.protocolConfiguration, expected) else { throw CancellationError() }
            throw pendingRetirement(error)
        }
    }

    private static func pendingRetirement(_ error: Error) -> NSError {
        NSError(domain: "RouterVPN.SpeedLab", code: 62,
                userInfo: [NSLocalizedDescriptionKey: "The captured temporary VPN has not finished shutdown: \(error.localizedDescription)"])
    }

    static func retirementPending(_ error: Error) -> Bool {
        let error = error as NSError
        return error.domain == "RouterVPN.SpeedLab" && error.code == 62
    }

    static func recoverTemporary(model: RouterVPNModel, owner: UUID) async throws {
        let token = try model.iosSpeedLabOwnership.begin(owner: owner) {
            model.iosConnectGeneration = UUID()
        }
        defer { model.iosSpeedLabOwnership.finish(token) }
        try await IOSSpeedLabContext.$owner.withValue(token) {
            try await stopTemporary(model: model, owner: token)
        }
    }

    private static func stop(_ manager: NETunnelProviderManager, expected: NETunnelProviderProtocol,
                             model: RouterVPNModel, owner: UUID, retiring: Bool = false,
                             capturedAdoption: Bool = false,
                             requireCapturedPolicy: (@MainActor () throws -> Void)? = nil,
                             capturedPolicyReleased: (@MainActor () -> Void)? = nil) async throws {
        func requireOwner() throws {
            if retiring {
                guard model.iosSpeedLabOwnership.owns(owner), !model.iosUserDisconnectInProgress,
                      !model.iosSpeedLabOwnership.userDisconnected(owner),
                      capturedAdoption || (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[ownerKey] as? String == owner.uuidString else { throw CancellationError() }
            } else { try model.iosSpeedLabOwnership.require(owner) }
            try requireCapturedPolicy?()
        }
        try requireOwner()
        guard sameProtocol(manager.protocolConfiguration, expected) else { throw CancellationError() }
        let date = manager.connection.connectedDate
        manager.isOnDemandEnabled = false; manager.onDemandRules = []
        capturedPolicyReleased?()
        try await manager.saveToPreferences()
        try requireOwner()
        try await manager.loadFromPreferences()
        try requireOwner()
        guard sameProtocol(manager.protocolConfiguration, expected), !manager.isOnDemandEnabled,
              (manager.onDemandRules ?? []).isEmpty,
              manager.connection.connectedDate == date else { throw CancellationError() }
        model.iosConnectGeneration = UUID()
        manager.connection.stopVPNTunnel()
        let deadline = ProcessInfo.processInfo.systemUptime + 20
        while !idle(manager), ProcessInfo.processInfo.systemUptime < deadline {
            try requireOwner()
            try await Task.sleep(for: .milliseconds(100))
        }
        try requireOwner()
        try await manager.loadFromPreferences()
        try requireOwner()
        guard idle(manager), sameProtocol(manager.protocolConfiguration, expected),
              !manager.isOnDemandEnabled, (manager.onDemandRules ?? []).isEmpty else {
            throw issue("Temporary Speed Lab tunnel did not fully stop.")
        }
        await model.refreshTunnelStatus()
        try requireOwner()
        guard !model.connected, !model.tunnelTransitioning else { throw issue("The captured native stop is not verified.") }
    }

    /// A draft that created the first system VPN preference must return it to
    /// the original absence after its own native session has joined.
    func retireNewCandidateManager(model: RouterVPNModel, owner: UUID, input: String) async throws {
        guard savedProtocol == nil else { return }
        func requireIdleOwner() throws {
            guard model.iosSpeedLabOwnership.mayRestoreSelection(owner), !model.connected,
                  !model.tunnelTransitioning, model.activeSessionIdentity == nil else { throw CancellationError() }
        }
        try requireIdleOwner()
        guard let manager = try await Self.ownedManager() else { return }
        try requireIdleOwner()
        try await manager.loadFromPreferences()
        try requireIdleOwner()
        guard Self.idle(manager), !manager.isOnDemandEnabled, (manager.onDemandRules ?? []).isEmpty,
              let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let configuration = proto.providerConfiguration,
              configuration[Self.ownerKey] as? String == owner.uuidString,
              configuration[IOSNodeChainProviderCapture.executionKey] as? String == input else { throw CancellationError() }
        try await manager.removeFromPreferences()
        try requireIdleOwner()
        guard try await Self.ownedManager() == nil else { throw CancellationError() }
        try requireIdleOwner()
    }

    func restore(model: RouterVPNModel, owner: UUID, reconnect: Bool,
                 captureRestoredOwner: @MainActor (IOSSessionIdentity?, UUID) throws -> Void = { _, _ in }) async throws {
        func requireOwner() throws {
            guard reconnect ? model.iosSpeedLabOwnership.current(owner) : model.iosSpeedLabOwnership.mayRestoreSelection(owner) else { throw CancellationError() }
        }
        try requireOwner()
        if !reconnect { try await orderedExecution?.retire(); try requireOwner() }
        guard savedProtocol != nil else {
            guard !model.connected, !model.tunnelTransitioning, model.activeSessionIdentity == nil else { throw CancellationError() }
            try captureRestoredOwner(nil, model.iosConnectGeneration)
            return
        }
        guard let manager = try await Self.ownedManager() else { throw Self.issue("The original native VPN manager was removed.") }
        try requireOwner()
        guard Self.idle(manager), !model.connected, !model.tunnelTransitioning else { throw CancellationError() }
        guard let proto = try restorationProtocol() else { return }
        manager.protocolConfiguration = proto
        manager.localizedDescription = savedDescription
        manager.isEnabled = savedEnabled
        let onDemand = reconnect ? savedOnDemand : false
        let rules = reconnect ? savedRules : []
        // Re-enabling On Demand while idle may start the VPN before its
        // captured MTU lease reaches startVPNTunnel. Restore it only after the
        // explicit held start has passed fresh proof.
        manager.isOnDemandEnabled = false
        manager.onDemandRules = rules.map { $0.copy() as! NEOnDemandRule }
        try await manager.saveToPreferences()
        try requireOwner()
        try await manager.loadFromPreferences()
        try requireOwner()
        guard Self.sameProtocol(manager.protocolConfiguration, proto), manager.isEnabled == savedEnabled,
              !manager.isOnDemandEnabled,
              Self.sameRules(manager.onDemandRules ?? [], rules), Self.idle(manager) else {
            throw Self.issue("The original native VPN source did not survive preference readback.")
        }
        guard reconnect, let identity else {
            try captureRestoredOwner(nil, model.iosConnectGeneration)
            return
        }
        model.iosConnectGeneration = UUID()
        let generation = model.iosConnectGeneration
        let hold = IOSMTUMeasurementGate.current
        guard !hold.isEmpty else { throw Self.issue("Original-path restoration lost its MTU measurement lease.") }
        var options: [String: NSObject] = ["routervpn_mtu_hold": hold as NSString]
        if let multihopExecution {
            options[IOSMultihopExecution.launchKey] = String(decoding: try multihopExecution.encoded(), as: UTF8.self) as NSString
        }
        if let orderedExecution { options.merge(try orderedExecution.options()) { _, captured in captured } }
        try identity.deviceMTU.require((manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration)
        try manager.connection.startVPNTunnel(options: options)
        let tor = ["external-tor", "external-tor-bridge"].contains(identity.rawProfile)
        var restoreTimeout: TimeInterval = tor ? 210 : 130
        if identity.engine == "multihop-libbox", let multihopExecution {
            restoreTimeout = max(130, 10 + (try IOSMultihopExecution.startupTimeout(execution: multihopExecution.execution,
                entryMode: multihopExecution.source.entryMode, exitMode: multihopExecution.source.exitMode)))
        }
        let deadline = ProcessInfo.processInfo.systemUptime + restoreTimeout
        var sawTransition = false
        while ProcessInfo.processInfo.systemUptime < deadline {
            try model.iosSpeedLabOwnership.require(owner)
            guard model.iosConnectGeneration == generation, Self.sameProtocol(manager.protocolConfiguration, proto) else { throw CancellationError() }
            if [.connecting, .reasserting, .connected].contains(manager.connection.status) { sawTransition = true }
            if manager.connection.status == .disconnecting || sawTransition && Self.idle(manager) {
                throw Self.issue("The original VPN stopped before its fresh path proof completed.")
            }
            await model.refreshTunnelStatus()
            try model.iosSpeedLabOwnership.require(owner)
            if let restored = model.activeSessionIdentity, model.connected, !model.tunnelTransitioning {
                guard restored.deviceMTU == identity.deviceMTU, restored.engine == identity.engine, restored.rawProfile == identity.rawProfile,
                      restored.bundleData == identity.bundleData, restored.entryBundleData == identity.entryBundleData,
                      restored.nodeChainSource == identity.nodeChainSource,
                      restored.nodeChainExecutionSource == identity.nodeChainExecutionSource,
                      restored.entryMode == identity.entryMode else {
                    throw Self.issue("Restoration proved a different runtime or predecessor source.")
                }
                if let multihopExecution {
                    let current = try await Self.readExecution(manager, model: model, identity: restored, owner: owner)
                    guard current.source == multihopExecution.source, current.execution == multihopExecution.execution,
                          current.pins == multihopExecution.pins,
                          current.sessionID != multihopExecution.sessionID else { throw IOSMultihopExecution.issue() }
                }
                if let orderedExecution {
                    guard let connection = manager.connection as? NETunnelProviderSession else { throw CancellationError() }
                    try await orderedExecution.proveRestored(send: { try await Self.sendOrdered(connection, data: $0) }, current: {
                        try requireOwner()
                        guard model.iosConnectGeneration == generation, model.activeSessionIdentity == restored,
                              connection.status == .connected, connection.connectedDate == restored.connectedAt,
                              Self.sameProtocol(manager.protocolConfiguration, proto) else { throw CancellationError() }
                    })
                }
                if onDemand {
                    manager.isOnDemandEnabled = true
                    try await manager.saveToPreferences()
                    try requireOwner()
                    try await manager.loadFromPreferences()
                    try requireOwner()
                    guard model.activeSessionIdentity == restored, manager.connection.status == .connected,
                          manager.connection.connectedDate == restored.connectedAt,
                          Self.sameProtocol(manager.protocolConfiguration, proto), manager.isOnDemandEnabled,
                          Self.sameRules(manager.onDemandRules ?? [], rules) else {
                        throw Self.issue("The restored reconnect policy belongs to another native session.")
                    }
                }
                try requireOwner()
                guard model.iosConnectGeneration == generation, model.activeSessionIdentity == restored,
                      manager.connection.status == .connected, manager.connection.connectedDate == restored.connectedAt,
                      Self.sameProtocol(manager.protocolConfiguration, proto) else { throw CancellationError() }
                try captureRestoredOwner(restored, generation)
                return
            }
            try await Task.sleep(for: .milliseconds(150))
        }
        throw Self.issue("The original VPN has not completed its fresh path proof; inspect its status or Disconnect.")
    }

    private func restorationProtocol() throws -> NETunnelProviderProtocol? {
        guard let savedProtocol else { return nil }
        let proto = savedProtocol.copy() as! NETunnelProviderProtocol
        if let identity, var configuration = proto.providerConfiguration, configuration["strategy_catalog"] != nil {
            let candidates = try IOSStrategyWire.catalog(configuration).filter { $0.raw == identity.rawProfile }
            guard candidates.count == 1 else { throw Self.issue("The exact original raw runtime is absent from its frozen catalog.") }
            let plan = try IOSStrategyPlan(kind: .manual, candidates: candidates)
            configuration["strategy"] = try plan.object()
            configuration["mode"] = identity.rawProfile
            configuration["rawProfileID"] = identity.rawProfile
            configuration["modeCandidates"] = [identity.rawProfile]
            configuration["logicalMode"] = candidates[0].logical
            proto.providerConfiguration = configuration
        }
        return proto
    }

    private final class OrderedReply: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<Data, Error>?
        init(_ continuation: CheckedContinuation<Data, Error>) { self.continuation = continuation }
        func finish(_ data: Data?) {
            lock.lock(); let waiting = continuation; continuation = nil; lock.unlock()
            guard let waiting else { return }
            if let data, !data.isEmpty, data.count <= 20 * 1024 { waiting.resume(returning: data) }
            else { waiting.resume(throwing: IOSNodeChainExecutionSession.issue()) }
        }
    }
    static func sendOrdered(_ connection: NETunnelProviderSession, data: Data) async throws -> Data {
        guard data.count <= 1024 else { throw IOSNodeChainExecutionSession.issue() }
        return try await withCheckedThrowingContinuation { continuation in
            let reply = OrderedReply(continuation)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 4) { reply.finish(nil) }
            do { try connection.sendProviderMessage(data) { reply.finish($0) } }
            catch { reply.finish(nil) }
        }
    }

    private static func readExecution(_ manager: NETunnelProviderManager, model: RouterVPNModel,
                                      identity: IOSSessionIdentity, owner: UUID) async throws -> IOSMultihopExecution.Capture {
        try model.iosSpeedLabOwnership.require(owner)
        let entryKey = identity.engine == "external-libbox"
            ? (["external-tor", "external-tor-bridge"].contains(identity.rawProfile) ? "tor_entry_bundle" : "external_entry_bundle")
            : "entryBundle"
        guard model.activeSessionIdentity == identity, model.connected,
              let connection = manager.connection as? NETunnelProviderSession,
              connection.status == .connected, connection.connectedDate == identity.connectedAt,
              let config = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              config["bundle"] as? Data == identity.bundleData, config[entryKey] as? Data == identity.entryBundleData else { throw CancellationError() }
        let source = try IOSMultihopExecution.Source(configuration: config, digest: RouterVPNModel.iosStrategyDigest)
        let request = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        let data = try await IOSMTUControl.send(connection, operation: "speed-lab-execution", request: request, session: "")
        try model.iosSpeedLabOwnership.require(owner)
        guard model.activeSessionIdentity == identity, model.connected,
              connection.status == .connected, connection.connectedDate == identity.connectedAt,
              let after = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              after["bundle"] as? Data == identity.bundleData, after[entryKey] as? Data == identity.entryBundleData else { throw CancellationError() }
        guard try IOSMultihopExecution.Source(configuration: after, digest: RouterVPNModel.iosStrategyDigest) == source else { throw CancellationError() }
        return try IOSMultihopExecution.Capture.decode(data, source: source, request: request)
    }

    private static func ownedManager() async throws -> NETunnelProviderManager? {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == provider
        }
        return try IOSManagedAppRouting.personalManager(managers)
    }

    private static func idle(_ manager: NETunnelProviderManager) -> Bool {
        manager.connection.status == .disconnected || manager.connection.status == .invalid
    }

    private static func sameProtocol(_ actual: NEVPNProtocol?, _ expected: NETunnelProviderProtocol) -> Bool {
        guard let actual = actual as? NETunnelProviderProtocol,
              actual.providerBundleIdentifier == expected.providerBundleIdentifier,
              actual.serverAddress == expected.serverAddress,
              actual.includeAllNetworks == expected.includeAllNetworks, actual.enforceRoutes == expected.enforceRoutes,
              actual.excludeLocalNetworks == expected.excludeLocalNetworks,
              actual.excludeAPNs == expected.excludeAPNs, actual.excludeCellularServices == expected.excludeCellularServices else { return false }
        return NSDictionary(dictionary: actual.providerConfiguration ?? [:]).isEqual(to: expected.providerConfiguration ?? [:])
    }

    private static func sameRules(_ actual: [NEOnDemandRule], _ expected: [NEOnDemandRule]) -> Bool {
        guard actual.count == expected.count else { return false }
        return zip(actual, expected).allSatisfy { a, b in
            a is NEOnDemandRuleConnect && b is NEOnDemandRuleConnect && a.action == b.action &&
            a.interfaceTypeMatch == b.interfaceTypeMatch && a.dnsSearchDomainMatch == b.dnsSearchDomainMatch &&
            a.dnsServerAddressMatch == b.dnsServerAddressMatch && a.ssidMatch == b.ssidMatch && a.probeURL == b.probeURL
        }
    }

    private static func issue(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.SpeedLab", code: 61, userInfo: [NSLocalizedDescriptionKey: text])
    }
}

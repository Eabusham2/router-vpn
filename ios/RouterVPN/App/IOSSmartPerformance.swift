import CryptoKit
import CoreFoundation
import Foundation
import Libbox
@preconcurrency import NetworkExtension

/// Statistics carry no transferable path proof. Every candidate still passes
/// the provider's captured policy, fresh native proof and MTU activation.
struct IOSSmartPerformanceSample: Sendable {
    let mode: String
    let download: Double
    let upload: Double
    let idle: Double
    let downloadLoaded: Double
    let uploadLoaded: Double
    let observed: Int64

    func valid(now: Int64) -> Bool {
        IOSStrategyCandidate.validID(mode) && observed > 0 && observed <= now && now - observed <= 900_000 &&
            [download, upload, idle, downloadLoaded, uploadLoaded].allSatisfy { $0.isFinite && $0 > 0 }
    }

    init?(mode: String, measurement: IOSSpeedLabMeasurement, now: Int64) {
        guard measurement.idle.samples >= 3, measurement.idle.failed == 0,
              measurement.download.loadedLatency.samples >= 2, measurement.download.loadedLatency.failed == 0,
              measurement.upload.loadedLatency.samples >= 2, measurement.upload.loadedLatency.failed == 0 else { return nil }
        self.mode = mode; download = measurement.download.mbps; upload = measurement.upload.mbps
        idle = measurement.idle.medianMs
        downloadLoaded = measurement.download.loadedLatency.medianMs
        uploadLoaded = measurement.upload.loadedLatency.medianMs
        let milliseconds = measurement.finishedAt.timeIntervalSince1970 * 1000
        guard milliseconds.isFinite, milliseconds > 0, milliseconds < Double(Int64.max) else { return nil }
        observed = Int64(milliseconds)
        guard valid(now: now) else { return nil }
    }

    var object: [String: Any] {
        ["mode": mode, "download_mbps": download, "upload_mbps": upload, "idle_ms": idle,
         "download_loaded_ms": downloadLoaded, "upload_loaded_ms": uploadLoaded, "observed_unix_ms": observed]
    }
}

@MainActor final class IOSSmartPerformanceCache {
    private var values: [String: IOSSmartPerformanceSample] = [:]
    static var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    func get(_ key: String, now: Int64) -> IOSSmartPerformanceSample? {
        guard let value = values[key], value.valid(now: now) else { values.removeValue(forKey: key); return nil }
        return value
    }

    func put(_ key: String, _ value: IOSSmartPerformanceSample, now: Int64) {
        guard !key.isEmpty, value.valid(now: now) else { return }
        values = values.filter { $0.value.valid(now: now) }
        if values[key] == nil, values.count >= 128,
           let oldest = values.min(by: { $0.value.observed < $1.value.observed })?.key { values.removeValue(forKey: oldest) }
        values[key] = value
    }

    static func rank(_ samples: [IOSSmartPerformanceSample]) throws -> [String] {
        let now = Self.now
        let valid = samples.filter { $0.valid(now: now) }
        guard valid.count <= 128 else { throw IOSStrategyWire.failure("SMART statistics exceeded their private bound.") }
        let request = try JSONSerialization.data(withJSONObject: ["schema": 1, "samples": valid.map(\.object)], options: [.sortedKeys])
        guard request.count <= 65_536, let text = String(data: request, encoding: .utf8) else { throw IOSStrategyWire.failure("SMART statistics are not bounded JSON.") }
        var failure: NSError?
        let response: String? = LibboxRouterRankSmartPerformance(text, &failure)
        if let failure { throw failure }
        guard let response, response.utf8.count <= 65_536,
              let object = try JSONSerialization.jsonObject(with: Data(response.utf8)) as? [String: Any],
              Set(object.keys) == ["schema", "ranked_modes"],
              let schema = object["schema"] as? NSNumber, CFGetTypeID(schema) != CFBooleanGetTypeID(), schema == NSNumber(value: 1),
              let order = object["ranked_modes"] as? [String], Set(order).count == order.count,
              order.allSatisfy({ mode in valid.contains(where: { $0.mode == mode }) }) else {
            throw IOSStrategyWire.failure("SMART returned an invalid statistics-only rank.")
        }
        return order
    }
}

@MainActor struct IOSSmartManagerReadback {
    let protocolSource: Data
    let bundleDigest: String
    let connectedAt: Date
    let providerSession: String
    let runtimeEpoch: String
    let personalEligible: Bool
    let observedUptime: Double

    static func protocolIdentity(_ manager: NETunnelProviderManager) throws -> Data {
        guard let value = manager.protocolConfiguration as? NETunnelProviderProtocol else { throw CancellationError() }
        let rules: [[String: Any]] = (manager.copyAppRules() ?? []).map {
            ["signing_id": $0.matchSigningIdentifier, "domains": $0.matchDomains ?? []]
        }
        return try JSONSerialization.data(withJSONObject: [
            "provider": value.providerBundleIdentifier ?? "", "server": value.serverAddress ?? "",
            "include_all": value.includeAllNetworks, "enforce": value.enforceRoutes,
            "exclude_lan": value.excludeLocalNetworks, "exclude_apns": value.excludeAPNs,
            "exclude_cellular": value.excludeCellularServices, "enabled": manager.isEnabled,
            "on_demand": manager.isOnDemandEnabled, "routing_method": manager.routingMethod.rawValue,
            "app_rules": rules
        ], options: [.sortedKeys])
    }

    init?(manager: NETunnelProviderManager, status: IOSStrategyStatus, bundleData: Data) {
        guard status.isProven, let date = manager.connection.connectedDate,
              let source = try? Self.protocolIdentity(manager),
              let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              configuration["bundle"] as? Data == bundleData,
              let bundle = try? JSONDecoder().decode(ClientBundle.self, from: bundleData),
              let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle) else { return nil }
        protocolSource = source; connectedAt = date
        bundleDigest = RouterVPNModel.iosStrategyDigest(bundleData)
        providerSession = status.providerSession; runtimeEpoch = status.runtimeEpoch
        personalEligible = manager.routingMethod == .destinationIP && (manager.copyAppRules()?.isEmpty ?? true) &&
            (profile.splitTunnelMode ?? "off") == "off" && (profile.splitTunnelApps?.isEmpty ?? true)
        observedUptime = ProcessInfo.processInfo.systemUptime
    }
}

@MainActor private struct IOSSmartCapturedWork {
    let manager: NETunnelProviderManager
    let connection: NETunnelProviderSession
    let connectedAt: Date
    let source: ClientBundle
    let sourceData: Data
    let bundleData: Data
    let bundleDigest: String
    let configuration: [String: Any]
    let protocolSource: Data
    let generation: UUID
    let providerSession: String
    let requestID: String
    let catalog: [IOSStrategyCandidate]
    let candidates: [IOSStrategyCandidate]
    let network: UInt64?
    let device: IOSDeviceMTUPreference

    static func protocolIdentity(_ manager: NETunnelProviderManager) throws -> Data {
        try IOSSmartManagerReadback.protocolIdentity(manager)
    }

    func require(_ model: RouterVPNModel, owner: UUID, allowSuperseded: Bool = false, stable: Bool = false) throws {
        try Task.checkCancellation()
        if allowSuperseded { guard model.iosSpeedLabOwnership.owns(owner) else { throw CancellationError() } }
        else { try model.iosSpeedLabOwnership.require(owner) }
        guard model.iosConnectGeneration == generation, !model.iosUserDisconnectInProgress,
              let current = model.bundle, try model.iosStrategySource(current) == sourceData,
              allowSuperseded || network == nil || IOSViaEntryNetwork.shared.current == network,
              (stable ? connection.status == .connected : [.connected, .reasserting].contains(connection.status)),
              connection.connectedDate == connectedAt,
              let now = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              NSDictionary(dictionary: now).isEqual(to: configuration),
              now["bundle"] as? Data == bundleData,
              try Self.protocolIdentity(manager) == protocolSource else { throw CancellationError() }
        try device.require(now)
    }

    func freshManager(_ model: RouterVPNModel, owner: UUID, allowSuperseded: Bool = false) async throws -> (NETunnelProviderManager, NETunnelProviderSession) {
        try require(model, owner: owner, allowSuperseded: allowSuperseded)
        let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
        }
        try require(model, owner: owner, allowSuperseded: allowSuperseded)
        guard let fresh = try IOSManagedAppRouting.activeManager(managers),
              let connection = fresh.connection as? NETunnelProviderSession,
              [.connected, .reasserting].contains(connection.status), connection.connectedDate == connectedAt,
              let configuration = (fresh.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              NSDictionary(dictionary: configuration).isEqual(to: self.configuration),
              try Self.protocolIdentity(fresh) == protocolSource else { throw CancellationError() }
        return (fresh, connection)
    }

    func requireMeasurement(_ model: RouterVPNModel, owner: UUID, epoch: String) throws {
        try require(model, owner: owner, stable: true)
        let now = ProcessInfo.processInfo.systemUptime
        guard let readback = model.iosSmartManagerReadback, readback.personalEligible,
              readback.protocolSource == protocolSource, readback.bundleDigest == bundleDigest,
              readback.connectedAt == connectedAt, readback.providerSession == providerSession,
              readback.runtimeEpoch == epoch, readback.observedUptime <= now,
              now - readback.observedUptime <= 2 else { throw IOSSpeedLabRouteMonitor.failure() }
    }

    func key(_ mode: String) throws -> String {
        guard let network else { throw CancellationError() }
        let captured = try JSONDecoder().decode(ClientBundle.self, from: bundleData)
        guard let files = captured.profiles[mode] else { throw CancellationError() }
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let assets = RouterVPNModel.iosStrategyDigest(try encoder.encode(files))
        let identity = "\(network)\u{0}\(RouterVPNModel.iosStrategyDigest(sourceData))\u{0}\(RouterVPNModel.iosStrategyDigest(protocolSource))\u{0}\(device.value):\(device.revision)\u{0}\(mode)\u{0}\(assets)"
        return RouterVPNModel.iosStrategyDigest(Data(identity.utf8))
    }
}

@MainActor extension RouterVPNModel {
    /// The initial path is already published. A separate retained task keeps
    /// the existing user-action owner until its measurement/restore work drains.
    func startIOSSmartOptimization(source: ClientBundle, selections: [IOSRuntimeSelection]) {
        guard IOSSpeedLabContext.owner == nil, !iosSpeedLabOwnership.active,
              iosSmartOptimizationTask == nil, connected, !tunnelTransitioning,
              let initial = iosStrategyStatus, initial.kind == .smart, initial.isProven,
              initial.optimizationPhase == .ready, let identity = activeSessionIdentity,
              identity.providerSession == initial.providerSession, identity.runtimeEpoch == initial.runtimeEpoch,
              let sourceData = try? iosStrategySource(source) else { return }
        let generation = iosConnectGeneration, id = UUID()
        var worker: Task<Void, Never>?
        let owner: UUID
        do { owner = try iosSpeedLabOwnership.begin { worker?.cancel() } }
        catch { return }
        iosSmartOptimizationID = id
        // Retain the initial hold before its startup caller can release it.
        let backgroundMTU = IOSMTUMeasurementGate.acquire()
        let task = Task { @MainActor [weak self] in
            await IOSSpeedLabContext.$startupAdmission.withValue(nil) {
                await IOSSpeedLabContext.$startupClaimed.withValue(nil) {
                    await IOSSpeedLabContext.$candidateAdmission.withValue(nil) {
                        await IOSSpeedLabContext.$restoringSelection.withValue(false) {
            guard let self else { _ = IOSMTUMeasurementGate.release(backgroundMTU); return }
            var captured: IOSSmartCapturedWork?
            var completed = false
            defer {
                self.iosSpeedLabOwnership.finish(owner)
                if self.iosSmartOptimizationID == id { self.iosSmartOptimizationTask = nil; self.iosSmartOptimizationID = nil }
            }
            do {
                try self.iosSpeedLabOwnership.require(owner)
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                guard let manager = try IOSManagedAppRouting.activeManager(managers.filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
                }), let connection = manager.connection as? NETunnelProviderSession,
                      let configuration = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
                      let data = configuration["bundle"] as? Data,
                      data == identity.bundleData, connection.connectedDate == identity.connectedAt,
                      configuration["strategy_source_digest"] as? String == Self.iosStrategyDigest(sourceData) else { throw CancellationError() }
                try self.requireIOSStrategyPreparation(generation, source: source, manager: manager, disconnected: false)
                let catalog = try IOSStrategyWire.catalog(configuration)
                let refs = selections.map { IOSStrategyCandidate(raw: $0.rawProfileID, logical: $0.logicalModeID) }.filter(catalog.contains)
                guard refs.count == initial.candidateCount, Set(refs.map(\.raw)).count == refs.count,
                      refs.contains(IOSStrategyCandidate(raw: initial.provenRaw, logical: initial.provenLogical)) else { throw CancellationError() }
                let profile = IOSDNSRuntimePolicy.selectedProfile(in: source)
                let appRouteEligible = manager.routingMethod == .destinationIP && (manager.copyAppRules()?.isEmpty ?? true) &&
                    (profile?.splitTunnelMode ?? "off") == "off" && (profile?.splitTunnelApps?.isEmpty ?? true)
                let network: UInt64?
                if appRouteEligible {
                    do { network = try await IOSViaEntryNetwork.shared.snapshot() }
                    catch is CancellationError { throw CancellationError() }
                    catch { network = nil }
                } else { network = nil }
                let work = IOSSmartCapturedWork(manager: manager, connection: connection, connectedAt: identity.connectedAt,
                    source: source, sourceData: sourceData, bundleData: data, bundleDigest: Self.iosStrategyDigest(data),
                    configuration: configuration, protocolSource: try IOSSmartCapturedWork.protocolIdentity(manager),
                    generation: generation, providerSession: initial.providerSession,
                    requestID: initial.requestID, catalog: catalog, candidates: refs, network: network, device: identity.deviceMTU)
                captured = work
                try work.require(self, owner: owner)
                try await IOSSpeedLabContext.$owner.withValue(owner) {
                    if !appRouteEligible {
                        let status = try await self.iosSmartStatus(work, owner: owner)
                        guard status.runtimeEpoch == initial.runtimeEpoch else { throw CancellationError() }
                        _ = try await self.iosSmartCommand("unavailable", raw: status.provenRaw, status: status, work: work, owner: owner)
                        self.message = "SMART retained the first proved path; App HTTP scoring is unavailable for managed per-app routing."
                    } else if network == nil {
                        let status = try await self.iosSmartStatus(work, owner: owner)
                        guard status.runtimeEpoch == initial.runtimeEpoch else { throw CancellationError() }
                        let next = try await self.iosSmartCommand("legacy", raw: status.provenRaw, status: status, work: work, owner: owner)
                        if next.isRunning { _ = try await self.iosSmartWait(work, owner: owner, deadline: .now.advanced(by: .seconds(900))) }
                    } else { try await self.optimizeIOSSmart(work, owner: owner, initial: initial) }
                }
                completed = true
            } catch {
                if let work = captured {
                    // An uncancelled cleanup task may restore the retained native
                    // winner, but a user Disconnect/profile replacement revokes it.
                    let cleanup = Task { @MainActor [weak self] in
                        guard let self, self.iosSpeedLabOwnership.owns(owner),
                              !self.iosSpeedLabOwnership.userDisconnected(owner),
                              self.iosConnectGeneration == generation, !self.iosUserDisconnectInProgress,
                              let current = self.bundle, (try? self.iosStrategySource(current)) == sourceData,
                              [.connected, .reasserting].contains(work.connection.status) else { return }
                        guard let (_, currentConnection) = try? await work.freshManager(self, owner: owner, allowSuperseded: true) else { return }
                        _ = try? await IOSStrategyTransport.send(currentConnection, request: ["operation": "strategy-cancel",
                            "request_id": work.requestID, "provider_session": work.providerSession])
                        let until = ContinuousClock.now.advanced(by: .seconds(60))
                        while ContinuousClock.now < until {
                            guard self.iosSpeedLabOwnership.owns(owner), self.iosConnectGeneration == generation,
                                  !self.iosUserDisconnectInProgress else { return }
                            if work.connection.status == .reasserting { try? await Task.sleep(for: .milliseconds(100)); continue }
                            guard work.connection.status == .connected else { return }
                            if let status = try? await self.iosSmartStatus(work, owner: owner, allowSuperseded: true), !status.isRunning { return }
                            try? await Task.sleep(for: .milliseconds(100))
                        }
                    }
                    await cleanup.value
                }
                if self.iosSpeedLabOwnership.current(owner), self.iosConnectGeneration == generation {
                    self.message = (error as NSError).domain == "RouterVPN.SpeedLab.Route"
                        ? "SMART stopped scoring because App requests could not attest the VPN route; its proved winner is retained or re-proved."
                        : "SMART background trials stopped; the native provider retains or re-proves its protected last-good path."
                }
            }
            // Cancellation is not a release acknowledgement. Keep the connection
            // owner until the nested hold is released through the current native owner.
            let release = Task { @MainActor in
                if IOSMTUMeasurementGate.release(backgroundMTU) {
                    await self.releaseIOSSmartHold(backgroundMTU, owner: owner, original: identity)
                }
            }
            await release.value
            if completed, self.iosSpeedLabOwnership.current(owner), self.iosConnectGeneration == generation {
                self.iosSpeedLabOwnership.finish(owner)
                self.recordIOSLastRuntime()
            }
                        }
                    }
                }
            }
        }
        worker = task; iosSmartOptimizationTask = task
    }

    /// A lost release reply is not drain. Recover status on the same provider
    /// lifetime; never release another owner's token or reconnect after Disconnect.
    private func releaseIOSSmartHold(_ lease: IOSMTUMeasurementGate.Lease, owner: UUID,
                                     original: IOSSessionIdentity) async {
        while iosSpeedLabOwnership.owns(owner) {
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
                }
                guard let manager = try IOSManagedAppRouting.activeManager(managers) else { return }
                if let date = manager.connection.connectedDate, date != original.connectedAt { return }
                await refreshTunnelStatus()
                if connected, let current = activeSessionIdentity {
                    if current.connectedAt != original.connectedAt || current.providerSession != original.providerSession { return }
                    guard current.bundleData == original.bundleData else { throw CancellationError() }
                    let binding = try await IOSMTUControl.capture(self)
                    let data = try await IOSMTUControl.message(binding, model: self, operation: "mtu-status", request: lease.request)
                    guard let status = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                          let held = status["measurement_hold"] as? Bool else { throw CancellationError() }
                    if !held { return }
                    guard status["measurement_lease"] as? String == lease.request else { throw CancellationError() }
                    try await IOSMTUControl.releaseCurrent(self, request: lease.request)
                    return
                }
            } catch { /* Retain the connection owner until actual release/lifetime retirement. */ }
            if !iosUserDisconnectInProgress {
                message = "Waiting for the captured SMART MTU hold to retire; Disconnect remains available."
            }
            try? await Task.sleep(for: .milliseconds(150))
        }
    }

    private func iosSmartStatus(_ work: IOSSmartCapturedWork, owner: UUID,
                                allowSuperseded: Bool = false) async throws -> IOSStrategyStatus {
        try work.require(self, owner: owner, allowSuperseded: allowSuperseded)
        let (manager, connection) = try await work.freshManager(self, owner: owner, allowSuperseded: allowSuperseded)
        let data = try await IOSStrategyTransport.send(connection, request: ["operation": "strategy-status",
            "request_id": work.requestID, "provider_session": work.providerSession])
        try work.require(self, owner: owner, allowSuperseded: allowSuperseded)
        let status = try IOSStrategyWire.status(data, bundleDigest: work.bundleDigest, catalog: work.catalog,
                                               requestID: work.requestID, providerSession: work.providerSession)
        guard status.kind == .smart else { throw CancellationError() }
        try iosAdoptStrategyStatus(status, manager: manager, bundleData: work.bundleData)
        return status
    }

    private func iosSmartCommand(_ command: String, raw: String, status: IOSStrategyStatus,
                                 work: IOSSmartCapturedWork, owner: UUID) async throws -> IOSStrategyStatus {
        try work.require(self, owner: owner, stable: true)
        guard status.isProven, status.optimizationPhase == .ready,
              activeSessionIdentity?.providerSession == work.providerSession,
              activeSessionIdentity?.runtimeEpoch == status.runtimeEpoch else { throw CancellationError() }
        let (manager, connection) = try await work.freshManager(self, owner: owner)
        let data = try await IOSStrategyTransport.send(connection, request: ["operation": "strategy-optimize",
            "provider_session": work.providerSession, "request_id": work.requestID,
            "bundle_digest": work.bundleDigest, "runtime_epoch": status.runtimeEpoch,
            "action": command, "raw": raw])
        try work.require(self, owner: owner)
        let next = try IOSStrategyWire.status(data, bundleDigest: work.bundleDigest, catalog: work.catalog,
                                             requestID: work.requestID, providerSession: work.providerSession)
        try iosAdoptStrategyStatus(next, manager: manager, bundleData: work.bundleData)
        return next
    }

    private func iosSmartWait(_ work: IOSSmartCapturedWork, owner: UUID,
                              deadline: ContinuousClock.Instant) async throws -> IOSStrategyStatus {
        while ContinuousClock.now < deadline {
            try work.require(self, owner: owner)
            if work.connection.status == .reasserting { try await Task.sleep(for: .milliseconds(100)); continue }
            let status = try await iosSmartStatus(work, owner: owner)
            if !status.isRunning {
                guard status.isProven, status.phase == .connected else { throw IOSStrategyWire.failure("SMART could not re-prove the retained native runtime.") }
                return status
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        throw IOSStrategyWire.failure("SMART's bounded background window expired.")
    }

    private func optimizeIOSSmart(_ work: IOSSmartCapturedWork, owner: UUID, initial: IOSStrategyStatus) async throws {
        let runner = IOSSpeedLabRunner()
        let deadline = ContinuousClock.now.advanced(by: .seconds(900))
        var status = try await iosSmartStatus(work, owner: owner)
        guard status.runtimeEpoch == initial.runtimeEpoch else { throw CancellationError() }
        var measured: [String: IOSSmartPerformanceSample] = [:]
        var history: [String: IOSSmartPerformanceSample] = [:]
        var visited: Set<String> = [status.provenRaw]
        var pending: [String] = []
        let keyPairs = try work.candidates.map { ($0.raw, try work.key($0.raw)) }
        let keys = Dictionary(uniqueKeysWithValues: keyPairs)
        for candidate in work.candidates {
            if let key = keys[candidate.raw], let sample = iosSmartPerformance.get(key, now: IOSSmartPerformanceCache.now) { history[candidate.raw] = sample }
        }
        @MainActor func observe(_ current: IOSStrategyStatus) async throws -> IOSSmartPerformanceSample? {
            try work.requireMeasurement(self, owner: owner, epoch: current.runtimeEpoch)
            guard current.isProven, current.optimizationPhase == .ready,
                  let identity = activeSessionIdentity, identity.providerSession == work.providerSession,
                  identity.runtimeEpoch == current.runtimeEpoch, identity.rawProfile == current.provenRaw else { throw CancellationError() }
            guard let route = current.appMeasurementRoute, route.epoch == current.runtimeEpoch,
                  route.dnsDefault, !route.proxy, route.ipv4Default || route.ipv6Default,
                  work.manager.routingMethod == .destinationIP, work.manager.copyAppRules()?.isEmpty ?? true,
                  let profile = IOSDNSRuntimePolicy.selectedProfile(in: work.source),
                  (profile.splitTunnelMode ?? "off") == "off", profile.splitTunnelApps?.isEmpty ?? true else { throw IOSSpeedLabRouteMonitor.failure() }
            let value = try await runner.measureSmart(model: self, owner: owner, expected: identity, route: route) {
                try work.requireMeasurement(self, owner: owner, epoch: current.runtimeEpoch)
                guard work.manager.routingMethod == .destinationIP, work.manager.copyAppRules()?.isEmpty ?? true,
                      self.iosStrategyStatus?.appMeasurementRoute == route else { throw IOSSpeedLabRouteMonitor.failure() }
            }
            try work.requireMeasurement(self, owner: owner, epoch: current.runtimeEpoch)
            guard activeSessionIdentity == identity else { throw CancellationError() }
            return IOSSmartPerformanceSample(mode: current.provenRaw, measurement: value, now: IOSSmartPerformanceCache.now)
        }
        let baseline: IOSSmartPerformanceSample?
        do { baseline = try await observe(status) }
        catch is CancellationError { throw CancellationError() }
        catch let issue as NSError where issue.domain == "RouterVPN.SpeedLab.Route" {
            _ = try await iosSmartCommand("unavailable", raw: status.provenRaw, status: status, work: work, owner: owner)
            return
        }
        catch { baseline = nil }
        guard let baseline else {
            status = try await iosSmartCommand("legacy", raw: status.provenRaw, status: status, work: work, owner: owner)
            if status.isRunning { _ = try await iosSmartWait(work, owner: owner, deadline: deadline) }
            return
        }
        guard (try? IOSSmartPerformanceCache.rank([baseline])) == [baseline.mode] else {
            status = try await iosSmartCommand("legacy", raw: status.provenRaw, status: status, work: work, owner: owner)
            if status.isRunning { _ = try await iosSmartWait(work, owner: owner, deadline: deadline) }
            return
        }
        measured[baseline.mode] = baseline; history[baseline.mode] = baseline
        if let key = keys[baseline.mode] { iosSmartPerformance.put(key, baseline, now: IOSSmartPerformanceCache.now) }
        pending += status.reductionCandidates.map(\.raw)
        // Always seed the complete already-filtered captured catalog. A cold
        // WG-first run has no simplify edges but must still compare candidates.
        pending += work.candidates.map(\.raw)
        while ContinuousClock.now < deadline {
            try work.require(self, owner: owner)
            let rankedHistory = try IOSSmartPerformanceCache.rank(Array(history.values))
            let positions = Dictionary(uniqueKeysWithValues: rankedHistory.enumerated().map { ($0.element, $0.offset) })
            var seen = Set<String>()
            let eligible = (pending + rankedHistory).filter { raw in
                !visited.contains(raw) && seen.insert(raw).inserted && work.candidates.contains(where: { $0.raw == raw })
            }.enumerated().sorted { left, right in
                let a = positions[left.element], b = positions[right.element]
                if let a, let b, a != b { return a < b }
                if (a != nil) != (b != nil) { return a != nil }
                return left.offset < right.offset
            }.map(\.element)
            guard let target = eligible.first else { break }
            visited.insert(target)
            status = try await iosSmartCommand("trial", raw: target, status: status, work: work, owner: owner)
            status = try await iosSmartWait(work, owner: owner, deadline: deadline)
            guard status.optimizationPhase == .ready else { throw CancellationError() }
            if status.outcome == .restored || status.provenRaw != target { continue }
            let sample: IOSSmartPerformanceSample?
            do { sample = try await observe(status) }
            catch is CancellationError { throw CancellationError() }
            catch let issue as NSError where issue.domain == "RouterVPN.SpeedLab.Route" { throw issue }
            catch { sample = nil }
            if let sample {
                measured[target] = sample; history[target] = sample
                if let key = keys[target] { iosSmartPerformance.put(key, sample, now: IOSSmartPerformanceCache.now) }
                pending += status.reductionCandidates.map(\.raw)
            }
            var rejected = Set<String>()
            while true {
                guard let winner = try IOSSmartPerformanceCache.rank(Array(measured.values)).first,
                      rejected.insert(winner).inserted else { throw CancellationError() }
                status = try await iosSmartCommand("select", raw: winner, status: status, work: work, owner: owner)
                if status.isRunning { status = try await iosSmartWait(work, owner: owner, deadline: deadline) }
                guard status.optimizationPhase == .ready, status.isProven else { throw CancellationError() }
                if status.provenRaw == winner && status.outcome == .success { break }
                // A metric cannot adopt a candidate whose fresh proof failed.
                measured.removeValue(forKey: winner); history.removeValue(forKey: winner)
            }
        }
        try work.require(self, owner: owner)
        _ = try await iosSmartCommand("finish", raw: status.provenRaw, status: status, work: work, owner: owner)
    }
}

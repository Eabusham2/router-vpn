import Foundation
import CoreFoundation
@preconcurrency import NetworkExtension
import Libbox
#if canImport(CryptoKit)
import CryptoKit
#endif

final class RouterVPNLibboxEngine {
    static let proofProxyPort = 1099
    private weak var tunnel: PacketTunnelProvider?
    private let platform: RouterVPNLibboxPlatform
    func appMeasurementRoute() -> RouterVPNStrategyAppRoute? {
        platform.appMeasurementRoute(epoch: settingsEpoch)
    }
    private var server: LibboxCommandServer?
    private var configContent = ""
    private var runtimeRoot: URL?
    private var multihop: LibboxRouterMultihop?
    private var nodeChain: LibboxRouterNodeChain?
    private var nodeChainDelivery: NodeChainDelivery?
    private var nodeCandidate: RouterVPNNodeCandidateSession?
    private var pendingTypedCandidateCleanup: (session: RouterVPNNodeCandidateSession, server: LibboxCommandServer?)?
    private var pendingNodeChainCleanup: NodeChainCleanup?
    private var nodeChainCONNECT: RouterVPNNodeChainCONNECTHost?
    private var pendingNodeChainCONNECTCleanup: RouterVPNNodeChainCONNECTHost?
    private var nodeChainSOCKS: RouterVPNNodeChainSOCKSHost?
    private var pendingNodeChainSOCKSCleanup: RouterVPNNodeChainSOCKSHost?
    private var nodeChainExecution: RouterVPNNodeChainExecutionHost?
    private var nodeCandidatePrefix: RouterVPNNodeCandidatePrefixHost?
    private var pendingNodeCandidatePrefixCleanup: RouterVPNNodeCandidatePrefixHost?
    private var pendingNodeChainExecutionCleanup: RouterVPNNodeChainExecutionHost?
    private var importedMultihop = false
    private var multihopExecutionSource: IOSMultihopExecution.Source?
    private var hopMeasurement: LibboxRouterHopMeasurement?
    private var hopMeasurementExitID: String?
    private var legacyPairMeasurement = false
    private var dnsMeasurement: RouterVPNDNSMeasurementSession?
    private var multihopHealth: DispatchSourceTimer?
    private var performanceHealth: DispatchSourceTimer?
    private let ownershipLock = NSLock()
    private var ownershipGeneration = UUID()
    private var starting = false
    let settingsEpoch: String
    private let startupDeviceMTU: IOSDeviceMTUPreference
    private let strategyOwned: Bool
    private let temporaryMeasurement: Bool
    private var nativeCloseFailure: Error?
    private var measurementLease = ""
    private var permanentlyStopped = false
    private var stopInProgress = false
    private var torOwned = false
    private var torExecution: String?
    private var torProofDelivery: TorProofDelivery?
    private var torHealth: DispatchSourceTimer?
    private var pendingTorCleanup: TorServerCleanup?
    private var externalPolicy: RouterVPNExternalPolicy?
    private var externalProofDelivery: ExternalProofDelivery?
    private var externalHealth: DispatchSourceTimer?
    private static let torRetirement = NativeRuntimeRetirement(label: "Tor")
    private static let torServerRetirement = TorServerRetirement()
    private static let externalRetirement = NativeRuntimeRetirement(label: "External VPN")
    private static let measurementRetirement = NativeRuntimeRetirement(label: "VPN measurement")
    private static let retiredMeasurements = RetiredHopMeasurements()

    init(tunnel: PacketTunnelProvider, strategyEpoch: String? = nil) {
        self.tunnel = tunnel
        self.startupDeviceMTU = tunnel.capturedDeviceMTU()
        let capturedEpoch = strategyEpoch ?? UUID().uuidString
        self.settingsEpoch = capturedEpoch
        self.strategyOwned = strategyEpoch != nil
        self.temporaryMeasurement = (tunnel.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?[RouterVPNNodeChainExecutionRegistry.temporaryOwnerKey] != nil
        self.platform = RouterVPNLibboxPlatform(tunnel: tunnel, settingsEpoch: capturedEpoch)
        if strategyEpoch == nil { tunnel.beginLibboxSettings(epoch: capturedEpoch) }
        platform.onLog = { [weak tunnel] message in tunnel?.writeLibboxLog(message) }
        platform.onStopService = { [weak self] in try self?.closeService() }
        platform.onReloadService = { [weak self] in try self?.reloadService() }
    }

    func start(files: [String: Data], strict: Bool) throws {
        try start(files: files, strict: strict, multihopMetadata: nil)
    }

    func start(files: [String: Data], strict: Bool, externalPolicy: RouterVPNExternalPolicy) throws {
        try start(files: files, strict: strict, multihopMetadata: nil, externalPolicy: externalPolicy)
    }

    func start(nodeChain plan: LibboxRouterNodeChain, strict: Bool) throws {
        try start(files: ["sing-box.json": Data(plan.config().utf8)], strict: strict,
                  multihopMetadata: nil, nodeChainPlan: plan)
    }

    /// Bind one exact command-server construction before native Start. The
    /// retained host, including late factory results, owns every cleanup retry.
    func start(nodeChainExecution capture: IOSNodeChainExecutionCapture) throws {
        try startOrderedExecution(capture, restored: nil)
    }

    func start(restoredNodeChainExecution restored: RouterVPNNodeChainExecutionRegistry.Restored) throws {
        try restored.require(restored.capture)
        try startOrderedExecution(restored.capture, restored: restored)
    }

    func start(candidatePrefix input: IOSNodeCandidatePrefixProviderCapture) throws {
        try Self.torRetirement.requireAvailable()
        try Self.torServerRetirement.requireAvailable()
        try Self.externalRetirement.requireAvailable()
        try Self.measurementRetirement.requireAvailable()
        try RouterVPNNodeChainCONNECTHost.requireAvailable()
        try RouterVPNNodeChainSOCKSHost.requireAvailable()
        try RouterVPNNodeChainExecutionHost.requireAvailable()
        try RouterVPNNodeCandidatePrefixHost.requireAvailable()
        try RouterVPNLibboxCompileProbe.verifyPinnedRuntime()
        try input.requireCurrent()
        ownershipLock.lock()
        guard server == nil, nodeCandidatePrefix == nil, !starting, !permanentlyStopped else {
            ownershipLock.unlock(); throw error("The ordered execution host is already owned or retired")
        }
        starting = true
        let generation = ownershipGeneration
        let host = RouterVPNNodeCandidatePrefixHost(input: input, platform: platform, current: { [weak self] in
            guard let self else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            return self.ownershipGeneration == generation && self.nodeCandidatePrefix?.input.capture.native === input.capture.native && !self.permanentlyStopped
        }, failure: { [weak self] failure in
            guard let self else { return }
            self.ownershipLock.lock()
            let current = self.ownershipGeneration == generation && self.nodeCandidatePrefix?.input.capture.native === input.capture.native && !self.permanentlyStopped
            self.ownershipLock.unlock()
            if current { self.tunnel?.nativeLibboxFailure(self, error: failure) }
        })
        nodeCandidatePrefix = host
        ownershipLock.unlock()
        var adopted = false
        defer {
            host.finishConstruction()
            ownershipLock.lock()
            if ownershipGeneration == generation { starting = false }
            ownershipLock.unlock()
            if !adopted { _ = stopGeneration(generation) }
        }
        try RouterVPNPQFactory.install()
        let config = Data(input.capture.config.utf8)
        guard !config.isEmpty, config.count <= 4 * 1024 * 1024 else { throw error("The ordered preparation config exceeds its native bound") }
        platform.includeAllNetworksRequested = input.capture.strict
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("routervpn-libbox-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try host.retainDirectory(base)
        let work = base.appendingPathComponent("working", isDirectory: true), temp = base.appendingPathComponent("temp", isDirectory: true)
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let destination = base.appendingPathComponent("sing-box.json")
        try config.write(to: destination, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeCandidatePrefix === host else { ownershipLock.unlock(); throw error("Ordered construction was cancelled") }
        configContent = input.capture.config; runtimeRoot = base
        ownershipLock.unlock()
        let setup = LibboxSetupOptions(); setup.basePath = base.path; setup.workingPath = work.path; setup.tempPath = temp.path
        setup.logMaxLines = 1000; setup.oomKillerEnabled = true; setup.commandServerSecret = UUID().uuidString
        var setupError: NSError?; LibboxSetup(setup, &setupError)
        if let setupError { throw setupError }
        var createError: NSError?
        try host.beginFactory()
        let created = LibboxNewCommandServer(platform, platform, &createError)
        // Even a failed or cancelled factory can return the original resource.
        // Retain and bind it before inspecting the error or current generation.
        try host.finishFactory(created)
        if let createError { throw createError }
        guard let created else { throw error("Ordered command server creation returned no original owner") }
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeCandidatePrefix === host else { ownershipLock.unlock(); throw error("Ordered construction changed its owner") }
        server = created
        ownershipLock.unlock()
        try host.startNative()
        ownershipLock.lock()
        adopted = ownershipGeneration == generation && nodeCandidatePrefix === host && server === created && !permanentlyStopped
        ownershipLock.unlock()
        guard adopted else { throw error("Ordered service startup was cancelled") }
    }

    private func startOrderedExecution(_ capture: IOSNodeChainExecutionCapture,
                                       restored: RouterVPNNodeChainExecutionRegistry.Restored?) throws {
        try Self.torRetirement.requireAvailable()
        try Self.torServerRetirement.requireAvailable()
        try Self.externalRetirement.requireAvailable()
        try Self.measurementRetirement.requireAvailable()
        try RouterVPNNodeChainCONNECTHost.requireAvailable()
        try RouterVPNNodeChainSOCKSHost.requireAvailable()
        try RouterVPNNodeChainExecutionHost.requireAvailable()
        try RouterVPNNodeCandidatePrefixHost.requireAvailable()
        try RouterVPNLibboxCompileProbe.verifyPinnedRuntime()
        try capture.requireCurrent()
        ownershipLock.lock()
        guard server == nil, nodeChainExecution == nil, !starting, !permanentlyStopped else {
            ownershipLock.unlock(); throw error("The ordered execution host is already owned or retired")
        }
        starting = true
        let generation = ownershipGeneration
        let host = RouterVPNNodeChainExecutionHost(capture: capture, platform: platform, restored: restored, isCurrent: { [weak self] in
            guard let self else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            return self.ownershipGeneration == generation && self.nodeChainExecution?.capture === capture && !self.permanentlyStopped
        }, onFailure: { [weak self] failure in
            guard let self else { return }
            self.ownershipLock.lock()
            let current = self.ownershipGeneration == generation && self.nodeChainExecution?.capture === capture && !self.permanentlyStopped
            self.ownershipLock.unlock()
            if current { self.tunnel?.nativeLibboxFailure(self, error: failure) }
        })
        nodeChainExecution = host
        ownershipLock.unlock()
        var adopted = false
        defer {
            host.finishConstruction()
            ownershipLock.lock()
            if ownershipGeneration == generation { starting = false }
            ownershipLock.unlock()
            if !adopted { _ = stopGeneration(generation) }
        }
        try RouterVPNPQFactory.install()
        let config = Data(capture.config.utf8)
        guard !config.isEmpty, config.count <= 4 * 1024 * 1024 else { throw error("The ordered preparation config exceeds its native bound") }
        platform.includeAllNetworksRequested = capture.strict
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("routervpn-libbox-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try host.retainDirectory(base)
        let work = base.appendingPathComponent("working", isDirectory: true), temp = base.appendingPathComponent("temp", isDirectory: true)
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let destination = base.appendingPathComponent("sing-box.json")
        try config.write(to: destination, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainExecution === host else { ownershipLock.unlock(); throw error("Ordered construction was cancelled") }
        configContent = capture.config; runtimeRoot = base
        ownershipLock.unlock()
        let setup = LibboxSetupOptions(); setup.basePath = base.path; setup.workingPath = work.path; setup.tempPath = temp.path
        setup.logMaxLines = 1000; setup.oomKillerEnabled = true; setup.commandServerSecret = UUID().uuidString
        var setupError: NSError?; LibboxSetup(setup, &setupError)
        if let setupError { throw setupError }
        var createError: NSError?
        let created = capture.isExternalFinal
            ? LibboxRouterNodeChainExternalFinalExecutionNewCommandServer(capture.plan, platform, platform, &createError)
            : capture.isMultipleImported
            ? LibboxRouterNodeChainMultipleImportedExecutionNewCommandServer(capture.plan, platform, platform, &createError)
            : capture.isOpenVPN
            ? LibboxRouterNodeChainOpenVPNExecutionNewCommandServer(capture.plan, platform, platform, &createError)
            : capture.isSOCKS
            ? LibboxRouterNodeChainSOCKSExecutionNewCommandServer(capture.plan, platform, platform, &createError)
            : capture.isCONNECT
            ? LibboxRouterNodeChainCONNECTExecutionNewCommandServer(capture.plan, platform, platform, &createError)
            : LibboxNewCommandServer(platform, platform, &createError)
        // Even a failed or cancelled factory can return the original resource.
        // Retain and bind it before inspecting the error or current generation.
        if let created { try host.bindNative(created) }
        if let createError { throw createError }
        guard let created else { throw error("Ordered command server creation returned no original owner") }
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainExecution === host else { ownershipLock.unlock(); throw error("Ordered construction changed its owner") }
        server = created
        ownershipLock.unlock()
        try host.startNative()
        ownershipLock.lock()
        adopted = ownershipGeneration == generation && nodeChainExecution === host && server === created && !permanentlyStopped
        ownershipLock.unlock()
        guard adopted else { throw error("Ordered service startup was cancelled") }
    }

    func start(nodeChainSOCKS capture: IOSNodeChainSOCKSCapture) throws {
        try Self.torRetirement.requireAvailable()
        try Self.torServerRetirement.requireAvailable()
        try Self.externalRetirement.requireAvailable()
        try Self.measurementRetirement.requireAvailable()
        try RouterVPNNodeChainCONNECTHost.requireAvailable()
        try RouterVPNNodeChainSOCKSHost.requireAvailable()
        try RouterVPNNodeChainExecutionHost.requireAvailable()
        try RouterVPNNodeCandidatePrefixHost.requireAvailable()
        try RouterVPNLibboxCompileProbe.verifyPinnedRuntime()
        ownershipLock.lock()
        guard server == nil, nodeChainSOCKS == nil, !starting, !permanentlyStopped else {
            ownershipLock.unlock(); throw error("The ordered execution host is already owned or retired")
        }
        starting = true
        let generation = ownershipGeneration
        let host = RouterVPNNodeChainSOCKSHost(capture: capture, platform: platform, isCurrent: { [weak self] in
            guard let self else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            return self.ownershipGeneration == generation && self.nodeChainSOCKS?.capture === capture && !self.permanentlyStopped
        }, onFailure: { [weak self] failure in
            guard let self else { return }
            self.ownershipLock.lock()
            let current = self.ownershipGeneration == generation && self.nodeChainSOCKS?.capture === capture && !self.permanentlyStopped
            self.ownershipLock.unlock()
            if current { self.tunnel?.nativeLibboxFailure(self, error: failure) }
        })
        nodeChainSOCKS = host
        ownershipLock.unlock()
        var adopted = false
        defer {
            host.finishConstruction()
            ownershipLock.lock()
            if ownershipGeneration == generation { starting = false }
            ownershipLock.unlock()
            if !adopted { _ = stopGeneration(generation) }
        }
        try RouterVPNPQFactory.install()
        let config = Data(capture.config.utf8)
        guard !config.isEmpty, config.count <= 4 * 1024 * 1024 else { throw error("The ordered preparation config exceeds its native bound") }
        platform.includeAllNetworksRequested = capture.strict
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("routervpn-libbox-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try host.retainDirectory(base)
        let work = base.appendingPathComponent("working", isDirectory: true), temp = base.appendingPathComponent("temp", isDirectory: true)
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let destination = base.appendingPathComponent("sing-box.json")
        try config.write(to: destination, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainSOCKS === host else { ownershipLock.unlock(); throw error("Ordered construction was cancelled") }
        configContent = capture.config; runtimeRoot = base
        ownershipLock.unlock()
        let setup = LibboxSetupOptions(); setup.basePath = base.path; setup.workingPath = work.path; setup.tempPath = temp.path
        setup.logMaxLines = 1000; setup.oomKillerEnabled = true; setup.commandServerSecret = UUID().uuidString
        var setupError: NSError?; LibboxSetup(setup, &setupError)
        if let setupError { throw setupError }
        var createError: NSError?
        try host.beginFactory()
        let created = LibboxRouterNodeChainSOCKSNewCommandServer(capture.plan, platform, platform, &createError)
        // Even a failed or cancelled factory can return the original resource.
        // Retain and bind it before inspecting the error or current generation.
        try host.finishFactory(created)
        if let createError { throw createError }
        guard let created else { throw error("Ordered command server creation returned no original owner") }
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainSOCKS === host else { ownershipLock.unlock(); throw error("Ordered construction changed its owner") }
        server = created
        ownershipLock.unlock()
        try host.startNative()
        ownershipLock.lock()
        adopted = ownershipGeneration == generation && nodeChainSOCKS === host && server === created && !permanentlyStopped
        ownershipLock.unlock()
        guard adopted else { throw error("Ordered service startup was cancelled") }
    }

    func start(nodeChainCONNECT capture: IOSNodeChainCONNECTCapture) throws {
        try Self.torRetirement.requireAvailable()
        try Self.torServerRetirement.requireAvailable()
        try Self.externalRetirement.requireAvailable()
        try Self.measurementRetirement.requireAvailable()
        try RouterVPNNodeChainSOCKSHost.requireAvailable()
        try RouterVPNNodeChainCONNECTHost.requireAvailable()
        try RouterVPNNodeChainExecutionHost.requireAvailable()
        try RouterVPNNodeCandidatePrefixHost.requireAvailable()
        try RouterVPNLibboxCompileProbe.verifyPinnedRuntime()
        ownershipLock.lock()
        guard server == nil, nodeChainCONNECT == nil, !starting, !permanentlyStopped else {
            ownershipLock.unlock(); throw error("The ordered execution host is already owned or retired")
        }
        starting = true
        let generation = ownershipGeneration
        let host = RouterVPNNodeChainCONNECTHost(capture: capture, platform: platform, isCurrent: { [weak self] in
            guard let self else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            return self.ownershipGeneration == generation && self.nodeChainCONNECT?.capture === capture && !self.permanentlyStopped
        }, onFailure: { [weak self] failure in
            guard let self else { return }
            self.ownershipLock.lock()
            let current = self.ownershipGeneration == generation && self.nodeChainCONNECT?.capture === capture && !self.permanentlyStopped
            self.ownershipLock.unlock()
            if current { self.tunnel?.nativeLibboxFailure(self, error: failure) }
        })
        nodeChainCONNECT = host
        ownershipLock.unlock()
        var adopted = false
        defer {
            host.finishConstruction()
            ownershipLock.lock()
            if ownershipGeneration == generation { starting = false }
            ownershipLock.unlock()
            if !adopted { _ = stopGeneration(generation) }
        }
        try RouterVPNPQFactory.install()
        let config = Data(capture.config.utf8)
        guard !config.isEmpty, config.count <= 4 * 1024 * 1024 else { throw error("The ordered preparation config exceeds its native bound") }
        platform.includeAllNetworksRequested = capture.strict
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("routervpn-libbox-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try host.retainDirectory(base)
        let work = base.appendingPathComponent("working", isDirectory: true), temp = base.appendingPathComponent("temp", isDirectory: true)
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let destination = base.appendingPathComponent("sing-box.json")
        try config.write(to: destination, options: [.atomic])
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainCONNECT === host else { ownershipLock.unlock(); throw error("Ordered construction was cancelled") }
        configContent = capture.config; runtimeRoot = base
        ownershipLock.unlock()
        let setup = LibboxSetupOptions(); setup.basePath = base.path; setup.workingPath = work.path; setup.tempPath = temp.path
        setup.logMaxLines = 1000; setup.oomKillerEnabled = true; setup.commandServerSecret = UUID().uuidString
        var setupError: NSError?; LibboxSetup(setup, &setupError)
        if let setupError { throw setupError }
        var createError: NSError?
        try host.beginFactory()
        let created = LibboxRouterNodeChainCONNECTNewCommandServer(capture.plan, platform, platform, &createError)
        // Even a failed or cancelled factory can return the original resource.
        // Retain and bind it before inspecting the error or current generation.
        try host.finishFactory(created)
        if let createError { throw createError }
        guard let created else { throw error("Ordered command server creation returned no original owner") }
        ownershipLock.lock()
        guard ownershipGeneration == generation, nodeChainCONNECT === host else { ownershipLock.unlock(); throw error("Ordered construction changed its owner") }
        server = created
        ownershipLock.unlock()
        try host.startNative()
        ownershipLock.lock()
        adopted = ownershipGeneration == generation && nodeChainCONNECT === host && server === created && !permanentlyStopped
        ownershipLock.unlock()
        guard adopted else { throw error("Ordered service startup was cancelled") }
    }

    func start(files: [String: Data], strict: Bool, multihopMetadata: String?, entryStartLayerSource: String? = nil, exitStartLayerSource: String? = nil, externalPolicy: RouterVPNExternalPolicy? = nil, importedPlan: LibboxRouterMultihop? = nil, nodeChainPlan: LibboxRouterNodeChain? = nil) throws {
        try Self.torRetirement.requireAvailable()
        try Self.torServerRetirement.requireAvailable()
        try Self.externalRetirement.requireAvailable()
        try Self.measurementRetirement.requireAvailable()
        try RouterVPNNodeChainCONNECTHost.requireAvailable()
        try RouterVPNNodeChainSOCKSHost.requireAvailable()
        try RouterVPNNodeChainExecutionHost.requireAvailable()
        try RouterVPNNodeCandidatePrefixHost.requireAvailable()
        let capturedLayer = try IOSMultihopStartLayer.requiredSource(metadata: multihopMetadata, source: entryStartLayerSource)
        let capturedExit = try IOSMultihopStartLayer.requiredExitSource(metadata: multihopMetadata, source: exitStartLayerSource)
        try RouterVPNLibboxCompileProbe.verifyPinnedRuntime()
        ownershipLock.lock()
        guard server == nil, !starting, !permanentlyStopped else { ownershipLock.unlock(); throw error("Libbox service is already running or retired") }
        starting = true
        self.externalPolicy = externalPolicy
        let generation = ownershipGeneration
        ownershipLock.unlock()
        var adopted = false
        defer {
            ownershipLock.lock()
            if ownershipGeneration == generation { starting = false }
            ownershipLock.unlock()
            if !adopted { _ = stopGeneration(generation) }
        }
        // Factory registration owns no peer or socket. Native PQ endpoints
        // create independent protocol handles only under this captured runtime.
        try RouterVPNPQFactory.install()
        guard externalPolicy == nil || (multihopMetadata == nil && entryStartLayerSource == nil && exitStartLayerSource == nil) else { throw error("External policy cannot replace another native graph owner") }
        guard importedPlan == nil || (multihopMetadata == nil && externalPolicy == nil && entryStartLayerSource == nil && exitStartLayerSource == nil) else { throw error("Imported entry cannot replace another graph owner") }
        guard nodeChainPlan == nil || (multihopMetadata == nil && externalPolicy == nil && importedPlan == nil && entryStartLayerSource == nil && exitStartLayerSource == nil) else { throw error("Ordered chain cannot replace another graph owner") }
        var safeFiles: [String: Data]
        if let nodeChainPlan {
            guard files.count == 1, let compiled = files["sing-box.json"], !compiled.isEmpty, compiled.count <= 4 * 1024 * 1024,
                  compiled == Data(nodeChainPlan.config().utf8),
                  nodeChainPlan.sourceSHA256().range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  nodeChainPlan.configSHA256().range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                throw error("Ordered graph lost its exact compiler source")
            }
            // The sealed graph already owns every prefix proof. Injecting the
            // legacy pair proxy would alter its hash and its route authority.
            safeFiles = files
            ownershipLock.lock()
            guard ownershipGeneration == generation else { ownershipLock.unlock(); try? nodeChainPlan.close(); throw error("Ordered startup was cancelled") }
            nodeChain = nodeChainPlan
            ownershipLock.unlock()
        } else if let importedPlan {
            guard files.count == 1, let compiled = files["sing-box.json"], !compiled.isEmpty, compiled.count <= 4 * 1024 * 1024,
                  compiled == Data(importedPlan.config().utf8),
                  importedPlan.sourceSHA256().range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { throw error("Imported graph lost its exact compiler source") }
            safeFiles = files
            ownershipLock.lock()
            guard ownershipGeneration == generation else { ownershipLock.unlock(); try? importedPlan.close(); throw error("Imported startup was cancelled") }
            multihop = importedPlan; importedMultihop = true
            ownershipLock.unlock()
        } else { safeFiles = try validateAndInjectProof(files, externalPolicy: externalPolicy) }
        let execution = try prepareTorState(safeFiles)
        let tor = execution != nil
        guard !tor || (multihopMetadata == nil && nodeChainPlan == nil) else { throw error("Tor owns its complete native graph and cannot adopt another comparison controller") }
        ownershipLock.lock(); torOwned = tor; torExecution = execution; ownershipLock.unlock()
        if let multihopMetadata {
            guard let raw = safeFiles["sing-box.json"], let text = String(data: raw, encoding: .utf8) else { throw error("Missing multihop graph") }
            var failure: NSError?
            let prepared: LibboxRouterMultihop?
            if let capturedExit {
                prepared = LibboxNewRouterMultihopWithStartLayers(text, multihopMetadata, capturedLayer ?? "", capturedExit, &failure)
            } else if let capturedLayer {
                prepared = LibboxNewRouterMultihopWithEntryStartLayer(text, multihopMetadata, capturedLayer, &failure)
            } else {
                prepared = LibboxNewRouterMultihop(text, multihopMetadata, &failure)
            }
            guard let plan = prepared, failure == nil else { throw failure ?? error("Multihop controller could not be constructed") }
            ownershipLock.lock()
            guard ownershipGeneration == generation else { ownershipLock.unlock(); try? plan.close(); throw error("Libbox startup was cancelled") }
            multihop = plan
            ownershipLock.unlock()
            safeFiles["sing-box.json"] = Data(plan.config().utf8)
        }
        guard let config = safeFiles["sing-box.json"], let text = String(data: config, encoding: .utf8) else { throw error("Libbox profile is missing UTF-8 sing-box.json") }
        ownershipLock.lock()
        guard ownershipGeneration == generation else { ownershipLock.unlock(); throw error("Libbox startup was cancelled") }
        configContent = text
        ownershipLock.unlock()
        platform.includeAllNetworksRequested = strict
        let fm = FileManager.default
        let base = fm.temporaryDirectory.appendingPathComponent("routervpn-libbox-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        ownershipLock.lock()
        guard ownershipGeneration == generation else { ownershipLock.unlock(); try? fm.removeItem(at: base); throw error("Libbox startup was cancelled") }
        runtimeRoot = base
        ownershipLock.unlock()
        let work = base.appendingPathComponent("working", isDirectory: true), temp = base.appendingPathComponent("temp", isDirectory: true)
        try fm.createDirectory(at: work, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]); try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        for (name, data) in safeFiles { let destination = base.appendingPathComponent(name); try data.write(to: destination, options: [.atomic]); try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path) }
        let setup = LibboxSetupOptions(); setup.basePath = base.path; setup.workingPath = work.path; setup.tempPath = temp.path; setup.logMaxLines = 1000; setup.oomKillerEnabled = true; setup.commandServerSecret = UUID().uuidString
        var setupError: NSError?; LibboxSetup(setup, &setupError); if let setupError { throw error("Libbox setup failed: \(setupError.localizedDescription)") }
        var createError: NSError?; let created = LibboxNewCommandServer(platform, platform, &createError)
        if let createError { throw error("Libbox command server creation failed: \(createError.localizedDescription)") }
        guard let created else { throw error("Libbox command server creation returned nil") }
        ownershipLock.lock()
        guard ownershipGeneration == generation else { ownershipLock.unlock(); created.close(); throw error("Libbox startup was cancelled") }
        server = created
        ownershipLock.unlock()
        do {
            try created.start(); try startService()
            ownershipLock.lock()
            adopted = ownershipGeneration == generation && server === created
            ownershipLock.unlock()
            if !adopted { throw error("Libbox startup was cancelled") }
        } catch { _ = stopGeneration(generation); throw error }
    }

    func stop() { _ = stopGeneration(nil) }
    var ownsNodeChain: Bool {
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        return pendingTypedCandidateCleanup != nil || nodeChainCONNECT != nil || pendingNodeChainCONNECTCleanup != nil || nodeChainSOCKS != nil || pendingNodeChainSOCKSCleanup != nil || nodeChain != nil || pendingNodeChainCleanup != nil || nodeChainExecution != nil || pendingNodeChainExecutionCleanup != nil || nodeCandidatePrefix != nil || pendingNodeCandidatePrefixCleanup != nil
    }
    func stopCheckedForStrategy() throws {
        if let failure = stopGeneration(nil) { throw failure }
    }
    private func stopGeneration(_ expected: UUID?) -> Error? {
        ownershipLock.lock()
        if let expected, expected != ownershipGeneration { ownershipLock.unlock(); return nil }
        if permanentlyStopped {
            if let cleanup = pendingNodeChainCONNECTCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishNodeChainCONNECTCleanup(cleanup)
            }
            if let cleanup = pendingNodeChainSOCKSCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishNodeChainSOCKSCleanup(cleanup)
            }
            if let cleanup = pendingNodeCandidatePrefixCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishNodeCandidatePrefixCleanup(cleanup)
            }
            if let cleanup = pendingNodeChainExecutionCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishNodeChainExecutionCleanup(cleanup)
            }
            if let cleanup = pendingNodeChainCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishNodeChainCleanup(cleanup)
            }
            if let cleanup = pendingTorCleanup, !stopInProgress {
                stopInProgress = true
                ownershipLock.unlock()
                return finishTorCleanup(cleanup)
            }
            let failure = nativeCloseFailure ?? (stopInProgress ? error("Native shutdown is still in progress") : nil)
            ownershipLock.unlock(); return failure
        }
        stopInProgress = true
        permanentlyStopped = true
        ownershipGeneration = UUID()
        let plan = multihop, owned = server, health = multihopHealth, directory = runtimeRoot, probe = hopMeasurement, paddingHealth = performanceHealth, torDelivery = torProofDelivery, capturedTor = torOwned, torHealth = self.torHealth
        let externalDelivery = externalProofDelivery, externalHealth = self.externalHealth, capturedExternal = externalPolicy != nil
        let chain = nodeChain, chainDelivery = nodeChainDelivery, candidate = nodeCandidate
        let connectCleanup = nodeChainCONNECT
        if let connectCleanup {
            pendingNodeChainCONNECTCleanup = connectCleanup
            connectCleanup.retainForRetirement()
        }
        let socksCleanup = nodeChainSOCKS
        if let candidate, connectCleanup != nil || socksCleanup != nil || nodeChainExecution != nil {
            pendingTypedCandidateCleanup = (candidate, owned)
        }
        if let socksCleanup {
            pendingNodeChainSOCKSCleanup = socksCleanup
            socksCleanup.retainForRetirement()
        }
        let executionCleanup = nodeChainExecution
        let prefixCleanup = nodeCandidatePrefix
        if let prefixCleanup {
            pendingNodeCandidatePrefixCleanup = prefixCleanup
            prefixCleanup.retainForRetirement()
        }
        if let executionCleanup {
            pendingNodeChainExecutionCleanup = executionCleanup
            executionCleanup.retainForRetirement()
        }
        let dnsProbe = dnsMeasurement; dnsMeasurement = nil
        var chainCleanup: NodeChainCleanup?
        if let chain {
            chainCleanup = NodeChainCleanup(server: owned, platform: platform, directory: directory, plan: chain,
                delivery: chainDelivery, measurement: probe, dns: dnsProbe, candidate: candidate)
            pendingNodeChainCleanup = chainCleanup
            Self.measurementRetirement.retain(chainCleanup!)
        }
        var torCleanup: TorServerCleanup?
        if let owned, let torDelivery, torDelivery.serverExecuted {
            torCleanup = TorServerCleanup(server: owned, platform: platform, directory: directory, proof: torDelivery, measurement: probe, dns: dnsProbe)
            pendingTorCleanup = torCleanup
            Self.torServerRetirement.retain(torCleanup!)
        }
        hopMeasurement = nil; hopMeasurementExitID = nil; legacyPairMeasurement = false; multihop = nil; importedMultihop = false; multihopExecutionSource = nil; server = nil; multihopHealth = nil; performanceHealth = nil; runtimeRoot = nil; configContent = ""; starting = false
        torProofDelivery = nil
        self.torHealth = nil
        externalProofDelivery = nil; self.externalHealth = nil; externalPolicy = nil
        nodeChain = nil; nodeChainDelivery = nil; nodeCandidate = nil; nodeChainExecution = nil; nodeCandidatePrefix = nil; nodeChainSOCKS = nil; nodeChainCONNECT = nil
        ownershipLock.unlock()
        chainDelivery?.cancel()
        torDelivery?.cancel()
        torHealth?.cancel()
        externalDelivery?.cancel()
        externalHealth?.cancel()
        if let connectCleanup {
            health?.cancel(); paddingHealth?.cancel()
            if let owned { LibboxRouterInvalidatePerformance(owned) }
            if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch) }
            return finishNodeChainCONNECTCleanup(connectCleanup)
        }
        if let socksCleanup {
            health?.cancel(); paddingHealth?.cancel()
            if let owned { LibboxRouterInvalidatePerformance(owned) }
            if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch) }
            return finishNodeChainSOCKSCleanup(socksCleanup)
        }
        if let prefixCleanup {
            health?.cancel(); paddingHealth?.cancel()
            return finishNodeCandidatePrefixCleanup(prefixCleanup)
        }
        if let executionCleanup {
            health?.cancel(); paddingHealth?.cancel()
            if let owned { LibboxRouterInvalidatePerformance(owned) }
            if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch, requiresLiveOwner: true) }
            return finishNodeChainExecutionCleanup(executionCleanup)
        }
        if let chainCleanup {
            health?.cancel(); paddingHealth?.cancel()
            if let owned { LibboxRouterInvalidatePerformance(owned) }
            if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch) }
            return finishNodeChainCleanup(chainCleanup)
        }
        if let torCleanup {
            health?.cancel(); paddingHealth?.cancel()
            if let owned { LibboxRouterInvalidatePerformance(owned) }
            if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch) }
            // Keep this platform's real NWPath monitor and private entry alive
            // until its exact DELETE is acknowledged. Data/MTU invalidation
            // does not authorize a new session or suppress physical resets.
            return finishTorCleanup(torCleanup)
        }
        var mtuCloseFailure: Error?
        do { try platform.mtu.stopChecked() } catch { mtuCloseFailure = error }
        let mtuOwned = platform.mtu.hasOwner
        health?.cancel()
        paddingHealth?.cancel()
        if let owned { LibboxRouterInvalidatePerformance(owned) }
        // Keep the request reachable by its opaque ID while native shutdown
        // drains. An application cancellation must not release its MTU hold
        // merely because the provider replaced its current engine pointer.
        if let probe { Self.retiredMeasurements.retain(probe, session: settingsEpoch) }
        var measurementCloseFailure: Error?
        do { try probe?.close() } catch { measurementCloseFailure = error }
        var dnsCloseFailure: Error?
        do { try dnsProbe?.close() } catch { dnsCloseFailure = error }
        // A server-executed external graph owns a private relay lease. Release
        // it through this captured proof before tearing down its native Box.
        var externalCloseFailure: Error?
        do { try externalDelivery?.close() } catch { externalCloseFailure = error }
        if let plan {
            do { try plan.close() }
            catch { tunnel?.writeLibboxLog("Server multihop cleanup was not confirmed; its bounded lease expiry remains in force.") }
        }
        var closeFailure: Error? = externalCloseFailure
        if let owned {
            if strategyOwned || capturedTor || capturedExternal || probe != nil || mtuOwned {
                var failure: NSError?
                let closed = LibboxRouterStrategyCloseService(owned, &failure)
                if (!closed || failure != nil) && closeFailure == nil { closeFailure = failure ?? error("Native strategy teardown was not verified") }
            } else { try? owned.closeService() }
            if probe != nil {
                do { try probe?.close(); measurementCloseFailure = nil }
                catch { measurementCloseFailure = error }
            }
            if dnsProbe != nil {
                do { try dnsProbe?.close(); dnsCloseFailure = nil }
                catch { dnsCloseFailure = error }
            }
            if mtuOwned {
                // Closing the exact Box releases its blocked native I/O.
                // Retry only the controller retained by this MTU session.
                do { try platform.mtu.stopChecked(); mtuCloseFailure = nil }
                catch { mtuCloseFailure = error }
            }
            if closeFailure == nil { closeFailure = measurementCloseFailure }
            if closeFailure == nil { closeFailure = dnsCloseFailure }
            if closeFailure == nil { closeFailure = mtuCloseFailure }
            if capturedTor, let closeFailure {
                // The C runtime must not lose its last native/TUN/file owners
                // after an unconfirmed close. A new runtime in this extension
                // process is rejected; an OS process restart releases it.
                Self.torRetirement.retain(server: owned, platform: platform, directory: directory, failure: closeFailure, measurement: probe)
            } else if capturedExternal, let closeFailure {
                Self.externalRetirement.retain(server: owned, platform: platform, directory: directory, failure: closeFailure, measurement: probe, externalProof: externalDelivery)
            } else if probe != nil || mtuOwned, let closeFailure {
                Self.measurementRetirement.retain(server: owned, platform: platform, directory: directory, failure: closeFailure, measurement: probe)
            } else { owned.close() }
        }
        if !((capturedTor || capturedExternal || probe != nil || mtuOwned) && closeFailure != nil) {
            platform.reset()
            if let directory { try? FileManager.default.removeItem(at: directory) }
        }
        ownershipLock.lock()
        if let closeFailure { nativeCloseFailure = closeFailure }
        stopInProgress = false
        let result = nativeCloseFailure
        ownershipLock.unlock()
        return result
    }

    private func finishNodeCandidatePrefixCleanup(_ cleanup: RouterVPNNodeCandidatePrefixHost) -> Error? {
        var failure: Error?
        do { try cleanup.close(); cleanup.releaseRetirement() } catch { failure = error }
        ownershipLock.lock()
        if pendingNodeCandidatePrefixCleanup === cleanup {
            if failure == nil { pendingNodeCandidatePrefixCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    func completeCandidatePrefix(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock(); let host = nodeCandidatePrefix; let available = !starting && !permanentlyStopped; ownershipLock.unlock()
        guard available, let host else { completion(error("The temporary prefix has no original native host")); return }
        host.run(completion: completion)
    }
    func candidatePrefixRequest(operation: String, request: String, session: String, owner: String,
                                prefix: String, candidate: String) -> Data? {
        ownershipLock.lock(); let host = nodeCandidatePrefix; let available = !starting && !permanentlyStopped; ownershipLock.unlock()
        guard available, let host else { return nil }
        return host.reply(operation: operation, request: request, epoch: session, owner: owner, prefix: prefix, candidate: candidate)
    }

    private func finishNodeChainExecutionCleanup(_ cleanup: RouterVPNNodeChainExecutionHost) -> Error? {
        var failure: Error?
        do {
            try closeTypedCandidate(owner: .execution(cleanup.capture.plan))
            try cleanup.close(); cleanup.releaseRetirement()
        } catch { failure = error }
        ownershipLock.lock()
        if pendingNodeChainExecutionCleanup === cleanup {
            if failure == nil { pendingNodeChainExecutionCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    /// A typed Stop retains the exact candidate and command server until its
    /// catalog callback and worker have joined. Failed joins retry before the
    /// original typed host may retire its native Box, platform or directory.
    private func closeTypedCandidate(owner: RouterVPNNodeCandidateOwner) throws {
        ownershipLock.lock(); let captured = pendingTypedCandidateCleanup; ownershipLock.unlock()
        guard let captured else { return }
        guard let server = captured.server, captured.session.matches(owner: owner, server: server) else {
            throw error("Typed candidate cleanup does not retain its original owner.")
        }
        captured.session.invalidate()
        guard RouterVPNNodeCandidateRegistry.shared.close(original: captured.session) else {
            throw error("The original typed candidate measurement has not joined.")
        }
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        guard pendingTypedCandidateCleanup?.session === captured.session else {
            throw error("Typed candidate cleanup replaced its original owner.")
        }
        pendingTypedCandidateCleanup = nil
    }

    private func finishNodeChainSOCKSCleanup(_ cleanup: RouterVPNNodeChainSOCKSHost) -> Error? {
        var failure: Error?
        do {
            try closeTypedCandidate(owner: .socks(cleanup.capture.plan))
            try cleanup.close(); cleanup.releaseRetirement()
        } catch { failure = error }
        ownershipLock.lock()
        if pendingNodeChainSOCKSCleanup === cleanup {
            if failure == nil { pendingNodeChainSOCKSCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    private func finishNodeChainCONNECTCleanup(_ cleanup: RouterVPNNodeChainCONNECTHost) -> Error? {
        var failure: Error?
        do {
            try closeTypedCandidate(owner: .connect(cleanup.capture.plan))
            try cleanup.close(); cleanup.releaseRetirement()
        } catch { failure = error }
        ownershipLock.lock()
        if pendingNodeChainCONNECTCleanup === cleanup {
            if failure == nil { pendingNodeChainCONNECTCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    private func finishNodeChainCleanup(_ cleanup: NodeChainCleanup) -> Error? {
        var failure: Error?
        do { try cleanup.close(); Self.measurementRetirement.release(cleanup) }
        catch { failure = error }
        ownershipLock.lock()
        if pendingNodeChainCleanup === cleanup {
            if failure == nil { pendingNodeChainCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    /// A failed proof join retains its original Box and TUN in the existing
    /// native retirement gate. Retry cannot discover a replacement service.
    private final class NodeChainCleanup: @unchecked Sendable {
        private let lock = NSLock()
        private let server: LibboxCommandServer?
        private let platform: RouterVPNLibboxPlatform
        private let directory: URL?
        private let plan: LibboxRouterNodeChain
        private let delivery: NodeChainDelivery?
        private let measurement: LibboxRouterHopMeasurement?
        private let dns: RouterVPNDNSMeasurementSession?
        private let candidate: RouterVPNNodeCandidateSession?
        private var nativeClosed = false, resourcesClosed = false, complete = false
        init(server: LibboxCommandServer?, platform: RouterVPNLibboxPlatform, directory: URL?, plan: LibboxRouterNodeChain,
             delivery: NodeChainDelivery?, measurement: LibboxRouterHopMeasurement?, dns: RouterVPNDNSMeasurementSession?, candidate: RouterVPNNodeCandidateSession? = nil) {
            self.server = server; self.platform = platform; self.directory = directory; self.plan = plan
            self.delivery = delivery; self.measurement = measurement; self.dns = dns; self.candidate = candidate
        }
        func close() throws {
            lock.lock(); defer { lock.unlock() }
            if complete { return }
            delivery?.cancel()
            try delivery?.closeLatency()
            plan.networkChanged(); platform.mtu.invalidate()
            measurement?.networkChanged(); dns?.networkChanged(); candidate?.invalidate()
            // Cancel all original I/O before closing the Box. A failed first
            // join is retried after that exact service has released its sockets.
            try? plan.close(); try? platform.mtu.stopChecked()
            try? measurement?.close(); try? dns?.close(); try? candidate?.close()
            var nativeFailure: Error?
            if !nativeClosed {
                if let server {
                    var failure: NSError?
                    let stopped = LibboxRouterStrategyCloseService(server, &failure)
                    if stopped && failure == nil { nativeClosed = true }
                    else { nativeFailure = failure ?? NSError(domain: "RouterVPN.NodeChain", code: 3,
                        userInfo: [NSLocalizedDescriptionKey: "The original ordered native service has not finished shutting down."]) }
                } else { nativeClosed = true }
            }
            var drainFailure: Error?
            do { try plan.close() } catch { drainFailure = error }
            do { try measurement?.close() } catch { if drainFailure == nil { drainFailure = error } }
            do { try dns?.close() } catch { if drainFailure == nil { drainFailure = error } }
            do { try candidate?.close() } catch { if drainFailure == nil { drainFailure = error } }
            do { try platform.mtu.stopChecked() } catch { if drainFailure == nil { drainFailure = error } }
            if let failure = nativeFailure ?? drainFailure { throw failure }
            if !resourcesClosed { server?.close(); platform.reset(); resourcesClosed = true }
            if let directory, FileManager.default.fileExists(atPath: directory.path) { try FileManager.default.removeItem(at: directory) }
            complete = true
        }
    }

    private func finishTorCleanup(_ cleanup: TorServerCleanup) -> Error? {
        var failure: Error?
        do { try cleanup.close(); Self.torServerRetirement.release(cleanup) }
        catch { failure = error }
        ownershipLock.lock()
        if pendingTorCleanup === cleanup {
            if failure == nil { pendingTorCleanup = nil }
            nativeCloseFailure = failure
        }
        stopInProgress = false
        ownershipLock.unlock()
        return failure
    }

    /// Retains the exact native service, platform and proof after host selection
    /// has retired. Its close operation never reads a replacement engine.
    private final class TorServerCleanup: @unchecked Sendable {
        private let lock = NSLock()
        private let server: LibboxCommandServer
        private let platform: RouterVPNLibboxPlatform
        private let directory: URL?
        private let proof: TorProofDelivery
        private let measurement: LibboxRouterHopMeasurement?
        private let dns: RouterVPNDNSMeasurementSession?
        private var nativeClosed = false, resourcesClosed = false, complete = false
        init(server: LibboxCommandServer, platform: RouterVPNLibboxPlatform, directory: URL?, proof: TorProofDelivery,
             measurement: LibboxRouterHopMeasurement?, dns: RouterVPNDNSMeasurementSession?) {
            self.server = server; self.platform = platform; self.directory = directory; self.proof = proof
            self.measurement = measurement; self.dns = dns
        }
        func close() throws {
            lock.lock(); defer { lock.unlock() }
            if complete { return }
            proof.cancel()
            platform.mtu.invalidate()
            measurement?.networkChanged(); dns?.networkChanged()
            // Measurements return their retained sockets before the lease
            // client joins data. A failed close stays reachable for retry.
            var drainFailure: Error?
            do { try measurement?.close() } catch { drainFailure = error }
            do { try dns?.close() } catch { if drainFailure == nil { drainFailure = error } }
            do { try platform.mtu.drainForTorCleanup() } catch { if drainFailure == nil { drainFailure = error } }
            if let drainFailure { throw drainFailure }
            try proof.close()

            // DELETE was acknowledged. The physical owner may now stop; its
            // terminal stop cannot prevent the cleanup that required it.
            var mtuFailure: Error?
            do { try platform.mtu.stopChecked() } catch { mtuFailure = error }
            var nativeFailure: Error?
            if !nativeClosed {
                var failure: NSError?
                let stopped = LibboxRouterStrategyCloseService(server, &failure)
                if stopped && failure == nil { nativeClosed = true }
                else { nativeFailure = failure ?? NSError(domain: "RouterVPN.TorCleanup", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "The captured Tor Server runtime has not finished shutting down."]) }
            }
            var measurementFailure: Error?
            do { try measurement?.close() } catch { measurementFailure = error }
            do { try dns?.close() } catch { if measurementFailure == nil { measurementFailure = error } }
            do { try platform.mtu.stopChecked(); mtuFailure = nil } catch { mtuFailure = error }
            if let failure = nativeFailure ?? measurementFailure ?? mtuFailure { throw failure }
            if !resourcesClosed {
                server.close(); platform.reset(); resourcesClosed = true
            }
            if let directory, FileManager.default.fileExists(atPath: directory.path) {
                try FileManager.default.removeItem(at: directory)
            }
            complete = true
        }
    }

    private final class TorServerRetirement: @unchecked Sendable {
        private let lock = NSLock()
        private var pending: [TorServerCleanup] = []
        func retain(_ cleanup: TorServerCleanup) {
            lock.lock(); defer { lock.unlock() }
            if !pending.contains(where: { $0 === cleanup }) { pending.append(cleanup) }
        }
        func release(_ cleanup: TorServerCleanup) {
            lock.lock(); pending.removeAll(where: { $0 === cleanup }); lock.unlock()
        }
        func requireAvailable() throws {
            lock.lock(); let captured = pending; lock.unlock()
            for cleanup in captured {
                try cleanup.close()
                release(cleanup)
            }
        }
    }

    /// DNS and both node identities are proved by the captured native Box.
    /// This path never substitutes URLSession/system DNS for selected DNS.
    func proveExternal(completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        guard let owned = server, let policy = externalPolicy, externalProofDelivery == nil, !permanentlyStopped else {
            ownershipLock.unlock(); completion(error("External proof has no captured native session")); return
        }
        let generation = ownershipGeneration, sessionID = UUID().uuidString.lowercased()
        var failure: NSError?
        let request = LibboxRouterExternalCreateProof(owned, policy.sourceConfig, policy.capture, sessionID, &failure)
        guard let request, failure == nil else { ownershipLock.unlock(); completion(failure ?? error("External proof could not capture its native owner")); return }
        let delivery = ExternalProofDelivery(owner: self, server: owned, generation: generation,
            policy: policy, sessionID: sessionID, request: request, completion: completion)
        externalProofDelivery = delivery
        ownershipLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { delivery.run() }
    }

    private final class ExternalProofDelivery: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let server: LibboxCommandServer
        private let generation: UUID
        private let policy: RouterVPNExternalPolicy
        private let sessionID: String
        private let request: LibboxRouterExternalProofRequest
        private let lock = NSLock()
        private var callback: ((Error?) -> Void)?
        private var started = false
        private var cancelled = false
        init(owner: RouterVPNLibboxEngine, server: LibboxCommandServer, generation: UUID,
             policy: RouterVPNExternalPolicy, sessionID: String, request: LibboxRouterExternalProofRequest,
             completion: @escaping (Error?) -> Void) {
            self.owner = owner; self.server = server; self.generation = generation; self.policy = policy
            self.sessionID = sessionID; self.request = request; self.callback = completion
        }
        private func current(_ owner: RouterVPNLibboxEngine) -> Bool {
            owner.ownershipLock.lock(); defer { owner.ownershipLock.unlock() }
            return owner.server === server && owner.ownershipGeneration == generation && owner.externalProofDelivery === self && !owner.permanentlyStopped
        }
        private func finish(_ error: Error?) {
            lock.lock()
            let delivered = cancelled ? (error ?? retired()) : error
            let callback = self.callback; self.callback = nil
            lock.unlock()
            callback?(delivered)
        }
        func cancel() {
            lock.lock(); cancelled = true; lock.unlock()
            request.cancel()
            finish(retired())
        }
        func close() throws {
            cancel()
            try request.close()
        }
        func progress() -> Data? {
            guard let owner, current(owner), policy.executionRequested != nil else { return nil }
            let data = Data(request.progressJSON().utf8)
            guard !data.isEmpty, data.count <= 16384, current(owner) else { return nil }
            return data
        }
        func provedExecution() -> String? {
            guard let owner, current(owner), let selected = policy.executionRequested, request.healthy() else { return nil }
            let execution = request.execution()
            guard ["local", "server"].contains(execution), selected == "auto" || selected == execution,
                  current(owner), request.healthy() else { return nil }
            return execution
        }
        func measurementExecution(exitID: String) -> (requested: String, selected: String)? {
            guard let owner, current(owner), request.healthy(),
                  let capture = try? JSONSerialization.jsonObject(with: Data(policy.capture.utf8)) as? [String: Any],
                  capture["exit_id"] as? String == exitID,
                  let profile = capture["profile"] as? [String: Any], profile["id"] as? String == exitID else { return nil }
            let requested: String
            if let raw = profile["multihop_execution"] {
                guard let value = raw as? String, value.isEmpty || ["local", "server", "auto"].contains(value) else { return nil }
                requested = value.isEmpty ? "local" : value
            } else { requested = "local" }
            let selected: String
            if policy.executionRequested != nil {
                guard let proved = provedExecution(), requested == "auto" || requested == proved else { return nil }
                selected = proved
            } else {
                // Explicit Local graphs, including paired entries, have no
                // server execution proposal. Missing Compare/Server proof can
                // never be reinterpreted as a Local winner.
                guard requested == "local", capture["execution"] == nil else { return nil }
                selected = "local"
            }
            return current(owner) && request.healthy() ? (requested, selected) : nil
        }
        func run() {
            lock.lock()
            guard !started, !cancelled else { lock.unlock(); return }
            started = true; lock.unlock()
            do {
                guard let owner, current(owner) else { throw retired() }
                let began = Date()
                var failure: NSError?
                let result = request.run(&failure)
                if let failure { throw failure }
                try policy.validateProof(result, sessionID: sessionID, began: began)
                guard current(owner), request.healthy() else { throw retired() }
                lock.lock(); let usable = !cancelled; lock.unlock()
                guard usable else { throw retired() }
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                timer.schedule(deadline: .now() + 1, repeating: 1)
                timer.setEventHandler { [self] in checkHealth() }
                owner.ownershipLock.lock()
                let retained = owner.server === server && owner.ownershipGeneration == generation && owner.externalProofDelivery === self && !owner.permanentlyStopped
                if retained { owner.externalHealth?.cancel(); owner.externalHealth = timer; timer.resume() }
                owner.ownershipLock.unlock()
                guard retained else { timer.setEventHandler {}; timer.resume(); timer.cancel(); throw retired() }
                finish(nil)
            } catch { finish(error) }
        }
        private func checkHealth() {
            guard let owner, current(owner), !request.healthy(), current(owner) else { return }
            owner.tunnel?.nativeLibboxFailure(owner, error: retired())
        }
        func makeHopMeasurement() throws -> LibboxRouterHopMeasurement {
            guard let owner, current(owner), request.healthy() else { throw retired() }
            var failure: NSError?
            guard let probe = LibboxRouterExternalCreateHopMeasurement(server, request, policy.sourceConfig, policy.capture, sessionID, &failure), failure == nil else {
                throw failure ?? retired()
            }
            guard current(owner), request.healthy() else { try probe.close(); throw retired() }
            return probe
        }
        func makeDNSMeasurement() throws -> LibboxRouterDNSMeasurement {
            guard let owner, current(owner), request.healthy() else { throw retired() }
            var failure: NSError?
            guard let probe = LibboxRouterExternalCreateDNSMeasurement(server, request, policy.sourceConfig, policy.capture, sessionID, &failure), failure == nil else {
                throw failure ?? retired()
            }
            return probe
        }
        func activateMTU() throws {
            guard let owner, current(owner), request.healthy() else { throw retired() }
            let delivery = MTUFailureDelivery(owner: owner, generation: generation)
            try owner.platform.mtu.activateExternal(server: server, proof: request, source: policy.sourceConfig, capture: policy.capture) { message in delivery.fail(message) }
            guard current(owner), request.healthy() else { owner.platform.mtu.stop(); throw retired() }
        }
        private func retired() -> NSError {
            NSError(domain: "RouterVPN.ExternalProof", code: 1, userInfo: [NSLocalizedDescriptionKey: "External DNS and node proof was cancelled or belongs to a retired native session."])
        }
    }

    private func prepareTorState(_ files: [String: Data]) throws -> String? {
        guard let data = files["sing-box.json"],
              let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw error("Missing captured native configuration") }
        let tor = (root["outbounds"] as? [[String: Any]] ?? []).filter { ["routervpn-tor", "routervpn-server-tor"].contains($0["type"] as? String ?? "") }
        guard !tor.isEmpty else { return nil }
        guard tor.count == 1 else { throw error("A VPN session must own one Tor runtime") }
        // Server owns its authenticated remote lease through this Box. It
        // never initializes a local Tor state directory or native C process.
        if tor[0]["type"] as? String == "routervpn-server-tor" { return "server" }
        let manager = FileManager.default
        guard let support = manager.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { throw error("Private Tor state storage is unavailable") }
        try manager.createDirectory(at: support, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        // Resolve only the trusted container parent (including Apple's /var
        // alias). The native setter rejects a linked/replaced child directory.
        var directory = support.resolvingSymlinksInPath().appendingPathComponent("RouterVPN-Tor", isDirectory: true)
        var failure: NSError?
        LibboxRouterTorSetStateDirectory(directory.path, &failure)
        if let failure { throw failure }
        var resources = URLResourceValues(); resources.isExcludedFromBackup = true
        try directory.setResourceValues(resources)
        return "local"
    }

    func proveTor(sessionID: String, profile: String, predecessorProfile: String? = nil, sourceProfile: String? = nil, completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        guard let owned = server, torOwned, let execution = torExecution, torProofDelivery == nil, !permanentlyStopped,
              !profile.isEmpty, profile.utf8.count <= 4 * 1024 * 1024,
              let capturedProfile = try? JSONSerialization.jsonObject(with: Data(profile.utf8)) as? [String: Any],
              Self.torExecutionSelection(capturedProfile) == execution,
              IOSMultihopExecution.torLeafMatches(source: sourceProfile ?? profile, leaf: profile, execution: execution),
              execution != "server" || (capturedProfile["multihop_enabled"] as? Bool == true && predecessorProfile != nil) else {
            ownershipLock.unlock(); completion(error("Tor proof has no captured native session")); return
        }
        let generation = ownershipGeneration
        let padding: RouterVPNTorPaddingReceipt.Policy
        do { padding = try .capture(config: configContent, profile: profile, sessionID: sessionID, execution: execution) }
        catch { ownershipLock.unlock(); completion(error); return }
        var failure: NSError?
        let request: LibboxRouterTorProofRequest?
        if let predecessorProfile {
            request = LibboxRouterTorCreateProofWithPredecessor(owned, "routervpn-tor-exit", sessionID, predecessorProfile, &failure)
        } else {
            request = LibboxRouterTorCreateProof(owned, "routervpn-tor-exit", sessionID, &failure)
        }
        guard let request, failure == nil else { ownershipLock.unlock(); completion(failure ?? error("Tor proof could not capture its native owner")); return }
        let delivery = TorProofDelivery(owner: self, server: owned, generation: generation, sessionID: sessionID,
            config: configContent, profile: profile, sourceProfile: sourceProfile ?? profile, predecessorProfile: predecessorProfile, execution: execution, padding: padding, request: request, completion: completion)
        torProofDelivery = delivery
        ownershipLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { delivery.run() }
    }

    /// Memory-only access to the exact proved native handles. It does not
    /// reconstruct a request from selected UI state or a public exit address.
    func torComparisonNative() -> (LibboxCommandServer, LibboxRouterTorProofRequest)? {
        ownershipLock.lock()
        let delivery = torProofDelivery, owned = server, generation = ownershipGeneration
        let available = !permanentlyStopped && !starting && torOwned && multihop == nil && externalPolicy == nil
        ownershipLock.unlock()
        guard available, let delivery, let owned, let result = delivery.comparisonNative(), result.0 === owned else { return nil }
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        guard generation == ownershipGeneration, server === owned, torProofDelivery === delivery, !permanentlyStopped else { return nil }
        return result
    }

    private static func torExecutionSelection(_ profile: [String: Any]) -> String {
        let selected = profile["multihop_execution"] as? String ?? "local"
        return selected.isEmpty ? "local" : selected
    }

    // Only the locked delivery crosses Swift's Sendable boundary. Native Run
    // and Cancel act on the same captured Box/outbound; no newer server is read
    // to interrupt an older proof, and its callback is consumed exactly once.
    private final class TorProofDelivery: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let server: LibboxCommandServer
        private let generation: UUID
        private let sessionID: String
        private let request: LibboxRouterTorProofRequest
        private let config: String
        private let profile: String
        private let sourceProfile: String
        private let predecessorProfile: String?
        private let execution: String
        private let padding: RouterVPNTorPaddingReceipt.Policy
        private let lock = NSLock()
        private var paddingReceipt: RouterVPNTorPaddingReceipt?
        private var callback: ((Error?) -> Void)?
        private var started = false
        private var cancelled = false
        private var proved = false
        init(owner: RouterVPNLibboxEngine, server: LibboxCommandServer, generation: UUID, sessionID: String,
             config: String, profile: String, sourceProfile: String, predecessorProfile: String?, execution: String, padding: RouterVPNTorPaddingReceipt.Policy, request: LibboxRouterTorProofRequest, completion: @escaping (Error?) -> Void) {
            self.owner = owner; self.server = server; self.generation = generation; self.sessionID = sessionID
            self.request = request; self.callback = completion
            self.config = config; self.profile = profile; self.sourceProfile = sourceProfile
            self.predecessorProfile = predecessorProfile; self.execution = execution
            self.padding = padding
        }
        private func current(_ owner: RouterVPNLibboxEngine) -> Bool {
            owner.ownershipLock.lock(); defer { owner.ownershipLock.unlock() }
            return owner.server === server && owner.ownershipGeneration == generation && owner.torProofDelivery === self && !owner.permanentlyStopped
        }
        private func finish(_ error: Error?) {
            lock.lock()
            let delivered: Error? = cancelled ? (error ?? NSError(domain: "RouterVPN.Tor", code: 1, userInfo: [NSLocalizedDescriptionKey: "Tor connection was cancelled."])) : error
            if delivered == nil { proved = true }
            let callback = self.callback; self.callback = nil
            lock.unlock()
            callback?(delivered)
        }
        func cancel() {
            lock.lock(); cancelled = true; proved = false; lock.unlock()
            request.cancel()
            finish(NSError(domain: "RouterVPN.Tor", code: 1, userInfo: [NSLocalizedDescriptionKey: "Tor connection was cancelled."]))
        }
        var serverExecuted: Bool { execution == "server" }
        func close() throws {
            cancel()
            try request.close()
        }
        func provedExecution() -> String? {
            guard let owner, current(owner), healthy() else { return nil }
            lock.lock(); let valid = proved && !cancelled; lock.unlock()
            return valid ? execution : nil
        }
        func measurementExecution(exitID: String) -> (requested: String, selected: String)? {
            guard let source = try? JSONSerialization.jsonObject(with: Data(sourceProfile.utf8)) as? [String: Any],
                  source["id"] as? String == exitID, let selected = provedExecution() else { return nil }
            let requested = RouterVPNLibboxEngine.torExecutionSelection(source)
            guard ["local", "server", "auto"].contains(requested), requested == "auto" || requested == selected else { return nil }
            return (requested, selected)
        }
        func matches(_ source: IOSMultihopExecution.Source) -> Bool {
            guard (source.requested == "auto" || source.requested == execution), provedExecution() == execution,
                  IOSMultihopExecution.torLeafMatches(source: sourceProfile, leaf: profile, execution: execution),
                  let predecessorProfile,
                  let entry = try? JSONSerialization.jsonObject(with: Data(predecessorProfile.utf8)) as? [String: Any],
                  let selected = try? JSONSerialization.jsonObject(with: Data(sourceProfile.utf8)) as? [String: Any],
                  selected["multihop_enabled"] as? Bool == true,
                  selected["id"] as? String == source.exitID, entry["id"] as? String == source.entryID,
                  selected["multihop_entry_id"] as? String == source.entryID,
                  selected["multihop_exit_id"] as? String == source.exitID,
                  selected["multihop_entry_mode"] as? String == source.entryMode,
                  selected["multihop_exit_mode"] as? String == source.exitMode,
                  RouterVPNLibboxEngine.torExecutionSelection(selected) == source.requested,
                  let external = selected["external"] as? [String: Any], external["protocol"] as? String == source.exitMode,
                  ["tor", "tor-bridge"].contains(source.exitMode) else { return false }
            if entry["node_kind"] as? String == "router-vpn" { return true }
            // The same native request proved the typed ordinary predecessor
            // and the Tor/DNS path. It may retain Local execution, but its
            // public-address proof never acquires private Router authority.
            guard execution == "local", source.requested == "local", entry["node_kind"] as? String == "external",
                  let imported = entry["external"] as? [String: Any],
                  imported["protocol"] as? String == source.entryMode,
                  ["wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "shadowsocks", "hysteria2", "openvpn"].contains(source.entryMode),
                  let expected = imported["expected_public_ip"] as? String, !expected.isEmpty,
                  ["node_proof_id", "router_api", "api_token"].allSatisfy({ entry[$0] == nil || entry[$0] is NSNull || entry[$0] as? String == "" }) else { return false }
            return true
        }
        func run() {
            lock.lock()
            guard !started, !cancelled else { lock.unlock(); return }
            started = true
            lock.unlock()
            do {
                guard let owner, current(owner) else { throw retired() }
                let began = Date()
                var failure: NSError?
                let text = request.run(&failure)
                if let failure { throw failure }
                guard text.utf8.count <= 4096, let data = text.data(using: .utf8),
                      let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      Set(value.keys) == Set(["session_id", "ip", "is_tor", "checked_at", "dns_proven"]),
                      value["session_id"] as? String == sessionID,
                      let isTor = value["is_tor"] as? NSNumber, CFGetTypeID(isTor) == CFBooleanGetTypeID(), isTor.boolValue,
                      let dns = value["dns_proven"] as? NSNumber, CFGetTypeID(dns) == CFBooleanGetTypeID(), dns.boolValue,
                      let ip = value["ip"] as? String, !ip.isEmpty, ip.utf8.count <= 64,
                      let timestamp = value["checked_at"] as? String else { throw retired() }
                let clock = ISO8601DateFormatter(); clock.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                var checked = clock.date(from: timestamp)
                if checked == nil { clock.formatOptions = [.withInternetDateTime]; checked = clock.date(from: timestamp) }
                guard let checked, checked >= began.addingTimeInterval(-2), checked <= Date().addingTimeInterval(5), current(owner) else { throw retired() }
                lock.lock(); let usable = !cancelled; lock.unlock()
                guard usable else { throw retired() }
                var dnsFailure: NSError?
                let dnsProved = LibboxRouterStrategyDNSProof(server, &dnsFailure)
                if let dnsFailure { throw dnsFailure }
                guard dnsProved, current(owner) else { throw retired() }
                guard healthy() else { throw retired() }
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                timer.schedule(deadline: .now() + 1, repeating: 1)
                timer.setEventHandler { [self] in checkHealth() }
                owner.ownershipLock.lock()
                let retained = owner.server === server && owner.ownershipGeneration == generation && owner.torProofDelivery === self && !owner.permanentlyStopped
                if retained {
                    owner.torHealth?.cancel(); owner.torHealth = timer
                    timer.resume()
                }
                owner.ownershipLock.unlock()
                guard retained else { timer.setEventHandler {}; timer.resume(); timer.cancel(); throw retired() }
                finish(nil)
            } catch { finish(error) }
        }
        private func checkHealth() {
            guard let owner, current(owner), !healthy(), current(owner) else { return }
            owner.tunnel?.nativeLibboxFailure(owner, error: retired())
        }
        private func healthy() -> Bool {
            guard let owner, current(owner), request.healthy() else { return false }
            // This native API reads memory only. Serialize its snapshot with
            // prior host observations so concurrent measurement/health callers
            // cannot compare receipts in reverse order or renew a cached one.
            lock.lock()
            var valid = !cancelled
            var receiptFailed = false
            if valid {
                var failure: NSError?
                let text = request.paddingStatusJSON(&failure)
                do {
                    if let failure { throw failure }
                    paddingReceipt = try padding.validate(text, previous: paddingReceipt, now: Date())
                } catch { valid = false; receiptFailed = true }
            }
            lock.unlock()
            // A rejected receipt permanently revokes this exact request. A
            // later apparently valid snapshot cannot revive its old lease.
            if receiptFailed { cancel() }
            return valid && current(owner) && request.healthy()
        }
        func comparisonNative() -> (LibboxCommandServer, LibboxRouterTorProofRequest)? {
            guard let owner, current(owner), provedExecution() == execution else { return nil }
            return (server, request)
        }
        func makeHopMeasurement(exitID: String) throws -> LibboxRouterHopMeasurement {
            guard let owner, current(owner), healthy() else { throw retired() }
            var failure: NSError?
            guard let probe = LibboxRouterTorCreateHopMeasurement(server, request, exitID, &failure), failure == nil else {
                throw failure ?? retired()
            }
            guard current(owner), healthy() else { try probe.close(); throw retired() }
            return probe
        }
        func makeDNSMeasurement(exitID: String) throws -> LibboxRouterDNSMeasurement {
            guard let owner, current(owner), healthy() else { throw retired() }
            var failure: NSError?
            guard let probe = LibboxRouterTorCreateDNSMeasurement(server, request, exitID, &failure), failure == nil else {
                throw failure ?? retired()
            }
            return probe
        }
        func activateMTU() throws {
            guard let owner, current(owner), healthy() else { throw retired() }
            let delivery = MTUFailureDelivery(owner: owner, generation: generation)
            try owner.platform.mtu.activateTor(server: server, proof: request, config: config, profile: profile) { message in delivery.fail(message) }
            guard current(owner), healthy() else { owner.platform.mtu.stop(); throw retired() }
        }
        private func retired() -> NSError {
            NSError(domain: "RouterVPN.Tor", code: 2, userInfo: [NSLocalizedDescriptionKey: "Tor exit proof is invalid or belongs to a retired session."])
        }
    }

    private final class NativeRuntimeRetirement: @unchecked Sendable {
        private let lock = NSLock()
        private let label: String
        private var retired: [(LibboxCommandServer, RouterVPNLibboxPlatform, URL?, LibboxRouterHopMeasurement?, ExternalProofDelivery?)] = []
        private var chains: [NodeChainCleanup] = []
        init(label: String) { self.label = label }
        func retain(server: LibboxCommandServer, platform: RouterVPNLibboxPlatform, directory: URL?, failure: Error, measurement: LibboxRouterHopMeasurement? = nil, externalProof: ExternalProofDelivery? = nil) {
            lock.lock(); retired.append((server, platform, directory, measurement, externalProof)); lock.unlock()
        }
        func retain(_ cleanup: NodeChainCleanup) {
            lock.lock(); defer { lock.unlock() }
            if !chains.contains(where: { $0 === cleanup }) { chains.append(cleanup) }
        }
        func release(_ cleanup: NodeChainCleanup) {
            lock.lock(); chains.removeAll { $0 === cleanup }; lock.unlock()
        }
        func requireAvailable() throws {
            lock.lock(); let blocked = !retired.isEmpty, pending = chains; lock.unlock()
            if blocked { throw NSError(domain: "RouterVPN.NativeRetirement", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(label) shutdown was not confirmed. Restart the VPN extension before starting another connection."]) }
            for cleanup in pending { try cleanup.close(); release(cleanup) }
        }
    }

    func provePairedSession() throws -> String {
        ownershipLock.lock()
        let owned = server, generation = ownershipGeneration
        ownershipLock.unlock()
        guard let owned else { throw error("Paired proof has no owned native runtime") }
        var failure: NSError?
        let address: String? = LibboxRouterVerifyPairedLibboxSession(owned, platform.mtu, "", &failure)
        if let failure { throw failure }
        ownershipLock.lock()
        let current = server === owned && ownershipGeneration == generation
        ownershipLock.unlock()
        guard current, let address, !address.isEmpty else { throw error("The native runtime did not retain its DNS and public exit proof") }
        return address
    }
    /// Activate only after the final selected path is proved. The services
    /// remain owned by this native instance and are closed with it.
    func prepareMTUHold(_ lease: String) throws {
        try startupDeviceMTU.requireCurrent()
        try platform.mtu.captureDeviceMTU(startupDeviceMTU)
        try platform.mtu.initialMeasurementHold(lease)
        ownershipLock.lock(); measurementLease = lease; ownershipLock.unlock()
    }
    func requireDeviceFixed() throws {
        try platform.mtu.requireDeviceFixed(startupDeviceMTU)
    }
    func applyDeviceFixedForTrial(profile: [String: Any]? = nil) throws {
        try startupDeviceMTU.requireCurrent()
        guard startupDeviceMTU.value != 0 else { return }
        if let profile { activateMTU(profile: profile) }
        else { try activateTorMTU() }
        try requireDeviceFixed()
    }
    var strategyMTUHold: String {
        ownershipLock.lock(); defer { ownershipLock.unlock() }; return measurementLease
    }

    func activateMTU(profile: [String: Any]) {
        if startupDeviceMTU.value != 0 && platform.mtu.hasOwner { return }
        guard let data = try? JSONSerialization.data(withJSONObject: profile), data.count <= 65536,
              let metadata = String(data: data, encoding: .utf8) else { return }
        ownershipLock.lock()
        guard let owned = server else { ownershipLock.unlock(); return }
        let generation = ownershipGeneration, config = configContent
        let delivery = MTUFailureDelivery(owner: self, generation: generation)
        ownershipLock.unlock()
        platform.mtu.activate(server: owned, config: config, profile: metadata) { message in delivery.fail(message) }
        ownershipLock.lock(); let current = server === owned && ownershipGeneration == generation; ownershipLock.unlock()
        if !current { platform.mtu.stop() }
    }
    func activateImportedMTU() throws {
        ownershipLock.lock()
        let plan = multihop, owned = server, generation = ownershipGeneration
        let available = importedMultihop && !starting && !permanentlyStopped
        ownershipLock.unlock()
        guard available, let plan, let owned, plan.healthy() else { throw error("Imported MTU lost its proved native plan") }
        let delivery = MTUFailureDelivery(owner: self, generation: generation)
        try platform.mtu.activateImported(server: owned, plan: plan) { message in delivery.fail(message) }
        ownershipLock.lock()
        let current = multihop === plan && server === owned && ownershipGeneration == generation && !permanentlyStopped
        ownershipLock.unlock()
        guard current, plan.healthy() else { platform.mtu.stop(); throw error("Imported MTU belongs to a retired native generation") }
    }
    /// The worker retains the exact host while native observations run. It
    /// never calls a native proof or capsule API on the provider message queue.
    func orderedExecutionRequest(_ request: RouterVPNNodeChainExecutionRegistry.Request,
                                 completion: @escaping (Data?) -> Void) {
        ownershipLock.lock()
        let host = nodeChainExecution, generation = ownershipGeneration
        let available = !starting && !permanentlyStopped && server != nil
        ownershipLock.unlock()
        guard available, let host, request.session.isEmpty || request.session == settingsEpoch else { completion(nil); return }
        let worker = OrderedExecutionIPC(owner: self, host: host, generation: generation, request: request, completion: completion)
        DispatchQueue.global(qos: .userInitiated).async { worker.run() }
    }

    private final class OrderedExecutionIPC: @unchecked Sendable {
        let owner: RouterVPNLibboxEngine, host: RouterVPNNodeChainExecutionHost
        let generation: UUID, epoch: UUID
        let request: RouterVPNNodeChainExecutionRegistry.Request
        let completion: (Data?) -> Void
        init(owner: RouterVPNLibboxEngine, host: RouterVPNNodeChainExecutionHost, generation: UUID,
             request: RouterVPNNodeChainExecutionRegistry.Request, completion: @escaping (Data?) -> Void) {
            self.owner = owner; self.host = host; self.generation = generation
            self.request = request; self.completion = completion
            epoch = RouterVPNNodeChainExecutionRegistry.shared.epoch()
        }
        func current() -> Bool {
            owner.ownershipLock.lock(); defer { owner.ownershipLock.unlock() }
            return owner.ownershipGeneration == generation && owner.nodeChainExecution === host && !owner.permanentlyStopped
        }
        func run() {
            var result: Data?
            do {
                guard current() else { throw owner.error("The ordered IPC owner changed before observation") }
                let registry = RouterVPNNodeChainExecutionRegistry.shared
                if request.operation == "ordered-execution-capture" {
                    result = try registry.capture(host: host, session: owner.settingsEpoch, request: request, epoch: epoch)
                } else if request.operation == "ordered-execution-verify" {
                    result = try registry.verify(host: host, session: owner.settingsEpoch, request: request)
                } else if request.operation == "ordered-execution-last" {
                    let record = try host.lastRecord()
                    result = try JSONSerialization.data(withJSONObject: ["schema": 1, "kind": "routervpn-ordered-execution-last",
                        "request_id": request.request, "session_id": owner.settingsEpoch,
                        "source_sha256": host.capture.sourceSHA256, "preparation_config_sha256": host.capture.configSHA256,
                        "last": record], options: [.sortedKeys])
                    guard (result?.count ?? 0) <= IOSOrderedLastBounds.envelope(forStored: record) else { throw owner.error("The Last reply exceeds its bound") }
                } else { throw owner.error("The ordered IPC operation has no captured live owner") }
                guard current() else { throw owner.error("The ordered IPC owner retired before delivery") }
            } catch {
                if request.operation == "ordered-execution-capture" {
                    RouterVPNNodeChainExecutionRegistry.shared.discardReply(host: host, request: request)
                }
                result = nil
            }
            completion(result)
        }
    }

    func activateNodeChainExecutionPerformance() throws {
        ownershipLock.lock(); let host = nodeChainExecution; ownershipLock.unlock()
        guard let host else { throw error("The ordered performance owner is unavailable") }
        try host.observe { try activatePerformance() }
    }

    func activateNodeChainExecutionMTU() throws {
        ownershipLock.lock(); let host = nodeChainExecution; ownershipLock.unlock()
        guard let host else { throw error("The ordered execution MTU owner is unavailable") }
        try host.activateMTU()
    }

    func orderedLatencyRequest(_ request: RouterVPNOrderedLatencyRequest, completion: @escaping (Data?) -> Void) {
        let worker = OrderedLatencyIPC(engine: self, request: request, completion: completion)
        DispatchQueue.global(qos: .userInitiated).async { worker.run() }
    }
    private final class OrderedLatencyIPC: @unchecked Sendable {
        let engine: RouterVPNLibboxEngine, request: RouterVPNOrderedLatencyRequest
        let completion: (Data?) -> Void
        init(engine: RouterVPNLibboxEngine, request: RouterVPNOrderedLatencyRequest, completion: @escaping (Data?) -> Void) {
            self.engine = engine; self.request = request; self.completion = completion
        }
        func run() {
            engine.ownershipLock.lock()
            let socks = engine.nodeChainSOCKS, connect = engine.nodeChainCONNECT, ordinary = engine.nodeChainDelivery, execution = engine.nodeChainExecution, generation = engine.ownershipGeneration
            let available = !engine.starting && !engine.permanentlyStopped && engine.server != nil
            engine.ownershipLock.unlock()
            guard available, [socks != nil, connect != nil, ordinary != nil, execution != nil].filter({ $0 }).count == 1, request.operation == "ordered-latency-info" || request.session == engine.settingsEpoch else { completion(nil); return }
            func current() -> Bool {
                engine.ownershipLock.lock(); defer { engine.ownershipLock.unlock() }
                return engine.nodeChainSOCKS === socks && engine.nodeChainCONNECT === connect && engine.nodeChainDelivery === ordinary && engine.nodeChainExecution === execution && engine.nodeCandidatePrefix == nil && engine.ownershipGeneration == generation && !engine.permanentlyStopped
            }
            var result: Data?
            do {
                guard current() else { throw CancellationError() }
                if request.operation == "ordered-latency-info" {
                    if let execution { result = try execution.latencyInfo(request, session: engine.settingsEpoch) }
                    else if let connect { result = try connect.latencyInfo(request, session: engine.settingsEpoch) }
                    else if let socks { result = try socks.latencyInfo(request, session: engine.settingsEpoch) }
                    else if let ordinary { result = try ordinary.latencyInfo(request, session: engine.settingsEpoch) }
                }
                else if request.operation == "ordered-latency-open" {
                    if let execution { result = try execution.latencyOpen(request).openedResponse() }
                    else {
                        if let connect { _ = try connect.latencyOpen(request) }
                        else if let socks { _ = try socks.latencyOpen(request) }
                        else if let ordinary { _ = try ordinary.latencyOpen(request) }
                        result = request.reply(["opened": true, "closed": false])
                    }
                } else {
                    guard let owner = RouterVPNOrderedLatencyRegistry.shared.find(request) else { throw CancellationError() }
                    result = try owner.response(start: request.operation == "ordered-latency-start")
                }
                guard current() else { throw CancellationError() }
            } catch { result = nil }
            completion(result)
        }
    }

    func completeNodeChainSOCKS(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        let host = nodeChainSOCKS, generation = ownershipGeneration
        let available = !starting && !permanentlyStopped && server != nil
        ownershipLock.unlock()
        guard available, let host else { completion(error("The typed SOCKS native owner is unavailable")); return }
        host.run(adoptMeasurement: { [weak self, weak host] previous, probe in
            guard let self, let host else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            guard self.nodeChainSOCKS === host, self.ownershipGeneration == generation, !self.permanentlyStopped,
                  self.hopMeasurement === previous else { return false }
            self.hopMeasurement = probe; self.hopMeasurementExitID = nil
            return true
        }, completion: completion)
    }

    func completeNodeChainCONNECT(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        let host = nodeChainCONNECT, generation = ownershipGeneration
        let available = !starting && !permanentlyStopped && server != nil
        ownershipLock.unlock()
        guard available, let host else { completion(error("The typed CONNECT native owner is unavailable")); return }
        host.run(adoptMeasurement: { [weak self, weak host] previous, probe in
            guard let self, let host else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            guard self.nodeChainCONNECT === host, self.ownershipGeneration == generation, !self.permanentlyStopped,
                  self.hopMeasurement === previous else { return false }
            self.hopMeasurement = probe; self.hopMeasurementExitID = nil
            return true
        }, completion: completion)
    }
    func activateNodeChainSOCKSMTU() throws {
        ownershipLock.lock(); let host = nodeChainSOCKS; ownershipLock.unlock()
        guard let host else { throw error("The typed SOCKS MTU owner is unavailable") }
        try host.activateMTU()
    }

    func activateNodeChainCONNECTMTU() throws {
        ownershipLock.lock(); let host = nodeChainCONNECT; ownershipLock.unlock()
        guard let host else { throw error("The typed CONNECT MTU owner is unavailable") }
        try host.activateMTU()
    }

    func completeOrderedExecution(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        let host = nodeChainExecution, generation = ownershipGeneration
        let available = !starting && !permanentlyStopped && server != nil
        ownershipLock.unlock()
        guard available, let host else { completion(error("The original ordered execution service is unavailable")); return }
        host.run(adoptMeasurement: { [weak self, weak host] previous, probe in
            guard let self, let host else { return false }
            self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
            guard self.nodeChainExecution === host, self.ownershipGeneration == generation, !self.permanentlyStopped,
                  self.hopMeasurement === previous else { return false }
            self.hopMeasurement = probe
            // Generic ordered hop metadata comes from this captured service.
            // External/Tor live-response receipts use a different schema.
            self.hopMeasurementExitID = nil
            return true
        }, completion: completion)
    }

    func activateNodeChainMTU() throws {
        ownershipLock.lock()
        let plan = nodeChain, owned = server, generation = ownershipGeneration
        let available = nodeChainDelivery != nil && !starting && !permanentlyStopped
        ownershipLock.unlock()
        guard available, let plan, let owned, plan.healthy() else { throw error("Ordered MTU lost its proved native plan") }
        let delivery = MTUFailureDelivery(owner: self, generation: generation)
        try platform.mtu.activateNodeChain(server: owned, plan: plan) { message in delivery.fail(message) }
        ownershipLock.lock()
        let current = nodeChain === plan && server === owned && ownershipGeneration == generation && !permanentlyStopped
        ownershipLock.unlock()
        // Auto may already be replacing this captured TUN reader. The native
        // transaction rejoins the same chain before releasing isChanging.
        guard current, platform.mtu.isChanging || plan.healthy() else {
            platform.mtu.stop(); throw error("Ordered MTU belongs to a retired native generation")
        }
    }
    func activateExternalMTU() throws {
        ownershipLock.lock()
        let delivery = externalProofDelivery
        let current = server != nil && !starting && !permanentlyStopped && torProofDelivery == nil
        ownershipLock.unlock()
        guard current, let delivery else { throw error("External MTU requires the captured ordinary native proof") }
        try delivery.activateMTU()
    }
    func activateTorMTU() throws {
        if startupDeviceMTU.value != 0 && platform.mtu.hasOwner { try requireDeviceFixed(); return }
        ownershipLock.lock()
        let delivery = torProofDelivery
        let current = server != nil && torOwned && !starting && !permanentlyStopped && externalProofDelivery == nil
        ownershipLock.unlock()
        guard current, let delivery else { throw error("Tor MTU requires the captured native Tor proof") }
        try delivery.activateMTU()
    }
    func mtuRequest(operation: String, request: String, session: String) -> Data? {
        ownershipLock.lock(); let generation = ownershipGeneration; ownershipLock.unlock()
        let result = platform.mtu.request(operation: operation, request: request, session: session)
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        guard ownershipGeneration == generation else { return nil }
        if result != nil {
            if operation == "mtu-hold" { measurementLease = request }
            if operation == "mtu-hold-idle", let result,
               let body = try? JSONSerialization.jsonObject(with: result) as? [String: Any],
               body["measurement_hold"] as? Bool == true,
               body["measurement_lease"] as? String == request,
               body["command_failure"] == nil { measurementLease = request }
            if operation == "mtu-release" { measurementLease = "" }
        }
        return result
    }
    private final class MTUFailureDelivery: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let generation: UUID
        init(owner: RouterVPNLibboxEngine, generation: UUID) { self.owner = owner; self.generation = generation }
        func fail(_ message: String) {
            guard let owner else { return }
            owner.ownershipLock.lock()
            let current = owner.ownershipGeneration == generation && owner.server != nil
            owner.ownershipLock.unlock()
            if current { owner.tunnel?.nativeLibboxFailure(owner, error: owner.error(message)) }
        }
    }

    func activatePerformance() throws {
        ownershipLock.lock()
        let owned = server, generation = ownershipGeneration
        ownershipLock.unlock()
        guard let owned else { throw error("Native performance owner is missing") }
        var count: Int64 = 0
        var failure: NSError?
        let success = LibboxRouterStartPerformance(owned, &count, &failure)
        if let failure { throw failure }
        guard success, (0...2).contains(count) else { throw error("Native performance activation returned an invalid result") }
        guard count > 0 else { return }
        let watcher = PerformanceWatch(owner: self, server: owned, generation: generation)
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + .milliseconds(500), repeating: .milliseconds(500))
        timer.setEventHandler { watcher.check() }
        ownershipLock.lock()
        let current = ownershipGeneration == generation && server === owned
        if current { performanceHealth?.cancel(); performanceHealth = timer; timer.resume() }
        ownershipLock.unlock()
        if !current { timer.setEventHandler {}; timer.resume(); timer.cancel(); LibboxRouterInvalidatePerformance(owned); throw error("Native performance activation became stale") }
    }
    private final class PerformanceWatch: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let server: LibboxCommandServer
        private let generation: UUID
        init(owner: RouterVPNLibboxEngine, server: LibboxCommandServer, generation: UUID) { self.owner = owner; self.server = server; self.generation = generation }
        func check() {
            guard let owner else { return }
            owner.ownershipLock.lock()
            let current = owner.server === server && owner.ownershipGeneration == generation
            let execution = owner.nodeChainExecution, socks = owner.nodeChainSOCKS, connect = owner.nodeChainCONNECT
            owner.ownershipLock.unlock()
            guard current else { return }
            var failure: String?
            if let execution {
                do { try execution.observe { failure = LibboxRouterPerformanceFailure(server) } }
                catch { return }
            } else if let connect {
                do { try connect.observe { failure = LibboxRouterPerformanceFailure(server) } }
                catch { return }
            } else if let socks {
                do { try socks.observe { failure = LibboxRouterPerformanceFailure(server) } }
                catch { return }
            } else { failure = LibboxRouterPerformanceFailure(server) }
            guard failure == nil || failure != "" else { return }
            owner.ownershipLock.lock()
            let stillCurrent = owner.server === server && owner.ownershipGeneration == generation
            owner.ownershipLock.unlock()
            if stillCurrent { owner.tunnel?.nativeLibboxFailure(owner, error: owner.error("Requested padding stopped or its private path changed.")) }
        }
    }

    func completeMultihopExecution(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        let capturedPlan = multihop, capturedServer = server, generation = ownershipGeneration
        ownershipLock.unlock()
        guard let plan = capturedPlan, let owned = capturedServer else { completion(nil); return }
        let delivery = MultihopDelivery(owner: self, plan: plan, server: owned,
                                        generation: generation, completion: completion)
        DispatchQueue.global(qos: .userInitiated).async { delivery.run() }
    }

    func completeNodeChainExecution(_ completion: @escaping (Error?) -> Void) {
        ownershipLock.lock()
        guard let plan = nodeChain, let owned = server, nodeChainDelivery == nil, !starting, !permanentlyStopped else {
            ownershipLock.unlock(); completion(error("Ordered proof has no captured native service")); return
        }
        let delivery = NodeChainDelivery(owner: self, plan: plan, server: owned,
            generation: ownershipGeneration, completion: completion)
        nodeChainDelivery = delivery
        ownershipLock.unlock()
        DispatchQueue.global(qos: .userInitiated).async { delivery.run() }
    }

    private final class NodeChainDelivery: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let plan: LibboxRouterNodeChain
        private let server: LibboxCommandServer
        private let generation: UUID
        private let lock = NSLock()
        private var callback: ((Error?) -> Void)?
        private var started = false, cancelled = false
        private var latencyOwner: RouterVPNOrderedLatencyOwner?
        init(owner: RouterVPNLibboxEngine, plan: LibboxRouterNodeChain, server: LibboxCommandServer,
             generation: UUID, completion: @escaping (Error?) -> Void) {
            self.owner = owner; self.plan = plan; self.server = server; self.generation = generation; callback = completion
        }
        private func current(_ owner: RouterVPNLibboxEngine) -> Bool {
            owner.ownershipLock.lock(); defer { owner.ownershipLock.unlock() }
            return owner.nodeChain === plan && owner.server === server && owner.nodeChainDelivery === self &&
                owner.ownershipGeneration == generation && !owner.permanentlyStopped
        }
        private func finish(_ error: Error?) {
            lock.lock(); let completion = callback; callback = nil
            let delivered = cancelled ? (error ?? retired()) : error
            lock.unlock(); completion?(delivered)
        }
        func cancel() {
            lock.lock(); cancelled = true; let latency = latencyOwner; lock.unlock()
            latency?.cancel()
            plan.networkChanged(); finish(retired())
        }
        func run() {
            lock.lock()
            guard !started, !cancelled else { lock.unlock(); return }
            started = true; lock.unlock()
            do {
                guard let owner, current(owner) else { throw retired() }
                try plan.run(server)
                guard current(owner), plan.healthy(), current(owner) else { throw retired() }
                var measurementFailure: NSError?
                guard let probe = LibboxRouterNodeChainNewHopMeasurement(plan, server, &measurementFailure), measurementFailure == nil else {
                    throw measurementFailure ?? retired()
                }
                // The Go plan retains this probe even if delivery loses its owner;
                // original plan cleanup must drain it before the native TUN closes.
                owner.ownershipLock.lock()
                let measurementCurrent = owner.nodeChain === plan && owner.server === server && owner.nodeChainDelivery === self &&
                    owner.ownershipGeneration == generation && !owner.permanentlyStopped && owner.hopMeasurement == nil
                if measurementCurrent { owner.hopMeasurement = probe }
                owner.ownershipLock.unlock()
                guard measurementCurrent else { probe.networkChanged(); throw retired() }
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                timer.schedule(deadline: .now() + 1, repeating: 1)
                timer.setEventHandler { [self] in checkHealth() }
                owner.ownershipLock.lock()
                let valid = owner.nodeChain === plan && owner.server === server && owner.nodeChainDelivery === self &&
                    owner.ownershipGeneration == generation && !owner.permanentlyStopped
                if valid { owner.multihopHealth?.cancel(); owner.multihopHealth = timer; timer.resume() }
                owner.ownershipLock.unlock()
                guard valid else { timer.setEventHandler {}; timer.resume(); timer.cancel(); throw retired() }
                finish(nil)
            } catch { finish(error) }
        }
        private func latencyNodes() throws -> [[String: Any]] {
            guard let owner, current(owner), plan.healthy(), let data = progress(),
                  let body = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  body["ready"] as? Bool == true, body["complete"] as? Bool == true,
                  body["execution"] as? String == "local", let prefixes = body["prefixes"] as? [[String: Any]],
                  ((2...8).contains(prefixes.count) || prefixes.count > 8 && prefixes.count == Int(plan.extendedLocalNodeCount())) else { throw retired() }
            let importedEntry = plan.hasImportedEntry(), externalFinal = plan.hasExternalFinal()
            if importedEntry {
                guard prefixes.count == 3, prefixes[0]["kind"] as? String == "public-path",
                      prefixes[1]["kind"] as? String == "public-path" else { throw retired() }
            }
            let expectedKinds: [String]?
            if prefixes.count > 8 {
                let roles = try JSONDecoder().decode([String].self, from: Data(plan.extendedLocalRolesJSON().utf8))
                guard roles.count == prefixes.count else { throw retired() }
                expectedKinds = roles
            } else { expectedKinds = nil }
            let nodes = try prefixes.enumerated().map { position, prefix -> [String: Any] in
                let kind = prefix["kind"] as? String ?? "private-node"
                if let expectedKinds, kind != expectedKinds[position] { throw retired() }
                guard prefix["position"] as? Int == position, prefix["proven"] as? Bool == true,
                      let id = prefix["profile_id"] as? String, !id.isEmpty,
                      kind == "private-node" || (kind == "public-path" && (importedEntry && position == 0 || position > 0 && position < prefixes.count - 1 || externalFinal && position == prefixes.count - 1)) else { throw retired() }
                return ["position": position, "node_id": id, "kind": kind]
            }
            guard current(owner) else { throw retired() }; return nodes
        }
        func latencyInfo(_ request: RouterVPNOrderedLatencyRequest, session: String) throws -> Data? {
            let nodes = try latencyNodes()
            guard let owner, current(owner), let status = owner.platform.mtu.request(operation: "mtu-status", request: request.request, session: ""),
                  let mtu = try JSONSerialization.jsonObject(with: status) as? [String: Any], let mtuSession = mtu["session_id"] as? String else { throw retired() }
            guard current(owner) else { throw retired() }
            return request.reply(["provider_session": session, "mtu_session_id": mtuSession,
                "source_sha256": plan.sourceSHA256(), "config_sha256": plan.configSHA256(), "nodes": nodes])
        }
        private func requireLatency(_ request: RouterVPNOrderedLatencyRequest) throws {
            lock.lock(); let stopped = cancelled; lock.unlock()
            guard !stopped, let owner, current(owner), plan.sourceSHA256() == request.source, plan.configSHA256() == request.config,
                  try latencyNodes().contains(where: { $0["node_id"] as? String == request.node }),
                  let status = owner.platform.mtu.request(operation: "mtu-status", request: request.lease, session: ""),
                  let mtu = try JSONSerialization.jsonObject(with: status) as? [String: Any],
                  mtu["measurement_lease"] as? String == request.lease, mtu["measurement_hold"] as? Bool == true,
                  mtu["measurement_ready"] as? Bool == true, current(owner) else { throw retired() }
        }
        func latencyOpen(_ request: RouterVPNOrderedLatencyRequest) throws -> RouterVPNOrderedLatencyOwner {
            try requireLatency(request)
            lock.lock()
            if let old = latencyOwner, !old.isClosed() {
                lock.unlock(); guard old.request.matches(request) else { throw retired() }; return old
            }
            let retained = RouterVPNOrderedLatencyOwner(request) { [weak self] in
                guard let self else { throw CancellationError() }; try self.requireLatency(request)
            }
            guard !cancelled, RouterVPNOrderedLatencyRegistry.shared.retain(retained) else { lock.unlock(); throw retired() }
            latencyOwner = retained; lock.unlock()
            try retained.open { [self] retain in
                try requireLatency(request)
                guard let owner, current(owner) else { throw retired() }
                owner.ownershipLock.lock(); let probe = owner.hopMeasurement; owner.ownershipLock.unlock()
                guard let probe else { throw retired() }
                var failure: NSError?
                let returned = LibboxRouterNodeChainNewLatencyBenchmark(plan, server, probe, &failure)
                if let returned { retain(returned) }
                guard returned != nil, failure == nil else { throw failure ?? retired() }
                try requireLatency(request)
                owner.ownershipLock.lock(); let sameProbe = owner.hopMeasurement === probe; owner.ownershipLock.unlock()
                guard sameProbe else { throw retired() }
            }
            return retained
        }
        func closeLatency() throws {
            lock.lock(); let original = latencyOwner; lock.unlock()
            try original?.close()
        }
        func progress() -> Data? {
            guard let owner, current(owner) else { return nil }
            let limit = max(16384, Int(plan.extendedLocalStatusLimit()))
            let data = Data(plan.progressJSON().utf8)
            guard !data.isEmpty, data.count <= limit, current(owner) else { return nil }
            return data
        }
        private func checkHealth() {
            guard let owner, current(owner), let mtuObservation = owner.platform.mtu.proofObservationToken else { return }
            let healthy = plan.healthy()
            guard !healthy, current(owner), owner.platform.mtu.proofObservationToken == mtuObservation else { return }
            owner.tunnel?.nativeLibboxFailure(owner, error: owner.error("An ordered node identity, selected DNS or native path proof expired. Reconnect to verify the complete chain."))
        }
        private func retired() -> NSError {
            NSError(domain: "RouterVPN.NodeChain", code: 2, userInfo: [NSLocalizedDescriptionKey: "The ordered proof belongs to a retired native service."])
        }
    }

    /// Only this delivery object crosses Dispatch's Sendable boundary. The
    /// generated Objective-C handles predate Sendable: the Go controller locks
    /// its state and Close cancels/waits for Run before the command server closes.
    /// Swift ownership is checked under ownershipLock. The callback is consumed
    /// once under callbackLock; the timer retains delivery, never the engine.
    /// Do not mark all Libbox handles or the whole engine unchecked Sendable.
    private final class MultihopDelivery: @unchecked Sendable {
        private weak var owner: RouterVPNLibboxEngine?
        private let plan: LibboxRouterMultihop
        private let server: LibboxCommandServer
        private let generation: UUID
        private let callbackLock = NSLock()
        private var callback: ((Error?) -> Void)?
        private var started = false

        init(owner: RouterVPNLibboxEngine, plan: LibboxRouterMultihop,
             server: LibboxCommandServer, generation: UUID,
             completion: @escaping (Error?) -> Void) {
            self.owner = owner; self.plan = plan; self.server = server
            self.generation = generation; self.callback = completion
        }
        private func finish(_ error: Error?) {
            callbackLock.lock()
            let completion = callback
            callback = nil
            callbackLock.unlock()
            completion?(error)
        }
        private func isCurrent(_ owner: RouterVPNLibboxEngine) -> Bool {
            owner.ownershipLock.lock()
            defer { owner.ownershipLock.unlock() }
            return owner.ownershipGeneration == generation && owner.multihop === plan && owner.server === server
        }
        func run() {
            callbackLock.lock()
            guard !started else { callbackLock.unlock(); return }
            started = true
            callbackLock.unlock()
            do {
                guard let owner, isCurrent(owner) else { throw staleOwner() }
                try plan.run(server)
                guard isCurrent(owner) else { throw staleOwner() }
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
                timer.schedule(deadline: .now() + 1, repeating: 1)
                timer.setEventHandler { [self] in checkHealth() }
                owner.ownershipLock.lock()
                let current = owner.ownershipGeneration == generation && owner.server === server && owner.multihop === plan
                if current {
                    owner.multihopHealth?.cancel()
                    owner.multihopHealth = timer
                    // Resume before releasing ownership: Stop cannot cancel a
                    // suspended timer or leave a newly resumed orphan behind.
                    timer.resume()
                }
                owner.ownershipLock.unlock()
                guard current else {
                    timer.setEventHandler {}; timer.resume(); timer.cancel()
                    throw staleOwner()
                }
                finish(nil)
            } catch { finish(error) }
        }
        private func checkHealth() {
            guard let owner, isCurrent(owner) else { return }
            let healthy = plan.healthy()
            guard !healthy, isCurrent(owner) else { return }
            owner.tunnel?.cancelTunnelWithError(owner.error("Multihop lease or network proof expired; reconnect to compare again."))
        }
        private func staleOwner() -> NSError {
            NSError(domain: "RouterVPN.Multihop", code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Multihop runtime changed before completion."])
        }
    }
    // Installed only after both hop identities are proved. Metadata comes from
    // the captured bundles, never from application IPC or an edited selection.
    func enableHopMeasurement(metadata: String) throws {
        ownershipLock.lock()
        defer { ownershipLock.unlock() }
        guard let server, !starting, hopMeasurement == nil else { throw error("Hop measurement owner is unavailable") }
        var failure: NSError?
        let captured: LibboxRouterHopMeasurement?
        if importedMultihop {
            guard let plan = multihop, plan.metadata() == metadata, plan.healthy() else { throw error("Imported measurement lost its original plan") }
            captured = LibboxRouterImportedEntryNewHopMeasurement(plan, server, &failure)
        } else { captured = LibboxNewRouterHopMeasurement(server, metadata, &failure) }
        guard let probe = captured, failure == nil else {
            throw failure ?? error("Cannot bind hop measurement to the native tunnel")
        }
        hopMeasurement = probe
        legacyPairMeasurement = true
    }
    func enableExternalHopMeasurement(exitID: String) throws {
        guard !exitID.isEmpty, exitID.utf8.count <= 128 else { throw error("External measurement has no captured exit identity") }
        ownershipLock.lock()
        let external = externalProofDelivery, tor = torProofDelivery, generation = ownershipGeneration
        let available = server != nil && !starting && !permanentlyStopped && hopMeasurement == nil
        ownershipLock.unlock()
        guard available, (external != nil) != (tor != nil) else { throw error("External measurement requires one captured native proof") }
        let probe: LibboxRouterHopMeasurement
        if let external { probe = try external.makeHopMeasurement() }
        else if let tor { probe = try tor.makeHopMeasurement(exitID: exitID) }
        else { throw error("External measurement proof was lost") }
        ownershipLock.lock()
        let current = ownershipGeneration == generation && !permanentlyStopped && hopMeasurement == nil &&
            externalProofDelivery === external && torProofDelivery === tor
        if current { hopMeasurement = probe; hopMeasurementExitID = exitID }
        ownershipLock.unlock()
        guard current else { try probe.close(); throw error("External measurement belongs to a retired native generation") }
    }
    func candidateMeasurementRequest(operation: String, request: String, session: String,
                                     ownerRequest: String, prefix: String, candidate: String) -> Data? {
        func reply(_ value: [String: Any], binding: RouterVPNNodeCandidateSession? = nil) -> Data? {
            var result = value
            if let binding { result.merge(binding.responseFields) { _, bound in bound } }
            guard let data = try? JSONSerialization.data(withJSONObject: result), data.count <= 131072 else { return nil }
            return data
        }
        if operation == "candidate-close" {
            guard session == settingsEpoch, request == ownerRequest, prefix.isEmpty, candidate.isEmpty else { return nil }
            ownershipLock.lock()
            let captured = nodeCandidate?.request == ownerRequest ? nodeCandidate : nil
            ownershipLock.unlock()
            let drained = RouterVPNNodeCandidateRegistry.shared.close(epoch: session, request: ownerRequest)
            if drained {
                ownershipLock.lock(); if nodeCandidate?.request == ownerRequest { nodeCandidate = nil }; ownershipLock.unlock()
            }
            return reply(["session_id": session, "owner_request": ownerRequest, "request_id": request, "closed": drained], binding: captured)
        }
        ownershipLock.lock()
        let plan = nodeChain, delivery = nodeChainDelivery, socks = nodeChainSOCKS, connect = nodeChainCONNECT, execution = nodeChainExecution
        let owned = server, generation = ownershipGeneration
        let available = !starting && !permanentlyStopped && nodeCandidatePrefix == nil
        ownershipLock.unlock()
        guard available, let owned, [plan != nil, socks != nil, connect != nil, execution != nil].filter({ $0 }).count == 1,
              (plan != nil) == (delivery != nil) else { return nil }
        let nativeOwner: RouterVPNNodeCandidateOwner
        if let plan { nativeOwner = .ordinary(plan) }
        else if let socks { nativeOwner = .socks(socks.capture.plan) }
        else if let connect { nativeOwner = .connect(connect.capture.plan) }
        else if let execution { nativeOwner = .execution(execution.capture.plan) }
        else { return nil }
        func currentLocked() -> Bool {
            nodeChain === plan && nodeChainDelivery === delivery && nodeChainSOCKS === socks && nodeChainCONNECT === connect &&
                nodeChainExecution === execution && nodeCandidatePrefix == nil && server === owned && ownershipGeneration == generation &&
                !starting && !permanentlyStopped
        }
        if operation == "candidate-info" {
            guard session.isEmpty, ownerRequest.isEmpty, prefix.isEmpty, candidate.isEmpty,
                  let mtu = platform.mtu.request(operation: "mtu-status", request: request, session: ""),
                  let mtuValue = try? JSONSerialization.jsonObject(with: mtu) as? [String: Any],
                  mtuValue["ack_id"] as? String == request, let mtuSession = mtuValue["session_id"] as? String else { return nil }
            let members: [IOSNodeChainCapture.Member], sourceSHA256: String, configSHA256: String
            var selectedFields: [String: Any] = [:]
            var selectedResponses: [Int] = []
            var selectedResponseMetric = ""
            var localPrefixes: [IOSNodeCandidatePrefix] = []
            if let execution {
                let capture = execution.capture
                var selected: String?
                do { try execution.observe {
                    guard capture.healthy() else { throw self.error("The selected execution lost its original proof.") }
                    selected = try capture.execution()
                } } catch { return nil }
                // A restored native MTU may change its active configuration.
                // Future-profile source remains the exact original launch.
                guard let selected, let ordinary = try? JSONSerialization.jsonObject(with: Data(capture.ordinaryLaunchInput.utf8)) as? [String: Any],
                      let proposalSource = ordinary["source_sha256"] as? String, proposalSource == capture.sourceSHA256,
                      let proposalConfig = ordinary["config_sha256"] as? String, IOSCandidateCatalogPublication.isDigest(proposalConfig) else { return nil }
                members = capture.members; sourceSHA256 = capture.sourceSHA256; configSHA256 = capture.configSHA256
                selectedResponses = capture.responsePositions(for: selected)
                selectedResponseMetric = capture.candidateResponseMetric
                selectedFields = ["requested_execution": capture.requested, "execution": selected, "candidate_positions": capture.candidatePositions(for: selected),
                    "proposal_source_sha256": proposalSource, "proposal_config_sha256": proposalConfig]
            } else {
                let source: IOSNodeCandidateOriginalCapture
                if let plan, let original = try? IOSNodeChainCapture(plan: plan) { source = .ordinary(original) }
                else if let socks { source = .socks(socks.capture) }
                else if let connect { source = .connect(connect.capture) }
                else { return nil }
                members = source.members; sourceSHA256 = source.sourceSHA256; configSHA256 = source.configSHA256
                localPrefixes = source.connectedCandidatePrefixes
                if temporaryMeasurement {
                    let originalPrefixes = localPrefixes
                    let ordinaryPrefixes = source.candidatePrefixes
                    guard ordinaryPrefixes.count == originalPrefixes.count else { return nil }
                    localPrefixes = originalPrefixes.map { original in
                        if original.connectedStreamResponse(in: originalPrefixes) {
                            return ordinaryPrefixes[original.position]
                        }
                        var prefix = original
                        if prefix.pairedFinalResponse { prefix.measurement = nil; prefix.candidate_mode = nil }
                        return prefix
                    }
                }
            }
            let safe: [[String: Any]] = members.enumerated().map { position, member in
                var prefix: [String: Any] = ["position": position, "profile_id": member.id,
                    "node_id": member.profile["node_proof_id"] as? String ?? "", "mode": member.mode]
                if selectedResponses.contains(position) {
                    prefix["measurement"] = selectedResponseMetric
                    if let execution, let winner = selectedFields["execution"] as? String,
                       let mode = execution.capture.packetResponseMode(at: position, winner: winner) {
                        prefix["candidate_mode"] = mode
                    }
                } else if execution == nil, localPrefixes.indices.contains(position), let metric = localPrefixes[position].measurement {
                    prefix["measurement"] = metric
                    if let mode = localPrefixes[position].candidate_mode { prefix["candidate_mode"] = mode }
                }
                return prefix
            }
            ownershipLock.lock(); let current = currentLocked(); ownershipLock.unlock()
            guard current else { return nil }
            var value: [String: Any] = ["session_id": settingsEpoch, "request_id": request, "mtu_session_id": mtuSession,
                "source_sha256": sourceSHA256, "config_sha256": configSHA256, "proofs": safe]
            if localPrefixes.contains(where: { $0.packetSuccessorResponse(in: localPrefixes) }) ||
                safe.contains(where: { $0["candidate_mode"] as? String != nil }) {
                value["response_source_nodes"] = members.map {
                    IOSNodeCandidateResponseNode(id: $0.id, mode: $0.mode,
                        kind: $0.profile["node_kind"] as? String == "external" ? "external" : "router-vpn").object
                }
            }
            value.merge(selectedFields) { _, selected in selected }
            return reply(value)
        }
        guard session == settingsEpoch, IOSCandidateCatalogPublication.validRequest(ownerRequest) else { return nil }
        if operation == "candidate-open" {
            guard request == ownerRequest, candidate.isEmpty, let position = Int32(prefix), position >= 0,
                  !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
            if let execution {
                do {
                    try execution.observe {
                        let winner = try execution.capture.execution()
                        guard execution.capture.candidatePositions(for: winner).contains(Int(position)) else {
                            throw self.error("The selected execution cannot measure candidates through this node.")
                        }
                    }
                } catch { return nil }
            } else if let socks {
                guard ["routed-tcp-connect", "routed-candidate-response"].contains(socks.capture.plan.candidatePrefixMeasurement(position)) else { return nil }
            } else if let connect {
                guard ["routed-tcp-connect", "routed-candidate-response"].contains(connect.capture.plan.candidatePrefixMeasurement(position)) else { return nil }
            }
            if temporaryMeasurement, execution == nil, let plan,
               IOSNodeCandidateOriginalCapture.connectedPairedStream(plan, at: Int(position)) { return nil }
            let originalSource = try? IOSCandidateCatalogPublication.shared.reopen(request: ownerRequest)
            if temporaryMeasurement, execution == nil, let source = originalSource,
               let inventory = try? JSONSerialization.jsonObject(with: source.inventory.data) as? [String: Any],
               inventory["response_mode"] != nil { return nil }
            var responseMode: String?
            var responseSourceNodes: [IOSNodeCandidateResponseNode]?
            if let source = originalSource,
               let inventory = try? JSONSerialization.jsonObject(with: source.inventory.data) as? [String: Any],
               let mode = inventory["response_mode"] as? String, IOSMultihopNodeSelection.supportsNativePrefix(mode) {
                if let execution {
                    do {
                        try execution.observe {
                            let winner = try execution.capture.execution()
                            guard execution.capture.packetResponseMode(at: Int(position), winner: winner) == mode else {
                                throw self.error("The original selected packet response owner changed.")
                            }
                        }
                    } catch { return nil }
                    responseMode = mode
                    responseSourceNodes = execution.capture.members.map {
                        IOSNodeCandidateResponseNode(id: $0.id, mode: $0.mode,
                            kind: $0.profile["node_kind"] as? String == "external" ? "external" : "router-vpn")
                    }
                } else {
                    guard !temporaryMeasurement, let plan else { return nil }
                    if LibboxRouterNodeChainConnectedPacketSuccessorCandidateMode(plan, position) == mode {
                        guard let original = try? IOSNodeChainCapture(plan: plan), Int(position) < original.members.count - 2 else { return nil }
                        responseMode = mode
                        responseSourceNodes = original.members.map {
                            IOSNodeCandidateResponseNode(id: $0.id, mode: $0.mode,
                                kind: $0.profile["node_kind"] as? String == "external" ? "external" : "router-vpn")
                        }
                    } else if LibboxRouterNodeChainConnectedFinalCandidateResponseMode(plan, position) != mode { return nil }
                }
            }
            ownershipLock.lock()
            var captured = nodeCandidate
            if captured == nil, currentLocked(),
               let source = originalSource {
                let proposed = RouterVPNNodeCandidateSession(owner: nativeOwner, server: owned, prefix: position,
                    epoch: settingsEpoch, source: source, publication: IOSCandidateCatalogPublication.shared,
                    responseMode: responseMode, responseSourceNodes: responseSourceNodes, current: { [weak self] in
                        guard let self else { return false }
                        self.ownershipLock.lock(); defer { self.ownershipLock.unlock() }
                        return self.nodeChain === plan && self.nodeChainDelivery === delivery && self.nodeChainSOCKS === socks &&
                            self.nodeChainCONNECT === connect && self.nodeChainExecution === execution && self.nodeCandidatePrefix == nil &&
                            self.server === owned && self.ownershipGeneration == generation && !self.starting && !self.permanentlyStopped
                    })
                if RouterVPNNodeCandidateRegistry.shared.retain(proposed) { nodeCandidate = proposed; captured = proposed }
            }
            ownershipLock.unlock()
            guard let captured, captured.request == ownerRequest, captured.matches(owner: nativeOwner, server: owned),
                  captured.responseMode == responseMode, captured.responseSourceNodes == responseSourceNodes else { return nil }
            do {
                let metadata = try captured.open()
                return reply(["session_id": session, "owner_request": ownerRequest, "request_id": request, "metadata": metadata], binding: captured)
            } catch { return nil } // Registry retains failed factory until exact Close joins.
        }
        ownershipLock.lock(); let captured = nodeCandidate; ownershipLock.unlock()
        guard let captured, captured.request == ownerRequest, prefix.isEmpty, captured.matches(owner: nativeOwner, server: owned) else { return nil }
        do {
            if operation == "candidate-metadata-page" {
                guard request == ownerRequest, let offset = Int32(candidate), offset > 0, candidate == String(offset),
                      !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
                let page = try captured.metadataPage(offset)
                return reply(["session_id": session, "owner_request": ownerRequest, "request_id": request, "metadata": page], binding: captured)
            }
            let raw: String
            if operation == "candidate-start" {
                guard !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
                raw = try captured.start(request: request, candidate: candidate)
            } else if operation == "candidate-status", candidate.isEmpty { raw = try captured.status(request: request) }
            else if operation == "candidate-cancel", candidate.isEmpty { captured.cancel(request: request); raw = try captured.status(request: request) }
            else { return nil }
            guard raw.utf8.count <= 65536 else { return nil }
            return reply(["session_id": session, "owner_request": ownerRequest, "request_id": request, "status": raw], binding: captured)
        } catch { return nil }
    }

    func hopMeasurementRequest(operation: String, request: String, session: String) -> Data? {
        if operation == "hop-measure-info" {
            guard session.isEmpty else { return nil }
            return hopMeasurementInformation(request: request)
        }
        ownershipLock.lock()
        defer { ownershipLock.unlock() }
        guard let probe = hopMeasurement, !permanentlyStopped else { return nil }
        guard session == settingsEpoch else { return nil }
        if operation == "hop-measure-start" {
            guard !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
            let ordered = nodeChain != nil || nodeChainSOCKS != nil || nodeChainCONNECT != nil || nodeChainExecution != nil
            return Self.retiredMeasurements.start(probe, request: request, session: session, requiresLiveOwner: ordered,
                maximumBytes: max(16384, Int(nodeChainExecution?.capture.plan.extendedOriginalStatusLimit() ?? nodeChain?.extendedLocalStatusLimit() ?? 0)))
        }
        if operation == "hop-measure-response-start", nodeCandidatePrefix == nil, nodeCandidate == nil,
           legacyPairMeasurement || nodeChainExecution != nil || nodeChainDelivery != nil && nodeChain != nil || nodeChainSOCKS != nil || nodeChainCONNECT != nil {
            guard !starting, hopMeasurementExitID == nil, !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
            return Self.retiredMeasurements.start(probe, request: request, session: session, liveResponse: true, requiresLiveOwner: true,
                maximumBytes: max(16384, Int(nodeChainExecution?.capture.plan.extendedOriginalStatusLimit() ?? nodeChain?.extendedLocalStatusLimit() ?? 0)))
        }
        if operation == "hop-measure-latency-start" || operation == "hop-measure-response-start" {
            guard let exitID = hopMeasurementExitID,
                  !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
            return Self.retiredMeasurements.start(probe, request: request, session: session, latencyExitID: exitID,
                liveResponse: operation == "hop-measure-response-start", requiresLiveOwner: operation == "hop-measure-response-start")
        }
        return Self.retiredMeasurements.reply(operation: operation, request: request, session: session,
            liveProbe: probe)
    }

    private func hopMeasurementInformation(request: String) -> Data? {
        ownershipLock.lock()
        let probe = hopMeasurement, exitID = hopMeasurementExitID, owned = server, generation = ownershipGeneration
        let external = externalProofDelivery, tor = torProofDelivery, config = configContent, executionHost = nodeChainExecution
        let localPlan = nodeChain, localDelivery = nodeChainDelivery, prefix = nodeCandidatePrefix
        let available = !permanentlyStopped && !starting && probe != nil && owned != nil
        ownershipLock.unlock()
        guard available,
              let data = platform.mtu.request(operation: "mtu-status", request: request, session: ""),
              let status = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              status["ack_id"] as? String == request, let mtuSession = status["session_id"] as? String,
              UUID(uuidString: mtuSession) != nil else { return nil }
        var information: [String: Any] = ["request_id": request, "session_id": settingsEpoch, "mtu_session_id": mtuSession]
        if let executionHost {
            let capture = executionHost.capture
            guard let original = try? JSONSerialization.jsonObject(with: Data(capture.ordinaryLaunchInput.utf8)) as? [String: Any],
                  let config = original["config_sha256"] as? String, original["source_sha256"] as? String == capture.sourceSHA256 else { return nil }
            do {
                try executionHost.observe {
                    guard capture.healthy() else { throw CancellationError() }
                    let key = capture.isExternalFinal || capture.plan.extendedOriginalStatusLimit() > 0 ? "ordered_execution" : "private_response"
                    information[key] = ["source_sha256": capture.sourceSHA256, "config_sha256": config,
                        "requested": capture.requested, "selected": try capture.execution(), "nodes": capture.members.count] as [String: Any]
                }
            } catch { return nil }
        } else if let localPlan, localDelivery != nil, prefix == nil {
            guard localPlan.healthy() else { return nil }
            if localPlan.hasExternalFinal() {
                information["local_public_final"] = ["source_sha256": localPlan.sourceSHA256(), "config_sha256": localPlan.configSHA256()]
            } else {
                information["private_response"] = ["source_sha256": localPlan.sourceSHA256(), "config_sha256": localPlan.configSHA256(),
                                                   "requested": "local", "selected": "local"]
            }
        }
        if let exitID {
            guard (external != nil) != (tor != nil), !config.isEmpty,
                  let execution = external?.measurementExecution(exitID: exitID) ?? tor?.measurementExecution(exitID: exitID) else { return nil }
            information["node_id"] = exitID
            information["execution"] = ["requested": execution.requested, "selected": execution.selected,
                "config_sha256": SHA256.hash(data: Data(config.utf8)).map { String(format: "%02x", $0) }.joined()]
        }
        ownershipLock.lock()
        let current = ownershipGeneration == generation && server === owned && hopMeasurement === probe &&
            externalProofDelivery === external && torProofDelivery === tor && nodeChainExecution === executionHost &&
            nodeChain === localPlan && nodeChainDelivery === localDelivery && nodeCandidatePrefix === prefix &&
            hopMeasurementExitID == exitID && !permanentlyStopped && !starting
        ownershipLock.unlock()
        return current ? (try? JSONSerialization.data(withJSONObject: information)) : nil
    }

    func enableExternalDNSMeasurement(exitID: String) throws {
        ownershipLock.lock()
        let external = externalProofDelivery, tor = torProofDelivery, generation = ownershipGeneration
        let available = server != nil && !starting && !permanentlyStopped && dnsMeasurement == nil
        ownershipLock.unlock()
        guard available, (external != nil) != (tor != nil) else { throw error("DNS measurement requires one captured native proof") }
        let probe: LibboxRouterDNSMeasurement
        if let external { probe = try external.makeDNSMeasurement() }
        else if let tor { probe = try tor.makeDNSMeasurement(exitID: exitID) }
        else { throw error("DNS measurement proof was lost") }
        let session: RouterVPNDNSMeasurementSession
        do { session = try RouterVPNDNSMeasurementSession(native: probe, epoch: settingsEpoch, nodeID: exitID) }
        catch { try? probe.close(); throw error }
        RouterVPNDNSMeasurementRegistry.shared.retain(session)
        ownershipLock.lock()
        let current = ownershipGeneration == generation && !permanentlyStopped && dnsMeasurement == nil &&
            externalProofDelivery === external && torProofDelivery === tor
        if current { dnsMeasurement = session }
        ownershipLock.unlock()
        guard current else { try session.close(); throw error("DNS measurement belongs to a retired native generation") }
    }

    func dnsMeasurementRequest(operation: String, request: String, session: String,
                               nativeSession: String, transport: String) -> Data? {
        ownershipLock.lock()
        let captured = dnsMeasurement, available = !permanentlyStopped && !starting && server != nil
        ownershipLock.unlock()
        guard available, let captured else { return nil }
        if operation == "dns-measure-info", session.isEmpty, nativeSession.isEmpty, transport.isEmpty {
            return captured.info(request: request)
        }
        if operation == "dns-measure-start" {
            guard !platform.mtu.hasOwner || platform.mtu.measurementReady else { return nil }
        }
        return captured.reply(operation: operation, request: request, session: session,
            nativeSession: nativeSession, transport: transport)
    }
    static func retiredHopMeasurementRequest(operation: String, request: String, session: String) -> Data? {
        retiredMeasurements.reply(operation: operation, request: request, session: session)
    }
    // Every request is registered before native Start. A cancel that overtakes
    // Start creates a receipt and prevents that late message from doing work.
    // The immutable settings epoch also rejects an old start on a new tunnel.
    private final class RetiredHopMeasurements: @unchecked Sendable {
        private let lock = NSLock()
        private var owners: [String: LibboxRouterHopMeasurement] = [:]
        private var receipts: [String: Data] = [:]
        private var maximumBytesByRequest: [String: Int] = [:]
        private final class OriginalOwner {
            weak var probe: LibboxRouterHopMeasurement?
            init(_ probe: LibboxRouterHopMeasurement) { self.probe = probe }
        }
        private var originalOwners: [String: OriginalOwner] = [:]
        private var order: [String] = []
        private func key(_ request: String, _ session: String) -> String { session + ":" + request }
        private func data(_ probe: LibboxRouterHopMeasurement, request: String, session: String) -> Data? {
            let raw = Data(probe.statusJSON().utf8)
            let limit = maximumBytesByRequest[key(request, session)] ?? 16384
            guard raw.count <= limit,
                  var value = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
                  value["request_id"] as? String == request else { return nil }
            value["session_id"] = session
            guard let data = try? JSONSerialization.data(withJSONObject: value), data.count <= limit else { return nil }
            return data
        }
        func start(_ probe: LibboxRouterHopMeasurement, request: String, session: String, latencyExitID: String? = nil, liveResponse: Bool = false, requiresLiveOwner: Bool = false, maximumBytes: Int = 16384) -> Data? {
            lock.lock(); defer { lock.unlock() }
            let id = key(request, session)
            guard owners[id] == nil, receipts[id] == nil, !owners.values.contains(where: { $0 === probe }) else { return nil }
            do {
                if let exitID = latencyExitID {
                    if liveResponse { try probe.startResponse(request, exitID: exitID) }
                    else { try probe.startLatency(request, exitID: exitID) }
                }
                else if liveResponse {
                    guard requiresLiveOwner else { return nil }
                    try probe.startOrderedResponse(request)
                }
                else { try probe.start(request, bytes: 8388608) }
            } catch { return nil }
            owners[id] = probe
            maximumBytesByRequest[id] = maximumBytes
            if requiresLiveOwner { originalOwners[id] = OriginalOwner(probe) }
            return data(probe, request: request, session: session)
        }
        func retain(_ probe: LibboxRouterHopMeasurement, session: String, requiresLiveOwner: Bool = false) {
            lock.lock(); defer { lock.unlock() }
            let owner = owners.first { $0.value === probe && $0.key.hasPrefix(session + ":") }
            let limit = owner.flatMap { maximumBytesByRequest[$0.key] } ?? 16384
            let raw = Data(probe.statusJSON().utf8)
            guard raw.count <= limit,
                  let value = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
                  let request = value["request_id"] as? String,
                  request.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil else { return }
            let id = key(request, session)
            guard receipts[id] == nil, owner == nil || owner?.key == id else { return }
            if requiresLiveOwner || originalOwners[id] != nil {
                guard owners[id].map({ $0 === probe }) ?? true,
                      originalOwners[id].map({ $0.probe === probe }) ?? true else { return }
            }
            owners[id] = probe
            if requiresLiveOwner { originalOwners[id] = OriginalOwner(probe) }
        }
        private func save(_ data: Data, key: String) {
            if receipts[key] == nil { order.append(key) }
            receipts[key] = data
            while order.count > 128 {
                let expired = order.removeFirst()
                receipts.removeValue(forKey: expired)
                originalOwners.removeValue(forKey: expired)
                maximumBytesByRequest.removeValue(forKey: expired)
            }
        }
        func reply(operation: String, request: String, session: String, liveProbe: LibboxRouterHopMeasurement? = nil) -> Data? {
            guard operation == "hop-measure-status" || operation == "hop-measure-cancel" else { return nil }
            lock.lock(); defer { lock.unlock() }
            let id = key(request, session)
            guard let probe = owners[id] else {
                if let receipt = receipts[id] {
                    if operation == "hop-measure-status", let liveProbe, originalOwners[id]?.probe === liveProbe {
                        return data(liveProbe, request: request, session: session) ?? receipt
                    }
                    return receipt
                }
                guard operation == "hop-measure-cancel",
                      let receipt = try? JSONSerialization.data(withJSONObject: ["request_id": request,
                        "session_id": session, "stage": "cancelled", "complete": true,
                        "drained": true, "results": [], "failure": "Measurement cancelled before activation."]) else { return nil }
                save(receipt, key: id)
                return receipt
            }
            if operation == "hop-measure-cancel" { probe.cancel(request) }
            guard let response = data(probe, request: request, session: session),
                  let value = try? JSONSerialization.jsonObject(with: response) as? [String: Any] else { return nil }
            var cleanup = response, result = response
            if let original = originalOwners[id] {
                // Joined cancellation remains available after provider replacement.
                // A successful rate requires a fresh read from its original live owner.
                var acknowledgement = value
                acknowledgement["results"] = []
                if acknowledgement["stage"] as? String == "complete" {
                    acknowledgement["stage"] = "invalidated"
                    acknowledgement["failure"] = "The original ordered path is required to read its transfer results."
                }
                guard let joined = try? JSONSerialization.data(withJSONObject: acknowledgement) else { return nil }
                cleanup = joined
                if operation != "hop-measure-status" || original.probe !== probe || liveProbe !== probe { result = cleanup }
            }
            if value["drained"] as? Bool == true {
                owners.removeValue(forKey: id); save(cleanup, key: id)
            }
            return result
        }
    }
    func multihopProgress() -> Data? {
        ownershipLock.lock(); let plan = multihop, external = externalProofDelivery, chain = nodeChainDelivery, execution = nodeChainExecution, socks = nodeChainSOCKS, connect = nodeChainCONNECT; ownershipLock.unlock()
        if let connect { return connect.progress() }
        if let socks { return socks.progress() }
        if let execution { return execution.progress() }
        if let chain { return chain.progress() }
        guard let plan else { return external?.progress() }
        let data = Data(plan.progressJSON().utf8)
        return data.count <= 16384 ? data : nil
    }

    func verifiedMultihopExit() -> String? {
        ownershipLock.lock()
        let plan = multihop, owned = server, generation = ownershipGeneration
        ownershipLock.unlock()
        guard let owned, plan?.healthy() != false, let data = multihopProgress(),
              let status = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              status["stage"] as? String == "selected", status["complete"] as? Bool == true,
              status["dns_proven"] as? Bool == true,
              (plan != nil || status["ready"] as? Bool == true && status["public_proven"] as? Bool == true),
              let address = status["public_exit_ip"] as? String, IOSPairedExit.accepts(address),
              plan?.healthy() != false else { return nil }
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        return server === owned && generation == ownershipGeneration && !permanentlyStopped ? address : nil
    }
    /// Bound only after both native node proofs, performance and MTU adoption.
    /// The receipt's source is the original pre-resolution bundle; metadata
    /// confirms that the actual runtime uses those exact selected hop roles.
    func bindMultihopExecutionSource(_ source: IOSMultihopExecution.Source, metadata: String) throws {
        guard let value = try JSONSerialization.jsonObject(with: Data(metadata.utf8)) as? [String: String],
              value["entry_id"] == source.entryID, value["exit_id"] == source.exitID,
              value["entry_mode"] == source.entryMode, value["exit_mode"] == source.exitMode else {
            throw IOSMultihopExecution.issue()
        }
        ownershipLock.lock()
        defer { ownershipLock.unlock() }
        guard !permanentlyStopped, !starting, multihop != nil, server != nil,
              hopMeasurement != nil, multihopExecutionSource == nil else { throw IOSMultihopExecution.issue() }
        multihopExecutionSource = source
    }

    /// An external winner is bound only after its independent DNS/public-exit
    /// proof and its exact hop/MTU owners have been activated by PacketTunnel.
    func bindExternalExecutionSource(_ source: IOSMultihopExecution.Source) throws {
        ownershipLock.lock()
        let policy = externalPolicy, delivery = externalProofDelivery, owned = server, generation = ownershipGeneration
        let available = !permanentlyStopped && !starting && multihop == nil && hopMeasurement != nil && platform.mtu.hasOwner && multihopExecutionSource == nil
        ownershipLock.unlock()
        guard available, let policy, let delivery, let owned,
              policy.executionRequested != nil, delivery.provedExecution() != nil,
              let capture = try JSONSerialization.jsonObject(with: Data(policy.capture.utf8)) as? [String: Any],
              let profile = capture["profile"] as? [String: Any], let entry = capture["entry"] as? [String: Any],
              capture["exit_id"] as? String == source.exitID, entry["id"] as? String == source.entryID,
              profile["multihop_entry_id"] as? String == source.entryID,
              profile["multihop_exit_id"] as? String == source.exitID,
              profile["multihop_entry_mode"] as? String == source.entryMode,
              profile["multihop_exit_mode"] as? String == source.exitMode,
              profile["multihop_execution"] as? String == source.requested else { throw IOSMultihopExecution.issue() }
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        guard generation == ownershipGeneration, server === owned, externalProofDelivery === delivery,
              !permanentlyStopped, hopMeasurement != nil, multihopExecutionSource == nil else { throw IOSMultihopExecution.issue() }
        multihopExecutionSource = source
    }

    func bindTorExecutionSource(_ source: IOSMultihopExecution.Source) throws {
        ownershipLock.lock()
        let delivery = torProofDelivery, owned = server, generation = ownershipGeneration
        let available = !permanentlyStopped && !starting && multihop == nil && externalPolicy == nil &&
            hopMeasurement != nil && platform.mtu.hasOwner && multihopExecutionSource == nil
        ownershipLock.unlock()
        guard available, let delivery, let owned, delivery.matches(source) else { throw IOSMultihopExecution.issue() }
        ownershipLock.lock(); defer { ownershipLock.unlock() }
        guard generation == ownershipGeneration, server === owned, torProofDelivery === delivery,
              !permanentlyStopped, hopMeasurement != nil, multihopExecutionSource == nil else { throw IOSMultihopExecution.issue() }
        multihopExecutionSource = source
    }

    func multihopExecutionSnapshot(request: String) -> Data? {
        ownershipLock.lock()
        let source = multihopExecutionSource, plan = multihop, external = externalProofDelivery, tor = torProofDelivery, owned = server, generation = ownershipGeneration
        let available = !permanentlyStopped && !starting && hopMeasurement != nil
        ownershipLock.unlock()
        guard available, let source, let owned else { return nil }
        if let tor {
            guard plan == nil, external == nil, tor.matches(source), let execution = tor.provedExecution(),
                  let capture = try? IOSMultihopExecution.Capture(source: source, execution: execution, session: settingsEpoch, request: request) else { return nil }
            ownershipLock.lock()
            let current = ownershipGeneration == generation && server === owned && torProofDelivery === tor &&
                multihopExecutionSource == source && !permanentlyStopped
            ownershipLock.unlock()
            guard current, tor.provedExecution() == execution else { return nil }
            return try? capture.encoded()
        }
        if let external {
            guard plan == nil, let execution = external.provedExecution(),
                  let capture = try? IOSMultihopExecution.Capture(source: source, execution: execution, session: settingsEpoch, request: request) else { return nil }
            ownershipLock.lock()
            let current = ownershipGeneration == generation && server === owned && externalProofDelivery === external &&
                multihopExecutionSource == source && !permanentlyStopped
            ownershipLock.unlock()
            guard current, external.provedExecution() == execution else { return nil }
            return try? capture.encoded()
        }
        guard let plan, plan.healthy() else { return nil }
        let progress = Data(plan.progressJSON().utf8)
        var pinFailure: NSError?
        let pinText: String? = plan.serverIdentityPinsJSON(&pinFailure)
        guard progress.count <= 16384,
              pinFailure == nil, let pinText,
              let value = try? JSONSerialization.jsonObject(with: progress) as? [String: Any],
              value["complete"] as? Bool == true, value["stage"] as? String == "selected",
              let execution = value["execution"] as? String,
              let pins = try? IOSMultihopExecution.ServerIdentityPins(json: pinText, source: source, execution: execution),
              let capture = try? IOSMultihopExecution.Capture(source: source, execution: execution, session: settingsEpoch, request: request, pins: pins),
              plan.healthy() else { return nil }
        ownershipLock.lock()
        let current = ownershipGeneration == generation && server === owned && multihop === plan &&
            multihopExecutionSource == source && !permanentlyStopped
        ownershipLock.unlock()
        return current ? (try? capture.encoded()) : nil
    }
    func invalidateMultihop() {
        platform.mtu.invalidate()
        ownershipLock.lock(); let plan = multihop, probe = hopMeasurement, dnsProbe = dnsMeasurement, owned = server, torDelivery = torProofDelivery, externalDelivery = externalProofDelivery, chain = nodeChainDelivery, chainPlan = nodeChain, execution = nodeChainExecution, prefix = nodeCandidatePrefix, socks = nodeChainSOCKS, connect = nodeChainCONNECT; ownershipLock.unlock()
        execution?.cancel(); prefix?.cancel(); socks?.cancel(); connect?.cancel()
        chainPlan?.networkChanged()
        chain?.cancel()
        torDelivery?.cancel()
        externalDelivery?.cancel()
        if let owned { LibboxRouterInvalidatePerformance(owned) }
        probe?.networkChanged(); plan?.networkChanged()
        dnsProbe?.networkChanged()
    }
    func pause() {
        platform.mtu.invalidate()
        ownershipLock.lock(); let plan = multihop, owned = server, probe = hopMeasurement, dnsProbe = dnsMeasurement, torDelivery = torProofDelivery, externalDelivery = externalProofDelivery, chain = nodeChainDelivery, chainPlan = nodeChain, execution = nodeChainExecution, prefix = nodeCandidatePrefix, socks = nodeChainSOCKS, connect = nodeChainCONNECT; ownershipLock.unlock()
        execution?.cancel(); prefix?.cancel(); socks?.cancel(); connect?.cancel()
        chainPlan?.networkChanged()
        chain?.cancel()
        torDelivery?.cancel()
        externalDelivery?.cancel()
        if let owned { LibboxRouterInvalidatePerformance(owned) }
        probe?.networkChanged(); plan?.networkChanged()
        // The original entry must remain live until ordered remote DELETE joins.
        if execution == nil && prefix == nil && socks == nil && connect == nil { owned?.pause() }
        dnsProbe?.networkChanged()
    }
    func wake() { ownershipLock.lock(); let owned = server; ownershipLock.unlock(); owned?.wake() }
    private func startService() throws {
        ownershipLock.lock(); let owned = server, content = configContent; ownershipLock.unlock()
        guard let server = owned, !content.isEmpty else { throw error("Libbox service is not configured") }
        if strategyOwned || torOwned || externalPolicy != nil || nodeChain != nil {
            var failure: NSError?
            let started = LibboxRouterStrategyStartService(server, content, &failure)
            if let failure { throw failure }
            guard started else { throw error("The fresh native strategy runtime did not start") }
        } else { try server.startOrReloadService(content, options: LibboxOverrideOptions()) }
    }
    private func closeService() throws {
        if strategyOwned || torOwned || externalPolicy != nil || ownsNodeChain || platform.mtu.hasOwner {
            tunnel?.nativeLibboxFailure(self, error: error("The owned native strategy requested service stop."))
            return
        }
        try platform.mtu.stopChecked(); ownershipLock.lock(); let owned = server; ownershipLock.unlock(); try owned?.closeService()
    }
    private func reloadService() throws {
        guard !strategyOwned, !torOwned, externalPolicy == nil else { throw error("Provider strategies, Tor and external policies require a fresh owned native generation") }
        ownershipLock.lock(); let comparing = nodeChainCONNECT != nil || pendingNodeChainCONNECTCleanup != nil || nodeChainSOCKS != nil || pendingNodeChainSOCKSCleanup != nil || multihop != nil || nodeChain != nil || nodeChainExecution != nil || pendingNodeChainExecutionCleanup != nil || nodeCandidatePrefix != nil || pendingNodeCandidatePrefixCleanup != nil || hopMeasurement != nil || performanceHealth != nil; ownershipLock.unlock()
        guard !comparing, !platform.mtu.hasOwner else { throw error("Native reload requires a fresh owned comparison and MTU session") }
        try startService()
    }

    private func validateAndInjectProof(_ files: [String: Data], externalPolicy: RouterVPNExternalPolicy? = nil) throws -> [String: Data] {
        guard !files.isEmpty, files.count <= 64 else { throw error("Libbox profile file count is invalid") }
        let regex = try NSRegularExpression(pattern: "^[A-Za-z0-9._-]{1,128}$"); var total = 0; var result = files
        for (name, data) in files {
            let range = NSRange(name.startIndex..<name.endIndex, in: name)
            guard regex.firstMatch(in: name, range: range)?.range == range, name != ".", name != "..", !name.contains("..") else { throw error("Unsafe Libbox asset name: \(name)") }
            guard data.count <= 4 * 1024 * 1024 else { throw error("Libbox asset too large: \(name)") }
            total += data.count; guard total <= 12 * 1024 * 1024 else { throw error("Libbox profile exceeds total size limit") }
        }
        guard let config = files["sing-box.json"], var object = try JSONSerialization.jsonObject(with: config) as? [String: Any] else { throw error("Libbox sing-box.json is not a JSON object") }
        if let externalPolicy {
            guard config == Data(externalPolicy.config.utf8) else { throw error("External native graph differs from its compiled policy") }
            // The native proof request uses the captured outbounds directly.
            // Preserve exact compiler bytes and add no localhost bypass owner.
            return result
        }
        let tor = (object["outbounds"] as? [[String: Any]] ?? []).filter { ["routervpn-tor", "routervpn-server-tor"].contains($0["type"] as? String ?? "") }
        if !tor.isEmpty {
            guard tor.count == 1, tor[0]["tag"] as? String == "routervpn-tor-exit",
                  (object["route"] as? [String: Any])?["final"] as? String == "routervpn-tor-exit",
                  let owned = object["inbounds"] as? [[String: Any]], owned.count == 1,
                  owned[0]["type"] as? String == "tun" else { throw error("Tor requires its complete one-TUN graph without an extra proof listener") }
            // Both Tor and DNS proof use the retained native owner. Adding an
            // unused local proxy would change that graph's authority.
            return result
        }
        var inbounds = object["inbounds"] as? [[String: Any]] ?? []
        for inbound in inbounds {
            if (inbound["tag"] as? String) == "routervpn-proof" { throw error("Libbox profile reserves inbound tag routervpn-proof") }
            if (inbound["listen"] as? String) == "127.0.0.1", (inbound["listen_port"] as? Int) == Self.proofProxyPort { throw error("Libbox profile already uses AI-Board-VPN proof port \(Self.proofProxyPort)") }
        }
        inbounds.append(["type": "mixed", "tag": "routervpn-proof", "listen": "127.0.0.1", "listen_port": Self.proofProxyPort])
        object["inbounds"] = inbounds
        let patched = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        guard patched.count <= 4 * 1024 * 1024 else { throw error("Patched Libbox sing-box.json exceeds safety limit") }
        result["sing-box.json"] = patched
        return result
    }
    private func error(_ message: String) -> NSError { NSError(domain: "RouterVPN.LibboxEngine", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }
}

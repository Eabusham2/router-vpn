import Foundation
import Libbox

/// The only mutable native MTU owner for one PacketTunnel lifetime. Native
/// callbacks may arrive on Go threads; every Swift state transition is locked.
/// No method creates a socket or falls back to an ambient/default interface.
final class RouterVPNMTUSession: NSObject, LibboxRouterMTUPlatformProtocol, LibboxRouterWireGuardMTUMutationProtocol, @unchecked Sendable {
    private let stateLock = NSRecursiveLock()
    private let commandLock = NSLock()
    private let retirementLock = NSLock()
    private let cacheLock = NSLock()
    private let sessionID = UUID().uuidString
    private var physicalName = ""
    private var physicalSignature = ""
    private var nativePhysicalHash = ""
    private var interfaceName = ""
    private var readerID = ""
    private var expectedMTU: Int32 = 0
    private var opening: UUID?
    private var changing = false
    private var proofObservationEpoch = UUID()
    private var stopped = false
    private var invalid = false
    private var activated = false
    private var deviceMTU: IOSDeviceMTUPreference = .initial
    private var automaticPending = false
    private var optimizationAllowed = false
    private var torAuthority = false
    private var heldBy = ""
    private var wireGuardCurrent: (() -> Bool)?
    private var setWireGuardMTU: ((UInt16, DispatchTime) throws -> Void)?
    private var configuredWireGuard = false
    private var provingWireGuard = false
    private var core: LibboxRouterMTU?
    private var constructing = false
    private var retired: [LibboxRouterMTU] = []
    private var unavailable = "MTU measurement has not been activated for this native session."
    private var abortHandler: (@Sendable (String) -> Void)?
    private let cacheURL: URL?

    override init() {
        cacheURL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("RouterVPN-MTU", isDirectory: true).appendingPathComponent("cache-v3.json")
        super.init()
    }

    private func failure(_ text: String) -> NSError {
        NSError(domain: "RouterVPN.NativeMTU", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
    private static func validRequest(_ request: String) -> Bool {
        request.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil
    }

    /// The platform supplies a fingerprint of the selected physical NWPath,
    /// including its native address hash. A duplicate TUN-settings callback is
    /// not a new physical route and must not reset the encrypted endpoints.
    @discardableResult
    func observePhysicalPath(name: String, signature: String) -> Bool {
        var nativeError: NSError?
        let nativeHash = name.isEmpty ? nil : LibboxRouterMTUPhysicalPath(name, &nativeError)
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !stopped else { return false }
        let changed = !physicalSignature.isEmpty &&
            (physicalName != name || physicalSignature != signature || nativePhysicalHash != nativeHash)
        if name.isEmpty || signature.isEmpty || nativeError != nil || nativeHash == nil || nativeHash == "" {
            if !physicalSignature.isEmpty { invalid = true; core?.networkChanged() }
            return true
        }
        if changed { invalid = true; core?.networkChanged() }
        if !invalid {
            physicalName = name; physicalSignature = signature; nativePhysicalHash = nativeHash!
        }
        return changed || readerID.isEmpty
    }

    func initialMeasurementHold(_ lease: String) throws {
        stateLock.lock(); defer { stateLock.unlock() }
        guard readerID.isEmpty, !activated, !stopped else { throw failure("MTU startup ownership is already established") }
        guard lease.isEmpty || Self.validRequest(lease) else { throw failure("Invalid MTU comparison lease") }
        heldBy = lease
    }
    func captureDeviceMTU(_ value: IOSDeviceMTUPreference) throws {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !activated, !stopped, !invalid, readerID.isEmpty, opening == nil else { throw failure("The device MTU arrived after TUN startup.") }
        deviceMTU = value
    }
    func requireDeviceFixed(_ value: IOSDeviceMTUPreference) throws {
        try value.requireCurrent()
        guard value.value != 0 else { return }
        guard let data = statusData(ack: value.revision),
              let status = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              status["request_id"] as? String == value.revision, status["source"] as? String == "device-fixed",
              status["complete"] as? Bool == true, status["running"] as? Bool == false,
              status["measured"] as? Bool == false, status["optimization_allowed"] as? Bool == false,
              status["interface_readback_valid"] as? Bool == true, status["effective_mtu"] as? Int == value.value else {
            throw failure("The owned system interface did not confirm the device-wide fixed MTU.")
        }
    }

    func beforeOpen(mtu: Int32) throws -> UUID {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !stopped, !invalid, (1280...9000).contains(mtu), opening == nil,
              readerID.isEmpty || changing else { throw failure("Unowned or stale MTU TUN replacement") }
        let token = UUID(); opening = token; proofObservationEpoch = UUID()
        return token
    }
    func didOpen(_ token: UUID, mtu: Int32) throws {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !stopped, !invalid, opening == token else { throw failure("MTU TUN opened after its owner changed") }
        expectedMTU = mtu; readerID = UUID().uuidString; opening = nil
    }
    func failedOpen(_ token: UUID) {
        stateLock.lock(); defer { stateLock.unlock() }
        if opening == token { opening = nil }
    }
    func registerInterface(_ name: String?) {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !stopped, !invalid, let name, name.hasPrefix("utun"), name.count <= 64 else { return }
        interfaceName = name
    }
    var measurementReady: Bool {
        guard let data = statusData(ack: String(repeating: "0", count: 32)),
              let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
        return body["measurement_ready"] as? Bool == true
    }
    var hasOwner: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return activated
    }
    var isChanging: Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return changing || opening != nil
    }
    /// A health failure sampled across this exact TUN mutation is retried
    /// after its native successor proof. Ordinary probe work never changes it.
    var proofObservationToken: UUID? {
        stateLock.lock(); defer { stateLock.unlock() }
        return changing || opening != nil ? nil : proofObservationEpoch
    }
    /// Serialize probe replacement with every Auto/Retest start. A single TUN
    /// candidate finishing is insufficient while the original optimizer runs.
    func observeNodeChainExecutionMeasurement(_ token: UUID, _ action: () throws -> Void) throws -> Bool {
        commandLock.lock(); defer { commandLock.unlock() }
        stateLock.lock()
        let captured = core
        let available = !stopped && !invalid && !changing && opening == nil && proofObservationEpoch == token
        stateLock.unlock()
        guard available, captured?.running() != true else { return false }
        stateLock.lock()
        let current = core === captured && !stopped && !invalid && !changing && opening == nil && proofObservationEpoch == token
        stateLock.unlock()
        guard current else { return false }
        try action()
        stateLock.lock()
        let retained = core === captured && !stopped && !invalid && !changing && opening == nil && proofObservationEpoch == token
        stateLock.unlock()
        guard retained else { throw failure("The ordered measurement attachment crossed a native MTU generation.") }
        return true
    }

    func invalidate() {
        stateLock.lock(); invalid = true; let captured = core; stateLock.unlock()
        captured?.networkChanged()
    }
    func stop() {
        try? stopChecked()
    }
    /// Return measurement sockets before Tor releases its remote lease. Keep
    /// NWPath observations active: a real route change must still invalidate
    /// that retained cleanup path while client data is already cancelled.
    func drainForTorCleanup() throws {
        stateLock.lock()
        invalid = true; abortHandler = nil
        if let captured = core { retainForClose(captured); core = nil }
        stateLock.unlock()
        try drainRetired()
        stateLock.lock(); let pending = constructing || provingWireGuard || !retired.isEmpty; stateLock.unlock()
        if pending { throw failure("Native MTU ownership is still draining before Tor cleanup") }
    }
    /// Return all original optimizer owners before the ordered remote lease is
    /// released. The original physical monitor is still needed for that DELETE.
    func drainForNodeChainExecutionCleanup() throws { try drainForTorCleanup() }

    func stopChecked() throws {
        stateLock.lock()
        // Invalidation never waits for the factory/command lock. An in-flight
        // factory may still return a native owner, which remains this session's
        // cleanup responsibility until its Close succeeds.
        stopped = true; invalid = true; abortHandler = nil
        if let captured = core { retainForClose(captured); core = nil }
        stateLock.unlock()
        try drainRetired()
        stateLock.lock(); let pending = constructing || provingWireGuard || !retired.isEmpty; stateLock.unlock()
        if pending { throw failure("Native MTU ownership is still draining") }
    }
    // Called only while stateLock is held. Identity comparison prevents two
    // cancellation paths from creating independent cleanup owners.
    private func retainForClose(_ value: LibboxRouterMTU) {
        if !retired.contains(where: { $0 === value }) { retired.append(value) }
    }
    private func drainRetired() throws {
        retirementLock.lock(); defer { retirementLock.unlock() }
        stateLock.lock(); let captured = retired; stateLock.unlock()
        var closeFailure: Error?
        for value in captured {
            do {
                try value.close()
                stateLock.lock(); retired.removeAll { $0 === value }; stateLock.unlock()
            } catch { closeFailure = error }
        }
        if let closeFailure { throw closeFailure }
    }

    func activate(server: LibboxCommandServer, config: String, profile: String,
                  onAbort: @escaping @Sendable (String) -> Void) {
        _ = activateOwned(profile: profile, onAbort: onAbort) { createError in
            LibboxNewRouterMTU(server, self, config, profile, &createError)
        }
    }

    func activateWireGuard(interface: String, physical: (name: String, signature: String), original: Int32,
                           digest: String, profile: String, adaptive: Bool, proofURL: URL, proofID: String, dns: String, publicIP: String,
                           current: @escaping () -> Bool, setMTU: @escaping (UInt16, DispatchTime) throws -> Void,
                           onAbort: @escaping @Sendable (String) -> Void) throws -> String {
        _ = observePhysicalPath(name: physical.name, signature: physical.signature)
        let opening = try beforeOpen(mtu: original)
        registerInterface(interface)
        try didOpen(opening, mtu: original)
        stateLock.lock()
        wireGuardCurrent = current; setWireGuardMTU = setMTU
        let fixed = deviceMTU
        configuredWireGuard = fixed.value != 0 || !adaptive
        let configured = configuredWireGuard
        stateLock.unlock()
        guard captureMTU() != nil else { throw failure("WireGuard could not confirm its original interface MTU.") }
        stateLock.lock()
        guard !stopped, !invalid else { stateLock.unlock(); throw CancellationError() }
        provingWireGuard = true; stateLock.unlock()
        defer { stateLock.lock(); provingWireGuard = false; stateLock.unlock() }
        var proofError: NSError?
        let address: String? = LibboxRouterVerifyWireGuardSession(self, self, proofURL.absoluteString, proofID, dns, publicIP, &proofError)
        guard proofError == nil, let address, !address.isEmpty, captureMTU() != nil else { throw proofError ?? failure("WireGuard startup proof expired.") }
        if configured {
            guard fixed.value == 0 || fixed.value == Int(original) else { throw failure("WireGuard fixed MTU readback differs from the requested size.") }
            try requireDeviceFixed(fixed)
            stateLock.lock(); defer { stateLock.unlock() }
            guard !stopped, !invalid, current() else { throw CancellationError() }
            activated = true; abortHandler = onAbort
            return address
        }
        guard activateOwned(profile: profile, onAbort: onAbort, create: { error in
            LibboxNewRouterWireGuardMTU(self, self, digest, profile, &error)
        }) else { throw failure("Raw WireGuard could not bind the paired MTU probes to its proved interface.") }
        return address
    }

    func applyWireGuardMTU(_ expected: LibboxRouterMTUState?, mtu: Int32, timeoutMillis: Int32) throws {
        stateLock.lock()
        guard changing, same(captureMTU(), expected), let apply = setWireGuardMTU,
              (1280...1500).contains(mtu), timeoutMillis > 0 else { stateLock.unlock(); throw failure("Stale raw WireGuard MTU candidate.") }
        stateLock.unlock()
        do {
            try apply(UInt16(mtu), .now() + .milliseconds(Int(timeoutMillis)))
        } catch {
            // A timed-out NE transaction can still arrive later. Revoke this
            // tunnel rather than letting another candidate race that completion.
            if (error as NSError).domain == NSURLErrorDomain && (error as NSError).code == NSURLErrorTimedOut {
                abortMTU(nil)
            }
            throw error
        }
        stateLock.lock(); defer { stateLock.unlock() }
        guard !stopped, !invalid, wireGuardCurrent?() == true else { throw failure("WireGuard was replaced during MTU application.") }
        expectedMTU = mtu
    }

    func activateImported(server: LibboxCommandServer, plan: LibboxRouterMultihop,
                          onAbort: @escaping @Sendable (String) -> Void) throws {
        let capturedProfile: String? = LibboxRouterImportedEntryMTUProfile(plan)
        guard let profile = capturedProfile, !profile.isEmpty, profile.utf8.count <= 65536, plan.healthy(),
              activateOwned(profile: profile, onAbort: onAbort, create: { createError in
                  LibboxRouterImportedEntryNewMTU(plan, server, self, &createError)
              }) else { throw failure("Imported MTU could not retain its original proved graph") }
    }

    func activateNodeChain(server: LibboxCommandServer, plan: LibboxRouterNodeChain,
                           onAbort: @escaping @Sendable (String) -> Void) throws {
        let capturedProfile: String? = LibboxRouterNodeChainMTUProfile(plan)
        guard let profile = capturedProfile, !profile.isEmpty, profile.utf8.count <= 65536, plan.healthy(),
              activateOwned(profile: profile, onAbort: onAbort, create: { createError in
                  LibboxRouterNodeChainNewMTU(plan, server, self, &createError)
              }) else { throw failure("Ordered MTU could not retain every captured prefix and its proved native TUN") }
    }

    func activateNodeChainExecution(server: LibboxCommandServer, plan: LibboxRouterNodeChainExecution,
                                    runAutomatic: Bool = true, onAbort: @escaping @Sendable (String) -> Void) throws {
        let profile = plan.mtuProfile()
        guard !profile.isEmpty, profile.utf8.count <= 65536, plan.healthy(),
              activateOwned(profile: profile, onAbort: onAbort, nativeExecutionAuthority: true, runAutomatic: runAutomatic, create: { createError in
                  LibboxRouterNodeChainExecutionNewMTU(plan, server, self, &createError)
              }) else { throw failure("Ordered execution MTU lost its exact proved native path") }
    }

    func activateNodeChainSOCKS(server: LibboxCommandServer, plan: LibboxRouterNodeChainSOCKS,
                               onAbort: @escaping @Sendable (String) -> Void) throws {
        let profile = plan.mtuProfile()
        guard !profile.isEmpty, profile.utf8.count <= 65536, plan.healthy(),
              activateOwned(profile: profile, onAbort: onAbort, nativeExecutionAuthority: true, create: { createError in
                  LibboxRouterNodeChainSOCKSNewMTU(plan, server, self, &createError)
              }) else { throw failure("Ordered SOCKS MTU lost its original typed path and TUN owner") }
    }

    func activateNodeChainCONNECT(server: LibboxCommandServer, plan: LibboxRouterNodeChainCONNECT,
                               onAbort: @escaping @Sendable (String) -> Void) throws {
        let profile = plan.mtuProfile()
        guard !profile.isEmpty, profile.utf8.count <= 65536, plan.healthy(),
              activateOwned(profile: profile, onAbort: onAbort, nativeExecutionAuthority: true, create: { createError in
                  LibboxRouterNodeChainCONNECTNewMTU(plan, server, self, &createError)
              }) else { throw failure("Ordered CONNECT MTU lost its original typed path and TUN owner") }
    }

    func activateExternal(server: LibboxCommandServer, proof: LibboxRouterExternalProofRequest,
                          source: String, capture: String,
                          onAbort: @escaping @Sendable (String) -> Void) throws {
        guard capture.utf8.count <= 4 * 1024 * 1024,
              let selection = try JSONSerialization.jsonObject(with: Data(capture.utf8)) as? [String: Any],
              let frozen = selection["profile"] as? [String: Any],
              let profile = String(data: try JSONSerialization.data(withJSONObject: frozen, options: [.sortedKeys]), encoding: .utf8) else {
            throw failure("External MTU lost its frozen policy capture")
        }
        // The native factory binds the retained proof, all graph owners and
        // actual OS-TUN sockets. Only its authorized TUN reader may change.
        guard activateOwned(profile: profile, onAbort: onAbort, create: { createError in
            LibboxNewRouterExternalMTU(server, self, proof, source, capture, &createError)
        }) else { throw failure("External MTU could not retain its proved native TUN owner") }
    }

    func activateTor(server: LibboxCommandServer, proof: LibboxRouterTorProofRequest,
                     config: String, profile: String,
                     onAbort: @escaping @Sendable (String) -> Void) throws {
        guard !profile.isEmpty, profile.utf8.count <= 4 * 1024 * 1024,
              (try JSONSerialization.jsonObject(with: Data(profile.utf8))) is [String: Any] else {
            throw failure("Tor MTU lost its frozen profile")
        }
        guard activateOwned(profile: profile, onAbort: onAbort, nativeTorAuthority: true, create: { createError in
            LibboxNewRouterTorMTU(server, self, proof, config, profile, &createError)
        }) else { throw failure("Tor MTU could not retain its proved native TUN owner") }
    }

    private func activateOwned(profile: String, onAbort: @escaping @Sendable (String) -> Void,
                               nativeTorAuthority: Bool = false, nativeExecutionAuthority: Bool = false, runAutomatic: Bool = true,
                               create: (inout NSError?) -> LibboxRouterMTU?) -> Bool {
        commandLock.lock(); defer { commandLock.unlock() }
        stateLock.lock()
        guard !stopped, !invalid, !activated else { stateLock.unlock(); return false }
        activated = true; constructing = true; abortHandler = onAbort; torAuthority = nativeTorAuthority
        stateLock.unlock()
        var createError: NSError?
        let next = create(&createError)
        stateLock.lock()
        constructing = false
        guard !stopped, !invalid, createError == nil, let next else {
            if let next { retainForClose(next) }
            unavailable = "This native path could not provide a safe MTU measurement owner."
            stateLock.unlock()
            // A failed close retains the exact native reference. Engine
            // teardown retries it after closing the Box before releasing us.
            try? drainRetired()
            return false
        }
        core = next
        let fixed = deviceMTU
        let hold = !heldBy.isEmpty
        stateLock.unlock()
        if fixed.value != 0 {
            do {
                try fixed.requireCurrent()
                try next.applyDeviceFixed(fixed.revision, mtu: Int32(fixed.value))
                try requireDeviceFixed(fixed)
                return true
            } catch {
                stateLock.lock(); unavailable = "The fixed MTU could not be proved on this system interface."; stateLock.unlock()
                return false
            }
        }
        // The retained Tor authority includes the captured predecessor. The
        // exit's saved Auto preference alone cannot authorize a reader change.
        // Ordinary owners keep their existing validated profile semantics.
        let policy = (try? JSONSerialization.jsonObject(with: Data(profile.utf8))) as? [String: Any]
        let mode = (policy?["mtu_policy"] as? String ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let automatic = (nativeTorAuthority || nativeExecutionAuthority) ? next.autoRequested() : ((mode.isEmpty || mode == "auto") && policy?["jumbo_tun"] as? Bool != true)
        stateLock.lock(); optimizationAllowed = automatic; automaticPending = automatic && runAutomatic && hold; stateLock.unlock()
        if automatic && runAutomatic && !hold {
            try? next.start(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(), force: false)
        }
        return true
    }

    func captureMTU() -> LibboxRouterMTUState? {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !stopped, !invalid, wireGuardCurrent?() != false, opening == nil, !readerID.isEmpty, !interfaceName.isEmpty,
              !physicalName.isEmpty, !nativePhysicalHash.isEmpty else { return nil }
        var physicalError: NSError?
        guard LibboxRouterMTUPhysicalPath(physicalName, &physicalError) == nativePhysicalHash,
              physicalError == nil else { return nil }
        var mtu: Int32 = 0, readError: NSError?
        guard LibboxRouterReadMTUInterface(interfaceName, &mtu, &readError), readError == nil,
              mtu == expectedMTU, (1280...9000).contains(mtu) else { return nil }
        let value = LibboxRouterMTUState()
        value.session = sessionID; value.path = physicalSignature
        value.interface = readerID; value.mtu = mtu
        return value
    }
    private func same(_ lhs: LibboxRouterMTUState?, _ rhs: LibboxRouterMTUState?) -> Bool {
        guard let lhs, let rhs else { return false }
        return lhs.session == rhs.session && lhs.path == rhs.path &&
            lhs.interface == rhs.interface && lhs.mtu == rhs.mtu
    }
    func beginMTUChange(_ expected: LibboxRouterMTUState?) throws {
        stateLock.lock(); defer { stateLock.unlock() }
        guard !changing, opening == nil, same(captureMTU(), expected) else { throw failure("Stale MTU mutation") }
        changing = true; proofObservationEpoch = UUID()
    }
    func endMTUChange() throws {
        defer { stateLock.lock(); changing = false; stateLock.unlock() }
        let deadline = ProcessInfo.processInfo.systemUptime + 2.5
        repeat {
            if captureMTU() != nil { return }
            stateLock.lock(); let dead = stopped || invalid; stateLock.unlock()
            if dead { break }
            Thread.sleep(forTimeInterval: 0.02)
        } while ProcessInfo.processInfo.systemUptime < deadline
        throw failure("MTU OS readback did not confirm the captured TUN")
    }
    func bindMTUSocket(_ expected: LibboxRouterMTUState?, fd: Int64) throws {
        stateLock.lock(); defer { stateLock.unlock() }
        guard same(captureMTU(), expected), fd >= 0, fd <= Int64(Int32.max) else { throw failure("Stale MTU socket") }
        var bindError: NSError?
        guard LibboxRouterMTUBindInterface(fd, interfaceName, &bindError), bindError == nil,
              same(captureMTU(), expected) else { throw bindError ?? failure("MTU socket could not be bound to the owned utun") }
    }
    func abortMTU(_ reason: String?) {
        stateLock.lock(); invalid = true; let callback = abortHandler; stateLock.unlock()
        // Never re-enter Go Close or the engine while its ChangeMTU lock is held.
        DispatchQueue.global(qos: .utility).async { callback?("The native MTU transaction lost its owned TUN; reconnect to prove a fresh session.") }
    }

    private func readCache() throws -> String {
        guard let cacheURL else { throw failure("Private MTU cache location is unavailable") }
        let fm = FileManager.default
        let directory = cacheURL.deletingLastPathComponent()
        if fm.fileExists(atPath: directory.path) {
            let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isDirectory == true, values.isSymbolicLink != true else { throw failure("Unsafe MTU cache directory") }
        }
        guard fm.fileExists(atPath: cacheURL.path) else { return "" }
        let values = try cacheURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              let size = values.fileSize, size <= 65536 else { throw failure("Unsafe MTU cache record") }
        let data = try Data(contentsOf: cacheURL)
        guard data.count <= 65536, let result = String(data: data, encoding: .utf8) else { throw failure("Invalid MTU cache encoding") }
        return result
    }
    func readMTUCache() -> String {
        cacheLock.lock(); defer { cacheLock.unlock() }
        // The Go preference boundary rejects this oversized sentinel; a broken
        // read must not masquerade as an empty cache eligible for overwriting.
        return (try? readCache()) ?? String(repeating: "!", count: 65537)
    }
    func compareAndSwapMTUCache(_ expected: String?, replacement: String?) -> Bool {
        cacheLock.lock(); defer { cacheLock.unlock() }
        stateLock.lock(); defer { stateLock.unlock() }
        guard let expected, let replacement, expected.utf8.count <= 65536,
              replacement.utf8.count <= 65536, let cacheURL, captureMTU() != nil else { return false }
        do {
            guard try readCache() == expected else { return false }
            let directory = cacheURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try Data(replacement.utf8).write(to: cacheURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cacheURL.path)
            let file = try FileHandle(forWritingTo: cacheURL)
            defer { try? file.close() }
            try file.synchronize()
            return try readCache() == replacement && captureMTU() != nil
        } catch { return false }
    }

    /// IPC parameters contain only opaque ownership IDs, never probe targets,
    /// credentials, interfaces or arbitrary native commands.
    func request(operation: String, request: String, session: String) -> Data? {
        commandLock.lock(); defer { commandLock.unlock() }
        guard Self.validRequest(request) else { return nil }
        stateLock.lock()
        guard !stopped, !invalid, session.isEmpty || session == sessionID,
              operation == "mtu-status" || session == sessionID else { stateLock.unlock(); return nil }
        let captured = core
        if operation == "mtu-hold-idle" {
            guard heldBy.isEmpty || heldBy == request else { stateLock.unlock(); return nil }
            // Every Auto/Retest start holds commandLock. Read the native
            // worker without the callback state lock, then revalidate that
            // exact owner before reserving its idle interval. No cancellation
            // or status-then-hold race is needed for periodic live telemetry.
            stateLock.unlock()
            let busy = captured?.running() ?? false
            stateLock.lock()
            guard !busy, !stopped, !invalid, core === captured, !changing, opening == nil,
                  heldBy.isEmpty || heldBy == request else {
                stateLock.unlock()
                return statusData(ack: request, commandFailure: "Auto MTU or Retest is still using this native path.")
            }
            heldBy = request
        } else if operation == "mtu-hold" {
            guard heldBy.isEmpty || heldBy == request else { stateLock.unlock(); return nil }
            heldBy = request
        } else if operation == "mtu-release" {
            guard heldBy == request else { stateLock.unlock(); return nil }
            heldBy = ""
        } else if operation == "mtu-start" {
            guard heldBy.isEmpty, let captured else { stateLock.unlock(); return statusData(ack: request) }
            guard optimizationAllowed else { stateLock.unlock(); return statusData(ack: request, commandFailure: "The captured interface policy does not allow Auto MTU or Retest.") }
            stateLock.unlock()
            do { try captured.start(request, force: true) }
            catch { return statusData(ack: request, commandFailure: "MTU Retest could not start for this frozen native policy.") }
            return statusData(ack: request)
        } else if operation != "mtu-status" && operation != "mtu-cancel" { stateLock.unlock(); return nil }
        stateLock.unlock()
        if operation == "mtu-release" {
            stateLock.lock(); let pending = automaticPending; automaticPending = false; stateLock.unlock()
            if pending { try? captured?.start(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(), force: false) }
        }
        if operation == "mtu-cancel" { captured?.cancel(request) }
        if operation == "mtu-hold", let captured,
           let data = captured.statusJSON().data(using: .utf8),
           let current = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let active = current["request_id"] as? String { captured.cancel(active) }
        return statusData(ack: request)
    }
    private func statusData(ack: String, commandFailure: String? = nil) -> Data? {
        stateLock.lock(); let captured = core, lease = heldBy, dead = stopped || invalid, message = unavailable, automatic = optimizationAllowed, tor = torAuthority
        let configured = configuredWireGuard, fixed = deviceMTU
        stateLock.unlock()
        var status: [String: Any] = ["phase": "unavailable", "running": false, "complete": true,
                                   "measured": false, "source": "unmeasured", "failure": message, "candidates": []]
        if let captured, let data = captured.statusJSON().data(using: .utf8), data.count <= 32768,
           let native = try? JSONSerialization.jsonObject(with: data) as? [String: Any] { status = native }
        status["session_id"] = sessionID; status["ack_id"] = ack
        status["measurement_hold"] = !lease.isEmpty; status["measurement_lease"] = lease
        let actual = captureMTU()
        if configured, let actual {
            status = ["session_id": sessionID, "ack_id": ack, "measurement_hold": !lease.isEmpty, "measurement_lease": lease,
                      "phase": "complete", "running": false, "complete": true, "measured": false, "restored": false,
                      "source": fixed.value == 0 ? "configured-unmeasured" : "device-fixed", "request_id": fixed.revision,
                      "effective_mtu": Int(actual.mtu), "candidates": []]
        }
        let active = captured?.running() ?? false
        let readbackMatches = captured == nil || (status["effective_mtu"] as? Int) == actual.map { Int($0.mtu) }
        status["interface_readback_valid"] = !dead && actual != nil && readbackMatches
        status["optimization_allowed"] = !dead && captured != nil && automatic && actual != nil && readbackMatches
        status["tor_connection"] = tor
        if tor && captured != nil && !automatic {
            status["policy_note"] = "Configured interface capacity is retained without Auto MTU or Retest. This is not a measured packet-path limit."
        }
        status["measurement_ready"] = !dead && !lease.isEmpty && !active && !isChanging && actual != nil && readbackMatches
        if dead || actual == nil || !readbackMatches {
            status["measured"] = false; status["source"] = "unmeasured"; status["effective_mtu"] = 0
        }
        if let commandFailure { status["command_failure"] = commandFailure }
        guard let data = try? JSONSerialization.data(withJSONObject: status), data.count <= 32768 else { return nil }
        return data
    }
}

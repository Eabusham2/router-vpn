import Foundation
@preconcurrency import Network

/// Per-measurement state only. No address, receipt or metric is persisted.
final class IOSSpeedLabRouteMonitor: @unchecked Sendable {
    private let lock = NSLock()
    private var rejected = false
    private var transfers = 0
    private var loadGeneration: UInt64 = 0
    func transferStarted() { lock.lock(); if transfers == 0 { loadGeneration &+= 1 }; transfers += 1; lock.unlock() }
    func transferEnded() { lock.lock(); if transfers > 0 { transfers -= 1; if transfers == 0 { loadGeneration &+= 1 } }; lock.unlock() }
    var loadToken: UInt64? { lock.lock(); defer { lock.unlock() }; return transfers > 0 ? loadGeneration : nil }
    private var sessions = Set<UUID>()
    private var drainWaiters: [CheckedContinuation<Void, Never>] = []
    func opened() -> UUID { lock.lock(); defer { lock.unlock() }; let token = UUID(); sessions.insert(token); return token }
    func closed(_ token: UUID) {
        lock.lock()
        guard sessions.remove(token) != nil else { lock.unlock(); return }
        let pending = sessions.isEmpty ? drainWaiters : []
        if sessions.isEmpty { drainWaiters = [] }
        lock.unlock(); pending.forEach { $0.resume() }
    }
    func drain() async {
        await withCheckedContinuation { value in
            lock.lock()
            if sessions.isEmpty { lock.unlock(); value.resume() }
            else { drainWaiters.append(value); lock.unlock() }
        }
    }
    func reject() { lock.lock(); rejected = true; lock.unlock() }
    var failed: Bool { lock.lock(); defer { lock.unlock() }; return rejected }
    static func failure() -> NSError {
        NSError(domain: "RouterVPN.SpeedLab.Route", code: 1, userInfo: [NSLocalizedDescriptionKey:
            "The App HTTP request did not attest the exact current VPN route; SMART keeps its proved path without scoring it."])
    }
}

struct IOSSpeedLabRouteAdmission: Sendable {
    let route: IOSStrategyMeasurementRoute
    let monitor: IOSSpeedLabRouteMonitor

    private func bytes(_ value: String) -> [UInt8]? {
        guard !value.contains("%"), !value.contains("[") else { return nil }
        if let address = IPv4Address(value) { return Array(address.rawValue) }
        if let address = IPv6Address(value) { return Array(address.rawValue) }
        return nil
    }

    private func excluded(_ value: [UInt8], by prefix: String) -> Bool? {
        let parts = prefix.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let address = bytes(String(parts[0])), address.count == value.count,
              let bits = Int(parts[1]), (0...address.count * 8).contains(bits) else { return nil }
        for index in 0..<address.count {
            let remaining = max(0, min(8, bits - index * 8))
            let mask: UInt8 = remaining == 0 ? 0 : UInt8.max << (8 - remaining)
            if (address[index] & mask) != (value[index] & mask) { return false }
        }
        return true
    }

    func accepts(local: String?, remote: String?, proxy: Bool) -> Bool {
        guard !proxy, route.dnsDefault, !route.proxy, !route.dnsServers.isEmpty,
              let local, let remote, let localBytes = bytes(local), let remoteBytes = bytes(remote),
              localBytes.count == remoteBytes.count, IOSPairedExit.accepts(remote) else { return false }
        let addresses = remoteBytes.count == 4 ? route.ipv4Addresses : route.ipv6Addresses
        let exclusions = remoteBytes.count == 4 ? route.excludedIPv4 : route.excludedIPv6
        guard (remoteBytes.count == 4 ? route.ipv4Default : route.ipv6Default),
              addresses.contains(where: { bytes($0) == localBytes }) else { return false }
        for item in exclusions {
            guard let matches = excluded(remoteBytes, by: item), !matches else { return false }
        }
        return true
    }
}

enum IOSSpeedLabRouteContext {
    @TaskLocal static var admission: IOSSpeedLabRouteAdmission?
}

/// Joined with the existing URLSession request before any numeric result can
/// reach SMART. Missing task metrics are failure, never physical fallback.
final class IOSSpeedLabRouteReceipt: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Bool?
    private var waiter: CheckedContinuation<Void, Error>?
    private var intentionallyCancelled = false
    func cancelledWithoutValue() { lock.lock(); intentionallyCancelled = true; lock.unlock() }
    var retirementAccepted: Bool { lock.lock(); defer { lock.unlock() }; return result == true || intentionallyCancelled }

    func finish(_ accepted: Bool) {
        lock.lock()
        guard result == nil else { lock.unlock(); return }
        result = accepted; let pending = waiter; waiter = nil; lock.unlock()
        if accepted { pending?.resume() }
        else { pending?.resume(throwing: IOSSpeedLabRouteMonitor.failure()) }
    }

    func wait() async throws {
        try Task.checkCancellation()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { value in
                lock.lock()
                if let result {
                    lock.unlock()
                    if result { value.resume() } else { value.resume(throwing: IOSSpeedLabRouteMonitor.failure()) }
                    return
                }
                guard waiter == nil else { lock.unlock(); value.resume(throwing: IOSSpeedLabRouteMonitor.failure()); return }
                waiter = value; lock.unlock()
                DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 2) { [weak self] in self?.finish(false) }
            }
        } onCancel: { self.finish(false) }
    }
}

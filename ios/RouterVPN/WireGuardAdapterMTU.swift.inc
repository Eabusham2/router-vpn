
// AI-Board-VPN changes only the MTU in the already-resolved live settings.
// The original adapter queue owns the handle, settings generator and peer keys.
extension WireGuardAdapter {
    public final class RouterVPNBackendLease: @unchecked Sendable {
        fileprivate let handle: Int32
        private let lock = NSLock()
        private var onRetire: (() -> Void)?
        fileprivate init(handle: Int32, onRetire: @escaping () -> Void) {
            self.handle = handle; self.onRetire = onRetire
        }
        public var isCurrent: Bool {
            lock.lock(); defer { lock.unlock() }
            return onRetire != nil
        }
        fileprivate func retire() {
            lock.lock(); let notify = onRetire; onRetire = nil; lock.unlock()
            if let notify { DispatchQueue.global(qos: .userInitiated).async(execute: DispatchWorkItem(block: notify)) }
        }
    }

    public func routerVPNCaptureBackend(configuration: TunnelConfiguration, interface: String,
                                        onRetire: @escaping () -> Void) throws -> RouterVPNBackendLease {
        try workQueue.sync {
            guard case .started(let handle, let generator) = state, generator.tunnelConfiguration === configuration,
                  interfaceName == interface, routerVPNLease == nil else { throw WireGuardAdapterError.invalidState }
            let lease = RouterVPNBackendLease(handle: handle, onRetire: onRetire)
            routerVPNLease = lease
            return lease
        }
    }

    private final class RouterVPNSettingsReply: @unchecked Sendable {
        let completion = DispatchSemaphore(value: 0)
        var failure: Error?
    }

    public func routerVPNSetMTU(configuration: TunnelConfiguration, interface: String, lease: RouterVPNBackendLease, mtu: UInt16,
                                deadline: DispatchTime, current: () -> Bool) throws {
        try workQueue.sync {
            guard case .started(let handle, let generator) = state, handle == lease.handle, routerVPNLease === lease,
                  generator.tunnelConfiguration === configuration,
                  interfaceName == interface, current(), DispatchTime.now() < deadline,
                  let provider = packetTunnelProvider else { throw WireGuardAdapterError.invalidState }
            let settings = generator.generateNetworkSettings()
            settings.mtu = NSNumber(value: mtu)
            let reply = RouterVPNSettingsReply()
            provider.setTunnelNetworkSettings(settings) { error in
                reply.failure = error
                reply.completion.signal()
            }
            guard reply.completion.wait(timeout: deadline) == .success else {
                throw URLError(.timedOut)
            }
            if let failure = reply.failure { throw failure }
            guard interfaceName == interface, current() else { throw WireGuardAdapterError.invalidState }
            configuration.interface.mtu = mtu
            lastNetworkSettingsUpdateAt = Date()
        }
    }
}

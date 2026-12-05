import Foundation
import Libbox
@preconcurrency import Network
@preconcurrency import NetworkExtension

/// Minimal AI-Board-VPN NetworkExtension bridge for the exact pinned Libbox 1.14.1 API.
/// It intentionally implements only AI-Board-VPN policy and does not inherit another app's UI/preferences model.
final class RouterVPNLibboxPlatform: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
    weak var tunnel: PacketTunnelProvider?
    var includeAllNetworksRequested = false
    var onStopService: (() throws -> Void)?
    var onReloadService: (() throws -> Void)?
    var onLog: ((String) -> Void)?

    let mtu = RouterVPNMTUSession()
    private let settingsLock = NSRecursiveLock()
    private var networkSettings: NEPacketTunnelNetworkSettings?
    private var monitor: NWPathMonitor?
    private let settingsEpoch: String

    init(tunnel: PacketTunnelProvider, settingsEpoch: String) {
        self.tunnel = tunnel; self.settingsEpoch = settingsEpoch
    }

    func openTun(_ options: LibboxTunOptionsProtocol?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options, let ret0_, let tunnel else { throw error("Libbox requested TUN with missing options/provider/output pointer") }
        guard options.getAutoRoute() else { throw error("AI-Board-VPN iOS Libbox requires auto_route=true for a full-device PacketTunnel") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let mtu = Int(options.getMTU())
        guard (1280...9000).contains(mtu) else { throw error("Libbox requested unsafe MTU \(mtu)") }
        settingsLock.lock(); defer { settingsLock.unlock() }
        let mtuOpen = try self.mtu.beforeOpen(mtu: Int32(mtu))
        defer { self.mtu.failedOpen(mtuOpen) }
        settings.mtu = NSNumber(value: mtu)

        let dnsIterator = try options.getDNSServerAddress()
        var dnsAddresses: [String] = []
        while dnsIterator.hasNext() {
            let address = dnsIterator.next().trimmingCharacters(in: .whitespacesAndNewlines)
            guard dnsAddresses.count < 16, IPv4Address(address) != nil || IPv6Address(address) != nil else {
                throw error("Libbox returned an invalid or oversized in-tunnel DNS list")
            }
            dnsAddresses.append(address)
        }
        guard !dnsAddresses.isEmpty else { throw error("Libbox did not provide an in-tunnel DNS server") }
        let dns = NEDNSSettings(servers: dnsAddresses)
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns

        let ipv4AddressIterator = options.getInet4Address()!
        var ipv4Addresses: [String] = [], ipv4Masks: [String] = []
        while ipv4AddressIterator.hasNext() {
            let prefix = ipv4AddressIterator.next()!
            ipv4Addresses.append(prefix.address()); ipv4Masks.append(prefix.mask())
        }
        if !ipv4Addresses.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: ipv4Addresses, subnetMasks: ipv4Masks)
            var include: [NEIPv4Route] = []
            let routes = options.getInet4RouteAddress()!
            while routes.hasNext() { let p = routes.next()!; include.append(NEIPv4Route(destinationAddress: p.address(), subnetMask: p.mask())) }
            if include.isEmpty { include = [NEIPv4Route.default()] }
            var exclude: [NEIPv4Route] = []
            let excluded = options.getInet4RouteExcludeAddress()!
            while excluded.hasNext() { let p = excluded.next()!; exclude.append(NEIPv4Route(destinationAddress: p.address(), subnetMask: p.mask())) }
            ipv4.includedRoutes = include; ipv4.excludedRoutes = exclude; settings.ipv4Settings = ipv4
        }

        let ipv6AddressIterator = options.getInet6Address()!
        var ipv6Addresses: [String] = [], ipv6Prefixes: [NSNumber] = []
        while ipv6AddressIterator.hasNext() {
            let prefix = ipv6AddressIterator.next()!
            ipv6Addresses.append(prefix.address()); ipv6Prefixes.append(NSNumber(value: prefix.prefix()))
        }
        if !ipv6Addresses.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: ipv6Addresses, networkPrefixLengths: ipv6Prefixes)
            var include: [NEIPv6Route] = []
            let routes = options.getInet6RouteAddress()!
            while routes.hasNext() { let p = routes.next()!; include.append(NEIPv6Route(destinationAddress: p.address(), networkPrefixLength: NSNumber(value: p.prefix()))) }
            if include.isEmpty { include = [NEIPv6Route.default()] }
            var exclude: [NEIPv6Route] = []
            let excluded = options.getInet6RouteExcludeAddress()!
            while excluded.hasNext() { let p = excluded.next()!; exclude.append(NEIPv6Route(destinationAddress: p.address(), networkPrefixLength: NSNumber(value: p.prefix()))) }
            ipv6.includedRoutes = include; ipv6.excludedRoutes = exclude; settings.ipv6Settings = ipv6
        }

        if options.isHTTPProxyEnabled() {
            let proxy = NEProxySettings()
            let server = NEProxyServer(address: options.getHTTPProxyServer(), port: Int(options.getHTTPProxyServerPort()))
            proxy.httpServer = server; proxy.httpsServer = server; proxy.httpEnabled = true; proxy.httpsEnabled = true
            var bypass: [String] = []
            let bypassIterator = options.getHTTPProxyBypassDomain()!
            while bypassIterator.hasNext() { bypass.append(bypassIterator.next()) }
            if !bypass.isEmpty { proxy.exceptionList = bypass }
            var domains: [String] = []
            let matchIterator = options.getHTTPProxyMatchDomain()!
            while matchIterator.hasNext() { domains.append(matchIterator.next()) }
            if !domains.isEmpty { proxy.matchDomains = domains }
            settings.proxySettings = proxy
        }

        try apply(settings, to: tunnel)
        networkSettings = settings
        if let fd = tunnel.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, fd >= 0 {
            try self.mtu.didOpen(mtuOpen, mtu: Int32(mtu)); ret0_.pointee = fd; return
        }
        let fallbackFD = LibboxGetTunnelFileDescriptor()
        guard fallbackFD != -1 else { throw error("NetworkExtension TUN file descriptor is unavailable") }
        try self.mtu.didOpen(mtuOpen, mtu: Int32(mtu))
        ret0_.pointee = fallbackFD
    }

    /// Only the exact successfully applied settings object may attest App routing.
    func appMeasurementRoute(epoch: String) -> RouterVPNStrategyAppRoute? {
        settingsLock.lock(); defer { settingsLock.unlock() }
        guard epoch == settingsEpoch, let tunnel, tunnel.ownsLibboxMeasurementSettings(epoch: epoch),
              let settings = networkSettings, let dns = settings.dnsSettings,
              dns.matchDomains == [""], !dns.servers.isEmpty, dns.servers.count <= 16 else { return nil }
        func maskBits(_ mask: String) -> Int? {
            guard let parsed = IPv4Address(mask) else { return nil }
            let value = parsed.rawValue.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            let count = value.nonzeroBitCount
            guard value == (count == 0 ? 0 : UInt32.max << (32 - count)) else { return nil }
            return count
        }
        let addresses4 = settings.ipv4Settings?.addresses ?? []
        let addresses6 = settings.ipv6Settings?.addresses ?? []
        var included4: [String] = [], included6: [String] = [], excluded4: [String] = [], excluded6: [String] = []
        for route in settings.ipv4Settings?.includedRoutes ?? [] {
            guard IPv4Address(route.destinationAddress) != nil, let bits = maskBits(route.destinationSubnetMask) else { return nil }
            included4.append("\(route.destinationAddress)/\(bits)")
        }
        for route in settings.ipv4Settings?.excludedRoutes ?? [] {
            guard IPv4Address(route.destinationAddress) != nil, let bits = maskBits(route.destinationSubnetMask) else { return nil }
            excluded4.append("\(route.destinationAddress)/\(bits)")
        }
        for route in settings.ipv6Settings?.includedRoutes ?? [] {
            let bits = route.destinationNetworkPrefixLength.intValue
            guard let ip = IPv6Address(route.destinationAddress), (0...128).contains(bits) else { return nil }
            included6.append("\(ip.debugDescription)/\(bits)")
        }
        for route in settings.ipv6Settings?.excludedRoutes ?? [] {
            let bits = route.destinationNetworkPrefixLength.intValue
            guard let ip = IPv6Address(route.destinationAddress), (0...128).contains(bits) else { return nil }
            excluded6.append("\(ip.debugDescription)/\(bits)")
        }
        guard addresses4.count + addresses6.count > 0, addresses4.count + addresses6.count <= 16,
              excluded4.count + excluded6.count <= 32,
              addresses4.allSatisfy({ IPv4Address($0) != nil }), addresses6.allSatisfy({ IPv6Address($0) != nil }),
              dns.servers.allSatisfy({ IPv4Address($0) != nil || IPv6Address($0) != nil }) else { return nil }
        let default4 = included4.contains("0.0.0.0/0") || Set(included4).isSuperset(of: ["0.0.0.0/1", "128.0.0.0/1"])
        let default6 = included6.contains("::/0") || Set(included6).isSuperset(of: ["::/1", "8000::/1"])
        return RouterVPNStrategyAppRoute(epoch: epoch, ipv4Addresses: addresses4, ipv6Addresses: addresses6,
            excludedIPv4: excluded4, excludedIPv6: excluded6, ipv4Default: default4, ipv6Default: default6,
            dnsDefault: true, dnsServers: dns.servers, proxy: settings.proxySettings != nil)
    }

    // Libbox renamed these callbacks across adjacent mobile-binding generations.
    // Keep both spellings so the pinned XCFramework and source contract remain compatible.
    func usePlatformAutoDetectControl() -> Bool { false }
    func usePlatformAutoDetectInterfaceControl() -> Bool { usePlatformAutoDetectControl() }
    func autoDetectControl(_: Int32) throws {}
    func autoDetectInterfaceControl(_ fd: Int32) throws { try autoDetectControl(fd) }

    func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?, sourcePort: Int32, destinationAddress: String?, destinationPort: Int32) throws -> LibboxConnectionOwner { throw error("Process-owner lookup is intentionally unavailable inside the AI-Board-VPN iOS extension") }
    func useProcFS() -> Bool { false }
    func writeLog(_ message: String?) { if let message { onLog?(message) } }
    func writeDebugMessage(_ message: String?) { if let message { onLog?(message) } }

    func startDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {
        guard let listener else { return }
        monitor?.cancel()
        let next = NWPathMonitor(); monitor = next
        let first = DispatchSemaphore(value: 0)
        let delivery = InterfaceMonitorDelivery(listener: listener, first: first, mtu: mtu)
        next.pathUpdateHandler = { path in delivery.deliver(path) }
        next.start(queue: DispatchQueue(label: "routervpn.libbox.path"))
        if first.wait(timeout: .now() + 5) == .timedOut { next.cancel(); monitor = nil; throw error("Timed out while discovering the default iOS network interface") }
    }
    func closeDefaultInterfaceMonitor(_: LibboxInterfaceUpdateListenerProtocol?) throws { monitor?.cancel(); monitor = nil }
    func getInterfaces() throws -> LibboxNetworkInterfaceIteratorProtocol {
        guard let path = monitor?.currentPath else { throw error("Default-interface monitor has not started") }
        if path.status == .unsatisfied { return InterfaceIterator([]) }
        let values = path.availableInterfaces.map { item -> LibboxNetworkInterface in
            let result = LibboxNetworkInterface()
            result.name = item.name
            result.index = Int32(item.index)
            result.mtu = 0
            result.flags = 0
            result.addresses = StringIterator([])
            result.dnsServer = StringIterator([])
            result.metered = path.isExpensive
            switch item.type { case .wifi: result.type = LibboxInterfaceTypeWIFI; case .cellular: result.type = LibboxInterfaceTypeCellular; case .wiredEthernet: result.type = LibboxInterfaceTypeEthernet; default: result.type = LibboxInterfaceTypeOther }
            return result
        }
        return InterfaceIterator(values)
    }
    func underNetworkExtension() -> Bool { true }
    func includeAllNetworks() -> Bool { includeAllNetworksRequested }
    func clearDNSCache() {
        if mtu.isChanging { return }
        if mtu.hasOwner {
            mtu.invalidate()
            tunnel?.nativeLibboxSettingsInvalidated(epoch: settingsEpoch)
            return
        }
        settingsLock.lock(); defer { settingsLock.unlock() }
        guard let tunnel, let settings = networkSettings else { return }
        // Clearing settings would remove route protection during a strategy
        // transition. Reapply only this generation's non-nil DNS/TUN settings;
        // the provider serializes OS callbacks and rejects retired platforms.
        do { try apply(settings, to: tunnel) }
        catch { tunnel.nativeLibboxSettingsInvalidated(epoch: settingsEpoch) }
    }
    func readWIFIState() -> LibboxWIFIState? { nil }
    func readWIFISSID() -> String? { nil }
    func serviceStop() throws { try onStopService?() }
    func serviceReload() throws { try onReloadService?() }
    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        let status = LibboxSystemProxyStatus()
        guard let proxy = networkSettings?.proxySettings, proxy.httpServer != nil else { return status }
        status.available = true; status.enabled = proxy.httpEnabled; return status
    }
    func setSystemProxyEnabled(_ enabled: Bool) throws {
        settingsLock.lock(); defer { settingsLock.unlock() }
        if mtu.isChanging { throw error("Finish the owned MTU transaction before changing system proxy settings") }
        guard let tunnel, let settings = networkSettings, let proxy = settings.proxySettings, proxy.httpServer != nil else { return }
        guard !tunnel.isStrategySettings(epoch: settingsEpoch) else { throw error("The strategy's captured proxy policy is immutable") }
        if proxy.httpEnabled == enabled { return }
        if mtu.hasOwner { mtu.invalidate() }
        proxy.httpEnabled = enabled; proxy.httpsEnabled = enabled; settings.proxySettings = proxy; try apply(settings, to: tunnel)
    }
    func send(_: LibboxNotification?) throws {}
    func sendNotification(_ notification: LibboxNotification?) throws { try send(notification) }
    func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? { nil }
    func systemCertificates() -> (any LibboxStringIteratorProtocol)? { nil }
    func cancelNotification(_ identifier: String?, typeID: Int32) throws {}
    func startNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {
        throw error("Neighbor discovery is not enabled by AI-Board-VPN tunnel configurations")
    }
    func closeNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {}
    func registerMyInterface(_ name: String?) { mtu.registerInterface(name) }
    func usePlatformShell() -> Bool { false }
    func checkPlatformShell() throws { throw error("AI-Board-VPN does not expose a platform shell") }
    func openShellSession(_ user: LibboxPlatformUser?, command: String?, environ: LibboxStringIteratorProtocol?, term: String?, rows: Int32, cols: Int32) throws -> LibboxShellSessionProtocol { throw error("AI-Board-VPN does not expose a platform shell") }
    func lookupUser(_ username: String?) throws -> LibboxPlatformUser { throw error("AI-Board-VPN does not expose OS user lookup") }
    func lookupSFTPServer(_ failure: NSErrorPointer) -> String {
        failure?.pointee = error("AI-Board-VPN does not expose SFTP")
        return ""
    }
    func readSystemSSHHostKey(_ failure: NSErrorPointer) -> String {
        failure?.pointee = error("AI-Board-VPN does not expose SSH host keys")
        return ""
    }
    func tailscaleHostname() -> String { "router-vpn" }
    func usePlatformBridge() -> Bool { false }
    func createBridge(_ options: LibboxBridgeOptions?) throws -> LibboxBridgeSessionProtocol { throw error("AI-Board-VPN does not create a platform bridge") }
    func triggerNativeCrash() throws { throw error("Intentional native crashes are disabled") }
    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws { throw error("AI-Board-VPN does not expose an SSH agent") }

    func reset() {
        mtu.stop()
        settingsLock.lock(); defer { settingsLock.unlock() }
        networkSettings = nil; monitor?.cancel(); monitor = nil
        tunnel?.retireLibboxSettings(epoch: settingsEpoch)
    }

    private static func update(_ listener: LibboxInterfaceUpdateListenerProtocol, from path: NWPath) {
        guard path.status != .unsatisfied, let iface = path.availableInterfaces.first else { listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false); return }
        listener.updateDefaultInterface(iface.name, interfaceIndex: Int32(iface.index), isExpensive: path.isExpensive, isConstrained: path.isConstrained)
    }

    /// NWPathMonitor requires a @Sendable callback under Swift 6. The Libbox mobile
    /// listener protocol itself predates Sendable, so keep that foreign reference
    /// behind a serial-queue delivery box and protect the one-shot semaphore state.
    private final class InterfaceMonitorDelivery: @unchecked Sendable {
        private let listener: LibboxInterfaceUpdateListenerProtocol
        private let first: DispatchSemaphore
        private let lock = NSLock()
        private var deliveredFirst = false
        private let mtu: RouterVPNMTUSession

        init(listener: LibboxInterfaceUpdateListenerProtocol, first: DispatchSemaphore, mtu: RouterVPNMTUSession) {
            self.mtu = mtu
            self.listener = listener
            self.first = first
        }

        func deliver(_ path: NWPath) {
            let physical = RouterVPNPhysicalPath.snapshot(path)
            if mtu.observePhysicalPath(name: physical?.name ?? "", signature: physical?.signature ?? "") {
                RouterVPNLibboxPlatform.update(listener, from: path)
            }
            lock.lock()
            let shouldSignal = !deliveredFirst
            deliveredFirst = true
            lock.unlock()
            if shouldSignal { first.signal() }
        }
    }

    private func apply(_ settings: NEPacketTunnelNetworkSettings, to tunnel: PacketTunnelProvider) throws {
        try tunnel.applyLibboxSettings(settings, epoch: settingsEpoch)
    }
    private func error(_ message: String) -> NSError { NSError(domain: "RouterVPN.LibboxPlatform", code: 1, userInfo: [NSLocalizedDescriptionKey: message]) }

    final class InterfaceIterator: NSObject, LibboxNetworkInterfaceIteratorProtocol {
        private var iterator: IndexingIterator<[LibboxNetworkInterface]>; private var pending: LibboxNetworkInterface?
        init(_ values: [LibboxNetworkInterface]) { iterator = values.makeIterator() }
        func hasNext() -> Bool { pending = iterator.next(); return pending != nil }
        func next() -> LibboxNetworkInterface? { pending }
    }

    final class StringIterator: NSObject, LibboxStringIteratorProtocol {
        private let values: [String]
        private var index = 0
        init(_ values: [String]) { self.values = values }
        func len() -> Int32 { Int32(values.count) }
        func hasNext() -> Bool { index < values.count }
        func next() -> String {
            guard index < values.count else { return "" }
            let value = values[index]
            index += 1
            return value
        }
    }
}

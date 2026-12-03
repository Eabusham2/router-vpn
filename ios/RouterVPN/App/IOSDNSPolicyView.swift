import Foundation
import Libbox
@preconcurrency import Network
import SwiftUI

private struct IOSDNSPreset: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
    let address: String
    let serverName: String
    var family: String { address.contains(":") ? "IPv6" : "IPv4" }
}

struct IOSDNSPolicyView: View {
    var initialMode: String? = nil
    @EnvironmentObject var model: RouterVPNModel
    @State private var mode = "home"
    @State private var protocolName = "udp"
    @State private var host = ""
    @State private var parallel = false
    @State private var upstreams: [IOSDNSUpstream] = []
    @State private var port = "53"
    @State private var serverName = ""
    @State private var path = "/dns-query"
    @State private var useHostnameBootstrap = false
    @State private var bootstrap = ExternalDNSBootstrap(server: .init(type: "tcp", server: "", serverPort: 53))
    @State private var results: [DNSBenchmarkResult] = []
    @State private var status = ""
    @State private var benchmarking = false
    @State private var benchmarkSessionInvalidated = false
    @State private var legacyTask: Task<Void, Never>?
    @State private var legacyGeneration = UUID()
    @State private var legacyCapture: IOSDNSMeasurementCapture?
    @State private var legacyMeasuredAt: TimeInterval = 0
    @StateObject private var nativeMeasurement = IOSDNSMeasurementClient.shared
    @State private var comparisonTransport = "tls"
    @State private var measuredDraft = false
    @State private var measuredSource: IOSDNSMeasurementCapture?
    @State private var loadedExternalDNS: [String]?
    @State private var loadedDNSProfile: RouterProfile?

    private let modeValues = [
        ("Home AdGuard", "home"), ("Fastest measured", "fastest"), ("Custom UDP/TCP", "custom"),
        ("DNS over TLS", "dot"), ("DNS over HTTPS", "doh"), ("DNS over HTTP/3", "doh3"), ("Rescue", "rescue")
    ]
    private let presets = [
        IOSDNSPreset(id: "cf4a", name: "Cloudflare Primary", address: "1.1.1.1", serverName: "cloudflare-dns.com"),
        IOSDNSPreset(id: "cf4b", name: "Cloudflare Secondary", address: "1.0.0.1", serverName: "cloudflare-dns.com"),
        IOSDNSPreset(id: "cf6a", name: "Cloudflare IPv6 Primary", address: "2606:4700:4700::1111", serverName: "cloudflare-dns.com"),
        IOSDNSPreset(id: "cf6b", name: "Cloudflare IPv6 Secondary", address: "2606:4700:4700::1001", serverName: "cloudflare-dns.com"),
        IOSDNSPreset(id: "g4a", name: "Google Primary", address: "8.8.8.8", serverName: "dns.google"),
        IOSDNSPreset(id: "g4b", name: "Google Secondary", address: "8.8.4.4", serverName: "dns.google"),
        IOSDNSPreset(id: "g6a", name: "Google IPv6 Primary", address: "2001:4860:4860::8888", serverName: "dns.google"),
        IOSDNSPreset(id: "g6b", name: "Google IPv6 Secondary", address: "2001:4860:4860::8844", serverName: "dns.google"),
        IOSDNSPreset(id: "q4a", name: "Quad9 Primary", address: "9.9.9.9", serverName: "dns.quad9.net"),
        IOSDNSPreset(id: "q4b", name: "Quad9 Secondary", address: "149.112.112.112", serverName: "dns.quad9.net"),
        IOSDNSPreset(id: "q6a", name: "Quad9 IPv6 Primary", address: "2620:fe::fe", serverName: "dns.quad9.net"),
        IOSDNSPreset(id: "q6b", name: "Quad9 IPv6 Secondary", address: "2620:fe::9", serverName: "dns.quad9.net")
    ]

    private var ordinaryExternal: Bool {
        guard let profile = selectedProfile() else { return false }
        return profile.normalizedNodeKind == "external" && IOSExternalDNSPolicy.protocols.contains(profile.external?.protocolName ?? "")
    }
    private var torExternal: Bool {
        guard let profile = selectedProfile() else { return false }
        return profile.normalizedNodeKind == "external" && ["tor", "tor-bridge"].contains(profile.external?.protocolName ?? "")
    }
    private var nativeExternal: Bool { ordinaryExternal || torExternal }
    private var canUseParallel: Bool {
        guard let p = selectedProfile() else { return false }
        return p.normalizedNodeKind == "router-vpn" || nativeExternal
    }
    private var externalDNSFields: [String] { [mode, protocolName, host, port, serverName, path] }
    private var encryptedDNS: Bool {
        ["dot", "doh", "doh3"].contains(mode) || ((mode == "home" || nativeExternal && mode == "custom") && ["tls", "https", "h3"].contains(protocolName))
    }
    private var httpDNS: Bool {
        ["doh", "doh3"].contains(mode) || ((mode == "home" || nativeExternal && mode == "custom") && ["https", "h3"].contains(protocolName))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Selected DNS policy") {
                    Picker("DNS", selection: Binding(get: { mode }, set: { selectMode($0) })) {
                        ForEach(modeValues, id: \.1) {
                            Text(nativeExternal && $0.1 == "custom" ? "Custom transport" : $0.0).tag($0.1)
                                .disabled(torExternal && ["fastest", "doh3"].contains($0.1))
                        }
                    }
                    if mode == "custom" || mode == "home" {
                        Picker("Transport", selection: $protocolName) {
                            Text("UDP").tag("udp").disabled(torExternal && mode != "home")
                            Text("TCP").tag("tcp")
                            if nativeExternal || mode == "home" {
                                Text("TLS").tag("tls"); Text("HTTPS").tag("https")
                                Text("HTTP/3").tag("h3").disabled(torExternal && mode != "home")
                            }
                        }
                    }
                    if ["custom", "dot", "doh", "doh3"].contains(mode) || mode == "home" {
                        TextField(mode == "home" ? (nativeExternal ? "Home AdGuard IP (blank uses entry)" : "Home AdGuard IP (blank uses this node)") : torExternal ? "Resolver IP" : "Resolver IP or hostname", text: $host)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                        TextField("Port", text: $port).keyboardType(.numberPad)
                    }
                    if encryptedDNS {
                        TextField("TLS server name", text: $serverName)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                    if httpDNS {
                        TextField("DNS HTTP path", text: $path)
                            .textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                    if canUseParallel || parallel {
                        Toggle("Query selected resolvers in parallel", isOn: $parallel)
                        ForEach(upstreams, id: \.self) { item in
                            HStack {
                                Text("\(item.transport.uppercased())  \(item.host) · \(item.port)")
                                    .font(.caption.monospacedDigit())
                                Spacer()
                                Button("Remove") { upstreams.removeAll { $0 == item } }.buttonStyle(.borderless)
                            }
                        }
                        Button("Add resolver from fields above") { appendUpstream() }
                            .disabled(upstreams.count >= 4 || !["custom", "dot", "doh", "doh3"].contains(mode))
                        if parallel {
                            Text(torExternal ? "Application queries race the selected TCP, DoT or DoH resolvers through Tor. Bridge bootstrap uses the first resolver through the selected entry or underlay." : "Each query goes to every listed resolver through the VPN. The first valid answer wins.").font(.caption)
                        }
                    }
                    if !canUseParallel {
                        Text("This path uses one selected resolver.").font(.caption)
                    }
                    Button("Save DNS for next connection") { savePolicy() }
                        .disabled(model.profileMutationBlocked)
                    if measuredDraft && model.connected && !nativeMeasurement.running && !benchmarking {
                        Button("Disconnect to save this DNS choice") { model.disconnect() }
                            .disabled(model.tunnelTransitioning)
                    }
                    if model.profileMutationBlocked { Text("Disconnect or let the active VPN transition finish before changing the DNS policy.").font(.caption).foregroundStyle(.orange) }
                }

                if ordinaryExternal {
                    Section("Hostname lookup") {
                        Toggle("Use an explicit lookup resolver", isOn: $useHostnameBootstrap)
                        Text("For a DNS hostname, choose an IP resolver that looks it up through the selected exit. An IP DNS server does not need this step.")
                            .font(.caption).foregroundStyle(.secondary)
                        if useHostnameBootstrap {
                            Picker("Lookup transport", selection: $bootstrap.server.type) {
                                Text("UDP").tag("udp"); Text("TCP").tag("tcp"); Text("TLS").tag("tls")
                                Text("HTTPS").tag("https"); Text("HTTP/3").tag("h3")
                            }.onChange(of: bootstrap.server.type) { value in
                                bootstrap.server.serverPort = value == "tls" ? 853 : (["https", "h3"].contains(value) ? 443 : 53)
                                if ["tls", "https", "h3"].contains(value) {
                                    if bootstrap.server.tls == nil { bootstrap.server.tls = .init(serverName: "") }
                                } else { bootstrap.server.tls = nil }
                                if ["https", "h3"].contains(value) { if bootstrap.server.path == nil { bootstrap.server.path = "/dns-query" } }
                                else { bootstrap.server.path = nil }
                            }
                            TextField("Lookup resolver IP", text: $bootstrap.server.server).textInputAutocapitalization(.never).autocorrectionDisabled()
                            TextField("Lookup port", value: $bootstrap.server.serverPort, format: .number).keyboardType(.numberPad)
                            if ["tls", "https", "h3"].contains(bootstrap.server.type) {
                                TextField("Lookup TLS server name", text: Binding(get: { bootstrap.server.tls?.serverName ?? "" }, set: { value in
                                    if bootstrap.server.tls == nil { bootstrap.server.tls = .init(serverName: value) }
                                    else { bootstrap.server.tls?.serverName = value }
                                })).textInputAutocapitalization(.never).autocorrectionDisabled()
                            }
                            if ["https", "h3"].contains(bootstrap.server.type) {
                                TextField("Lookup DNS HTTP path", text: Binding(get: { bootstrap.server.path ?? "/dns-query" }, set: { bootstrap.server.path = $0 }))
                                    .textInputAutocapitalization(.never).autocorrectionDisabled()
                            }
                        }
                    }
                }

                Section("Runtime truth") {
                    Text(torExternal
                         ? "Home AdGuard uses the selected paired AI-Board-VPN entry and supports UDP, TCP, TLS, HTTPS and HTTP/3. Its address must belong to that entry. Without an entry, choose a public TCP, TLS, HTTPS or Rescue resolver; those queries travel through Tor. Connection completes after the entry, DNS and current Tor exit pass their live checks."
                         : ordinaryExternal
                         ? "The selected DNS transport runs inside the external VPN. Home AdGuard uses the paired AI-Board-VPN entry, whose identity is checked separately. Connection completes after the selected DNS and exit address pass their live checks."
                         : "Home AdGuard retains the selected node’s address, transport and port. WireGuardKit can enforce Home/Fastest/Custom UDP when the selected resolver is an IP. Explicit TCP, DoT, DoH and DoH3 require a self-contained Libbox mode. Mode readiness changes with the selected DNS policy instead of pretending WireGuard can provide an encrypted DNS transport it does not own.")
                        .font(.caption).foregroundStyle(.secondary)
                    Text("Libbox receives the selected resolver as a typed sing-box DNS server, detoured through the selected non-direct outbound with DNS hijacking. A saved choice is still not counted as physical runtime proof until the live PacketTunnel test passes.")
                        .font(.caption).foregroundStyle(.secondary)
                }

                Section("Common resolvers") {
                    ForEach(presets) { preset in
                        Button {
                            usePreset(preset)
                        } label: {
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(preset.name)
                                    Text("\(preset.address) • \(preset.family)").font(.caption2).foregroundStyle(.secondary)
                                }
                                Spacer()
                                if host == preset.address { Image(systemName: "checkmark") }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }

                if nativeExternal {
                    Section("DNS query time through this connection") {
                        Picker("Public comparison transport", selection: $comparisonTransport) {
                            Text("TCP").tag("tcp"); Text("DoT").tag("tls"); Text("DoH").tag("https")
                        }.disabled(nativeMeasurement.running)
                        Button(nativeMeasurement.running ? "Cancel DNS comparison" : "Retest over active VPN path") {
                            if nativeMeasurement.running { nativeMeasurement.cancel() }
                            else { nativeMeasurement.start(model: model, transport: comparisonTransport) }
                        }.disabled(!nativeMeasurement.running && (!IOSDNSMeasurementClient.supported(model) || model.iosSpeedLabOwnership.active || IOSMTUMeasurementGate.held))
                        Text("Public rows use the selected TCP, DoT or DoH transport through the captured native exit. Times include a new connection, TLS setup where applicable, and a matching DNS answer; the median requires three successful queries. The Selected DNS row uses its actual saved transport and route, including exact Home AdGuard through its paired entry. No public UDP fallback is used.")
                            .font(.caption).foregroundStyle(.secondary)
                        Text("Results stay in this editor. A measured row fills the DNS fields; Disconnect and Save applies your explicit choice to the next connection.")
                            .font(.caption).foregroundStyle(.secondary)
                        if let fastest = nativeMeasurement.results.first(where: { $0.kind == "public" && $0.ready }) {
                            Button("Use fastest \(fastest.transportLabel) in editor") { useMeasured(fastest) }
                        }
                        ForEach(nativeMeasurement.results) { item in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack { Text(item.name); Spacer(); Text(item.timing).monospacedDigit() }
                                Text(item.detail).font(.caption2).foregroundStyle(.secondary)
                                if let failure = item.failure { Text(failure).font(.caption2).foregroundStyle(.secondary) }
                                if item.kind == "public" && item.ready {
                                    Button("Use \(item.transportLabel) in editor") { useMeasured(item) }
                                }
                            }
                        }
                        if !nativeMeasurement.progress.isEmpty { Text(nativeMeasurement.progress).font(.caption).foregroundStyle(nativeMeasurement.cleanupPending ? Color.orange : Color.secondary) }
                        if !nativeMeasurement.error.isEmpty { Text(nativeMeasurement.error).font(.caption).foregroundStyle(.orange) }
                    }
                } else {
                    Section("AI-Board-VPN UDP response time") {
                        Button(benchmarking ? "Cancel UDP comparison" : "Retest over active VPN path") {
                            if benchmarking { cancelMeasurements() }
                            else {
                                legacyGeneration = UUID(); let generation = legacyGeneration
                                benchmarking = true; benchmarkSessionInvalidated = false
                                legacyTask = Task { await retest(generation: generation) }
                            }
                        }.disabled(!benchmarking && (!model.connected || model.iosSpeedLabOwnership.active || IOSMTUMeasurementGate.held))
                        Text("These real DNS A queries originate in the app and follow the device's UDP route while the captured AI-Board-VPN session stays active. Local-network and endpoint exclusions still apply. Samples do not describe DoT or DoH and are never saved as an unlabelled fastest resolver.")
                            .font(.caption).foregroundStyle(.secondary)
                        if let fastest = results.first(where: { $0.working && ($0.latencyMs ?? 0) > 0 }) {
                            Button("Use fastest UDP in editor") { useMeasuredUDP(fastest) }
                        }
                        ForEach(Array(results.enumerated()), id: \.offset) { _, item in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(item.name); Spacer()
                                    if item.working, let value = item.latencyMs { Text(String(format: "%.2f ms", value)).monospacedDigit() }
                                    else { Text("No reply").foregroundStyle(.secondary) }
                                }
                                Text("\(item.address) • UDP • device route with captured AI-Board-VPN active").font(.caption2).foregroundStyle(.secondary)
                                if item.working { Button("Use UDP in editor") { useMeasuredUDP(item) } }
                            }
                        }
                    }
                }

                if !status.isEmpty { Section("Status") { Text(status).font(.caption) } }
            }
            .navigationTitle("DNS")
            .onAppear { openSelection() }
            .onChange(of: model.connected) { _ in cancelMeasurements() }
            .onChange(of: model.tunnelTransitioning) { _ in cancelMeasurements() }
            .onChange(of: model.activeEngine) { _ in cancelMeasurements() }
            .onChange(of: model.activeRawProfile) { _ in cancelMeasurements() }
            .onDisappear { cancelMeasurements() }
            .task {
                while !Task.isCancelled {
                    nativeMeasurement.invalidateIfStale(model: model)
                    if !benchmarking, let legacyCapture {
                        do { try legacyCapture.requireCurrent(model: model) }
                        catch { results = []; self.legacyCapture = nil }
                    }
                    try? await Task.sleep(for: .seconds(1))
                }
            }
        }
    }

    private func selectedProfile() -> RouterProfile? {
        guard let bundle = model.bundle else { return nil }
        return IOSDNSRuntimePolicy.selectedProfile(in: bundle)
    }

    private func openSelection() {
        load()
        guard let initialMode else { return }
        if initialMode == "fastest" {
            status = "Retest over the active VPN path, then use its fastest successful row in this editor. Disconnect and Save applies that measured choice to the next connection."
            return
        }
        guard ["custom", "dot", "doh", "doh3"].contains(initialMode) else { return }
        guard !torExternal || initialMode != "doh3" else {
            status = "Choose TCP, DoT or DoH through Tor. Home AdGuard can use HTTP/3 through its paired Router entry."
            return
        }
        selectMode(initialMode)
    }

    private func load() {
        loadedDNSProfile = nil
        loadedExternalDNS = nil
        guard let p = selectedProfile(), p.normalizedNodeKind == "router-vpn" || nativeExternal else { status = "Select a linked node with native DNS policy."; return }
        parallel = p.dnsParallel == true
        upstreams = p.dnsUpstreams ?? []
        let savedMode = (p.dnsMode ?? "").lowercased()
        mode = savedMode.isEmpty ? "home" : savedMode
        let savedProtocol = (p.dnsProtocol ?? "").lowercased()
        protocolName = savedProtocol.isEmpty ? (mode == "dot" ? "tls" : mode == "doh" ? "https" : mode == "doh3" ? "h3" : "udp") : savedProtocol
        if let transport = ["dot": "tls", "doh": "https", "doh3": "h3"][protocolName] { protocolName = transport }
        if parallel, let first = upstreams.first {
            mode = ["tls": "dot", "https": "doh", "h3": "doh3"][first.transport] ?? "custom"
        }
        host = p.dnsHost ?? ""
        port = String(p.dnsPort ?? defaultPort(["home", "custom"].contains(mode) ? protocolName : mode))
        serverName = p.dnsServerName ?? ""
        path = p.dnsPath ?? "/dns-query"
        useHostnameBootstrap = p.dnsBootstrap != nil
        bootstrap = p.dnsBootstrap ?? ExternalDNSBootstrap(server: .init(type: "tcp", server: "", serverPort: 53))
        loadedExternalDNS = nativeExternal ? externalDNSFields : nil
        loadedDNSProfile = p
    }

    private func appendUpstream() {
        let transport = ["dot": "tls", "doh": "https", "doh3": "h3"][mode] ?? protocolName
        let encrypted = ["tls", "https", "h3"].contains(transport)
        let item = IOSDNSUpstream(transport: transport, host: host.trimmingCharacters(in: .whitespacesAndNewlines),
                                  port: Int(port) ?? 0, serverName: encrypted ? serverName : nil,
                                  path: ["https", "h3"].contains(transport) ? path : nil)
        do {
            try IOSDNSUpstream.validate(upstreams + [item], parallel: false)
            upstreams.append(item)
            status = ""
        } catch { status = error.localizedDescription }
    }

    private func savePolicy() {
        guard !model.profileMutationBlocked else { status = "Disconnect or let the active VPN transition finish before changing the DNS policy."; return }
        guard var bundle = model.bundle,
              let selected = IOSDNSRuntimePolicy.selectedProfile(in: bundle),
              let index = bundle.routerProfiles.firstIndex(where: { $0.id == selected.id }) else {
            status = "Pair/import a AI-Board-VPN node first."; return
        }
        var p = bundle.routerProfiles[index]
        guard p.normalizedNodeKind == "router-vpn" || nativeExternal else { status = "This node uses its protocol-specific DNS settings."; return }
        guard loadedDNSProfile == p else { status = "The selected node or its profile changed while DNS settings were open. Reopen DNS settings before saving."; return }
        do { try measuredSource?.requireSources(model: model) }
        catch { status = "The selected node or paired entry changed after this DNS choice was measured. Retest before saving it."; return }
        guard let selectedPort = Int(port), (0...65535).contains(selectedPort) else { status = "DNS port must be 1–65535, or 0 for the selected protocol default."; return }
        // A displayed Home default must not migrate an untouched saved blank
        // policy. Explicit edits retain all six captured DNS selection fields.
        if !nativeExternal || loadedExternalDNS != externalDNSFields {
            p.dnsMode = mode
            p.dnsProtocol = protocolName
            p.dnsHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
            p.dnsPort = selectedPort
            p.dnsServerName = serverName.trimmingCharacters(in: .whitespacesAndNewlines)
            p.dnsPath = path.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        do {
            if canUseParallel || loadedDNSProfile?.dnsParallel == true {
                guard !parallel || canUseParallel else {
                    throw IOSDNSUpstream.invalid("This path cannot carry a parallel DNS group.")
                }
                try IOSDNSUpstream.validate(upstreams, parallel: parallel)
                p.dnsUpstreams = upstreams; p.dnsParallel = parallel
                if parallel, let first = upstreams.first {
                    p.dnsMode = "custom"; p.dnsProtocol = first.transport; p.dnsHost = first.host
                    p.dnsPort = first.port; p.dnsServerName = first.serverName; p.dnsPath = first.path
                    p.dnsBootstrap = nil
                }
            }
            if torExternal {
                var failure: NSError?
                let valid = LibboxRouterValidateTorProfile(String(decoding: try JSONEncoder().encode(p), as: UTF8.self), &failure)
                if let failure { throw failure }
                guard valid else { throw NSError(domain: "RouterVPN.TorDNS", code: 1, userInfo: [NSLocalizedDescriptionKey: "Tor DNS policy validation did not complete."]) }
            } else if ordinaryExternal {
                p.dnsBootstrap = !parallel && useHostnameBootstrap ? bootstrap : nil
                var selectedBundle = bundle; selectedBundle.routerProfiles[index] = p
                let entry = p.multihopEnabled == true ? try model.iosMultihopEntryBundle(for: selectedBundle) : nil
                try IOSExternalDNSPolicy.validate(p, entry: entry.flatMap { IOSDNSRuntimePolicy.selectedProfile(in: $0) })
            } else { _ = try IOSDNSRuntimePolicy.resolve(p) }
            bundle.routerProfiles[index] = p
            try model.importBundle(JSONEncoder().encode(bundle))
            measuredSource = nil; measuredDraft = false
            status = torExternal ? "DNS policy saved for the next connection. Home AdGuard requires its paired AI-Board-VPN entry." : "DNS policy saved and patched into compatible iOS runtimes for the next connection."
            load()
        } catch { status = "DNS policy rejected: \(error.localizedDescription)" }
    }

    private func retest(generation: UUID) async {
        defer { benchmarking = false; legacyTask = nil }
        guard generation == legacyGeneration, !nativeExternal,
              !model.iosSpeedLabOwnership.active, !IOSMTUMeasurementGate.held else { return }
        results = []; legacyCapture = nil
        do {
            var capture = try IOSDNSMeasurementCapture(model: model)
            capture.network = try await IOSViaEntryNetwork.shared.snapshot()
            try Task.checkCancellation(); try capture.requireCurrent(model: model)
            guard generation == legacyGeneration, !benchmarkSessionInvalidated,
                  let profile = selectedProfile(), profile.normalizedNodeKind == "router-vpn" else { throw CancellationError() }
            var candidates = presets.map { ($0.name, $0.address, $0.family) }
            for (name, address, family) in [
                ("Home AdGuard IPv4", profile.adGuardIPv4, "IPv4"),
                ("Home AdGuard IPv6", profile.adGuardIPv6, "IPv6")
            ] where !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                if !candidates.contains(where: { $0.1 == address }) { candidates.insert((name, address, family), at: 0) }
            }
            let captured = capture
            let measured = try await IOSMTUControl.withHold(model: model) {
                var values: [DNSBenchmarkResult] = []
                for candidate in candidates {
                    try Task.checkCancellation(); try captured.requireCurrent(model: model)
                    guard generation == legacyGeneration, !benchmarkSessionInvalidated else { throw CancellationError() }
                    let disabledIPv6 = (profile.ipv6Mode ?? "on").lowercased() == "off" && candidate.2 == "IPv6"
                    let value = disabledIPv6 ? nil : await IOSDNSRTTProbe.query(address: candidate.1)
                    try Task.checkCancellation(); try captured.requireCurrent(model: model)
                    guard generation == legacyGeneration, !benchmarkSessionInvalidated else { throw CancellationError() }
                    values.append(DNSBenchmarkResult(name: candidate.0, address: candidate.1, family: candidate.2, latencyMs: value, working: value != nil))
                }
                return values
            }
            try captured.requireCurrent(model: model)
            guard generation == legacyGeneration, !benchmarkSessionInvalidated else { throw CancellationError() }
            results = sorted(measured); legacyCapture = captured; legacyMeasuredAt = ProcessInfo.processInfo.systemUptime
            status = "UDP comparison completed on the captured device route. Results stay in this editor; choose a row and explicitly Save the DNS fields."
        } catch {
            results = []; legacyCapture = nil
            status = "DNS comparison discarded: the request failed or the captured VPN selection, session or network changed."
        }
    }

    private func cancelMeasurements() {
        nativeMeasurement.cancel()
        legacyGeneration = UUID(); benchmarkSessionInvalidated = true; legacyTask?.cancel()
        results = []; legacyCapture = nil
    }

    private func useMeasured(_ value: IOSDNSMeasurementResult) {
        do {
            let source = try nativeMeasurement.captureForEditor(model: model, result: value)
            mode = "custom"; protocolName = value.transport
            host = value.address; port = String(value.port)
            serverName = value.server_name ?? ""; path = value.path ?? "/dns-query"
            useHostnameBootstrap = false; measuredDraft = true; measuredSource = source
            status = "Measured \(value.transportLabel) choice is prepared in the editor. Disconnect, then Save DNS for the next connection."
        } catch is CancellationError {
            status = "The measured DNS choice is stale. Retest the selected path before choosing a result."
        } catch { status = error.localizedDescription }
    }

    private func useMeasuredUDP(_ value: DNSBenchmarkResult) {
        do {
            guard let legacyCapture, ProcessInfo.processInfo.systemUptime - legacyMeasuredAt < 120,
                  value.working, let milliseconds = value.latencyMs, milliseconds.isFinite, milliseconds > 0,
                  results.contains(value) else { throw CancellationError() }
            try legacyCapture.requireCurrent(model: model)
            mode = "custom"; protocolName = "udp"; host = value.address; port = "53"
            serverName = ""; path = "/dns-query"; measuredDraft = true; measuredSource = legacyCapture
            status = "Measured UDP choice is prepared in the editor. Disconnect, then Save DNS for the next connection."
        } catch { status = "Retest the captured AI-Board-VPN path before choosing this UDP result." }
    }

    private func usePreset(_ preset: IOSDNSPreset) {
        host = preset.address
        if ordinaryExternal { useHostnameBootstrap = false }
        serverName = preset.serverName
        if ["home", "fastest", "rescue"].contains(mode) {
            let tcpOnly = torExternal || ["http-connect", "https-connect"].contains(selectedProfile()?.external?.protocolName ?? "")
            mode = "custom"; protocolName = tcpOnly ? "tcp" : "udp"; port = "53"
        }
    }

    private func selectMode(_ value: String) {
        guard mode != value else { return }
        mode = value
        switch value {
        case "custom":
            if torExternal && ["udp", "h3"].contains(protocolName) { protocolName = "tcp" }
            if port.isEmpty || port == "443" || port == "853" { port = String(defaultPort(protocolName)) }
        case "rescue":
            let rescue = IOSPairedRescueHTTPS.preset
            protocolName = "https"; host = rescue.host; port = String(rescue.port)
            serverName = rescue.serverName; path = rescue.path; useHostnameBootstrap = false
        case "dot": port = "853"; if torExternal { protocolName = "tls" }
        case "doh", "doh3":
            port = "443"; if path.isEmpty { path = "/dns-query" }
            if torExternal { protocolName = value == "doh" ? "https" : "h3" }
        default: break
        }
    }
    private func defaultPort(_ value: String) -> Int { ["dot", "tls"].contains(value) ? 853 : (["doh", "doh3", "https", "h3"].contains(value) ? 443 : 53) }
    private func sorted(_ values: [DNSBenchmarkResult]) -> [DNSBenchmarkResult] {
        values.sorted {
            if $0.working != $1.working { return $0.working && !$1.working }
            let lhs = $0.latencyMs ?? .greatestFiniteMagnitude, rhs = $1.latencyMs ?? .greatestFiniteMagnitude
            if lhs != rhs { return lhs < rhs }
            return $0.name < $1.name
        }
    }
}

private enum IOSDNSRTTProbe {
    private final class ProbeState: @unchecked Sendable {
        let semaphore = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var connection: NWConnection?
        var result: Double?
        var finished = false
        var started: UInt64 = 0

        func markStarted() { lock.lock(); started = DispatchTime.now().uptimeNanoseconds; lock.unlock() }
        func finish(_ value: Double?) {
            lock.lock()
            guard !finished else { lock.unlock(); return }
            finished = true; result = value
            let connection = self.connection
            lock.unlock()
            connection?.cancel(); semaphore.signal()
        }
        func elapsedMilliseconds() -> Double? {
            lock.lock(); let start = started; lock.unlock()
            guard start > 0 else { return nil }
            return Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000.0
        }
    }

    static func query(address: String) async -> Double? {
        await Task.detached(priority: .utility) { querySync(address: address) }.value
    }

    private static func querySync(address: String) -> Double? {
        guard IPv4Address(address) != nil || IPv6Address(address) != nil,
              let port = NWEndpoint.Port(rawValue: 53) else { return nil }
        let state = ProbeState()
        let queue = DispatchQueue(label: "routervpn.dns-rtt.\(UUID().uuidString)")
        let connection = NWConnection(host: NWEndpoint.Host(address), port: port, using: .udp)
        state.connection = connection
        let id = UInt16.random(in: 1...UInt16.max)
        let query = packet(id: id)
        connection.stateUpdateHandler = { status in
            switch status {
            case .ready:
                state.markStarted()
                state.connection?.send(content: query, completion: .contentProcessed { error in
                    if error != nil { state.finish(nil); return }
                    state.connection?.receiveMessage { data, _, _, error in
                        guard error == nil, let data, validResponse(data, id: id), let elapsed = state.elapsedMilliseconds() else { state.finish(nil); return }
                        state.finish(elapsed)
                    }
                })
            case .failed, .cancelled: state.finish(nil)
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + 1.5) { state.finish(nil) }
        _ = state.semaphore.wait(timeout: .now() + 1.7)
        state.connection?.cancel()
        return state.result
    }

    private static func packet(id: UInt16) -> Data {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        for label in ["example", "com"] {
            let utf8 = Array(label.utf8); bytes.append(UInt8(utf8.count)); bytes.append(contentsOf: utf8)
        }
        bytes.append(0); bytes.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
        return Data(bytes)
    }

    private static func validResponse(_ data: Data, id: UInt16) -> Bool {
        let bytes = [UInt8](data)
        guard bytes.count >= 12,
              bytes[0] == UInt8(id >> 8), bytes[1] == UInt8(id & 0xff),
              (bytes[2] & 0x80) != 0, (bytes[3] & 0x0f) == 0 else { return false }
        return (Int(bytes[6]) << 8 | Int(bytes[7])) > 0
    }
}

// iOS DNS contract: Home/Fastest/Custom UDP/TCP/DoT/DoH/DoH3/Rescue; common
// IPv4+IPv6 primary/secondary resolvers; captured native TCP/DoT/DoH query times
// and separately labelled AI-Board-VPN device-route UDP responses. Timings remain
// editor-only and never rewrite fastest_dns_* or dns_results persistence.

import SwiftUI
import UniformTypeIdentifiers

struct RouterVPNNodeManagerSheet: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var editing: RouterProfile?
    @State private var importing = false
    @State private var exportingPrivateCapture = false
    @State private var privateCapture: IOSPrivateCaptureExport.Prepared?
    @State private var pairHost = "192.168.50.133"
    @State private var pairCode = ""
    @State private var nodeSort: IOSNodeSort = .current

    private var measuredProfiles: [RouterProfile] {
        model.allNodeProfiles.filter(IOSNodeLatencyReceipt.eligible)
    }

    private var usageDisplay: IOSNodeUsage.Display {
        IOSNodeUsage.display(model.allNodeProfiles)
    }

    private var sortedProfiles: [RouterProfile] {
        nodeSort.ordered(usageDisplay.profiles, selectedID: model.bundle?.selectedRouterID ?? "")
    }

    var body: some View {
        NavigationStack {
            List {
                Section("Add / link node data") {
                    TextField("AI Board LAN IP / hostname", text: $pairHost)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("6-digit one-time pairing code", text: $pairCode)
                        .keyboardType(.numberPad)
                    HStack {
                        Button("Pair from home LAN") {
                            let host = pairHost
                            let code = pairCode
                            pairCode = ""
                            Task { await model.linkFromLAN(host: host, code: code) }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.profileMutationBlocked)
                        Button("Import node bundle") { importing = true }
                            .buttonStyle(.bordered)
                            .disabled(model.profileMutationBlocked)
                    }
                    Text("Pairing/importing adds a node bundle to the per-node store; it does not reinstall AI-Board-VPN or overwrite another home's raw WG/Libbox assets.")
                        .font(.caption).foregroundStyle(.secondary)
                    if model.profileMutationBlocked {
                        Text("Disconnect or let the active VPN transition finish before pairing, importing, selecting, removing, or editing linked nodes.")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }

                if model.allNodeProfiles.isEmpty {
                    Section {
                        VStack(spacing: 10) {
                            Image(systemName: "point.3.connected.trianglepath.dotted")
                                .font(.system(size: 36))
                                .foregroundStyle(.secondary)
                            Text("No linked nodes").font(.headline)
                            Text("Pair a AI-Board-VPN home node or import a validated node bundle above.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                        }
                        .padding(.vertical, 18)
                        .frame(maxWidth: .infinity)
                    }
                } else {
                    Section("Node order") {
                        Picker("Sort", selection: $nodeSort) {
                            ForEach(IOSNodeSort.allCases) { sort in
                                Text(sort.rawValue).tag(sort)
                            }
                        }
                        Button("Select lowest-latency node") {
                            guard measuredProfiles.count >= 2,
                                  let best = measuredProfiles.min(by: IOSNodeLatencyReceipt.lower) else { return }
                            guard model.selectNode(best.id) else { return }
                            nodeSort = .latency
                        }
                        .disabled(measuredProfiles.count < 2 || model.profileMutationBlocked)
                        Text(measuredProfiles.count < 2 ? "Run the 50-sample latency test on at least two usable nodes before automatic lowest-latency selection." : "Saved selection uses complete source-bound 50-sample trimmed means. Saved times/networks may differ; use Fastest for a current comparison.")
                            .font(.caption).foregroundStyle(.secondary)
                        if let warning = usageDisplay.warning {
                            Text(warning).font(.caption).foregroundStyle(.orange)
                        }
                    }

                    Section("Linked nodes") {
                        ForEach(sortedProfiles) { profile in
                            nodeRow(profile)
                                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                                    Button(role: .destructive) {
                                        model.removeNode(profile.id)
                                    } label: {
                                        Label("Remove", systemImage: "trash")
                                    }
                                    .disabled(model.profileMutationBlocked)
                                }
                        }
                    }
                }

                Section("Status") {
                    Text(model.message)
                        .font(.caption)
                        .textSelection(.enabled)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("Linked Nodes")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(item: $editing) { profile in
                RouterVPNNodeMetadataEditor(profile: profile)
                    .environmentObject(model)
            }
            .sheet(isPresented: $exportingPrivateCapture, onDismiss: {
                privateCapture?.cancel()
                privateCapture = nil
            }) {
                if let privateCapture {
                    IOSPrivateCaptureExportSheet(original: privateCapture).environmentObject(model)
                }
            }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.json]) { result in
                guard !model.profileMutationBlocked else { model.message = "Disconnect or let the active VPN transition finish before importing node data."; return }
                guard case .success(let url) = result, url.startAccessingSecurityScopedResource() else {
                    if case .failure(let error) = result { model.message = "Import failed: \(error.localizedDescription)" }
                    return
                }
                defer { url.stopAccessingSecurityScopedResource() }
                do {
                    let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                    guard data.count <= 32 * 1024 * 1024 else { throw URLError(.dataLengthExceedsMaximum) }
                    try model.linkNodeBundle(data)
                } catch {
                    model.message = "Import failed: \(error.localizedDescription)"
                }
            }
        }
    }

    @ViewBuilder
    private func nodeRow(_ profile: RouterProfile) -> some View {
        // Usage display may overlay counters. Retain the exact original row
        // separately so an old action cannot adopt a same-ID replacement.
        let exportSource = model.allNodeProfiles.first(where: { $0.id == profile.id })
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack {
                        Text(profile.name.isEmpty ? profile.id : profile.name).font(.headline)
                        if profile.id == model.bundle?.selectedRouterID {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(.blue)
                        }
                    }
                    Text(profile.normalizedNodeKind == "external" ? "External • \(profile.external?.protocolName ?? "unknown")" : "AI-Board-VPN")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Edit") { editing = model.allNodeProfiles.first(where: { $0.id == profile.id }) }
                    .buttonStyle(.borderless)
                    .disabled(model.profileMutationBlocked)
            }

            Text(model.nodeRuntimeSummary(profile))
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(profile.endpoint.isEmpty ? "No endpoint" : profile.endpoint)
                .font(.caption2.monospaced())
                .textSelection(.enabled)

            if let location = profile.location, !location.isEmpty {
                Text(location).font(.caption2).foregroundStyle(.secondary)
            }
            if let median = profile.latencyMedianMs {
                Text(String(format: "Latency median %.1f ms", median))
                    .font(.caption2).foregroundStyle(.secondary)
            }
            Text("Used \(max(0, profile.useCount ?? 0)) times")
                .font(.caption2).foregroundStyle(.secondary)
            if let lastUsed = profile.lastUsedAt, !lastUsed.isEmpty {
                Text("Last used: \(lastUsed)")
                    .font(.caption2).foregroundStyle(.secondary)
            }
            if profile.normalizedNodeKind == "external", let expected = profile.external?.expectedPublicIP, !expected.isEmpty {
                Text("Expected public exit: \(expected)")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            if let exportSource, IOSImportedShadowsocksSource.eligibleLiteral(exportSource) {
                Button("Export private capture…") {
                    guard !model.profileMutationBlocked, privateCapture == nil else { return }
                    do {
                        privateCapture = try IOSPrivateCaptureExport.prepare(profile: exportSource)
                        exportingPrivateCapture = true
                    } catch {
                        model.message = "A private capture requires one saved literal Shadowsocks 2022 node with Start Layer Off. Reopen the saved node and try again."
                    }
                }
                .buttonStyle(.bordered)
                .disabled(model.profileMutationBlocked || privateCapture != nil)
            }

            HStack {
                Button(profile.id == model.bundle?.selectedRouterID ? "Selected" : "Select") {
                    model.selectNode(profile.id)
                }
                .buttonStyle(.bordered)
                .disabled(profile.id == model.bundle?.selectedRouterID || model.profileMutationBlocked)

                if profile.normalizedNodeKind == "external" {
                    Button("Connect external") {
                        guard model.selectNode(profile.id) else { return }
                        Task { await model.connectSelectedExternal(nodeID: profile.id) }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.profileMutationBlocked || !["wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "shadowsocks", "hysteria2", "openvpn", "tor", "tor-bridge"].contains(profile.external?.protocolName.lowercased() ?? ""))
                }
            }
        }
        .padding(.vertical, 4)
    }
}

private struct RouterVPNNodeMetadataEditor: View {
    @EnvironmentObject var model: RouterVPNModel
    @Environment(\.dismiss) private var dismiss
    let profile: RouterProfile
    @State private var name: String
    @State private var location: String
    @State private var latitude: String
    @State private var longitude: String
    @State private var responseProbeURL: String
    @State private var responseProbeServerName: String
    @State private var exitStartLayer: String
    @State private var exitLayerAPI: String
    @State private var exitLayerPort: String
    @State private var exitLayerKey: String
    @State private var serverPeerJSON: String
    @State private var openVPNPairingJSON: String
    @State private var openVPNResponseProbesJSON: String
    @State private var openVPNStartLayersJSON: String
    @State private var errorText = ""

    init(profile: RouterProfile) {
        self.profile = profile
        _name = State(initialValue: profile.name)
        _location = State(initialValue: profile.location ?? "")
        _latitude = State(initialValue: profile.latitude.map { String(format: "%.8f", $0) } ?? "")
        _longitude = State(initialValue: profile.longitude.map { String(format: "%.8f", $0) } ?? "")
        _responseProbeURL = State(initialValue: profile.external?.responseProbe?.url ?? "")
        _responseProbeServerName = State(initialValue: profile.external?.responseProbe?.serverName ?? "")
        _exitStartLayer = State(initialValue: profile.startLayer ?? "off")
        _exitLayerAPI = State(initialValue: profile.external?.startLayer?.api ?? "")
        _exitLayerPort = State(initialValue: profile.external?.startLayer.map { String($0.transport.serverPort) } ?? "")
        _exitLayerKey = State(initialValue: profile.external?.startLayer?.transport.password ?? "")
        _serverPeerJSON = State(initialValue: IOSExternalExecution.serverPeerText(profile.external?.serverPeer))
        _openVPNPairingJSON = State(initialValue: IOSExternalExecution.openVPNPairingText(profile.external?.openVPNPairing))
        _openVPNResponseProbesJSON = State(initialValue: IOSExternalExecution.openVPNResponseProbesText(profile.external?.openVPNResponseProbes))
        _openVPNStartLayersJSON = State(initialValue: IOSExternalExecution.openVPNStartLayersText(profile.external?.openVPNStartLayers))
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Local display metadata") {
                    TextField("Name", text: $name)
                    TextField("Location label", text: $location)
                    TextField("Latitude", text: $latitude)
                        .keyboardType(.numbersAndPunctuation)
                    TextField("Longitude", text: $longitude)
                        .keyboardType(.numbersAndPunctuation)
                    Text("Coordinates are optional. AI-Board-VPN never invents or geocodes missing node locations.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Section("Runtime identity") {
                    LabeledContent("Kind", value: profile.normalizedNodeKind)
                    LabeledContent("Endpoint", value: profile.endpoint)
                    if profile.normalizedNodeKind == "external" {
                        LabeledContent("Protocol", value: profile.external?.protocolName ?? "unknown")
                        LabeledContent("Expected exit", value: profile.external?.expectedPublicIP ?? "missing")
                    }
                    Text("Re-import a validated node profile to change its protocol, primary credentials or expected public exit.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if profile.normalizedNodeKind == "external", ExternalNodeConfig.serverExecutionProtocols.contains(profile.external?.protocolName ?? "") {
                    if ExternalNodeConfig.packetProtocols.contains(profile.external?.protocolName ?? "") {
                        Section("Server / Compare peer") {
                            TextEditor(text: $serverPeerJSON).font(.system(.caption, design: .monospaced)).frame(minHeight: 110)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .accessibilityLabel("Provisioned server peer public descriptor JSON")
                            Text("Use the independently provisioned server client's public_key, addresses, mtu and optional persistent_keepalive_interval. Its identity and assigned addresses must differ from this device's peer. Server private keys stay on the AI-Board-VPN entry. Choose Local before removing this descriptor.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if profile.external?.protocolName == "openvpn" {
                        Section("Private OpenVPN Server pairing") {
                            TextEditor(text: $openVPNPairingJSON).font(.system(.caption, design: .monospaced)).frame(minHeight: 140)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .accessibilityLabel("Private OpenVPN pairing JSON")
                            Text("Use this device's private pairing package with its dedicated authentication key and the server descriptor. Server provider and authentication secrets remain on the Router entry. Choose Local before removing this pairing.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Section("Exit Start Layer") {
                        Picker("Encryption and whitening", selection: $exitStartLayer) {
                            Text("Off").tag("off")
                            Text("AES-256-GCM").tag("aes-256-gcm")
                            Text("AES-256-GCM + XOR whitening").tag("aes-256-gcm+xor-whitening")
                        }
                        if exitStartLayer != "off" {
                            TextField("Provisioned private service API URL", text: $exitLayerAPI).textInputAutocapitalization(.never).autocorrectionDisabled()
                            TextField("Provisioned AES port", text: $exitLayerPort).keyboardType(.numberPad)
                            SecureField("Provisioned AES-256-GCM key", text: $exitLayerKey)
                        }
                        Text("These settings must match the layer provisioned on this same server. The key remains in this private node. Turning the layer Off removes its provisioned settings from the node.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Section("Server / Compare response measurement") {
                        TextField("HTTPS URL on the saved server IP", text: $responseProbeURL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        TextField("Certificate server name (optional)", text: $responseProbeServerName).textInputAutocapitalization(.never).autocorrectionDisabled()
                        Text("The HTTPS URL must use this node's exact server IP. The optional name verifies its TLS certificate. Leave both blank for Local only; switch the saved graph to Local before removing its response endpoint.")
                            .font(.caption).foregroundStyle(.secondary)
                        if profile.external?.protocolName == "openvpn" {
                            TextEditor(text: $openVPNResponseProbesJSON).font(.system(.caption, design: .monospaced)).frame(minHeight: 120)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .accessibilityLabel("Private OpenVPN remote response endpoints JSON")
                            Text("A profile with multiple remote IPs needs one HTTPS response endpoint for every remote IP. Use the private map supplied with the node; leave the single URL and certificate fields blank. Exit encryption uses the per-remote layer map below. Choose Local before removing this map from a Server or Compare graph.")
                                .font(.caption).foregroundStyle(.secondary)
                            TextEditor(text: $openVPNStartLayersJSON).font(.system(.caption, design: .monospaced)).frame(minHeight: 140)
                                .textInputAutocapitalization(.never).autocorrectionDisabled()
                                .accessibilityLabel("Private OpenVPN per-remote Start Layer map JSON")
                            Text("Select AES or AES + XOR above and supply every original remote IP's provisioned mode, api and transport. All entries must match the selected mode. Keep the single-service API, port and key fields empty. Clear this map to turn the layer Off; keys remain private with the linked node.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                if !errorText.isEmpty { Text(errorText).font(.caption).foregroundStyle(.orange) }
            }
            .navigationTitle("Edit Node")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        guard !model.profileMutationBlocked else { model.message = "Disconnect or let the active VPN transition finish before editing node metadata."; return }
                        let external = profile.normalizedNodeKind == "external" && ExternalNodeConfig.serverExecutionProtocols.contains(profile.external?.protocolName ?? "") ? profile.external : nil
                        if model.updateNodeMetadata(id: profile.id, name: name, location: location, latitudeText: latitude, longitudeText: longitude,
                            expectedExternal: external, responseProbeURL: external == nil ? "" : responseProbeURL,
                            responseProbeServerName: external == nil ? "" : responseProbeServerName,
                            expectedStartLayer: profile.startLayer ?? "off", exitStartLayer: external == nil ? nil : exitStartLayer,
                            exitLayerAPI: external != nil && exitStartLayer != "off" ? exitLayerAPI : "",
                            exitLayerPort: external != nil && exitStartLayer != "off" ? (Int(exitLayerPort) ?? 0) : 0,
                            exitLayerKey: external != nil && exitStartLayer != "off" ? exitLayerKey : "",
                            serverPeerJSON: ExternalNodeConfig.packetProtocols.contains(external?.protocolName ?? "") ? serverPeerJSON : nil,
                            openVPNPairingJSON: external?.protocolName == "openvpn" ? openVPNPairingJSON : nil,
                            openVPNResponseProbesJSON: external?.protocolName == "openvpn" ? openVPNResponseProbesJSON : nil,
                            openVPNStartLayersJSON: external?.protocolName == "openvpn" ? openVPNStartLayersJSON : nil) { dismiss() }
                        else { errorText = model.message }
                    }
                    .disabled(model.profileMutationBlocked)
                }
            }
        }
    }
}

import AppKit
import Foundation

private let macConnectionModeKey = "routervpn.unified.selected-mode.v1"
private let macConnectionCustomPresetsKey = "routervpn.unified.custom-presets.v1"
private let macConnectionMultihopEnabledKey = "routervpn.unified.multihop-enabled.v1"

private struct RouterVPNProfileSettingsPayloadV2: Codable {
    var profileID: String
    var profileToken: String
    var homeLANAccess: Bool
    var killSwitchPolicy: String
    var ipv6Mode: String
    var startupMode: String
    var autoConnect: Bool
    var autoRequireEncrypted: Bool
    var autoRequireObfuscation: Bool
    var autoRequirePQ: Bool?
    var dnsParallel: Bool?
    var dnsUpstreams: [MacDNSUpstream]?
    var splitMode: String?
    var splitApps: [String]?
    var baseTunnel: String
    var baseFallback: Bool
    var startLayer: String
    var mtuPolicy: String
    var manualMTU: Int?
    var effectiveMTU: Int?
    var effectiveMTUSource: String?
    var daitaEnabled: Bool
    var jumboTUN: Bool
    var socksEnabled: Bool

    static let unavailableDefaults = RouterVPNProfileSettingsPayloadV2(
        profileID: "", profileToken: "", homeLANAccess: false, killSwitchPolicy: "off", ipv6Mode: "on", startupMode: "smart-auto",
        autoConnect: false, autoRequireEncrypted: false, autoRequireObfuscation: false,
        baseTunnel: "auto", baseFallback: true, startLayer: "off", mtuPolicy: "auto", manualMTU: nil,
        effectiveMTU: nil, effectiveMTUSource: nil, daitaEnabled: false, jumboTUN: false, socksEnabled: false
    )

    enum CodingKeys: String, CodingKey {
        case profileID = "profile_id", profileToken = "profile_token"
        case homeLANAccess = "home_lan_access"
        case killSwitchPolicy = "kill_switch_policy"
        case ipv6Mode = "ipv6_mode"
        case startupMode = "startup_mode"
        case autoConnect = "auto_connect"
        case autoRequireEncrypted = "auto_require_encrypted"
        case autoRequireObfuscation = "auto_require_obfuscation"
        case autoRequirePQ = "auto_require_pq", dnsParallel = "dns_parallel", dnsUpstreams = "dns_upstreams"
        case splitMode = "split_tunnel_mode", splitApps = "split_tunnel_apps"
        case baseTunnel = "base_tunnel"
        case baseFallback = "base_fallback"
        case startLayer = "start_layer"
        case mtuPolicy = "mtu_policy"
        case manualMTU = "manual_mtu"
        case effectiveMTU = "effective_mtu"
        case effectiveMTUSource = "effective_mtu_source"
        case daitaEnabled = "daita_enabled"
        case jumboTUN = "jumbo_tun"
        case socksEnabled = "socks_enabled"
    }
}

private struct MacProfileStartupSettings: Decodable, Sendable {
    let profileID: String
    let profileToken: String
    let nodeKind: String
    let startupMode: String
    let autoConnect: Bool

    enum CodingKeys: String, CodingKey {
        case profileID = "profile_id", profileToken = "profile_token", nodeKind = "node_kind"
        case startupMode = "startup_mode", autoConnect = "auto_connect"
    }

    func saveData(startupMode: String, autoConnect: Bool) throws -> Data {
        guard !profileID.isEmpty, !profileToken.isEmpty else {
            throw NSError(domain: "RouterVPN.Settings", code: 3, userInfo: [NSLocalizedDescriptionKey: "Reopen Settings to capture the selected node."])
        }
        let displayedStartup = self.startupMode == "smart-auto" ? "auto" : self.startupMode
        let savedStartup = startupMode == displayedStartup ? self.startupMode : startupMode
        return try JSONSerialization.data(withJSONObject: [
            "profile_id": profileID, "profile_token": profileToken,
            "startup_mode": savedStartup, "auto_connect": autoConnect
        ])
    }
}

struct MacProfileProtectionSettings: Decodable, Sendable {
    let profileID: String
    let profileToken: String
    let killSwitchPolicy: String

    enum CodingKeys: String, CodingKey {
        case profileID = "profile_id", profileToken = "profile_token"
        case killSwitchPolicy = "kill_switch_policy"
    }

    func saveData(displayedProfileID: String, enabled: Bool) throws -> Data {
        guard !displayedProfileID.isEmpty, profileID == displayedProfileID, !profileToken.isEmpty else {
            throw NSError(domain: "RouterVPN.Settings", code: 4, userInfo: [NSLocalizedDescriptionKey: "The selected node changed. Refresh before changing protection."])
        }
        return try JSONSerialization.data(withJSONObject: [
            "profile_id": profileID, "profile_token": profileToken,
            "kill_switch_policy": enabled ? "on-connect" : "off"
        ])
    }
}

func macCurrentConnectionModeSnapshot() throws -> (mode: String, layers: [String], transports: [String]) {
    let mode = UserDefaults.standard.string(forKey: macConnectionModeKey) ?? "smart-auto"
    guard let name = macCustomPresetName(in: mode) else { return (mode, [], []) }
    let presets = try MacConnectionCustomPreset.catalog(UserDefaults.standard.data(forKey: macConnectionCustomPresetsKey))
    guard let index = try MacConnectionCustomPreset.target(name, in: presets), (!presets[index].layers.isEmpty || !presets[index].transports.isEmpty) else {
        throw RouterVPNOrderedNodes.issue("Select the original CUSTOM preset with its saved layers or ordered complete transports before saving the profile.")
    }
    return (mode, presets[index].layers, presets[index].transports)
}

private func macMutationBusy(_ api: ProductAPI) -> Bool {
    if MacViaEntryCandidateReservation.shared.active { return true }
    do {
        try MacProfileDeviceSettings.requireIdle(api.request("/api/status", timeout: 4))
        return false
    } catch {
        return true
    }
}

private final class MacSplitAppPicker: NSObject {
    let apps: NSTextView
    init(_ apps: NSTextView) { self.apps = apps }
    @objc func choose() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedFileTypes = ["app"]
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        var paths = apps.string.split(whereSeparator: \.isNewline).map(String.init)
        for url in panel.urls {
            let path = url.resolvingSymlinksInPath().standardizedFileURL.path
            if !paths.contains(path) { paths.append(path) }
        }
        apps.string = paths.joined(separator: "\n")
    }
}

private final class MacDevicePolicyControls: NSObject {
    let mtu: NSPopUpButton
    let manual: NSTextField
    let startup: NSPopUpButton
    let automatic: NSButton
    let commonEditable: Bool
    let startupEditable: Bool

    init(mtu: NSPopUpButton, manual: NSTextField, startup: NSPopUpButton, automatic: NSButton,
         commonEditable: Bool, startupEditable: Bool) {
        self.mtu = mtu; self.manual = manual; self.startup = startup; self.automatic = automatic
        self.commonEditable = commonEditable; self.startupEditable = startupEditable
        super.init()
        mtu.target = self; mtu.action = #selector(update)
        startup.target = self; startup.action = #selector(update)
        update()
    }

    @objc func update() {
        manual.isEnabled = commonEditable && mtu.selectedItem?.representedObject as? String == "manual"
        let stayDisconnected = startup.selectedItem?.representedObject as? String == "manual"
        if stayDisconnected { automatic.state = .off }
        automatic.isEnabled = startupEditable && !stayDisconnected
    }
}

private final class MacConnectionProfileControls: NSObject {
    private let api: ProductAPI
    private weak var owner: ProductWindowController?
    let root = NSStackView()
    private let name = NSTextField(string: "")
    private let popup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let status = NSTextField(wrappingLabelWithString: "")
    private var mutationButtons: [NSButton] = []

    init(api: ProductAPI, owner: ProductWindowController) {
        self.api = api
        self.owner = owner
        super.init()
        build()
        refresh()
    }

    private func build() {
        root.orientation = .vertical; root.spacing = 6
        let separator = NSBox(); separator.boxType = .separator; root.addArrangedSubview(separator)
        let title = NSTextField(labelWithString: "Connection profiles"); title.font = .systemFont(ofSize: 15, weight: .semibold); root.addArrangedSubview(title)
        let note = NSTextField(wrappingLabelWithString: "Save/load the selected node plus current Mode/CUSTOM layers, DNS, kill switch, IPv6, WG/AWG base/fallback, authenticated Start Layer, AUTO encryption/obfuscation requirements, MTU and multihop choices. Node keys, API tokens and external credentials stay only in the linked node store and are never duplicated here.")
        note.font = .systemFont(ofSize: 11); note.textColor = .secondaryLabelColor; root.addArrangedSubview(note)
        name.placeholderString = "Profile name"; root.addArrangedSubview(name); root.addArrangedSubview(popup)
        let row = NSStackView(); row.orientation = .horizontal; row.spacing = 6
        for (label, action) in [("Add", #selector(addProfile)), ("Load", #selector(loadProfile)), ("Update", #selector(updateProfile)), ("Delete", #selector(deleteProfile)), ("Refresh", #selector(refreshAction))] {
            let button = NSButton(title: label, target: self, action: action); button.bezelStyle = .rounded; row.addArrangedSubview(button)
            if label != "Refresh" { mutationButtons.append(button) }
        }
        root.addArrangedSubview(row)
        status.font = .systemFont(ofSize: 11); status.textColor = .secondaryLabelColor; root.addArrangedSubview(status)
        popup.target = self; popup.action = #selector(selectionChanged)
    }

    private func mutationBusy() -> Bool { macMutationBusy(api) }

    @discardableResult private func syncMutationState() -> Bool {
        let busy = mutationBusy()
        name.isEnabled = !busy
        popup.isEnabled = !busy
        mutationButtons.forEach { $0.isEnabled = !busy }
        if busy { status.stringValue = "Disconnect AI-Board-VPN or let the active transition finish before Add / Load / Update / Delete. Refresh remains available." }
        return busy
    }

    private func requireIdle(_ action: String) throws {
        if syncMutationState() {
            throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 3, userInfo: [NSLocalizedDescriptionKey: "Disconnect AI-Board-VPN before \(action)."])
        }
    }

    @objc private func selectionChanged() {
        if let value = popup.selectedItem?.representedObject as? [String: String] { name.stringValue = value["name"] ?? "" }
    }

    @objc private func refreshAction() { refresh() }

    private func refresh() {
        do {
            let rootJSON = try api.json("/api/connection-profiles", timeout: 5) as? [String: Any] ?? [:]
            let profiles = rootJSON["profiles"] as? [[String: Any]] ?? []
            popup.removeAllItems()
            for profile in profiles {
                let id = profile["id"] as? String ?? ""; guard !id.isEmpty else { continue }
                let profileName = profile["name"] as? String ?? id
                let mode = profile["mode"] as? String ?? "smart-auto"
                let node = profile["node_id"] as? String ?? ""
                let prefs = profile["preferences"] as? [String: Any]
                let encrypted = prefs?["auto_require_encrypted"] as? Bool ?? false
                let obfuscated = prefs?["auto_require_obfuscation"] as? Bool ?? false
                let requirements = prefs == nil ? "AUTO n/a" : encrypted && obfuscated ? "AUTO Encrypted+Obfuscation" : encrypted ? "AUTO Encrypted" : obfuscated ? "AUTO Obfuscation" : "AUTO Off"
                popup.addItem(withTitle: "\(profileName) • \(mode) • \(node) • \(requirements)")
                popup.lastItem?.representedObject = ["id": id, "name": profileName, "mode": mode]
            }
            if popup.numberOfItems > 0 { popup.selectItem(at: 0); selectionChanged() }
            status.stringValue = "\(popup.numberOfItems) saved connection profile(s)."
            _ = syncMutationState()
        } catch {
            status.stringValue = "Profile refresh failed: \(error.localizedDescription)"
            _ = syncMutationState()
        }
    }

    private func selectedID() throws -> String {
        guard let value = popup.selectedItem?.representedObject as? [String: String], let id = value["id"], !id.isEmpty else {
            throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 1, userInfo: [NSLocalizedDescriptionKey: "Select a saved connection profile first."])
        }
        return id
    }

    private func currentMultihopSnapshot() throws -> (enabled: Bool, entry: String, exit: String, exitMode: String, execution: String, entryMode: String) {
        let enabled = UserDefaults.standard.bool(forKey: macConnectionMultihopEnabledKey)
        guard let owner else {
            throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 6, userInfo: [NSLocalizedDescriptionKey: "Reopen Settings from the current AI-Board-VPN window."])
        }
        try owner.requireMutationIdle("saving a connection profile")
        try owner.requireResolvedConnectionProfileSelection()
        guard enabled else { return (false, "", "", "", "", "") }
        let entryIndex = owner.multihopEntryPopup.indexOfSelectedItem
        let exitIndex = owner.multihopExitPopup.indexOfSelectedItem
        guard entryIndex >= 0, exitIndex >= 0,
              entryIndex < owner.multihopNodeIDs.count, exitIndex < owner.multihopNodeIDs.count else {
            throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 4, userInfo: [NSLocalizedDescriptionKey: "Multihop is enabled but entry/exit selection is incomplete."])
        }
        let entry = owner.multihopNodeIDs[entryIndex]
        let exit = owner.multihopNodeIDs[exitIndex]
        guard entry != exit else {
            throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 5, userInfo: [NSLocalizedDescriptionKey: "Multihop entry and exit nodes must be different."])
        }
        let exitMode = try RouterVPNNodeExitModes.require(index: owner.multihopExitModePopup.indexOfSelectedItem)
        let entryMode = try RouterVPNNodeEntryModes.require(index: owner.multihopEntryModePopup.indexOfSelectedItem)
        return (true, entry, exit, exitMode, owner.multihopExecutionChoice(), entryMode)
    }

    private func write(path: String, updating: Bool) throws -> [String: Any] {
        try requireIdle(updating ? "updating a connection profile" : "adding a connection profile")
        let clean = name.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 2, userInfo: [NSLocalizedDescriptionKey: "Enter a profile name."]) }
        guard let owner else { throw RouterVPNOrderedNodes.issue("Reopen Settings from the current AI-Board-VPN window.") }
        let selection = owner.captureConnectionProfileSelection()
        let external = owner.profiles.first(where: { $0["id"] as? String == selection.selectedNodeID })?["node_kind"] as? String == "external"
        if external || (selection.multihopEnabled && !selection.orderedNodes.isEmpty) {
            let body = try owner.connectionProfileSnapshot(name: clean, id: updating ? try selectedID() : nil)
            return try owner.connectionProfilePOST(path, body: body, transport: api)
        }
        let hops = try currentMultihopSnapshot()
        let snapshot = try macCurrentConnectionModeSnapshot()
        var body: [String: Any] = [
            "name": clean, "mode": snapshot.mode, "custom_layers": snapshot.layers, "custom_transports": snapshot.transports,
            "multihop_enabled": hops.enabled, "multihop_entry_id": hops.entry,
            "multihop_exit_id": hops.exit, "multihop_exit_mode": hops.exitMode, "multihop_execution": hops.execution, "multihop_entry_mode": hops.entryMode
        ]
        if updating { body["id"] = try selectedID() }
        return try owner.connectionProfilePOST(path, body: body, transport: api)
    }

    @objc private func addProfile() {
        do { let root = try write(path: "/api/connection-profile/setup/save", updating: false); let p = root["profile"] as? [String: Any]; status.stringValue = "Added \(p?["name"] as? String ?? "profile")."; refresh() }
        catch { status.stringValue = "Add failed: \(error.localizedDescription)" }
    }

    @objc private func updateProfile() {
        do { let root = try write(path: "/api/connection-profile/setup/update", updating: true); let p = root["profile"] as? [String: Any]; status.stringValue = "Updated \(p?["name"] as? String ?? "profile")."; refresh() }
        catch { status.stringValue = "Update failed: \(error.localizedDescription)" }
    }

    @objc private func loadProfile() {
        do {
            try owner?.recoverCoordinatedProfileLoad()
            try requireIdle("loading a connection profile")
            let id = try selectedID()
            guard let owner else {
                throw NSError(domain: "RouterVPN.ConnectionProfiles", code: 6, userInfo: [NSLocalizedDescriptionKey: "Reopen Settings from the current AI-Board-VPN window."])
            }
            try owner.requireMutationIdle("loading a connection profile")
            guard let displayed = popup.selectedItem?.representedObject as? [String: String], let mode = displayed["mode"] else {
                throw RouterVPNOrderedNodes.issue("Refresh the profile list before loading its saved mode.")
            }
            let rootJSON = try owner.connectionProfilePOST("/api/connection-profile/setup/load", body: ["id": id, "expected_mode": mode], transport: api)
            // The coordinated Load already persisted and verified the native path and mode.
            let loaded = rootJSON["profile"] as? [String: Any]
            status.stringValue = "Loaded \(loaded?["name"] as? String ?? "profile") • node \(rootJSON["selected_node_id"] as? String ?? "") • mode \(rootJSON["mode"] as? String ?? "smart-auto") • exact multihop graph restored."
            owner.refreshAll(); owner.refreshUnifiedModeMenu(preferred: rootJSON["mode"] as? String); owner.refreshUnifiedChrome(); owner.refreshUnifiedTelemetry()
        } catch { status.stringValue = "Load failed: \(error.localizedDescription)" }
    }

    @objc private func deleteProfile() {
        do { try requireIdle("deleting a connection profile"); _ = try api.request("/api/connection-profile/setup/delete", method: "POST", body: ["id": try selectedID()], timeout: 10); status.stringValue = "Deleted saved connection profile."; refresh() }
        catch { status.stringValue = "Delete failed: \(error.localizedDescription)" }
    }
}

extension ProductWindowController {
    @objc func editDeviceWideMTU() {
        struct Policy: Decodable {
            let token: String, fixed_mtu: Int, editable: Bool
            func validate() throws {
                guard token.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                      fixed_mtu == 0 || (1280...9000).contains(fixed_mtu) else {
                    throw RouterVPNOrderedNodes.issue("The device MTU capture is invalid. Reopen Settings.")
                }
            }
        }
        do {
            let current = try JSONDecoder().decode(Policy.self, from: api.request("/api/device/mtu", timeout: 5))
            try current.validate()
            let editor = NSAlert()
            editor.messageText = "MTU for this device"
            editor.informativeText = current.editable ? "Use each configuration’s MTU and Retest, or fix the client interface MTU for all connections on this device." : "Disconnect before changing the device MTU."
            let scope = NSPopUpButton(frame: .zero, pullsDown: false)
            scope.addItems(withTitles: ["Use each configuration’s MTU", "Fixed for all connections"])
            scope.selectItem(at: current.fixed_mtu == 0 ? 0 : 1)
            let value = NSTextField(string: current.fixed_mtu == 0 ? "" : String(current.fixed_mtu))
            value.placeholderString = "Fixed MTU in bytes (1280–9000)"
            let stack = NSStackView(views: [scope, value]); stack.orientation = .vertical
            stack.frame = NSRect(x: 0, y: 0, width: 310, height: 58)
            editor.accessoryView = stack
            if current.editable { editor.addButton(withTitle: "Save device MTU"); editor.addButton(withTitle: "Cancel") }
            else { scope.isEnabled = false; value.isEnabled = false; editor.addButton(withTitle: "Close") }
            guard editor.runModal() == .alertFirstButtonReturn, current.editable else { return }
            var wanted = 0
            if scope.indexOfSelectedItem == 1 {
                let text = value.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let mtu = Int(text), String(mtu) == text, (1280...9000).contains(mtu) else {
                    throw RouterVPNOrderedNodes.issue("Enter an MTU from 1280 through 9000 bytes.")
                }
                wanted = mtu
            }
            let reply = try JSONDecoder().decode(Policy.self, from: api.request("/api/device/mtu", method: "POST",
                body: ["token": current.token, "fixed_mtu": wanted], timeout: 8))
            try reply.validate()
            guard reply.fixed_mtu == wanted, reply.token != current.token else {
                throw RouterVPNOrderedNodes.issue("The controller did not confirm the device MTU change.")
            }
            let receipt = NSAlert(); receipt.messageText = wanted == 0 ? "Using each configuration’s MTU" : "Device MTU set to \(wanted) bytes"
            receipt.informativeText = "This preference applies to the next connection."; receipt.runModal()
        } catch { let alert = NSAlert(error: error); alert.runModal() }
    }

    @objc func editProfileSettings() {
        let displayedProfileID = routerPopup.selectedItem?.representedObject as? String ?? ""
        let displayedNodeKind = (profiles.first(where: { ($0["id"] as? String) == displayedProfileID })?["node_kind"] as? String ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        asyncAction {
            // Route by the node the user opened. A changed controller selection
            // cannot turn an external edit into the Router-only settings path.
            let data: Data? = displayedNodeKind == "router-vpn" ? (try? self.api.request("/api/profile/settings", timeout: 5)) : nil
            let decoded = data.flatMap { try? JSONDecoder().decode(RouterVPNProfileSettingsPayloadV2.self, from: $0) }
            let capabilities = data.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
            let supportsNodeSettings = !displayedProfileID.isEmpty && decoded?.profileID == displayedProfileID &&
                MacProfileDeviceSettings.validToken(decoded?.profileToken ?? "")
            let deviceData: Data? = displayedNodeKind == "external" ? (try? self.api.request("/api/profile/device", timeout: 5)) : nil
            let capturedDevice = deviceData.flatMap { try? MacProfileDeviceSettings.capture($0, displayedProfileID: displayedProfileID) }
            let supportsDeviceSettings = capturedDevice?.devicePolicySupported == true
            let supportsSplit = capabilities?["split_tunnel_supported"] as? Bool == true || capturedDevice?.splitSupported == true
            let supportsDNS = capabilities?["dns_parallel_supported"] as? Bool == true || capturedDevice?.dnsParallelSupported == true
            let supportsCommonSettings = supportsNodeSettings || supportsDeviceSettings
            // Unsupported protocols retain their separate startup transaction.
            // Its source token is different from the device-plus-entry token.
            let startupData: Data? = displayedNodeKind == "external" && !supportsDeviceSettings ? (try? self.api.request("/api/profile/startup", timeout: 5)) : nil
            let capturedStartup = startupData.flatMap { try? JSONDecoder().decode(MacProfileStartupSettings.self, from: $0) }
            let externalStartup = capturedStartup?.nodeKind == "external" && capturedStartup?.profileID == displayedProfileID &&
                MacProfileDeviceSettings.validToken(capturedStartup?.profileToken ?? "") &&
                ["auto", "smart-auto", "last", "manual"].contains(capturedStartup?.startupMode ?? "") ? capturedStartup : nil
            let supportsStartupSettings = supportsCommonSettings || externalStartup != nil
            let importedSettings = supportsDeviceSettings || externalStartup != nil
            let settingsMutationBusy = macMutationBusy(self.api)
            var settings = supportsNodeSettings ? (decoded ?? .unavailableDefaults) : .unavailableDefaults
            if let capturedDevice {
                settings.homeLANAccess = capturedDevice.homeLANAccess
                settings.killSwitchPolicy = capturedDevice.killSwitchPolicy
                settings.ipv6Mode = capturedDevice.ipv6Mode
                settings.mtuPolicy = capturedDevice.mtuPolicy
                settings.manualMTU = capturedDevice.manualMTU
                settings.dnsParallel = capturedDevice.dnsParallel
                settings.dnsUpstreams = capturedDevice.dnsUpstreams
                settings.splitMode = capturedDevice.splitMode
                settings.splitApps = capturedDevice.splitApps
                settings.jumboTUN = capturedDevice.jumboTUN ?? false
                settings.daitaEnabled = capturedDevice.daitaEnabled ?? false
                settings.effectiveMTU = capturedDevice.effectiveMTU
                settings.effectiveMTUSource = capturedDevice.mtuSource
                if supportsDeviceSettings {
                    settings.startupMode = capturedDevice.displayedStartup
                    settings.autoConnect = capturedDevice.autoConnect
                }
            }
            if let externalStartup {
                settings.startupMode = externalStartup.startupMode == "smart-auto" ? "auto" : externalStartup.startupMode
                settings.autoConnect = externalStartup.autoConnect
            }
            let semaphore = DispatchSemaphore(value: 0)
            var save = false
            var validationError = ""
            var deviceEdits: MacProfileDeviceSettings.Edits?

            DispatchQueue.main.async {
                defer { semaphore.signal() }
                guard (self.routerPopup.selectedItem?.representedObject as? String ?? "") == displayedProfileID else {
                    validationError = "The selected node changed while Settings loaded. Reopen Settings."; return
                }
                let alert = NSAlert()
                alert.messageText = "Settings"
                if supportsStartupSettings && settingsMutationBusy {
                    alert.informativeText = "Disconnect AI-Board-VPN or let the active transition finish before editing persistent node settings. Saved values are preferences, not runtime proof."
                } else {
                    alert.informativeText = supportsNodeSettings
                        ? "Selected Router node • persistent defaults for the next connection. Unsupported runtime features stay unavailable; saved values are not runtime proof."
                        : supportsDeviceSettings
                            ? capturedDevice?.note ?? "Common device and startup settings for the captured imported node. DNS, independent entry policy, credentials and saved graph are retained. Fixed MTU is a requested interface value."
                            : externalStartup != nil
                                ? "Startup for the selected imported node. Saved connection uses its protocol and hop settings. Last keeps a still-valid proved Local/Server choice. \(capturedDevice?.devicePolicyReason ?? "Common device settings are unavailable for this runtime.")"
                                : "Node settings are unavailable. Connection-profile Add / Load / Update / Delete remains available."
                }
                alert.addButton(withTitle: supportsStartupSettings ? "Save" : "Close")
                alert.addButton(withTitle: "Cancel")

                let form = NSStackView()
                form.orientation = .vertical
                form.spacing = 8
                form.frame = NSRect(x: 0, y: 0, width: 570, height: 800)

                func popup(_ title: String, values: [(String,String)], selected: String) -> NSPopUpButton {
                    let row = NSStackView(); row.orientation = .horizontal; row.spacing = 8
                    let label = NSTextField(labelWithString: title); label.frame.size.width = 190
                    let p = NSPopUpButton()
                    for item in values { p.addItem(withTitle: item.0); p.lastItem?.representedObject = item.1 }
                    if let idx = values.firstIndex(where: { $0.1 == selected }) { p.selectItem(at: idx) }
                    row.addArrangedSubview(label); row.addArrangedSubview(p); form.addArrangedSubview(row); return p
                }
                func check(_ title: String, value: Bool) -> NSButton {
                    let b = NSButton(checkboxWithTitle: title, target: nil, action: nil); b.state = value ? .on : .off; form.addArrangedSubview(b); return b
                }

                let lan = check("Allow home LAN access", value: settings.homeLANAccess)
                let kill = popup("Kill switch", values: [("Off","off"),("On connect","on-connect"),("Always / strict","always")], selected: settings.killSwitchPolicy)
                let ipv6 = popup("IPv6", values: [("On — default","on"),("Auto","auto"),("Off","off")], selected: settings.ipv6Mode)
                let base = popup("WG / AWG base", values: [("Auto","auto"),("WireGuard","wg"),("AmneziaWG","awg")], selected: settings.baseTunnel)
                let fallback = check("Allow compatible WG / AWG base fallback", value: settings.baseFallback)
                let autoEncrypted = check("Require encrypted AUTO candidates", value: settings.autoRequireEncrypted)
                let autoObfuscated = check("Require obfuscation for AUTO candidates", value: settings.autoRequireObfuscation)
                let pq = check("Require quantum resistance", value: settings.autoRequirePQ == true)
                let parallel = check("Query multiple DNS upstreams in parallel", value: settings.dnsParallel == true)
                func listEditor(_ title: String, rows: [String], editable: Bool) -> NSTextView {
                    let heading = NSTextField(wrappingLabelWithString: title); form.addArrangedSubview(heading)
                    let scroll = NSScrollView(); scroll.hasVerticalScroller = true; scroll.borderType = .bezelBorder
                    let text = NSTextView(frame: .zero); text.isRichText = false; text.isAutomaticQuoteSubstitutionEnabled = false
                    text.isEditable = editable && supportsCommonSettings && !settingsMutationBusy; text.string = rows.joined(separator: "\n")
                    text.isVerticallyResizable = true; text.autoresizingMask = [.width]
                    scroll.documentView = text; form.addArrangedSubview(scroll)
                    scroll.widthAnchor.constraint(equalToConstant: 545).isActive = true
                    scroll.heightAnchor.constraint(equalToConstant: 58).isActive = true
                    return text
                }
                let resolvers = listEditor("One resolver per line: protocol IP port [TLS name] [path]. Example: https 1.1.1.1 443 cloudflare-dns.com /dns-query", rows: (settings.dnsUpstreams ?? []).map(\.line), editable: supportsDNS)
                let split = popup("Per-app split tunneling", values: [("Off", "off"), ("Keep these apps on VPN", "include"), ("Bypass VPN for these apps", "exclude")], selected: settings.splitMode ?? "off")
                let apps = listEditor("Application bundles, one path per line", rows: settings.splitApps ?? [], editable: supportsSplit)
                let appPicker = MacSplitAppPicker(apps)
                let chooseApps = NSButton(title: "Choose applications…", target: appPicker, action: #selector(MacSplitAppPicker.choose))
                chooseApps.isEnabled = supportsCommonSettings && !settingsMutationBusy && supportsSplit
                form.addArrangedSubview(chooseApps)
                parallel.isEnabled = supportsCommonSettings && !settingsMutationBusy && (supportsDNS || settings.dnsParallel == true)
                split.isEnabled = supportsCommonSettings && !settingsMutationBusy && (supportsSplit || settings.splitMode.map { $0 != "off" } == true)
                if let reason = capturedDevice?.splitReason, !reason.isEmpty {
                    form.addArrangedSubview(NSTextField(wrappingLabelWithString: reason))
                }
                for key in ["dns_parallel_reason", "split_tunnel_reason"] {
                    if let reason = capabilities?[key] as? String, !reason.isEmpty { form.addArrangedSubview(NSTextField(wrappingLabelWithString: reason)) }
                }
                let autoNote = NSTextField(wrappingLabelWithString: "These requirements are Off by default. When enabled, candidates are filtered before connection attempts; SMART simplification cannot drop below the requirement.")
                autoNote.textColor = .secondaryLabelColor; autoNote.font = .systemFont(ofSize: 11); form.addArrangedSubview(autoNote)
                let startLayer = popup("Start layer", values: [("Off — default","off"),("AES-256-GCM — authenticated","aes-256-gcm"),("AES-256-GCM + XOR whitening","aes-256-gcm+xor-whitening")], selected: settings.startLayer)
                let startLayerNote = NSTextField(wrappingLabelWithString: "AES uses vetted Shadowsocks 2022 AES-256-GCM. XOR only whitens already-authenticated ciphertext and is never counted as encryption. Unsupported graphs fail closed.")
                startLayerNote.textColor = .secondaryLabelColor; startLayerNote.font = .systemFont(ofSize: 11); form.addArrangedSubview(startLayerNote)
                let mtu = popup("MTU", values: [("Auto — default","auto"),("Fixed / manual","manual"),("Runtime default","default")], selected: settings.mtuPolicy)
                let mtuRow = NSStackView(); mtuRow.orientation = .horizontal; mtuRow.spacing = 8; mtuRow.addArrangedSubview(NSTextField(labelWithString: capturedDevice != nil ? "Fixed MTU 1280–9000" : "Fixed MTU 576–9000"))
                let manual = NSTextField(string: (settings.manualMTU ?? 0) > 0 ? String(settings.manualMTU!) : ""); mtuRow.addArrangedSubview(manual); form.addArrangedSubview(mtuRow)
                let deviceMTU = NSButton(title: "MTU for all connections on this device…", target: self, action: #selector(self.editDeviceWideMTU))
                form.addArrangedSubview(deviceMTU)
                let effective = NSTextField(wrappingLabelWithString: "Last recorded interface MTU: \((settings.effectiveMTU ?? 0) > 0 ? String(settings.effectiveMTU!) : "not recorded yet") • \(settings.effectiveMTUSource ?? "historical interface readback")")
                effective.textColor = .secondaryLabelColor; effective.font = .systemFont(ofSize: 11); form.addArrangedSubview(effective)
                let torCoverKnown = capturedDevice?.isTor == true && capturedDevice?.daitaEnabled != nil
                let daita = check(torCoverKnown ? "Outgoing Tor cover traffic" : "DAITA-like traffic padding (bounded; supported modes only)", value: settings.daitaEnabled)
                let torCoverRate = NSTextField(string: capturedDevice?.daitaRateKbps.map(String.init) ?? "0")
                if torCoverKnown {
                    let coverRow = NSStackView(); coverRow.orientation = .horizontal; coverRow.spacing = 8
                    coverRow.addArrangedSubview(NSTextField(labelWithString: "Cover budget (kbit/s): 32–192; 0 uses 192"))
                    coverRow.addArrangedSubview(torCoverRate); form.addArrangedSubview(coverRow)
                    let coverNote = NSTextField(wrappingLabelWithString: capturedDevice?.torCoverNote ?? "Outgoing cover is a saved preference. Connect must prove the selected server and its live cover receipt.")
                    coverNote.textColor = .secondaryLabelColor; coverNote.font = .systemFont(ofSize: 11); form.addArrangedSubview(coverNote)
                }
                let jumbo = check(capturedDevice != nil ? "Jumbo virtual interface (9000)" : "Jumbo TUN / jumbo packet mode (compatible paths only)", value: settings.jumboTUN)
                let socks = check("Local SOCKS5 TCP utility (127.0.0.1:1080)", value: settings.socksEnabled)
                let startupValues = importedSettings
                    ? [("Saved connection","auto"),("Last proven connection","last"),("Manual / stay disconnected","manual")]
                    : [("SMART AUTO — recommended","smart-auto"),("AUTO","auto"),("Last proven mode","last"),("Manual / stay disconnected","manual")]
                let startup = popup("Default mode on startup", values: startupValues, selected: settings.startupMode)
                let auto = check("Auto-connect when AI-Board-VPN starts", value: settings.autoConnect)
                let forwarding = NSButton(title: "Port forwarding rules…", target: self, action: #selector(self.openUnifiedForwarding)); forwarding.bezelStyle = .rounded; form.addArrangedSubview(forwarding)
                let retest = NSButton(title: "Retest MTU for current config/path", target: self, action: #selector(self.retestMTU)); retest.bezelStyle = .rounded; form.addArrangedSubview(retest)

                let connectionProfiles = MacConnectionProfileControls(api: self.api, owner: self)
                form.addArrangedSubview(connectionProfiles.root)
                let routerPreferenceViews: [NSControl] = [base, fallback, autoEncrypted, autoObfuscated, pq, startLayer, daita, socks]
                routerPreferenceViews.forEach { $0.isEnabled = supportsNodeSettings && !settingsMutationBusy }
                forwarding.isEnabled = supportsNodeSettings
                if torCoverKnown { daita.isEnabled = supportsDeviceSettings && capturedDevice?.torCoverSupported == true && !settingsMutationBusy }
                torCoverRate.isEnabled = torCoverKnown && daita.isEnabled
                jumbo.isEnabled = (supportsNodeSettings || supportsDeviceSettings && capturedDevice?.jumboTUNSupported == true) && !settingsMutationBusy
                let commonPreferenceViews: [NSControl] = [lan, kill, ipv6, mtu]
                commonPreferenceViews.forEach { $0.isEnabled = supportsCommonSettings && !settingsMutationBusy }
                startup.isEnabled = supportsStartupSettings && !settingsMutationBusy
                retest.isEnabled = supportsNodeSettings && !settingsMutationBusy
                let policyControls = MacDevicePolicyControls(mtu: mtu, manual: manual, startup: startup, automatic: auto,
                    commonEditable: supportsCommonSettings && !settingsMutationBusy,
                    startupEditable: supportsStartupSettings && !settingsMutationBusy)
                if supportsStartupSettings && settingsMutationBusy { alert.buttons.first?.isEnabled = false }

                let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 580, height: min(570, (NSScreen.main?.visibleFrame.height ?? 800) * 0.62)))
                scroll.hasVerticalScroller = true; scroll.autohidesScrollers = true
                form.frame.size = NSSize(width: 560, height: max(800, form.fittingSize.height))
                scroll.documentView = form; form.scroll(NSPoint(x: 0, y: form.frame.height)); alert.accessoryView = scroll
                let response = withExtendedLifetime((connectionProfiles, policyControls, appPicker)) { alert.runModal() }
                if response == .alertFirstButtonReturn && supportsStartupSettings && !settingsMutationBusy {
                    guard (self.routerPopup.selectedItem?.representedObject as? String ?? "") == displayedProfileID else {
                        validationError = "The selected node changed before Save. Reopen Settings."; return
                    }
                    settings.homeLANAccess = lan.state == .on
                    settings.killSwitchPolicy = (kill.selectedItem?.representedObject as? String) ?? "off"
                    settings.ipv6Mode = (ipv6.selectedItem?.representedObject as? String) ?? "on"
                    settings.baseTunnel = (base.selectedItem?.representedObject as? String) ?? "auto"
                    settings.baseFallback = fallback.state == .on
                    settings.autoRequireEncrypted = autoEncrypted.state == .on
                    settings.autoRequireObfuscation = autoObfuscated.state == .on
                    if supportsDNS {
                        settings.dnsParallel = parallel.state == .on
                        do { settings.dnsUpstreams = try resolvers.string.split(whereSeparator: \.isNewline).map { try MacDNSUpstream.parse(String($0)) } }
                        catch { validationError = error.localizedDescription; return }
                    }
                    if supportsCommonSettings {
                        settings.splitMode = split.selectedItem?.representedObject as? String ?? "off"
                        settings.splitApps = apps.string.split(whereSeparator: \.isNewline).map { String($0).trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
                    }
                    if supportsNodeSettings { settings.autoRequirePQ = pq.state == .on }
                    settings.startLayer = (startLayer.selectedItem?.representedObject as? String) ?? "off"
                    settings.mtuPolicy = (mtu.selectedItem?.representedObject as? String) ?? "auto"
                    let manualValue = Int(manual.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
                    if supportsNodeSettings && settings.mtuPolicy == "manual" && !(576...9000).contains(manualValue) { validationError = "Fixed MTU must be 576–9000." }
                    settings.manualMTU = settings.mtuPolicy == "manual" ? manualValue : nil
                    settings.daitaEnabled = daita.state == .on
                    settings.jumboTUN = jumbo.state == .on
                    settings.socksEnabled = socks.state == .on
                    settings.startupMode = (startup.selectedItem?.representedObject as? String) ?? "smart-auto"
                    settings.autoConnect = auto.state == .on
                    if let capturedDevice, supportsDeviceSettings {
                        let edits = MacProfileDeviceSettings.Edits(homeLANAccess: settings.homeLANAccess,
                            killSwitchPolicy: settings.killSwitchPolicy, ipv6Mode: settings.ipv6Mode,
                            mtuPolicy: settings.mtuPolicy, manualMTUText: manual.stringValue,
                            startupMode: settings.startupMode, autoConnect: settings.autoConnect,
                            dnsParallel: supportsDNS ? settings.dnsParallel : nil, dnsUpstreams: supportsDNS ? settings.dnsUpstreams : nil,
                            splitMode: capturedDevice.splitMode == nil ? nil : settings.splitMode,
                            splitApps: capturedDevice.splitApps == nil ? nil : settings.splitApps,
                            jumboTUN: capturedDevice.jumboTUN == nil ? nil : settings.jumboTUN,
                            daitaEnabled: torCoverKnown ? settings.daitaEnabled : nil,
                            daitaRateKbpsText: torCoverKnown ? torCoverRate.stringValue : nil)
                        do { _ = try capturedDevice.saveData(displayedProfileID: displayedProfileID, edits: edits); deviceEdits = edits }
                        catch { validationError = error.localizedDescription }
                    }
                    save = validationError.isEmpty
                }
            }

            semaphore.wait()
            if !validationError.isEmpty { throw NSError(domain: "RouterVPN.Settings", code: 1, userInfo: [NSLocalizedDescriptionKey: validationError]) }
            if !supportsStartupSettings { return "Connection profile manager closed; node settings are unchanged." }
            if !save { return settingsMutationBusy ? "Settings locked until AI-Board-VPN is fully disconnected." : "Settings unchanged." }
            if MacViaEntryCandidateReservation.shared.active { throw MacProfileDeviceSettings.issue("Finish Save or Cancel in the original candidate test before saving Settings.") }
            if let capturedDevice, supportsDeviceSettings, let deviceEdits {
                try capturedDevice.save(edits: deviceEdits, displayedProfileID: {
                    var current = ""
                    DispatchQueue.main.sync { current = self.routerPopup.selectedItem?.representedObject as? String ?? "" }
                    return current
                }, readStatus: { try self.api.request("/api/status", timeout: 4) }, persist: {
                    try self.api.requestRaw("/api/profile/device", body: $0, timeout: 8)
                })
                return "Device and startup settings saved for the captured imported node. The next connection will prove the selected policy."
            }
            if macMutationBusy(self.api) { throw NSError(domain: "RouterVPN.Settings", code: 2, userInfo: [NSLocalizedDescriptionKey: "VPN became active or began transitioning before settings save; disconnect and try again."]) }
            if let externalStartup {
                var current = ""
                DispatchQueue.main.sync { current = self.routerPopup.selectedItem?.representedObject as? String ?? "" }
                guard current == displayedProfileID else { throw MacProfileDeviceSettings.issue("The selected node changed before startup Save.") }
                let payload = try externalStartup.saveData(startupMode: settings.startupMode, autoConnect: settings.autoConnect)
                _ = try self.api.requestRaw("/api/profile/startup", body: payload, timeout: 8)
                return "Startup settings saved for this imported node."
            }
            let payload = try JSONEncoder().encode(settings)
            _ = try self.api.requestRaw("/api/profile/settings", body: payload, timeout: 8)
            return "Settings saved for the next supported connection. Saved preferences are not runtime proof."
        }
    }
}

// Unified settings contract: SMART AUTO default, IPv6 On default, authenticated AES/XOR-whitening Start Layer, Auto MTU,
// fixed MTU override + Retest, DAITA-like traffic padding, Jumbo TUN, kill switch,
// AUTO Require encrypted / Require obfuscation, LAN access and forwarding entry point.
// /api/profile/settings only for Router-node preferences; connection-profile CRUD uses
// /api/connection-profiles + setup save/update/load/delete and never duplicates node secrets.
// Imported common policy uses the captured /api/profile/device transaction; its
// optional startup pair is sent only when edited. Unsupported device runtimes
// retain the separately captured startup-only token and route.
// Connection-profile mutation and persistent Settings Save both fail closed while controller status is connected/transitioning or unavailable.

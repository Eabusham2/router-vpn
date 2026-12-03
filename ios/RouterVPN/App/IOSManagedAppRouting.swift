import Foundation
@preconcurrency import NetworkExtension
import SwiftUI

enum IOSManagedAppRouting {
    static func activeManager(_ owned: [NETunnelProviderManager]) throws -> NETunnelProviderManager? {
        let active = owned.filter { $0.connection.status != .disconnected && $0.connection.status != .invalid }
        guard active.count <= 1 else { throw IOSRuntimeSelectionError.unsupportedMode("Multiple active AI-Board-VPN sessions make ownership ambiguous.") }
        return active.first
    }

    static func personalManager(_ owned: [NETunnelProviderManager]) throws -> NETunnelProviderManager? {
        let personal = owned.filter { $0.routingMethod != .sourceApplication }
        let active = try activeManager(owned)
        guard active?.routingMethod != .sourceApplication, personal.count <= 1 else { throw CancellationError() }
        return personal.first
    }

    static func assignment(_ manager: NETunnelProviderManager, nodeID: String?) -> (RouterProfile, [String])? {
        guard let nodeID, manager.isEnabled, manager.routingMethod == .sourceApplication, let rules = manager.copyAppRules(),
              !rules.contains(where: { $0.matchDomains?.isEmpty == false }),
              let data = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["bundle"] as? Data,
              data.count <= 32 * 1024 * 1024, let bundle = try? JSONDecoder().decode(ClientBundle.self, from: data),
              bundle.selectedRouterID == nodeID, let profile = IOSDNSRuntimePolicy.selectedProfile(in: bundle) else { return nil }
        let apps = Set(rules.map(\.matchSigningIdentifier)).sorted()
        guard (try? RouterProfile.requireAppRouting(mode: profile.splitTunnelMode, apps: profile.splitTunnelApps, installed: apps)) != nil else { return nil }
        return (profile, apps)
    }

    static func requireAppLaunch(profile: RouterProfile, manager: NETunnelProviderManager) throws {
        let rules: [NEAppRule]? = manager.routingMethod == .sourceApplication ? (manager.copyAppRules() ?? []) : nil
        try RouterProfile.requireAppRouting(mode: profile.splitTunnelMode, apps: profile.splitTunnelApps,
                                           installed: rules?.map(\.matchSigningIdentifier))
        if rules != nil {
            throw IOSRuntimeSelectionError.unsupportedMode("Use Start managed VPN in Per-app VPN, or open an assigned app when VPN On Demand is enabled.")
        }
    }
}

struct IOSManagedAppRoutingView: View {
    @EnvironmentObject private var model: RouterVPNModel
    @State private var apps: [String] = []
    @State private var managedNodeID: String?
    @State private var starting = false
    @State private var detail = "Checking installed app assignments…"

    var body: some View {
        Section("Per-app VPN") {
            Text(detail).font(.caption)
            ForEach(apps, id: \.self) { Text($0).font(.caption.monospaced()) }
            if let profile = model.unifiedSelectedProfile {
                if managedNodeID == profile.id, !apps.isEmpty, profile.splitTunnelApps != apps {
                    Button("Use this managed app assignment") { save(profile, mode: "include", identifiers: apps) }
                        .disabled(model.profileMutationBlocked)
                }
                if managedNodeID == profile.id, !apps.isEmpty, profile.splitTunnelMode == "include", Set(profile.splitTunnelApps ?? []) == Set(apps) {
                    Button("Start managed VPN") { Task { await startManaged(profile) } }
                        .disabled(starting || model.profileMutationBlocked)
                }
                if (profile.splitTunnelMode ?? "off") != "off" {
                    Button("Clear the saved app assignment") { save(profile, mode: "off", identifiers: []) }
                        .disabled(model.profileMutationBlocked)
                }
            }
        }
        .task(id: model.unifiedSelectedProfile?.id) {
            apps = []; managedNodeID = nil
            let selected = model.unifiedSelectedProfile?.id
            do {
                let managers = try await NETunnelProviderManager.loadAllFromPreferences()
                let owned = managers.filter {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
                }
                guard !Task.isCancelled, model.unifiedSelectedProfile?.id == selected else { return }
                let assignments = owned.compactMap { IOSManagedAppRouting.assignment($0, nodeID: selected) }
                if assignments.count == 1 {
                    managedNodeID = selected; apps = assignments[0].1
                } else {
                    let rules = owned.filter { $0.routingMethod == .sourceApplication }.flatMap { $0.copyAppRules() ?? [] }
                    apps = Set(rules.map(\.matchSigningIdentifier)).sorted()
                }
                detail = apps.isEmpty
                    ? "Per-app VPN requires an MDM administrator to install an AppLayerVPN profile and assign its VPNUUID to managed apps. Personal installs use device-wide routing and cannot exclude individual apps."
                    : (managedNodeID == nil ? "These are installed managed app rules. Ask your administrator to provision a matching whole-app assignment and AI-Board-VPN bundle for this node." :
                        "These apps use the administrator-provisioned VPN. Start it here, or open an assigned app when VPN On Demand is enabled.")
            } catch { detail = "The installed app assignments could not be read." }
        }
    }

    @MainActor private func startManaged(_ original: RouterProfile) async {
        guard !starting, !model.profileMutationBlocked, !model.iosSpeedLabOwnership.active else { return }
        let decision = model.iosConnectGeneration
        starting = true; defer { starting = false }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences().filter {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == "com.eabusham.routervpn.PacketTunnel"
            }
            let matches = managers.filter { IOSManagedAppRouting.assignment($0, nodeID: original.id)?.0 == original }
            guard !Task.isCancelled, !model.profileMutationBlocked, !model.iosSpeedLabOwnership.active,
                  model.iosConnectGeneration == decision, model.unifiedSelectedProfile == original,
                  try IOSManagedAppRouting.activeManager(managers) == nil, matches.count == 1, let manager = matches.first,
                  manager.connection.status == .disconnected,
                  let config = (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration else {
                throw IOSRuntimeSelectionError.unsupportedMode("The selected node settings must match the enabled, administrator-provisioned VPN before starting it.")
            }
            try IOSDeviceMTUPreference.current().require(config)
            try manager.connection.startVPNTunnel()
            model.iosConnectGeneration = UUID(); model.tunnelTransitioning = true
            detail = "Managed VPN start requested. The provider is verifying the selected node."
            await model.refreshTunnelStatus()
        } catch { detail = error.localizedDescription }
    }

    private func save(_ original: RouterProfile, mode: String, identifiers: [String]) {
        guard !model.profileMutationBlocked, var bundle = model.bundle,
              IOSDNSRuntimePolicy.selectedProfile(in: bundle) == original,
              let i = bundle.routerProfiles.firstIndex(where: { $0.id == original.id }) else { return }
        do {
            try RouterProfile.requireAppRouting(mode: mode, apps: identifiers, installed: mode == "include" ? apps : nil)
            bundle.routerProfiles[i].splitTunnelMode = mode; bundle.routerProfiles[i].splitTunnelApps = identifiers
            try model.importBundle(JSONEncoder().encode(bundle))
        } catch { detail = error.localizedDescription }
    }
}

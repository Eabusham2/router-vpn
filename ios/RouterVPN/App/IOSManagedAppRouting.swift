import Foundation
@preconcurrency import NetworkExtension
import SwiftUI

enum IOSManagedAppRouting {
    static func requireAppLaunch(profile: RouterProfile, manager: NETunnelProviderManager) throws {
        let rules: [NEAppRule]? = manager.routingMethod == .sourceApplication ? (manager.copyAppRules() ?? []) : nil
        try RouterProfile.requireAppRouting(mode: profile.splitTunnelMode, apps: profile.splitTunnelApps,
                                           installed: rules?.map(\.matchSigningIdentifier))
        if rules != nil {
            throw IOSRuntimeSelectionError.unsupportedMode("Open an assigned managed app to start its administrator-provisioned VPN. Device management owns this configuration.")
        }
    }
}

struct IOSManagedAppRoutingView: View {
    @EnvironmentObject private var model: RouterVPNModel
    @State private var apps: [String] = []
    @State private var managedNodeID: String?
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
                let assigned = owned.filter { $0.routingMethod == .sourceApplication }
                let rules = assigned.flatMap { $0.copyAppRules() ?? [] }
                apps = Set(rules.map(\.matchSigningIdentifier)).sorted()
                if let selected, assigned.count == 1,
                   !rules.contains(where: { $0.matchDomains?.isEmpty == false }),
                   let data = (assigned[0].protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["bundle"] as? Data,
                   let bundle = try? JSONDecoder().decode(ClientBundle.self, from: data), bundle.selectedRouterID == selected {
                    managedNodeID = selected
                }
                detail = apps.isEmpty
                    ? "Your administrator can assign managed apps to this VPN. Personal iOS devices use device-wide VPN routing."
                    : "Device management assigns these apps to Router VPN. Open an assigned app to use its managed VPN."
            } catch { detail = "The installed app assignments could not be read." }
        }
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

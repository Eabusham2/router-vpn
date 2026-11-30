import SwiftUI
import UIKit

@main
struct RouterVPNApp: App {
    @StateObject private var model = RouterVPNModel()
    @StateObject private var updates = IOSUpdateChecker()

    var body: some Scene {
        WindowGroup {
            ProductRootView()
                .environmentObject(model)
                .task { await updates.checkAutomatically() }
                .safeAreaInset(edge: .top, spacing: 0) {
                    if let sha = updates.availableSHA, let url = updates.releaseURL {
                        HStack {
                            Link("Update available · " + String(sha.prefix(8)), destination: url)
                            Spacer()
                            Button("Dismiss") { updates.availableSHA = nil }
                        }
                        .padding(.horizontal).padding(.vertical, 4)
                        .background(.regularMaterial)
                    }
                }
        }
    }
}

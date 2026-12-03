import AppKit
import Foundation
import CoreFoundation
import MapKit
import ObjectiveC

private var telemetryInstalledKey: UInt8 = 0
private var telemetryFastPopupKey: UInt8 = 0
private var telemetryLiveLabelKey: UInt8 = 0
private var telemetryHopLabelKey: UInt8 = 0
private var telemetryForwardButtonKey: UInt8 = 0
private var telemetryForwardRequestKey: UInt8 = 0
private var telemetryPerformanceControllerKey: UInt8 = 0
private var telemetryExternalComparisonControllerKey: UInt8 = 0
private var telemetryFastestControllerKey: UInt8 = 0
private var telemetryOrderedCandidatesKey: UInt8 = 0
private var telemetryLiveDeliveryKey: UInt8 = 0

private struct RouterVPNMacForwardingState {
    let router: String
    let path: String
    let enabled: Bool
    let name: String

    init?(_ value: [String: Any]?) {
        guard let value, let ok = value["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let number = value["enabled"] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID(),
              let router = value["router_id"] as? String, !router.isEmpty,
              let path = value["path_token"] as? String, path.utf8.count == 64,
              path.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        self.router = router
        self.path = path
        self.enabled = number.boolValue
        self.name = value["name"] as? String ?? router
    }
}

// A response remains usable only for this exact native request and its short
// monotonic delivery deadline. The controller revalidates the request before
// this value enters the main queue; the UI checks again after queueing.
private struct RouterVPNLiveHTTPSReceipt {
    let binding: [String: String]
    let median: Double
    let deadline: TimeInterval
    let response: NSDictionary
    let hops: [[String: Any]]
    let labels: [String: String]
    static func number(_ object: [String: Any], _ key: String) -> Double? {
        guard let n = object[key] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }; return n.doubleValue
    }
    static func decode(_ value: [String: Any], now: TimeInterval = Date().timeIntervalSince1970 * 1000, uptime: TimeInterval = ProcessInfo.processInfo.systemUptime, started: TimeInterval, kind: String = "public-path") -> Self? {
        let publicPath = kind == "public-path"
        guard publicPath || kind == "private-node" else { return nil }
        guard value["measurement"] as? String == "routed-https-response-after-tls",
              let connected = value["connected"] as? NSNumber, CFGetTypeID(connected) == CFBooleanGetTypeID(), connected.boolValue,
              let r = value["response"] as? [String: Any], Set(r.keys) == Set(["schema","measurement","endpoint","attempts","distribution"]),
              number(r,"schema") == 1, number(r,"attempts") == 3,
              r["measurement"] as? String == (publicPath ? "routed-https-response-after-tls" : "routed-private-response-including-connection"),
              r["endpoint"] as? String == (publicPath ? "https://speed.cloudflare.com/__down?bytes=1" : ""),
              let d = r["distribution"] as? [String: Any], Set(d.keys) == Set(["samples","min_ms","median_ms","average_ms","p90_ms","max_ms","jitter_ms"]), number(d,"samples") == 3,
              let min = number(d,"min_ms"), let median = number(d,"median_ms"), let avg = number(d,"average_ms"), let p90 = number(d,"p90_ms"), let max = number(d,"max_ms"), let jitter = number(d,"jitter_ms"),
              min > 0, min <= median, median <= p90, p90 <= max, max <= 10000, avg >= min, avg <= max, jitter >= 0, jitter <= max-min,
              let measured = number(value,"measured_at"), let remaining = number(value,"expires_in_ms"), remaining > 0, remaining <= 10000, now >= measured, now-measured < 10000, uptime >= started,
              !["median_ms","benchmark","idle","download","upload"].contains(where: { value[$0] != nil }) else { return nil }
        var binding: [String: String] = [:]
        for key in ["profile_id","profile_token","session_id","request_id","source_sha256","config_sha256","network_sha256"] {
            guard let text = value[key] as? String, !text.isEmpty else { return nil }
            if key != "profile_id" { let length = key == "session_id" || key == "request_id" ? 32 : 64; guard text.utf8.count == length, text.utf8.allSatisfy({(48...57).contains($0)||(97...102).contains($0)}) else {return nil} }
            binding[key] = text
        }
        let lifetime = Swift.min(remaining/1000 - (uptime-started), (10000-(now-measured))/1000)
        guard lifetime > 0 else { return nil }
        var hops: [[String: Any]] = [], labels: [String: String] = [:]
        if let raw = value["hops"] {
            guard let rows = raw as? [[String: Any]], (1...2).contains(rows.count) else { return nil }
            for (index, row) in rows.enumerated() {
                guard let id = row["node_id"] as? String, !id.isEmpty, labels[id] == nil,
                      row["role"] as? String == (index == rows.count - 1 ? "exit" : "entry"),
                      let rowKind = row["kind"] as? String, index != rows.count - 1 || rowKind == "public-path",
                      let ready = row["ready"] as? NSNumber, CFGetTypeID(ready) == CFBooleanGetTypeID(), ready.boolValue,
                      row["failure"] == nil, !["idle","download","upload","benchmark"].contains(where: { row[$0] != nil }),
                      let response = row["response"] as? [String: Any] else { return nil }
                var sample = value; sample.removeValue(forKey: "hops"); sample["response"] = response
                guard let measured = decode(sample, now: now, uptime: uptime, started: started, kind: rowKind) else { return nil }
                labels[id] = String(format: "%.1f ms %@", measured.median, rowKind == "public-path" ? "HTTPS" : "HTTP")
                if index == rows.count - 1 && (id != binding["profile_id"] || !NSDictionary(dictionary: response).isEqual(r)) { return nil }
            }
            hops = rows
        }
        return Self(binding:binding,median:median,deadline:uptime+lifetime,response:r as NSDictionary,hops:hops,labels:labels)
    }
    func matches(_ other: Self) -> Bool { binding == other.binding && response.isEqual(other.response) && NSArray(array: hops).isEqual(NSArray(array: other.hops)) }
    func current(_ uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool { uptime < deadline }
}

struct RouterVPNMacLiveRouteReceipt {
    let externalFinal: Bool
    let token: String
    let entry: Double?
    let exit: Double
    let hops: [String: Double]
    let deadline: TimeInterval

    static func decode(_ value: [String: Any], token: String, ids: [String], started: TimeInterval,
                       now: Date = Date(), uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Self? {
        guard let first = ids.first, let last = ids.last, first != last,
              value["active_route_id"] as? String == token, value["entry_id"] as? String == first,
              value["exit_id"] as? String == last, let path = value["current_path"] as? [String: Any],
              let connected = path["connected"] as? NSNumber, CFGetTypeID(connected) == CFBooleanGetTypeID(), connected.boolValue,
              path["mode"] as? String == "multihop", path["router_id"] as? String == last,
              let measured = path["measured_at"] as? String, let proof = path["proof"] as? String, !proof.isEmpty,
              value["current_path_error"] == nil, value["exit_error"] == nil,
              let exitRow = value["exit"] as? [String: Any], exitRow["id"] as? String == last,
              exitRow["measured_at"] as? String == measured, exitRow["description"] as? String == proof else { return nil }
        func median(_ row: [String: Any]) -> Double? {
            guard let succeeded = RouterVPNLiveHTTPSReceipt.number(row, "samples"),
                  let failed = RouterVPNLiveHTTPSReceipt.number(row, "failed"),
                  (1...2).contains(succeeded), succeeded.rounded() == succeeded, failed == 2 - succeeded,
                  let ms = RouterVPNLiveHTTPSReceipt.number(row, "median_ms"), ms > 0, ms <= 10000 else { return nil }
            return ms
        }
        guard let exit = median(path), median(exitRow) == exit, uptime >= started else { return nil }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let at = formatter.date(from: measured) ?? ISO8601DateFormatter().date(from: measured)
        guard let at, now >= at else { return nil }
        let remaining = min(10 - now.timeIntervalSince(at), 10 - (uptime - started))
        guard remaining > 0 else { return nil }
        var entry: Double?
        if let entryValue = value["entry"] {
            guard let row = entryValue as? [String: Any], row["id"] as? String == first, value["entry_error"] == nil, let ms = median(row) else { return nil }
            entry = ms
        } else if ids.count > 8 {
            // Longer original routes begin with the paired WireGuard node.
            return nil
        }
        var hops: [String: Double] = [:]
        if let value = value["hops"] {
            guard let rows = value as? [[String: Any]], rows.count == ids.count else { return nil }
            for (position, row) in rows.enumerated() {
                guard row["router_id"] as? String == ids[position], row["mode"] as? String == "multihop",
                      row["connected"] as? Bool == true, row["measured_at"] as? String == measured,
                      let ms = median(row) else { return nil }
                hops[ids[position]] = ms
            }
        } else if ids.count == 2 {
            if let entry { hops[first] = entry }
            hops[last] = exit
        }
        return Self(externalFinal: proof.hasSuffix(" · HTTPS response after TLS through the captured external exit"), token: token, entry: entry, exit: exit, hops: hops, deadline: uptime + remaining)
    }
}

private final class RouterVPNLiveTelemetryDelivery {
    let probe = NSLock()
    var mapGeneration = UUID()
    var generation = UUID()
    var running = false
    var receipt: RouterVPNLiveHTTPSReceipt?
    var liveRoute: RouterVPNMacLiveRouteReceipt?
    var mutations: Set<UUID> = []
}

extension ProductWindowController {
    private var liveTelemetryDelivery: RouterVPNLiveTelemetryDelivery {
        if let value = objc_getAssociatedObject(self,&telemetryLiveDeliveryKey) as? RouterVPNLiveTelemetryDelivery {return value}
        let value = RouterVPNLiveTelemetryDelivery();objc_setAssociatedObject(self,&telemetryLiveDeliveryKey,value,.OBJC_ASSOCIATION_RETAIN_NONATOMIC);return value
    }
    var unifiedLiveProbe: NSLock { liveTelemetryDelivery.probe }

    func currentExternalMapRoute(profileID: String) -> (ids: [String], receipt: RouterVPNMacLiveRouteReceipt)? {
        guard let value = liveTelemetryDelivery.receipt, value.current(), !liveHTTPSPaused(),
              value.binding["profile_id"] == profileID, value.hops.count == 2,
              let session = value.binding["session_id"], let source = value.binding["source_sha256"] else { return nil }
        let ids = value.hops.compactMap { $0["node_id"] as? String }
        var hops: [String: Double] = [:]
        for row in value.hops {
            guard let id = row["node_id"] as? String, let response = row["response"] as? [String: Any],
                  let stats = response["distribution"] as? [String: Any], let median = RouterVPNLiveHTTPSReceipt.number(stats, "median_ms") else { return nil }
            hops[id] = median
        }
        return (ids, RouterVPNMacLiveRouteReceipt(externalFinal: true, token: "public:" + session + ":" + source,
            entry: ids.first.flatMap { hops[$0] }, exit: value.median, hops: hops, deadline: value.deadline))
    }

    private func clearLiveHTTPS() {
        let owner = liveTelemetryDelivery
        if let receipt = owner.receipt {
            for node in map.annotations.compactMap({$0 as? RouterAnnotation}) where node.routerID == receipt.binding["profile_id"] || receipt.labels[node.routerID] != nil {node.subtitle = node.storedSubtitle}
            if receipt.hops.count > 1 { telemetryHopLabel?.stringValue = "" }
        }
        owner.receipt = nil;telemetryLiveLabel?.stringValue = "-- ms"
    }
    func liveHTTPSPaused() -> Bool {
        let performance = objc_getAssociatedObject(self,&telemetryPerformanceControllerKey) as? RouterVPNMacPerformanceController
        let comparison = objc_getAssociatedObject(self,&telemetryExternalComparisonControllerKey) as? RouterVPNMacExternalComparisonController
        let candidates = objc_getAssociatedObject(self,&telemetryOrderedCandidatesKey) as? RouterVPNMacOrderedCandidates
        return !liveTelemetryDelivery.mutations.isEmpty || window?.attachedSheet != nil || performance?.window?.isVisible == true || comparison?.window?.isVisible == true || candidates?.window?.isVisible == true || unifiedSpeedLabPresented() || orderedLatencyPresented()
    }
    // The shipping transform calls these on the main queue at mutation entry
    // and after its background work completes. Same-profile reconnects do not
    // change the selection UUID, so they require their own captured lease.
    var mapMutationGeneration: UUID? {
        let owner = liveTelemetryDelivery
        return owner.mutations.isEmpty && !MacViaEntryCandidateReservation.shared.active ? owner.mapGeneration : nil
    }

    func beginLiveHTTPSMutation() -> UUID {
        liveTelemetryDelivery.mapGeneration = UUID()
        let token = UUID();liveTelemetryDelivery.mutations.insert(token)
        liveTelemetryDelivery.generation = UUID();clearLiveHTTPS();return token
    }
    func endLiveHTTPSMutation(_ token: UUID) {
        guard liveTelemetryDelivery.mutations.remove(token) != nil else {return}
        liveTelemetryDelivery.generation = UUID();clearLiveHTTPS()
    }
    private func showLiveHTTPS(_ receipt: RouterVPNLiveHTTPSReceipt, owner: RouterVPNLiveTelemetryDelivery, generation: UUID, selection: UUID) {
        guard owner.generation == generation, window?.isVisible == true, !liveHTTPSPaused(), connectionProfileSelectionGeneration == selection, receipt.current(),
              (telemetryFind("unified-connect") as? NSButton)?.title == "Disconnect",
              routerPopup.indexOfSelectedItem >= 0, routerPopup.indexOfSelectedItem < routerIDs.count, routerIDs[routerPopup.indexOfSelectedItem] == receipt.binding["profile_id"] else {clearLiveHTTPS();return}
        clearLiveHTTPS(); owner.receipt = receipt
        let label = String(format:"%.1f ms HTTPS",receipt.median)
        telemetryLiveLabel?.stringValue = label;telemetryLiveLabel?.textColor = .labelColor
        telemetryLiveLabel?.toolTip = "3 responses through the current proved VPN path and selected DNS, timed after DNS/TCP/TLS preparation. Expires after 10 seconds; separate from ICMP, private-node RTT and saved50."
        for node in map.annotations.compactMap({$0 as? RouterAnnotation}) where node.routerID == receipt.binding["profile_id"] {node.subtitle = label}
        for node in map.annotations.compactMap({$0 as? RouterAnnotation}) {if let label = receipt.labels[node.routerID] {node.subtitle = label}}
        if receipt.hops.count > 1, let id = receipt.hops.first?["node_id"] as? String, let entry = receipt.labels[id] {
            telemetryHopLabel?.stringValue = "IN \(entry) • PATH \(label)"
        }
        DispatchQueue.main.asyncAfter(deadline:.now()+Swift.max(0,receipt.deadline-ProcessInfo.processInfo.systemUptime)) { [weak self,weak owner] in
            guard let self, let owner, owner.generation == generation, owner.receipt?.binding == receipt.binding else {return};self.clearLiveHTTPS()
        }
    }
    private func telemetryFind(_ id: String) -> NSView? {
        guard let content = window?.contentView else { return nil }
        func walk(_ view: NSView) -> NSView? {
            if view.identifier?.rawValue == id { return view }
            for child in view.subviews { if let found = walk(child) { return found } }
            return nil
        }
        return walk(content)
    }

    private var telemetryFastPopup: NSPopUpButton? {
        get { objc_getAssociatedObject(self, &telemetryFastPopupKey) as? NSPopUpButton }
        set { objc_setAssociatedObject(self, &telemetryFastPopupKey, newValue, .OBJC_ASSOCIATION_RETAIN_NONATOMIC) }
    }
    private var telemetryFastestController: RouterVPNMacFastestController? {
        get { objc_getAssociatedObject(self, &telemetryFastestControllerKey) as? RouterVPNMacFastestController }
        set { objc_setAssociatedObject(self, &telemetryFastestControllerKey, newValue, .OBJC_ASSOCIATION_RETAIN_NONATOMIC) }
    }
    private var telemetryLiveLabel: NSTextField? {
        get { objc_getAssociatedObject(self, &telemetryLiveLabelKey) as? NSTextField }
        set { objc_setAssociatedObject(self, &telemetryLiveLabelKey, newValue, .OBJC_ASSOCIATION_RETAIN_NONATOMIC) }
    }
    private var telemetryHopLabel: NSTextField? {
        get { objc_getAssociatedObject(self, &telemetryHopLabelKey) as? NSTextField }
        set { objc_setAssociatedObject(self, &telemetryHopLabelKey, newValue, .OBJC_ASSOCIATION_RETAIN_NONATOMIC) }
    }
    private var telemetryForwardButton: NSButton? {
        get { objc_getAssociatedObject(self, &telemetryForwardButtonKey) as? NSButton }
        set { objc_setAssociatedObject(self, &telemetryForwardButtonKey, newValue, .OBJC_ASSOCIATION_RETAIN_NONATOMIC) }
    }

    func installUnifiedTelemetryUI() {
        if (objc_getAssociatedObject(self, &telemetryInstalledKey) as? Bool) == true { return }
        guard let connect = telemetryFind("unified-connect") as? NSButton, let connectRow = connect.superview as? NSStackView else { return }
        objc_setAssociatedObject(self, &telemetryInstalledKey, true, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)

        let fast = NSPopUpButton(frame: .zero, pullsDown: false)
        fast.identifier = NSUserInterfaceItemIdentifier("unified-fastest-node")
        fast.isHidden = true
        fast.controlSize = .small
        fast.target = self
        fast.action = #selector(unifiedFastConnectChanged(_:))
        fast.toolTip = "Connect to the fastest measured Router, or select a specific node."
        telemetryFastPopup = fast
        connectRow.insertArrangedSubview(fast, at: min(2, connectRow.arrangedSubviews.count))

        let live = NSTextField(labelWithString: "-- ms")
        live.identifier = NSUserInterfaceItemIdentifier("unified-live-latency")
        live.font = .monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
        live.textColor = .secondaryLabelColor
        live.alignment = .right
        live.toolTip = "Current private-node HTTP RTT or explicitly labelled external HTTPS response."
        telemetryLiveLabel = live
        connectRow.addArrangedSubview(live)

        let forwarding = NSButton(title: "Forward ?", target: self, action: #selector(toggleUnifiedForwardingMaster(_:)))
        forwarding.identifier = NSUserInterfaceItemIdentifier("unified-forward-master")
        forwarding.controlSize = .small
        forwarding.bezelStyle = .rounded
        forwarding.isEnabled = false
        forwarding.state = .mixed
        forwarding.allowsMixedState = true
        forwarding.toolTip = "Real server forwarding master on the active AI-Board-VPN home node."
        telemetryForwardButton = forwarding
        connectRow.insertArrangedSubview(forwarding, at: min(2, connectRow.arrangedSubviews.count))

        if let multi = telemetryFind("unified-multihop-toggle") as? NSButton, let row = multi.superview as? NSStackView {
            let hop = NSTextField(labelWithString: "")
            hop.identifier = NSUserInterfaceItemIdentifier("unified-multihop-latency")
            hop.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
            hop.textColor = .secondaryLabelColor
            hop.toolTip = "Entry/exit live direct RTT; when multihop is connected, PATH is measured through the actual tunnel."
            telemetryHopLabel = hop
            row.addArrangedSubview(hop)
        }

        if let sheet = telemetryFind("unified-sheet") {
            let performance = NSButton(title: "Performance", target: self, action: #selector(openUnifiedPerformance))
            performance.bezelStyle = .rounded
            performance.controlSize = .small
            performance.toolTip = "Live latency, durable node benchmark, real path/routed-hop Mbps and Auto-MTU retest."
            performance.translatesAutoresizingMaskIntoConstraints = false
            sheet.addSubview(performance)
            NSLayoutConstraint.activate([
                performance.trailingAnchor.constraint(equalTo: sheet.trailingAnchor, constant: -18),
                performance.topAnchor.constraint(equalTo: sheet.topAnchor, constant: 10)
            ])
        }

        refreshUnifiedFastNodeMenu()
        refreshUnifiedTelemetry()
    }

    func refreshUnifiedFastNodeMenu() {
        guard let popup = telemetryFastPopup, telemetryFastestController?.isRunning != true else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let root = (try? self.api.json("/api/profiles", timeout: 4) as? [String: Any]) ?? [:]
            let values = root["profiles"] as? [[String: Any]] ?? []
            let selected = root["selected_id"] as? String ?? ""
            let externals = values.filter { $0["node_kind"] as? String == "external" }
            let externalEligible = externals.count <= 128 && externals.filter {
                ($0["external"] as? [String: Any])?["https_comparison_supported"] as? Bool == true
            }.count >= 2
            let routers = values.filter {
                let kind = ($0["node_kind"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                return ["", "router-vpn"].contains(kind) && !($0["id"] as? String ?? "").isEmpty
            }
                .sorted {
                    let a = ($0["latency_trimmed_mean_ms"] as? NSNumber)?.doubleValue ?? Double.greatestFiniteMagnitude
                    let b = ($1["latency_trimmed_mean_ms"] as? NSNumber)?.doubleValue ?? Double.greatestFiniteMagnitude
                    return a == b ? (($0["name"] as? String) ?? "") < (($1["name"] as? String) ?? "") : a < b
                }
            DispatchQueue.main.async {
                guard self.telemetryFastestController?.isRunning != true else { return }
                popup.removeAllItems()
                let compareRouters = routers.count > 1 && (self.telemetryFind("unified-multihop-toggle") as? NSButton)?.state == .off
                popup.isHidden = !compareRouters && !externalEligible
                if compareRouters {
                    popup.addItem(withTitle: "⚡ Connect fastest Router")
                    popup.lastItem?.representedObject = "fastest"
                }
                if externalEligible {
                    popup.addItem(withTitle: "Compare external paths · 50 responses…")
                    popup.lastItem?.representedObject = "external-comparison"
                }
                var selectedIndex: Int?
                for p in routers {
                    let id = p["id"] as? String ?? ""; guard !id.isEmpty else { continue }
                    let name = p["name"] as? String ?? id
                    let ms = (p["latency_trimmed_mean_ms"] as? NSNumber)?.doubleValue ?? 0
                    let label = ms > 0 ? String(format: "%@  %.1f ms", name, ms) : name
                    popup.addItem(withTitle: label)
                    popup.lastItem?.representedObject = id
                    if id == selected { selectedIndex = popup.numberOfItems - 1 }
                }
                if let selectedIndex {
                    popup.selectItem(at: selectedIndex)
                } else {
                    popup.insertItem(withTitle: "Choose a node or comparison…", at: 0)
                    popup.item(at: 0)?.isEnabled = false
                    popup.selectItem(at: 0)
                }
            }
        }
    }

    @objc private func unifiedFastConnectChanged(_ sender: NSPopUpButton) {
        if let owned = telemetryFastestController, owned.isRunning { owned.showWindow(nil); owned.window?.makeKeyAndOrderFront(nil); return }
        guard let id = sender.selectedItem?.representedObject as? String else { return }
        if id == "external-comparison" { openExternalComparison(); refreshUnifiedFastNodeMenu(); return }
        sender.isEnabled = false
        if id == "fastest" {
            guard !MacProfileLoadTransaction.Store.standard.pending,
                  (telemetryFind("unified-multihop-toggle") as? NSButton)?.state != .on else {
                sender.isEnabled = true; errorLabel.stringValue = "Finish loading the profile and turn off Multihop before choosing a single fastest Router."; return
            }
            let mode: (mode: String, layers: [String], transports: [String])
            do { mode = try macCurrentConnectionModeSnapshot() }
            catch { sender.isEnabled = true; errorLabel.stringValue = error.localizedDescription; return }
            telemetryFastestController?.close()
            let owned = RouterVPNMacFastestController(mode: mode) { [weak self, weak sender] message in
                guard let self else { return }
                sender?.isEnabled = true
                self.refreshAll(); self.refreshUnifiedChrome(); self.refreshUnifiedFastNodeMenu()
                self.errorLabel.stringValue = message
            }
            telemetryFastestController = owned
            owned.showWindow(nil); owned.window?.makeKeyAndOrderFront(nil); owned.start()
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self, weak sender] in
            guard let self else { return }
            do {
                _ = try self.api.request("/api/profile/select", method: "POST", body: ["id": id], timeout: 8)
                DispatchQueue.main.async {
                    sender?.isEnabled = true
                    self.refreshAll(); self.refreshUnifiedChrome(); self.refreshUnifiedFastNodeMenu()
                    self.errorLabel.stringValue = "Selected AI-Board-VPN node. Press Connect when ready."
                }
            } catch {
                DispatchQueue.main.async {
                    sender?.isEnabled = true
                    self.refreshUnifiedFastNodeMenu()
                    self.errorLabel.stringValue = "Node selection failed: \(error.localizedDescription)"
                }
            }
        }
    }

    private func setUnifiedForwardState(_ state: RouterVPNMacForwardingState?) {
        guard let button = telemetryForwardButton else { return }
        button.cell?.representedObject = state
        button.isEnabled = state != nil
        button.state = state.map { $0.enabled ? .on : .off } ?? .mixed
        button.title = state.map { $0.enabled ? "Forward ON" : "Forward OFF" } ?? "Forward ?"
        button.toolTip = state.map { "Server forwarding master on \($0.name)." }
            ?? "Connect a AI-Board-VPN home-node path to verify the forwarding master."
    }

    private func refreshUnifiedForwardingMaster() {
        guard objc_getAssociatedObject(self, &telemetryForwardRequestKey) == nil else { return }
        let request = NSUUID()
        objc_setAssociatedObject(self, &telemetryForwardRequestKey, request, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let value = (try? self.api.json("/api/forwarding/master", timeout: 4)) as? [String: Any]
            let state = RouterVPNMacForwardingState(value)
            DispatchQueue.main.async {
                guard objc_getAssociatedObject(self, &telemetryForwardRequestKey) as? NSUUID == request else { return }
                objc_setAssociatedObject(self, &telemetryForwardRequestKey, nil, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
                self.setUnifiedForwardState(state)
            }
        }
    }

    @objc private func toggleUnifiedForwardingMaster(_ sender: NSButton) {
        guard let original = sender.cell?.representedObject as? RouterVPNMacForwardingState else { return }
        let request = NSUUID()
        objc_setAssociatedObject(self, &telemetryForwardRequestKey, request, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        sender.isEnabled = false
        sender.title = "Forward …"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let data = try self.api.request("/api/forwarding/master", method: "PUT",
                    body: ["enabled": !original.enabled, "router_id": original.router, "path_token": original.path], timeout: 10)
                let value = try JSONSerialization.jsonObject(with: data) as? [String: Any]
                guard let updated = RouterVPNMacForwardingState(value), updated.router == original.router,
                      updated.path == original.path, updated.enabled != original.enabled else {
                    throw NSError(domain: "RouterVPNMac", code: 73,
                        userInfo: [NSLocalizedDescriptionKey: "The forwarding response did not verify the displayed connection and requested state."])
                }
                DispatchQueue.main.async {
                    objc_setAssociatedObject(self, &telemetryForwardRequestKey, nil, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
                    self.setUnifiedForwardState(updated)
                    self.errorLabel.stringValue = "Forwarding master \(updated.enabled ? "ON" : "OFF") on \(updated.name)."
                }
            } catch {
                DispatchQueue.main.async {
                    objc_setAssociatedObject(self, &telemetryForwardRequestKey, nil, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
                    self.setUnifiedForwardState(nil)
                    self.errorLabel.stringValue = "Forwarding master failed: \(error.localizedDescription)"
                }
            }
        }
    }

    func displayUnifiedLiveRoute(_ route: RouterVPNMacLiveRouteReceipt?) {
        let owner = liveTelemetryDelivery
        let previous = owner.liveRoute
        owner.liveRoute = nil
        guard let route, route.deadline > ProcessInfo.processInfo.systemUptime,
              window?.isVisible == true, !liveHTTPSPaused() else {
            if previous != nil { clearLiveHTTPS(); telemetryHopLabel?.stringValue = "" }
            return
        }
        clearLiveHTTPS()
        owner.liveRoute = route
        telemetryLiveLabel?.stringValue = String(format: "%.1f ms", route.exit)
        telemetryLiveLabel?.textColor = .labelColor
        telemetryLiveLabel?.toolTip = route.externalFinal ? "HTTPS response after TLS through the captured external exit." : "Authenticated private HTTP response through the current multihop route."
        var labels: [String] = []
        if let entry = route.entry { labels.append(String(format: "IN %.1f", entry)) }
        labels.append(String(format: "OUT %.1f", route.exit))
        labels.append(String(format: "PATH %.1f ms", route.exit))
        telemetryHopLabel?.stringValue = labels.joined(separator: " • ")
        DispatchQueue.main.asyncAfter(deadline: .now() + max(0, route.deadline - ProcessInfo.processInfo.systemUptime)) { [weak self] in
            guard let self, let current = owner.liveRoute, current.token == route.token, current.deadline == route.deadline else { return }
            self.displayUnifiedLiveRoute(nil)
        }
    }

    func refreshUnifiedTelemetry() {
        let delivery = liveTelemetryDelivery
        if delivery.receipt?.current() == false {clearLiveHTTPS()}
        if liveHTTPSPaused() {displayUnifiedLiveRoute(nil);delivery.generation = UUID();clearLiveHTTPS();return}
        guard !delivery.running else {return}
        delivery.running = true;delivery.generation = UUID();let generation = delivery.generation
        let selection = connectionProfileSelectionGeneration
        refreshUnifiedFastNodeMenu()
        refreshUnifiedForwardingMaster()
        let multihopOn = (telemetryFind("unified-multihop-toggle") as? NSButton)?.state == .on
        let entryIndex = multihopEntryPopup.indexOfSelectedItem
        let exitIndex = multihopExitPopup.indexOfSelectedItem
        let ids = multihopNodeIDs
        let hopIDs: (String, String)?
        if multihopOn, entryIndex >= 0, exitIndex >= 0, entryIndex < ids.count, exitIndex < ids.count, ids[entryIndex] != ids[exitIndex] {
            hopIDs = (ids[entryIndex], ids[exitIndex])
        } else {
            hopIDs = nil
            if delivery.liveRoute == nil { telemetryHopLabel?.stringValue = "" }
        }

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            defer { DispatchQueue.main.async { delivery.running = false } }
            // The globe observer owns the sole active multihop request and publishes
            // its proved final response to the Connect, hop and globe labels together.
            let route = (try? self.api.json("/api/multihop/status", timeout: 4)) as? [String: Any]
            guard let connected = route?["connected"] as? Bool, !connected else {
                DispatchQueue.main.async {
                    if delivery.generation == generation && delivery.liveRoute == nil { self.clearLiveHTTPS() }
                }
                return
            }
            guard delivery.probe.try() else { return }
            defer { delivery.probe.unlock() }
            let started = ProcessInfo.processInfo.systemUptime
            let value = (try? self.api.json("/api/connection/live-latency", timeout:4)) as? [String:Any]
            var receipt: RouterVPNLiveHTTPSReceipt?
            if let value, let first = RouterVPNLiveHTTPSReceipt.decode(value,started:started),let request = first.binding["request_id"],
               let checked = (try? self.api.json("/api/connection/live-latency?request_id="+request,timeout:3)) as? [String:Any],
               let next = RouterVPNLiveHTTPSReceipt.decode(checked,started:started),first.matches(next) {receipt=next}
            let currentRoute = (try? self.api.json("/api/multihop/status", timeout: 4)) as? [String: Any]
            let outsideMultihop = currentRoute?["connected"] as? Bool == false
            let captured = receipt
            DispatchQueue.main.async {
                guard outsideMultihop,delivery.generation == generation,delivery.liveRoute == nil,self.window?.isVisible == true,self.connectionProfileSelectionGeneration == selection else {return}
                if let captured {self.showLiveHTTPS(captured,owner:delivery,generation:generation,selection:selection)}
                else if value?["measurement"] == nil,value?["mode"] as? String != "multihop",let value,let ms=RouterVPNLiveHTTPSReceipt.number(value,"median_ms"),ms>0 {self.clearLiveHTTPS();self.telemetryLiveLabel?.stringValue=String(format:"%.1f ms",ms);self.telemetryLiveLabel?.toolTip="HTTP RTT through the current private Router-node path."}
                else {self.clearLiveHTTPS();self.telemetryLiveLabel?.textColor = .secondaryLabelColor}
            }

            guard outsideMultihop, value?["connected"] as? Bool == false, let (entry, exit) = hopIDs,
                  let data = try? self.api.request("/api/multihop/live-latency", method: "POST", body: ["entry_id": entry, "exit_id": exit, "samples": 2], timeout: 8),
                  let draft = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  draft["entry_id"] as? String == entry, draft["exit_id"] as? String == exit,
                  draft["active_route_id"] == nil, draft["current_path"] == nil else { return }
            var parts: [String] = []
            for (key, expected, label) in [("entry", entry, "IN"), ("exit", exit, "OUT")] {
                if let row = draft[key] as? [String: Any], row["id"] as? String == expected,
                   let ms = RouterVPNLiveHTTPSReceipt.number(row, "median_ms"), ms > 0 {
                    parts.append(String(format: "%@ %.1f", label, ms))
                }
            }
            let summary = parts.joined(separator: " • ")
            DispatchQueue.main.async {
                guard delivery.generation == generation, delivery.liveRoute == nil, self.window?.isVisible == true,
                      self.connectionProfileSelectionGeneration == selection, !self.liveHTTPSPaused() else { return }
                self.telemetryHopLabel?.stringValue = summary
            }
        }
    }

    @objc private func openUnifiedPerformance() {
        if let existing = objc_getAssociatedObject(self, &telemetryPerformanceControllerKey) as? RouterVPNMacPerformanceController, !existing.closed {
            existing.showWindow(nil); existing.window?.makeKeyAndOrderFront(nil); return
        }
        let controller = RouterVPNMacPerformanceController(product: self)
        objc_setAssociatedObject(self, &telemetryPerformanceControllerKey, controller, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        controller.window?.center(); controller.showWindow(nil); controller.window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func openExternalComparison() {
        if let existing = objc_getAssociatedObject(self, &telemetryExternalComparisonControllerKey) as? RouterVPNMacExternalComparisonController, !existing.closed {
            existing.showWindow(nil); existing.window?.makeKeyAndOrderFront(nil); return
        }
        let controller = RouterVPNMacExternalComparisonController(api: api, product: self)
        objc_setAssociatedObject(self, &telemetryExternalComparisonControllerKey, controller, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        controller.window?.center(); controller.showWindow(nil); controller.window?.makeKeyAndOrderFront(nil)
    }

    func showOrderedPrefixCandidates(savedPath: Bool = false, savedPrefix: Bool = false,
                                     draft: [String: Any]? = nil, position: Int = 0,
                                     choose: (([String: Any]) throws -> Void)? = nil) {
        if let existing = objc_getAssociatedObject(self,&telemetryOrderedCandidatesKey) as? RouterVPNMacOrderedCandidates, !existing.closed {
            if (draft == nil && existing.matchesPurpose(savedPath: savedPath, savedPrefix: savedPrefix)) || !existing.closeForPurposeChange() {
                existing.showWindow(nil); existing.window?.makeKeyAndOrderFront(nil); return
            }
        }
        let controller=RouterVPNMacOrderedCandidates(savedPath: savedPath, savedPrefix: savedPrefix, draft: draft, position: position, choose: choose);objc_setAssociatedObject(self,&telemetryOrderedCandidatesKey,controller,.OBJC_ASSOCIATION_RETAIN_NONATOMIC);controller.showWindow(nil)
    }
    fileprivate func showPerformanceMTU() { showMTUPanel(retest: true) }
    fileprivate func showPerformanceExternalComparison() { openExternalComparison() }

}

// Main-thread owner shared by the panel and its cancellable native request.
// HTTP cancellation retires the client task; backend admission remains held
// independently until transfers, the captured path observer and MTU work drain.
private final class RouterVPNMacPerformanceMeasurement {
    enum Kind { case live, node, speed, hops }
    let baseURL: URL
    private(set) var running = false
    private(set) var cancelled = false
    private(set) var closed = false
    private var generation: UInt64 = 0
    private var request: RouterVPNMacSpeedLabTransport?
    var changed: ((String) -> Void)?

    private struct ExtendedRoute: Equatable {
        let source, config, token: String
        let selected, generation: String?
        let ids: [String]
        let pairedWireGuard: Bool
        let externalFinal: String?
        let pairedPrefixNodes: Int?
        let localRoles: [String]?
        init?(_ root: [String: Any], count: Int, token: String, entry: String, exit: String) {
            func digest(_ value: Any?) -> String? {
                guard let text = value as? String, text.utf8.count == 64,
                      text.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
                return text
            }
            let selectedSource = root["ordered_original_source"] != nil
            let key = selectedSource ? "ordered_original_source" : "ordered_local_source"
            guard (2...96).contains(count), root[selectedSource ? "ordered_local_source" : "ordered_original_source"] == nil,
                  let record = root[key] as? [String: Any] else { return nil }
            let mapped = record.keys.contains(selectedSource ? "selected_roles_json" : "local_roles_json")
            if record.keys.contains("external_final_node_id") {
                guard let id = record["external_final_node_id"] as? String, id == exit, id != entry,
                      mapped || count >= 3 else { return nil }
                externalFinal = id
            } else {
                guard mapped || count >= 9 else { return nil }
                externalFinal = nil
            }
            if selectedSource {
                var fields: Set<String> = ["source_sha256", "config_sha256", "generation_sha256", "selected_execution", "node_ids"]
                if externalFinal != nil { fields.insert("external_final_node_id") }
                if mapped {
                    guard let roles = RouterVPNSelectedPublicInventory.localRoles(record["selected_roles_json"], count: count) else { return nil }
                    fields.insert("selected_roles_json"); localRoles = roles
                } else { localRoles = nil }
                guard Set(record.keys) == fields,
                      let winner = record["selected_execution"] as? String, ["local", "server"].contains(winner), root["execution"] as? String == winner,
                      let epoch = digest(record["generation_sha256"]) else { return nil }
                selected = winner; generation = epoch; pairedWireGuard = false; pairedPrefixNodes = nil
            } else {
                var fields: Set<String> = ["source_sha256", "config_sha256", "node_ids"]
                if externalFinal != nil { fields.insert("external_final_node_id") }
                if let value = record["paired_wireguard"] {
                    guard let flag = value as? NSNumber, CFGetTypeID(flag) == CFBooleanGetTypeID(), flag.boolValue else { return nil }
                    fields.insert("paired_wireguard")
                    pairedWireGuard = true
                } else { pairedWireGuard = false }
                if let raw = record["paired_prefix_nodes"] {
                    guard !pairedWireGuard, let number = raw as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
                          let packets = Int(number.stringValue), (1..<count-1).contains(packets) else { return nil }
                    fields.insert("paired_prefix_nodes"); pairedPrefixNodes = packets
                } else { pairedPrefixNodes = nil }
                if record.keys.contains("local_roles_json") {
                    guard !pairedWireGuard, pairedPrefixNodes == nil,
                          let roles = RouterVPNSelectedPublicInventory.localRoles(record["local_roles_json"], count: count) else { return nil }
                    fields.insert("local_roles_json"); localRoles = roles
                } else { localRoles = nil }
                guard Set(record.keys) == fields, root["execution"] as? String == "local", externalFinal == nil || (!pairedWireGuard && pairedPrefixNodes == nil) else { return nil }
                selected = nil; generation = nil
            }
            if let roles = localRoles, (roles.last == "public-path") != (externalFinal != nil) { return nil }
            guard let source = digest(record["source_sha256"]), let config = digest(record["config_sha256"]),
                  let ids = record["node_ids"] as? [String], ids.count == count, Set(ids).count == count,
                  ids.first == entry, ids.last == exit, ids.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 && $0.rangeOfCharacter(from: .controlCharacters) == nil }) else { return nil }
            if externalFinal != nil && !ids.allSatisfy({ $0.range(of: #"\A[A-Za-z0-9_-]{1,64}\z"#, options: .regularExpression) != nil }) { return nil }
            self.source = source; self.config = config; self.ids = ids; self.token = token
        }
        func matches(_ data: Data) -> Bool {
            guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let connected = root["connected"] as? NSNumber, CFGetTypeID(connected) == CFBooleanGetTypeID(), connected.boolValue,
                  root["mode"] as? String == "multihop", selected == nil || root["execution"] as? String == selected, root["entry_id"] as? String == ids.first, root["exit_id"] as? String == ids.last,
                  root["ordered_capture"] as? String == token, root["ordered_nodes"] as? NSNumber == NSNumber(value: ids.count),
                  root["bytes"] as? NSNumber == 8388608, let rows = root["hops"] as? [[String: Any]], rows.count == ids.count,
                  ExtendedRoute(root, count: ids.count, token: token, entry: ids[0], exit: ids[ids.count-1]) == self else { return false }
            for (i, row) in rows.enumerated() {
                let interior = i > 0 && i < ids.count - 1
                let role = i == 0 ? "entry" : interior ? "intermediate" : "exit"
                let publicPath = localRoles.map { $0[i] == "public-path" } ?? (externalFinal != nil ? i > 0 : interior && !pairedWireGuard && i >= (pairedPrefixNodes ?? 1))
                let prefix = (selected.map { "Cumulative " + $0 + " path through node " } ?? "Cumulative path through node ") + "\(i+1) of \(ids.count)" + (publicPath ? " to the public benchmark" : "")
                guard row["role"] as? String == role, row["router_id"] as? String == ids[i],
                      row["speed_label"] as? String == prefix + " transfer", row["latency_label"] as? String == prefix + " HTTP response",
                      let speed = row["speed"] as? [String: Any], speed["router_id"] as? String == ids[i], speed["bytes"] as? NSNumber == 8388608,
                      let latency = row["latency"] as? [String: Any], latency["router_id"] as? String == ids[i] else { return false }
            }
            return true
        }
    }

    init(baseURL: URL) { self.baseURL = baseURL }
    deinit { request?.cancel() }

    @discardableResult func start(_ kind: Kind) -> Bool {
        guard !closed, !running else { return false }
        generation &+= 1
        let owner = generation
        running = true; cancelled = false
        switch kind {
        case .live:
            changed?("Measuring current tunnel RTT…")
            perform("/api/connection/live-latency", body: ["samples": 5], timeout: 12, owner: owner)
        case .node:
            changed?("Running 50-sample selected-node benchmark…")
            perform("/api/profiles", body: nil, timeout: 5, owner: owner) { [weak self] data in
                guard let self else { return }
                guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      let id = root["selected_id"] as? String, !id.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    self.finish(.failure(Self.issue("Select a AI-Board-VPN node first.")), owner: owner); return
                }
                self.perform("/api/profile/latency", body: ["id": id, "samples": 50], timeout: 180, owner: owner)
            }
        case .speed:
            changed?("Transferring 8 MiB down and 8 MiB up through the current VPN path; Auto MTU is held during the transfer…")
            perform("/api/connection/speed-test", body: ["bytes": 8 * 1024 * 1024], timeout: 45, owner: owner)
        case .hops:
            changed?("Checking the complete active multihop graph before measuring every cumulative prefix…")
            perform("/api/multihop/status", body: nil, timeout: 5, owner: owner) { [weak self] data in
                guard let self else { return }
                guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                      let connected = root["connected"] as? NSNumber,
                      CFGetTypeID(connected) == CFBooleanGetTypeID(), connected.boolValue,
                      let entry = root["entry_id"] as? String, let exit = root["exit_id"] as? String,
                      !entry.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      !exit.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, entry != exit else {
                    self.finish(.failure(Self.issue("Connect an actual multihop graph with different entry and exit nodes first.")), owner: owner); return
                }
                var body: [String: Any] = ["entry_id": entry, "exit_id": exit, "bytes": 4 * 1024 * 1024]
                var timeout: TimeInterval = 70
                var extended: ExtendedRoute?
                if root["ordered_capture"] != nil || root["ordered_nodes"] != nil || root["ordered_local_source"] != nil || root["ordered_original_source"] != nil {
                    guard let capture = root["ordered_capture"] as? String, capture.utf8.count == 64,
                          capture.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                          let count = root["ordered_nodes"] as? NSNumber, CFGetTypeID(count) != CFBooleanGetTypeID(),
                          count.doubleValue.rounded() == count.doubleValue, (2...96).contains(count.intValue) else {
                        self.finish(.failure(Self.issue("The ordered native route has no complete measurement capture.")), owner: owner); return
                    }
                    if count.intValue > 8 || root["ordered_local_source"] != nil || root["ordered_original_source"] != nil {
                        extended = ExtendedRoute(root, count: count.intValue, token: capture, entry: entry, exit: exit)
                        guard let route = extended, root["execution"] as? String == (route.selected ?? "local") else {
                            self.finish(.failure(Self.issue("The ordered native route has no complete measurement capture.")), owner: owner); return
                        }
                    }
                    body["ordered_capture"] = capture; body["bytes"] = 8 * 1024 * 1024; timeout = 100
                }
                if let extended {
                    self.perform("/api/multihop/speed-test", body: body, timeout: timeout, owner: owner) { data in
                        self.finish(extended.matches(data) ? .success(data) : .failure(Self.issue("The throughput result belongs to another ordered route.")), owner: owner)
                    }
                } else {
                    self.perform("/api/multihop/speed-test", body: body, timeout: timeout, owner: owner) { data in
                        let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                        let unexpected = root?["ordered_local_source"] != nil || root?["ordered_original_source"] != nil || ((root?["ordered_nodes"] as? NSNumber)?.intValue ?? 0) > 8
                        self.finish(unexpected ? .failure(Self.issue("The throughput result belongs to another ordered route.")) : .success(data), owner: owner)
                    }
                }
            }
        }
        return true
    }

    func cancel() {
        guard running, !cancelled else { return }
        cancelled = true
        if !closed { changed?("Cancelling the owned request…") }
        request?.cancel()
    }

    func close() {
        closed = true
        cancel()
        // Keep the request until its completion. Forced teardown still cancels
        // real network work; a stale callback cannot publish into another panel.
    }

    private static func issue(_ message: String) -> Error {
        NSError(domain: "RouterVPNPerformance", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    private func perform(_ path: String, body: [String: Any]?, timeout: TimeInterval, owner: UInt64,
                         next: ((Data) -> Void)? = nil) {
        guard !closed, !cancelled, running, generation == owner else { return }
        do {
            guard let url = URL(string: path, relativeTo: baseURL)?.absoluteURL else { throw Self.issue("The local controller endpoint is unavailable.") }
            let owned = try RouterVPNMacSpeedLabTransport(url: url, body: body, timeout: timeout) { [weak self] result in
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.generation == owner, self.running else { return }
                    self.request = nil
                    if self.closed { self.running = false; return }
                    if self.cancelled { self.finish(result, owner: owner); return }
                    if case .success(let data) = result, let next { next(data) }
                    else { self.finish(result, owner: owner) }
                }
            }
            request = owned; owned.start()
        } catch { finish(.failure(error), owner: owner) }
    }

    private func finish(_ result: Result<Data, Error>, owner: UInt64) {
        guard generation == owner, running else { return }
        request = nil; running = false
        guard !closed else { return }
        if cancelled {
            changed?("Client request cancelled. Controller cleanup may still be pending; another throughput test may remain unavailable until that work retires.")
            return
        }
        switch result {
        case .success(let data): changed?(String(data: data, encoding: .utf8) ?? "No result")
        case .failure(let error): changed?(error.localizedDescription)
        }
    }
}

private final class RouterVPNMacPerformanceController: NSWindowController, NSWindowDelegate {
    fileprivate private(set) var closed = false
    private var closeWanted = false
    private weak var product: ProductWindowController?
    private let measurement = RouterVPNMacPerformanceMeasurement(baseURL: routerVPNProductBaseURL)
    private let result = NSTextField(wrappingLabelWithString: "Choose a real measurement.")
    private let cancelButton = NSButton(title: "Cancel measurement", target: nil, action: nil)
    private var actions: [NSButton] = []

    init(product: ProductWindowController) {
        self.product = product
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 760, height: 470), styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        super.init(window: panel)
        panel.title = "AI-Board-VPN Performance"; panel.minSize = NSSize(width: 600, height: 380); panel.delegate = self
        let stack = NSStackView(); stack.orientation = .vertical; stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 18, bottom: 18, right: 18)
        let title = NSTextField(labelWithString: "Latency & path performance"); title.font = .systemFont(ofSize: 22, weight: .bold); stack.addArrangedSubview(title)
        let note = NSTextField(wrappingLabelWithString: "Private-node RTT measures the active private tunnel. External live response measures three HTTPS responses after TLS through the proved path and expires after ten seconds. Real path speed transfers to the active exit. Routed hop speeds measure the active entry and exit independently through the actual graph; unreachable hops keep their error. Each transfer reports actual bytes and elapsed time. Auto MTU is held during throughput measurements.")
        note.textColor = .secondaryLabelColor; stack.addArrangedSubview(note)
        result.font = .monospacedSystemFont(ofSize: 12, weight: .regular); result.isSelectable = true
        result.identifier = NSUserInterfaceItemIdentifier("telemetry-performance-result"); stack.addArrangedSubview(result)
        let row = NSStackView(); row.orientation = .horizontal; row.spacing = 8
        for (tag, title) in ["Live path response", "50-sample selected node", "Real path speed", "Routed hop speeds", "Throughput + Auto MTU"].enumerated() {
            let button = NSButton(title: title, target: self, action: #selector(measure(_:)))
            button.tag = tag; button.bezelStyle = .rounded; actions.append(button); row.addArrangedSubview(button)
        }
        stack.addArrangedSubview(row)
        let external = NSButton(title: "Compare external paths / connect fastest", target: self, action: #selector(compareExternal))
        external.bezelStyle = .rounded; actions.append(external); stack.addArrangedSubview(external)
        let candidates = NSButton(title: "Candidates through connected prefix", target: self, action: #selector(prefixCandidates))
        candidates.bezelStyle = .rounded; actions.append(candidates); stack.addArrangedSubview(candidates)
        let savedCandidates = NSButton(title: "Test saved Local path", target: self, action: #selector(savedPathCandidates))
        savedCandidates.bezelStyle = .rounded; actions.append(savedCandidates)
        let prefixOnly = NSButton(title: "Test selected prefix only", target: self, action: #selector(savedPrefixCandidates))
        prefixOnly.bezelStyle = .rounded; actions.append(prefixOnly)
        let savedRow = NSStackView(views: [savedCandidates, prefixOnly]); savedRow.orientation = .horizontal; savedRow.spacing = 8; stack.addArrangedSubview(savedRow)
        let orderedLatency = NSButton(title: "50 responses per hop", target: self, action: #selector(measureOrderedLatency))
        orderedLatency.bezelStyle = .rounded; actions.append(orderedLatency); stack.addArrangedSubview(orderedLatency)
        cancelButton.target = self; cancelButton.action = #selector(cancelMeasurement); cancelButton.bezelStyle = .rounded
        cancelButton.isEnabled = false; stack.addArrangedSubview(cancelButton)
        measurement.changed = { [weak self] text in self?.render(text) }
        panel.contentView = stack
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    @objc private func measure(_ sender: NSButton) {
        guard !closed, !measurement.running else { return }
        switch sender.tag {
        case 0: measurement.start(.live)
        case 1: measurement.start(.node)
        case 2: measurement.start(.speed)
        case 3: measurement.start(.hops)
        case 4: product?.showPerformanceMTU()
        default: break
        }
    }
    @objc private func prefixCandidates() { if !closed, !measurement.running {product?.showOrderedPrefixCandidates()} }
    @objc private func savedPathCandidates() { if !closed, !measurement.running {product?.showOrderedPrefixCandidates(savedPath: true)} }
    @objc private func savedPrefixCandidates() { if !closed, !measurement.running {product?.showOrderedPrefixCandidates(savedPrefix: true)} }
    @objc private func measureOrderedLatency() { if !closed, !measurement.running { product?.showOrderedLatency() } }
    @objc private func compareExternal() { if !closed, !measurement.running { product?.showPerformanceExternalComparison() } }
    @objc private func cancelMeasurement() { measurement.cancel() }
    private func render(_ text: String) {
        guard !closed else { return }
        result.stringValue = text
        for action in actions { action.isEnabled = !measurement.running }
        cancelButton.isEnabled = measurement.running && !measurement.cancelled
        if closeWanted, !measurement.running { window?.performClose(nil) }
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if measurement.running { closeWanted = true; measurement.cancel(); return false }
        return true
    }
    func windowWillClose(_ notification: Notification) { closed = true; measurement.close() }
}

// This display parser contains no connection authority. Only a matching,
// complete controller result may show a score or a committed winner.
private enum RouterVPNExternalComparisonDisplay {
    static func token(_ value: Any?, count: Int) -> String? {
        guard let text = value as? String, text.count == count,
              text.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        return text
    }
    static func matches(_ value: [String: Any], request: String, cohort: String) -> Bool {
        token(value["request_id"], count: 32) == request && token(value["cohort_id"], count: 64) == cohort
    }
    static func score(_ row: [String: Any]) -> Double? {
        guard row["status"] as? String == "complete", let b = row["benchmark"] as? [String: Any],
              (b["schema"] as? NSNumber)?.intValue == 1,
              b["measurement"] as? String == "routed-https-response-after-tls",
              b["endpoint"] as? String == "https://speed.cloudflare.com/__down?bytes=1",
              (b["attempts"] as? NSNumber)?.intValue == 50,
              (b["failed"] as? NSNumber)?.intValue == 0,
              let d = b["distribution"] as? [String: Any], (d["samples"] as? NSNumber)?.intValue == 50,
              let value = (b["trimmed_mean_ms"] as? NSNumber)?.doubleValue, value.isFinite, value > 0 else { return nil }
        return value
    }
    static func rows(_ values: [[String: Any]], historical: Bool) -> String {
        var lines = [historical ? "Saved history — these values are not a current winner." : "50 routed HTTPS responses · 10% trimmed mean"]
        for row in values {
            let name = row["name"] as? String ?? row["id"] as? String ?? "External path"
            let entry = row["entry_name"] as? String ?? row["entry_id"] as? String ?? ""
            let route = entry.isEmpty ? "Direct saved path" : "Via \(entry)"
            if let ms = score(row) {
                let execution = row["execution"] as? String ?? ""
                lines.append(String(format: "%@ · %@ · %@ · %.2f ms", name, route, execution.capitalized, ms))
            } else {
                let state = row["failure"] as? String ?? row["status"] as? String ?? "Not measured"
                lines.append("\(name) · \(route) · \(state)")
            }
        }
        return lines.joined(separator: "\n")
    }
    static func state(_ value: [String: Any]) -> String {
        let stage = value["stage"] as? String ?? "Working"
        let progress = value["progress"] as? String ?? ""
        var text = stage.replacingOccurrences(of: "-", with: " ").capitalized
        if !progress.isEmpty { text += " · \(progress)" }
        if value["complete"] as? Bool == true {
            if value["committed"] as? Bool == true { text += value["stage"] as? String == "connected" ? "\nThe freshly proved winner is connected and selected." : "\nThe winner selection was saved. Check the current connection status." }
            else if value["restored"] as? Bool == true { text += "\nYour original connection state was restored." }
            else { text += "\nRestoration is unresolved; check the main connection status." }
            if value["drained"] as? Bool != true { text += "\nCleanup is pending. Retry Cancel." }
        }
        for key in ["failure", "warning"] { if let note = value[key] as? String, !note.isEmpty { text += "\n" + note } }
        return text
    }
}

private final class RouterVPNMacExternalComparisonController: NSWindowController, NSWindowDelegate {
    private let api: ProductAPI
    private weak var product: ProductWindowController?
    private let status = NSTextField(wrappingLabelWithString: "Loading saved external paths…")
    private let detail = NSTextView()
    private let compare = NSButton(title: "Compare external paths", target: nil, action: nil)
    private let fastest = NSButton(title: "Compare + connect fastest", target: nil, action: nil)
    private let cancel = NSButton(title: "Cancel", target: nil, action: nil)
    private var timer: Timer?
    private var inflight = false
    private var requestID = "", cohortID = ""
    private var choice: Bool?
    private var started = false, finished = true, cancelWanted = false, cancelAccepted = false, closeWanted = false
    private(set) var closed = false
    private var generation: UInt64 = 0
    private var nextPoll = Date.distantPast

    init(api: ProductAPI, product: ProductWindowController) {
        self.api = api; self.product = product
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 820, height: 560), styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.title = "Compare external paths"; window.minSize = NSSize(width: 640, height: 440)
        super.init(window: window); window.delegate = self
        let stack = NSStackView(); stack.orientation = .vertical; stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 18, bottom: 18, right: 18)
        let title = NSTextField(labelWithString: "Find the fastest saved external path")
        title.font = .systemFont(ofSize: 22, weight: .bold); stack.addArrangedSubview(title)
        let note = NSTextField(wrappingLabelWithString: "Each saved path uses its own entry, DNS and protection. Every valid path sends 50 HTTPS responses through its proved exit to the same Cloudflare endpoint. Timing starts after TLS; lowest 10% trimmed mean wins. Router TCP reachability is separate. Compare restores your original connection between trials; connecting the winner requires the explicit second action.")
        note.textColor = .secondaryLabelColor; stack.addArrangedSubview(note)
        stack.addArrangedSubview(status)
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true
        detail.isEditable = false; detail.isSelectable = true; detail.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        scroll.documentView = detail; detail.isVerticallyResizable = true; detail.autoresizingMask = [.width]
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 240).isActive = true; stack.addArrangedSubview(scroll)
        let row = NSStackView(); row.orientation = .horizontal; row.spacing = 8
        for button in [compare, fastest, cancel] { button.target = self; button.bezelStyle = .rounded; row.addArrangedSubview(button) }
        compare.action = #selector(comparePaths); fastest.action = #selector(connectFastest); cancel.action = #selector(cancelComparison)
        stack.addArrangedSubview(row); window.contentView = stack
        controls(); timer = Timer.scheduledTimer(withTimeInterval: 0.4, repeats: true) { [weak self] _ in self?.tick() }
        send("offer", path: "/api/speed-lab/external-comparison")
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    deinit { timer?.invalidate() }
    private func controls() {
        compare.isEnabled = !inflight && (!started || finished)
        fastest.isEnabled = compare.isEnabled
        cancel.isEnabled = started && !finished
    }
    @objc private func comparePaths() { begin(false) }
    @objc private func connectFastest() { begin(true) }
    private func begin(_ connect: Bool) {
        guard !closed, !inflight, !started || finished else { return }
        generation &+= 1; choice = connect; requestID = ""; cohortID = ""
        started = false; finished = true; cancelWanted = false; cancelAccepted = false
        status.stringValue = "Capturing the current saved paths…"
        send("offer", path: "/api/speed-lab/external-comparison")
    }
    @objc private func cancelComparison() {
        guard started, !finished else { return }
        cancelWanted = true; cancelAccepted = false
        status.stringValue = "Cancelling this comparison; waiting for its workers and original-state restoration."
        tick()
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if started && !finished { closeWanted = true; cancelComparison(); return false }
        return true
    }
    func windowWillClose(_ notification: Notification) {
        closed = true; generation &+= 1; timer?.invalidate(); timer = nil
    }
    private func tick() {
        guard !closed, !inflight, started, !finished, Date() >= nextPoll else { return }
        if cancelWanted && !cancelAccepted {
            send("cancel", path: "/api/speed-lab/external-comparison/cancel", body: ["request_id": requestID, "cohort_id": cohortID])
        } else {
            send("poll", path: "/api/speed-lab/external-comparison?request_id=" + requestID)
        }
    }
    private func send(_ phase: String, path: String, body: [String: Any]? = nil) {
        guard !closed, !inflight else { return }
        inflight = true; controls(); let captured = generation
        let needsIdle = phase == "offer" && choice != nil
        DispatchQueue.global(qos: .utility).async { [self] in
            let outcome: Result<[String: Any], Error>
            do {
                if needsIdle { try product?.requireMutationIdle("comparing saved external paths") }
                let data = try api.request(path, method: body == nil ? "GET" : "POST", body: body, timeout: 10)
                guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw NSError(domain: "RouterVPNExternalComparison", code: 1) }
                outcome = .success(value)
            } catch { outcome = .failure(error) }
            DispatchQueue.main.async { [self] in
                guard !closed, generation == captured else { return }
                inflight = false; nextPoll = Date().addingTimeInterval(0.6)
                switch outcome {
                case .success(let value): receive(value, phase: phase)
                case .failure(let error):
                    status.stringValue = "Comparison request failed: \(error.localizedDescription)"
                    if started && !finished { cancelWanted = true; cancelAccepted = false; status.stringValue += "\nCancellation will be retried; cleanup is not confirmed." }
                    else { choice = nil }
                }
                controls()
            }
        }
    }
    private func receive(_ value: [String: Any], phase: String) {
        if phase == "offer" {
            guard let request = RouterVPNExternalComparisonDisplay.token(value["request_id"], count: 32),
                  let cohort = RouterVPNExternalComparisonDisplay.token(value["cohort_id"], count: 64),
                  let candidates = value["candidates"] as? [[String: Any]], !candidates.isEmpty, candidates.count <= 128 else {
                status.stringValue = "Saved external paths could not be captured. Refresh and try again."; choice = nil; return
            }
            requestID = request; cohortID = cohort
            let history = (value["history"] as? [String: Any])?["rows"] as? [[String: Any]] ?? []
            detail.string = candidates.map { row in
                let name = row["name"] as? String ?? row["id"] as? String ?? "External path"
                let entry = row["has_entry"] as? Bool == true ? row["entry_id"] as? String ?? "saved entry" : "Direct"
                return "\(name) · \(entry) · \(row["protocol"] as? String ?? "")"
            }.joined(separator: "\n") + (history.isEmpty ? "" : "\n\n" + RouterVPNExternalComparisonDisplay.rows(history, historical: true))
            status.stringValue = "\(candidates.count) saved external paths. Choose Compare, or explicitly compare and connect the winner."
            if let warning = value["warning"] as? String, !warning.isEmpty { status.stringValue += "\n" + warning }
            if let connect = choice {
                started = true; finished = false
                send("start", path: "/api/speed-lab/external-comparison", body: ["request_id": requestID, "cohort_id": cohortID, "connect_fastest": connect])
            }
            return
        }
        guard RouterVPNExternalComparisonDisplay.matches(value, request: requestID, cohort: cohortID) else {
            status.stringValue = "A response belongs to another comparison. This result was discarded; cancelling only the captured request."
            cancelWanted = true; cancelAccepted = false; return
        }
        if phase == "cancel" { cancelAccepted = true }
        status.stringValue = RouterVPNExternalComparisonDisplay.state(value)
        detail.string = RouterVPNExternalComparisonDisplay.rows(value["rows"] as? [[String: Any]] ?? [], historical: false)
        finished = value["complete"] as? Bool == true && value["drained"] as? Bool == true
        if finished {
            choice = nil; product?.refreshAll(); product?.refreshUnifiedChrome(); product?.refreshUnifiedFastNodeMenu()
            if closeWanted { window?.performClose(nil) }
        } else if value["complete"] as? Bool == true && value["drained"] as? Bool != true {
            cancelWanted = true; cancelAccepted = false
        }
    }
}


// One panel retains its actual loopback task through cancellation completion.
// Reopening it cannot cancel another request or install an older result.
private final class RouterVPNMacFastestController: NSWindowController, NSWindowDelegate {
    private let status = NSTextField(wrappingLabelWithString: "Collecting 50 TCP samples per Router node. Incomplete candidates receive no score. Ranking uses the 10% trimmed mean.")
    private let progress = NSProgressIndicator()
    private let cancelButton = NSButton(title: "Cancel measurement", target: nil, action: nil)
    private var request: RouterVPNMacSpeedLabTransport?
    private var completed: ((String) -> Void)?
    private var started = false
    private var closeWanted = false
    private(set) var isRunning = false

    private let mode: (mode: String, layers: [String], transports: [String])
    init(mode: (mode: String, layers: [String], transports: [String]), completed: @escaping (String) -> Void) {
        self.mode = mode
        self.completed = completed
        let panel = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 190), styleMask: [.titled, .closable], backing: .buffered, defer: false)
        panel.title = "Find fastest Router node"
        panel.isReleasedWhenClosed = false
        super.init(window: panel)
        panel.delegate = self
        let stack = NSStackView(views: [status, progress, cancelButton])
        stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView(); panel.contentView = content; content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -20),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor),
            progress.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        progress.style = .bar; progress.isIndeterminate = true
        cancelButton.target = self; cancelButton.action = #selector(cancelOrClose)
        panel.center()
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) is not supported") }
    deinit { request?.cancel() }

    func start() {
        guard !started else { return }
        started = true; isRunning = true; progress.startAnimation(nil)
        do {
            guard let url = URL(string: "/api/profile/fastest", relativeTo: routerVPNProductBaseURL)?.absoluteURL else {
                throw NSError(domain: "RouterVPNMac", code: 1, userInfo: [NSLocalizedDescriptionKey: "The local controller endpoint is unavailable."])
            }
            var body: [String: Any] = ["samples": 50, "select": true, "connect_fastest": true, "mode": mode.mode.hasPrefix("custom:") ? "custom" : mode.mode]
            if !mode.transports.isEmpty { body["transports"] = mode.transports }
            else if !mode.layers.isEmpty { body["layers"] = mode.layers }
            let owned = try RouterVPNMacSpeedLabTransport(url: url, body: body, timeout: 435) { [weak self] result in
                DispatchQueue.main.async { [weak self] in self?.finish(result) }
            }
            request = owned; owned.start()
        } catch { finish(.failure(error)) }
    }

    @objc private func cancelOrClose() {
        if isRunning {
            cancelButton.isEnabled = false
            status.stringValue = "Cancelling this measurement; waiting for the owned request to finish. The current selection will be refreshed."
            request?.cancel()
        } else { window?.performClose(nil) }
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if isRunning { closeWanted = true; cancelOrClose(); return false }
        return true
    }
    func windowWillClose(_ notification: Notification) { request?.cancel() }

    private func finish(_ result: Result<Data, Error>) {
        guard isRunning else { return }
        isRunning = false; request = nil; progress.stopAnimation(nil)
        cancelButton.title = "Close"; cancelButton.isEnabled = true
        let message: String
        switch result {
        case .success(let data):
            // JSON booleans bridge to NSNumber too. Keep counts and timing values
            // numeric, and require an actual true boolean for selection.
            func number(_ value: Any?) -> Double? {
                guard let value = value as? NSNumber,
                      CFGetTypeID(value) != CFBooleanGetTypeID(), value.doubleValue.isFinite else { return nil }
                return value.doubleValue
            }
            if let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let connected = root["connected"] as? NSNumber, CFGetTypeID(connected) == CFBooleanGetTypeID(), connected.boolValue,
               let selected = root["selected"] as? NSNumber,
               CFGetTypeID(selected) == CFBooleanGetTypeID(), selected.boolValue,
               let winner = root["winner"] as? [String: Any],
               let id = winner["id"] as? String, !id.isEmpty, root["selected_id"] as? String == id,
               number(winner["samples"]) == 50, number(winner["failed"]) == 0,
               let ms = number(winner["trimmed_mean_ms"]), ms > 0 {
                let name = winner["name"] as? String ?? id
                message = String(format: "Connected to %@ · %.1f ms trimmed mean from 50 TCP samples.", name, ms)
            } else { message = "The controller did not confirm a complete 50-sample winner. Refresh the current selection and retest." }
        case .failure(let error):
            message = "Fastest selection did not complete: \(error.localizedDescription) Current selection refreshed."
        }
        status.stringValue = message
        let callback = completed; completed = nil; callback?(message)
        if closeWanted { window?.performClose(nil) }
    }
}

// Original completion timestamps survive every UI refresh. Candidate results
// retain their exact captured source and selected owner.
private enum RouterVPNOrderedCandidateDisplay {
    static func number(_ value: [String: Any], _ key: String) -> Double? {
        guard let n = value[key] as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(), n.doubleValue.isFinite else { return nil }; return n.doubleValue
    }
    static func flag(_ value: [String: Any], _ key: String) -> Bool {
        guard let n = value[key] as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return false }; return n.boolValue
    }
    static func falseFlag(_ value: [String: Any], _ key: String) -> Bool {
        guard let n = value[key] as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return false }; return !n.boolValue
    }
    static func purpose(_ value: [String: Any], scope: String) -> Bool {
        guard ["saved-complete-local","saved-prefix-local","draft-complete-selected","draft-prefix-append","draft-prefix-append-execution"].contains(scope), value["scope"] as? String == scope else { return false }
        return !["saved-prefix-local","draft-prefix-append","draft-prefix-append-execution"].contains(scope) || (falseFlag(value,"application_open") && falseFlag(value,"dns_open") && value["proof_scope"] as? String == "selected-prefix")
    }
    static func typedFinalResponseSource(_ rows: [[String:String]], position: Int) -> Bool {
        guard (3...8).contains(rows.count), position == rows.count - 2,
              rows[position]["kind"] == "external", ["socks5","http-connect","https-connect","openvpn"].contains(rows[position]["mode"] ?? ""),
              rows.last?["kind"] == "router-vpn", rows.last?["mode"] == "shadowsocks" else { return false }
        return rows.prefix(position).allSatisfy {
            $0["kind"] == "router-vpn" && ["wg","awg2-fast","awg2-strong"].contains($0["mode"] ?? "")
        }
    }
    static func responseSource(_ value: [String: Any], position: Int, draft: [String: Any]?) -> [[String: String]]? {
        if value.keys.contains("candidate_mode") {
            guard let mode=value["candidate_mode"] as? String,
                  let rows=value["response_source_nodes"] as? [[String:String]],
                  value["measurement"] as? String == "routed-candidate-response", number(value,"prefix_position") == Double(position),
                  let requested=value["requested_execution"] as? String, ["auto","server"].contains(requested),
                  let owners=value["response_executions"] as? [String], packetNodes(rows,position:position,mode:mode),
                  position != 0 || (requested == "server" && owners == ["server"]) ||
                    (requested == "auto" && [["local"],["local","server"]].contains(owners)) else { return nil }
            if let draft {
                guard draft["execution"] as? String == requested,
                      draft["nodes"] as? [[String:String]] == rows.map({ ["id":$0["id"]!,"mode":$0["mode"]!] }) else { return nil }
            }
            return rows
        }
        guard let rows = value["response_source_nodes"] as? [[String: String]], ((value.keys.contains("response_executions") ? 3 : 4)...96).contains(rows.count),
              number(value,"prefix_position") == Double(position),
              position >= 1, position <= rows.count - 2, position == rows.count - 2 || rows.count < 96 else { return nil }
        let typedFinal = value.keys.contains("response_executions") && typedFinalResponseSource(rows,position:position)
        var ids = Set<String>()
        for (i, row) in rows.enumerated() {
            let boundary = i == 0 || i == rows.count - 1
            let paired = row["kind"] == "router-vpn"
            if !typedFinal && !boundary && paired {
                guard i >= 2 else { return nil }
            }
            guard row.count == 3, let id = row["id"], (1...64).contains(id.utf8.count),
                  id.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }),
                  ids.insert(id).inserted, typedFinal || (i == 0 ? ["wg", "awg2-fast", "awg2-strong"].contains(row["mode"] ?? "") : row["mode"] == "shadowsocks"),
                  (boundary ? paired : paired || row["kind"] == "external") else { return nil }
        }
        if let draft {
            guard draft["execution"] as? String == "auto" || (value.keys.contains("response_executions") && draft["execution"] as? String == "server"), let nodes = draft["nodes"] as? [[String:String]],
                  nodes == rows.map({ ["id":$0["id"]!, "mode":$0["mode"]!] }) else { return nil }
        }
        return rows
    }
    static func publicInventory(_ value: [String:Any], position: Int, draft: [String:Any]?) -> [[String:String]]? {
        guard flag(value,"external_final"), let requested=value["requested_execution"] as? String, ["local","server","auto"].contains(requested),
              !value.keys.contains("response_source_nodes"),
              number(value,"prefix_position") == Double(position),
              let rows=value["public_response_source_nodes"] as? [[String:String]], (3...96).contains(rows.count),
              position>=1, position<rows.count-1 else { return nil }
        var ids=Set<String>()
        for (i,row) in rows.enumerated() {
            guard row.count==3, let id=row["id"], id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  ids.insert(id).inserted, (i == 0 ? ["wg", "awg2-fast", "awg2-strong"].contains(row["mode"] ?? "") : row["mode"] == "shadowsocks"),
                  row["kind"] == (i==0 ? "router-vpn":"external") else { return nil }
        }
        if let draft {
            guard draft["execution"] as? String == requested, flag(draft,"external_final"),
                  draft["nodes"] as? [[String:String]] == rows.map({ ["id":$0["id"]!,"mode":$0["mode"]!] }) else { return nil }
        }
        return rows
    }
    static func publicSource(_ value: [String:Any], position: Int, draft: [String:Any]?) -> [[String:String]]? {
        guard let rows=publicInventory(value,position:position,draft:draft) else { return nil }
        if value["requested_execution"] as? String == "local" {
            guard value["scope"] as? String != "draft-complete-selected",
                  ["selected_execution","selection_epoch","required_selected_execution","response_executions"].allSatisfy({ !value.keys.contains($0) }) else { return nil }
            return rows
        }
        return value.keys.contains("response_executions") && responseWinner(value,position:position,draft:draft) ? rows:nil
    }
    static func publicPath(_ choice:[String:Any], view:[String:Any], position:Int, draft:[String:Any]?, key:String) -> [[String:String]]? {
        guard let source=publicSource(view,position:position,draft:draft), source.count<96,
              choice["kind"] as? String == "external", let id=choice["id"] as? String,
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              !source.contains(where:{$0["id"]==id}), let path=choice[key] as? [[String:String]] else { return nil }
        var expected=source.map { ["id":$0["id"]!,"mode":$0["mode"]!] }
        expected.insert(["id":id,"mode":"shadowsocks"],at:position+1)
        return path==expected ? path:nil
    }
    // Connected three-node Compare catalogs predate the original-source map.
    static func legacyConnectedResponse(_ value: [String: Any], choices: [[String: Any]]) -> Bool {
        guard responseWinner(value, position: 1, draft: nil),
              let prefixes = value["prefixes"] as? [[String: Any]], prefixes.count == 2,
              number(prefixes[0], "position") == 0, let entryMode = prefixes[0]["mode"] as? String, ["wg", "awg2-fast", "awg2-strong"].contains(entryMode),
              number(prefixes[1], "position") == 1, prefixes[1]["mode"] as? String == "shadowsocks",
              let entry = prefixes[0]["id"] as? String, let middle = prefixes[1]["id"] as? String,
              !entry.isEmpty, !middle.isEmpty, entry != middle else { return false }
        return choices.allSatisfy { choice in
            guard choice["proposal_action"] == nil, choice["kind"] as? String == "router-vpn",
                  let id = choice["id"] as? String, !id.isEmpty, id != entry, id != middle else { return false }
            if choice["proposed_path"] == nil { return !(choice["save_reason"] as? String ?? "").isEmpty }
            return choice["proposed_path"] as? [[String:String]] == [
                ["id":entry,"mode":entryMode], ["id":middle,"mode":"shadowsocks"], ["id":id,"mode":"shadowsocks"]]
        }
    }
    static func responseDraft(_ draft: [String: Any]?, position: Int, view: [String:Any] = [:]) -> Bool {
        if view.keys.contains("response_source_nodes") { return responseSource(view,position:position,draft:draft) != nil }
        guard position == 1, draft?["execution"] as? String == "auto",
              let nodes = draft?["nodes"] as? [[String: String]] else { return false }
        return nodes.count == 3 && ["wg", "awg2-fast", "awg2-strong"].contains(nodes[0]["mode"] ?? "") && nodes.dropFirst().allSatisfy { $0["mode"] == "shadowsocks" }
    }
    static func responseProposal(_ choice: [String:Any], source: [[String:String]], position: Int) -> Bool {
        guard choice["kind"] as? String == "router-vpn", let id = choice["id"] as? String, id.range(of: #"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              source.indices.contains(position), source[position]["mode"] == "shadowsocks" || typedFinalResponseSource(source,position:position),
              !source.contains(where: { $0["id"] == id }), let proposal = choice["proposed_path"] as? [[String:String]] else { return false }
        let replacesFinal = position == source.count - 2
        guard choice["proposal_action"] as? String == (replacesFinal ? "save-final-profile" : "save-intermediate-profile") else { return false }
        var expected = source.map { ["id":$0["id"]!, "mode":$0["mode"]!] }
        if replacesFinal { expected.removeLast() }
        expected.insert(["id":id,"mode":"shadowsocks"], at: position + 1)
        return proposal == expected
    }
    static func responseWinner(_ value: [String: Any], position: Int, draft: [String: Any]?) -> Bool {
        if value.keys.contains("response_executions") {
            guard let owners = value["response_executions"] as? [String], let requested = value["requested_execution"] as? String,
                  requested == "server" ? owners == ["server"] : requested == "auto" && [["local"],["local","server"]].contains(owners),
                  (draft == nil || draft?["execution"] as? String == requested),
                  (value.keys.contains("public_response_source_nodes") ? publicInventory(value,position:position,draft:draft) != nil : responseSource(value,position:position,draft:draft) != nil) else { return false }
            if value["selected_execution"] == nil && value["selection_epoch"] == nil {
                guard draft != nil, value["scope"] as? String == "draft-complete-selected" else { return false }
                return owners.count == 1 ? value["required_selected_execution"] as? String == owners[0] : value["required_selected_execution"] == nil
            }
            guard let winner = value["selected_execution"] as? String, owners.contains(winner),
                  value["required_selected_execution"] as? String == winner, let raw = value["selection_epoch"] as? NSNumber,
                  CFGetTypeID(raw) != CFBooleanGetTypeID(), let epoch = UInt64(raw.stringValue) else { return false }
            return epoch > 0
        }
        let eligible = value.keys.contains("response_source_nodes") ? responseSource(value,position:position,draft:draft) != nil : position == 1
        guard eligible, value["requested_execution"] as? String == "auto",
              value["required_selected_execution"] as? String == "local", draft == nil || responseDraft(draft, position: position, view: value) else { return false }
        if value["selected_execution"] == nil && value["selection_epoch"] == nil {
            return draft != nil && value["scope"] as? String == "draft-complete-selected"
        }
        guard value["selected_execution"] as? String == "local", let raw = value["selection_epoch"] as? NSNumber,
              CFGetTypeID(raw) != CFBooleanGetTypeID(), let epoch = UInt64(raw.stringValue) else { return false }
        return epoch > 0
    }
    static func draftExecution(_ value: [String: Any], draft: [String: Any]?, position: Int,
                               catalog: Bool, winner: String, epoch: UInt64) -> Bool {
        guard let draft, let requested = draft["execution"] as? String, ["server","auto"].contains(requested) else { return true }
        guard value["requested_execution"] as? String == requested else { return false }
        if value.keys.contains("response_executions") && !responseWinner(value,position:position,draft:draft) { return false }
        if catalog {
            guard value["selected_execution"] == nil, value["selection_epoch"] == nil,
                  let nodes = draft["nodes"] as? [[String:String]], nodes.indices.contains(position),
                  let prefix = nodes[position]["id"], let mode = nodes[position]["mode"],
                  ["wg","awg2-fast","awg2-strong"].contains(mode) || (["routed-candidate-response","routed-public-candidate-response"].contains(value["measurement"] as? String ?? "") && responseWinner(value,position: position,draft: draft)),
                  let prefixes = value["prefixes"] as? [[String:Any]] else { return false }
            let rows = prefixes.filter { number($0,"position") == Double(position) }
            return rows.count == 1 && rows[0]["id"] as? String == prefix && rows[0]["mode"] as? String == mode
        }
        if value["selected_execution"] == nil, value["selection_epoch"] == nil {
            return winner.isEmpty && !flag(value,"accepted") && !flag(value,"reviewing") && !flag(value,"chosen") &&
                ((value["results"] as? [[String:Any]])?.isEmpty ?? true)
        }
        guard !flag(value,"admission_cancelled"), let selected = value["selected_execution"] as? String, ["local","server"].contains(selected),
              requested == "auto" || selected == "server", let raw = value["selection_epoch"] as? NSNumber,
              CFGetTypeID(raw) != CFBooleanGetTypeID(), let generation = UInt64(raw.stringValue), generation > 0 else { return false }
        if value["measurement"] as? String == "routed-candidate-response" && !responseWinner(value,position: position,draft: draft) {
            guard selected == "server", requested == "auto", value["required_selected_execution"] as? String == "local",
                  responseSource(value,position:position,draft:draft) != nil, flag(value,"native_down"),
                  ["running","accepted","reviewing"].allSatisfy({ falseFlag(value,$0) }), !flag(value,"chosen"), !flag(value,"saved"),
                  value["saved_profile_id"] as? String == "", let results = value["results"] as? [[String:Any]], results.isEmpty,
                  flag(value,"cancelled") || !(value["failure"] as? String ?? "").isEmpty else { return false }
        }
        return winner.isEmpty || (selected == winner && generation == epoch)
    }
    static func review(_ value: [String: Any], savedPath: Bool, scope: String = "saved-complete-local") -> Bool {
        guard flag(value, "accepted") else { return false }
        return !savedPath || (purpose(value,scope:scope) &&
            flag(value, "native_down") && flag(value, "reviewing") && falseFlag(value, "cleanup_pending") &&
            falseFlag(value, "running") && falseFlag(value, "cancelled") && falseFlag(value, "drained") && (value["saved_profile_id"] as? String) == "")
    }
    static func savesMeasuredFinal(_ choice: [String: Any], draft: [String: Any]?, position: Int, metric: String, view: [String:Any] = [:]) -> Bool {
        if appendPurpose(draft) { return false }
        if view["original_final"] != nil {
            return metric == "routed-candidate-response" && choice["proposal_action"] as? String == "save-final-profile" &&
                pairedFinalDraft(view,draft:draft,position:position) &&
                pairedFinalPath(choice,path:choice["proposed_path"] as? [[String:String]],view:view,position:position)
        }
        if view.keys.contains("candidate_mode") { return preparedPath(choice,path:choice["proposed_path"] as? [[String:String]],view:view,position:position,draft:draft) }
        if metric == "routed-public-candidate-response" {
            return draft != nil && choice["proposal_action"] as? String == "save-intermediate-profile" &&
                publicPath(choice,view:view,position:position,draft:draft,key:"proposed_path") != nil
        }
        if view.keys.contains("response_source_nodes") {
            guard let draft, metric == "routed-candidate-response",
                  let source = responseSource(view,position:position,draft:draft) else { return false }
            return responseProposal(choice,source:source,position:position)
        }
        if choice["proposal_action"] as? String == "save-intermediate-profile" {
            guard metric == "routed-candidate-response", let draft, draft["execution"] as? String == "local",
                  let original = draft["nodes"] as? [[String: String]], original.count < 96,
                  position >= 1, position + 2 < original.count, original[position]["mode"] == "shadowsocks",
                  original[position + 1]["mode"] == "shadowsocks", original.last?["mode"] == "shadowsocks",
                  choice["kind"] as? String == "router-vpn", let id = choice["id"] as? String, !id.isEmpty,
                  !original.contains(where: { $0["id"] == id }),
                  let proposed = choice["proposed_path"] as? [[String: String]] else { return false }
            var expected = original
            expected.insert(["id": id, "mode": "shadowsocks"], at: position + 1)
            return expected == proposed
        }
        guard metric == "routed-candidate-response", choice["proposal_action"] as? String == "save-final-profile",
              let draft, draft["execution"] as? String == "local" || responseDraft(draft,position: position, view: view), let original = draft["nodes"] as? [[String: String]],
              position > 0, position == original.count - 2, original[position]["mode"] == "shadowsocks",
              original.last?["mode"] == "shadowsocks", let id = choice["id"] as? String, choice["kind"] as? String == "router-vpn",
              !original.contains(where: { $0["id"] == id }), let proposed = choice["proposed_path"] as? [[String: String]] else { return false }
        return proposed == Array(original.dropLast()) + [["id": id, "mode": "shadowsocks"]]
    }
    static func responseDraftPath(_ choice: [String:Any], draft: [String:Any]?, position: Int, view: [String:Any]) -> [[String:String]]? {
        if appendPurpose(draft) {
            guard let path=choice["draft_path"] as? [[String:String]], appendPath(choice,path:path,view:view,position:position,draft:draft) else { return nil }
            return path
        }
        if view.keys.contains("candidate_mode") {
            guard let draft, view["candidate_mode"] as? String != "hysteria2", choice["draft_action"] as? String == "replace-measured-hop",
                  let path=choice["draft_path"] as? [[String:String]], preparedPath(choice,path:path,view:view,position:position,draft:draft) else { return nil }
            return path
        }
        if let draft, metric(view,position:position,draft:draft) == "routed-public-candidate-response" {
            guard choice["draft_action"] as? String == "insert-measured-hop" else { return nil }
            return publicPath(choice,view:view,position:position,draft:draft,key:"draft_path")
        }
        guard let draft, metric(view, position: position, draft: draft) == "routed-candidate-response",
              choice["draft_action"] as? String == "insert-measured-hop", choice["kind"] as? String == "router-vpn",
              let id = choice["id"] as? String, id.range(of: #"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              let original = draft["nodes"] as? [[String:String]], original.count < 96,
              position >= 1, position + 1 < original.count, !original.contains(where: { $0["id"] == id }),
              original[position]["mode"] == "shadowsocks",
              let path = choice["draft_path"] as? [[String:String]] else { return nil }
        if draft["execution"] as? String == "auto", original.count > 3 {
            guard responseSource(view,position:position,draft:draft) != nil else { return nil }
        }
        var expected = original
        expected.insert(["id":id,"mode":"shadowsocks"], at:position+1)
        return path == expected ? path : nil
    }
    static func sampleLabel(_ measurement: String) -> String {
        measurement == "routed-candidate-response" ? "private-agent responses" : measurement == "routed-public-candidate-response" ? "HTTPS exit responses after TLS" : "TCP connections"
    }
    static func pairedFinalEnvelope(_ value: [String:Any], position: Int, source: [String:Any]? = nil) -> Bool {
        guard let mode=value["candidate_mode"] as? String, ["hysteria2","wg","awg2-fast","awg2-strong"].contains(mode),
              let original=value["original_final"] as? [String:String], original.count == 2, original["mode"] == mode,
              original["id"]?.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              value["measurement"] as? String == "routed-candidate-response",
              (0...6).contains(position) || connectedPairedHysteriaFinal(source ?? value,position:position),
              number(value,"prefix_position") == Double(position),
              value["requested_execution"] == nil || value["requested_execution"] as? String == "local" else { return false }
        if let scope=value["scope"] as? String {
            guard ["saved-complete-local","saved-prefix-local"].contains(scope), purpose(value,scope:scope) else { return false }
            if value["origin"] != nil {
                guard scope == "saved-prefix-local", value["origin"] as? String == "editor-draft", value["requested_execution"] as? String == "local" else { return false }
            }
        } else if value["scope"] != nil || value["origin"] != nil { return false }
        return ["selected_execution","selection_epoch","required_selected_execution","response_executions","response_source_nodes","public_response_source_nodes","external_final"].allSatisfy { !value.keys.contains($0) }
    }
    static func pairedFinalDraft(_ value: [String:Any], draft: [String:Any]?, position: Int) -> Bool {
        guard let draft else { return value["origin"] == nil }
        guard draft["execution"] as? String == "local", value["scope"] as? String == "saved-prefix-local",
              value["origin"] as? String == "editor-draft", value["requested_execution"] as? String == "local",
              let nodes=draft["nodes"] as? [[String:String]], nodes.count == position+2,
              nodes.last == value["original_final"] as? [String:String],
              let prefixes=value["prefixes"] as? [[String:Any]], prefixes.count == position+1 else { return false }
        return prefixes.enumerated().allSatisfy { i,prefix in
            nodes[i]["id"] == prefix["id"] as? String && nodes[i]["mode"] == prefix["mode"] as? String
        }
    }
    // This exception belongs only to a fresh connected Local final catalog.
    // Saved/draft preparation and other final transports keep their own gates.
    static func connectedStreamPacketFinal(_ value: [String:Any], position: Int) -> Bool {
        guard position == 1, value["scope"] == nil, value["origin"] == nil,
              ["wg","awg2-fast","awg2-strong"].contains(value["candidate_mode"] as? String ?? ""), pairedFinalEnvelope(value,position:position),
              let prefixes=value["prefixes"] as? [[String:Any]], prefixes.count == 2,
              number(prefixes[0],"position") == 0,
              ["wg","awg2-fast","awg2-strong"].contains(prefixes[0]["mode"] as? String ?? ""),
              number(prefixes[1],"position") == 1, ["shadowsocks","hysteria2"].contains(prefixes[1]["mode"] as? String ?? ""),
              prefixes[1]["measurement"] as? String == "routed-candidate-response" else { return false }
        return true
    }
    // Descriptive complete Local rows. Every selection still captures a fresh
    // catalog; the original native source supplies measurement authority.
    static func connectedPairedPrefixes(_ value: [String:Any]) -> [[String:Any]]? {
        guard value["scope"] == nil, value["origin"] == nil,
              value["requested_execution"] == nil || value["requested_execution"] as? String == "local",
              let prefixes=value["prefixes"] as? [[String:Any]], (1..<96).contains(prefixes.count) else { return nil }
        var ids=Set<String>(), retainedStream=false
        for (i,row) in prefixes.enumerated() {
            guard number(row,"position") == Double(i), let id=row["id"] as? String,
                  id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  ids.insert(id).inserted, let mode=row["mode"] as? String else { return nil }
            let metric=row["measurement"] as? String
            if ["wg","awg2-fast","awg2-strong"].contains(mode) {
                guard row["measurement"] == nil || ["routed-tcp-connect","routed-candidate-response"].contains(metric ?? "") else { return nil }
            } else {
                guard ["shadowsocks","hysteria2"].contains(mode), metric == "routed-candidate-response" else { return nil }
                retainedStream = retainedStream || i > 0
            }
        }
        let entry=prefixes[0]["mode"] as? String ?? ""
        return ["shadowsocks","hysteria2"].contains(entry) || retainedStream ? prefixes : nil
    }
    // The immutable connected catalog retains the original native paired source
    // and companions. Status envelopes reuse it without granting preparation.
    static func connectedPairedHysteriaFinal(_ value: [String:Any], position: Int) -> Bool {
        let excluded=["scope","origin","purpose","proof_scope","application_open","dns_open","candidate_kind",
                      "selected_execution","selection_epoch","required_selected_execution","response_executions",
                      "response_source_nodes","public_response_source_nodes","external_final"]
        guard (0...94).contains(position), value["candidate_mode"] as? String == "hysteria2",
              excluded.allSatisfy({ !value.keys.contains($0) }),
              let prefixes=connectedPairedPrefixes(value), prefixes.count == position+1,
              let original=value["original_final"] as? [String:String], original.count == 2,
              original["mode"] == "hysteria2", let id=original["id"],
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil else { return false }
        return !prefixes.contains { $0["id"] as? String == id }
    }
    static func connectedPairedStreamPosition(_ value: [String:Any], position: Int) -> Bool {
        guard !value.keys.contains("candidate_mode"), !value.keys.contains("original_final"),
              let prefixes=connectedPairedPrefixes(value), prefixes.indices.contains(position) else { return false }
        return ["shadowsocks","hysteria2"].contains(prefixes[position]["mode"] as? String ?? "")
    }
    static func connectedPairedStreamPath(_ choice: [String:Any], path: [[String:String]]?, view: [String:Any]) -> Bool {
        guard let prefixes=connectedPairedPrefixes(view), let raw=number(view,"prefix_position"),
              raw >= 0, raw < Double(prefixes.count), raw.rounded(.towardZero) == raw,
              let path, path.count <= 96, let id=choice["id"] as? String,
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil else { return false }
        let position=Int(raw), insertion=position < prefixes.count-1
        guard ["shadowsocks","hysteria2"].contains(prefixes[position]["mode"] as? String ?? ""),
              path.count == prefixes.count + (insertion ? 2 : 1) else { return false }
        var ids=Set<String>()
        for (i,node) in path.enumerated() {
            guard node.count == 2, let nodeID=node["id"], let mode=node["mode"],
                  nodeID.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  ids.insert(nodeID).inserted else { return false }
            if i == position+1 {
                guard nodeID == id, mode == "shadowsocks" else { return false }
            } else if insertion && i == path.count-1 {
                guard ["shadowsocks","hysteria2"].contains(mode) else { return false }
            } else {
                let original=i > position+1 ? i-1 : i
                guard prefixes.indices.contains(original), nodeID == prefixes[original]["id"] as? String,
                      mode == prefixes[original]["mode"] as? String else { return false }
            }
        }
        return true
    }
    static func connectedPairedStreamCatalog(_ value: [String:Any], position: Int) -> Bool {
        let excluded=["scope","origin","purpose","proof_scope","application_open","dns_open","candidate_mode","candidate_kind",
                      "original_final","selected_execution","selection_epoch","required_selected_execution",
                      "response_executions","response_source_nodes","public_response_source_nodes","external_final"]
        guard number(value,"schema") == 1, number(value,"samples") == 50,
              number(value,"prefix_position") == Double(position), value["measurement"] as? String == "routed-candidate-response",
              excluded.allSatisfy({ !value.keys.contains($0) }),
              let prefixes=connectedPairedPrefixes(value), prefixes.indices.contains(position),
              ["shadowsocks","hysteria2"].contains(prefixes[position]["mode"] as? String ?? ""),
              let choices=value["candidates"] as? [[String:Any]], !choices.isEmpty else { return false }
        let originalIDs=Set(prefixes.compactMap { $0["id"] as? String })
        var ids=Set<String>(), retainedFinal: [String:String]?
        for choice in choices {
            guard choice["kind"] as? String == "router-vpn", let id=choice["id"] as? String,
                  id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  !originalIDs.contains(id), ids.insert(id).inserted,
                  ["draft_action","draft_path","proposal_action"].allSatisfy({ !choice.keys.contains($0) }) else { return false }
            if choice.keys.contains("proposed_path") {
                guard let path=choice["proposed_path"] as? [[String:String]],
                      connectedPairedStreamPath(choice,path:path,view:value) else { return false }
                if position < prefixes.count-1 {
                    guard retainedFinal == nil || retainedFinal == path.last else { return false }
                    retainedFinal=path.last
                }
            } else if (choice["save_reason"] as? String ?? "").isEmpty { return false }
        }
        return retainedFinal == nil || !ids.contains(retainedFinal?["id"] ?? "")
    }
    static func pairedFinalPath(_ choice: [String:Any], path: [[String:String]]?, view: [String:Any], position: Int) -> Bool {
        let pairedHysteria=connectedPairedHysteriaFinal(view,position:position)
        guard (0...6).contains(position) || pairedHysteria, let prefixes=view["prefixes"] as? [[String:Any]], prefixes.count == position+1,
              let original=view["original_final"] as? [String:String], let path, path.count == position+2, choice["kind"] as? String == "router-vpn", let id=choice["id"] as? String,
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              !choice.keys.contains("draft_action"), !choice.keys.contains("draft_path"),
              choice["proposal_action"] == nil || choice["proposal_action"] as? String == "save-final-profile" else { return false }
        var ids=Set<String>()
        for (i,node) in path.enumerated() {
            guard node.count == 2, let nodeID=node["id"], nodeID != original["id"], nodeID.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  ids.insert(nodeID).inserted else { return false }
            if i == position+1 {
                guard nodeID == id, node["mode"] == view["candidate_mode"] as? String else { return false }
            } else {
                let prefix=prefixes[i]
                guard number(prefix,"position") == Double(i), let mode=prefix["mode"] as? String,
                      (["wg","awg2-fast","awg2-strong"].contains(mode) || pairedHysteria ||
                        i == 1 && connectedStreamPacketFinal(view,position:position)),
                      node["mode"] == mode, nodeID == prefix["id"] as? String else { return false }
            }
        }
        return true
    }
    static func pairedFinalCatalog(_ value: [String:Any], position: Int) -> Bool {
        guard pairedFinalEnvelope(value,position:position), number(value,"schema") == 1, number(value,"samples") == 50,
              let choices=value["candidates"] as? [[String:Any]], !choices.isEmpty,
              let prefixes=value["prefixes"] as? [[String:Any]] else { return false }
        var ids=Set<String>()
        guard choices.allSatisfy({ choice in
            guard let id=choice["id"] as? String else { return false }
            return pairedFinalPath(choice,path:choice["proposed_path"] as? [[String:String]],view:value,position:position) && ids.insert(id).inserted
        }) else { return false }
        return prefixes.enumerated().allSatisfy { i,prefix in
            if i == position { return prefix["measurement"] as? String == "routed-candidate-response" }
            return prefix["measurement"] == nil || ["routed-tcp-connect","routed-candidate-response"].contains(prefix["measurement"] as? String ?? "")
        }
    }
    // Public shape only; the retained view binds private imports and layers.
    static func packetNodes(_ nodes: [[String:String]], position: Int, mode: String) -> Bool {
        guard ["wg","awg2-fast","awg2-strong"].contains(mode), (3...96).contains(nodes.count),
              (0..<(nodes.count-2)).contains(position) else { return false }
        var ids=Set<String>()
        for (i,node) in nodes.enumerated() {
            guard node.count == 3, let id=node["id"], let nodeMode=node["mode"],
                  id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil, ids.insert(id).inserted else { return false }
            if node["kind"] == "external" {
                guard nodes.count <= 8, i > 0, i < nodes.count-1, i != position+1,
                      nodeMode == "shadowsocks", nodes.last?["mode"] == "shadowsocks" else { return false }
            } else {
                guard node["kind"] == "router-vpn",
                      (i == nodes.count-1 ? ["shadowsocks","hysteria2"]:["wg","awg2-fast","awg2-strong"]).contains(nodeMode),
                      nodes.count <= 8 || nodeMode == (i == nodes.count-1 ? "shadowsocks":"wg") else { return false }
            }
        }
        return nodes[position+1]["mode"] == mode
    }
    static func packetSource(_ value: [String:Any], position: Int) -> [[String:String]]? {
        if ["auto","server"].contains(value["requested_execution"] as? String ?? "") || value.keys.contains("response_executions") {
            guard ["original_final","scope","origin","proof_scope","application_open","dns_open","public_response_source_nodes","external_final"].allSatisfy({!value.keys.contains($0)}),
                  responseWinner(value,position:position,draft:nil) else { return nil }
            return responseSource(value,position:position,draft:nil)
        }
        guard let mode=value["candidate_mode"] as? String, ["wg","awg2-fast","awg2-strong"].contains(mode),
              value["measurement"] as? String == "routed-candidate-response", number(value,"prefix_position") == Double(position),
              let nodes=value["response_source_nodes"] as? [[String:String]], (3...96).contains(nodes.count), (0..<(nodes.count-2)).contains(position),
              value["requested_execution"] == nil || value["requested_execution"] as? String == "local",
              ["original_final","scope","origin","selected_execution","selection_epoch","required_selected_execution","response_executions","public_response_source_nodes","external_final"].allSatisfy({!value.keys.contains($0)}) else { return nil }
        return packetNodes(nodes,position:position,mode:mode) ? nodes:nil
    }
    static func packetPath(_ choice: [String:Any], path: [[String:String]]?, view: [String:Any], position: Int) -> Bool {
        guard let nodes=packetSource(view,position:position), let path, path.count == nodes.count,
              choice["kind"] as? String == "router-vpn", let id=choice["id"] as? String,
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil, !nodes.contains(where:{$0["id"] == id}),
              choice["proposal_action"] as? String == "save-intermediate-profile", !choice.keys.contains("draft_action"), !choice.keys.contains("draft_path") else { return false }
        return path.enumerated().allSatisfy { i,node in
            guard node.count == 2 else { return false }
            return i == position+1 ? node["id"] == id && node["mode"] == view["candidate_mode"] as? String : node["id"] == nodes[i]["id"] && node["mode"] == nodes[i]["mode"]
        }
    }
    static func packetCatalog(_ value: [String:Any], position: Int) -> Bool {
        guard let nodes=packetSource(value,position:position), number(value,"schema") == 1, number(value,"samples") == 50,
              let choices=value["candidates"] as? [[String:Any]], !choices.isEmpty,
              let prefixes=value["prefixes"] as? [[String:Any]], prefixes.count == nodes.count-1 else { return false }
        var ids=Set<String>()
        guard choices.allSatisfy({ choice in
            guard let id=choice["id"] as? String else { return false }
            return packetPath(choice,path:choice["proposed_path"] as? [[String:String]],view:value,position:position) && ids.insert(id).inserted
        }) else { return false }
        return prefixes.enumerated().allSatisfy { i,prefix in
            guard number(prefix,"position") == Double(i), prefix["id"] as? String == nodes[i]["id"], prefix["mode"] as? String == nodes[i]["mode"] else { return false }
            if i == position { return prefix["measurement"] as? String == "routed-candidate-response" }
            return prefix["measurement"] == nil || ["routed-tcp-connect","routed-candidate-response"].contains(prefix["measurement"] as? String ?? "")
        }
    }

    static func appendPurpose(_ value: [String:Any]?) -> Bool {
        ["draft-prefix-append","draft-prefix-append-execution"].contains(value?["purpose"] as? String ?? "")
    }
    static func appendRequested(_ draft: [String:Any]?) -> String? {
        guard let draft else { return nil }
        if draft["purpose"] as? String == "draft-prefix-append" { return draft["requested_execution"] == nil ? "local":nil }
        guard draft["purpose"] as? String == "draft-prefix-append-execution",
              let requested=draft["requested_execution"] as? String, ["server","auto"].contains(requested) else { return nil }
        return requested
    }
    static func appendDigest(_ value: Any?, count: Int = 64) -> Bool {
        guard let text=value as? String else { return false }
        return text.range(of:"\\A[0-9a-f]{\(count)}\\z",options:.regularExpression) != nil
    }
    static func appendExecutionCandidate(_ value: [String:Any], execution: String, entry: String, candidate: String) -> Bool {
        Set(value.keys) == Set(["execution","transport","entry_id","exit_id"]) && value["execution"] as? String == execution &&
            value["transport"] as? String == "ordered-prefix-append" && value["entry_id"] as? String == entry && value["exit_id"] as? String == candidate
    }
    static func appendExecutionMeasurement(_ value: [String:Any], execution: String, entry: String, candidate: String) -> Bool {
        guard Set(["candidate","eligible"]).isSubset(of:Set(value.keys)),
              Set(value.keys).isSubset(of:Set(["candidate","eligible","last_node_ms","external_ms","score_ms","failure"])),
              let identity=value["candidate"] as? [String:Any], appendExecutionCandidate(identity,execution:execution,entry:entry,candidate:candidate) else { return false }
        if flag(value,"eligible") {
            guard value["failure"] == nil, let last=number(value,"last_node_ms"), let external=number(value,"external_ms"), let score=number(value,"score_ms"),
                  last > 0, external > 0, score > 0 else { return false }
            return abs(score-(last/2+external/2)) <= max(0.000001,abs(score)*0.000000001)
        }
        guard falseFlag(value,"eligible"), let failure=value["failure"] as? String, !failure.isEmpty, value["score_ms"] == nil else { return false }
        return ["last_node_ms","external_ms"].allSatisfy { key in value[key] == nil || (number(value,key).map{$0 > 0} ?? false) }
    }
    static func appendExecutionSelection(_ value: [String:Any], winner: String, entry: String, candidate: String) -> Bool {
        guard Set(value.keys) == Set(["target","measurements","winner","final"]),
              ["https://1.1.1.1/cdn-cgi/trace","https://1.0.0.1/cdn-cgi/trace"].contains(value["target"] as? String ?? ""),
              let selected=value["winner"] as? [String:Any], appendExecutionCandidate(selected,execution:winner,entry:entry,candidate:candidate),
              let rows=value["measurements"] as? [[String:Any]], rows.count == 2 else { return false }
        var seen=Set<String>();var winning:[String:Any]?
        for row in rows {
            guard let identity=row["candidate"] as? [String:Any], let execution=identity["execution"] as? String,
                  ["local","server"].contains(execution), seen.insert(execution).inserted,
                  appendExecutionMeasurement(row,execution:execution,entry:entry,candidate:candidate) else { return false }
            if execution == winner { winning=row }
        }
        guard let winning, flag(winning,"eligible"), let score=number(winning,"score_ms"),
              rows.allSatisfy({ !flag($0,"eligible") || (number($0,"score_ms").map{$0 >= score-0.000001} ?? false) }),
              let final=value["final"] as? [String:Any] else { return false }
        return appendExecutionMeasurement(final,execution:winner,entry:entry,candidate:candidate) && flag(final,"eligible")
    }
    static func executionScore(_ row: [String:Any], view: [String:Any]?, draft: [String:Any]?, position: Int, measurement: String) -> Double? {
        guard let result=score(row,measurement:measurement) else { return nil }
        guard draft?["purpose"] as? String == "draft-prefix-append-execution" else { return result }
        guard let view, appendSource(view,position:position,draft:draft) != nil, let requested=appendRequested(draft),
              measurement == view["measurement"] as? String, number(row,"schema") == 1,
              row["purpose"] as? String == "draft-prefix-append-execution", row["requested_execution"] as? String == requested,
              row["source_sha256"] as? String == view["source_sha256"] as? String,
              row["execution_source_sha256"] as? String == view["execution_source_sha256"] as? String,
              number(row,"prefix_position") == Double(position), let nodes=view["response_source_nodes"] as? [[String:String]], nodes.indices.contains(position),
              row["prefix_id"] as? String == nodes[position]["id"], let entry=nodes.first?["id"],
              appendDigest(row["request_id"],count:32), appendDigest(row["capture_sha256"]),
              row["execution_capture_sha256"] as? String == row["capture_sha256"] as? String,
              let candidate=row["candidate_id"] as? String, let catalog=view["candidates"] as? [[String:Any]],
              let offered=catalog.first(where:{$0["id"] as? String == candidate}), catalog.filter({$0["id"] as? String == candidate}).count == 1,
              appendDigest(offered["source_sha256"]), row["candidate_source_sha256"] as? String == offered["source_sha256"] as? String,
              let winner=row["winning_execution"] as? String else { return nil }
        if requested == "server" { return winner == "server" && row["selection"] == nil ? result:nil }
        guard ["local","server"].contains(winner), let selection=row["selection"] as? [String:Any],
              appendExecutionSelection(selection,winner:winner,entry:entry,candidate:candidate) else { return nil }
        return result
    }
    static func executionSummary(_ row: [String:Any]) -> String {
        guard let winner=row["winning_execution"] as? String else { return "" }
        guard let selection=row["selection"] as? [String:Any], let rows=selection["measurements"] as? [[String:Any]], let final=selection["final"] as? [String:Any] else {
            return "Measured execution: \(winner). The draft remains Local."
        }
        var lines=["Compare winner: \(winner) · \(selection["target"] as? String ?? "")"]
        for row in rows {
            let lane=(row["candidate"] as? [String:Any])?["execution"] as? String ?? ""
            if flag(row,"eligible"), let last=number(row,"last_node_ms"), let external=number(row,"external_ms"), let score=number(row,"score_ms") {
                lines.append(String(format:"%@: last node %.2f ms; HTTPS %.2f ms; score %.2f ms",lane,last,external,score))
            } else { lines.append(lane+": unavailable") }
        }
        if let last=number(final,"last_node_ms"), let external=number(final,"external_ms"), let score=number(final,"score_ms") {
            lines.append(String(format:"Final recheck: last node %.2f ms; HTTPS %.2f ms; score %.2f ms",last,external,score))
        }
        return lines.joined(separator:"\n")
    }
    static func appendSource(_ value: [String:Any], position: Int, draft: [String:Any]?) -> [[String:String]]? {
        let external=draft?["next_kind"] as? String == "external"
        let executionAppend=draft?["purpose"] as? String == "draft-prefix-append-execution"
        let metric=external ? "routed-public-candidate-response":"routed-candidate-response"
        guard let draft, draft["next_kind"] == nil || external,
              external ? value["candidate_kind"] as? String == "external":value["candidate_kind"] == nil,
              let requested=appendRequested(draft), let scope=draft["purpose"] as? String, draft["execution"] as? String == "local",
               purpose(value,scope:scope), value["purpose"] as? String == scope,
               value["origin"] as? String == "editor-draft", value["requested_execution"] as? String == requested,
               !executionAppend || appendDigest(value["execution_source_sha256"]),
               executionAppend || ["execution_source_sha256","execution_capture_sha256","winning_execution","selection"].allSatisfy({value[$0] == nil}),
              number(value,"schema") == 1, number(value,"prefix_position") == Double(position),
              value["measurement"] as? String == metric,
              let mode=value["candidate_mode"] as? String,
              (external ? RouterVPNOrderedNodes.externalModes : RouterVPNOrderedNodes.finalModes).contains(mode), mode == draft["next_mode"] as? String,
              let nodes=value["response_source_nodes"] as? [[String:String]], (1...95).contains(nodes.count), position == nodes.count-1,
              number(value,"append_position") == Double(nodes.count), number(draft,"append_position") == Double(nodes.count),
              let original=draft["nodes"] as? [[String:String]], original.count == nodes.count,
              let revision=value["draft_revision"] as? String, revision == draft["draft_revision"] as? String,
              revision.range(of:#"\A[0-9a-f]{32}\z"#,options:.regularExpression) != nil,
              let device=draft["expected_selected_node_id"] as? String,
              let tokens=draft["expected_profile_tokens"] as? [String:String], value["device_revision"] as? String == tokens[device],
              ["original_final","selected_execution","selection_epoch","required_selected_execution","response_executions","public_response_source_nodes","external_final"].allSatisfy({!value.keys.contains($0)}),
              ["source_sha256","config_sha256","device_revision","device_source_sha256","device_mtu_revision"].allSatisfy({ key in
                  guard let token=value[key] as? String else { return false }
                  return token.range(of:#"\A[0-9a-f]{64}\z"#,options:.regularExpression) != nil
              }) else { return nil }
        var ids=Set<String>()
        guard nodes.enumerated().allSatisfy({ i,node in
            let paired=node["kind"] == "router-vpn" && RouterVPNOrderedNodes.finalModes.contains(node["mode"] ?? "")
            let imported=i > 0 && node["kind"] == "external" && RouterVPNOrderedNodes.externalModes.contains(node["mode"] ?? "")
            guard node.count == 3, let id=node["id"],
                  id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
                  ids.insert(id).inserted, paired || imported else { return false }
            return original[i].count == 2 && original[i]["id"] == id && original[i]["mode"] == node["mode"]
        }) else { return nil }
        return nodes
    }
    static func appendPath(_ choice: [String:Any], path: [[String:String]]?, view: [String:Any], position: Int, draft: [String:Any]?) -> Bool {
        guard let nodes=appendSource(view,position:position,draft:draft), let path, path.count == nodes.count+1,
              choice["kind"] as? String == (view["candidate_kind"] as? String == "external" ? "external":"router-vpn"), choice["draft_action"] as? String == "append-measured-hop",
              !choice.keys.contains("proposal_action"), !choice.keys.contains("save_reason"),
              let id=choice["id"] as? String, id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil,
              !nodes.contains(where:{$0["id"] == id}) else { return false }
        return path.enumerated().allSatisfy { i,node in
            guard node.count == 2 else { return false }
            return i == nodes.count ? node["id"] == id && node["mode"] == view["candidate_mode"] as? String : node["id"] == nodes[i]["id"] && node["mode"] == nodes[i]["mode"]
        }
    }
    static func appendCatalog(_ value: [String:Any], position: Int, draft: [String:Any]?) -> Bool {
        guard let nodes=appendSource(value,position:position,draft:draft), number(value,"samples") == 50,
              let choices=value["candidates"] as? [[String:Any]], !choices.isEmpty,
              let prefixes=value["prefixes"] as? [[String:Any]], prefixes.count == nodes.count else { return false }
        var ids=Set<String>()
        guard choices.allSatisfy({ choice in
            guard let id=choice["id"] as? String, ids.insert(id).inserted else { return false }
            guard draft?["purpose"] as? String != "draft-prefix-append-execution" || appendDigest(choice["source_sha256"]) else { return false }
            return appendPath(choice,path:choice["proposed_path"] as? [[String:String]],view:value,position:position,draft:draft) &&
                appendPath(choice,path:choice["draft_path"] as? [[String:String]],view:value,position:position,draft:draft)
        }) else { return false }
        return prefixes.enumerated().allSatisfy { i,prefix in
            number(prefix,"position") == Double(i) && prefix["id"] as? String == nodes[i]["id"] &&
                prefix["mode"] as? String == nodes[i]["mode"] && prefix["measurement"] as? String == value["measurement"] as? String
        }
    }

    static func preparedSource(_ value: [String:Any], position: Int, draft: [String:Any]?) -> [[String:String]]? {
        if appendPurpose(draft) || appendPurpose(value) { return appendSource(value,position:position,draft:draft) }
        if value["scope"] as? String == "draft-complete-selected" || ["auto","server"].contains(draft?["execution"] as? String ?? "") {
            guard let draft, ["auto","server"].contains(draft["execution"] as? String ?? ""),
                  value["scope"] as? String == "draft-complete-selected", value["origin"] as? String == "editor-draft",
                  number(value,"schema") == 1, number(value,"prefix_position") == Double(position),
                  value["measurement"] as? String == "routed-candidate-response",
                  ["original_final","proof_scope","application_open","dns_open","public_response_source_nodes","external_final"].allSatisfy({!value.keys.contains($0)}),
                  responseWinner(value,position:position,draft:draft) else { return nil }
            return responseSource(value,position:position,draft:draft)
        }
        guard purpose(value,scope:"saved-prefix-local"), number(value,"schema") == 1,
              value["measurement"] as? String == "routed-candidate-response", number(value,"prefix_position") == Double(position),
              let mode=value["candidate_mode"] as? String, ["wg","awg2-fast","awg2-strong"].contains(mode),
              let nodes=value["response_source_nodes"] as? [[String:String]], (3...96).contains(nodes.count), position >= 0, position <= nodes.count-3,
              ["original_final","selected_execution","selection_epoch","required_selected_execution","response_executions","public_response_source_nodes","external_final"].allSatisfy({!value.keys.contains($0)}) else { return nil }
        if let draft {
            guard draft["execution"] as? String == "local", value["origin"] as? String == "editor-draft",
                  value["requested_execution"] as? String == "local",
                  let original=draft["nodes"] as? [[String:String]], original.count == nodes.count,
                  original.enumerated().allSatisfy({ i,node in node.count == 2 && node["id"] == nodes[i]["id"] && node["mode"] == nodes[i]["mode"] }) else { return nil }
        } else if value.keys.contains("origin") || value.keys.contains("requested_execution") { return nil }
        return packetNodes(nodes,position:position,mode:mode) ? nodes:nil
    }
    static func preparedPath(_ choice: [String:Any], path: [[String:String]]?, view: [String:Any], position: Int, draft: [String:Any]?) -> Bool {
        if appendPurpose(draft) { return appendPath(choice,path:path,view:view,position:position,draft:draft) }
        guard let nodes=preparedSource(view,position:position,draft:draft), let path, path.count == nodes.count,
              choice["kind"] as? String == "router-vpn", let id=choice["id"] as? String,
              id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil, !nodes.contains(where:{$0["id"] == id}),
              choice["proposal_action"] as? String == "save-intermediate-profile" else { return false }
        return path.enumerated().allSatisfy { i,node in
            guard node.count == 2 else { return false }
            return i == position+1 ? node["id"] == id && node["mode"] == view["candidate_mode"] as? String : node["id"] == nodes[i]["id"] && node["mode"] == nodes[i]["mode"]
        }
    }
    static func preparedCatalog(_ value: [String:Any], position: Int, draft: [String:Any]?) -> Bool {
        if appendPurpose(draft) { return appendCatalog(value,position:position,draft:draft) }
        guard let nodes=preparedSource(value,position:position,draft:draft), number(value,"samples") == 50,
              let choices=value["candidates"] as? [[String:Any]], !choices.isEmpty,
              let prefixes=value["prefixes"] as? [[String:Any]], prefixes.count == nodes.count-1 else { return false }
        var ids=Set<String>()
        guard choices.allSatisfy({ choice in
            guard let id=choice["id"] as? String, ids.insert(id).inserted,
                  preparedPath(choice,path:choice["proposed_path"] as? [[String:String]],view:value,position:position,draft:draft) else { return false }
            if draft != nil {
                return choice["draft_action"] as? String == "replace-measured-hop" &&
                    preparedPath(choice,path:choice["draft_path"] as? [[String:String]],view:value,position:position,draft:draft)
            }
            return !choice.keys.contains("draft_action") && !choice.keys.contains("draft_path")
        }) else { return false }
        return prefixes.enumerated().allSatisfy { i,prefix in
            guard number(prefix,"position") == Double(i), prefix["id"] as? String == nodes[i]["id"], prefix["mode"] as? String == nodes[i]["mode"] else { return false }
            if i == position { return prefix["measurement"] as? String == "routed-candidate-response" }
            return prefix["measurement"] == nil || ["routed-tcp-connect","routed-candidate-response"].contains(prefix["measurement"] as? String ?? "")
        }
    }
    static func metric(_ value: [String: Any], position: Int, draft: [String: Any]? = nil) -> String? {
        if draft == nil, connectedPairedStreamPosition(value,position:position) {
            return connectedPairedStreamCatalog(value,position:position) ? "routed-candidate-response":nil
        }
        if appendPurpose(draft) || appendPurpose(value) {
            return appendCatalog(value,position:position,draft:draft) ? value["measurement"] as? String:nil
        }
        if value.keys.contains("candidate_mode") || value.keys.contains("original_final") {
            if value["original_final"] == nil {
                if preparedCatalog(value,position:position,draft:draft) { return "routed-candidate-response" }
                return draft == nil && packetCatalog(value,position:position) ? "routed-candidate-response":nil
            }
            return pairedFinalCatalog(value,position:position) && pairedFinalDraft(value,draft:draft,position:position) ? "routed-candidate-response":nil
        }
        guard let measurement = value["measurement"] as? String,
              let prefixes = value["prefixes"] as? [[String: Any]] else { return nil }
        let selected = prefixes.filter { number($0, "position") == Double(position) }
        guard selected.count == 1, let mode = selected[0]["mode"] as? String else { return nil }
        let prefixMetric = selected[0]["measurement"] as? String
        guard selected[0]["measurement"] == nil || prefixMetric == measurement else { return nil }
        switch measurement {
        case "routed-tcp-connect": return ["wg", "awg2-fast", "awg2-strong"].contains(mode) ? measurement : nil
        case "routed-public-candidate-response":
            guard prefixMetric == measurement, mode == "shadowsocks", let source=publicSource(value,position:position,draft:draft),
                  selected[0]["id"] as? String == source[position]["id"], let candidates=value["candidates"] as? [[String:Any]],
                  Set(candidates.compactMap { $0["id"] as? String }).count == candidates.count,
                  candidates.allSatisfy({ choice in
                      guard choice["kind"] as? String == "external", let id=choice["id"] as? String,
                            id.range(of:#"\A[A-Za-z0-9_-]{1,64}\z"#,options:.regularExpression) != nil else { return false }
                      return !source.contains(where:{$0["id"]==id})
                  }) else { return nil }
            return measurement
        case "routed-candidate-response":
            guard prefixMetric == measurement, (1..<(96 - 1)).contains(position), value["requested_execution"] == nil || value["requested_execution"] as? String == "local" || responseWinner(value,position: position,draft: draft),
                  let id = selected[0]["id"] as? String, id.range(of: #"\A[A-Za-z0-9_-]{1,64}\z"#, options: .regularExpression) != nil,
                  let candidates = value["candidates"] as? [[String: Any]],
                  candidates.allSatisfy({ $0["kind"] as? String == "router-vpn" }) else { return nil }
            if mode != "shadowsocks" {
                guard ["socks5","http-connect","https-connect","openvpn"].contains(mode) else { return nil }
                if value.keys.contains("response_source_nodes") || value.keys.contains("response_executions") {
                    guard let source = responseSource(value,position:position,draft:draft), typedFinalResponseSource(source,position:position),
                          source[position]["mode"] == mode, source[position]["id"] == id,
                          responseWinner(value,position:position,draft:draft) else { return nil }
                } else {
                    guard draft == nil, value["scope"] as? String != "draft-complete-selected",
                          value["requested_execution"] == nil || value["requested_execution"] as? String == "local",
                          ["selected_execution","selection_epoch","required_selected_execution","public_response_source_nodes"].allSatisfy({ !value.keys.contains($0) }) else { return nil }
                }
            }
            if let draft {
                guard draft["execution"] as? String == "local" || responseWinner(value,position: position,draft: draft), let nodes = draft["nodes"] as? [[String: String]],
                      nodes.indices.contains(position), position < nodes.count - 1, nodes[position]["id"] == id,
                      nodes[position]["mode"] == mode else { return nil }
            }
            return measurement
        default: return nil
        }
    }
    static func score(_ row: [String: Any], measurement: String = "routed-tcp-connect", now: Double = Date().timeIntervalSince1970 * 1000) -> Double? {
        guard ["routed-tcp-connect", "routed-candidate-response", "routed-public-candidate-response"].contains(measurement),
              row["measurement"] as? String == measurement, row["stage"] as? String == "complete", flag(row,"complete"), flag(row,"drained"),
              let at = number(row,"measured_at"), let expires = number(row,"expires_at"), at > 0, at <= now, expires == at + 120000, expires > now,
              let values = row["results"] as? [[String: Any]], values.count == 1, let value = values.first, !value.keys.contains("candidate_disposition"),
              value["node_id"] as? String == row["candidate_id"] as? String, value["role"] as? String == "candidate", value["kind"] as? String == (measurement == "routed-candidate-response" ? "private-agent-response" : measurement == "routed-public-candidate-response" ? "public-exit-response" : "tcp-connect"), flag(value,"ready"),
              let b = value["benchmark"] as? [String: Any], b["measurement"] as? String == measurement, number(b,"attempts") == 50, number(b,"failed") == 0,
              measurement != "routed-public-candidate-response" || b["endpoint"] as? String == "https://1.1.1.1/cdn-cgi/trace",
              let d = b["distribution"] as? [String: Any], number(d,"samples") == 50, let min = number(d,"min_ms"), let max = number(d,"max_ms"), let score = number(b,"trimmed_mean_ms"), min > 0, max <= 60000, score >= min, score <= max else { return nil }
        return score
    }
    static func path(_ nodes: [[String: Any]]) -> String { nodes.map { ($0["id"] as? String ?? "?") + " (" + ($0["mode"] as? String ?? "?") + ")" }.joined(separator: " → ") }
}

private final class RouterVPNMacOrderedCandidates: NSWindowController, NSWindowDelegate, NSTableViewDataSource, NSTableViewDelegate {
    private let savedPath: Bool
    private let savedPrefix: Bool
    private var selectedWinner = ""
    private var selectedEpoch: UInt64 = 0
    private var isAppend: Bool { RouterVPNOrderedCandidateDisplay.appendPurpose(draft) }
    private var isExecutionAppend: Bool { draft?["purpose"] as? String == "draft-prefix-append-execution" }
    private var savedScope: String { if isAppend { return draft?["purpose"] as? String ?? "" }; if ["server","auto"].contains(draft?["execution"] as? String ?? "") { return "draft-complete-selected" }; return savedPrefix ? "saved-prefix-local" : "saved-complete-local" }
    private var catalogSuffix: String {
        let scope = savedPrefix ? "&scope="+savedScope : ""
        let requestServer = !savedPath || ["server","auto"].contains(draft?["execution"] as? String ?? "")
        return scope + (requestServer ? "&server_response=true" : "")
    }
    private let draft: [String: Any]?
    private let choose: (([String: Any]) throws -> Void)?
    private var chosenID = ""
    private var endpoint: String { draft != nil ? "/api/multihop/draft-candidates" : savedPath ? "/api/multihop/saved-candidates" : "/api/multihop/prefix-candidates" }
    private let prefix = NSPopUpButton(frame: .zero, pullsDown: false)
    private let table = NSTableView()
    private let status = NSTextField(wrappingLabelWithString: "Capturing original saved candidate sources…")
    private let preview = NSTextField(wrappingLabelWithString: "Select a result to preview its complete next-connection path.")
    private let profileName = NSTextField()
    private let refresh = NSButton(title: "Capture this prefix", target: nil, action: nil)
    private let test = NSButton(title: "Test selected candidates", target: nil, action: nil)
    private let useDraft = NSButton(title: "Use in draft", target: nil, action: nil)
    private let save = NSButton(title: "Save next-connection profile", target: nil, action: nil)
    private let cancel = NSButton(title: "Cancel test", target: nil, action: nil)
    private var request: RouterVPNMacSpeedLabTransport?
    private var phase = ""
    private var requestID = ""
    private var position = 0
    private var view: [String: Any]?
    private var measurement: String { view?["measurement"] as? String ?? "" }
    private var receipt: [String: Any]?
    private var choices: [[String: Any]] = []
    private var rows: [[String: Any]] = []
    private var receipts: [String: [String: Any]] = [:]
    private func receiptScore(_ row:[String:Any], measurement:String) -> Double? {
        RouterVPNOrderedCandidateDisplay.executionScore(row,view:view,draft:draft,position:position,measurement:measurement)
    }
    private func retainResults(_ value:[String:Any]) throws {
        var requests=Set<String>()
        for result in value["results"] as? [[String:Any]] ?? [] {
            guard receiptScore(result,measurement:measurement) != nil, let id=result["candidate_id"] as? String,
                  choices.filter({$0["id"] as? String == id}).count == 1 else { continue }
            if isExecutionAppend {
                guard receipts[id] == nil, let request=result["request_id"] as? String, requests.insert(request).inserted else { throw Self.issue("The batch repeated an original candidate execution receipt.") }
            }
            receipts[id]=result
        }
    }
    private var initialCatalogRequest = false
    private var savedProfileID = "", savedProfileName = ""
    private var savedNativeDown = false
    private var savedAdmitted = false
    private var editLease: UUID?
    private var pendingDrain = false
    private var cancelWanted = false
    private var closeWanted = false
    private var generation: UInt64 = 0
    private var nextRetry = Date()
    private var timer: Timer?
    fileprivate private(set) var closed = false

    init(savedPath: Bool = false, savedPrefix: Bool = false, draft: [String: Any]? = nil, position: Int = 0,
         choose: (([String: Any]) throws -> Void)? = nil) {
        self.draft = draft; self.position = position; self.choose = choose
        self.savedPath = savedPath || savedPrefix; self.savedPrefix = savedPrefix
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 820, height: 570), styleMask: [.titled,.closable,.resizable], backing: .buffered, defer: false)
        super.init(window: panel); panel.title = draft != nil ? "Measure the next hop" : savedPrefix ? "Test saved prefix" : self.savedPath ? "Test saved Local path" : "Candidates through connected prefix"; panel.delegate = self; panel.isReleasedWhenClosed = false
        let stack = NSStackView(); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12; stack.edgeInsets = NSEdgeInsets(top: 18,left: 18,bottom: 18,right: 18)
        stack.addArrangedSubview(NSTextField(wrappingLabelWithString: "Candidate timings measure TCP connections, authenticated private-agent responses, or HTTPS exit responses. Connected Local Hysteria2, WireGuard and AWG2 finals support authenticated responses through their paired packet prefix. HTTPS timing starts after TLS and verifies the expected exit IP. A Server trial requires a separately provisioned candidate. Each score uses 50 samples of the metric shown in the table."))
        let top = NSStackView(views: [prefix,refresh]); top.orientation = .horizontal; stack.addArrangedSubview(top)
        for (id,title,width) in [("name","Saved candidate",360.0),("timing","Measured time",300.0)] {let column = NSTableColumn(identifier:NSUserInterfaceItemIdentifier(id));column.title=title;column.width=width;table.addTableColumn(column)}
        table.dataSource=self;table.delegate=self;table.allowsMultipleSelection=true;table.usesAlternatingRowBackgroundColors=true
        let scroll=NSScrollView();scroll.documentView=table;scroll.hasVerticalScroller=true;stack.addArrangedSubview(scroll);scroll.heightAnchor.constraint(greaterThanOrEqualToConstant:230).isActive=true;scroll.widthAnchor.constraint(greaterThanOrEqualToConstant:700).isActive=true
        stack.addArrangedSubview(preview);profileName.placeholderString="Explicit next-connection profile name";stack.addArrangedSubview(profileName);profileName.widthAnchor.constraint(greaterThanOrEqualToConstant:400).isActive=true;stack.addArrangedSubview(status)
        let actions=NSStackView(views:[test,useDraft,save,cancel]);actions.orientation = .horizontal;stack.addArrangedSubview(actions)
        for button in [refresh,test,useDraft,save,cancel] {button.target=self;button.bezelStyle = .rounded}
        refresh.action = #selector(capture);test.action = #selector(measure);useDraft.action = #selector(useInDraft);save.action = #selector(saveProfile);cancel.action = #selector(cancelTest)
        if draft != nil { profileName.isHidden = true; save.title = "Add measured hop to draft" }
        if isAppend { panel.title = "Measure next node"; useDraft.title = "Append measured node"; save.isHidden = true }
        panel.contentView=stack;controls()
        timer=Timer.scheduledTimer(withTimeInterval:0.25,repeats:true){[weak self] _ in self?.tick()}
        capture()
    }
    required init?(coder:NSCoder){nil}
    deinit {timer?.invalidate();request?.cancel()}
    fileprivate func matchesPurpose(savedPath: Bool, savedPrefix: Bool) -> Bool {
        draft == nil && self.savedPath == (savedPath || savedPrefix) && self.savedPrefix == savedPrefix
    }
    fileprivate func closeForPurposeChange() -> Bool {
        guard request == nil, !pendingDrain else {
            status.stringValue = "Finish or cancel the current candidate test before opening a different test."
            return false
        }
        controls()
        guard editLease == nil, let window else { return false }
        window.performClose(nil)
        return closed
    }
    func numberOfRows(in tableView:NSTableView)->Int {rows.count}
    func tableView(_ tableView:NSTableView,objectValueFor column:NSTableColumn?,row:Int)->Any? {
        guard rows.indices.contains(row) else{return nil};let value=rows[row];let id=value["id"] as? String ?? ""
        if column?.identifier.rawValue=="name" {return value["name"] as? String ?? id}
        guard let result=receipts[id] else{return "Not tested"};guard let score=receiptScore(result, measurement: measurement) else{return "Expired or incomplete"};return String(format:"%.2f ms · 50/50 %@",score,RouterVPNOrderedCandidateDisplay.sampleLabel(measurement))+(isExecutionAppend ? " · "+(result["winning_execution"] as? String ?? ""):"")
    }
    func tableViewSelectionDidChange(_ notification:Notification){
        if rows.indices.contains(table.selectedRow) {
            let row=rows[table.selectedRow]
            if let path=RouterVPNOrderedCandidateDisplay.responseDraftPath(row,draft:draft,position:position,view:view ?? [:]) {
                preview.stringValue="Use in draft · "+RouterVPNOrderedCandidateDisplay.path(path)
                if let named=row["proposed_path"] as? [[String:String]], named != path {
                    preview.stringValue += "\nNamed profile · "+RouterVPNOrderedCandidateDisplay.path(named)
                }
            } else if let nodes=row["proposed_path"] as? [[String:Any]], nodes.count>=2 {
                preview.stringValue="Proposed complete path: "+RouterVPNOrderedCandidateDisplay.path(nodes)
            } else { preview.stringValue=row["save_reason"] as? String ?? "No supported next-connection path" }
            if isExecutionAppend, let id=row["id"] as? String, let original=receipts[id], receiptScore(original,measurement:measurement) != nil {
                preview.stringValue += "\n"+RouterVPNOrderedCandidateDisplay.executionSummary(original)
            }
        }
        controls()
    }
    private func controls(){
        if !pendingDrain,request == nil,let lease=editLease {MacViaEntryCandidateReservation.shared.release(lease);editLease=nil}
        let namedFinal = draft != nil && ["routed-candidate-response","routed-public-candidate-response"].contains(measurement)
        let selectedPath = rows.indices.contains(table.selectedRow) ? RouterVPNOrderedCandidateDisplay.responseDraftPath(rows[table.selectedRow],draft:draft,position:position,view:view ?? [:]) : nil
        useDraft.isHidden = selectedPath == nil
        useDraft.isEnabled = false
        if draft != nil {
            profileName.isHidden = !namedFinal
            let intermediate = measurement == "routed-public-candidate-response" || position + 2 < ((draft?["nodes"] as? [[String:String]])?.count ?? 0)
            save.title = namedFinal ? (intermediate ? "Save profile with this hop" : "Save profile with this final") : "Add measured hop to draft"
        }
        if isAppend { profileName.isHidden=true; save.isHidden=true; useDraft.title="Append measured node" }
        let idle=request==nil && !pendingDrain;let captured=prefix.selectedItem?.representedObject as? Int == position;refresh.isEnabled=idle;prefix.isEnabled=idle && draft == nil;test.isEnabled=idle && captured && view != nil;cancel.isEnabled=pendingDrain;save.isEnabled=false
        let reviewIdle = request == nil && !cancelWanted && !closeWanted && savedProfileID.isEmpty && (savedPath || !pendingDrain)
        if reviewIdle,captured,let receipt,RouterVPNOrderedCandidateDisplay.review(receipt,savedPath:savedPath,scope:savedScope),rows.indices.contains(table.selectedRow),let id=rows[table.selectedRow]["id"] as? String,let result=receipts[id],receiptScore(result, measurement: measurement) != nil {
            useDraft.isEnabled = selectedPath != nil
            guard let nodes = rows[table.selectedRow]["proposed_path"] as? [[String:Any]], nodes.count >= 2 else { return }
            save.isEnabled = !namedFinal || RouterVPNOrderedCandidateDisplay.savesMeasuredFinal(rows[table.selectedRow], draft: draft, position: position, metric: measurement, view: view ?? [:])
        }
    }
    @objc private func capture(){
        guard request==nil,!pendingDrain else{return}
        if !savedPath && draft == nil && generation != 0 && prefix.selectedItem == nil {
            status.stringValue="Reopen this chooser to capture the original connected prefix."
            return
        }
        position=prefix.selectedItem?.representedObject as? Int ?? position
        initialCatalogRequest = !savedPath && draft == nil && generation == 0
        let requested = initialCatalogRequest ? "initial" : String(position)
        view=nil;receipt=nil;receipts=[:];savedProfileID="";savedProfileName="";savedNativeDown=false
        send("catalog",path:endpoint+"/catalog?prefix_position="+requested+catalogSuffix,body:draft)
    }
    @objc private func measure(){
        controls();guard test.isEnabled,let view else{return};guard let expires=RouterVPNOrderedCandidateDisplay.number(view,"expires_at"),expires>Date().timeIntervalSince1970*1000 else{status.stringValue="The catalog expired. Capture this prefix again before testing.";return};let ids=table.selectedRowIndexes.compactMap{rows.indices.contains($0) ? rows[$0]["id"] as? String:nil};guard !ids.isEmpty else{status.stringValue="Select at least one candidate row.";return}
        if savedPath {guard let lease=MacViaEntryCandidateReservation.shared.acquire() else{status.stringValue="Another candidate transaction still owns editing; finish its Save or Cancel first.";return};editLease=lease}
        selectedWinner="";selectedEpoch=0
        requestID=UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased();receipt=nil;pendingDrain=true;cancelWanted=false;savedProfileID="";savedProfileName="";savedNativeDown=false;savedAdmitted=false
        send("run",path:endpoint,body:["request_id":requestID,"view_token":view["view_token"] ?? "","prefix_position":position,"candidate_ids":ids,"samples":50])
    }
    @objc private func useInDraft() {
        controls()
        guard useDraft.isEnabled, let view, rows.indices.contains(table.selectedRow),
              let path = RouterVPNOrderedCandidateDisplay.responseDraftPath(rows[table.selectedRow],draft:draft,position:position,view:view),
              let id = rows[table.selectedRow]["id"] as? String else { return }
        chosenID = id
        send("choose",path:endpoint+"/choose",body:["request_id":requestID,"view_token":view["view_token"] ?? "","candidate_id":id,"proposed_path":path])
    }
    @objc private func saveProfile(){
        guard !isAppend else { return }
        controls();guard save.isEnabled,let view,rows.indices.contains(table.selectedRow) else{return};let row=rows[table.selectedRow]
        guard let id = row["id"] as? String else { return }
        chosenID = id
        if draft != nil {
            if ["routed-candidate-response","routed-public-candidate-response"].contains(measurement) {
                let name = profileName.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !name.isEmpty else { status.stringValue = "Enter a name for the measured path."; return }
                guard RouterVPNOrderedCandidateDisplay.savesMeasuredFinal(row, draft: draft, position: position, metric: measurement, view: view) else { return }
                send("save", path: endpoint + "/save-profile", body: ["request_id": requestID, "view_token": view["view_token"] ?? "", "candidate_id": id, "proposed_path": row["proposed_path"] ?? [], "name": name])
                return
            }
            send("save", path: endpoint + "/choose", body: ["request_id": requestID, "view_token": view["view_token"] ?? "", "candidate_id": id, "proposed_path": row["proposed_path"] ?? []])
            return
        }
        let name=profileName.stringValue.trimmingCharacters(in:.whitespacesAndNewlines);guard !name.isEmpty else{status.stringValue="Enter an explicit profile name.";return}
        send("save",path:endpoint+"/save-profile",body:["request_id":requestID,"view_token":view["view_token"] ?? "","candidate_id":row["id"] ?? "","name":name,"proposed_path":row["proposed_path"] ?? []])
    }
    @objc private func cancelTest(){cancelWanted=true;receipt=nil;if phase=="run" {request?.cancel()};status.stringValue="Cancelling the original job; waiting for native cleanup.";tick()}
    func windowShouldClose(_ sender:NSWindow)->Bool {if request != nil || pendingDrain {closeWanted=true;cancelTest();return false};return true}
    func windowWillClose(_ notification:Notification){closed=true;timer?.invalidate();timer=nil}
    private func tick(){
        guard !closed else{return}
        if request==nil,cancelWanted,pendingDrain,Date()>=nextRetry {
            var body:[String:Any]=["request_id":requestID]
            if savedPath || view?["original_final"] != nil || view?["response_source_nodes"] != nil || view?["response_executions"] != nil {body["view_token"]=view?["view_token"] ?? ""}
            send("cancel",path:endpoint+"/cancel",body:body)
        }
        if closeWanted,request==nil,!pendingDrain {controls();window?.close();return}
        let observe = savedPath ? pendingDrain : (!pendingDrain && receipt.map{RouterVPNOrderedCandidateDisplay.flag($0,"accepted")} == true)
        if request==nil,!cancelWanted,observe,Date()>=nextRetry {send("poll",path:endpoint+"?request_id="+requestID)}
        table.reloadData();controls()
    }
    private func savedStatus() -> String {
        var text = "Saved " + (savedProfileName.isEmpty ? savedProfileID : savedProfileName) + " as a separate future profile."
        text += savedNativeDown ? " The temporary VPN is DOWN." : " Original native DOWN is not yet confirmed."
        if pendingDrain { text += " Original observer cleanup remains pending; Cancel retries cleanup without another Save." }
        return text
    }
    private static func issue(_ message:String)->Error {NSError(domain:"RouterVPNOrderedCandidates",code:1,userInfo:[NSLocalizedDescriptionKey:message])}
    private func send(_ action:String,path:String,body:[String:Any]?=nil){
        guard request==nil,!closed else{return};phase=action;generation &+= 1;let original=generation
        do {
            guard let url=URL(string:path,relativeTo:routerVPNProductBaseURL)?.absoluteURL else{throw Self.issue("Controller URL unavailable")}
            var capturedBody=body
            if savedPrefix, action != "catalog", capturedBody != nil {capturedBody?["scope"]=savedScope}
            request=try RouterVPNMacSpeedLabTransport(url:url,body:capturedBody,timeout:action=="run" ? 180:25){[weak self] result in DispatchQueue.main.async {[weak self] in
                guard let self,!self.closed,self.generation==original else{return};self.request=nil;self.nextRetry=Date().addingTimeInterval(1)
                do {let data=try result.get();guard let value=try JSONSerialization.jsonObject(with:data) as? [String:Any] else{throw Self.issue("Invalid candidate response")};try self.receive(value,action:action)}catch{
                    self.receipt=nil
                    if action=="run" || action=="poll" || self.savedPath && ["save","choose"].contains(action) {self.receipts=[:];self.rows=[];self.table.reloadData()}
                    if action=="run" || action=="cancel" {self.pendingDrain=true;self.cancelWanted=true}
                    if self.savedPath && ["save","choose"].contains(action) {self.pendingDrain=true}
                    self.status.stringValue = self.savedProfileID.isEmpty ? error.localizedDescription : self.savedStatus()+" "+error.localizedDescription
                }
                self.tick()
            }}
            request?.start()
        }catch{status.stringValue=error.localizedDescription;if action=="run" {pendingDrain=true;cancelWanted=true}}
        controls()
    }
    private func receive(_ value:[String:Any],action:String)throws {
        var position=self.position
        if initialCatalogRequest {
            guard action == "catalog", !savedPath, draft == nil,
                  value["scope"] == nil, value["origin"] == nil,
                  let resolved=RouterVPNOrderedCandidateDisplay.number(value,"prefix_position"),
                  resolved >= 0, resolved < 95, resolved.rounded(.towardZero) == resolved,
                  resolved == 0 || resolved == 1 && RouterVPNOrderedCandidateDisplay.connectedStreamPacketFinal(value,position:1) ||
                    RouterVPNOrderedCandidateDisplay.connectedPairedHysteriaFinal(value,position:Int(resolved)) ||
                    RouterVPNOrderedCandidateDisplay.connectedPairedStreamCatalog(value,position:Int(resolved)) else {
                throw Self.issue("Initial discovery did not return its original connected prefix.")
            }
            position=Int(resolved)
        }
        let packetMode=action == "catalog" ? ["wg","awg2-fast","awg2-strong"].contains(value["candidate_mode"] as? String ?? "") && value["original_final"] == nil :
            ["wg","awg2-fast","awg2-strong"].contains(view?["candidate_mode"] as? String ?? "") && view?["original_final"] == nil
        let preparedMode=(packetMode || isAppend) && (savedPath || draft != nil)
        if preparedMode {
            guard savedPath, savedPrefix else { throw Self.issue("The temporary candidate has a different preparation purpose.") }
            if action == "catalog" {
                guard RouterVPNOrderedCandidateDisplay.preparedCatalog(value,position:position,draft:draft) else {
                    throw Self.issue("The temporary candidate catalog changed its captured Local source.")
                }
            } else {
                guard let view, let source=RouterVPNOrderedCandidateDisplay.preparedSource(value,position:position,draft:draft),
                      source == RouterVPNOrderedCandidateDisplay.preparedSource(view,position:position,draft:draft),
                      value["candidate_mode"] as? String == view["candidate_mode"] as? String,
                      value["view_token"] as? String == view["view_token"] as? String, value["request_id"] as? String == requestID,
                      ["started","admission_cancelled","running","drained","cancelled","native_down","accepted","reviewing","cleanup_pending","active_path_changed"].allSatisfy({ key in
                          guard let flag=value[key] as? NSNumber else { return false }
                          return CFGetTypeID(flag) == CFBooleanGetTypeID()
                      }), RouterVPNOrderedCandidateDisplay.flag(value,"started") != RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled") else {
                    throw Self.issue("The temporary candidate response changed its source or native lifecycle proof.")
                }
                if isAppend {
                    guard ["purpose","source_sha256","config_sha256","draft_revision","device_revision","device_source_sha256","device_mtu_revision"].allSatisfy({value[$0] as? String == view[$0] as? String}),
                          RouterVPNOrderedCandidateDisplay.number(value,"append_position") == RouterVPNOrderedCandidateDisplay.number(view,"append_position"),
                          action != "save", (value["saved_profile_id"] as? String ?? "").isEmpty else { throw Self.issue("The append response changed its original prefix or independent device source.") }
                    if isExecutionAppend {
                        guard ["execution_source_sha256","requested_execution"].allSatisfy({value[$0] as? String == view[$0] as? String}) else { throw Self.issue("The append execution source or explicit choice changed.") }
                    }
                }
                if action == "cancel" {
                    guard let results=value["results"] as? [[String:Any]], results.isEmpty, value["saved_profile_id"] as? String == "",
                          RouterVPNOrderedCandidateDisplay.flag(value,"native_down") == RouterVPNOrderedCandidateDisplay.flag(value,"started"),
                          !RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled") || !savedAdmitted,
                          ["ok","cancelled","drained"].allSatisfy({RouterVPNOrderedCandidateDisplay.flag(value,$0)}),
                          ["running","accepted","reviewing","cleanup_pending","active_path_changed"].allSatisfy({RouterVPNOrderedCandidateDisplay.falseFlag(value,$0)}) else {
                        throw Self.issue("Original temporary candidate cleanup remains pending.")
                    }
                } else if RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled") {
                    throw Self.issue("An unstarted candidate response cannot complete admitted work.")
                }
                if ["save","choose"].contains(action) || !(value["saved_profile_id"] as? String ?? "").isEmpty {
                    let offered=choices.filter{$0["id"] as? String == chosenID}
                    guard offered.count == 1, value["candidate_id"] as? String == chosenID,
                          RouterVPNOrderedCandidateDisplay.preparedPath(offered[0],path:value["proposed_path"] as? [[String:String]],view:view,position:position,draft:draft) else {
                        throw Self.issue("The temporary candidate changed the measured replacement or retained suffix.")
                    }
                    if action == "choose" {
                        guard draft != nil, isAppend || value["candidate_mode"] as? String != "hysteria2", value["draft_action"] as? String == (isAppend ? "append-measured-hop":"replace-measured-hop") else {
                            throw Self.issue("The draft update is not the measured replacement.")
                        }
                    } else if value["proposal_action"] as? String != offered[0]["proposal_action"] as? String {
                        throw Self.issue("The saved replacement changed its original profile action.")
                    }
                }
            }
        }
        if packetMode && !preparedMode {
            guard !savedPath, draft == nil else { throw Self.issue("Intermediate packet responses require the original connected Local route.") }
            if action == "catalog" {
                guard RouterVPNOrderedCandidateDisplay.packetCatalog(value,position:position) else { throw Self.issue("The packet catalog changed its original successor or complete route.") }
            } else {
                guard let view, value["candidate_mode"] as? String == view["candidate_mode"] as? String,
                      let source=RouterVPNOrderedCandidateDisplay.packetSource(value,position:position),
                      source == RouterVPNOrderedCandidateDisplay.packetSource(view,position:position),
                      value["view_token"] as? String == view["view_token"] as? String, value["request_id"] as? String == requestID else {
                    throw Self.issue("The packet candidate response belongs to another captured path.")
                }
                if action == "save" || !(value["saved_profile_id"] as? String ?? "").isEmpty {
                    let offered=choices.filter{$0["id"] as? String == chosenID}
                    guard offered.count == 1, value["candidate_id"] as? String == chosenID, value["proposal_action"] as? String == "save-intermediate-profile",
                          RouterVPNOrderedCandidateDisplay.falseFlag(value,"active_path_changed"),
                          RouterVPNOrderedCandidateDisplay.packetPath(offered[0],path:value["proposed_path"] as? [[String:String]],view:view,position:position) else {
                        throw Self.issue("The saved packet candidate changed the retained suffix or protocol.")
                    }
                } else if action == "cancel" {
                    let started=RouterVPNOrderedCandidateDisplay.flag(value,"started")
                    guard (started && RouterVPNOrderedCandidateDisplay.falseFlag(value,"admission_cancelled")) ||
                          (!savedAdmitted && RouterVPNOrderedCandidateDisplay.falseFlag(value,"started") && RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled")),
                          ["ok","cancelled","drained"].allSatisfy({RouterVPNOrderedCandidateDisplay.flag(value,$0)}),
                          ["running","accepted","reviewing","cleanup_pending","active_path_changed"].allSatisfy({RouterVPNOrderedCandidateDisplay.falseFlag(value,$0)}),
                          let results=value["results"] as? [[String:Any]], results.isEmpty,
                          value["saved_profile_id"] == nil || value["saved_profile_id"] as? String == "" else { throw Self.issue("Packet candidate cleanup was not confirmed.") }
                } else if ["run","poll"].contains(action) { savedAdmitted=true }

            }
        }
        if !packetMode && !preparedMode && (value.keys.contains("candidate_mode") || value.keys.contains("original_final") || action != "catalog" && view?.keys.contains("candidate_mode") == true) {
            guard savedPath ? RouterVPNOrderedCandidateDisplay.purpose(value,scope:savedScope) : value["scope"] == nil && value["origin"] == nil && draft == nil else {
                throw Self.issue("Paired final responses changed their original Local measurement purpose.")
            }
            if action == "catalog" {
                guard RouterVPNOrderedCandidateDisplay.pairedFinalCatalog(value,position:position),
                      RouterVPNOrderedCandidateDisplay.pairedFinalDraft(value,draft:draft,position:position) else {
                    throw Self.issue("The paired final catalog changed its original packet prefix or final mode.")
                }
            } else {
                guard let view, let mode=view["candidate_mode"] as? String, value["candidate_mode"] as? String == mode,
                      value["original_final"] as? [String:String] == view["original_final"] as? [String:String],
                      RouterVPNOrderedCandidateDisplay.pairedFinalEnvelope(value,position:position,source:view),
                      value["view_token"] as? String == view["view_token"] as? String, value["request_id"] as? String == requestID else {
                    throw Self.issue("The paired final response belongs to another captured path.")
                }
                if action == "save" || !(value["saved_profile_id"] as? String ?? "").isEmpty {
                    let offered=choices.filter { $0["id"] as? String == chosenID }
                    guard offered.count == 1, value["candidate_id"] as? String == chosenID,
                          value["proposal_action"] as? String == "save-final-profile", RouterVPNOrderedCandidateDisplay.falseFlag(value,"active_path_changed"),
                          RouterVPNOrderedCandidateDisplay.pairedFinalPath(offered[0],path:value["proposed_path"] as? [[String:String]],view:view,position:position) else {
                        throw Self.issue("The saved final changed the measured prefix or candidate mode.")
                    }
                }
            }
        }
        if !isAppend && (value["measurement"] as? String == "routed-public-candidate-response" || measurement == "routed-public-candidate-response") {
            let selectedPublic=value.keys.contains("response_executions") || view?.keys.contains("response_executions") == true
            if selectedPublic {
                guard RouterVPNOrderedCandidateDisplay.publicSource(value,position:position,draft:draft) != nil else {
                    throw Self.issue("The selected public candidate lost its original source or execution owner.")
                }
                if action != "catalog" {
                    guard value["measurement"] as? String == "routed-public-candidate-response",
                          value["view_token"] as? String == view?["view_token"] as? String,
                          value["request_id"] as? String == requestID else { throw Self.issue("The selected public response belongs to another request.") }
                }
                if let winner=value["selected_execution"] as? String, ["local","server"].contains(winner) {
                    let limit=winner == "server" ? 2500.0:60000.0
                    for row in value["results"] as? [[String:Any]] ?? [] {
                        for result in row["results"] as? [[String:Any]] ?? [] {
                            guard let benchmark=result["benchmark"] as? [String:Any] else { continue }
                            guard let distribution=benchmark["distribution"] as? [String:Any],
                                  let maximum=RouterVPNOrderedCandidateDisplay.number(distribution,"max_ms"), maximum > 0, maximum <= limit,
                                  let jitter=RouterVPNOrderedCandidateDisplay.number(distribution,"jitter_ms"), jitter >= 0, jitter <= limit else {
                                throw Self.issue("The public response timings exceed their selected execution limit.")
                            }
                        }
                    }
                }
            } else {
                guard value["requested_execution"] == nil || value["requested_execution"] as? String == "local",
                      value["scope"] as? String != "draft-complete-selected",
                      value["external_final"] == nil || RouterVPNOrderedCandidateDisplay.flag(value,"external_final"),
                      ["selected_execution","selection_epoch","required_selected_execution","response_executions","response_source_nodes"].allSatisfy({ !value.keys.contains($0) }) else {
                    throw Self.issue("A Local public candidate response cannot acquire another execution owner.")
                }
            }
            if action != "catalog", value.keys.contains("public_response_source_nodes") {
                guard let view, let source=value["public_response_source_nodes"] as? [[String:String]],
                      source == RouterVPNOrderedCandidateDisplay.publicSource(view,position:position,draft:draft) else {
                    throw Self.issue("The public candidate response changed its original route.")
                }
            }
            if selectedPublic, action != "catalog", draft == nil {
                if action == "cancel" {
                    let started=RouterVPNOrderedCandidateDisplay.flag(value,"started")
                    guard (started && RouterVPNOrderedCandidateDisplay.falseFlag(value,"admission_cancelled")) ||
                          (!savedAdmitted && RouterVPNOrderedCandidateDisplay.falseFlag(value,"started") && RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled")),
                          ["ok","cancelled","drained"].allSatisfy({RouterVPNOrderedCandidateDisplay.flag(value,$0)}),
                          ["running","accepted","reviewing","cleanup_pending","active_path_changed"].allSatisfy({RouterVPNOrderedCandidateDisplay.falseFlag(value,$0)}),
                          let results=value["results"] as? [[String:Any]], results.isEmpty,
                          value["saved_profile_id"] == nil || value["saved_profile_id"] as? String == "" else {
                        throw Self.issue("The original public candidate cancellation is still pending.")
                    }
                }
            }
        }
        if action == "catalog" && value.keys.contains("response_executions") &&
            !RouterVPNOrderedCandidateDisplay.responseWinner(value,position:position,draft:draft) {
            throw Self.issue("The candidate catalog lost its original response owners.")
        }
        if draft != nil, value["origin"] as? String != "editor-draft" { throw Self.issue("The response belongs to another editor capture") }
        if action=="catalog" {
            guard RouterVPNOrderedCandidateDisplay.metric(value, position: position, draft: draft) != nil else { throw Self.issue("This capture cannot measure candidates through the selected prefix.") }
            if savedPath {guard RouterVPNOrderedCandidateDisplay.purpose(value,scope:savedScope), RouterVPNOrderedCandidateDisplay.draftExecution(value,draft:draft,position:position,catalog:true,winner:"",epoch:0),RouterVPNOrderedCandidateDisplay.number(value,"schema")==1,RouterVPNOrderedCandidateDisplay.number(value,"samples")==50 else{throw Self.issue("Catalog belongs to another candidate purpose")}}
            guard let token=value["view_token"] as? String,token.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil,RouterVPNOrderedCandidateDisplay.number(value,"prefix_position")==Double(position),let expires=RouterVPNOrderedCandidateDisplay.number(value,"expires_at"),expires>Date().timeIntervalSince1970*1000,let candidates=value["candidates"] as? [[String:Any]],!candidates.isEmpty else{throw Self.issue("Catalog expired or changed prefix")}
            if !isAppend, value["measurement"] as? String == "routed-public-candidate-response" {
                guard candidates.allSatisfy({ choice in
                    if choice["proposed_path"] != nil {
                        guard choice["proposal_action"] as? String == "save-intermediate-profile",
                              RouterVPNOrderedCandidateDisplay.publicPath(choice,view:value,position:position,draft:draft,key:"proposed_path") != nil else { return false }
                    } else if (choice["save_reason"] as? String ?? "").isEmpty { return false }
                    return choice["draft_path"] == nil || RouterVPNOrderedCandidateDisplay.responseDraftPath(choice,draft:draft,position:position,view:value) != nil
                }) else { throw Self.issue("The public candidate proposal changed the original suffix or public exit.") }
            }
            if !packetMode && !preparedMode && value.keys.contains("response_source_nodes") {
                guard value["measurement"] as? String == "routed-candidate-response",
                      let source = RouterVPNOrderedCandidateDisplay.responseSource(value,position:position,draft:draft),
                      RouterVPNOrderedCandidateDisplay.responseWinner(value,position:position,draft:draft),
                      let prefix = (value["prefixes"] as? [[String:Any]])?.filter({ RouterVPNOrderedCandidateDisplay.number($0,"position") == Double(position) }),
                      prefix.count == 1, prefix[0]["id"] as? String == source[position]["id"], prefix[0]["mode"] as? String == source[position]["mode"],
                      candidates.allSatisfy({ choice in
                          if choice["proposed_path"] != nil || choice["proposal_action"] != nil {
                              return RouterVPNOrderedCandidateDisplay.responseProposal(choice,source:source,position:position)
                          }
                          return RouterVPNOrderedCandidateDisplay.responseDraftPath(choice,draft:draft,position:position,view:value) != nil
                      }) else { throw Self.issue("The private response differs from its captured route.") }
            } else if !packetMode, !savedPath, draft == nil, value["measurement"] as? String == "routed-candidate-response",
                      value["requested_execution"] as? String == "auto" || value["required_selected_execution"] as? String == "local" {
                guard position == 1, RouterVPNOrderedCandidateDisplay.legacyConnectedResponse(value, choices: candidates) else {
                    throw Self.issue("The original route is missing from this candidate catalog.")
                }
            }
            self.position=position;initialCatalogRequest=false
            view=value;choices=candidates;rows=candidates;receipts=[:];prefix.removeAllItems();for item in value["prefixes"] as? [[String:Any]] ?? [] {guard let p=RouterVPNOrderedCandidateDisplay.number(item,"position") else{continue};prefix.addItem(withTitle:"After node \(Int(p)+1) · \(item["name"] as? String ?? "") · \(item["mode"] as? String ?? "")");prefix.lastItem?.representedObject=Int(p);if Int(p)==position{prefix.select(prefix.lastItem)}};table.reloadData()
            status.stringValue=isExecutionAppend ? "Each candidate retains its own Server or Compare execution. Compare uses the same last-node and HTTPS target, then the winner completes 50 responses through the captured candidate transport. The original draft stays Local.":isAppend ? (value["candidate_kind"] as? String == "external" ? "Measure 50 verified public HTTPS responses through this incomplete prefix. Choose appends only after native DOWN.":"Measure 50 authenticated responses through this incomplete prefix. Choose appends only after native DOWN. Select a real final before saving a connection."):preparedMode ? "Measure 50 authenticated responses through the selected prefix. The route closes before a replacement can be used or saved.":packetMode ? "Measure 50 authenticated responses through a candidate tunnel. Save replaces this intermediate node and retains the complete prefix and suffix.":value["original_final"] != nil ?
                "Measure 50 authenticated responses through the captured Local prefix. Save replaces only the final node in a separate profile for the next connection.":
                RouterVPNOrderedCandidateDisplay.connectedPairedStreamCatalog(value,position:position) ?
                "Measure 50 authenticated responses through the captured Local prefix. Save retains the original prefix and suffix in a separate profile for the next connection.":
                "Select saved candidates and test through this captured prefix."
            if draft != nil, !closeWanted, !cancelWanted {
                let eligible = IndexSet(rows.indices.filter { ["routed-candidate-response","routed-public-candidate-response"].contains(measurement) || ((rows[$0]["proposed_path"] as? [[String: Any]])?.count ?? 0) >= 3 })
                if !eligible.isEmpty { table.selectRowIndexes(eligible, byExtendingSelection: false); measure() }
                else { status.stringValue = "No eligible linked candidate is available after this prefix." }
            }
            return
        }
        if value.keys.contains("response_executions") || view?.keys.contains("response_executions") == true {
            guard let original = view, let owners = original["response_executions"] as? [String],
                  value["response_executions"] as? [String] == owners,
                  value["requested_execution"] as? String == original["requested_execution"] as? String,
                  RouterVPNOrderedCandidateDisplay.responseWinner(value,position:position,draft:draft),
                  draft != nil || (value["selected_execution"] as? String == original["selected_execution"] as? String &&
                    (value["selection_epoch"] as? NSNumber)?.stringValue == (original["selection_epoch"] as? NSNumber)?.stringValue) else {
                throw Self.issue("The authenticated response owner changed.")
            }
        }
        if measurement == "routed-public-candidate-response", value.keys.contains("response_executions"), draft == nil,
           ["run","poll"].contains(action), ["started","running","accepted","reviewing"].contains(where:{RouterVPNOrderedCandidateDisplay.flag(value,$0)}) {
            savedAdmitted=true
        }
        if !packetMode && !preparedMode && (view?["response_source_nodes"] != nil || value["response_source_nodes"] != nil) {
            guard let view, let original = RouterVPNOrderedCandidateDisplay.responseSource(view, position:position, draft:draft),
                  RouterVPNOrderedCandidateDisplay.responseSource(value, position:position, draft:draft) == original,
                  value["view_token"] as? String == view["view_token"] as? String else { throw Self.issue("The private response source changed.") }
            if draft == nil {
                guard RouterVPNOrderedCandidateDisplay.responseWinner(value,position:position,draft:nil),
                      (value["selection_epoch"] as? NSNumber)?.stringValue == (view["selection_epoch"] as? NSNumber)?.stringValue else { throw Self.issue("The selected route changed.") }
                guard value["request_id"] as? String == requestID else { throw Self.issue("The private response belongs to another request.") }
                if action == "cancel" {
                    let started = RouterVPNOrderedCandidateDisplay.flag(value,"started")
                    guard (started && RouterVPNOrderedCandidateDisplay.falseFlag(value,"admission_cancelled")) ||
                          (!savedAdmitted && RouterVPNOrderedCandidateDisplay.falseFlag(value,"started") && RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled")),
                          value["measurement"] as? String == measurement, RouterVPNOrderedCandidateDisplay.number(value,"prefix_position") == Double(position),
                          ["ok","cancelled","drained"].allSatisfy({ RouterVPNOrderedCandidateDisplay.flag(value,$0) }),
                          ["running","accepted","reviewing","cleanup_pending","active_path_changed"].allSatisfy({ RouterVPNOrderedCandidateDisplay.falseFlag(value,$0) }),
                          let results = value["results"] as? [[String:Any]], results.isEmpty,
                          value["saved_profile_id"] == nil || value["saved_profile_id"] as? String == "" else { throw Self.issue("The original candidate cancellation is still pending.") }
                } else if ["run","poll"].contains(action), value["measurement"] as? String == measurement,
                          RouterVPNOrderedCandidateDisplay.number(value,"prefix_position") == Double(position) {
                    savedAdmitted = true
                }
                if action == "save" {
                    guard value["candidate_id"] as? String == chosenID, let savedAction = value["proposal_action"] as? String,
                          let path = value["proposed_path"] as? [[String:String]],
                          RouterVPNOrderedCandidateDisplay.responseProposal(["id":chosenID,"kind":"router-vpn","proposed_path":path,"proposal_action":savedAction], source:original, position:position),
                          RouterVPNOrderedCandidateDisplay.falseFlag(value,"active_path_changed") else { throw Self.issue("The saved profile differs from the measured final.") }
                }
            }
        }
        if measurement == "routed-public-candidate-response", action == "save" || !(value["saved_profile_id"] as? String ?? "").isEmpty {
            guard let view, value["request_id"] as? String == requestID, value["view_token"] as? String == view["view_token"] as? String,
                  RouterVPNOrderedCandidateDisplay.number(value,"prefix_position") == Double(position), value["measurement"] as? String == measurement,
                  value["candidate_id"] as? String == chosenID, value["proposal_action"] as? String == "save-intermediate-profile",
                  let path=value["proposed_path"] as? [[String:String]], choices.filter({ choice in
                      choice["id"] as? String == chosenID && RouterVPNOrderedCandidateDisplay.publicPath(choice,view:view,position:position,draft:draft,key:"proposed_path") == path
                  }).count == 1 else { throw Self.issue("The saved public candidate profile changed its original route.") }
        }
        if savedPath {try receiveSaved(value,action:action);return}
        if action == "save", !savedPath, draft == nil, let view,
           RouterVPNOrderedCandidateDisplay.connectedPairedStreamPosition(view,position:position) {
            let offered=choices.filter { $0["id"] as? String == chosenID }
            guard RouterVPNOrderedCandidateDisplay.connectedPairedStreamCatalog(view,position:position),
                  offered.count == 1, let original=offered[0]["proposed_path"] as? [[String:String]],
                  let path=value["proposed_path"] as? [[String:String]], path == original,
                  RouterVPNOrderedCandidateDisplay.connectedPairedStreamPath(offered[0],path:path,view:view),
                  RouterVPNOrderedCandidateDisplay.falseFlag(value,"active_path_changed") else {
                throw Self.issue("The saved Shadowsocks path changed the measured Local prefix or retained suffix.")
            }
        }
        if action=="save" {guard RouterVPNOrderedCandidateDisplay.flag(value,"ok"),!RouterVPNOrderedCandidateDisplay.flag(value,"active_path_changed") else{throw Self.issue("Profile save was not confirmed")};receipt=nil;status.stringValue="Saved \(value["profile_name"] as? String ?? "profile"). Disconnect before loading it; the active path is unchanged.";return}
        guard value["request_id"] as? String==requestID else{throw Self.issue("Response belongs to another candidate job")}
        if action=="cancel" {guard RouterVPNOrderedCandidateDisplay.flag(value,"drained") else{throw Self.issue("Original cleanup remains pending")};pendingDrain=false;receipt=nil;status.stringValue="Cancelled; original native work drained.";return}
        if cancelWanted || closeWanted {pendingDrain=true;receipt=nil;receipts=[:];rows=[];table.reloadData();status.stringValue="Waiting for cancellation of this exact completed request.";return}
        guard value["measurement"] as? String == measurement, value["view_token"] as? String==view?["view_token"] as? String,RouterVPNOrderedCandidateDisplay.number(value,"prefix_position")==Double(position) else{throw Self.issue("Candidate receipt changed its original prefix capture")}
        pendingDrain = !RouterVPNOrderedCandidateDisplay.flag(value,"drained");receipt=value;receipts=[:]
        try retainResults(value)
        rows=choices.filter{receipts[$0["id"] as? String ?? ""] != nil}.sorted{a,b in let x=a["id"] as? String ?? "",y=b["id"] as? String ?? "";let xs=receiptScore(receipts[x]!, measurement: measurement) ?? .infinity,ys=receiptScore(receipts[y]!, measurement: measurement) ?? .infinity;return xs==ys ? x<y:xs<ys};table.reloadData()
        status.stringValue=pendingDrain ? "Cleanup pending; retry Cancel.":!RouterVPNOrderedCandidateDisplay.flag(value,"accepted") ? "Original candidate source or proof changed; retest.":"Results sorted by the 10% trimmed mean of 50 \(RouterVPNOrderedCandidateDisplay.sampleLabel(measurement)). Each expires after 120 seconds. Select one to preview a complete next-connection profile."
    }

    private func receiveSaved(_ value:[String:Any],action:String)throws {
        guard value["request_id"] as? String == requestID else{throw Self.issue("Response belongs to another saved-path job")}
        guard RouterVPNOrderedCandidateDisplay.purpose(value,scope:savedScope),value["scope"] as? String == view?["scope"] as? String,RouterVPNOrderedCandidateDisplay.number(value,"schema")==1,
              value["view_token"] as? String == view?["view_token"] as? String,
              RouterVPNOrderedCandidateDisplay.number(value,"prefix_position")==Double(position),
              value["measurement"] as? String == measurement,RouterVPNOrderedCandidateDisplay.falseFlag(value,"active_path_changed") else{throw Self.issue("Saved-path receipt changed its original purpose or prefix")}
        guard RouterVPNOrderedCandidateDisplay.draftExecution(value,draft:draft,position:position,catalog:false,winner:selectedWinner,epoch:selectedEpoch) else { throw Self.issue("The selected execution changed. Recapture this draft.") }
        if savedScope == "draft-complete-selected", let winner = value["selected_execution"] as? String, let epoch = value["selection_epoch"] as? NSNumber {
            selectedWinner = winner; selectedEpoch = epoch.uint64Value
        }
        // A bound nonce tombstone is not native DOWN. It can retire only this
        // never-admitted request, and cannot replace a previously observed job.
        if RouterVPNOrderedCandidateDisplay.flag(value,"admission_cancelled") {
            guard action=="cancel",!savedAdmitted,savedProfileID.isEmpty,
                  RouterVPNOrderedCandidateDisplay.falseFlag(value,"started"),RouterVPNOrderedCandidateDisplay.flag(value,"drained"),
                  RouterVPNOrderedCandidateDisplay.falseFlag(value,"native_down"),RouterVPNOrderedCandidateDisplay.falseFlag(value,"accepted"),
                  RouterVPNOrderedCandidateDisplay.flag(value,"cancelled"),let results=value["results"] as? [[String:Any]],results.isEmpty else{throw Self.issue("Never-started cancellation cannot retire admitted native work")}
            pendingDrain=false;savedNativeDown=false;receipt=nil;receipts=[:];rows=[];table.reloadData()
            status.stringValue="Cancelled before the temporary path started.";return
        }
        guard !RouterVPNOrderedCandidateDisplay.flag(value,"drained") || RouterVPNOrderedCandidateDisplay.flag(value,"native_down") else{throw Self.issue("Original native DOWN is not confirmed")}
        savedAdmitted=true
        pendingDrain = !RouterVPNOrderedCandidateDisplay.flag(value,"drained")
        savedNativeDown = RouterVPNOrderedCandidateDisplay.flag(value,"native_down")
        if draft != nil, action == "choose" || !["routed-candidate-response","routed-public-candidate-response"].contains(measurement) && action == "save" {
            if action == "choose" {
                let matches = choices.filter { $0["id"] as? String == chosenID }
                let draftAction=isAppend ? "append-measured-hop":view?.keys.contains("candidate_mode") == true ? "replace-measured-hop":"insert-measured-hop"
                guard matches.count == 1, let view,
                      let path = RouterVPNOrderedCandidateDisplay.responseDraftPath(matches[0],draft:draft,position:position,view:view),
                      value["draft_action"] as? String == draftAction, value["proposed_path"] as? [[String:String]] == path,
                      value["profile_id"] == nil, value["saved"] == nil || RouterVPNOrderedCandidateDisplay.falseFlag(value,"saved"),
                      ["cancelled","running","reviewing","cleanup_pending"].allSatisfy({ RouterVPNOrderedCandidateDisplay.falseFlag(value,$0) }),
                      view["response_executions"] != nil ? selectedWinner == value["selected_execution"] as? String && selectedEpoch > 0 : draft?["execution"] as? String != "auto" || selectedWinner == "local" && selectedEpoch > 0 else {
                    throw Self.issue("The chosen path differs from the measured draft update.")
                }
            }
            guard !cancelWanted, !closeWanted, !pendingDrain, savedNativeDown, RouterVPNOrderedCandidateDisplay.flag(value, "chosen"),
                  RouterVPNOrderedCandidateDisplay.falseFlag(value, "accepted"), value["saved_profile_id"] as? String == "",
                  value["candidate_id"] as? String == chosenID, let choose else { throw Self.issue("The original draft choice did not finish cleanup.") }
            if isExecutionAppend {
                guard let original=receipts[chosenID], receiptScore(original,measurement:measurement) != nil else { throw Self.issue("The original candidate execution receipt expired or changed before Choose.") }
            }
            receipt=nil;receipts=[:];rows=[];table.reloadData();controls()
            do { try choose(value); closeWanted=true }
            catch { status.stringValue=error.localizedDescription }
            return
        }
        if let id=value["saved_profile_id"] as? String,!id.isEmpty {
            if draft != nil {
                guard let action = value["proposal_action"] as? String, value["candidate_id"] as? String == chosenID,
                      ["routed-candidate-response","routed-public-candidate-response"].contains(measurement), !RouterVPNOrderedCandidateDisplay.flag(value, "chosen"),
                      choices.contains(where: { choice in
                          guard choice["id"] as? String == chosenID, choice["proposal_action"] as? String == action,
                                RouterVPNOrderedCandidateDisplay.savesMeasuredFinal(choice, draft: draft, position: position, metric: measurement, view: view ?? [:]) else { return false }
                          if action == "save-intermediate-profile" || view?["response_source_nodes"] != nil {
                              guard let confirmed = value["proposed_path"] as? [[String:String]],
                                    let expected = choice["proposed_path"] as? [[String:String]] else { return false }
                              return confirmed == expected
                          }
                          return true
                      }) else {
                    throw Self.issue("The named profile does not match the measured candidate and original draft.")
                }
            }
            guard id.utf8.count<=128,id.range(of:"^[A-Za-z0-9_-]+$",options:.regularExpression) != nil,
                  RouterVPNOrderedCandidateDisplay.flag(value,"saved"),value["profile_id"] as? String==id,
                  savedProfileID.isEmpty || savedProfileID==id else{throw Self.issue("Committed profile identity changed")}
            savedProfileID=id;savedProfileName=value["profile_name"] as? String ?? id
            receipt=nil;receipts=[:];rows=[];table.reloadData()
            status.stringValue=savedStatus()
            if let failure=value["failure"] as? String,!failure.isEmpty {status.stringValue += " "+failure}
            if let cleanup=value["cleanup_error"] as? String,!cleanup.isEmpty {status.stringValue += " "+cleanup}
            if pendingDrain {cancelWanted=true}
            return
        }
        if !savedProfileID.isEmpty {receipt=nil;receipts=[:];rows=[];status.stringValue=savedStatus();return}
        if action=="save" {throw Self.issue("Profile Save has not been confirmed; observing the original request before another action.")}
        if action=="cancel" {
            receipt=nil;receipts=[:];rows=[];table.reloadData()
            guard !pendingDrain else{throw Self.issue("Original saved-path cleanup remains pending")}
            status.stringValue="Cancelled; the temporary VPN and original observer drained.";return
        }
        if cancelWanted || closeWanted {receipt=nil;receipts=[:];rows=[];table.reloadData();status.stringValue="Waiting for original saved-path cleanup.";return}
        receipt=value;receipts=[:]
        let ready=RouterVPNOrderedCandidateDisplay.review(value,savedPath:true,scope:savedScope)
        if ready {
            try retainResults(value)
        }
        rows=choices.filter{receipts[$0["id"] as? String ?? ""] != nil}.sorted{a,b in let x=a["id"] as? String ?? "",y=b["id"] as? String ?? "";let xs=receiptScore(receipts[x]!, measurement: measurement) ?? .infinity,ys=receiptScore(receipts[y]!, measurement: measurement) ?? .infinity;return xs==ys ? x<y:xs<ys};table.reloadData()
        if ready, savedScope == "draft-complete-selected" {status.stringValue="Selected execution: \(selectedWinner). Choose a measured hop for this draft."}
        else if ready, isAppend {status.stringValue="Temporary VPN is DOWN. Choose one measured node for the draft; each candidate retains its own source and execution receipt."}
        else if ready {status.stringValue="Temporary VPN is DOWN. Review the 50 \(RouterVPNOrderedCandidateDisplay.sampleLabel(measurement)) per candidate and explicitly Save a future profile, or Cancel to retire its retained observer. Scores expire after 120 seconds."}
        else if RouterVPNOrderedCandidateDisplay.flag(value,"running"), draft != nil {status.stringValue="Testing the original draft. Waiting for its temporary route to close."}
        else if RouterVPNOrderedCandidateDisplay.flag(value,"running") {status.stringValue="Testing the saved Local path; choices remain unavailable until original native DOWN."}
        else if pendingDrain {status.stringValue="Original cleanup remains pending; retry Cancel."}
        else {status.stringValue=(value["failure"] as? String).flatMap{$0.isEmpty ? nil:$0} ?? "Original result expired or changed; retest."}
    }
}

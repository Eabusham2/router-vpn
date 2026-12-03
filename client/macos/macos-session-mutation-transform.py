#!/usr/bin/env python3
from pathlib import Path
import base64, json, sys, zlib

_PACKED = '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'
PAIRS = json.loads(zlib.decompress(base64.b64decode(_PACKED)).decode('utf-8'))

# The current CUSTOM editor preserves unavailable saved layers and supports a
# rename without leaving a duplicate preset. Retarget only the historical
# persist() guard pair to that newer shipping shape; all other packed mutation
# pairs stay frozen and exact.
_CURRENT_UNIFIED_CUSTOM_SAVE_OLD = '''
    private func persist() -> MacCustomPreset? {
        let name = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let editing = editingPreset()
        let layers = Array(Set(selectedLayers() + preservedUnknownLayers())).sorted()
'''
_CURRENT_UNIFIED_CUSTOM_SAVE_NEW = '''
    private func persist() -> MacCustomPreset? {
        guard productOwner?.ensureMutationIdle("saving a CUSTOM preset") == true else { status.stringValue = "Disconnect or let the active transition finish before saving CUSTOM presets."; return nil }
        let name = nameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let editing = editingPreset()
        let layers = Array(Set(selectedLayers() + preservedUnknownLayers())).sorted()
'''

def _pairs_for(mode: str):
    pairs = PAIRS[mode]
    if mode == "product":
        matches = [i for i, (old64, _) in enumerate(pairs)
                   if 'guard entryID != exitID' in base64.b64decode(old64).decode("utf-8") and '/api/multihop/connect' in base64.b64decode(old64).decode("utf-8")]
        if len(matches) != 1:
            raise SystemExit("multihop execution callback mutation pair changed")
        current = [list(pair) for pair in pairs]
        current[matches[0]] = [
            base64.b64encode('        guard entryID != exitID else { appendHelp("Multihop entry and exit nodes must be different."); return }\n        guard let entryMode = RouterVPNNodeEntryModes.id(at: multihopEntryModePopup.indexOfSelectedItem) else { appendHelp("Select a supported entry mode."); return }\n        guard let exitMode = RouterVPNNodeExitModes.id(at: multihopExitModePopup.indexOfSelectedItem) else { appendHelp("Select a supported exit transport."); return }\n        let execution = multihopExecutionChoice()\n        let base = multihopBaseChoice()\n        let timeout = RouterVPNMultihopStartup.requestTimeout(entryMode: entryMode, exitMode: exitMode, execution: execution)\n        multihopComparisonLabel.stringValue = execution == "auto" ? "Comparing local and server paths; timed-out probes are excluded…" : "Starting \\(execution) multihop…"\n        startMultihopProgress(timeout: timeout); let progressOwner = multihopProgressGeneration\n        asyncAction { defer { DispatchQueue.main.async { self.stopCapturedComparisonProgress(progressOwner) } }; return String(data: try self.api.request("/api/multihop/connect", method: "POST", body: ["entry_id": entryID, "exit_id": exitID, "base": base, "entry_mode": entryMode, "exit_mode": exitMode, "execution": execution], timeout: timeout), encoding: .utf8) ?? "Multihop connected" }\n    }\n    func multihopBaseChoice() -> String { ["auto", "wg", "awg"][max(0, min(basePopup.indexOfSelectedItem, 2))] }\n    func selectedNodeID() -> String? {\n'.encode()).decode(),
            base64.b64encode('        guard entryID != exitID else { appendHelp("Multihop entry and exit nodes must be different."); return }\n        guard let entryMode = RouterVPNNodeEntryModes.id(at: multihopEntryModePopup.indexOfSelectedItem) else { appendHelp("Select a supported entry mode."); return }\n        guard let exitMode = RouterVPNNodeExitModes.id(at: multihopExitModePopup.indexOfSelectedItem) else { appendHelp("Select a supported exit transport."); return }\n        let execution = multihopExecutionChoice()\n        let base = multihopBaseChoice()\n        let timeout = RouterVPNMultihopStartup.requestTimeout(entryMode: entryMode, exitMode: exitMode, execution: execution)\n        multihopComparisonLabel.stringValue = execution == "auto" ? "Comparing local and server paths; timed-out probes are excluded…" : "Starting \\(execution) multihop…"\n        startMultihopProgress(timeout: timeout); let progressOwner = multihopProgressGeneration\n        asyncAction { try self.requireMutationIdle("starting multihop"); defer { DispatchQueue.main.async { self.stopCapturedComparisonProgress(progressOwner) } }; return String(data: try self.api.request("/api/multihop/connect", method: "POST", body: ["entry_id": entryID, "exit_id": exitID, "base": base, "entry_mode": entryMode, "exit_mode": exitMode, "execution": execution], timeout: timeout), encoding: .utf8) ?? "Multihop connected" }\n    }\n    func multihopBaseChoice() -> String { ["auto", "wg", "awg"][max(0, min(basePopup.indexOfSelectedItem, 2))] }\n    func selectedNodeID() -> String? {\n'.encode()).decode(),
        ]
        direct = [i for i, (old64, _) in enumerate(current)
                  if '@objc func connectExternalDirect()' in base64.b64decode(old64).decode("utf-8")]
        if len(direct) != 1:
            raise SystemExit("external Direct callback mutation pair changed")
        # Direct is explicit now that primary Connect restores a saved entry.
        # Preserve both idle guards while targeting that shipping request.
        request = 'body: ["profile_id": exitID], timeout: 180)'
        retargeted = []
        for encoded in current[direct[0]]:
            decoded = base64.b64decode(encoded).decode("utf-8")
            if decoded.count(request) != 1:
                raise SystemExit("external Direct request mutation pair changed")
            decoded = decoded.replace(request, 'body: ["profile_id": exitID, "direct": true], timeout: 180)', 1)
            retargeted.append(base64.b64encode(decoded.encode("utf-8")).decode("ascii"))
        current[direct[0]] = retargeted
        # Most used is appended after the four established choices. Retarget
        # both sides of the exact neighboring latency-selection anchor without
        # changing any of its preflight or asynchronous commit guards.
        sort = [i for i, (old64, _) in enumerate(current)
                if '@objc func nodeSortChanged()' in base64.b64decode(old64).decode("utf-8")]
        if len(sort) != 1:
            raise SystemExit("node sort callback mutation pair changed")
        before = '["current", "last-used", "latency", "name"][max(0, min(nodeSortPopup.indexOfSelectedItem, 3))]'
        after = '["current", "last-used", "latency", "name", "most-used"][max(0, min(nodeSortPopup.indexOfSelectedItem, 4))]'
        retargeted = []
        for encoded in current[sort[0]]:
            decoded = base64.b64decode(encoded).decode("utf-8")
            if decoded.count(before) != 1:
                raise SystemExit("node sort selection mutation pair changed")
            retargeted.append(base64.b64encode(decoded.replace(before, after, 1).encode("utf-8")).decode("ascii"))
        current[sort[0]] = retargeted
        # Saved comparison is one atomic server transaction. Preserve the main
        # thread preflight and worker-side idle check immediately before POST.
        current[sort[0]] = [
            base64.b64encode('    @objc func nodeSortChanged() { refreshProfiles(order: ["current", "last-used", "latency", "name", "most-used"][max(0, min(nodeSortPopup.indexOfSelectedItem, 4))]) }\n    @objc func selectLowestLatency() {\n        asyncAction {\n            guard let result = try JSONSerialization.jsonObject(with: self.api.request("/api/profile/lowest-saved-latency", method: "POST", body: [:], timeout: 10)) as? [String: Any] else {\n                return "Saved lowest-latency selection was not confirmed."\n            }\n            DispatchQueue.main.async { self.nodeSortPopup.selectItem(at: 2) }\n'.encode()).decode(),
            base64.b64encode('    @objc func nodeSortChanged() { refreshProfiles(order: ["current", "last-used", "latency", "name", "most-used"][max(0, min(nodeSortPopup.indexOfSelectedItem, 4))]) }\n    @objc func selectLowestLatency() {\n        guard ensureMutationIdle("selecting the lowest-latency node") else { return }\n        asyncAction {\n            try self.requireMutationIdle("committing the lowest-latency node selection")\n            guard let result = try JSONSerialization.jsonObject(with: self.api.request("/api/profile/lowest-saved-latency", method: "POST", body: [:], timeout: 10)) as? [String: Any] else {\n                return "Saved lowest-latency selection was not confirmed."\n            }\n            DispatchQueue.main.async { self.nodeSortPopup.selectItem(at: 2) }\n'.encode()).decode(),
        ]
        return current
    if mode != "unified":
        return pairs
    hits = [
        i for i, (old64, _new64) in enumerate(pairs)
        if "private func persist() -> MacCustomPreset?" in base64.b64decode(old64).decode("utf-8")
    ]
    if len(hits) != 1:
        raise SystemExit(f"unified CUSTOM-save mutation pair drifted: matches={len(hits)}")
    current = [list(pair) for pair in pairs]
    current[hits[0]] = [
        base64.b64encode(_CURRENT_UNIFIED_CUSTOM_SAVE_OLD.encode("utf-8")).decode("ascii"),
        base64.b64encode(_CURRENT_UNIFIED_CUSTOM_SAVE_NEW.encode("utf-8")).decode("ascii"),
    ]
    return current

def _external_path_pairs(pairs, mode):
    if mode == "unified":
        result = []
        count = 0
        for old64, new64 in pairs:
            old, new = [base64.b64decode(value).decode("utf-8") for value in (old64, new64)]
            if "func connectUnifiedCustomPreset(" in old:
                old = '    func connectUnifiedCustomPreset(_ name: String, layers: [String], transports: [String] = [], expectedRouterID: String?) {\n'
                new = old + '        guard ensureMutationIdle("starting a CUSTOM preset") else { return }\n'
            if "private func startUnifiedSelectedMode()" in old:
                line = '        if UserDefaults.standard.bool(forKey: unifiedMultihopEnabledKey) { connectMultihop(); return }\n'
                if old.count(line) != 1 or new.count(line) != 1:
                    raise SystemExit("external primary priority mutation anchor drifted")
                old, new = old.replace(line, ""), new.replace(line, "")
                count += 1
            result.append([base64.b64encode(old.encode()).decode(), base64.b64encode(new.encode()).decode()])
        if count != 1:
            raise SystemExit("external primary priority mutation count drifted")
        return result
    if mode != "product":
        return pairs
    result = []
    direct = via = 0
    for old64, new64 in pairs:
        old = base64.b64decode(old64).decode("utf-8")
        new = base64.b64decode(new64).decode("utf-8")
        if "@objc func connectExternalDirect()" in old:
            direct += 1
            previous = 'body: ["profile_id": exitID, "direct": true], timeout: 180)'
            current = 'body: ["profile_id": exitID, "direct": true, "execution": "local"], timeout: 180)'
            ending = '        let i = externalEntryPopup.indexOfSelectedItem\n'
            replacement = '        showExternalPath(profileID: exitID, requireEntry: true)\n    }\n'
            for source in (old, new):
                if source.count(previous) != 1 or source.count(ending) != 1:
                    raise SystemExit("external path callback guard anchors drifted")
            old = old.replace(previous, current).replace(ending, replacement)
            new = new.replace(previous, current).replace(ending, replacement)
        elif 'body: ["profile_id": exitID, "entry_id": entryID]' in old:
            # The via-entry body moved into the captured native dialog. It keeps
            # opening, confirmation and asynchronous request idle checks there.
            via += 1
            continue
        result.append([base64.b64encode(old.encode()).decode(), base64.b64encode(new.encode()).decode()])
    if direct != 1 or via != 1:
        raise SystemExit("external path callback guard pair count drifted")
    return result

def _captured_protection_pairs(pairs, mode):
    if mode != "unified":
        return pairs
    import re
    callback = '    @objc func toggleUnifiedKillSwitch(_ sender: NSButton) {\n        guard ensureMutationIdle("changing persistent kill-switch policy") else { refreshUnifiedChrome(); return }\n        let index = routerPopup.indexOfSelectedItem\n        guard index >= 0 && index < routerIDs.count else { refreshUnifiedChrome(); return }\n        let displayedProfileID = routerIDs[index]\n        let enabled = sender.state == .on\n        asyncAction {\n            try self.requireMutationIdle("changing persistent kill-switch policy")\n            let data = try self.api.request("/api/profile/protection", timeout: 5)\n            let captured = try JSONDecoder().decode(MacProfileProtectionSettings.self, from: data)\n            let body = try captured.saveData(displayedProfileID: displayedProfileID, enabled: enabled)\n            _ = try self.api.requestRaw("/api/profile/protection", body: body, timeout: 8)\n            return enabled ? "Kill switch enabled for the selected node." : "Kill switch disabled for the selected node."\n        }\n    }\n'
    old_read, new_read = '            let settings = (try? self.api.json("/api/profile/settings", timeout: 3) as? [String: Any]) ?? [:]\n', '            let settings = (try? self.api.json("/api/profile/settings", timeout: 3) as? [String: Any]) ?? [:]\n            let protectionData = try? self.api.request("/api/profile/protection", timeout: 3)\n            let protection = protectionData.flatMap { try? JSONDecoder().decode(MacProfileProtectionSettings.self, from: $0) }\n'
    old_display = '                if let kill = self.findUnifiedView("unified-kill-switch") as? NSButton { let policy = (settings["kill_switch_policy"] as? String ?? "off").lowercased(); kill.state = policy == "off" ? .off : .on }\n'
    result = []
    callback_count = display_count = 0
    for pair in pairs:
        values = [base64.b64decode(value).decode("utf-8") for value in pair]
        if "@objc func toggleUnifiedKillSwitch" in values[0]:
            callback_count += 1
            for i, value in enumerate(values):
                replaced, count = re.subn(r"    @objc func toggleUnifiedKillSwitch\(_ sender: NSButton\) \{.*?^    \}\n", lambda _: callback, value, flags=re.M | re.S)
                if count != 1:
                    raise SystemExit("captured protection toggle anchor drifted")
                values[i] = replaced
        if old_display in values[0]:
            display_count += 1
            # The following AUTO requirements rendering belongs to the shipping view.
            context = values[0].splitlines(keepends=True)[-1]
            if not context.lstrip().startswith('var active: [String] = []') or not values[1].endswith(context):
                raise SystemExit("captured protection display boundary drifted")
            for i, value in enumerate(values):
                if value.count(old_read) != 1 or value.count(old_display) != 1:
                    raise SystemExit("captured protection display anchor drifted")
                values[i] = value.removesuffix(context).replace(old_read, new_read).replace(old_display, "")
        result.append([base64.b64encode(value.encode("utf-8")).decode("ascii") for value in values])
    if callback_count != 1 or display_count != 1:
        raise SystemExit("captured protection mutation pair count drifted")
    return result

def _captured_quick_dns_pairs(pairs, mode):
    if mode != "unified":
        return pairs
    import re
    callback = '    @objc func unifiedDNSChanged(_ sender: NSPopUpButton) {\n        let index = sender.indexOfSelectedItem\n        guard index >= 0 && index < dnsModeIDs.count else { return }\n        let mode = dnsModeIDs[index]\n        if ["fastest", "custom", "dot", "doh", "doh3"].contains(mode) { openUnifiedDNS(); return }\n        guard ensureMutationIdle("changing DNS policy") else { refreshUnifiedChrome(); return }\n        let selectedIndex = routerPopup.indexOfSelectedItem\n        guard selectedIndex >= 0 && selectedIndex < routerIDs.count else { refreshUnifiedChrome(); return }\n        let displayedProfileID = routerIDs[selectedIndex]\n        asyncAction {\n            try self.requireMutationIdle("changing DNS policy")\n            let captured = try self.api.json("/api/dns/policy", timeout: 5) as? [String: Any]\n            let body = try productQuickDNSBody(captured: captured, displayedProfileID: displayedProfileID, mode: mode)\n            _ = try self.api.request("/api/dns/policy", method: "POST", body: body, timeout: 10)\n            return "DNS saved for the selected node. The next connection will prove its selected resolver."\n        }\n    }\n'
    result = []
    hits = 0
    for pair in pairs:
        values = [base64.b64decode(value).decode("utf-8") for value in pair]
        if "@objc func unifiedDNSChanged" in values[0]:
            hits += 1
            for i, value in enumerate(values):
                replaced, count = re.subn(r"    @objc func unifiedDNSChanged\(_ sender: NSPopUpButton\) \{.*\Z", lambda _: callback, value, flags=re.M | re.S)
                if count != 1:
                    raise SystemExit("captured quick DNS anchor drifted")
                values[i] = replaced
        result.append([base64.b64encode(value.encode("utf-8")).decode("ascii") for value in values])
    if hits != 1:
        raise SystemExit("captured quick DNS mutation pair count drifted")
    return result

def _captured_dns_editor_pairs(pairs, mode):
    if mode != "product":
        return pairs
    raw, hardened = '    @objc func saveDNS() {\n        let displayedID = routerPopup.selectedItem?.representedObject as? String ?? ""\n        let captured = dnsPolicyCapture\n        let modeIndex = max(0, min(dnsModePopup.indexOfSelectedItem, dnsModeIDs.count - 1))\n        let protocolIndex = max(0, min(dnsProtocolPopup.indexOfSelectedItem, dnsProtocolIDs.count - 1))\n        let portText = dnsPortField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)\n        do {\n            guard let port = portText.isEmpty ? 0 : Int(portText) else {\n                throw NSError(domain: "RouterVPN.DNS", code: 2, userInfo: [NSLocalizedDescriptionKey: "Enter a valid numeric DNS port."])\n            }\n            let fields: [String: Any] = ["mode": dnsModeIDs[modeIndex], "protocol": dnsProtocolIDs[protocolIndex], "host": dnsHostField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines), "port": port, "server_name": dnsServerNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines), "path": dnsPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)]\n            let body = try productDNSPolicyBody(captured: captured, displayedProfileID: displayedID, fields: fields)\n            asyncAction { String(data: try self.api.request("/api/dns/policy", method: "POST", body: body, timeout: 10), encoding: .utf8) ?? "DNS policy saved for the next connection" }\n        } catch { errorLabel.stringValue = error.localizedDescription; appendHelp("DNS policy failed: \\(error.localizedDescription)") }\n    }\n', '    @objc func saveDNS() {\n        guard ensureMutationIdle("saving DNS policy") else { return }\n        let displayedID = routerPopup.selectedItem?.representedObject as? String ?? ""\n        let captured = dnsPolicyCapture\n        let modeIndex = max(0, min(dnsModePopup.indexOfSelectedItem, dnsModeIDs.count - 1))\n        let protocolIndex = max(0, min(dnsProtocolPopup.indexOfSelectedItem, dnsProtocolIDs.count - 1))\n        let portText = dnsPortField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)\n        do {\n            guard let port = portText.isEmpty ? 0 : Int(portText) else {\n                throw NSError(domain: "RouterVPN.DNS", code: 2, userInfo: [NSLocalizedDescriptionKey: "Enter a valid numeric DNS port."])\n            }\n            let fields: [String: Any] = ["mode": dnsModeIDs[modeIndex], "protocol": dnsProtocolIDs[protocolIndex], "host": dnsHostField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines), "port": port, "server_name": dnsServerNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines), "path": dnsPathField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)]\n            let body = try productDNSPolicyBody(captured: captured, displayedProfileID: displayedID, fields: fields)\n            asyncAction { try self.requireMutationIdle("saving DNS policy"); return String(data: try self.api.request("/api/dns/policy", method: "POST", body: body, timeout: 10), encoding: .utf8) ?? "DNS policy saved for the next connection" }\n        } catch { errorLabel.stringValue = error.localizedDescription; appendHelp("DNS policy failed: \\(error.localizedDescription)") }\n    }\n'
    result = []
    hits = 0
    for pair in pairs:
        old = base64.b64decode(pair[0]).decode("utf-8")
        if "@objc func saveDNS()" in old:
            hits += 1
            result.append([base64.b64encode(raw.encode("utf-8")).decode("ascii"), base64.b64encode(hardened.encode("utf-8")).decode("ascii")])
        else:
            result.append(pair)
    if hits != 1:
        raise SystemExit("captured DNS editor mutation pair count drifted")
    return result


def _stop_retry_unified(source: str) -> str:
    pairs = [
        ('    @objc func connectUnified() {\n', '    @objc func connectUnified() {\n        let capturedRetryToken = (findUnifiedView("unified-connect") as? MacUnifiedConnectButton)?.stopRetryToken\n'),
        ('                let status = try self.api.json("/api/status") as? [String: Any] ?? [:]\n', '                // A rendered Retry remains that exact action even if cleanup or\n                // another connection completes before this callback executes.\n                if let token = capturedRetryToken {\n                    _ = try self.api.request("/api/disconnect/retry", method: "POST", body: ["stop_token": token], timeout: 25)\n                    DispatchQueue.main.async { self.refreshAll(); self.refreshUnifiedChrome() }\n                    return\n                }\n                let status = try self.api.json("/api/status") as? [String: Any] ?? [:]\n                if let token = try productStopRetryToken(status) {\n                    _ = try self.api.request("/api/disconnect/retry", method: "POST", body: ["stop_token": token], timeout: 25)\n                    DispatchQueue.main.async { self.refreshAll(); self.refreshUnifiedChrome() }\n                    return\n                }\n'),
        ('let busy = self.mutationBusy(from: statusObject), unknown = statusObject == nil', 'let stopPresentation = productStopRetryPresentation(statusObject, busy: self.mutationBusy(from: statusObject))\n            let busy = self.mutationBusy(from: statusObject) || stopPresentation.token != nil || !stopPresentation.enabled, unknown = statusObject == nil'),
    ]
    for old, new in pairs:
        if source.count(old) != 1:
            raise SystemExit("macOS owned Stop retry composition drifted: " + old[:100])
        source = source.replace(old, new, 1)
    old = 'if let button = self.findUnifiedView("unified-connect") as? NSButton { button.title = unknown ? "Checking…" : disconnecting ? "Disconnecting…" : (connected || busy ? "Disconnect" : "Connect"); button.isEnabled = !unknown && !disconnecting }'
    new = 'if let button = self.findUnifiedView("unified-connect") as? MacUnifiedConnectButton { button.title = stopPresentation.title; button.isEnabled = stopPresentation.enabled; button.stopRetryToken = stopPresentation.token }'
    if source.count(old) != 1:
        raise SystemExit("macOS owned Stop retry button composition drifted")
    source = source.replace(old, new, 1)
    protection = '    @objc func toggleUnifiedKillSwitch(_ sender: NSButton) {'
    helper = '    private func requireUnifiedProtectionIdle(enabled: Bool) throws {\n        if enabled { try requireMutationIdle("changing persistent kill-switch policy"); return }\n        let status = try api.json("/api/status", timeout: 3) as? [String: Any]\n        _ = try productStopRetryToken(status)\n        var ordinary = status ?? [:]; ordinary.removeValue(forKey: "stop_pending"); ordinary.removeValue(forKey: "stop_token")\n        if mutationBusy(from: ordinary) { throw NSError(domain: "RouterVPN.StopRetry", code: 409, userInfo: [NSLocalizedDescriptionKey: "Wait for the active connection to stop before retrying protection Off."]) }\n    }\n'
    if source.count(protection) != 1: raise SystemExit("macOS protection cleanup helper drifted")
    source = source.replace(protection, helper + protection, 1)
    old = 'guard ensureMutationIdle("changing persistent kill-switch policy") else { refreshUnifiedChrome(); return }'
    new = 'do { try requireUnifiedProtectionIdle(enabled: sender.state == .on) } catch { appendHelp(error.localizedDescription); refreshUnifiedChrome(); return }'
    if source.count(old) != 1: raise SystemExit("macOS protection initial cleanup guard drifted")
    source = source.replace(old, new, 1)
    old = 'try self.requireMutationIdle("changing persistent kill-switch policy")'
    if source.count(old) != 1: raise SystemExit("macOS protection final cleanup guard drifted")
    source = source.replace(old, 'try self.requireUnifiedProtectionIdle(enabled: enabled)', 1)
    old = 'kill.isEnabled = valid && known && !connected && stable'
    if source.count(old) != 1: raise SystemExit("macOS protection cleanup presentation drifted")
    return source.replace(old, old + ' && stopPresentation.enabled && (stopPresentation.token == nil || protection?.killSwitchPolicy != "off")', 1)

def transform(source: str, mode: str) -> str:
    if mode not in PAIRS:
        raise SystemExit(f"unknown transform mode: {mode}")
    for old64, new64 in _captured_dns_editor_pairs(_captured_quick_dns_pairs(_captured_protection_pairs(_external_path_pairs(_pairs_for(mode), mode), mode), mode), mode):
        old=base64.b64decode(old64).decode('utf-8')
        new=base64.b64decode(new64).decode('utf-8')
        # Node removal guards do not depend on the neighboring forwarding UI.
        if mode == "product" and '@objc func removeNode()' in old:
            old = old[:old.index('    @objc func applyForward()')]
            new = new[:new.index('    @objc func applyForward()')]
        # Preserve the existing mutation guards while following the shipping
        # profile-selection owner hooks on both sides of each exact anchor.
        for before, after in (
            ('if id == "custom:new" { openUnifiedCustomBuilder(); return }',
             'if id == unifiedCreatePresetAction { restoreUnifiedModeSelection(in: sender); openUnifiedCustomBuilder(); return }'),
            ('guard ensureMutationIdle("changing the selected mode") else { refreshUnifiedModeMenu();',
             'guard ensureMutationIdle("changing the selected mode") else { restoreUnifiedModeSelection(in: sender); refreshUnifiedModeMenu();'),
            ('    @objc func connectMultihop() {\n', '    @objc func connectMultihop() {\n        do { try requireResolvedConnectionProfileSelection() } catch { appendHelp(error.localizedDescription); return }\n        if connectOrderedMultihopIfSelected() { return }\n'),
            ('let id = routerIDs[i]; asyncAction', 'let id = routerIDs[i]; recordConnectionProfileNodeChoice(id); asyncAction'),
            ('guard let id = selectedNodeID() else { appendHelp("Select a linked node first."); return }; asyncAction', 'guard let id = selectedNodeID() else { appendHelp("Select a linked node first."); return }; recordConnectionProfileNodeChoice(id); asyncAction'),
            ('UserDefaults.standard.set(sender.state == .on, forKey: unifiedMultihopEnabledKey); refreshUnifiedHopOverlay()', 'UserDefaults.standard.set(sender.state == .on, forKey: unifiedMultihopEnabledKey); recordVisibleConnectionProfileSelection(); refreshUnifiedHopOverlay(); refreshUnifiedFastNodeMenu()'),
        ):
            old = old.replace(before, after)
            new = new.replace(before, after)
        count=source.count(old)
        if count != 1:
            raise SystemExit(f"{mode} session-mutation source contract drifted: anchor count={count}")
        source=source.replace(old,new,1)
    if mode == "product":
        old = 'func mutationBusy(from status: [String: Any]?) -> Bool {\n        guard let status'
        new = 'func mutationBusy(from status: [String: Any]?) -> Bool {\n        if MacViaEntryCandidateReservation.shared.active { return true }\n        if let pending = status?["stop_pending"] { guard let boolean = pending as? NSNumber, CFGetTypeID(boolean) == CFBooleanGetTypeID(), !boolean.boolValue else { return true } }\n        guard let status'
        if source.count(old) != 1:
            raise SystemExit("macOS candidate reservation mutation boundary drifted")
        source = source.replace(old, new, 1)
    if mode == "unified":
        bad = 'for id in ["unified-kill-switch", "unified-multihop-toggle", "unified-mode-popup", "unified-dns-popup"] { self.findUnifiedView(id)?.isEnabled = !busy }'
        good = 'for id in ["unified-kill-switch", "unified-multihop-toggle", "unified-mode-popup", "unified-dns-popup"] { if let control = self.findUnifiedView(id) as? NSControl { control.isEnabled = !busy } }'
        count = source.count(bad)
        if count != 1:
            raise SystemExit(f"unified session-mutation control typing drifted: anchor count={count}")
        source = source.replace(bad, good, 1)
        source = _stop_retry_unified(source)
    # A connection/profile mutation can keep the same selected profile UUID.
    # Retire live receipts synchronously, and retain this UI lease until the
    # captured worker's completion has returned to the main queue.
    if mode == "product":
        old = 'func asyncAction(_ work: @escaping () throws -> String) { DispatchQueue.global(qos: .userInitiated).async { [weak self] in guard let self else { return };'
        new = 'func asyncAction(_ work: @escaping () throws -> String) { let liveMutation = beginLiveHTTPSMutation(); DispatchQueue.global(qos: .userInitiated).async { [weak self] in guard let self else { return }; defer { DispatchQueue.main.async { self.endLiveHTTPSMutation(liveMutation) } };'
        if source.count(old) != 1:
            raise SystemExit("macOS live response mutation entry drifted")
        source = source.replace(old,new,1)
    if mode == "unified":
        old = '@objc func connectUnified() {\n        let capturedRetryToken'
        new = '@objc func connectUnified() {\n        let liveMutation = beginLiveHTTPSMutation()\n        let capturedRetryToken'
        if source.count(old) != 1:
            raise SystemExit("macOS live response connect entry drifted")
        source = source.replace(old,new,1)
        start = source.index('@objc func connectUnified() {')
        end = source.index('\n    private func startUnifiedSelectedMode()',start)
        method = source[start:end]
        old = 'guard let self else { return }\n            do {'
        if method.count(old) != 1:
            raise SystemExit("macOS live response connect completion drifted")
        method = method.replace(old,'guard let self else { return }\n            defer { DispatchQueue.main.async { self.endLiveHTTPSMutation(liveMutation) } }\n            do {',1)
        source = source[:start]+method+source[end:]
    # A temporary saved-path test is a transition even though it intentionally
    # never advertises ordinary Connected. After native DOWN, its review owner
    # still reserves editing until explicit Save/Cancel joins the observer.
    if mode == "product":
        old = 'return ["connecting", "starting", "checking", "trying", "proving", "reasserting", "disconnecting", "stopping", "switching", "reconnecting"].contains { phase.contains($0) }'
        if source.count(old) != 1: raise SystemExit("macOS candidate phase mutation boundary drifted")
        source = source.replace(old, 'return phase.hasPrefix("candidate:") || ' + old[len('return '):], 1)
    if mode == "unified":
        old = 'if connected || ["connecting", "starting", "checking", "trying", "proving", "reasserting", "switching", "reconnecting"].contains(where: { phase.contains($0) }) {'
        if source.count(old) != 1: raise SystemExit("macOS candidate Disconnect boundary drifted")
        source = source.replace(old, old.replace('if connected || ', 'if connected || phase.hasPrefix("candidate:") || '), 1)
        old = '                DispatchQueue.main.async { self.startUnifiedSelectedMode() }'
        if source.count(old) != 1: raise SystemExit("macOS candidate review Connect boundary drifted")
        source = source.replace(old, '                if MacViaEntryCandidateReservation.shared.active { DispatchQueue.main.async { self.appendHelp("Finish Save or Cancel in the original candidate test before connecting."); self.refreshUnifiedChrome() }; return }\n' + old, 1)
        old = 'kill.isEnabled = valid && known && !connected && stable && stopPresentation.enabled'
        if source.count(old) != 1: raise SystemExit("macOS candidate review protection boundary drifted")
        source = source.replace(old, 'kill.isEnabled = valid && known && !connected && stable && !MacViaEntryCandidateReservation.shared.active && stopPresentation.enabled', 1)
    return source

def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit('usage: macos-session-mutation-transform.py INPUT OUTPUT product|unified')
    src=Path(sys.argv[1]).read_text(encoding='utf-8')
    Path(sys.argv[2]).write_text(transform(src,sys.argv[3]),encoding='utf-8')

if __name__ == '__main__':
    main()

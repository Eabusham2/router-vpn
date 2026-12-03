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

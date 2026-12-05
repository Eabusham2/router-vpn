package com.eabusham.routervpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;

import java.io.File;
import java.util.UUID;

/** App-private runtime state used by the product Home dashboard. Never stores tunnel secrets. */
final class AndroidHomeStateStore {
    private static final String PREFS = "routervpn_home_state_v1";
    private static final String EMERGENCY_PREFIX = "Emergency Disconnect requested;";

    static final class Snapshot {
        final String sessionId, phase, logicalMode, runtimeMode, actualBase, fallback, warning, pathProof;
        final String activeNodeId, activeEntryId, activeExitId, activeEntryMode, activeChain;
        final String activeExternalId, activeExternalName, activeExternalProtocol, expectedExternalIp;
        final long pathGeneration;
        final boolean connected, smartOptimizing;
        Snapshot(SharedPreferences p) {
            synchronized (AndroidHomeStateStore.class) {
                sessionId = p.getString("session_id", "");
                phase = p.getString("phase", "off");
                logicalMode = p.getString("logical_mode", "");
                runtimeMode = p.getString("runtime_mode", "");
                actualBase = p.getString("actual_base", "");
                fallback = p.getString("fallback", "");
                warning = p.getString("warning", "");
                pathProof = p.getString("path_proof", connectedValue(p) ? "passed" : "not-run");
                activeNodeId = p.getString("active_node_id", "");
                activeEntryId = p.getString("active_entry_id", "");
                activeEntryMode = p.getString("active_entry_mode", "wg");
                activeExitId = p.getString("active_exit_id", "");
                activeChain = p.getString("active_chain", "");
                activeExternalId = p.getString("active_external_id", "");
                activeExternalName = p.getString("active_external_name", "");
                activeExternalProtocol = p.getString("active_external_protocol", "");
                expectedExternalIp = p.getString("expected_external_ip", "");
                pathGeneration = p.getLong("path_generation", 0L);
                boolean pairedReceipt = !sessionId.isEmpty() && sessionId.equals(p.getString("actual_exit_session", ""))
                        && p.getLong("actual_exit_network", 0L) != 0L && !p.getString("actual_exit_ip", "").isEmpty();
                connected = connectedValue(p) && ("external".equals(logicalMode) || pairedReceipt);
                smartOptimizing = p.getBoolean("smart_optimizing", false);
            }
        }
        private static boolean connectedValue(SharedPreferences p) { return p.getBoolean("connected", false); }
    }

    // The class monitor owns complete preference transactions, including all
    // reads that validate a later write. SharedPreferences only serializes its
    // individual operations; it cannot make an owner check and apply atomic.
    private static synchronized SharedPreferences prefs(Context context) { return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE); }
    static synchronized Snapshot snapshot(Context context) { return new Snapshot(prefs(context)); }

    // Drawing a frame only checks the captured, in-memory Home proof. The native
    // owner is consulted when the Activity adopts a pair, never on the draw loop.
    static synchronized boolean ownsPairFrame(Context context, Snapshot owner) {
        SharedPreferences p = prefs(context);
        return owner != null && p.getBoolean("connected", false) && "connected".equals(p.getString("phase", ""))
                && "passed".equals(p.getString("path_proof", "")) && owner.pathGeneration == p.getLong("path_generation", 0L)
                && owner.sessionId.equals(p.getString("session_id", "")) && owner.activeEntryId.equals(p.getString("active_entry_id", ""))
                && owner.activeExitId.equals(p.getString("active_exit_id", "")) && owner.activeExternalId.equals(p.getString("active_external_id", ""))
                && !emergencyDisconnectPending(context);
    }

    static synchronized String begin(Context context, String logicalMode, String runtimeMode, String base) { return begin(context, logicalMode, runtimeMode, base, ""); }
    static synchronized String begin(Context context, String logicalMode, String runtimeMode, String base, String activeNodeId) {
        String session = UUID.randomUUID().toString();
        SharedPreferences.Editor e = clearGraphAndExternal(baseSession(context, session, logicalMode, runtimeMode, base));
        e.putString("active_node_id", clean(activeNodeId)).apply();
        return session;
    }

    static synchronized Snapshot beginPaired(Context context, String logicalMode, String runtimeMode, String base, String activeNodeId) {
        begin(context, logicalMode, runtimeMode, base, activeNodeId);
        return snapshot(context);
    }

    // Status only. The exact proved snapshot remains the authority, and this
    // bit cannot preserve proof through a trial or authorize a new connection.
    static synchronized boolean smartOptimizing(Context context, Snapshot owner, boolean value) {
        if(!ownsProvedPath(context,owner))return false;
        prefs(context).edit().putBoolean("smart_optimizing",value).apply();return true;
    }
    static synchronized void finishSmartOptimizing(Context context,String session) {
        if(session!=null&&!session.isEmpty()&&session.equals(snapshot(context).sessionId))
            prefs(context).edit().putBoolean("smart_optimizing",false).apply();
    }
    static synchronized boolean completeSmartOptimizing(Context context,Snapshot owner,String transition) {
        if(!ownsProvedPath(context,owner))return false;
        prefs(context).edit().putBoolean("smart_optimizing",false).putString("fallback",clean(transition)).apply();return true;
    }

    static synchronized String beginMultihop(Context context, String entryId, String exitId, String runtimeMode) {
        return beginMultihop(context,entryId,exitId,runtimeMode,"wg");
    }

    static synchronized Snapshot beginNodeChain(Context context, AndroidNodeStore.ChainCapture source) throws Exception {
        org.json.JSONArray members = new org.json.JSONArray();
        for (int i = 0; i < source.members.size(); i++) members.put(new org.json.JSONObject()
                .put("id", source.members.get(i).id).put("mode", source.modes.get(i)));
        String session = UUID.randomUUID().toString();
        clearGraphAndExternal(baseSession(context, session, "node-chain", "node-chain", "libbox"))
                .putString("active_node_id", source.control.id).putString("active_chain", members.toString()).apply();
        return snapshot(context);
    }

    private static boolean sameNodeChainOwner(Snapshot captured, Snapshot now) {
        return captured != null && !captured.sessionId.isEmpty() && "node-chain".equals(captured.logicalMode)
                && captured.sessionId.equals(now.sessionId) && captured.logicalMode.equals(now.logicalMode)
                && captured.runtimeMode.equals(now.runtimeMode) && !captured.activeChain.isEmpty()
                && captured.activeChain.equals(now.activeChain) && captured.activeNodeId.equals(now.activeNodeId)
                && now.activeEntryId.isEmpty() && now.activeExitId.isEmpty() && now.activeExternalId.isEmpty();
    }

    static synchronized boolean ownsNodeChain(Context context, Snapshot captured) {
        Snapshot now = snapshot(context);
        return sameNodeChainOwner(captured, now) && captured.pathGeneration == now.pathGeneration
                && !emergencyDisconnectPending(context)
                && (("connecting".equals(now.phase) && "pending".equals(now.pathProof) && !now.connected)
                || ("connected".equals(now.phase) && "passed".equals(now.pathProof) && now.connected));
    }

    static synchronized boolean failedNodeChain(Context context, Snapshot captured, String message, boolean released) {
        Snapshot now = snapshot(context);
        if (!sameNodeChainOwner(captured, now)) return false;
        SharedPreferences.Editor edit = prefs(context).edit().putString("phase", "failed")
                .putString("path_proof", "failed").putBoolean("connected", false)
                .remove("actual_exit_ip").remove("actual_exit_session").remove("actual_exit_network")
                .putString("warning", emergencyDisconnectPending(context) ? now.warning : clean(message));
        if (released) clearAllIdentity(edit);
        edit.apply();
        return true;
    }

    static synchronized boolean disconnectedNodeChain(Context context, Snapshot captured) {
        Snapshot now = snapshot(context);
        if (captured == null || !captured.sessionId.equals(now.sessionId) || !"node-chain".equals(now.logicalMode)) return false;
        disconnected(context);
        return snapshot(context).sessionId.isEmpty();
    }
    static synchronized String beginMultihop(Context context, String entryId, String exitId, String runtimeMode, String entryMode) {
        if (!NativeSingBoxController.nativeMultihopEntry(entryMode) && !AndroidImportedRouterPath.supports(entryMode,runtimeMode)) throw new IllegalArgumentException("Invalid live entry transport.");
        String session = UUID.randomUUID().toString();
        SharedPreferences.Editor e = clearExternal(baseSession(context, session, "multihop", runtimeMode, multihopBase(entryMode)));
        e.putString("active_node_id", clean(exitId)).putString("active_entry_id", clean(entryId)).putString("active_entry_mode",entryMode).putString("active_exit_id", clean(exitId)).apply();
        return session;
    }

    static synchronized String beginExternal(Context context, String externalId, String name, String protocol, String expectedIp, String base) {
        String session = UUID.randomUUID().toString();
        SharedPreferences.Editor e = clearRouterGraph(baseSession(context, session, "external", protocol, base));
        e.putString("active_external_id", clean(externalId)).putString("active_external_name", clean(name)).putString("active_external_protocol", clean(protocol)).putString("expected_external_ip", clean(expectedIp)).apply();
        return session;
    }

    static synchronized String beginTorExternal(Context context, String externalId, String name, String protocol, String entryId, String entryMode) {
        if (!AndroidTorProfile.isTor(protocol) || (!entryId.isEmpty() && !NativeSingBoxController.nativeMultihopEntry(entryMode))) throw new IllegalArgumentException("Invalid captured Tor path.");
        String session = UUID.randomUUID().toString();
        SharedPreferences.Editor e = clearRouterGraph(baseSession(context, session, "external", protocol, entryId.isEmpty() ? "external" : multihopBase(entryMode)));
        e.putString("active_external_id", clean(externalId)).putString("active_external_name", clean(name)).putString("active_external_protocol", protocol).putString("expected_external_ip", "")
                .putString("active_entry_id", entryId).putString("active_entry_mode", entryId.isEmpty() ? "" : entryMode).apply();
        return session;
    }

    static synchronized boolean connectedTorExternal(Context context, Snapshot captured, String observedIp) {
        Snapshot now = snapshot(context);
        if (!sameTorExternalOwner(captured, now) || !"connecting".equals(now.phase)
                || !"pending".equals(now.pathProof) || emergencyDisconnectPending(context)) return false;
        prefs(context).edit().putString("phase", "connected").putString("path_proof", "passed").putString("warning", "")
                .putBoolean("connected", true).putString("actual_exit_session", captured.sessionId).putString("actual_exit_ip", clean(observedIp)).apply();
        return true;
    }

    /** Retire only the captured Tor path; a failed drain retains its identity. */
    static synchronized boolean failedTorExternal(Context context, Snapshot captured, String warning, boolean released) {
        Snapshot now = snapshot(context);
        if (!sameTorExternalOwner(captured, now)) return false;
        SharedPreferences.Editor e = prefs(context).edit()
                .putString("phase", "failed")
                .putString("warning", emergencyDisconnectPending(context) ? now.warning : clean(warning))
                .putString("path_proof", "failed")
                .putBoolean("connected", false)
                .remove("actual_exit_ip")
                .remove("actual_exit_session").remove("actual_exit_network");
        if (released) clearAllIdentity(e);
        e.apply();
        return true;
    }

    private static boolean sameTorExternalOwner(Snapshot captured, Snapshot now) {
        return captured != null && !captured.sessionId.isEmpty() && AndroidTorProfile.isTor(captured.activeExternalProtocol)
                && "external".equals(captured.logicalMode) && captured.logicalMode.equals(now.logicalMode)
                && captured.sessionId.equals(now.sessionId) && captured.pathGeneration == now.pathGeneration
                && captured.runtimeMode.equals(now.runtimeMode) && captured.activeExternalProtocol.equals(now.activeExternalProtocol)
                && captured.activeExternalId.equals(now.activeExternalId) && captured.activeEntryId.equals(now.activeEntryId)
                && captured.activeEntryMode.equals(now.activeEntryMode) && captured.expectedExternalIp.equals(now.expectedExternalIp)
                && captured.activeNodeId.equals(now.activeNodeId) && captured.activeExitId.equals(now.activeExitId);
    }

    static synchronized String beginPolicyExternal(Context context, String externalId, String name, String protocol, String expectedIp, String entryId, String entryMode) {
        if (!AndroidExternalPolicy.supports(protocol) || (!entryId.isEmpty() && !NativeSingBoxController.nativeMultihopEntry(entryMode))) throw new IllegalArgumentException("Invalid captured external path.");
        String session = UUID.randomUUID().toString();
        SharedPreferences.Editor e = clearRouterGraph(baseSession(context, session, "external", protocol, entryId.isEmpty() ? "external" : multihopBase(entryMode)));
        e.putString("active_external_id", clean(externalId)).putString("active_external_name", clean(name)).putString("active_external_protocol", protocol)
                .putString("expected_external_ip", clean(expectedIp)).putString("active_entry_id", entryId).putString("active_entry_mode", entryId.isEmpty() ? "" : entryMode).apply();
        return session;
    }

    static synchronized boolean connectedPolicyExternal(Context context, Snapshot captured, String observedIp) {
        Snapshot now = snapshot(context);
        if (!samePolicyExternalOwner(captured, now) || captured.pathGeneration != now.pathGeneration
                || !"connecting".equals(now.phase) || !"pending".equals(now.pathProof) || emergencyDisconnectPending(context)) return false;
        prefs(context).edit().putString("phase", "connected").putString("path_proof", "passed").putString("warning", "")
                .putBoolean("connected", true).putString("actual_exit_session", captured.sessionId).putString("actual_exit_ip", clean(observedIp)).apply();
        return true;
    }

    /** Revalidation may advance the path generation without replacing its native owner. */
    static synchronized boolean ownsPolicyExternal(Context context, Snapshot captured) {
        Snapshot now = snapshot(context);
        return samePolicyExternalOwner(captured, now) && !emergencyDisconnectPending(context)
                && (("connecting".equals(now.phase) && "pending".equals(now.pathProof) && !now.connected)
                || ("connected".equals(now.phase) && "passed".equals(now.pathProof) && now.connected));
    }

    /** Invalidates only this external owner; failed native drain retains its identity for retry. */
    static synchronized boolean failedPolicyExternal(Context context, Snapshot captured, String warning, boolean released) {
        Snapshot now = snapshot(context);
        if (!samePolicyExternalOwner(captured, now)) return false;
        SharedPreferences.Editor e = prefs(context).edit()
                .putString("phase", "failed")
                .putString("warning", emergencyDisconnectPending(context) ? now.warning : clean(warning))
                .putString("path_proof", "failed")
                .putBoolean("connected", false)
                .remove("actual_exit_ip")
                .remove("actual_exit_session").remove("actual_exit_network");
        if (released) clearAllIdentity(e);
        e.apply();
        return true;
    }

    private static boolean samePolicyExternalOwner(Snapshot captured, Snapshot now) {
        return captured != null && !captured.sessionId.isEmpty()
                && "external".equals(captured.logicalMode) && captured.logicalMode.equals(now.logicalMode)
                && AndroidExternalPolicy.supports(captured.activeExternalProtocol)
                && captured.sessionId.equals(now.sessionId) && captured.runtimeMode.equals(now.runtimeMode)
                && captured.activeExternalId.equals(now.activeExternalId) && captured.activeExternalProtocol.equals(now.activeExternalProtocol)
                && captured.expectedExternalIp.equals(now.expectedExternalIp) && captured.activeEntryId.equals(now.activeEntryId)
                && captured.activeEntryMode.equals(now.activeEntryMode) && captured.activeNodeId.equals(now.activeNodeId)
                && captured.activeExitId.equals(now.activeExitId);
    }

    static synchronized void connectedPaired(Context context, Snapshot pending, String runtime, String base,
                                             String fallback, AndroidPathProbe.PairedExit proof) throws Exception {
        Snapshot now = snapshot(context);
        if (proof == null || !sameExitOwner(pending, now) || pending.pathGeneration != now.pathGeneration
                || !"connecting".equals(now.phase) || !"pending".equals(now.pathProof) || now.connected || emergencyDisconnectPending(context))
            throw new IllegalStateException("The original paired Android session changed before proof adoption.");
        proof.network.check();
        prefs(context).edit().putString("phase", "connected").putString("runtime_mode", clean(runtime))
                .putString("actual_base", clean(base)).putString("fallback", clean(fallback)).putString("warning", "")
                .putString("path_proof", "passed").putBoolean("connected", true).putString("actual_exit_session", now.sessionId)
                .putLong("actual_exit_network", proof.network.network.getNetworkHandle()).putString("actual_exit_ip", proof.address).apply();
    }

    private static String multihopBase(String entryMode) {
        if ("wireguard".equals(entryMode) || "wg".equals(entryMode) || "wg-pq".equals(entryMode) || entryMode.endsWith("-wg")) return "wg";
        if ("amneziawg".equals(entryMode) || entryMode.startsWith("awg2-") || entryMode.endsWith("-awg")) return "awg";
        return "libbox";
    }

    static synchronized void connectedExternal(Context context, String externalId, String name, String protocol, String expectedIp, String base, String observedIp) {
        SharedPreferences p = prefs(context); String session = existingOrNewSession(p);
        SharedPreferences.Editor e = clearRouterGraph(p.edit());
        e.putString("session_id", session).putString("phase", "connected").putString("logical_mode", "external").putString("runtime_mode", clean(protocol)).putString("actual_base", clean(base)).putString("fallback", "").putString("warning", "").putString("path_proof", "passed").putString("active_external_id", clean(externalId)).putString("active_external_name", clean(name)).putString("active_external_protocol", clean(protocol)).putString("expected_external_ip", clean(expectedIp)).putBoolean("connected", true).putString("actual_exit_session", session).putString("actual_exit_ip", clean(observedIp)).apply();
    }

    static synchronized void warning(Context context, String warning) { if(warning!=null&&warning.startsWith(EMERGENCY_PREFIX))advancePathGeneration(context);prefs(context).edit().putString("warning", clean(warning)).apply(); }
    static synchronized boolean emergencyDisconnectPending(Context context) { String warning=prefs(context).getString("warning","");return warning!=null&&warning.startsWith(EMERGENCY_PREFIX); }
    static synchronized void clearActualExit(Context context) { prefs(context).edit().remove("actual_exit_ip").remove("actual_exit_session").remove("actual_exit_network").apply(); }
    static synchronized long advancePathGeneration(Context context) {
        SharedPreferences p = prefs(context); long next = p.getLong("path_generation", 0L) + 1L;
        p.edit().putLong("path_generation", next).remove("actual_exit_ip").remove("actual_exit_session").remove("actual_exit_network").apply();
        return next;
    }

    /**
     * Atomically invalidates Connected proof for a live session while preserving
     * its frozen logical/runtime/node identity. The returned snapshot is the
     * transaction token used by completePathRevalidation.
     */
    static synchronized Snapshot beginPathRevalidation(Context context, String reason) {
        SharedPreferences p = prefs(context);
        Snapshot before = new Snapshot(p);
        if (!before.connected || before.sessionId == null || before.sessionId.isEmpty()) return null;
        long next = before.pathGeneration + 1L;
        p.edit()
                .putString("phase", "connecting")
                .putString("warning", clean(reason))
                .putString("path_proof", "pending")
                .putBoolean("connected", false)
                .putLong("path_generation", next)
                .remove("actual_exit_ip")
                .remove("actual_exit_session").remove("actual_exit_network")
                .apply();
        return before;
    }

    static synchronized Snapshot beginPathRevalidation(Context context, Snapshot original, String reason) {
        if (!ownsProvedPath(context, original)) return null;
        return beginPathRevalidation(context, reason);
    }

    static synchronized boolean ownsProvedPath(Context context, Snapshot original) {
        return ownsProvedExit(context, original, snapshot(context));
    }

    static synchronized boolean pendingRevalidation(Context context, Snapshot token) {
        Snapshot now = snapshot(context);
        return ownsRevalidation(context, token, now) && "connecting".equals(now.phase) && "pending".equals(now.pathProof);
    }

    private static boolean ownsRevalidation(Context context, Snapshot token, Snapshot now) {
        return sameExitOwner(token, now) && now.pathGeneration == token.pathGeneration + 1L
                && !now.connected && !emergencyDisconnectPending(context);
    }

    static synchronized long reserveRevalidationStop(Context context, Snapshot token, String channel) {
        if (!pendingRevalidation(context, token)) return 0L;
        long command = AndroidServiceStopConfirmation.reserve(channel);
        prefs(context).edit().putString("phase", "disconnecting").putString("path_proof", "failed")
                .putString("warning", "Network-change proof failed. Stopping the original VPN transport.").apply();
        return command;
    }

    static synchronized void failRevalidation(Context context, Snapshot token, String message, boolean released) {
        Snapshot now = snapshot(context);
        if (!ownsRevalidation(context, token, now)
                || !("disconnecting".equals(now.phase) && "failed".equals(now.pathProof)
                || !released && "connecting".equals(now.phase) && "pending".equals(now.pathProof))) return;
        if (released) failed(context, message);
        else failedPreservingOwnership(context, message);
    }

    /** Re-adopts proof only if the same session and exact next path generation still own the state. */
    static synchronized boolean completePairedRevalidation(Context context, Snapshot before, AndroidPathProbe.PairedExit proof) throws Exception {
        if (proof == null) return false;
        proof.network.check();
        return completePathRevalidation(context, before, proof.address, proof.network.network);
    }

    static synchronized boolean completePathRevalidation(Context context, Snapshot before, String observedExit) {
        if (!"external".equals(before.logicalMode) || observedExit == null) return false;
        return completePathRevalidation(context, before, observedExit, null);
    }

    private static boolean completePathRevalidation(Context context, Snapshot before, String observedExit, Network network) {
        SharedPreferences p = prefs(context);
        if (!pendingRevalidation(context, before)) return false;
        SharedPreferences.Editor edit = p.edit().putString("phase", "connected").putString("warning", "")
                .putString("path_proof", "passed").putBoolean("connected", true);
        if (observedExit != null) {
            if (clean(observedExit).isEmpty()) return false;
            edit.putString("actual_exit_session", before.sessionId).putString("actual_exit_ip", clean(observedExit));
            if (network != null) edit.putLong("actual_exit_network", network.getNetworkHandle());
        }
        edit.apply();
        return true;
    }

    static synchronized void failed(Context context, String warning) {
        SharedPreferences p = prefs(context);
        boolean retainOwnership = emergencyDisconnectPending(context);
        SharedPreferences.Editor e = p.edit()
                .putString("phase", "failed")
                .putString("warning", clean(warning))
                .putString("path_proof", "failed")
                .putBoolean("connected", false)
                .remove("actual_exit_ip")
                .remove("actual_exit_session").remove("actual_exit_network");
        if (!retainOwnership) clearAllIdentity(e);
        e.apply();
    }

    /** Marks proof/runtime failure while retaining the exact owner/session identity for later cleanup. */
    static synchronized void failedPreservingOwnership(Context context, String warning) {
        prefs(context).edit()
                .putString("phase", "failed")
                .putString("warning", clean(warning))
                .putString("path_proof", "failed")
                .putBoolean("connected", false)
                .remove("actual_exit_ip")
                .remove("actual_exit_session").remove("actual_exit_network")
                .apply();
    }

    static synchronized void failPairedOwner(Context context, String session, String warning, boolean released) {
        if (session.isEmpty() || !session.equals(snapshot(context).sessionId) || emergencyDisconnectPending(context)) return;
        if (released) failed(context, warning);
        else failedPreservingOwnership(context, warning);
    }

    static synchronized void disconnected(Context context) {
        if (emergencyDisconnectPending(context)) {
            AndroidRuntimeRegistry runtime = AndroidRuntimeRegistry.get(context);
            if (runtime.wireGuard.getState() != com.wireguard.android.backend.Tunnel.State.DOWN
                    || runtime.amneziaWG.getState() != org.amnezia.awg.backend.Tunnel.State.DOWN) {
                throw new IllegalStateException("Emergency Disconnect cannot release session ownership until WireGuard and AmneziaWG both prove DOWN.");
            }
        }
        SharedPreferences p=prefs(context);SharedPreferences.Editor e=p.edit().putLong("path_generation",p.getLong("path_generation",0L)+1L).putString("session_id","").putString("phase","off").putBoolean("smart_optimizing",false).putString("logical_mode","").putString("runtime_mode","").putString("actual_base","").putString("fallback","").putString("warning","").putString("path_proof","not-run").putBoolean("connected",false);clearAllIdentity(e).apply();
    }

    private static boolean sameExitOwner(Snapshot before, Snapshot now) {
        return before != null && !before.sessionId.isEmpty() && before.sessionId.equals(now.sessionId)
                && before.logicalMode.equals(now.logicalMode) && before.runtimeMode.equals(now.runtimeMode)
                && before.actualBase.equals(now.actualBase) && before.fallback.equals(now.fallback) && before.activeNodeId.equals(now.activeNodeId)
                && before.activeEntryId.equals(now.activeEntryId) && before.activeEntryMode.equals(now.activeEntryMode)
                && before.activeExitId.equals(now.activeExitId) && before.activeChain.equals(now.activeChain)
                && before.activeExternalId.equals(now.activeExternalId) && before.activeExternalProtocol.equals(now.activeExternalProtocol)
                && before.expectedExternalIp.equals(now.expectedExternalIp);
    }

    private static boolean ownsProvedExit(Context context, Snapshot captured, Snapshot now) {
        return sameExitOwner(captured, now) && captured.pathGeneration == now.pathGeneration
                && captured.connected && now.connected && "connected".equals(captured.phase) && "connected".equals(now.phase)
                && "passed".equals(captured.pathProof) && "passed".equals(now.pathProof) && !emergencyDisconnectPending(context);
    }

    static synchronized boolean saveActualExit(Context context, Snapshot captured, String ip, Network network) {
        SharedPreferences p = prefs(context);
        long previousNetwork = p.getLong("actual_exit_network", 0L);
        if (clean(ip).isEmpty() || network == null || !network.equals(activeNetwork(context))
                || captured != null && !"external".equals(captured.logicalMode) && previousNetwork != 0L && previousNetwork != network.getNetworkHandle()
                || !ownsProvedExit(context, captured, new Snapshot(p))) return false;
        p.edit().putString("actual_exit_session", captured.sessionId).putLong("actual_exit_network", network.getNetworkHandle())
                .putString("actual_exit_ip", clean(ip)).apply();
        return true;
    }

    static synchronized String actualExitForCurrentSession(Context context) {
        return actualExitForCurrentSession(context, snapshot(context));
    }

    static synchronized String actualExitForCurrentSession(Context context, Snapshot captured) {
        return actualExitForCurrentSession(context, captured, activeNetwork(context));
    }

    static synchronized String actualExitForCurrentSession(Context context, Snapshot captured, Network network) {
        SharedPreferences p = prefs(context);
        if (network == null || !network.equals(activeNetwork(context)) || !ownsProvedExit(context, captured, new Snapshot(p)) || !captured.sessionId.equals(p.getString("actual_exit_session", ""))) return "";
        if (!"external".equals(captured.logicalMode) && p.getLong("actual_exit_network", 0L) != network.getNetworkHandle()) return "";
        return p.getString("actual_exit_ip", "");
    }

    private static Network activeNetwork(Context context) {
        ConnectivityManager connectivity = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        return connectivity == null ? null : connectivity.getActiveNetwork();
    }

    static String nodeIdFromBundleFile(File file) { if(file==null)return"";String name=file.getName();return name!=null&&name.matches("[0-9a-f]{32}\\.json")?name.substring(0,32):""; }

    private static synchronized SharedPreferences.Editor baseSession(Context context,String session,String logical,String runtime,String base){SharedPreferences p=prefs(context);long generation=p.getLong("path_generation",0L)+1L;return p.edit().putString("session_id",session).putString("phase","connecting").putBoolean("smart_optimizing",false).putString("logical_mode",clean(logical)).putString("runtime_mode",clean(runtime)).putString("actual_base",clean(base)).putString("fallback","").putString("warning","").putString("path_proof","pending").putBoolean("connected",false).putLong("path_generation",generation).remove("actual_exit_ip").remove("actual_exit_session").remove("actual_exit_network");}
    private static synchronized String existingOrNewSession(SharedPreferences p){String session=p.getString("session_id","");return session==null||session.isEmpty()?UUID.randomUUID().toString():session;}
    private static SharedPreferences.Editor clearRouterGraph(SharedPreferences.Editor e){return e.remove("active_node_id").remove("active_entry_id").remove("active_entry_mode").remove("active_exit_id").remove("active_chain");}
    private static SharedPreferences.Editor clearExternal(SharedPreferences.Editor e){return e.remove("active_external_id").remove("active_external_name").remove("active_external_protocol").remove("expected_external_ip");}
    private static SharedPreferences.Editor clearGraphAndExternal(SharedPreferences.Editor e){return clearExternal(clearRouterGraph(e));}
    private static SharedPreferences.Editor clearAllIdentity(SharedPreferences.Editor e){return clearGraphAndExternal(e).remove("actual_exit_ip").remove("actual_exit_session").remove("actual_exit_network");}
    private static String clean(String value){return value==null?"":value.replace('\n',' ').replace('\r',' ').trim();}
    private AndroidHomeStateStore(){}
}

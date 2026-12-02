package com.eabusham.routervpn;

import android.content.Context;
import android.util.Base64;

import org.amnezia.awg.backend.GoBackend;
import org.amnezia.awg.backend.Tunnel;
import org.amnezia.awg.config.Config;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/** Native Android AmneziaWG 2 runtime using Amnezia's Apache-2.0 GoBackend. */
final class NativeAmneziaWGController implements Tunnel {
    interface Callback { void done(State state, String message, Throwable error); }
    private final Context appContext;
    private final GoBackend backend;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final AndroidUnderlyingNetworkMonitor networkMonitor;
    private volatile State state = State.DOWN;
    private volatile AndroidDeviceMTU activeMTU;
    private volatile Config activeConfig;
    private volatile File activeBundle;
    private volatile String activeDigest = "", activeHomeSession = "";
    private final AtomicLong generation = new AtomicLong();
    private volatile String lastError = "";

    NativeAmneziaWGController(Context context) {
        appContext = context.getApplicationContext();
        backend = new GoBackend(appContext);
        networkMonitor = new AndroidUnderlyingNetworkMonitor(appContext);
    }
    @Override public String getName() { return "routervpn-awg"; }
    @Override public void onStateChange(State newState) { state = newState; }
    State getState() { return state; }
    String getError() { return lastError; }

    AndroidTelemetryNetwork captureTelemetryNetwork() throws Exception {
        Config config=activeConfig;File source=activeBundle;long owner=generation.get();
        if(config==null||source==null)throw new IllegalStateException("AmneziaWG has no retained native configuration.");
        java.util.ArrayList<String> addresses=new java.util.ArrayList<>();
        for(org.amnezia.awg.config.InetNetwork address:config.getInterface().getAddresses())addresses.add(address.toString());
        return AndroidTelemetryNetwork.addressed(appContext,addresses,()->{
            if(owner!=generation.get()||activeConfig!=config||activeBundle!=source||state!=State.UP||backend.getState(this)!=State.UP)
                throw new IllegalStateException("The retained AmneziaWG session changed.");
            java.util.Set<org.amnezia.awg.crypto.Key> expected=new java.util.HashSet<>();for(org.amnezia.awg.config.Peer peer:config.getPeers())expected.add(peer.getPublicKey());
            java.util.Set<org.amnezia.awg.crypto.Key> actual=new java.util.HashSet<>(java.util.Arrays.asList(backend.getStatistics(this).peers()));
            if(expected.isEmpty()||!actual.equals(expected))throw new IllegalStateException("Native AmneziaWG peer readback does not match the retained configuration.");
            if(owner!=generation.get()||activeConfig!=config||activeBundle!=source||state!=State.UP)throw new IllegalStateException("AmneziaWG changed during native readback.");
        });
    }

    /** Direct raw-tunnel use owns the shared Home/session state. */
    void connect(File privateBundle, Callback callback) { connectInternal(privateBundle, "awg2-fast", true, callback); }

    /** AUTO/SMART/CUSTOM child transport: the outer orchestrator owns Home/session state. */
    void connectManaged(File privateBundle, Callback callback) { connectInternal(privateBundle, false, callback); }

    /** Preserve the exact selected Fast/Strong profile; no hidden fallback. */
    void connectManaged(File privateBundle, String rawProfileID, Callback callback) {
        connectInternal(privateBundle, rawProfileID, false, callback);
    }

    private void connectInternal(File privateBundle, boolean publishHomeState, Callback callback) {
        connectInternal(privateBundle, "awg2-fast", publishHomeState, callback);
    }

    private void connectInternal(File privateBundle, String rawProfileID, boolean publishHomeState, Callback callback) {
        if (!supportedRawProfile(rawProfileID)) {
            IllegalArgumentException error = new IllegalArgumentException("Unknown native AmneziaWG raw profile.");
            callback.done(state, error.getMessage(), error);
            return;
        }
        String activeNodeId = AndroidHomeStateStore.nodeIdFromBundleFile(privateBundle);
        final long owner = generation.incrementAndGet();
        AndroidHomeStateStore.Snapshot home = publishHomeState
                ? AndroidHomeStateStore.beginPaired(appContext, "raw-tunnel", rawProfileID, "awg", activeNodeId)
                : AndroidHomeStateStore.snapshot(appContext);
        executor.execute(() -> {
            try {
                if (generation.get() != owner) throw new IllegalStateException("AmneziaWG startup was replaced.");
                networkMonitor.stop();
                clearActive();
                if (AndroidKillSwitchPolicy.strictRequested(privateBundle)) throw new IllegalStateException(AndroidKillSwitchPolicy.requirementMessage());
                AndroidDeviceMTU deviceMTU=AndroidDeviceMTU.capture(appContext);
                JSONObject source = AndroidPathProbe.load(privateBundle);
                Config config = loadConfig(deviceMTU,source, rawProfileID);
                State result = backend.setState(this, State.UP, config);
                state = result;
                if (result != State.UP) throw new IllegalStateException("AmneziaWG backend did not enter UP state.");
                activeConfig = config;
                activeBundle = privateBundle;
                activeDigest = AndroidPathProbe.digest(source);
                activeHomeSession = home.sessionId;
                activeMTU = deviceMTU;
                AndroidTelemetryNetwork network = AndroidPathProbe.awaitNetwork(this::captureTelemetryNetwork);
                if(deviceMTU.value!=0)network.requireInterfaceMTU(deviceMTU.value);
                AndroidPathProbe.PairedExit proof = null;
                if (publishHomeState) proof = AndroidPathProbe.pairedExit(privateBundle, network, false);
                else AndroidPathProbe.privateOnNetwork(privateBundle, network);
                if (generation.get()!=owner || !activeDigest.equals(AndroidPathProbe.digest(AndroidPathProbe.load(privateBundle))))
                    throw new IllegalStateException("The AmneziaWG node source or owner changed.");
                deviceMTU.requireCurrent(appContext);
                lastError = "";
                if (publishHomeState) AndroidHomeStateStore.connectedPaired(appContext, home, rawProfileID, "awg", "", proof);
                networkMonitor.start(() -> executor.execute(() -> { if(generation.get()==owner) recoverAfterNetworkChange(); }));
                callback.done(State.UP, "Native Android " + rawProfileID + " is active with selected DNS/MTU and selected-node private path proof.", null);
            } catch (Throwable error) {
                failClosed(error, publishHomeState && generation.get()==owner ? home.sessionId : "");
                callback.done(state, "Native AmneziaWG failed: " + lastError, error);
            }
        });
    }

    private void recoverAfterNetworkChange() {
        Config config = activeConfig;
        File bundle = activeBundle;
        if (state != State.UP || config == null || bundle == null) return;
        String reason = "Underlying network changed; AmneziaWG is re-establishing and revalidating the selected node.";
        final String session = activeHomeSession;
        AndroidHomeStateStore.Snapshot before = AndroidHomeStateStore.snapshot(appContext);
        AndroidHomeStateStore.Snapshot revalidation = session.equals(before.sessionId) && !session.isEmpty()
                ? AndroidHomeStateStore.beginPathRevalidation(appContext, before, reason) : null;
        try {
            lastError = reason;
            State down = backend.setState(this, State.DOWN, null);
            state = down;
            if (down != State.DOWN) throw new IllegalStateException("AmneziaWG network-transition teardown did not prove DOWN.");
            State result = backend.setState(this, State.UP, config);
            state = result;
            if (result != State.UP || !activeDigest.equals(AndroidPathProbe.digest(AndroidPathProbe.load(bundle))))
                throw new IllegalStateException("AmneziaWG did not recover its original paired source.");
            AndroidTelemetryNetwork network = AndroidPathProbe.awaitNetwork(this::captureTelemetryNetwork);
            AndroidPathProbe.PairedExit proof = null;
            if (revalidation != null) proof = AndroidPathProbe.pairedExit(bundle, network, false);
            else AndroidPathProbe.privateOnNetwork(bundle, network);
            AndroidDeviceMTU deviceMTU=activeMTU;
            if(deviceMTU==null)throw new IllegalStateException("The original client MTU request was lost.");
            deviceMTU.requireCurrent(appContext);
            if(deviceMTU.value!=0)network.requireInterfaceMTU(deviceMTU.value);
            if (revalidation != null && !AndroidHomeStateStore.completePairedRevalidation(appContext, revalidation, proof)) {
                throw new IllegalStateException("AmneziaWG path proof completed for a stale Android session/generation; refusing to re-adopt Connected.");
            }
            lastError = "";
        } catch (Throwable error) {
            failClosed(new IllegalStateException("AmneziaWG network-transition recovery failed closed: " + safeMessage(error), error), session);
        }
    }

    /** Normal/raw disconnect owns and clears Home state. */
    void disconnect(Callback callback) { disconnectInternal(true, callback); }

    /** Orchestrator candidate teardown must not clear the outer logical session. */
    void disconnectManaged(Callback callback) { disconnectInternal(false, callback); }

    private void disconnectInternal(boolean publishHomeState, Callback callback) {
        final long owner = generation.incrementAndGet();
        executor.execute(() -> {
            if (generation.get() != owner) { callback.done(state,"AmneziaWG stop was replaced.",new IllegalStateException("AmneziaWG stop was replaced.")); return; }
            networkMonitor.stop();
            boolean emergency = publishHomeState && AndroidHomeStateStore.emergencyDisconnectPending(appContext);
            if (publishHomeState && !emergency) {
                AndroidHomeStateStore.beginPathRevalidation(appContext, "AmneziaWG disconnect requested; retaining session ownership until DOWN is proved.");
            }
            try {
                State result = backend.setState(this, State.DOWN, null);
                state = result;
                if (result != State.DOWN) throw new IllegalStateException("AmneziaWG teardown did not prove DOWN.");
                clearActive();
                lastError = "";
                if (publishHomeState && !emergency && generation.get()==owner) AndroidHomeStateStore.disconnected(appContext);
                callback.done(State.DOWN, "Native Android AmneziaWG disconnected.", null);
            } catch (Throwable error) {
                lastError = safeMessage(error);
                if (publishHomeState) {
                    if (emergency) {
                        AndroidHomeStateStore.warning(appContext, "Emergency Disconnect requested; AmneziaWG disconnect incomplete: " + lastError);
                    } else {
                        AndroidHomeStateStore.warning(appContext, "AmneziaWG disconnect incomplete; runtime ownership retained: " + lastError);
                    }
                }
                callback.done(state, "AmneziaWG disconnect incomplete: " + lastError, error);
            }
        });
    }

    void close() {
        generation.incrementAndGet();
        networkMonitor.stop();
        clearActive();
        executor.shutdown();
    }

    private void failClosed(Throwable error, String session) {
        networkMonitor.stop();
        String primary = safeMessage(error);
        Throwable teardownError = null;
        try {
            State result = backend.setState(this, State.DOWN, null);
            state = result;
            if (result != State.DOWN) teardownError = new IllegalStateException("AmneziaWG teardown did not prove DOWN.");
        } catch (Throwable stopError) {
            teardownError = stopError;
        }
        if (teardownError == null) {
            lastError = primary;
            AndroidHomeStateStore.failPairedOwner(appContext, session, lastError, true);
            clearActive();
            return;
        }
        lastError = primary + " Teardown incomplete; runtime ownership retained: " + safeMessage(teardownError);
        AndroidHomeStateStore.failPairedOwner(appContext, session, lastError, false);
    }

    private void clearActive() { activeMTU=null; activeConfig = null; activeBundle = null; activeDigest = ""; activeHomeSession = ""; }

    static boolean supportedRawProfile(String rawProfileID) {
        return "awg2-fast".equals(rawProfileID) || "awg2-strong".equals(rawProfileID);
    }

    private static Config loadConfig(AndroidDeviceMTU request,JSONObject root, String rawProfileID) throws Exception {
        if (!supportedRawProfile(rawProfileID)) throw new IllegalArgumentException("Unknown native AmneziaWG raw profile.");
        JSONObject profiles = root.optJSONObject("profiles"); if (profiles == null) throw new IllegalStateException("Node bundle has no generated profiles.");
        JSONObject awg = profiles.optJSONObject(rawProfileID);
        int fallbackMtu = "awg2-strong".equals(rawProfileID) ? 1360 : 1400;
        if (awg == null) throw new IllegalStateException("Node bundle has no " + rawProfileID + " profile; another raw mode will not be substituted.");
        String encoded = awg.optString("awg.conf", "").trim(); if (encoded.isEmpty()) throw new IllegalStateException("Node bundle has no AmneziaWG awg.conf.");
        byte[] decoded = Base64.decode(encoded, Base64.DEFAULT); if (decoded.length <= 0 || decoded.length > 512 * 1024) throw new IllegalStateException("AmneziaWG profile size is invalid.");
        int profileMTU=AndroidNativeProfilePolicy.selectedMtu(root,fallbackMtu);
        boolean jumbo=AndroidNativeProfilePolicy.selectedProfile(root).optBoolean("jumbo_tun",false);
        int interfaceMTU=request.interfaceValue(profileMTU,jumbo);
        String patched=AndroidNativeProfilePolicy.patchWireGuardInterface(root,new String(decoded,StandardCharsets.UTF_8),interfaceMTU);
        return Config.parse(new ByteArrayInputStream(patched.getBytes(StandardCharsets.UTF_8)));
    }

    private static String safeMessage(Throwable error) { String value = error == null ? "unknown error" : error.getMessage(); if (value == null || value.trim().isEmpty()) value = error == null ? "unknown error" : error.getClass().getSimpleName(); return value.replace('\n',' ').replace('\r',' ').trim(); }
}

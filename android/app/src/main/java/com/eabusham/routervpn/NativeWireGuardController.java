package com.eabusham.routervpn;

import android.content.Context;
import android.util.Base64;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;

/** Native Android WireGuard runtime using WireGuard's official userspace GoBackend. */
final class NativeWireGuardController implements Tunnel {
    interface Callback { void done(State state, String message, Throwable error); }
    interface CapturedCallback { void done(CapturedSession session, State state, String message, Throwable error); }
    static final class SessionReplaced extends IllegalStateException {
        SessionReplaced() { super("The captured WireGuard session was replaced; its replacement was not stopped."); }
    }
    static final class CapturedSession {
        private final NativeWireGuardController controller;
        private final long owner, path;
        CapturedSession(NativeWireGuardController controller, long owner, long path) {
            this.controller=controller; this.owner=owner; this.path=path;
        }
        boolean current() {
            return controller.sessionGeneration.get()==owner && controller.pathGeneration.get()==path
                    && controller.state==State.UP && !controller.homeStateOwner;
        }
        long generation() { return owner; }
        boolean retained() { return controller.sessionGeneration.get()==owner; }
        void disconnect(Callback callback) { controller.disconnectCaptured(owner, callback); }
    }
    private final Context appContext;
    private final GoBackend backend;
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final AndroidUnderlyingNetworkMonitor networkMonitor;
    private volatile State state = State.DOWN;
    private volatile AndroidDeviceMTU activeMTU;
    private volatile Config activeConfig;
    private volatile File activeBundle;
    private volatile String activeDigest = "";
    private volatile String activeHomeSession = "";
    private volatile String lastError = "";
    private volatile boolean homeStateOwner;
    private final AtomicLong sessionGeneration = new AtomicLong();
    private final AtomicLong pathGeneration = new AtomicLong();

    NativeWireGuardController(Context context) {
        appContext = context.getApplicationContext();
        backend = new GoBackend(appContext);
        networkMonitor = new AndroidUnderlyingNetworkMonitor(appContext);
    }
    @Override public String getName() { return "routervpn"; }
    @Override public void onStateChange(State newState) { if (newState != state) pathGeneration.incrementAndGet(); state = newState; }
    State getState() { return state; }
    String getError() { return lastError; }

    /** Direct raw-tunnel use owns the shared Home/session state. */
    void connect(File privateBundle, Callback callback) { connectInternal(privateBundle, true, callback); }

    /** AUTO/SMART/CUSTOM child transport: the outer orchestrator owns Home/session state. */
    void connectManaged(File privateBundle, Callback callback) { connectInternal(privateBundle, false, callback); }

    /** Temporary measurements retain this exact child, never whichever child is current later. */
    void connectManagedCaptured(File privateBundle, CapturedCallback callback) {
        long owner=beginGeneration();
        connectInternal(privateBundle, false, true, owner, (state,message,error) ->
                callback.done(new CapturedSession(this,owner,pathGeneration.get()),state,message,error));
    }

    long generation() { return sessionGeneration.get(); }

    AndroidTelemetryNetwork captureTelemetryNetwork() throws Exception {
        Config config=activeConfig;File source=activeBundle;long owner=sessionGeneration.get(),path=pathGeneration.get();
        if(config==null||source==null)throw new IllegalStateException("WireGuard has no retained native configuration.");
        java.util.ArrayList<String> addresses=new java.util.ArrayList<>();
        for(com.wireguard.config.InetNetwork address:config.getInterface().getAddresses())addresses.add(address.toString());
        return AndroidTelemetryNetwork.addressed(appContext,addresses,()->{
            if(activeConfig!=config||activeBundle!=source||sessionGeneration.get()!=owner||pathGeneration.get()!=path||state!=State.UP||backend.getState(this)!=State.UP)
                throw new IllegalStateException("The retained WireGuard session changed.");
            java.util.Set<com.wireguard.crypto.Key> expected=new java.util.HashSet<>();for(com.wireguard.config.Peer peer:config.getPeers())expected.add(peer.getPublicKey());
            java.util.Set<com.wireguard.crypto.Key> actual=new java.util.HashSet<>(java.util.Arrays.asList(backend.getStatistics(this).peers()));
            if(expected.isEmpty()||!actual.equals(expected))throw new IllegalStateException("Native WireGuard peer readback does not match the retained configuration.");
            if(activeConfig!=config||sessionGeneration.get()!=owner||pathGeneration.get()!=path||state!=State.UP)throw new IllegalStateException("WireGuard changed during native readback.");
        });
    }

    private long beginGeneration() { pathGeneration.incrementAndGet(); return sessionGeneration.incrementAndGet(); }

    private void connectInternal(File privateBundle, boolean publishHomeState, Callback callback) {
        connectInternal(privateBundle,publishHomeState,false,beginGeneration(),callback);
    }

    private void connectInternal(File privateBundle, boolean publishHomeState, boolean temporary, long owner, Callback callback) {
        String activeNodeId = AndroidHomeStateStore.nodeIdFromBundleFile(privateBundle);
        AndroidHomeStateStore.Snapshot home = publishHomeState
                ? AndroidHomeStateStore.beginPaired(appContext, "raw-tunnel", "wg", "wg", activeNodeId)
                : AndroidHomeStateStore.snapshot(appContext);
        executor.execute(() -> {
            if (sessionGeneration.get()!=owner) { callback.done(state,"WireGuard startup was replaced.",new SessionReplaced()); return; }
            try {
                homeStateOwner = publishHomeState;
                networkMonitor.stop();
                clearActive();
                if (AndroidKillSwitchPolicy.strictRequested(privateBundle)) throw new IllegalStateException(AndroidKillSwitchPolicy.requirementMessage());
                AndroidDeviceMTU deviceMTU=AndroidDeviceMTU.capture(appContext);
                JSONObject source = AndroidPathProbe.load(privateBundle);
                Config config = loadWireGuardConfig(deviceMTU,source);
                State result = backend.setState(this, State.UP, config);
                state = result;
                if (result != State.UP) throw new IllegalStateException("WireGuard backend did not enter UP state.");
                if (sessionGeneration.get()!=owner) throw new SessionReplaced();
                activeConfig = config;
                activeBundle = privateBundle;
                activeDigest = AndroidPathProbe.digest(source);
                activeHomeSession = temporary ? "" : home.sessionId;
                activeMTU = deviceMTU;
                AndroidTelemetryNetwork network = AndroidPathProbe.awaitNetwork(this::captureTelemetryNetwork);
                if(deviceMTU.value!=0)network.requireInterfaceMTU(deviceMTU.value);
                AndroidPathProbe.PairedExit proof = null;
                if (publishHomeState) proof = AndroidPathProbe.pairedExit(privateBundle, network, false);
                else AndroidPathProbe.privateOnNetwork(privateBundle, network);
                if (!activeDigest.equals(AndroidPathProbe.digest(AndroidPathProbe.load(privateBundle)))) throw new IllegalStateException("The WireGuard node source changed.");
                deviceMTU.requireCurrent(appContext);
                lastError = "";
                if (publishHomeState) AndroidHomeStateStore.connectedPaired(appContext, home, "wg", "wg", "", proof);
                networkMonitor.start(() -> {
                    if (sessionGeneration.get()!=owner) return;
                    pathGeneration.incrementAndGet();
                    executor.execute(() -> { if(sessionGeneration.get()==owner)recoverAfterNetworkChange(); });
                });
                callback.done(State.UP, "Native Android WireGuard is active with selected DNS/MTU and selected-node private path proof.", null);
            } catch (Throwable error) {
                failClosed(error, publishHomeState && sessionGeneration.get()==owner ? home.sessionId : "");
                callback.done(state, "Native WireGuard failed: " + lastError, error);
            }
        });
    }

    private void recoverAfterNetworkChange() {
        Config config = activeConfig;
        File bundle = activeBundle;
        if (state != State.UP || config == null || bundle == null) return;
        String reason = "Underlying network changed; WireGuard is re-establishing and revalidating the selected node.";
        final String session = activeHomeSession;
        AndroidHomeStateStore.Snapshot before = AndroidHomeStateStore.snapshot(appContext);
        AndroidHomeStateStore.Snapshot revalidation = session.equals(before.sessionId) && !session.isEmpty()
                ? AndroidHomeStateStore.beginPathRevalidation(appContext, before, reason) : null;
        try {
            lastError = reason;
            State down = backend.setState(this, State.DOWN, null);
            state = down;
            if (down != State.DOWN) throw new IllegalStateException("WireGuard network-transition teardown did not prove DOWN.");
            State result = backend.setState(this, State.UP, config);
            state = result;
            if (result != State.UP || !activeDigest.equals(AndroidPathProbe.digest(AndroidPathProbe.load(bundle))))
                throw new IllegalStateException("WireGuard did not recover its original paired source.");
            AndroidTelemetryNetwork network = AndroidPathProbe.awaitNetwork(this::captureTelemetryNetwork);
            AndroidPathProbe.PairedExit proof = null;
            if (revalidation != null) proof = AndroidPathProbe.pairedExit(bundle, network, false);
            else AndroidPathProbe.privateOnNetwork(bundle, network);
            AndroidDeviceMTU deviceMTU=activeMTU;
            if(deviceMTU==null)throw new IllegalStateException("The original client MTU request was lost.");
            deviceMTU.requireCurrent(appContext);
            if(deviceMTU.value!=0)network.requireInterfaceMTU(deviceMTU.value);
            if (revalidation != null && !AndroidHomeStateStore.completePairedRevalidation(appContext, revalidation, proof)) {
                throw new IllegalStateException("WireGuard path proof completed for a stale Android session/generation; refusing to re-adopt Connected.");
            }
            lastError = "";
        } catch (Throwable error) {
            failClosed(new IllegalStateException("WireGuard network-transition recovery failed closed: " + safeMessage(error), error), session);
        }
    }

    /** Normal/raw disconnect owns and clears Home state. */
    void disconnect(Callback callback) { disconnectInternal(true, callback); }

    /** Orchestrator candidate teardown must not clear the outer logical session. */
    void disconnectManaged(Callback callback) { disconnectInternal(false, callback); }

    private void disconnectCaptured(long owner, Callback callback) {
        executor.execute(() -> {
            if (sessionGeneration.get()!=owner) { callback.done(state,"Captured entry was replaced.",new SessionReplaced()); return; }
            pathGeneration.incrementAndGet();
            disconnectOwned(false,owner,callback);
        });
    }

    private void disconnectInternal(boolean publishHomeState, Callback callback) {
        long owner=beginGeneration();
        executor.execute(() -> {
            if (sessionGeneration.get()!=owner) { callback.done(state,"WireGuard stop was replaced.",new SessionReplaced()); return; }
            disconnectOwned(publishHomeState,owner,callback);
        });
    }

    private void disconnectOwned(boolean publishHomeState, long owner, Callback callback) {
            networkMonitor.stop();
            boolean emergency = publishHomeState && AndroidHomeStateStore.emergencyDisconnectPending(appContext);
            if (publishHomeState && !emergency) {
                AndroidHomeStateStore.beginPathRevalidation(appContext, "WireGuard disconnect requested; retaining session ownership until DOWN is proved.");
            }
            try {
                State result = backend.setState(this, State.DOWN, null);
                state = result;
                if (result != State.DOWN) throw new IllegalStateException("WireGuard teardown did not prove DOWN.");
                clearActive();
                lastError = "";
                if (publishHomeState && !emergency && sessionGeneration.get()==owner) AndroidHomeStateStore.disconnected(appContext);
                homeStateOwner = false;
                callback.done(State.DOWN, "Native Android WireGuard disconnected.", null);
            } catch (Throwable error) {
                lastError = safeMessage(error);
                if (publishHomeState && sessionGeneration.get()==owner) {
                    if (emergency) {
                        AndroidHomeStateStore.warning(appContext, "Emergency Disconnect requested; WireGuard disconnect incomplete: " + lastError);
                    } else {
                        AndroidHomeStateStore.warning(appContext, "WireGuard disconnect incomplete; runtime ownership retained: " + lastError);
                    }
                }
                callback.done(state, "WireGuard disconnect incomplete: " + lastError, error);
            }
    }

    void close() {
        beginGeneration();
        networkMonitor.stop();
        clearActive();
        homeStateOwner = false;
        executor.shutdown();
    }

    private void failClosed(Throwable error, String session) {
        networkMonitor.stop();
        String primary = safeMessage(error);
        Throwable teardownError = null;
        try {
            State result = backend.setState(this, State.DOWN, null);
            state = result;
            if (result != State.DOWN) teardownError = new IllegalStateException("WireGuard teardown did not prove DOWN.");
        } catch (Throwable stopError) {
            teardownError = stopError;
        }
        if (teardownError == null) {
            lastError = primary;
            AndroidHomeStateStore.failPairedOwner(appContext, session, lastError, true);
            clearActive();
            homeStateOwner = false;
            return;
        }
        lastError = primary + " Teardown incomplete; runtime ownership retained: " + safeMessage(teardownError);
        AndroidHomeStateStore.failPairedOwner(appContext, session, lastError, false);
    }

    private void clearActive() { activeMTU=null; activeConfig = null; activeBundle = null; activeDigest = ""; activeHomeSession = ""; }

    private static Config loadWireGuardConfig(AndroidDeviceMTU request,JSONObject root) throws Exception {
        JSONObject profiles = root.optJSONObject("profiles");
        if (profiles == null) throw new IllegalStateException("Node bundle has no generated profiles.");
        JSONObject wg = profiles.optJSONObject("wg");
        if (wg == null) throw new IllegalStateException("Node bundle has no raw WireGuard profile.");
        String encoded = wg.optString("wg.conf", "").trim();
        if (encoded.isEmpty()) throw new IllegalStateException("Node bundle has no WireGuard wg.conf.");
        byte[] decoded = Base64.decode(encoded, Base64.DEFAULT);
        if (decoded.length <= 0 || decoded.length > 512 * 1024) throw new IllegalStateException("WireGuard profile size is invalid.");
        int profileMTU=AndroidNativeProfilePolicy.selectedMtu(root,1420);
        boolean jumbo=AndroidNativeProfilePolicy.selectedProfile(root).optBoolean("jumbo_tun",false);
        int interfaceMTU=request.interfaceValue(profileMTU,jumbo);
        String patched=AndroidNativeProfilePolicy.patchWireGuardInterface(root,new String(decoded,StandardCharsets.UTF_8),interfaceMTU);
        return Config.parse(new ByteArrayInputStream(patched.getBytes(StandardCharsets.UTF_8)));
    }

    private static String safeMessage(Throwable error) {
        String value = error == null ? "unknown error" : error.getMessage();
        if (value == null || value.trim().isEmpty()) value = error == null ? "unknown error" : error.getClass().getSimpleName();
        return value.replace('\n', ' ').replace('\r', ' ').trim();
    }
}

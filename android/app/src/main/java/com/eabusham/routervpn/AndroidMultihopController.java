package com.eabusham.routervpn;

import android.content.Context;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Builds one Android VpnService graph: native WG/AWG or encrypted proxy entry ->
 * an independently authenticated packet/proxy/native-Xray exit -> Internet.
 *
 * Pinned sing-box 1.14.1 resolves DialerOptions.detour through OutboundManager,
 * whose Outbound(tag) falls back to EndpointManager.Get(tag); WireGuard endpoints
 * implement adapter.Outbound. Keep other/mixed engine combinations fail-closed.
 */
final class AndroidMultihopController {
    private static final int MAX_BUNDLE = 32 * 1024 * 1024;
    private static final int MAX_CONFIG = 4 * 1024 * 1024;
    private static final int MAX_FILE = 8 * 1024 * 1024;
    private static final int MAX_TOTAL = 32 * 1024 * 1024;
    private static final int MAX_SESSION_DIRS = 32;
    static final int ENTRY_PROOF_PORT = 1098;
    static final int EXIT_PROOF_PORT = 1099;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Context context;
    private final NativeSingBoxController singBox;

    static final class Prepared {
        final NativeSingBoxController.SessionInfo session;
        final File exitBundle;
        final String exitMode;
        final Source entrySource, exitSource;
        Prepared(NativeSingBoxController.SessionInfo session, File exitBundle, String exitMode, Source entrySource, Source exitSource) {
            this.session = session; this.exitBundle = exitBundle; this.exitMode = exitMode;
            this.entrySource = entrySource; this.exitSource = exitSource;
        }
    }

    /** Public digest and location of the exact private bytes used for this graph. */
    static final class Source {
        final File file;
        final String digest;
        final String importedId, importedName;
        interface OriginalImport { void require() throws Exception; }
        private final OriginalImport imported;
        private Source(File file, byte[] bytes) throws Exception {
            this.file = file.getCanonicalFile(); this.digest = sourceDigest(bytes);
            this.importedId = ""; this.importedName = ""; this.imported = null;
        }
        Source(String id, String name, byte[] bytes, OriginalImport imported) throws Exception {
            if (id == null || id.isEmpty() || name == null || imported == null) throw new IllegalArgumentException("An imported source needs its retained original checker.");
            this.file = null; this.importedId = id; this.importedName = name; this.imported = imported;
            this.digest = sourceDigest(bytes);
            require(null);
        }
        boolean imported() { return imported != null; }
        void require(File candidate) throws Exception {
            if (imported != null) {
                if (candidate != null) throw new IllegalStateException("An imported source cannot borrow a Router bundle.");
                imported.require();
                return;
            }
            if (candidate == null || !file.equals(candidate.getCanonicalFile())
                    || !digest.equals(sourceDigest(readBundleBytes(candidate)))) {
                throw new IllegalStateException("The captured multihop node source changed.");
            }
        }
        boolean same(Source other) {
            return other != null && imported() == other.imported()
                    && java.util.Objects.equals(file, other.file) && digest.equals(other.digest)
                    && importedId.equals(other.importedId);
        }
    }

    private static final class LoadedBundle {
        final JSONObject bundle;
        final Source source;
        LoadedBundle(File file) throws Exception {
            byte[] raw = readBundleBytes(file);
            source = new Source(file, raw);
            bundle = new JSONObject(StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(raw)).toString());
            AndroidNodeStore.validateBundle(bundle);
        }
    }

    /** Capture today's validated bytes for a historical startup choice. The
     * receipt never supplies a native owner or a source that bypasses storage. */
    static Source captureSource(File file, byte[] expectedBytes) throws Exception {
        if (expectedBytes == null || expectedBytes.length == 0 || expectedBytes.length > MAX_BUNDLE) {
            throw new IllegalArgumentException("Startup Last has no bounded captured node source.");
        }
        LoadedBundle current = new LoadedBundle(file);
        if (!current.source.digest.equals(sourceDigest(expectedBytes))) {
            throw new IllegalStateException("The startup node source changed during capture.");
        }
        return current.source;
    }

    private static final class EntryPrivate {
        final String host, username, password;
        final int port;
        EntryPrivate(String host, int port, String username, String password) {
            this.host = host; this.port = port; this.username = username; this.password = password;
        }
        JSONObject toOutboundJson() throws Exception {
            JSONObject out = new JSONObject()
                    .put("type", "socks")
                    .put("tag", "entry-private")
                    .put("server", host)
                    .put("server_port", port)
                    .put("version", "5")
                    .put("detour", "entry-wg");
            if (!username.isEmpty()) out.put("username", username).put("password", password);
            return out;
        }
    }

    AndroidMultihopController(Context context, NativeSingBoxController singBox) {
        this.context = context.getApplicationContext();
        this.singBox = singBox;
    }

    private static boolean nativeXrayExit(String mode) {
        return java.util.Arrays.asList("reality-vision", "reality-pq-vision", "reality-xhttp").contains(mode);
    }

    /** Reuse the native validators; do not open a listener or resolve a hostname. */
    private static JSONObject compileXrayExit(JSONObject bundle, String mode) throws Exception {
        JSONObject files = requiredProfile(bundle, mode);
        // The strict transport compiler rejects extra assets, bypass routes and
        // nonliteral peers before the full wrapper is consumed by this owner.
        JSONObject transport = new JSONObject(io.nekohasekai.libbox.Libbox.routerCompileProxyEntry(files.toString(), mode));
        JSONObject config = new JSONObject(AndroidXrayLibboxPolicy.check(bundle, files, mode));
        JSONObject route = config.getJSONObject("route");
        String previous = route.getString("final");
        JSONArray outbounds = config.getJSONArray("outbounds");
        int nativeCount = 0;
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject out = outbounds.getJSONObject(i);
            if ("routervpn-xray".equals(out.optString("type"))) {
                if (!mode.equals(out.optString("mode")) || !previous.equals(out.optString("tag"))
                        || !transport.getString("config_json").equals(out.optString("config_json")) || out.length() != 4) {
                    throw new IllegalStateException("Native exit does not match its exact captured protocol.");
                }
                out.put("tag", "proxy");
                nativeCount++;
            } else if ("proxy".equals(out.optString("tag"))) {
                throw new IllegalStateException("Exit profile already owns the normalized final tag.");
            }
        }
        if (nativeCount != 1) throw new IllegalStateException("One native Xray exit owner is required.");
        if (config.has("dns")) {
            JSONArray resolvers = config.getJSONObject("dns").getJSONArray("servers");
            for (int i = 0; i < resolvers.length(); i++) {
                JSONObject resolver = resolvers.getJSONObject(i);
                if (!previous.equals(resolver.optString("detour"))) {
                    throw new IllegalStateException("Exit DNS cannot bypass its captured encrypted transport.");
                }
                resolver.put("detour", "proxy");
            }
        }
        route.put("final", "proxy");
        return config;
    }

    List<NativeSingBoxController.ModeInfo> listSupportedExitModes(File exitBundle) throws Exception {
        List<NativeSingBoxController.ModeInfo> result = new ArrayList<>();
        JSONObject bundle = loadBundle(exitBundle);
        JSONObject profiles = bundle.optJSONObject("profiles");
        for (String mode : new String[]{"wg", "awg2-fast", "awg2-strong"}) {
            if (profiles == null || profiles.optJSONObject(mode) == null) continue;
            try {
                String text = readNativeText(bundle, mode), identity = AndroidNodeStore.stableNodeIdentity(bundle);
                String nativeConfig = "wg".equals(mode)
                        ? io.nekohasekai.libbox.Libbox.routerWireGuardExitConfig(text, identity)
                        : io.nekohasekai.libbox.Libbox.routerAmneziaExitConfig(text, identity);
                io.nekohasekai.libbox.Libbox.checkConfig(nativeConfig);
                result.add(new NativeSingBoxController.ModeInfo(mode, "wg".equals(mode) ? "WireGuard" : "awg2-fast".equals(mode) ? "AmneziaWG Fast" : "AmneziaWG Strong"));
            } catch (Exception invalidProfile) {
                // Reject this candidate without hiding independently valid modes.
                // prepare() still recompiles the exact selected profile and fails
                // before staging; never downgrade AWG or expose its credentials.
                continue;
            }
        }
        for (NativeSingBoxController.ModeInfo mode : singBox.listDirectLibboxModes(exitBundle)) {
            if ("shadowsocks".equals(mode.id) || "hysteria2".equals(mode.id) || NativeSingBoxController.nativeNaiveFamily(mode.id) || NativeSingBoxController.nativePQFamily(mode.id) || AndroidNativeMAXProfile.isMode(mode.id)) result.add(mode);
        }
        for (String mode : new String[]{"ss-v2ray", "split", "max"}) {
            if (profiles == null || profiles.optJSONObject(mode) == null) continue;
            try {
                JSONObject graph = new JSONObject(AndroidNativeCompositeProfile.compile(bundle, profiles.getJSONObject(mode), mode));
                NativeSingBoxController.applySelectedDns(bundle, graph);
                io.nekohasekai.libbox.Libbox.checkConfig(graph.toString());
                result.add(new NativeSingBoxController.ModeInfo(mode,
                        "ss-v2ray".equals(mode) ? "Shadowsocks + WebSocket / Hysteria2" : "split".equals(mode) ? "Split TLS / QUIC" : "MAX TLS / QUIC"));
            } catch (Exception invalidProfile) {
                continue;
            }
        }
        for (String mode : new String[]{"reality-vision", "reality-pq-vision", "reality-xhttp"}) {
            if (profiles == null || profiles.optJSONObject(mode) == null) continue;
            try {
                JSONObject graph = compileXrayExit(bundle, mode);
                NativeSingBoxController.applySelectedDns(bundle, graph);
                io.nekohasekai.libbox.Libbox.checkConfig(graph.toString());
                result.add(new NativeSingBoxController.ModeInfo(mode,
                        "reality-vision".equals(mode) ? "REALITY Vision" : "reality-pq-vision".equals(mode) ? "PQ REALITY Vision" : "REALITY XHTTP"));
            } catch (Exception invalidProfile) {
                // An invalid native candidate cannot hide another valid exit.
                continue;
            }
        }
        return result;
    }

    Prepared prepare(File entryBundle, File exitBundle, String exitMode) throws Exception {
        return prepare(entryBundle, exitBundle, exitMode, "local");
    }
    Prepared prepare(File entryBundle, File exitBundle, String exitMode, String execution) throws Exception {
        return prepare(entryBundle, exitBundle, exitMode, execution, "wg");
    }
    Prepared prepare(File entryBundle, File exitBundle, String exitMode, String execution, String entryMode) throws Exception {
        return prepare(entryBundle, exitBundle, exitMode, execution, entryMode, null, null, null);
    }
    Prepared prepare(File entryBundle, File exitBundle, String exitMode, String execution, String entryMode,
                     Source expectedEntry, Source expectedExit, String serverIdentityPins) throws Exception {
        if (!NativeSingBoxController.nativeMultihopEntry(entryMode)) throw new IllegalArgumentException("Choose the exact native entry transport.");
        if(!java.util.Arrays.asList("local","server","auto").contains(execution))throw new IllegalArgumentException("Invalid multihop execution.");
        if (entryBundle == null || exitBundle == null) throw new IllegalArgumentException("Choose both an entry and an exit node.");
        if (entryBundle.getCanonicalFile().equals(exitBundle.getCanonicalFile())) throw new IllegalArgumentException("Entry and exit must be different stored nodes.");
        if (!(AndroidNativeCompositeProfile.isMode(exitMode) || AndroidNativeMAXProfile.isMode(exitMode) || NativeSingBoxController.nativeWireGuardFamily(exitMode) || NativeSingBoxController.nativePQFamily(exitMode) || "shadowsocks".equals(exitMode) || "hysteria2".equals(exitMode) || NativeSingBoxController.nativeNaiveFamily(exitMode) || nativeXrayExit(exitMode))) throw new IllegalArgumentException("Choose an implemented native packet, proxy or Xray exit transport.");

        LoadedBundle capturedEntry = new LoadedBundle(entryBundle), capturedExit = new LoadedBundle(exitBundle);
        JSONObject entry = capturedEntry.bundle, exit = capturedExit.bundle;
        if (expectedEntry != null || expectedExit != null || serverIdentityPins != null) {
            if (expectedEntry == null || expectedExit == null || serverIdentityPins == null
                    || !expectedEntry.same(capturedEntry.source) || !expectedExit.same(capturedExit.source)) {
                throw new IllegalStateException("Restoration lost its exact captured multihop sources.");
            }
        }
        String entryIdentity = AndroidNodeStore.stableNodeIdentity(entry);
        String exitIdentity = AndroidNodeStore.stableNodeIdentity(exit);
        if (!entryIdentity.isEmpty() && entryIdentity.equals(exitIdentity)) throw new IllegalArgumentException("Entry and exit resolve to the same Router VPN node identity.");
        if (entryIdentity.isEmpty() || exitIdentity.isEmpty()) throw new IllegalArgumentException("Both multihop nodes need paired identities.");
        boolean maxEntry = AndroidNativeMAXProfile.isMode(entryMode), maxExit = AndroidNativeMAXProfile.isMode(exitMode);
        AndroidMAXProfilePreparation.Source maxEntrySource = maxEntry || maxExit ? new AndroidMAXProfilePreparation.Source(entryBundle, entry, entryMode) : null;
        AndroidMAXProfilePreparation.Source maxExitSource = maxEntry || maxExit ? new AndroidMAXProfilePreparation.Source(exitBundle, exit, exitMode) : null;
        AndroidMAXProfilePreparation maxPreparation = maxEntrySource == null ? null
                : AndroidMAXProfilePreparation.begin(context, maxEntrySource, maxExitSource);
        boolean maxStaged = false;
        try {
        boolean compositeEntry = AndroidNativeCompositeProfile.isMode(entryMode), compositeExit = AndroidNativeCompositeProfile.isMode(exitMode);
        String entryLayerMode = AndroidStartLayer.selectedMode(entry), exitLayerMode = AndroidStartLayer.selectedMode(exit);
        // MAX's complete compiler already owns its optional outermost AES leg.
        // Ordinary hops retain their independently captured layer assets.
        String entryStartLayer = maxEntry || compositeEntry ? "" : AndroidMultihopStartLayer.capture(entry);
        String exitStartLayer = maxExit || compositeExit ? "" : AndroidMultihopStartLayer.capture(exit);
        String entryMAX = maxEntry ? maxPreparation != null ? maxPreparation.compile(maxEntrySource)
                : AndroidNativeMAXProfile.compile(entry, requiredProfile(entry, entryMode), entryMode) : "";
        String exitMAX = maxExit ? maxPreparation != null ? maxPreparation.compile(maxExitSource)
                : AndroidNativeMAXProfile.compile(exit, requiredProfile(exit, exitMode), exitMode) : "";
        String entryComposite = compositeEntry ? AndroidNativeCompositeProfile.compile(entry, requiredProfile(entry, entryMode), entryMode) : "";
        String exitComposite = compositeExit ? AndroidNativeCompositeProfile.compile(exit, requiredProfile(exit, exitMode), exitMode) : "";
        requireOwnedPolicies(entry, true); requireOwnedPolicies(exit, true);
        boolean pqEntry = NativeSingBoxController.nativePQFamily(entryMode);
        boolean packetEntry = NativeSingBoxController.nativeWireGuardFamily(entryMode) || pqEntry || maxEntry;
        JSONObject wg;
        if (maxEntry) {
            wg = completeMAXBase(entryMAX, entryMode, entryIdentity, entryLayerMode).getJSONArray("endpoints").getJSONObject(0);
        } else if (compositeEntry) {
            wg = AndroidNativeCompositeProfile.base(entryComposite, entryMode, entryIdentity, entryLayerMode).getJSONArray("outbounds").getJSONObject(0);
        } else if (pqEntry) {
            wg = NativeSingBoxController.compilePQEntry(entry, entryMode);
        } else if (packetEntry) {
            String entryText = readNativeText(entry, entryMode);
            String nativeEntry = "wg".equals(entryMode)
                    ? io.nekohasekai.libbox.Libbox.routerCompileWireGuardProfile(entryText, entryIdentity)
                    : io.nekohasekai.libbox.Libbox.routerCompileAmneziaProfile(entryText, entryIdentity);
            wg = new JSONObject(nativeEntry).getJSONObject("endpoint");
        } else {
            // Consume only this entry's selected profile. The shared compiler
            // embeds its owned TLS certificate, never the exit's same-name file.
            wg = new JSONObject(io.nekohasekai.libbox.Libbox.routerCompileProxyEntry(
                    requiredProfile(entry, entryMode).toString(), entryMode));
        }
        // Keep the existing proof/measurement lane identity for either transport.
        wg.put("tag", "entry-wg");
        EntryPrivate entryPrivate = parseEntryPrivate(entry);
        JSONObject exitProfile;
        JSONObject config;
        boolean pqExit = NativeSingBoxController.nativePQFamily(exitMode);
        if (maxExit) {
            config = completeMAXBase(exitMAX, exitMode, exitIdentity, exitLayerMode);
            exitProfile = new JSONObject().put("sing-box.json", "native-complete-max-graph");
        } else if (compositeExit) {
            config = AndroidNativeCompositeProfile.base(exitComposite, exitMode, exitIdentity, exitLayerMode);
            exitProfile = new JSONObject().put("sing-box.json", "native-complete-composite-graph");
        } else if (pqExit) {
            config = NativeSingBoxController.compilePQGraph(exit, exitMode);
            // The negotiated keys remain inside this endpoint; no raw config,
            // executable helper, or independent system VPN is staged.
            exitProfile = new JSONObject().put("sing-box.json", "native-pq-graph");
        } else if (NativeSingBoxController.nativeWireGuardFamily(exitMode)) {
            String exitText = readNativeText(exit, exitMode);
            String compiled = "wg".equals(exitMode)
                    ? io.nekohasekai.libbox.Libbox.routerWireGuardExitConfig(exitText, exitIdentity)
                    : io.nekohasekai.libbox.Libbox.routerAmneziaExitConfig(exitText, exitIdentity);
            config = new JSONObject(compiled);
            // Stage only the compiled graph: a second raw VPN is never started.
            exitProfile = new JSONObject().put("sing-box.json", "native-wireguard-graph");
        } else if (NativeSingBoxController.nativeNaiveFamily(exitMode)) {
            config = NativeSingBoxController.compileNaiveProfile(requiredProfile(exit, exitMode), exitMode);
            exitProfile = new JSONObject().put("sing-box.json", "native-naive-graph");
        } else if (nativeXrayExit(exitMode)) {
            config = compileXrayExit(exit, exitMode);
            // The raw Xray configuration lives inside the owned native outbound.
            // Never stage xray.json as a separately launchable second backend.
            exitProfile = new JSONObject().put("sing-box.json", "native-xray-graph");
        } else {
            exitProfile = requiredProfile(exit, exitMode);
            String encodedConfig = exitProfile.optString("sing-box.json", "").trim();
            if (encodedConfig.isEmpty() || encodedConfig.length() > MAX_CONFIG * 2) throw new IllegalStateException("Exit mode has no bounded embedded config.");
            byte[] rawConfig = Base64.decode(encodedConfig, Base64.DEFAULT);
            if (rawConfig.length == 0 || rawConfig.length > MAX_CONFIG) throw new IllegalStateException("Exit sing-box config size is invalid.");
            config = new JSONObject(strictUTF8(rawConfig));
            if (!exitStartLayer.isEmpty() && "hysteria2".equals(exitMode)) {
                // The shared controller receives a self-contained graph. Resolve
                // only this exit's owned trust asset using the same strict native
                // compiler as proxy entries; never borrow the entry certificate.
                JSONObject inline = new JSONObject(io.nekohasekai.libbox.Libbox.routerCompileProxyEntry(exitProfile.toString(), exitMode));
                inline.put("tag", "proxy");
                JSONArray outputs = config.getJSONArray("outbounds");
                int found = 0;
                for (int i = 0; i < outputs.length(); i++) if ("proxy".equals(outputs.getJSONObject(i).optString("tag"))) {
                    outputs.put(i, inline); found++;
                }
                if (found != 1) throw new IllegalStateException("Exit TLS has no unique captured transport owner.");
            }
        }
        // Build proof/DNS lanes using only the temporary base, then restore
        // complete encryption before any native configuration check or staging.
        String constructionExit = maxExit ? (exitMode.endsWith("-awg") ? "awg2-pq" : "wg-pq") : exitMode;
        makeMultihopConfig(config, wg, entryPrivate, constructionExit, packetEntry);
        JSONObject a=selectedRouterProfile(entry),b=selectedRouterProfile(exit);
        if(a==null||b==null)throw new IllegalArgumentException("Both paired node profiles are required.");
        if(a.optBoolean("dns_parallel"))throw new IllegalStateException("Set parallel DNS on the final node for this route.");
        AndroidNativeProfilePolicy.requireQuantum(a,entryMode);
        AndroidNativeProfilePolicy.requireQuantum(b,exitMode);
        JSONObject metadata=new JSONObject().put("entry_id",a.getString("id")).put("exit_id",b.getString("id"))
            .put("entry_node_id",entryIdentity).put("entry_mode",entryMode)
            .put("exit_node_id",exitIdentity)
            .put("entry_api",a.getString("router_api")).put("exit_api",b.getString("router_api"))
            .put("entry_token",a.getString("api_token")).put("exit_token",b.getString("api_token"))
            .put("entry_tag","entry-wg").put("exit_mode",exitMode).put("execution",execution);
        String expectedAddress = AndroidPathProbe.expectedPublicIP(b);
        if (!expectedAddress.isEmpty()) metadata.put("exit_public_ip", expectedAddress);
        if (serverIdentityPins != null) applyServerIdentityPins(metadata, execution, exitMode, serverIdentityPins);
        if (!AndroidStartLayer.OFF.equals(entryLayerMode)) metadata.put("entry_start_layer",entryLayerMode);
        if (!AndroidStartLayer.OFF.equals(exitLayerMode)) metadata.put("exit_start_layer",exitLayerMode);
        if (maxEntry || maxExit) {
            String composed = io.nekohasekai.libbox.Libbox.routerComposeMAXMultihop(config.toString(), metadata.toString(), entryMAX, exitMAX);
            if (composed == null || composed.isEmpty() || composed.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG) {
                throw new IllegalStateException("Complete MAX multihop did not restore a bounded owned graph.");
            }
            config = new JSONObject(composed);
        }
        if (compositeEntry || compositeExit) {
            String composed = io.nekohasekai.libbox.Libbox.routerComposeCompositeMultihop(config.toString(), metadata.toString(), entryComposite, exitComposite);
            if (composed == null || composed.isEmpty() || composed.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG) {
                throw new IllegalStateException("The composite multihop did not restore both captured transport lanes.");
            }
            config = new JSONObject(composed);
        }
        NativeSingBoxController.applySelectedDns(exit, config);
        JSONObject lanProfiles=new JSONObject().put("entry",selectedRouterProfile(entry)).put("exit",selectedRouterProfile(exit));
        String sized=io.nekohasekai.libbox.Libbox.routerApplyMultihopMTUPolicy(config.toString(),lanProfiles.toString());
        String filtered=io.nekohasekai.libbox.Libbox.routerApplyMultihopLANPolicy(sized,lanProfiles.toString());
        if(filtered==null||filtered.isEmpty())throw new IllegalStateException("Native multihop LAN policy was not compiled.");
        JSONObject entryPerformance = new JSONObject(selectedRouterProfile(entry).toString()).put("node_proof_id",entryIdentity);
        JSONObject exitPerformance = new JSONObject(selectedRouterProfile(exit).toString()).put("node_proof_id",exitIdentity);
        config = new JSONObject(io.nekohasekai.libbox.Libbox.routerApplyPerformancePolicy(filtered,new JSONObject().put("entry",entryPerformance).put("exit",exitPerformance).toString()));
        // A selected PQ entry needs the real process-owned factory even when
        // the previous session used a raw backend. Discovery never installs it.
        if (pqEntry || pqExit || maxEntry || maxExit) RouterPQNative.install();
        io.nekohasekai.libbox.Libbox.checkConfig(config.toString());
        byte[] patched = (config.toString() + "\n").getBytes(StandardCharsets.UTF_8);
        if (patched.length > MAX_CONFIG) throw new IllegalStateException("Multihop sing-box config exceeds safety limit.");

        byte[] privateMetadata=metadata.toString().getBytes(StandardCharsets.UTF_8);
        if(privateMetadata.length>16384)throw new IllegalArgumentException("Multihop metadata exceeds the safety bound.");
        AndroidMultihopStartLayer.preflight(config.toString(),metadata.toString(),entryStartLayer,exitStartLayer);

        if (Thread.currentThread().isInterrupted()) {
            throw new IllegalStateException("Multihop preparation was cancelled or a captured node changed; no session was staged.");
        }
        capturedEntry.source.require(entryBundle); capturedExit.source.require(exitBundle);
        if (maxPreparation != null) maxPreparation.verify();
        File root = new File(context.getFilesDir(), "layered-sessions");
        if (!root.isDirectory() && !root.mkdirs()) throw new IllegalStateException("Cannot create layered session directory.");
        File[] dirs = root.listFiles(File::isDirectory);
        if (dirs != null && dirs.length >= MAX_SESSION_DIRS) throw new IllegalStateException("Too many private layered sessions exist; disconnect the current VPN before retrying.");
        String sessionId = randomHex(16);
        File session = new File(root, sessionId);
        if (!session.mkdir()) throw new IllegalStateException("Cannot create multihop session.");
        int total = 0;
        try {
            if (AndroidKillSwitchPolicy.strictRequested(entry) || AndroidKillSwitchPolicy.strictRequested(exit)) writeFile(new File(session, AndroidKillSwitchPolicy.SESSION_MARKER), new byte[]{'1','\n'});
            JSONArray names = exitProfile.names();
            if (names == null) throw new IllegalStateException("Exit profile is empty.");
            for (int i = 0; i < names.length(); i++) {
                String name = names.getString(i);
                if("routervpn-imported-router.json".equals(name)||"routervpn-multihop.json".equals(name)||"routervpn-mtu.json".equals(name)||AndroidMultihopStartLayer.SESSION_FILE.equals(name)||AndroidMultihopStartLayer.EXIT_SESSION_FILE.equals(name)||AndroidMAXProfilePreparation.SESSION_FILE.equals(name))throw new IllegalArgumentException("Imported profile uses a reserved multihop metadata file.");
                if (!safeFileName(name)) throw new IllegalStateException("Unsafe exit profile filename: " + name);
                byte[] data;
                if ("sing-box.json".equals(name)) data = patched;
                else {
                    String encoded = exitProfile.optString(name, "").trim();
                    if (encoded.isEmpty()) continue;
                    data = Base64.decode(encoded, Base64.DEFAULT);
                }
                if (data.length > MAX_FILE) throw new IllegalStateException("Exit profile file is too large: " + name);
                total += data.length;
                if (total > MAX_TOTAL) throw new IllegalStateException("Multihop session exceeds private staging limit.");
                writeFile(new File(session, name), data);
            }
            writeFile(new File(session,"routervpn-multihop.json"),privateMetadata);
            total += privateMetadata.length;
            if (!entryStartLayer.isEmpty()) {
                byte[] captured = entryStartLayer.getBytes(StandardCharsets.UTF_8);
                total += captured.length;
                if (total > MAX_TOTAL) throw new IllegalStateException("Captured entry exceeds the staged profile budget.");
                writeFile(new File(session,AndroidMultihopStartLayer.SESSION_FILE),captured);
            }
            if (!exitStartLayer.isEmpty()) {
                byte[] captured=exitStartLayer.getBytes(StandardCharsets.UTF_8);
                total+=captured.length;
                if(total>MAX_TOTAL)throw new IllegalStateException("Captured exit exceeds staged profile budget.");
                writeFile(new File(session,AndroidMultihopStartLayer.EXIT_SESSION_FILE),captured);
            }
                JSONObject mtuProfile=new JSONObject(io.nekohasekai.libbox.Libbox.routerMultihopMTUProfile(
                        config.toString(), lanProfiles.toString()));
                mtuProfile.put("node_proof_id",exitIdentity);
                AndroidNativeProfilePolicy.copySplitPolicy(lanProfiles.getJSONObject("exit"),mtuProfile);
                byte[] mtuBytes=mtuProfile.toString().getBytes(StandardCharsets.UTF_8);
                if(mtuBytes.length>256*1024)throw new IllegalStateException("Captured MTU metadata exceeds its bound.");
                total += mtuBytes.length;
                if(total>MAX_TOTAL)throw new IllegalStateException("MTU metadata exceeds the staged profile budget.");
                writeFile(new File(session,"routervpn-mtu.json"),mtuBytes);
            File configFile = new File(session, "sing-box.json");
            if (!configFile.isFile() || configFile.length() == 0) throw new IllegalStateException("Multihop session is missing sing-box.json.");
            if (maxPreparation != null) maxPreparation.stage(session, sessionId, "multihop-" + exitMode, new String(patched, StandardCharsets.UTF_8));
            maxStaged = true;
            return new Prepared(new NativeSingBoxController.SessionInfo(sessionId, "multihop-" + exitMode, maxPreparation), exitBundle, exitMode, capturedEntry.source, capturedExit.source);
        } catch (Throwable error) {
            deleteTree(session);
            throw error;
        }
        } finally {
            if (maxPreparation != null && !maxStaged) maxPreparation.close();
        }
    }

    private static JSONObject completeMAXBase(String source, String mode, String node, String layer) throws Exception {
        String result = io.nekohasekai.libbox.Libbox.routerMAXMultihopBase(source, mode, node, layer);
        if (result == null || result.isEmpty() || result.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG) {
            throw new IllegalStateException("Complete MAX base construction failed validation.");
        }
        return new JSONObject(result);
    }

    private static void makeMultihopConfig(JSONObject config, JSONObject wg, EntryPrivate entryPrivate, String exitMode, boolean packetEntry) throws Exception {
        JSONArray existingEndpoints = config.optJSONArray("endpoints");
        boolean wireGuardExit = NativeSingBoxController.nativeWireGuardFamily(exitMode) || NativeSingBoxController.nativePQFamily(exitMode);
        boolean xrayExit = nativeXrayExit(exitMode);
        if (config.has("endpoints") && existingEndpoints == null) throw new IllegalStateException("Malformed exit endpoints.");
        if (wireGuardExit) {
            if (existingEndpoints == null || existingEndpoints.length()!=1) throw new IllegalStateException("WireGuard exit requires exactly one owned endpoint.");
        } else if (existingEndpoints != null && existingEndpoints.length()!=0) throw new IllegalStateException("Unexpected exit endpoints.");
        JSONArray inbounds = config.optJSONArray("inbounds");
        if (inbounds == null || inbounds.length()!=1) throw new IllegalStateException("Multihop requires exactly one full-device TUN.");
        boolean fullDeviceTun = false;
        if (inbounds != null) for (int i = 0; i < inbounds.length(); i++) {
            JSONObject inbound = inbounds.optJSONObject(i);
            if (inbound == null) continue;
            if ("tun".equals(inbound.optString("type")) && inbound.optBoolean("auto_route", false)) fullDeviceTun = true;
            int port = inbound.optInt("listen_port", 0);
            String tag = inbound.optString("tag", "");
            if (port == ENTRY_PROOF_PORT || port == EXIT_PROOF_PORT) throw new IllegalStateException("Exit profile already consumes a reserved multihop proof port.");
            if ("multihop-entry-proof".equals(tag) || "multihop-proof".equals(tag)) throw new IllegalStateException("Exit profile already contains a reserved multihop proof inbound.");
        }
        if (!fullDeviceTun) throw new IllegalStateException("Exit mode is not a full-device libbox profile.");

        JSONObject route = config.optJSONObject("route");
        String finalTag = route == null ? "" : route.optString("final", "").trim();
        if (!"proxy".equals(finalTag)) throw new IllegalStateException("Exit profile final route is not the expected proxy outbound.");
        JSONArray outbounds = config.optJSONArray("outbounds");
        if (outbounds == null) throw new IllegalStateException("Exit profile has no outbounds.");
        JSONObject proxy = wireGuardExit ? existingEndpoints.getJSONObject(0) : null;
        if (wireGuardExit && outbounds.length()!=0) throw new IllegalStateException("WireGuard exit cannot contain an alternate outbound.");
        for (int i = 0; i < outbounds.length(); i++) {
            JSONObject outbound = outbounds.optJSONObject(i);
            if (outbound == null) throw new IllegalStateException("Invalid exit outbound.");
            String tag = outbound.optString("tag", "");
            if ("entry-private".equals(tag)) throw new IllegalStateException("Exit profile already contains reserved entry-private outbound.");
            if ("entry-wg".equals(tag)) throw new IllegalStateException("Exit consumes the owned entry tag.");
            if ("proxy".equals(tag)) {
                if (proxy != null) throw new IllegalStateException("Duplicate exit tags.");
                proxy=outbound;
            } else if (!("direct".equals(outbound.optString("type")) || "block".equals(outbound.optString("type")))) {
                throw new IllegalStateException("Unowned extra exit outbound.");
            }
        }
        if (proxy == null) throw new IllegalStateException("Exit profile has no proxy outbound.");
        String type = proxy.optString("type", "").toLowerCase(Locale.ROOT);
        String expected = NativeSingBoxController.nativePQFamily(exitMode) ? "routervpn-pq" : wireGuardExit ? ("wg".equals(exitMode) ? "wireguard" : "routervpn-amneziawg") : AndroidNativeCompositeProfile.isMode(exitMode) ? "routervpn-composite" : xrayExit ? "routervpn-xray" : NativeSingBoxController.nativeNaiveFamily(exitMode) ? "naive" : exitMode;
        if (!expected.equals(type)) throw new IllegalStateException("Exit mode engine does not match its generated profile.");
        if (xrayExit && (!exitMode.equals(proxy.optString("mode")) || proxy.length() != 4)) throw new IllegalStateException("Native Xray exit lost its exact transport ownership.");
        if (AndroidNativeCompositeProfile.isMode(exitMode) && !exitMode.equals(proxy.optString("mode"))) throw new IllegalStateException("Composite exit lost its captured raw mode.");
        if (!"proxy".equals(proxy.optString("tag"))) throw new IllegalStateException("Exit endpoint lost its owned tag.");
        for (String key:new String[]{"detour","bind_interface","inet4_bind_address","inet6_bind_address","routing_mark","network_strategy","domain_resolver"}) {
            if (proxy.has(key)) throw new IllegalStateException("Exit already owns dial policy; it was not overwritten.");
        }
        if (wireGuardExit && packetEntry) {
            String a=wg.getJSONArray("peers").getJSONObject(0).getString("public_key");
            String b=proxy.getJSONArray("peers").getJSONObject(0).getString("public_key");
            if(a.equals(b)) throw new IllegalStateException("WireGuard hops cannot reuse the same server key under different labels.");
        } else if (!wireGuardExit && !xrayExit && !AndroidNativeCompositeProfile.isMode(exitMode) && !literalIP(proxy.optString("server", ""))) {
            throw new IllegalStateException("Exit requires a literal endpoint; direct DNS bootstrap is forbidden.");
        }

        JSONObject tun=inbounds.getJSONObject(0);
        for(String key:new String[]{"route_address","route_exclude_address","route_address_set","route_exclude_address_set"}) {
            if(tun.has(key)) throw new IllegalStateException("Saved split or bypass policy cannot be silently discarded.");
        }
        if(route.has("rule_set")) throw new IllegalStateException("Multihop cannot replace an imported rule set.");
        JSONArray importedRules=route.optJSONArray("rules");
        if(route.has("rules") && importedRules==null) throw new IllegalStateException("Invalid imported route rules.");
        if(importedRules!=null) for(int i=0;i<importedRules.length();i++) {
            JSONObject rule=importedRules.getJSONObject(i);
            if(rule.length()!=2 || !"dns".equals(rule.optString("protocol")) || !"hijack-dns".equals(rule.optString("action"))) throw new IllegalStateException("Multihop cannot replace custom routing rules.");
        }
        tun.put("strict_route",true).put("stack","system");
        tun.remove("interface_name");
        proxy.put("detour", "entry-wg");
        outbounds.put(entryPrivate.toOutboundJson());
        if (!packetEntry) outbounds.put(wg);
        config.put("outbounds", outbounds);
        JSONArray endpoints=new JSONArray();
        if (packetEntry) endpoints.put(wg);
        if(wireGuardExit) endpoints.put(proxy);
        config.put("endpoints", endpoints);
        inbounds.put(new JSONObject().put("type", "mixed").put("tag", "multihop-entry-proof").put("listen", "127.0.0.1").put("listen_port", ENTRY_PROOF_PORT));
        inbounds.put(new JSONObject().put("type", "mixed").put("tag", "multihop-proof").put("listen", "127.0.0.1").put("listen_port", EXIT_PROOF_PORT));
        config.put("inbounds", inbounds);

        JSONArray oldRules = route.optJSONArray("rules");
        JSONArray rules = new JSONArray();
        rules.put(new JSONObject().put("inbound", new JSONArray().put("multihop-entry-proof")).put("outbound", "entry-private"));
        rules.put(new JSONObject().put("inbound", new JSONArray().put("multihop-proof")).put("outbound", "proxy"));
        if (oldRules != null) for (int i = 0; i < oldRules.length(); i++) rules.put(oldRules.get(i));
        route.put("rules", rules);
        config.put("route", route);
    }

    private static JSONObject selectedRouterProfile(JSONObject bundle) {
        return AndroidProfileSelection.selectedRouterProfile(bundle);
    }

    private static void requireOwnedPolicies(JSONObject bundle, boolean capturedEntryLayer) throws Exception {
        JSONObject profile=selectedRouterProfile(bundle);
        for (String name:new String[]{"daita_enabled","jumbo_tun"}) {
            Object value=profile.opt(name);
            if (value!=null && value!=JSONObject.NULL && !(value instanceof Boolean)) throw new IllegalArgumentException("Invalid multihop policy type.");
            // The shared performance compiler enforces both captured policies
            // after graph/MTU/LAN composition and before any session is staged.
        }
        String start=AndroidStartLayer.selectedMode(bundle);
        if (!capturedEntryLayer && !AndroidStartLayer.OFF.equals(start)) throw new IllegalArgumentException("Exit Start Layer requires its own paired execution policy.");
    }

    private static EntryPrivate parseEntryPrivate(JSONObject bundle) {
        JSONObject profile = selectedRouterProfile(bundle);
        String host = profile == null ? "" : profile.optString("socks_host", "").trim();
        if (host.isEmpty()) host = bundle.optString("socks5Host", "").trim();
        host = stripBrackets(host);
        if (!literalIP(host)) throw new IllegalStateException("Android multihop entry private SOCKS host must be a literal IP address.");
        int port = profile == null ? 0 : profile.optInt("socks_port", 0);
        if (port == 0) port = bundle.optInt("socks5Port", 1080);
        if (port < 1 || port > 65535) throw new IllegalStateException("Android multihop entry private SOCKS port is invalid.");
        String username = profile == null ? "" : profile.optString("socks_username", "").trim();
        if (username.isEmpty()) username = bundle.optString("socks5Username", "").trim();
        String password = profile == null ? "" : profile.optString("socks_password", "");
        if (password.isEmpty()) password = bundle.optString("socks5Password", "");
        if (username.isEmpty() != password.isEmpty()) throw new IllegalStateException("Android multihop entry private SOCKS credentials are incomplete.");
        return new EntryPrivate(host, port, username, password);
    }

    private static boolean literalIP(String value) {
        try { return AndroidNumericAddress.parse(value) != null; }
        catch (Exception invalid) { return false; }
    }

    private static String stripBrackets(String value) {
        String out = value == null ? "" : value.trim();
        if (out.startsWith("[") && out.endsWith("]") && out.length() > 2) return out.substring(1, out.length() - 1);
        return out;
    }

    private static JSONObject requiredProfile(JSONObject bundle, String mode) {
        JSONObject profiles = bundle.optJSONObject("profiles");
        JSONObject profile = profiles == null ? null : profiles.optJSONObject(mode);
        if (profile == null) throw new IllegalStateException("Exit node does not contain " + mode + ".");
        return profile;
    }

    private static String readNativeText(JSONObject bundle, String mode) throws Exception {
        JSONObject profile=requiredProfile(bundle,mode);
        String encoded=profile.optString("wg".equals(mode) ? "wg.conf" : "awg.conf", "").trim();
        if (encoded.isEmpty() || encoded.length()>2*1024*1024) throw new IllegalStateException("Node has no bounded standard WireGuard profile.");
        byte[] raw=Base64.decode(encoded,Base64.DEFAULT);
        if(raw.length==0 || raw.length>1024*1024) throw new IllegalStateException("WireGuard profile size is invalid.");
        return strictUTF8(raw);
    }
    private static String strictUTF8(byte[] value) throws Exception {
        return StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(value)).toString();
    }
    static String validatedServerIdentityPins(String execution, String exitMode, String raw) throws Exception {
        if (raw == null || raw.length() > 1024) throw new IllegalArgumentException("Captured Server identity pins are missing or oversized.");
        JSONObject pins = new JSONObject(raw), normalized = new JSONObject();
        boolean server = "server".equals(execution);
        if (!server && !"local".equals(execution)) throw new IllegalArgumentException("A retained Local or Server winner is required.");
        boolean pq = NativeSingBoxController.nativePQFamily(exitMode) || AndroidNativeMAXProfile.isMode(exitMode);
        boolean packet = NativeSingBoxController.nativeWireGuardFamily(exitMode) || pq;
        int expected = server && packet ? pq ? 2 : 1 : 0;
        if (pins.length() != expected) throw new IllegalArgumentException("Captured Server identities do not match the exact exit transport.");
        if (expected > 0) {
            Object key = pins.get("expected_packet_public_key");
            if (!(key instanceof String)) throw new IllegalArgumentException("Captured packet identity is not a public key.");
            byte[] decoded = Base64.decode((String)key, Base64.DEFAULT);
            boolean nonzero = false; for (byte value : decoded) nonzero |= value != 0;
            if (decoded.length != 32 || !nonzero || !Base64.encodeToString(decoded, Base64.NO_WRAP).equals(key)) throw new IllegalArgumentException("Captured packet public identity is not canonical.");
            normalized.put("expected_packet_public_key", key);
        }
        if (expected == 2) {
            Object identity = pins.get("expected_pq_client_identity");
            if (!(identity instanceof String) || !((String)identity).matches("(?!0{64})[0-9a-f]{64}")) throw new IllegalArgumentException("Captured PQ public identity is invalid.");
            normalized.put("expected_pq_client_identity", identity);
        }
        return normalized.toString();
    }
    private static void applyServerIdentityPins(JSONObject metadata, String execution, String exitMode, String raw) throws Exception {
        JSONObject pins = new JSONObject(validatedServerIdentityPins(execution, exitMode, raw));
        java.util.Iterator<String> keys = pins.keys();
        while (keys.hasNext()) { String key = keys.next(); metadata.put(key, pins.getString(key)); }
    }
    private static String sourceDigest(byte[] bytes) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder hex = new StringBuilder(64);
        for (byte value : digest) hex.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
        return hex.toString();
    }
    private static JSONObject loadBundle(File file) throws Exception { return new LoadedBundle(file).bundle; }
    private static byte[] readBundleBytes(File file) throws Exception {
        if (file == null || !file.isFile() || file.length() <= 0 || file.length() > MAX_BUNDLE) throw new IllegalStateException("Private node bundle is missing or invalid.");
        try (FileInputStream in = new FileInputStream(file); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] b = new byte[8192]; int total = 0, n; while ((n = in.read(b)) != -1) { total += n; if (total > MAX_BUNDLE) throw new IllegalStateException("Private node bundle exceeds safety limit."); out.write(b, 0, n); }
            return out.toByteArray();
        }
    }
    private static void writeFile(File file, byte[] data) throws Exception { try (FileOutputStream out = new FileOutputStream(file, false)) { out.write(data); out.flush(); out.getFD().sync(); } }
    private static boolean safeFileName(String value) { return value != null && value.matches("[A-Za-z0-9._-]{1,128}") && !value.equals(".") && !value.equals("..") && !value.contains(".."); }
    private static String randomHex(int bytes) { byte[] value = new byte[bytes]; RANDOM.nextBytes(value); StringBuilder out = new StringBuilder(bytes * 2); for (byte b : value) out.append(String.format("%02x", b & 0xff)); return out.toString(); }
    private static void deleteTree(File file) { if (file == null || !file.exists()) return; File[] children = file.listFiles(); if (children != null) for (File child : children) deleteTree(child); file.delete(); }
}

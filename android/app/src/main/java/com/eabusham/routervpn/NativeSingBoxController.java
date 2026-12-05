package com.eabusham.routervpn;

import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.charset.CodingErrorAction;
import java.nio.ByteBuffer;

import io.nekohasekai.libbox.Libbox;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Prepares bounded app-private libbox sessions; no large configs cross Binder. */
final class NativeSingBoxController {
    static final String PREFS = "router-vpn";
    static final String STATE_KEY = "layered_state_v1";
    static final String MODE_KEY = "layered_mode_v1";
    static final String ERROR_KEY = "layered_error_v1";
    static final String SESSION_KEY = "layered_state_session_v1";
    static final String SESSION_MODE_KEY = "layered_state_session_mode_v1";

    private static final long MAX_BUNDLE = 64L * 1024L * 1024L;
    private static final int MAX_CONFIG = 4 * 1024 * 1024;
    private static final int MAX_PROFILE_FILE = 8 * 1024 * 1024;
    private static final int MAX_PROFILE_TOTAL = 32 * 1024 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();
    static final class ModeInfo {
        final String id;
        final String name;
        ModeInfo(String id, String name) { this.id = id; this.name = name; }
        @Override public String toString() { return name; }
    }

    static final class SessionInfo {
        final String sessionId;
        final String modeId;
        final AndroidMAXProfilePreparation maxPreparation;
        SessionInfo(String sessionId, String modeId) { this(sessionId, modeId, null); }
        SessionInfo(String sessionId, String modeId, AndroidMAXProfilePreparation maxPreparation) {
            this.sessionId = sessionId; this.modeId = modeId; this.maxPreparation = maxPreparation;
        }
    }

    private static final class DnsSelection {
        String mode, protocol, host, serverName, path; int port;
    }

    private final Context context;

    NativeSingBoxController(Context context) { this.context = context.getApplicationContext(); }

    List<ModeInfo> listDirectLibboxModes(File privateBundle) throws Exception {
        JSONObject root = loadBundle(privateBundle);
        JSONObject profiles = root.optJSONObject("profiles");
        JSONArray modes = root.optJSONArray("modes");
        List<ModeInfo> result = new ArrayList<>();
        if (profiles == null || modes == null) return result;
        for (int i = 0; i < modes.length(); i++) {
            JSONObject mode = modes.optJSONObject(i);
            if (mode == null) continue;
            String id = mode.optString("id", "").trim();
            if (!safeToken(id)) continue;
            JSONObject profile = profiles.optJSONObject(id);
            if (profile == null) continue;
            String candidate;
            try {
                if (AndroidNativeMAXProfile.isMode(id) && AndroidNativeMAXProfile.capture(root, profile, id).requiresResolution()) {
                    validateMAXReadiness(root);
                    String name = mode.optString("name", id).trim();
                    result.add(new ModeInfo(id, name.isEmpty() ? id : name));
                    continue;
                }
                candidate = compileStandaloneProfile(root, profile, id);
                if (!isDirectFullDeviceConfig(candidate)) continue;
                if (AndroidStartLayer.nativeXray(id)) {
                    JSONObject config = new JSONObject(candidate);
                    applySelectedDns(root, config);
                    AndroidXrayLibboxPolicy.normalizeDnsRoutes(config);
                    if (!AndroidStartLayer.nativeCapabilityReason(root, id).isEmpty()) continue;
                    AndroidStartLayer.RelayPlan plan = AndroidStartLayer.apply(root, config, id);
                    if (plan != null) { plan.clear(); throw new IllegalStateException("Native Xray cannot require another relay."); }
                    config = AndroidXrayLibboxPolicy.applyDevice(root, config);
                    applyPerformance(root, config);
                    // No DNS/socket creation while populating readiness. The
                    // selected launch resolves and checks the actual native core.
                } else if (AndroidNativeMAXProfile.isMode(id)) {
                    JSONObject config = new JSONObject(candidate);
                    applySelectedDns(root, config);
                    config = AndroidWireGuardLibboxPolicy.applyCompleteMAX(root, config, id);
                    applyPerformance(root, config);
                    // The complete compiler already composed the selected Start
                    // Layer. Discovery never starts a PQ factory or network.
                } else if (nativeSinglePacketMode(id)) {
                    JSONObject config = new JSONObject(candidate);
                    applySelectedDns(root, config);
                    config = AndroidWireGuardLibboxPolicy.apply(root, config);
                    if (!AndroidStartLayer.nativeCapabilityReason(root, id).isEmpty()) continue;
                    AndroidStartLayer.RelayPlan plan = AndroidStartLayer.apply(root, config, id);
                    if (plan != null) { plan.clear(); throw new IllegalStateException("Native WG/AWG must own its Start Layer without a local relay."); }
                    config = applyPerformance(root, config);
                    // Picker validation is pure policy. PQ protocol handles are
                    // constructed only for a selected launch, not during discovery.
                    if (!nativePQFamily(id)) Libbox.checkConfig(config.toString());
                }
            } catch (Exception invalid) { continue; }
            String name = mode.optString("name", id).trim();
            result.add(new ModeInfo(id, name.isEmpty() ? id : name));
        }
        return result;
    }

    SessionInfo prepareSession(File privateBundle, String modeId) throws Exception {
        if (!safeToken(modeId)) throw new IllegalArgumentException("Invalid mode id.");
        JSONObject root = loadBundle(privateBundle);
        JSONObject profiles = root.optJSONObject("profiles");
        boolean orderedCustom = "custom".equals(modeId);
        AndroidNativeProfilePolicy.requireSOCKSUtilityCapability(AndroidProfileSelection.selectedRouterProfile(root), orderedCustom);
        if(!orderedCustom&&AndroidProfileSelection.selectedRouterProfile(root).has("custom_transports"))throw new IllegalStateException("The saved ordered CUSTOM graph requires its exact native owner.");
        JSONObject profile = orderedCustom ? new JSONObject().put("sing-box.json", "compiled-custom") : profiles == null ? null : profiles.optJSONObject(modeId);
        if (profile == null) throw new IllegalStateException("The selected mode has no generated profile.");
        String capturedBundle = root.toString();
        AndroidMAXProfilePreparation.Source maxSource = AndroidNativeMAXProfile.isMode(modeId)
                ? new AndroidMAXProfilePreparation.Source(privateBundle, root, modeId) : null;
        AndroidMAXProfilePreparation maxPreparation = maxSource == null ? null : AndroidMAXProfilePreparation.begin(context, maxSource);
        boolean maxStaged = false;
        try {
        String rawConfigText = orderedCustom ? AndroidCustomPresetCommit.compile(root) : AndroidStartLayer.nativeXray(modeId)
                ? AndroidXrayLibboxPolicy.resolve(root, profile, modeId)
                : maxPreparation != null ? maxPreparation.compile(maxSource) : compileStandaloneProfile(root, profile, modeId);
        if (nativeSinglePacketMode(modeId) || AndroidNativeMAXProfile.isMode(modeId) || nativeNaiveFamily(modeId)) {
            // Only the compiled graph is staged. A second WireGuard VPN or
            // unused raw-backend file must never be started implicitly.
            profile = new JSONObject().put("sing-box.json", "native-wireguard-graph");
        }
        if (!isDirectFullDeviceConfig(rawConfigText)) throw new IllegalStateException("This mode still depends on another local engine and is not a direct embedded libbox mode.");
        if (!orderedCustom) AndroidNativeProfilePolicy.requireQuantum(AndroidProfileSelection.selectedRouterProfile(root),modeId);
        JSONObject patchedConfig = new JSONObject(rawConfigText);
        if (!orderedCustom) applySelectedDns(root, patchedConfig);
        if (AndroidStartLayer.nativeXray(modeId)) AndroidXrayLibboxPolicy.normalizeDnsRoutes(patchedConfig);
        if (nativeSinglePacketMode(modeId)) patchedConfig = AndroidWireGuardLibboxPolicy.apply(root, patchedConfig);
        else if (AndroidNativeMAXProfile.isMode(modeId)) patchedConfig = AndroidWireGuardLibboxPolicy.applyCompleteMAX(root, patchedConfig, modeId);
        // Recompile after DNS selection: UDP/DoH3 must use the real Hysteria2
        // leg, not the SS2022 WebSocket/TLS transport restricted to TCP.
        if ("ss-v2ray".equals(modeId)) patchedConfig = new JSONObject(compileNativeSIP003(profile, modeId, patchedConfig.toString()));
        AndroidStartLayer.RelayPlan relayPlan = orderedCustom || AndroidNativeMAXProfile.isMode(modeId) ? null
                : AndroidStartLayer.apply(root, patchedConfig, modeId);
        try {
            if (AndroidStartLayer.nativeXray(modeId)) patchedConfig = AndroidXrayLibboxPolicy.applyDevice(root, patchedConfig);
            if (!orderedCustom) patchedConfig = applyPerformance(root, patchedConfig);
            if (orderedCustom || nativePQFamily(modeId) || AndroidNativeMAXProfile.isMode(modeId)) RouterPQNative.install();
            Libbox.checkConfig(patchedConfig.toString());
            byte[] config = (patchedConfig.toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
            if (config.length > MAX_CONFIG) throw new IllegalStateException("Patched sing-box config exceeds safety limit.");

            if ((orderedCustom || AndroidStartLayer.nativeXray(modeId) || nativePQFamily(modeId) || AndroidNativeMAXProfile.isMode(modeId) || nativeNaiveFamily(modeId)) && (Thread.currentThread().isInterrupted()
                    || !capturedBundle.equals(loadBundle(privateBundle).toString()))) {
                throw new IllegalStateException("Selected node changed or preparation was cancelled; no native session was staged.");
            }
            if (maxPreparation != null) maxPreparation.verify();
            File rootDir = new File(context.getFilesDir(), "layered-sessions");
            if (!rootDir.isDirectory() && !rootDir.mkdirs()) throw new IllegalStateException("Cannot create layered session directory.");
            cleanupOldSessions(rootDir);
            String sessionId = randomHex(16);
            File session = new File(rootDir, sessionId);
            if (!session.mkdir()) throw new IllegalStateException("Cannot create layered session.");
            int total = 0;
            try {
                if (AndroidKillSwitchPolicy.strictRequested(root)) {
                    writeFile(new File(session, AndroidKillSwitchPolicy.SESSION_MARKER), new byte[]{'1','\n'});
                }
                if (relayPlan != null) {
                    byte[] metadata = (relayPlan.metadata().toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
                    if (metadata.length <= 0 || metadata.length > 16 * 1024) throw new IllegalStateException("Start Layer relay metadata exceeds safety limit.");
                    total += metadata.length;
                    if (total > MAX_PROFILE_TOTAL) throw new IllegalStateException("Selected mode profile exceeds safety limit.");
                    writeFile(new File(session, AndroidStartLayerRelay.SESSION_FILE), metadata);
                }
                JSONArray names = profile.names();
                if (names == null) throw new IllegalStateException("Selected mode profile is empty.");
                for (int i = 0; i < names.length(); i++) {
                    String name = names.getString(i);
                    if (AndroidMAXProfilePreparation.SESSION_FILE.equals(name)) throw new IllegalStateException("Imported profile uses reserved MAX ownership metadata.");
                    if (AndroidStartLayer.nativeXray(modeId) && ("xray.json".equals(name) || "start-layer-source.json".equals(name))) continue;
                    // Already verified against the original bundle. It is not
                    // authority for the separately rewritten runtime graph.
                    if ("routervpn-ss-service.json".equals(name) && "shadowsocks".equals(modeId)) continue;
                    if (!safeFileName(name)) throw new IllegalStateException("Unsafe profile filename: " + name);
                    byte[] decoded;
                    if ("sing-box.json".equals(name)) decoded = config;
                    else {
                        String encoded = profile.optString(name, "").trim();
                        if (encoded.isEmpty()) continue;
                        decoded = Base64.decode(encoded, Base64.DEFAULT);
                    }
                    if (decoded.length > MAX_PROFILE_FILE) throw new IllegalStateException("Profile file is too large: " + name);
                    total += decoded.length;
                    if (total > MAX_PROFILE_TOTAL) throw new IllegalStateException("Selected mode profile exceeds safety limit.");
                    writeFile(new File(session, name), decoded);
                }
                JSONObject mtuProfile=new JSONObject(AndroidProfileSelection.selectedRouterProfile(root).toString());
                mtuProfile.put("node_proof_id",AndroidNodeStore.stableNodeIdentity(root));
                byte[] mtuBytes=mtuProfile.toString().getBytes(StandardCharsets.UTF_8);
                if(mtuBytes.length>256*1024)throw new IllegalStateException("Captured MTU metadata exceeds its bound.");
                total += mtuBytes.length;
                if(total>MAX_PROFILE_TOTAL)throw new IllegalStateException("MTU metadata exceeds the staged profile budget.");
                writeFile(new File(session,"routervpn-mtu.json"),mtuBytes);
                File configFile = new File(session, "sing-box.json");
                if (!configFile.isFile() || configFile.length() == 0) throw new IllegalStateException("Session is missing sing-box.json.");
                if (maxPreparation != null) maxPreparation.stage(session, sessionId, modeId, new String(config, StandardCharsets.UTF_8));
                maxStaged = true;
                return new SessionInfo(sessionId, modeId, maxPreparation);
            } catch (Throwable error) { deleteTree(session); throw error; }
        } finally {
            if (relayPlan != null) relayPlan.clear();
        }
        } finally {
            if (maxPreparation != null && !maxStaged) maxPreparation.close();
        }
    }

    static JSONObject applyPerformance(JSONObject bundle, JSONObject config) throws Exception {
        JSONObject profile = new JSONObject(AndroidProfileSelection.selectedRouterProfile(bundle).toString());
        AndroidNativeProfilePolicy.requireSOCKSUtilityCapability(profile, false);
        profile.put("node_proof_id", AndroidNodeStore.stableNodeIdentity(bundle));
        String policy = new JSONObject().put("entry",profile).put("exit",profile).toString();
        String result = Libbox.routerApplyPerformancePolicy(config.toString(),policy);
        if (result == null || result.isEmpty() || result.length() > MAX_CONFIG) throw new IllegalStateException("Native performance policy returned no bounded graph.");
        return new JSONObject(result);
    }

    static boolean nativeMultihopEntry(String mode) {
        return nativeWireGuardFamily(mode) || nativePQFamily(mode) || nativeNaiveFamily(mode) || AndroidNativeCompositeProfile.isMode(mode) || "shadowsocks".equals(mode) || "hysteria2".equals(mode)
                || java.util.Arrays.asList("reality-vision", "reality-pq-vision", "reality-xhttp", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg").contains(mode);
    }

    static boolean nativeWireGuardFamily(String mode) {
        return "wg".equals(mode) || "awg2-fast".equals(mode) || "awg2-strong".equals(mode);
    }

    static boolean nativeNaiveFamily(String mode) {
        return "naive-h2".equals(mode) || "naive-h3".equals(mode);
    }

    /** Validate captured Naive assets and keep the full DNS/TUN wrapper.
     * Only the selected node's inline trust is retained in the compiled graph.
     * No helper process, alternate endpoint or unused trust file is staged.
     */
    static JSONObject compileNaiveProfile(JSONObject profile, String mode) throws Exception {
        if (!nativeNaiveFamily(mode)) throw new IllegalArgumentException("Unknown Naive transport.");
        String captured = profile.toString();
        if (captured.getBytes(StandardCharsets.UTF_8).length > MAX_PROFILE_TOTAL)
            throw new IllegalStateException("Naive assets exceed the captured profile limit.");
        String verified = Libbox.routerCompileProxyEntry(captured, mode);
        if (verified == null || verified.isEmpty() || verified.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG)
            throw new IllegalStateException("Naive compiler returned no bounded transport.");
        JSONObject transport = new JSONObject(verified);
        if (!"naive".equals(transport.optString("type")) || !"routervpn-hop-entry".equals(transport.optString("tag"))
                || !(transport.get("quic") instanceof Boolean) || transport.getBoolean("quic") != "naive-h3".equals(mode)
                || transport.has("detour")) {
            throw new IllegalStateException("Naive compiler changed the captured transport owner.");
        }
        String encoded = profile.getString("sing-box.json");
        if (encoded.length() > ((MAX_CONFIG + 2) / 3) * 4)
            throw new IllegalStateException("Naive wrapper exceeds the native configuration limit.");
        byte[] raw = Base64.decode(encoded, Base64.DEFAULT);
        if (raw.length == 0 || raw.length > MAX_CONFIG)
            throw new IllegalStateException("Naive wrapper is empty or oversized.");
        JSONObject graph = new JSONObject(strictUTF8(raw));
        JSONArray outputs = graph.getJSONArray("outbounds");
        int found = 0;
        for (int i = 0; i < outputs.length(); i++) {
            if ("proxy".equals(outputs.getJSONObject(i).optString("tag"))) {
                outputs.put(i, transport.put("tag", "proxy"));
                found++;
            }
        }
        if (found != 1 || !"proxy".equals(graph.getJSONObject("route").optString("final")))
            throw new IllegalStateException("Naive wrapper lost its final transport owner.");
        return graph;
    }

    static boolean nativePQFamily(String mode) {
        return "wg-pq".equals(mode) || "awg2-pq".equals(mode);
    }

    /** Reuse the selected single-peer compiler without starting or staging a VPN. */
    static JSONObject compilePQEntry(JSONObject bundle, String mode) throws Exception {
        return compilePQGraph(bundle, mode).getJSONArray("endpoints").getJSONObject(0);
    }

    /** Keep the complete compiled one-peer graph for an independently selected exit. */
    static JSONObject compilePQGraph(JSONObject bundle, String mode) throws Exception {
        if (!nativePQFamily(mode)) throw new IllegalArgumentException("Unknown native PQ entry transport.");
        JSONObject profile = bundle.getJSONObject("profiles").getJSONObject(mode);
        JSONObject graph = new JSONObject(compileStandaloneProfile(bundle, profile, mode));
        JSONArray endpoints = graph.getJSONArray("endpoints");
        if (endpoints.length() != 1) throw new IllegalStateException("PQ entry requires one captured native endpoint.");
        JSONObject endpoint = endpoints.getJSONObject(0);
        if (!"routervpn-pq".equals(endpoint.optString("type")) || !mode.equals(endpoint.optString("mode"))
                || !AndroidNodeStore.stableNodeIdentity(bundle).equals(endpoint.optString("node_id"))
                || !"proxy".equals(endpoint.optString("tag")) || endpoint.has("detour")) {
            throw new IllegalStateException("PQ entry compiler lost the captured protocol or node.");
        }
        return graph;
    }

    private static boolean nativeSinglePacketMode(String mode) {
        return nativeWireGuardFamily(mode) || nativePQFamily(mode);
    }

    static String compileStandaloneProfile(JSONObject bundle, JSONObject profile, String modeId) throws Exception {
        AndroidStartLayer.validateSSService(bundle);
        if (AndroidNativeMAXProfile.isMode(modeId)) return AndroidNativeMAXProfile.compile(bundle, profile, modeId);
        if (nativePQFamily(modeId)) {
            // The captured generated assets are data for the pinned compiler.
            // They are never executed, staged as helper scripts, or rewritten
            // into ordinary WG/AWG when post-quantum initialization fails.
            java.util.Set<String> allowed = new java.util.HashSet<>(java.util.Arrays.asList(
                    "wg-pq".equals(modeId) ? "wg.conf" : "awg.conf", "stack.json",
                    "rosenpass.env", "rosenpass.toml", "rosenpass-client-secret",
                    "rosenpass-client-public", "rosenpass-server-public"));
            JSONArray names = profile.names();
            if (names == null) throw new IllegalStateException("Native PQ assets are missing.");
            for (int i = 0; i < names.length(); i++) {
                if (!allowed.contains(names.getString(i))) throw new IllegalStateException("Native PQ contains an unowned helper asset.");
            }
            String captured = profile.toString();
            if (captured.getBytes(StandardCharsets.UTF_8).length > 12 * 1024 * 1024)
                throw new IllegalStateException("Native PQ asset map exceeds its bound.");
            String compiled = Libbox.routerCompilePQProfile(modeId, captured, AndroidNodeStore.stableNodeIdentity(bundle));
            if (compiled == null || compiled.isEmpty() || compiled.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG)
                throw new IllegalStateException("Native PQ compiler returned no bounded graph.");
            return compiled;
        }
        if (nativeNaiveFamily(modeId)) return compileNaiveProfile(profile, modeId).toString();
        if (AndroidStartLayer.nativeXray(modeId)) return AndroidXrayLibboxPolicy.check(bundle, profile, modeId);
        String asset = "wg".equals(modeId) ? "wg.conf" : nativeWireGuardFamily(modeId) ? "awg.conf" : "sing-box.json";
        int maximum = nativeWireGuardFamily(modeId) ? 1024 * 1024 : MAX_CONFIG;
        String encoded = profile.optString(asset, "");
        if (encoded.isEmpty() || encoded.length() > ((maximum + 2) / 3) * 4) {
            throw new IllegalStateException("The selected native profile is missing or oversized.");
        }
        byte[] raw = Base64.decode(encoded, Base64.DEFAULT);
        if (raw.length == 0 || raw.length > maximum) throw new IllegalStateException("Native profile size is invalid.");
        if (!nativeWireGuardFamily(modeId)) return compileNativeSIP003(profile, modeId, strictUTF8(raw));
        JSONArray names = profile.names();
        for (int i = 0; names != null && i < names.length(); i++) {
            String name = names.getString(i);
            if (!(asset.equals(name) || "stack.json".equals(name))) {
                throw new IllegalStateException("WireGuard profile contains an unowned helper asset.");
            }
        }
        String nodeID = AndroidNodeStore.stableNodeIdentity(bundle);
        return "wg".equals(modeId) ? Libbox.routerWireGuardExitConfig(strictUTF8(raw), nodeID)
                : Libbox.routerAmneziaExitConfig(strictUTF8(raw), nodeID);
    }

    private static String strictUTF8(byte[] raw) throws Exception {
        return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString();
    }

    private static String compileNativeSIP003(JSONObject profile, String modeId, String wrapper) throws Exception {
        if (!"ss-v2ray".equals(modeId)) return wrapper;
        if (wrapper.isEmpty() || wrapper.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG)
            throw new IllegalStateException("Native SIP003 config exceeds its safety limit.");
        JSONArray names = profile.names();
        if (names == null) throw new IllegalStateException("Native SIP003 profile is missing.");
        for (int i = 0; i < names.length(); i++) {
            String name = names.getString(i);
            if (!("sing-box.json".equals(name) || "sslocal.json".equals(name) || "cert.pem".equals(name) || "stack.json".equals(name)))
                throw new IllegalStateException("Native SIP003 profile contains an unowned helper asset.");
        }
        String encoded = profile.optString("sslocal.json", "");
        if (encoded.isEmpty() || encoded.length() > ((MAX_CONFIG + 2) / 3) * 4)
            throw new IllegalStateException("Native SIP003 helper profile exceeds its safety limit.");
        byte[] raw = Base64.decode(encoded, Base64.DEFAULT);
        if (raw.length == 0 || raw.length > MAX_CONFIG) throw new IllegalStateException("Native SIP003 helper profile is invalid.");
        String result = Libbox.routerCompileSIP003Profile(wrapper, strictUTF8(raw));
        if (result == null || result.isEmpty() || result.getBytes(StandardCharsets.UTF_8).length > MAX_CONFIG)
            throw new IllegalStateException("Native SIP003 compiler returned no bounded graph.");
        return result;
    }

    private static JSONObject selectedDnsConfig(JSONObject bundle, String detour) throws Exception {
        DnsSelection selected = dnsSelection(bundle);
        String protocol = selected.protocol;
        if (!("udp".equals(protocol)||"tcp".equals(protocol)||"tls".equals(protocol)||"https".equals(protocol)||"h3".equals(protocol))) throw new IllegalStateException("Unsupported selected DNS protocol: " + protocol);
        JSONObject server = new JSONObject().put("type", protocol).put("tag", "selected-dns").put("server", selected.host).put("server_port", selected.port).put("detour", detour);
        if ("tls".equals(protocol)||"https".equals(protocol)||"h3".equals(protocol)) {
            if (selected.serverName.isEmpty()) throw new IllegalStateException("Encrypted selected DNS requires a TLS server name.");
            server.put("tls", new JSONObject().put("enabled", true).put("server_name", selected.serverName));
        }
        if ("https".equals(protocol)||"h3".equals(protocol)) server.put("path", selected.path);
        JSONArray servers = new JSONArray();
        if (!literalDnsHost(selected.host)) {
            JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
            String bootstrap = firstNonEmpty(profile.optString("adguard_ipv4", ""), profile.optString("adguard_ipv6", ""));
            if (!literalDnsHost(bootstrap)) throw new IllegalStateException("Resolver hostname requires a configured literal home DNS bootstrap through the VPN.");
            servers.put(new JSONObject().put("type", "udp").put("tag", "routervpn-bootstrap-dns")
                    .put("server", bootstrap).put("server_port", 53).put("detour", detour));
            server.put("domain_resolver", "routervpn-bootstrap-dns");
        }
        servers.put(server);
        return new JSONObject().put("servers", servers).put("final", "selected-dns");
    }

    /** Readiness validates captured input/policy without resolving a hostname or
     * manufacturing a runnable graph. Selected launch still applies and checks
     * the full DNS/device/performance graph before staging. */
    static void validateMAXReadiness(JSONObject bundle) throws Exception {
        JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
        selectedDnsConfig(bundle, "proxy");
        AndroidNativeProfilePolicy.selectedMtu(bundle, 1280);
        if (AndroidNativeProfilePolicy.booleanPolicy(profile, "jumbo_tun", false)) throw new IllegalStateException("Complete MAX does not support Jumbo TUN.");
        if (!java.util.Arrays.asList("", "on", "auto", "off").contains(AndroidNativeProfilePolicy.stringPolicy(profile, "ipv6_mode", "on"))) throw new IllegalStateException("Unknown IPv6 policy.");
        if (AndroidNativeProfilePolicy.booleanPolicy(profile, "daita_enabled", false)) {
            AndroidNativeProfilePolicy.exactInteger(profile, "daita_port", 45999, 45999, 45999);
            int rate = AndroidNativeProfilePolicy.exactInteger(profile, "daita_rate_kbps", 192, 0, 192);
            // Zero is the saved default; the shared compiler resolves it to 192.
            if (rate != 0 && rate < 32) throw new IllegalStateException("Padding rate must be 0 (default) or 32–192 kbps.");
        }
    }

    static void applySelectedDns(JSONObject bundle, JSONObject config) throws Exception {
        config.put("dns", selectedDnsConfig(bundle, chooseDnsDetour(config)));
        JSONObject source=AndroidProfileSelection.selectedRouterProfile(bundle);
        if(AndroidNativeProfilePolicy.booleanPolicy(source,"dns_parallel",false)){
            JSONObject projected=new JSONObject(Libbox.routerApplyDNSPolicy(config.toString(),source.toString()));
            config.put("dns",projected.getJSONObject("dns"));
        }
        JSONObject route = config.optJSONObject("route"); if (route == null) { route = new JSONObject(); config.put("route", route); }
        JSONArray rules = route.optJSONArray("rules"); if (rules == null) rules = new JSONArray();
        boolean hasDnsRule = false;
        for (int i=0;i<rules.length();i++) { JSONObject rule=rules.optJSONObject(i); if(rule!=null && "dns".equals(rule.optString("protocol"))) { hasDnsRule=true; break; } }
        if (!hasDnsRule) {
            JSONArray next = new JSONArray().put(new JSONObject().put("protocol", "dns").put("action", "hijack-dns"));
            for(int i=0;i<rules.length();i++) next.put(rules.get(i));
            rules = next;
        }
        route.put("rules", rules);
    }

    private static DnsSelection dnsSelection(JSONObject bundle) throws Exception {
        JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
        DnsSelection s = new DnsSelection();
        s.mode = AndroidNativeProfilePolicy.stringPolicy(profile, "dns_mode", "home");
        if (s.mode.isEmpty()) s.mode = "home";
        if (!java.util.Arrays.asList("home", "fastest", "custom", "dot", "doh", "doh3", "rescue").contains(s.mode)) throw new IllegalStateException("Unknown DNS mode.");
        if ("rescue".equals(s.mode)) {
            AndroidNativeProfilePolicy.RescueDNS rescue=AndroidNativeProfilePolicy.rescueDNS(profile);
            s.host=rescue.host; s.protocol="https"; s.port=rescue.port; s.serverName=rescue.serverName; s.path=rescue.path;
            return s;
        }
        String fastest = AndroidDNSResolverCatalog.measuredFastestHost(profile);
        s.protocol = profile.optString("dns_protocol", "udp").toLowerCase(Locale.ROOT);
        s.host = profile.optString("dns_host", fastest).trim();
        s.port = AndroidNativeProfilePolicy.exactInteger(profile, "dns_port", 0, 0, 65535);
        s.serverName = profile.optString("dns_server_name", "").trim();
        s.path = profile.optString("dns_path", "/dns-query").trim();
        if ("home".equals(s.mode)) { AndroidNativeProfilePolicy.HomeDNS home=AndroidNativeProfilePolicy.homeDNS(profile);s.host=home.host;s.protocol=home.protocol;s.port=home.port;s.serverName=home.serverName;s.path=home.path;return s; }
        else if ("fastest".equals(s.mode)) { s.host=fastest;s.protocol="udp";s.port=53;s.serverName="";s.path=""; }
        else if ("doh".equals(s.mode)) { s.protocol="https";if(s.port<=0)s.port=443; }
        else if ("dot".equals(s.mode)) { s.protocol="tls";if(s.port<=0)s.port=853; }
        else if ("doh3".equals(s.mode)) { s.protocol="h3";if(s.port<=0)s.port=443; }
        else { if("doh".equals(s.protocol))s.protocol="https";else if("dot".equals(s.protocol))s.protocol="tls";else if("doh3".equals(s.protocol))s.protocol="h3"; if(s.port<=0)s.port=("https".equals(s.protocol)||"h3".equals(s.protocol))?443:"tls".equals(s.protocol)?853:53; }
        if(s.host.isEmpty()) throw new IllegalStateException("Selected DNS host is empty.");
        if ("tls".equals(s.protocol) || "https".equals(s.protocol) || "h3".equals(s.protocol)) {
            s.serverName = AndroidDNSResolverCatalog.tlsServerName(s.host, s.serverName);
        }
        if(s.path.isEmpty())s.path="/dns-query";
        return s;
    }

    private static String firstNonEmpty(String first, String second) { return first.trim().isEmpty() ? second.trim() : first.trim(); }
    private static boolean literalDnsHost(String value) {
        try { return AndroidNumericAddress.parse(value) != null; }
        catch (Exception invalid) { return false; }
    }
    private static String chooseDnsDetour(JSONObject config) {
        for (String candidate:new String[]{"proxy","tcp-stack","ss-hop","outer"}) {
            for (String group:new String[]{"outbounds","endpoints"}) {
                JSONArray values=config.optJSONArray(group);
                if(values!=null) for(int i=0;i<values.length();i++) {
                    JSONObject outbound=values.optJSONObject(i);
                    if(outbound!=null && candidate.equals(outbound.optString("tag")) && !"direct".equals(outbound.optString("type")) && !"block".equals(outbound.optString("type"))) return candidate;
                }
            }
        }
        throw new IllegalStateException("Selected DNS has no owned encrypted outbound; direct fallback is forbidden.");
    }

    void start(SessionInfo session) {
        start(session, "", false);
    }

    void startTorComparison(SessionInfo session) {
        start(session, "", true);
    }

    void startExternal(SessionInfo session, String homeSession) {
        if (homeSession == null || homeSession.isEmpty()) throw new IllegalArgumentException("External launch has no captured Home owner.");
        start(session, homeSession, false);
    }

    void startNodeChain(SessionInfo session, String homeSession) {
        if (session == null || !"node-chain".equals(session.modeId) || homeSession == null || homeSession.isEmpty())
            throw new IllegalArgumentException("Ordered launch has no original native/Home owner.");
        start(session, homeSession, false);
    }

    void stopNodeChain(String sessionId) {
        if (sessionId == null || !sessionId.matches("[0-9a-f]{32}")) throw new IllegalArgumentException("Ordered stop has no exact private owner.");
        AndroidServiceStopConfirmation.request(STATE_KEY, command -> context.startService(
                new Intent(context, LayeredVpnService.class).setAction(LayeredVpnService.ACTION_STOP_NODE_CHAIN)
                        .putExtra(LayeredVpnService.EXTRA_SESSION_ID, sessionId)
                        .putExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, command)));
    }

    private void start(SessionInfo session, String homeSession, boolean torComparison) {
        try { if (session.maxPreparation != null) session.maxPreparation.beforeSubmit(session.sessionId, session.modeId); }
        catch (Exception stale) {
            if (session.maxPreparation != null) session.maxPreparation.close();
            throw new IllegalStateException("Complete MAX preparation is stale or cancelled; no VPN was started.");
        }
        Intent intent = new Intent(context, LayeredVpnService.class).setAction(LayeredVpnService.ACTION_START).putExtra(LayeredVpnService.EXTRA_SESSION_ID, session.sessionId).putExtra(LayeredVpnService.EXTRA_MODE_ID, session.modeId);
        intent.putExtra(AndroidDeviceMTU.KEY,AndroidDeviceMTU.capture(context).source);
        if (torComparison) intent.putExtra(LayeredVpnService.EXTRA_TOR_COMPARISON, session.sessionId);
        if (!homeSession.isEmpty()) intent.putExtra(LayeredVpnService.EXTRA_HOME_SESSION_ID, homeSession);
        if (session.maxPreparation != null) intent.putExtra(AndroidMAXProfilePreparation.EXTRA_OWNER, session.maxPreparation.identity);
        try {
            AndroidServiceStopConfirmation.start(STATE_KEY, () -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent); else context.startService(intent);
            });
        } catch (RuntimeException launch) {
            if (session.maxPreparation != null) session.maxPreparation.close();
            throw launch;
        }
    }
    void stop() {
        AndroidMAXProfilePreparation.cancelActive();
        AndroidServiceStopConfirmation.request(STATE_KEY, this::dispatchStop);
    }
    void stopReserved(long command) {
        AndroidServiceStopConfirmation.dispatchReserved(STATE_KEY, command, this::dispatchStop);
    }
    private void dispatchStop(long command) {
        context.startService(new Intent(context, LayeredVpnService.class).setAction(LayeredVpnService.ACTION_STOP)
                .putExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, command));
    }
    String getState() {
        if (AndroidMAXProfilePreparation.busy()) return "PREPARING";
        return AndroidServiceStopConfirmation.state(STATE_KEY,
                () -> context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(STATE_KEY, "DOWN"));
    }
    String getStartupState(SessionInfo requested) {
        if (requested == null) throw new IllegalArgumentException("Native startup has no captured session.");
        return AndroidServiceStopConfirmation.state(STATE_KEY, () -> {
            // The service publishes these keys in one transaction. One snapshot
            // cannot combine a previous failure with the new private session.
            java.util.Map<String, ?> observed = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getAll();
            if (!requested.sessionId.equals(observed.get(SESSION_KEY))
                    || !requested.modeId.equals(observed.get(SESSION_MODE_KEY))) return "PENDING";
            Object state = observed.get(STATE_KEY);
            return state instanceof String ? (String) state : "PENDING";
        });
    }
    String getMode() { return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(MODE_KEY, ""); }
    String getError() { return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(ERROR_KEY, ""); }

    private static JSONObject loadBundle(File file) throws Exception {
        if (file == null || !file.isFile()) throw new IllegalStateException("Import/link a AI-Board-VPN node first.");
        if (file.length() <= 0 || file.length() > MAX_BUNDLE) throw new IllegalStateException("Private node bundle size is invalid.");
        return new JSONObject(new String(readLimited(file, (int) MAX_BUNDLE), StandardCharsets.UTF_8));
    }
    private static boolean isDirectFullDeviceConfig(String content) {
        try {
            JSONObject root = new JSONObject(content); JSONArray inbounds = root.optJSONArray("inbounds"); boolean tun = false;
            if (inbounds != null) for (int i=0;i<inbounds.length();i++){JSONObject inbound=inbounds.optJSONObject(i);if(inbound!=null&&"tun".equals(inbound.optString("type"))&&inbound.optBoolean("auto_route",false))tun=true;}
            if(!tun)return false; JSONArray outbounds=root.optJSONArray("outbounds");
            if(outbounds!=null)for(int i=0;i<outbounds.length();i++){JSONObject outbound=outbounds.optJSONObject(i);if(outbound==null)continue;String server=outbound.optString("server","").trim().toLowerCase(Locale.ROOT);if("127.0.0.1".equals(server)||"::1".equals(server)||"localhost".equals(server))return false;}
            return true;
        } catch(Exception invalid){return false;}
    }
    private static boolean safeToken(String value){return value!=null&&value.matches("[A-Za-z0-9._-]{1,96}")&&!value.equals(".")&&!value.equals("..")&&!value.contains("..");}
    private static boolean safeFileName(String value){return value!=null&&value.matches("[A-Za-z0-9._-]{1,128}")&&!value.equals(".")&&!value.equals("..")&&!value.contains("..");}
    private static byte[] readLimited(File file,int max)throws Exception{try(FileInputStream input=new FileInputStream(file);ByteArrayOutputStream output=new ByteArrayOutputStream()){byte[] buffer=new byte[8192];int total=0,read;while((read=input.read(buffer))!=-1){total+=read;if(total>max)throw new IllegalStateException("File exceeds safety limit.");output.write(buffer,0,read);}return output.toByteArray();}}
    private static void writeFile(File file,byte[] data)throws Exception{try(FileOutputStream output=new FileOutputStream(file,false)){output.write(data);output.getFD().sync();}}
    private static String randomHex(int bytes){byte[] raw=new byte[bytes];RANDOM.nextBytes(raw);StringBuilder out=new StringBuilder(bytes*2);for(byte b:raw)out.append(String.format(Locale.ROOT,"%02x",b&0xff));return out.toString();}
    private static void cleanupOldSessions(File root){File[] children=root.listFiles();if(children==null)return;long cutoff=System.currentTimeMillis()-24L*60L*60L*1000L;for(File child:children)if(child.isDirectory()&&child.lastModified()<cutoff)deleteTree(child);}
    static void deleteTree(File file){if(file==null)return;File[] children=file.listFiles();if(children!=null)for(File child:children)deleteTree(child);file.delete();}
}

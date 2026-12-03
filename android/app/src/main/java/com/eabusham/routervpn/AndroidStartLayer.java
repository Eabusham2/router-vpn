package com.eabusham.routervpn;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;
import io.nekohasekai.libbox.Libbox;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Composes the optional authenticated AI-Board-VPN Start Layer into Android's
 * native Libbox raw-mode graph. Security is real Shadowsocks 2022 AES-256-GCM.
 * Optional XOR only whitens the already-authenticated ciphertext through the
 * VpnService-owned protected local relay; it is never counted as encryption.
 */
final class AndroidStartLayer {
    static final String OFF = "off";
    static final String AES = "aes-256-gcm";
    static final String AES_XOR = "aes-256-gcm+xor-whitening";
    static final String AES_METHOD = "2022-blake3-aes-256-gcm";
    static final String AES_TAG = "start-layer-aes";
    private static final String WHITENING_LABEL = "router-vpn-xor-whitening-v1\u0000";

    static final class RelayPlan {
        final String targetHost; final int targetPort;
        private final byte[] key;
        RelayPlan(String targetHost, int targetPort, byte[] key) { this.targetHost = targetHost; this.targetPort=targetPort; this.key = Arrays.copyOf(key, key.length); }
        JSONObject metadata() throws Exception {
            return new JSONObject()
                    .put("version", 1)
                    .put("listen_port", AndroidStartLayerRelay.LISTEN_PORT)
                    .put("target_host", targetHost)
                    .put("target_port", targetPort)
                    .put("key_b64", Base64.encodeToString(key, Base64.NO_WRAP));
        }
        void clear() { Arrays.fill(key, (byte) 0); }
    }

    private static final Set<String> SUPPORTED = new HashSet<>(Arrays.asList(
            "wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "ss-v2ray", "hysteria2", "naive-h2", "naive-h3", "reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg"));

    static String selectedMode(JSONObject bundle) throws Exception {
        JSONObject profile = selectedRouterProfile(bundle);
        Object raw = profile.opt("start_layer");
        if (raw != null && !(raw instanceof String)) throw new IllegalStateException("Start Layer policy must be a string.");
        return normalize(raw == null ? OFF : (String) raw);
    }

    static int capturedPort(JSONObject profile) throws Exception {
        Object value=profile.opt("start_layer_port");
        if(value==null)return AndroidStartLayerRelay.SERVER_PORT;
        if(!"router-vpn".equals(profile.optString("node_kind","router-vpn"))||profile.has("external")||!(value instanceof Number))throw new IllegalArgumentException("Start Layer listener port requires its captured Router node.");
        Number port=(Number)value;
        if(port.doubleValue()!=port.intValue()||port.intValue()!=0&&(port.intValue()<1024||port.intValue()>65535))throw new IllegalArgumentException("Start Layer listener port must be 1024–65535.");
        return port.intValue()==0?AndroidStartLayerRelay.SERVER_PORT:port.intValue();
    }

    static void capturePort(JSONObject policy,JSONObject profile) throws Exception {
        int port=capturedPort(profile);
        if(profile.has("start_layer_port")&&profile.getInt("start_layer_port")!=0)policy.put("start_layer_port",port);
    }

    static boolean supportsRawMode(String modeId) {
        return modeId != null && SUPPORTED.contains(modeId.trim().toLowerCase(Locale.ROOT));
    }

    static String nativeCapabilityReason(JSONObject bundle, String modeId) {
        try {
            String start = selectedMode(bundle);
            if (OFF.equals(start)) return "";
            if (!supportsRawMode(modeId)) return modeId + " has no proved Android Start Layer composition path.";
            return "";
        } catch (Exception error) {
            String message = error.getMessage();
            return message == null || message.trim().isEmpty() ? "Invalid Android Start Layer preference." : message.trim();
        }
    }

    /** Validate the original configured receiver before deriving a launch graph. */
    static boolean validateSSService(JSONObject bundle) throws Exception {
        JSONObject profiles = bundle.optJSONObject("profiles");
        JSONObject source = profiles == null ? null : profiles.optJSONObject("shadowsocks");
        if (source == null || !source.has("routervpn-ss-service.json")) return false;
        JSONObject selected = selectedRouterProfile(bundle);
        String node = AndroidNodeStore.stableNodeIdentity(bundle);
        if (!node.matches("[0-9a-f]{64}") || !(selected.get("node_proof_id") instanceof String)
                || !node.equals(selected.getString("node_proof_id"))) {
            throw new IllegalStateException("Configured SS source lost its original paired node.");
        }
        // Passive authority validation permits an original hostname; actual
        // physical resolution remains in the existing owned transport path.
        if (!Libbox.routerValidateSSService(source.toString(), node)) {
            throw new IllegalStateException("Configured SS source failed original node validation.");
        }
        return true;
    }

    static RelayPlan apply(JSONObject bundle, JSONObject targetConfig, String modeId) throws Exception {
        validateSSService(bundle);
        String start = selectedMode(bundle);
        if (AndroidNativeMAXProfile.isMode(modeId)) throw new IllegalStateException("Complete MAX must own its Start Layer in the shared compiler.");
        if (OFF.equals(start)) return null;
        String mode = modeId == null ? "" : modeId.trim().toLowerCase(Locale.ROOT);
        if (!SUPPORTED.contains(mode)) {
            throw new IllegalStateException(mode + " does not have a proved Android Start Layer composition path.");
        }
        if (!AES.equals(start) && !AES_XOR.equals(start)) throw new IllegalStateException("Unsupported Android Start Layer: " + start);
        boolean xor = AES_XOR.equals(start);
        if ("wg".equals(mode) || "awg2-fast".equals(mode) || "awg2-strong".equals(mode) || "wg-pq".equals(mode) || "awg2-pq".equals(mode) || "ss-v2ray".equals(mode) || nativeXray(mode)) {
            JSONObject profile = selectedRouterProfile(bundle);
            JSONObject profiles = bundle.getJSONObject("profiles");
            JSONObject originalAES = profiles.getJSONObject("shadowsocks");
            JSONObject candidate = profiles.optJSONObject(mode);
            String encoded = nativeXray(mode) && candidate != null && candidate.has("start-layer-source.json")
                    ? candidate.getString("start-layer-source.json") : originalAES.getString("sing-box.json");
            if (encoded.isEmpty() || encoded.length() > 6 * 1024 * 1024) throw new IllegalStateException("Native Start Layer source exceeds the safety bound.");
            byte[] source = Base64.decode(encoded, Base64.DEFAULT);
            if (source.length == 0 || source.length > 4 * 1024 * 1024 || !Base64.encodeToString(source, Base64.NO_WRAP).equals(encoded)) {
                throw new IllegalStateException("Native Start Layer requires the exact generated AES profile encoding.");
            }
            String sourceText = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(source)).toString();
            if (nativeXray(mode) && candidate != null && candidate.has("start-layer-source.json")
                    && !Libbox.routerValidateResolvedSSSource(exactNativeAsset(originalAES,"sing-box.json"), sourceText)) {
                throw new IllegalStateException("Resolved AES source lost its original candidate owner.");
            }
            JSONObject policy = new JSONObject().put("mode", start).put("raw_mode", mode)
                    .put("node_kind", "router-vpn").put("router_api", profile.getString("router_api"));
            capturePort(policy,profile);
            String composed;
            if (nativeXray(mode)) {
                String original = exactNativeAsset(profiles.getJSONObject(mode), "xray.json");
                composed = Libbox.routerComposeXrayStartLayer(mode, targetConfig.toString(), original, sourceText, policy.toString());
            } else if ("ss-v2ray".equals(mode)) {
                String helper = exactNativeAsset(profiles.getJSONObject(mode), "sslocal.json");
                composed = Libbox.routerComposeSIP003StartLayer(targetConfig.toString(), helper, sourceText, policy.toString());
            } else {
                composed = Libbox.routerComposeNativeBaseStartLayer(targetConfig.toString(), sourceText, policy.toString());
            }
            if (composed == null || composed.isEmpty() || composed.getBytes(StandardCharsets.UTF_8).length > 4 * 1024 * 1024) {
                throw new IllegalStateException("Native Start Layer did not return a bounded graph.");
            }
            JSONObject verified = new JSONObject(composed);
            JSONArray endpoints = ("ss-v2ray".equals(mode) || nativeXray(mode)) ? null : verified.getJSONArray("endpoints");
            JSONArray routes = verified.getJSONArray("outbounds");
            // Publish only after the shared compiler validates the complete graph.
            // DNS, routing, MTU, authentication and the original bundle stay owned.
            if (endpoints != null) targetConfig.put("endpoints", endpoints);
            targetConfig.put("outbounds", routes);
            return null; // Native encrypted outbound owns UDP; no second relay/VPN.
        }

        JSONArray outbounds = targetConfig.optJSONArray("outbounds");
        if (outbounds == null) throw new IllegalStateException(mode + " has no Libbox outbounds.");
        if ("shadowsocks".equals(mode)) {
            JSONObject ss = exactlyOneType(outbounds, "shadowsocks", "selected Shadowsocks mode");
            requireAESOutbound(ss);
            if (!xor) return null;
            RelayPlan plan = relayPlan(ss,capturedPort(selectedRouterProfile(bundle)));
            ss.put("server", "127.0.0.1");
            ss.put("server_port", AndroidStartLayerRelay.LISTEN_PORT);
            return plan;
        }

        JSONObject profiles = bundle.optJSONObject("profiles");
        JSONObject ssProfile = profiles == null ? null : profiles.optJSONObject("shadowsocks");
        if (ssProfile == null) throw new IllegalStateException("Generated Shadowsocks 2022 profile is missing for Android Start Layer.");
        String encoded = ssProfile.optString("sing-box.json", "").trim();
        if (encoded.isEmpty()) throw new IllegalStateException("Generated Shadowsocks 2022 config is missing for Android Start Layer.");
        byte[] raw;
        try { raw = Base64.decode(encoded, Base64.DEFAULT); }
        catch (IllegalArgumentException invalid) { throw new IllegalStateException("Generated Shadowsocks 2022 config is not valid base64.", invalid); }
        if (raw.length == 0 || raw.length > 4 * 1024 * 1024) throw new IllegalStateException("Generated Shadowsocks 2022 config size is invalid.");
        JSONObject ssDoc = new JSONObject(new String(raw, StandardCharsets.UTF_8));
        JSONArray ssOutbounds = ssDoc.optJSONArray("outbounds");
        if (ssOutbounds == null) throw new IllegalStateException("Generated Shadowsocks 2022 config has no outbounds.");
        JSONObject aes = new JSONObject(exactlyOneType(ssOutbounds, "shadowsocks", "generated Shadowsocks profile").toString());
        requireAESOutbound(aes);
        RelayPlan relay = xor ? relayPlan(aes,capturedPort(selectedRouterProfile(bundle))) : null;
        aes.put("tag", AES_TAG);
        if (xor) {
            aes.put("server", "127.0.0.1");
            aes.put("server_port", AndroidStartLayerRelay.LISTEN_PORT);
        }

        JSONObject inner = exactlyOneTag(outbounds, "proxy", mode);
        String detour = inner.optString("detour", "").trim();
        if (!detour.isEmpty()) throw new IllegalStateException(mode + " proxy outbound already owns a detour; Start Layer will not overwrite it.");
        inner.put("server", "127.0.0.1");
        inner.put("detour", AES_TAG);
        outbounds.put(aes);
        return relay;
    }

    static boolean nativeXray(String mode) {
        return Arrays.asList("reality-vision", "reality-pq-vision", "reality-xhttp", "split", "max").contains(mode);
    }

    static String exactNativeAsset(JSONObject profile, String name) throws Exception {
        String encoded = profile.getString(name);
        if (encoded.isEmpty() || encoded.length() > 6 * 1024 * 1024) throw new IllegalStateException("Native helper configuration exceeds its bound.");
        byte[] raw = Base64.decode(encoded, Base64.DEFAULT);
        if (raw.length == 0 || raw.length > 4 * 1024 * 1024 || !Base64.encodeToString(raw, Base64.NO_WRAP).equals(encoded)) {
            throw new IllegalStateException("Native helper configuration is not exact base64.");
        }
        return StandardCharsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(raw)).toString();
    }

    private static RelayPlan relayPlan(JSONObject outbound,int port) throws Exception {
        String host = outbound.optString("server", "").trim();
        if (host.isEmpty() || host.length() > 253 || host.contains("\n") || host.contains("\r") || host.indexOf('\u0000') >= 0 || host.contains("/") || host.contains("@")) {
            throw new IllegalStateException("Android Start Layer relay target host is unsafe.");
        }
        if ("127.0.0.1".equals(host) || "::1".equals(host) || "localhost".equalsIgnoreCase(host)) {
            throw new IllegalStateException("Android Start Layer relay target cannot already be loopback.");
        }
        String password = outbound.optString("password", "");
        if (password.length() < 16 || password.indexOf('\u0000') >= 0) throw new IllegalStateException("Android Start Layer AES password is missing or too short.");
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key = sha.digest((WHITENING_LABEL + password).getBytes(StandardCharsets.UTF_8));
        try { return new RelayPlan(host, port, key); }
        finally { Arrays.fill(key, (byte) 0); }
    }

    private static JSONObject selectedRouterProfile(JSONObject bundle) throws Exception {
        return requireHome(AndroidProfileSelection.selectedRouterProfile(bundle));
    }

    private static JSONObject requireHome(JSONObject profile) throws Exception {
        if (profile == null) throw new IllegalStateException("AI-Board-VPN profile is missing.");
        String kind = profile.optString("node_kind", "router-vpn").trim().toLowerCase(Locale.ROOT);
        if (kind.isEmpty()) kind = "router-vpn";
        if (!"router-vpn".equals(kind)) throw new IllegalStateException("Start Layer is owned by AI-Board-VPN home-node profiles; external nodes keep their own transport security.");
        return profile;
    }

    private static JSONObject exactlyOneType(JSONArray values, String type, String label) throws Exception {
        JSONObject found = null;
        int matches = 0;
        for (int i = 0; i < values.length(); i++) {
            JSONObject value = values.optJSONObject(i);
            if (value != null && type.equalsIgnoreCase(value.optString("type", "").trim())) {
                found = value; matches++;
            }
        }
        if (matches != 1) throw new IllegalStateException(label + " must contain exactly one " + type + " outbound.");
        return found;
    }

    private static JSONObject exactlyOneTag(JSONArray values, String tag, String label) throws Exception {
        JSONObject found = null;
        int matches = 0;
        for (int i = 0; i < values.length(); i++) {
            JSONObject value = values.optJSONObject(i);
            if (value != null && tag.equals(value.optString("tag", "").trim())) { found = value; matches++; }
        }
        if (matches != 1) throw new IllegalStateException(label + " must expose exactly one " + tag + " outbound for Start Layer composition.");
        return found;
    }

    private static void requireAESOutbound(JSONObject outbound) throws Exception {
        String method = outbound.optString("method", "").trim().toLowerCase(Locale.ROOT);
        String password = outbound.optString("password", "");
        if (!AES_METHOD.equals(method) || password.isEmpty()) {
            throw new IllegalStateException("Start Layer requires authenticated Shadowsocks 2022 BLAKE3 AES-256-GCM.");
        }
        String server = outbound.optString("server", "").trim();
        int port = outbound.optInt("server_port", 0);
        if (server.isEmpty() || port < 1 || port > 65535) throw new IllegalStateException("Start Layer AES outbound has an invalid server/port.");
    }

    private static String normalize(String value) {
        String raw = value == null ? "" : value.trim().toLowerCase(Locale.ROOT).replace('_', '-').replace(" ", "");
        if (raw.isEmpty() || "off".equals(raw) || "none".equals(raw) || "disabled".equals(raw)) return OFF;
        if ("aes".equals(raw) || "aes256".equals(raw) || "aes-256".equals(raw) || "aes-gcm".equals(raw) || "aes256-gcm".equals(raw) || AES.equals(raw)) return AES;
        if ("aes+xor".equals(raw) || "xor+aes".equals(raw) || "aes-256-gcm+xor".equals(raw) || "xor+aes-256-gcm".equals(raw) || AES_XOR.equals(raw)) return AES_XOR;
        if ("xor".equals(raw) || "xor-only".equals(raw) || "xor-whitening".equals(raw)) throw new IllegalArgumentException("XOR whitening is obfuscation only and requires authenticated AES-256-GCM.");
        throw new IllegalArgumentException("Unsupported Start Layer " + raw + ".");
    }

    private AndroidStartLayer() {}
}

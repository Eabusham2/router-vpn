package com.eabusham.routervpn;

import android.content.SharedPreferences;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/** One checked publication for CUSTOM choices plus the selected mode. */
final class AndroidCustomPresetCommit {
    static final String PRESETS = "custom_presets", MODE = "mode";
    static final int MAX_PRESETS = 64, MAX_BYTES = 512 * 1024;

    static final class Snapshot {
        final SharedPreferences prefs;
        final String presets, mode;
        final boolean hadPresets, hadMode;
        Snapshot(SharedPreferences prefs) {
            this.prefs = Objects.requireNonNull(prefs);
            hadPresets = prefs.contains(PRESETS);
            hadMode = prefs.contains(MODE);
            presets = prefs.getString(PRESETS, "[]");
            mode = prefs.getString(MODE, "smart-auto");
            if (presets == null || mode == null || presets.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES)
                throw new IllegalStateException("CUSTOM preference store is invalid or exceeds its size limit.");
        }
    }

    static boolean validName(String value) {
        if (value == null || value.isEmpty() || !value.equals(value.trim()) ||
                value.codePointCount(0, value.length()) > 64) return false;
        for (int i = 0; i < value.length();) {
            int cp = value.codePointAt(i);
            if (Character.isISOControl(cp) || cp == ':' || cp == '[' || cp == ']' ||
                    (cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE)) return false;
            i += Character.charCount(cp);
        }
        return true;
    }

    static java.util.List<String> editableLayers(java.util.List<String> catalog, java.util.List<String> saved) {
        java.util.LinkedHashSet<String> values = new java.util.LinkedHashSet<>(catalog);
        values.addAll(saved);
        return new java.util.ArrayList<>(values);
    }

    static final java.util.List<String> TRANSPORT_MODES = java.util.Collections.unmodifiableList(java.util.Arrays.asList(
            "wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2",
            "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "ss-v2ray",
            "split", "max", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg"));

    /** Ordered complete units. Repeated proxies remain separate occurrences. */
    static java.util.List<String> transports(org.json.JSONArray input) throws Exception {
        if (input == null || input.length() < 1 || input.length() > 8)
            throw new IllegalArgumentException("CUSTOM requires 1–8 ordered complete transports.");
        java.util.List<String> result = new java.util.ArrayList<>();
        for (int i = 0; i < input.length(); i++) {
            Object raw = input.get(i);
            if (!(raw instanceof String) || !TRANSPORT_MODES.contains(raw))
                throw new IllegalArgumentException("CUSTOM contains an unknown complete transport.");
            result.add((String) raw);
        }
        return result;
    }

    static java.util.List<String> selectedTransports(SharedPreferences prefs, String mode) throws Exception {
        if (mode == null || !mode.startsWith("custom:")) return java.util.Collections.emptyList();
        String name = mode.substring(7);
        org.json.JSONArray presets = new org.json.JSONArray(prefs.getString(PRESETS, "[]"));
        org.json.JSONObject found = null;
        for (int i = 0; i < presets.length(); i++) {
            org.json.JSONObject row = presets.getJSONObject(i);
            if (!name.equals(row.getString("name"))) continue;
            if (found != null) throw new IllegalStateException("The selected CUSTOM preset is ambiguous.");
            found = row;
        }
        if (found == null || !found.has("transports")) return java.util.Collections.emptyList();
        if (found.has("layers")) throw new IllegalStateException("CUSTOM transports and legacy layers cannot be combined.");
        return transports(found.getJSONArray("transports"));
    }

    static boolean orderedForMode(org.json.JSONObject profile, String requested, String lastRaw) throws Exception {
        boolean explicit="custom".equals(requested), last="last".equals(requested)&&"custom".equals(lastRaw);
        if(!profile.has("custom_transports")){
            if(explicit||last)throw new IllegalStateException("The requested CUSTOM runtime has no captured ordered source.");
            return false;
        }
        if(!"router-vpn".equals(profile.optString("node_kind","router-vpn"))||profile.has("external")||profile.has("custom_layers")
                ||profile.has("multihop_enabled")&&!(profile.get("multihop_enabled") instanceof Boolean)||profile.optBoolean("multihop_enabled",false))
            throw new IllegalStateException("Ordered CUSTOM requires one Router node with multihop disabled and no legacy layer selection.");
        transports(profile.getJSONArray("custom_transports"));
        if(!explicit&&!last)throw new IllegalStateException("Requested "+requested+" cannot use the saved ordered CUSTOM source. Select that mode while disconnected before connecting.");
        return true;
    }

    static String files(org.json.JSONObject root, org.json.JSONObject profile) throws Exception {
        if (!"router-vpn".equals(profile.optString("node_kind", "router-vpn")) || profile.has("external")
                || profile.has("custom_layers") || profile.optBoolean("multihop_enabled", false))
            throw new IllegalArgumentException("Ordered CUSTOM requires one Router node and no legacy layer selection.");
        java.util.List<String> order = transports(profile.getJSONArray("custom_transports"));
        org.json.JSONObject assets = root.getJSONObject("profiles");
        org.json.JSONArray units = new org.json.JSONArray();
        for (String mode : order) {
            org.json.JSONObject original = assets.getJSONObject(mode);
            if (original.length() == 0) throw new IllegalArgumentException("CUSTOM transport assets are missing: " + mode);
            units.put(new org.json.JSONObject().put("mode", mode).put("files", original.toString()));
        }
        byte[] envelope = new org.json.JSONObject().put("schema", 1).put("units", units).toString().getBytes(StandardCharsets.UTF_8);
        if (envelope.length > 32 * 1024 * 1024) throw new IllegalArgumentException("CUSTOM assets exceed the private capture limit.");
        return new org.json.JSONObject().put("custom.json", android.util.Base64.encodeToString(envelope, android.util.Base64.NO_WRAP)).toString();
    }

    static AndroidNodeStore.Node temporaryNode(android.content.Context context, AndroidNodeStore.Node original, java.util.List<String> order) throws Exception {
        if(original==null)throw new IllegalArgumentException("Choose the original Router node.");
        byte[] bytes=AndroidPrivateFileStore.read(original.file,AndroidNodeStore.MAX_BUNDLE);
        org.json.JSONObject root=new org.json.JSONObject(AndroidTorProfile.strictText(bytes));
        org.json.JSONObject profile=AndroidProfileSelection.selectedRouterProfile(root);
        profile.remove("custom_layers");profile.remove("custom_transports");
        if(order!=null&&!order.isEmpty()){
            profile.put("custom_transports",new org.json.JSONArray(transports(new org.json.JSONArray(order))));compile(root);
        }
        if(!java.util.Arrays.equals(bytes,AndroidPrivateFileStore.read(original.file,AndroidNodeStore.MAX_BUNDLE)))throw new IllegalStateException("The selected test node changed during capture.");
        java.io.File directory=new java.io.File(new java.io.File(context.getFilesDir(),"speed-lab-sources"),java.util.UUID.randomUUID().toString().replace("-",""));
        java.io.File file=new java.io.File(directory,original.id+".json");
        AndroidPrivateFileStore.write(file,root.toString().getBytes(StandardCharsets.UTF_8),AndroidNodeStore.MAX_BUNDLE);
        return new AndroidNodeStore.Node(original.id,original.name,original.endpoint,file);
    }

    static String compile(org.json.JSONObject root) throws Exception {
        org.json.JSONObject profile = new org.json.JSONObject(AndroidProfileSelection.selectedRouterProfile(root).toString());
        if(!"router-vpn".equals(profile.optString("node_kind","router-vpn"))||profile.has("external"))throw new IllegalArgumentException("Ordered CUSTOM is owned by a Router node.");
        profile.put("node_kind", "router-vpn").put("node_proof_id", AndroidNodeStore.stableNodeIdentity(root));
        String captured = files(root, profile);
        String start = AndroidStartLayer.OFF.equals(AndroidStartLayer.selectedMode(root)) ? "" : root.getJSONObject("profiles").getJSONObject("shadowsocks").toString();
        String bootstrap = profile.has("dns_bootstrap") ? profile.getJSONObject("dns_bootstrap").toString() : "";
        String config = io.nekohasekai.libbox.Libbox.routerCustomNodeConfig(captured, profile.toString(), start, bootstrap);
        if (config == null || config.isEmpty() || config.getBytes(StandardCharsets.UTF_8).length > 4 * 1024 * 1024)
            throw new IllegalArgumentException("CUSTOM compiler returned no bounded tunnel graph.");
        return config;
    }

    static Snapshot snapshot(SharedPreferences prefs) {
        synchronized (prefs) { return new Snapshot(prefs); }
    }

    private static void requireIdle(BooleanSupplier idle) {
        if (idle == null || !idle.getAsBoolean())
            throw new IllegalStateException("VPN state changed; disconnect/finish before saving CUSTOM presets.");
    }

    /** Callers validate every JSON row before this point. A failed commit may
     * still update Android's in-memory preferences, so restore both prior keys
     * and verify that restoration separately. No failure authorizes Connect. */
    static void publish(Snapshot before, String presets, String mode, BooleanSupplier idle) {
        if (before == null || presets == null || mode == null ||
                presets.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES ||
                mode.isEmpty() || mode.length() > 256)
            throw new IllegalArgumentException("Invalid CUSTOM publication.");
        synchronized (before.prefs) {
            requireIdle(idle);
            SharedPreferences prefs = before.prefs;
            if (!Objects.equals(before.presets, prefs.getString(PRESETS, "[]")) ||
                    !Objects.equals(before.mode, prefs.getString(MODE, "smart-auto")) ||
                    before.hadPresets != prefs.contains(PRESETS) || before.hadMode != prefs.contains(MODE))
                throw new IllegalStateException("CUSTOM preferences changed; reopen the preset before saving.");
            RuntimeException failure;
            try {
                if (prefs.edit().putString(PRESETS, presets).putString(MODE, mode).commit()) return;
                failure = new IllegalStateException("Could not persist CUSTOM choices and selected mode.");
            } catch (RuntimeException error) { failure = error; }
            try {
                SharedPreferences.Editor restore = prefs.edit();
                if (before.hadPresets) restore.putString(PRESETS, before.presets); else restore.remove(PRESETS);
                if (before.hadMode) restore.putString(MODE, before.mode); else restore.remove(MODE);
                if (!restore.commit() || !Objects.equals(before.presets, prefs.getString(PRESETS, "[]")) ||
                        !Objects.equals(before.mode, prefs.getString(MODE, "smart-auto")) ||
                        before.hadPresets != prefs.contains(PRESETS) || before.hadMode != prefs.contains(MODE))
                    throw new IllegalStateException("CUSTOM rollback could not be confirmed.");
            } catch (RuntimeException rollback) {
                IllegalStateException combined = new IllegalStateException("CUSTOM save failed and rollback was incomplete; no connection was started.", failure);
                combined.addSuppressed(rollback);
                throw combined;
            }
            throw new IllegalStateException("CUSTOM save failed; prior choices were restored. No connection was started.", failure);
        }
    }
}

package com.eabusham.routervpn;

import android.content.Context;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.RouterMultihop;
import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/** One imported entry and one independently paired final node in the owned VPN service. */
final class AndroidImportedRouterPath {
    static final String SESSION_FILE = "routervpn-imported-router.json";
    static final int MAX_INPUT = 24 * 1024 * 1024;
    private static final String[] INPUT_KEYS = {"entry_config", "entry_capture", "exit_mode", "exit_files",
            "exit_profile", "exit_start", "dns_bootstrap", "source_sha256"};

    static boolean xrayFinal(String mode) {
        return "reality-vision".equals(mode) || "reality-pq-vision".equals(mode) || "reality-xhttp".equals(mode);
    }

    static boolean supports(String entryProtocol, String finalMode) {
        return Libbox.routerImportedEntryFinalMode(AndroidExternalPolicy.protocol(entryProtocol), finalMode);
    }

    /** Only offer modes whose actual captured pair compiles. Keep original picker order and labels. */
    static List<NativeSingBoxController.ModeInfo> finalModes(AndroidStandardExitStore.Entry entry, JSONObject bundle) {
        String[][] choices = {
                {"shadowsocks","Shadowsocks"}, {"hysteria2","Hysteria2"}, {"wg","WireGuard"},
                {"awg2-fast","AmneziaWG Fast"}, {"awg2-strong","AmneziaWG Strong"},
                {"reality-vision","REALITY Vision"}, {"reality-pq-vision","PQ REALITY Vision"},
                {"reality-xhttp","REALITY XHTTP"}, {"naive-h2","Naive HTTP/2"}, {"naive-h3","Naive HTTP/3"},
                {"ss-v2ray","Shadowsocks + WebSocket / Hysteria2"}, {"split","Split TLS / QUIC"}, {"max","MAX TLS / QUIC"},
                {"wg-pq","WireGuard + Rosenpass PQ"}, {"awg2-pq","AmneziaWG + Rosenpass PQ"},
                {"max-tls-wg","MAX TLS — WG + PQ"}, {"max-tls-awg","MAX TLS — AWG + PQ"},
                {"max-quic-wg","MAX QUIC — WG + PQ"}, {"max-quic-awg","MAX QUIC — AWG + PQ"}
        };
        List<NativeSingBoxController.ModeInfo> result = new ArrayList<>();
        if (bundle == null || entry == null) return result;
        JSONObject profiles = bundle.optJSONObject("profiles");
        if (profiles == null) return result;
        for (String[] choice : choices) {
            if (!profiles.has(choice[0]) || !supports(entry.protocol, choice[0])) continue;
            try {
                compile(entry, bundle, choice[0], "local");
                result.add(new NativeSingBoxController.ModeInfo(choice[0], choice[1]));
            } catch (Exception unavailable) {
                // An incomplete source for one transport cannot certify or exclude another.
            }
        }
        return result;
    }

    static void requireEntry(AndroidStandardExitStore.Entry entry) throws Exception {
        if (entry == null || !Arrays.asList("shadowsocks", "hysteria2", "wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "openvpn").contains(AndroidExternalPolicy.protocol(entry.protocol))
                || "shadowsocks".equals(entry.protocol) && !Arrays.asList("2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305").contains(entry.method)) {
            throw new IllegalArgumentException("This imported entry path requires Shadowsocks 2022, Hysteria2, WireGuard, AmneziaWG, SOCKS5, OpenVPN or an HTTP/HTTPS CONNECT entry with a compatible captured final service.");
        }
        AndroidStandardExitStore.validate(entry);
    }

    static AndroidMultihopController.Source captureSource(Context context, AndroidStandardExitStore.Entry entry) throws Exception {
        requireEntry(entry);
        final Context owner = context.getApplicationContext();
        final String id = entry.id, original = AndroidStandardExitStore.snapshot(AndroidStandardExitStore.copy(entry));
        return new AndroidMultihopController.Source(id, entry.name, original.getBytes(StandardCharsets.UTF_8), () -> {
            if (!original.equals(AndroidStandardExitStore.snapshot(AndroidStandardExitStore.capturedEntry(owner,id)))) {
                throw new IllegalStateException("The original imported multihop entry changed.");
            }
        });
    }

    static AndroidStandardExitStore.Entry entry(Context context, AndroidMultihopController.Source source) throws Exception {
        if (source == null || !source.imported()) throw new IllegalStateException("The original imported entry is unavailable.");
        source.require(null);
        AndroidStandardExitStore.Entry result = AndroidStandardExitStore.capturedEntry(context,source.importedId);
        if (!source.digest.equals(AndroidTorProfile.digest(AndroidStandardExitStore.snapshot(result).getBytes(StandardCharsets.UTF_8)))) {
            throw new IllegalStateException("The imported entry changed during source capture.");
        }
        source.require(null);
        return result;
    }

    static JSONObject finalBundle(File file) throws Exception {
        String original=AndroidTorProfile.strictText(AndroidPrivateFileStore.read(file, AndroidNodeStore.MAX_BUNDLE));
        Libbox.routerValidatePrivateNodeJSON(original);
        JSONObject bundle = new JSONObject(original);
        AndroidNodeStore.validateBundle(bundle);
        JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
        String identity = AndroidNodeStore.stableNodeIdentity(bundle);
        if (!identity.matches("[0-9a-f]{64}") || !pairedKind(profile)
                || !identity.equals(profile.optString("node_proof_id"))) {
            throw new IllegalStateException("The final node lost its independently paired identity.");
        }
        return bundle;
    }

    private static boolean pairedKind(JSONObject profile)throws Exception{
        if(!profile.has("node_kind"))return true;
        Object kind=profile.get("node_kind");
        return kind instanceof String&&(((String)kind).isEmpty()||"router-vpn".equals(kind));
    }

    static final class Compiled {
        final String input, config, metadata, mtu, source;
        Compiled(JSONObject input) throws Exception {
            RouterMultihop owner = create(input);
            try {
                config = owner.config(); metadata = owner.metadata(); mtu = owner.mtuProfile(); source = owner.sourceSHA256();
                if (config == null || config.isEmpty() || config.getBytes(StandardCharsets.UTF_8).length > 4 * 1024 * 1024
                        || metadata == null || metadata.isEmpty() || metadata.getBytes(StandardCharsets.UTF_8).length > 16384
                        || mtu == null || mtu.isEmpty() || mtu.getBytes(StandardCharsets.UTF_8).length > 256 * 1024
                        || source == null || !source.matches("[0-9a-f]{64}")) {
                    throw new IllegalStateException("The imported-entry compiler returned an incomplete captured path.");
                }
                JSONObject selected = new JSONObject(metadata);
                String entryMode = new JSONObject(input.getString("entry_capture")).getString("protocol");
                if (!Arrays.asList("shadowsocks", "hysteria2", "wireguard", "amneziawg", "socks5", "http-connect", "https-connect", "openvpn").contains(entryMode)
                        || !"external".equals(selected.getString("entry_kind")) || !"local".equals(selected.getString("execution"))
                        || !entryMode.equals(selected.getString("entry_mode")) || !input.getString("exit_mode").equals(selected.getString("exit_mode"))
                        || !supports(entryMode, selected.getString("exit_mode"))) {
                    throw new IllegalStateException("The imported-entry compiler changed the selected path.");
                }
                if (Arrays.asList("http-connect", "https-connect").contains(entryMode)) {
                    JSONObject files = new JSONObject(input.getString("exit_files"));
                    String capability = "tcp-only";
                    if (xrayFinal(input.getString("exit_mode"))) {
                        if (!files.has("xray.json") || files.has("routervpn-ss-service.json")) {
                            throw new IllegalStateException("CONNECT lost its original REALITY transport authority.");
                        }
                        capability = "vless-stream";
                    } else if (Arrays.asList("max-tls-wg", "max-tls-awg").contains(input.getString("exit_mode"))) {
                        AndroidNativeMAXProfile.validateAssets(files, input.getString("exit_mode"));
                        capability = "max-tls-stream";
                    } else if ("naive-h2".equals(input.getString("exit_mode"))) {
                        // This capability belongs to Naive's original authenticated
                        // H2/UoT transport, never a same-node SS declaration.
                        String nativeJSON = Libbox.routerCompileProxyEntry(input.getString("exit_files"), "naive-h2");
                        if (nativeJSON == null || nativeJSON.isEmpty() || nativeJSON.getBytes(StandardCharsets.UTF_8).length > 4 * 1024 * 1024) {
                            throw new IllegalStateException("CONNECT lost its original Naive H2 transport authority.");
                        }
                        JSONObject nativeTransport = new JSONObject(nativeJSON);
                        JSONObject uot = nativeTransport.getJSONObject("udp_over_tcp");
                        if (!"naive".equals(nativeTransport.optString("type"))
                                || !"routervpn-hop-entry".equals(nativeTransport.optString("tag"))
                                || !(nativeTransport.get("quic") instanceof Boolean) || nativeTransport.getBoolean("quic")
                                || nativeTransport.has("detour") || files.has("routervpn-ss-service.json")
                                || uot.length() != 2 || !(uot.get("enabled") instanceof Boolean) || !uot.getBoolean("enabled")
                                || !(uot.get("version") instanceof Integer) || uot.getInt("version") != 2) {
                            throw new IllegalStateException("CONNECT changed its captured Naive H2 stream transport.");
                        }
                        capability = "naive-h2-stream";
                    } else if (files.has("routervpn-ss-service.json")) {
                        String node = new JSONObject(input.getString("exit_profile")).getString("node_proof_id");
                        if (!Libbox.routerValidateSSService(input.getString("exit_files"), node)) {
                            throw new IllegalStateException("CONNECT lost its captured final service authority.");
                        }
                        capability = "uot-v2";
                    }
                    if (!capability.equals(selected.optString("transport_capability"))) {
                        throw new IllegalStateException("CONNECT changed its captured transport capability.");
                    }
                }
                this.input = input.put("source_sha256", source).toString();
                if (this.input.getBytes(StandardCharsets.UTF_8).length > MAX_INPUT) throw new IllegalStateException("The captured path exceeds its private staging bound.");
            } finally { owner.close(); }
        }
    }

    static Compiled compile(AndroidStandardExitStore.Entry entry, JSONObject exit, String exitMode, String execution) throws Exception {
        requireEntry(entry);
        if (!"local".equals(execution)) throw new IllegalArgumentException("An imported entry requires Local execution.");
        if (!supports(entry.protocol, exitMode)) {
            throw new IllegalArgumentException("The imported " + AndroidExternalPolicy.protocol(entry.protocol)
                    + " entry cannot carry the selected paired final transport.");
        }
        AndroidNodeStore.validateBundle(exit);
        JSONObject profile = new JSONObject(AndroidProfileSelection.selectedRouterProfile(exit).toString());
        if(profile.optBoolean("dns_parallel"))throw new IllegalStateException("Parallel DNS requires a single Router VPN node with the Libbox TUN.");
        AndroidNativeProfilePolicy.requireQuantum(profile,exitMode);
        String identity = AndroidNodeStore.stableNodeIdentity(exit);
        if (!identity.matches("[0-9a-f]{64}") || !identity.equals(profile.optString("node_proof_id"))
                || !pairedKind(profile) || entry.id.equals(profile.getString("id"))) {
            throw new IllegalArgumentException("Choose a distinct independently paired final node.");
        }
        // Android's graph choice lives separately from the imported node's
        // historical UI preferences. Apply that validated choice to this copy;
        // preparation/restoration still retain the complete original node file.
        profile.put("multihop_execution", execution);
        // Non-SS finals take their outer Start Layer from this same paired
        // node's exact generated SS asset map, separately from the inner mode.
        String layer = AndroidStartLayer.selectedMode(exit);
        boolean embedded = AndroidNativeMAXProfile.isMode(exitMode);
        String exitStart = !embedded && !"shadowsocks".equals(exitMode) && !"off".equals(layer)
                ? exit.getJSONObject("profiles").getJSONObject("shadowsocks").toString() : "";
        AndroidExternalPolicy.Captured captured = AndroidExternalPolicy.captureImportedEntry(entry);
        JSONObject input = new JSONObject().put("schema", 1).put("entry_config", captured.source).put("entry_capture", captured.capture)
                .put("exit_mode", exitMode).put("exit_files", exit.getJSONObject("profiles").getJSONObject(exitMode).toString())
                .put("exit_profile", profile.toString()).put("exit_start", exitStart)
                .put("dns_bootstrap", profile.has("dns_bootstrap") ? profile.getJSONObject("dns_bootstrap").toString() : "");
        return new Compiled(input);
    }

    private static RouterMultihop create(JSONObject input) throws Exception {
        return Libbox.newRouterImportedEntryMultihop(input.getString("entry_config"), input.getString("entry_capture"),
                input.getString("exit_mode"), input.getString("exit_files"), input.getString("exit_profile"),
                input.getString("exit_start"), input.getString("dns_bootstrap"));
    }

    /** Recreate from original private inputs; staged labels or graph bytes grant no proof authority. */
    static RouterMultihop prepareExecution(String config, String metadata, String raw) throws Exception {
        if (raw == null || raw.isEmpty() || raw.getBytes(StandardCharsets.UTF_8).length > MAX_INPUT) {
            throw new IllegalStateException("The imported-entry session lost its captured sources.");
        }
        Libbox.routerValidatePrivateNodeJSON(raw);
        JSONObject input = new JSONObject(raw);
        if (input.length() != INPUT_KEYS.length + 1 || !(input.get("schema") instanceof Integer)
                || input.getInt("schema") != 1) throw new IllegalStateException("Invalid captured imported-entry session.");
        for (String key : INPUT_KEYS) if (!(input.get(key) instanceof String)) throw new IllegalStateException("A captured path source changed type.");
        RouterMultihop owner = create(input);
        try {
            if (!config.equals(owner.config()) || !metadata.equals(owner.metadata()) || !input.getString("source_sha256").equals(owner.sourceSHA256())) {
                throw new IllegalStateException("The staged graph differs from its original imported-entry sources.");
            }
            return owner;
        } catch (Throwable failure) { owner.close(); throw failure; }
    }

    static void requireSessionMode(String modeId, String metadata) throws Exception {
        JSONObject selected = new JSONObject(metadata);
        String mode = selected.getString("exit_mode");
        if (!supports(selected.getString("entry_mode"), mode)
                || !"external".equals(selected.getString("entry_kind"))
                || !"local".equals(selected.getString("execution"))
                || !("multihop-imported-" + mode).equals(modeId)) {
            throw new IllegalStateException("The imported session label differs from its captured final transport.");
        }
    }

    static boolean requiresProtection(String raw) throws Exception {
        JSONObject input = new JSONObject(raw);
        JSONObject first = new JSONObject(input.getString("entry_capture")).getJSONObject("profile");
        JSONObject last = new JSONObject(input.getString("exit_profile"));
        return AndroidExternalProtection.entryRequested(first) || AndroidExternalProtection.entryRequested(last);
    }

    static AndroidMultihopController.Prepared prepare(Context context, AndroidMultihopController.Source entrySource,
            File exitFile, String exitMode, String execution, AndroidMultihopController.Source expectedExit) throws Exception {
        if (entrySource == null || !entrySource.imported()) throw new IllegalStateException("The original imported entry source is missing.");
        entrySource.require(null);
        byte[] exitBytes = AndroidPrivateFileStore.read(exitFile, AndroidNodeStore.MAX_BUNDLE);
        AndroidMultihopController.Source exitSource = AndroidMultihopController.captureSource(exitFile, exitBytes);
        if (expectedExit != null && !expectedExit.same(exitSource)) throw new IllegalStateException("The original final node changed before restoration.");
        JSONObject bundle = finalBundle(exitFile);
        AndroidStandardExitStore.Entry ordinary = entry(context, entrySource);
        Compiled compiled = compile(ordinary, bundle, exitMode, execution);
        if (NativeSingBoxController.nativePQFamily(exitMode) || AndroidNativeMAXProfile.isMode(exitMode)) {
            RouterPQNative.install();
        }
        Libbox.checkConfig(compiled.config);
        entrySource.require(null); exitSource.require(exitFile);
        if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Imported-entry preparation was cancelled.");
        File root = new File(context.getFilesDir(), "layered-sessions");
        if (!root.isDirectory() && !root.mkdirs()) throw new IllegalStateException("Cannot create private session storage.");
        File[] existing = root.listFiles(File::isDirectory);
        if (existing == null || existing.length >= 32) throw new IllegalStateException("Private session storage is full or unavailable.");
        String id = UUID.randomUUID().toString().replace("-", "");
        File folder = new File(root, id);
        if (!folder.mkdir()) throw new IllegalStateException("Cannot create the owned imported-entry session.");
        try {
            AndroidPrivateFileStore.write(new File(folder, "sing-box.json"), compiled.config.getBytes(StandardCharsets.UTF_8), 4 * 1024 * 1024);
            AndroidPrivateFileStore.write(new File(folder, "routervpn-multihop.json"), compiled.metadata.getBytes(StandardCharsets.UTF_8), 16384);
            JSONObject tunnelProfile=new JSONObject(compiled.mtu);
            AndroidNativeProfilePolicy.copySplitPolicy(AndroidProfileSelection.selectedRouterProfile(bundle),tunnelProfile);
            AndroidPrivateFileStore.write(new File(folder, "routervpn-mtu.json"), tunnelProfile.toString().getBytes(StandardCharsets.UTF_8), 256 * 1024);
            AndroidPrivateFileStore.write(new File(folder, SESSION_FILE), compiled.input.getBytes(StandardCharsets.UTF_8), MAX_INPUT);
            if (AndroidKillSwitchPolicy.strictRequested(bundle) || AndroidExternalProtection.requested(ordinary.policy, true)) {
                AndroidPrivateFileStore.write(new File(folder, AndroidKillSwitchPolicy.SESSION_MARKER), new byte[]{'1', '\n'}, 2);
            }
            entrySource.require(null); exitSource.require(exitFile);
            return new AndroidMultihopController.Prepared(new NativeSingBoxController.SessionInfo(id, "multihop-imported-" + exitMode),
                    exitFile, exitMode, entrySource, exitSource);
        } catch (Throwable failure) {
            cleanupFailedPreparation(folder, failure);
            throw failure;
        }
    }

    /** Retains the exact private workspace when preparation cannot join cleanup. */
    static final class PreparationFailure extends Exception {
        final String sessionId;
        private PreparationFailure(String sessionId, Throwable original, Exception cleanup) {
            super("The original imported-entry preparation still owns private staging cleanup.", original);
            this.sessionId = sessionId;
            addSuppressed(cleanup);
        }
    }

    static void cleanupFailedPreparation(File ownedFolder, Throwable original) throws PreparationFailure {
        try { remove(ownedFolder); }
        catch (Exception cleanup) { throw new PreparationFailure(ownedFolder.getName(), original, cleanup); }
    }

    private static void remove(File file) throws java.io.IOException {
        if (file.isDirectory()) { File[] children = file.listFiles(); if (children != null) for (File child : children) remove(child); }
        if (file.exists() && !file.delete()) throw new java.io.IOException("The owned private imported-entry session still needs cleanup.");
    }
    private AndroidImportedRouterPath() {}
}

package com.eabusham.routervpn;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.net.Network;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Truthful Android Home state. Cached profile public_ip is never treated as a live exit proof. */
final class AndroidHomeSummary {
    interface Callback { void done(String message, Throwable error); }
    private static final class ExitProof {
        final String signature, address;
        final AndroidHomeStateStore.Snapshot owner;
        ExitProof(AndroidHomeStateStore.Snapshot owner, String signature, String address) {
            this.owner = owner; this.signature = signature; this.address = address;
        }
    }
    private static final AtomicReference<ExitProof> publicExit = new AtomicReference<>();

    private static final class RuntimeState {
        AndroidHomeStateStore.Snapshot owner;
        String sessionId="",phase="off", logical="", runtime="", base="", fallback="", warning="", activeNodeId="", activeEntryId="", activeExitId="";
        String activeExternalId="",activeExternalName="",activeExternalProtocol="",expectedExternalIp="";
        long pathGeneration;
        boolean connected;
    }

    private static String currentExit(Activity activity, Network vpn, RuntimeState runtime) {
        ExitProof proof = publicExit.get();
        if (proof != null && !proof.signature.equals(signature(vpn, runtime))) {
            if (proof.owner.sessionId.equals(runtime.sessionId) && proof.owner.pathGeneration == runtime.pathGeneration) return "";
            proof = null;
        }
        if (vpn == null) return "";
        String stored = AndroidHomeStateStore.actualExitForCurrentSession(activity, runtime.owner, vpn);
        return proof == null || proof.address.equals(stored) ? stored : "";
    }

    private static void publishExit(Activity activity, AndroidHomeStateStore.Snapshot owner, Network vpn, String signature, String ip) {
        RuntimeState current = runtimeState(activity);
        if (!vpn.equals(AndroidTelemetryNetwork.ownedVpn(activity)) || !signature.equals(signature(vpn, current)))
            throw new IllegalStateException("The VPN network changed before its public exit could be saved.");
        synchronized (AndroidHomeStateStore.class) {
            if (!AndroidHomeStateStore.saveActualExit(activity, owner, ip, vpn))
                throw new IllegalStateException("The VPN session or path changed before its public exit could be saved.");
            publicExit.set(new ExitProof(owner, signature, ip));
        }
    }

    static String status(Activity activity, AndroidNodeStore nodeStore, boolean externalSelected) {
        try {
            RuntimeState runtime = runtimeState(activity);
            Network vpn = AndroidTelemetryNetwork.ownedVpn(activity);
            String provedExit = currentExit(activity, vpn, runtime);
            if (runtime.logical.startsWith("external-untracked")) return "Unverified custom exit · reconnect";
            if (!runtime.connected || vpn == null) {
                if ("failed".equals(runtime.phase)) return "Connection failed · see Details";
                if ("connecting".equals(runtime.phase)) return runtime.owner.smartOptimizing ? "SMART comparing a captured path…" : "Connecting…";
                if (runtime.connected || vpn != null || "engine-up-unproven".equals(runtime.phase) || "connected".equals(runtime.phase))
                    return "VPN path unverified · see Details";
                if (!runtime.warning.isEmpty()) return "Disconnected · warning in Details";
                if (!externalSelected && nodeStore.activeId().isEmpty()) return "Choose or add a node to connect";
                return "Disconnected";
            }
            if (runtime.sessionId.isEmpty()) return "Session identity unavailable · reconnect";
            boolean external = "external".equals(runtime.logical);
            if (external) {
                if (runtime.activeExternalId.isEmpty() || (runtime.expectedExternalIp.isEmpty() && !AndroidTorProfile.isTor(runtime.activeExternalProtocol))) return "Custom exit identity unavailable · reconnect";
            } else {
                if ("multihop".equals(runtime.logical) && runtime.activeEntryId.isEmpty()) return "Entry identity unavailable · reconnect";
                proofProfile(nodeStore, runtime);
            }
            if (provedExit.isEmpty()) return "Tunnel active · public exit unverified";
            return "Connected · public exit proved" + (runtime.owner.smartOptimizing ? " · SMART comparing speed/latency" : "") + (runtime.warning.isEmpty() ? "" : " · warning in Details");
        } catch (Exception error) {
            return "Node or session unavailable · see Details";
        }
    }

    static String format(Activity activity, AndroidNodeStore nodeStore) {
        RuntimeState runtime = null;
        try {
            runtime = runtimeState(activity);
            Network vpn = AndroidTelemetryNetwork.ownedVpn(activity);
            String provedExit = currentExit(activity, vpn, runtime);
            boolean osConnected = vpn != null;
            boolean connected = runtime.connected && osConnected;
            if ("external".equals(runtime.logical)) return formatExternal(runtime,connected,osConnected,provedExit);
            if (runtime.logical.startsWith("external-untracked")) return "Node/path: Untracked custom external runtime\nActual public VPN exit: Unproven\nConnection: "+(connected?"VPN engine is UP but unified external-session identity is missing":"not connected")+"\nWarnings: Reconnect this custom exit from the AI-Board-VPN Custom Exits screen before trusting identity/proof.";

            JSONObject profile = proofProfile(nodeStore, runtime);
            String exit = connected ? (!provedExit.isEmpty() ? provedExit : "Unproven — tap Prove actual exit") : "Not connected";
            List<String> warnings = new ArrayList<>();
            if (runtime.connected && !osConnected) warnings.add("Stored runtime says connected but Android has no AI-Board-VPN-owned VPN network");
            if (connected && provedExit.isEmpty()) warnings.add("Actual public exit is not proven for this live Android VPN network");
            if (runtime.connected && !"multihop".equals(runtime.logical) && runtime.activeNodeId.isEmpty()) warnings.add("Connected session node identity is unavailable; reconnect before trusting node-specific proof");
            if ("multihop".equals(runtime.logical) && (runtime.activeEntryId.isEmpty() || runtime.activeExitId.isEmpty())) warnings.add("Multihop runtime identity is incomplete; exit proof is unavailable until the exact active graph is known");
            if (!runtime.warning.isEmpty()) warnings.add(runtime.warning);

            String dnsHost = profile.optString("dns_host", profile.optString("adguard_ipv4", ""));
            String dnsMode = profile.optString("dns_mode", "home");
            double dnsRtt = 0;
            try {
                dnsHost = AndroidNativeProfilePolicy.selectedPlainUdpDnsForProfile(profile);
                dnsRtt = AndroidDNSResolverCatalog.measuredRtt(profile, dnsHost);
            } catch (Exception unavailable) {
                // The home-node benchmark probes UDP/53 only.
            }
            int samples = profile.optInt("latency_samples", 0);
            double latency = profile.optDouble("latency_median_ms", 0);
            int mtu = profile.optInt("effective_mtu", 0);
            String mtuText = mtu > 0 ? mtu + " • " + profile.optString("effective_mtu_source", "measured") : profile.optString("mtu_policy", "default");
            String location = profile.optString("location", "").trim();
            if (location.isEmpty()) location = "Location not labeled";
            String logical = runtime.logical.isEmpty() ? runtime.runtime : runtime.logical;
            String base = runtime.base.isEmpty() ? inferredBase(runtime.runtime) : runtime.base;
            String fallback = runtime.fallback.isEmpty() ? "None" : runtime.fallback;
            String nodeLabel = profile.optString("name", profile.optString("id", "AI-Board-VPN"));
            String graphLabel = "multihop".equals(runtime.logical) && !runtime.activeEntryId.isEmpty() && !runtime.activeExitId.isEmpty()
                    ? nodeName(nodeStore, runtime.activeEntryId) + " → " + nodeName(nodeStore, runtime.activeExitId)
                    : nodeLabel;
            String proofLabel = "multihop".equals(runtime.logical) ? "active exit-node path proof" : "session node path proof";

            String connectionState = runtime.phase;
            if (connected) connectionState = provedExit.isEmpty() ? "tunnel active • public exit unverified"
                    : "connected • " + proofLabel + " and public exit verified";
            return "Node/path: " + graphLabel + " • " + location +
                    "\nPublic endpoint: " + profile.optString("endpoint", "—") +
                    "\nActual public VPN exit: " + exit +
                    "\nConnection: " + connectionState +
                    "\nLogical/runtime/base: " + empty(logical) + " • " + empty(runtime.runtime) + " • " + empty(base) +
                    "\nFallback: " + fallback +
                    "\nDNS: " + dnsMode + " • " + empty(dnsHost) + (dnsRtt > 0 ? String.format(Locale.US," • home-node UDP/53 query RTT %.2f ms",dnsRtt) : " • query RTT not measured") +
                    "\nNode latency: " + (samples > 0 ? String.format(Locale.US,"%.2f ms / %d samples",latency,samples) : "Not measured") +
                    "\nLAN access: " + (profile.optBoolean("home_lan_access", true) ? "On" : "Off") + " • Kill switch: " + AndroidKillSwitchPolicy.savedPolicy(profile) +
                    "\nEffective MTU: " + mtuText + " • IPv6: " + profile.optString("ipv6_mode", "default") +
                    "\nWarnings: " + (warnings.isEmpty() ? "None" : String.join(" | ", warnings));
        } catch (Throwable error) {
            return "Home state unavailable: " + safe(error) + (runtime != null && !runtime.warning.isEmpty()
                    ? "\nConnection: " + runtime.phase + "\nWarnings: " + runtime.warning : "");
        }
    }

    private static String formatExternal(RuntimeState runtime,boolean connected,boolean osConnected,String actual){
        List<String>warnings=new ArrayList<>();
        if(runtime.connected&&!osConnected)warnings.add("Stored external session says connected but Android has no AI-Board-VPN-owned VPN network");
        if(runtime.expectedExternalIp.isEmpty()&&!AndroidTorProfile.isTor(runtime.activeExternalProtocol))warnings.add("Expected custom-exit public IP is missing; reconnect before trusting proof");
        if(connected&&actual.isEmpty())warnings.add("Current external-session public exit is unproven");
        if(!runtime.warning.isEmpty())warnings.add(runtime.warning);
        String connectionState=runtime.phase;
        if(connected)connectionState=actual.isEmpty()?"tunnel active • public exit unverified":"connected • current public exit verified";
        return "Node/path: Custom external • "+empty(runtime.activeExternalName)+
                "\nProtocol: "+empty(runtime.activeExternalProtocol)+" • path base: "+empty(runtime.base)+
                "\nExpected public VPN exit: "+empty(runtime.expectedExternalIp)+
                "\nActual public VPN exit: "+(connected?(actual.isEmpty()?"Unproven — tap Prove actual exit":actual):"Not connected")+
                "\nConnection: "+connectionState+
                "\nWarnings: "+(warnings.isEmpty()?"None":String.join(" | ",warnings));
    }

    static void proveActualExit(Activity activity, AndroidNodeStore nodeStore, Callback callback) {
        new Thread(() -> {
            ExitProof previous = publicExit.get();
            try {
                RuntimeState runtime=runtimeState(activity);
                if("external".equals(runtime.logical)){proveExternalExit(activity,runtime,callback);return;}
                if(!runtime.connected)throw new IllegalStateException("Connect a VPN path before checking its public exit.");
                AndroidRuntimeRegistry engines=AndroidRuntimeRegistry.get(activity);
                AndroidPathProbe.PairedExit proof;
                if("node-chain".equals(runtime.logical)){
                    proof=engines.nodeChain.currentExitProof(runtime.owner);
                }else if("multihop".equals(runtime.logical)){
                    proof=engines.multihop.reproveExit(runtime.owner);
                }else{
                    if(runtime.activeNodeId.isEmpty())throw new IllegalStateException("The active paired node is unavailable.");
                    java.io.File bundle=nodeStore.file(runtime.activeNodeId);
                    proof=AndroidPathProbe.pairedExit(bundle,AndroidTelemetryNetwork.currentVpn(activity),"UP".equals(engines.singBox.getState()));
                }
                proof.network.check();
                Network vpn=proof.network.network;
                publishExit(activity,runtime.owner,vpn,signature(vpn,runtime),proof.address);
                callback.done("Public VPN exit verified for this session: "+proof.address,null);
            } catch (Throwable error) { publicExit.compareAndSet(previous, null); callback.done("Actual exit proof failed: " + safe(error), error); }
        }, "routervpn-home-exit-proof").start();
    }

    private static void proveExternalExit(Activity activity,RuntimeState before,Callback callback)throws Exception{
        if(!before.connected)throw new IllegalStateException("Custom external exit is not in a proven connected state.");
        if(before.expectedExternalIp.isEmpty())throw new IllegalStateException("Custom external exit has no expected public IP proof target.");
        Network network=AndroidTelemetryNetwork.ownedVpn(activity);if(network==null)throw new IllegalStateException("No active Android VPN network owned by AI-Board-VPN.");
        String beforeSignature=signature(network,before);String ip=fetchIP(network,before.expectedExternalIp);
        if(!AndroidNumericAddress.parse(ip).equals(AndroidNumericAddress.parse(before.expectedExternalIp)))throw new IllegalStateException("Custom exit reached "+ip+", expected "+before.expectedExternalIp+".");
        RuntimeState after=runtimeState(activity);Network afterNetwork=AndroidTelemetryNetwork.ownedVpn(activity);if(afterNetwork==null||!beforeSignature.equals(signature(afterNetwork,after)))throw new IllegalStateException("External VPN network/session/path generation changed while proving public exit; result discarded.");
        publishExit(activity,before.owner,network,beforeSignature,ip);callback.done("Actual custom public VPN exit re-proved for this live session: "+ip,null);
    }

    static void emergencyDisconnect(Activity activity, Callback callback) {
        AndroidHomeStateStore.warning(activity, "Emergency Disconnect requested; verifying every AI-Board-VPN transport stops.");
        AndroidRuntimeRegistry runtime=AndroidRuntimeRegistry.get(activity);
        publicExit.set(null);
        new Thread(() -> {
            try {
                CountDownLatch rawStops=new CountDownLatch(2);
                AtomicBoolean wgDown=new AtomicBoolean(false),awgDown=new AtomicBoolean(false);
                AtomicReference<String> rawFailure=new AtomicReference<>("");
                runtime.wireGuard.disconnectManaged((state,message,error)->{if(error==null&&state==com.wireguard.android.backend.Tunnel.State.DOWN)wgDown.set(true);else rawFailure.compareAndSet("","WireGuard: "+(error==null?message:safe(error)));rawStops.countDown();});
                runtime.amneziaWG.disconnectManaged((state,message,error)->{if(error==null&&state==org.amnezia.awg.backend.Tunnel.State.DOWN)awgDown.set(true);else rawFailure.compareAndSet("","AmneziaWG: "+(error==null?message:safe(error)));rawStops.countDown();});
                boolean orderedStopped=false;
                try{orderedStopped=runtime.nodeChain.stopAndProve();}catch(Throwable ignored){}
                try{runtime.multihop.failClosedForRevalidation();}catch(Throwable ignored){}
                try{runtime.standardExit.failClosedForRevalidation();}catch(Throwable ignored){}
                try{if(orderedStopped&&!terminalEngineState(runtime.singBox.getState()))runtime.singBox.stop();}catch(Throwable ignored){}
                try{if(!terminalEngineState(runtime.xray.getState()))runtime.xray.stop();}catch(Throwable ignored){}

                if(!rawStops.await(4, TimeUnit.SECONDS))throw new IllegalStateException("Raw WireGuard/AmneziaWG teardown timed out; session ownership retained.");
                if(!rawFailure.get().isEmpty())throw new IllegalStateException("Raw tunnel teardown failed: "+rawFailure.get());
                if(!wgDown.get()||runtime.wireGuard.getState()!=com.wireguard.android.backend.Tunnel.State.DOWN)throw new IllegalStateException("WireGuard did not prove DOWN during Emergency Disconnect.");
                if(!awgDown.get()||runtime.amneziaWG.getState()!=org.amnezia.awg.backend.Tunnel.State.DOWN)throw new IllegalStateException("AmneziaWG did not prove DOWN during Emergency Disconnect.");
                if(!orderedStopped)throw new IllegalStateException("The original ordered native path still owns unfinished cleanup after Emergency Disconnect.");
                long deadline=System.currentTimeMillis()+5000L;
                while(System.currentTimeMillis()<deadline){
                    boolean clean=AndroidTelemetryNetwork.vpnRemovalVerified(activity)&&terminalEngineState(runtime.singBox.getState())&&terminalEngineState(runtime.xray.getState())&&!runtime.multihop.isActiveOrTransitioning()&&!runtime.standardExit.isActiveOrTransitioning()&&!runtime.nodeChain.isActiveOrTransitioning();
                    if(clean)break;
                    Thread.sleep(150L);
                }
                if(!AndroidTelemetryNetwork.vpnRemovalVerified(activity))throw new IllegalStateException("Android could not confirm removal of the VPN network after the emergency-stop requests.");
                if(!terminalEngineState(runtime.singBox.getState()))throw new IllegalStateException("Libbox did not reach DOWN/FAILED/REVOKED during Emergency Disconnect.");
                if(!terminalEngineState(runtime.xray.getState()))throw new IllegalStateException("Xray did not reach DOWN/FAILED/REVOKED during Emergency Disconnect.");
                if(runtime.multihop.isActiveOrTransitioning())throw new IllegalStateException("Multihop runtime still owns an active/transitioning graph after Emergency Disconnect.");
                if(runtime.standardExit.isActiveOrTransitioning())throw new IllegalStateException("Custom-exit runtime still owns an active/transitioning graph after Emergency Disconnect.");
                if(runtime.nodeChain.isActiveOrTransitioning())throw new IllegalStateException("Ordered native runtime still owns an active/transitioning graph after Emergency Disconnect.");
                AndroidHomeStateStore.disconnected(activity);
                callback.done("Emergency Disconnect completed; all AI-Board-VPN engines proved terminal and no AI-Board-VPN-owned VPN network remains.", null);
            } catch(Throwable error) { AndroidHomeStateStore.failed(activity, safe(error)); callback.done("Emergency Disconnect incomplete: "+safe(error), error); }
        }, "routervpn-emergency-verify").start();
    }

    private static RuntimeState runtimeState(Context context){
        RuntimeState out=new RuntimeState();AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);out.owner=home;
        out.sessionId=home.sessionId;out.activeNodeId=home.activeNodeId;out.activeEntryId=home.activeEntryId;out.activeExitId=home.activeExitId;out.activeExternalId=home.activeExternalId;out.activeExternalName=home.activeExternalName;out.activeExternalProtocol=home.activeExternalProtocol;out.expectedExternalIp=home.expectedExternalIp;out.pathGeneration=home.pathGeneration;
        if(AndroidNodeCandidatePreparation.busy()){out.connected=false;out.phase="Testing";out.logical=home.logicalMode;out.runtime=home.runtimeMode;out.base=home.actualBase;out.fallback=home.fallback;out.warning=home.warning;return out;}
        if(home.connected&&"passed".equals(home.pathProof)){out.connected=true;out.phase=home.phase;out.logical=home.logicalMode;out.runtime=home.runtimeMode;out.base=home.actualBase;out.fallback=home.fallback;out.warning=home.warning;return out;}
        SharedPreferences p=context.getSharedPreferences("router-vpn",Context.MODE_PRIVATE);String layered=p.getString(NativeSingBoxController.STATE_KEY,"DOWN");
        if("UP".equals(layered)){out.connected=false;out.phase="engine-up-unproven";out.logical=home.logicalMode.isEmpty()?p.getString(NativeSingBoxController.MODE_KEY,""):home.logicalMode;out.runtime=p.getString(NativeSingBoxController.MODE_KEY,"");out.base="libbox";out.fallback=home.fallback;out.warning=combineWarnings(home.warning,p.getString(NativeSingBoxController.ERROR_KEY,""),"Libbox engine is UP but no current selected-path proof is passed; AI-Board-VPN refuses to call this Connected.");return out;}
        String xray=p.getString(NativeXrayController.STATE_KEY,"DOWN");if("UP".equals(xray)){out.connected=false;out.phase="engine-up-unproven";out.logical=home.logicalMode.isEmpty()?p.getString(NativeXrayController.MODE_KEY,""):home.logicalMode;out.runtime=p.getString(NativeXrayController.MODE_KEY,"");out.base="xray";out.fallback=home.fallback;out.warning=combineWarnings(home.warning,p.getString(NativeXrayController.ERROR_KEY,""),"Xray engine is UP but no current selected-path proof is passed; AI-Board-VPN refuses to call this Connected.");return out;}out.phase=home.phase;out.logical=home.logicalMode;out.runtime=home.runtimeMode;out.base=home.actualBase;out.fallback=home.fallback;out.warning=home.connected?combineWarnings(home.warning,"Stored Connected state has no current passed path proof; AI-Board-VPN refuses to adopt it."):home.warning;return out;
    }

    private static boolean terminalEngineState(String state){if(state==null)return false;String normalized=state.trim().toUpperCase(Locale.ROOT);return "DOWN".equals(normalized)||"FAILED".equals(normalized)||"REVOKED".equals(normalized);}
    private static String combineWarnings(String... values){List<String>parts=new ArrayList<>();if(values!=null)for(String value:values){String cleaned=value==null?"":value.replace('\n',' ').replace('\r',' ').trim();if(!cleaned.isEmpty())parts.add(cleaned);}return String.join(" | ",parts);}
    private static String signature(Network network,RuntimeState runtime){return network==null?"":network.getNetworkHandle()+"|session="+runtime.sessionId+"|"+runtime.logical+"|"+runtime.runtime+"|"+runtime.base+"|"+runtime.activeNodeId+"|"+runtime.activeEntryId+"|"+runtime.activeExitId+"|"+runtime.activeExternalId+"|"+runtime.expectedExternalIp+"|path="+runtime.pathGeneration;}
    private static String fetchIP(Network network,String expected)throws Exception{
        String endpoint=expected.contains(":")?"https://api64.ipify.org":"https://api.ipify.org";
        HttpURLConnection request=(HttpURLConnection)network.openConnection(new URL(endpoint));
        try{
            request.setConnectTimeout(6000);request.setReadTimeout(6000);request.setUseCaches(false);
            request.setInstanceFollowRedirects(false);request.setRequestProperty("Cache-Control","no-store");
            if(request.getResponseCode()!=200)throw new IllegalStateException("Public exit observation failed.");
            String address=new String(readLimited(request.getInputStream(),128),StandardCharsets.US_ASCII).trim();
            return AndroidNumericAddress.canonical(address);
        }finally{request.disconnect();}
    }
    private static JSONObject proofProfile(AndroidNodeStore store,RuntimeState runtime)throws Exception{String id;if(runtime.connected){id="multihop".equals(runtime.logical)?runtime.activeExitId:runtime.activeNodeId;}else{id=store.activeId();}if(id==null||id.isEmpty())throw new IllegalStateException(runtime.connected?"Active session node identity is unavailable.":"Pair/import and select a AI-Board-VPN node first.");return AndroidUnifiedNodeCatalog.selectedProfile(store.file(id));}
    private static String nodeName(AndroidNodeStore store,String id){try{JSONObject p=AndroidUnifiedNodeCatalog.selectedProfile(store.file(id));String name=p.optString("name",id).trim();return name.isEmpty()?id:name;}catch(Throwable ignored){return id==null||id.isEmpty()?"unknown":id;}}
    private static String inferredBase(String runtime){if(runtime==null)return"";if(runtime.startsWith("awg"))return"awg";if("wg".equals(runtime)||runtime.contains("-wg"))return"wg";if(!runtime.isEmpty())return"embedded";return"";}
    private static String empty(String value){return value==null||value.isEmpty()?"—":value;}
    private static byte[] readLimited(InputStream input,int max)throws Exception{try(InputStream in=input;ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[]b=new byte[128];int n,total=0;while((n=input.read(b))!=-1){total+=n;if(total>max)throw new IllegalStateException("Public-exit response exceeded safety limit.");out.write(b,0,n);}return out.toByteArray();}}
    private static String safe(Throwable e){String v=e==null?"":e.getMessage();return v==null||v.trim().isEmpty()?"AI-Board-VPN error":v.replace('\n',' ').replace('\r',' ').trim();}
    private AndroidHomeSummary(){}
}

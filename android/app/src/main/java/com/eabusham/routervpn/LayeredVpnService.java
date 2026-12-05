package com.eabusham.routervpn;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import io.nekohasekai.libbox.CommandServer;
import io.nekohasekai.libbox.CommandServerHandler;
import io.nekohasekai.libbox.ConnectionOwner;
import io.nekohasekai.libbox.InterfaceUpdateListener;
import io.nekohasekai.libbox.Libbox;
import io.nekohasekai.libbox.LocalDNSTransport;
import io.nekohasekai.libbox.NetworkInterfaceIterator;
import io.nekohasekai.libbox.OverrideOptions;
import io.nekohasekai.libbox.PlatformInterface;
import io.nekohasekai.libbox.RoutePrefix;
import io.nekohasekai.libbox.RoutePrefixIterator;
import io.nekohasekai.libbox.SetupOptions;
import io.nekohasekai.libbox.StringIterator;
import io.nekohasekai.libbox.SystemProxyStatus;
import io.nekohasekai.libbox.TunOptions;
import io.nekohasekai.libbox.WIFIState;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Embedded sing-box full-device Android tunnel. Mixed local-engine profiles are rejected before this service starts. */
public final class LayeredVpnService extends VpnService implements PlatformInterface, CommandServerHandler, AndroidStartLayerRelay.SocketProtector {
    static final String ACTION_START = "com.eabusham.routervpn.LAYERED_START";
    static final String ACTION_STOP = "com.eabusham.routervpn.LAYERED_STOP";
    static final String ACTION_STOP_NODE_CHAIN = "com.eabusham.routervpn.LAYERED_STOP_NODE_CHAIN";
    static final String EXTRA_SESSION_ID = "session_id";
    static final String EXTRA_HOME_SESSION_ID = "external_home_session_id";
    static final String EXTRA_TOR_COMPARISON = "tor_comparison_session_id";
    static final String EXTRA_MODE_ID = "mode_id";

    private static final String TAG = "RouterVPN-Libbox";
    private static final String CHANNEL = "routervpn-layered";
    private static final int NOTIFICATION_ID = 7107;
    private static final int MAX_CONFIG = 4 * 1024 * 1024;
    private static final String PREFS = "router-vpn";
    private static final String STATE_KEY = "layered_state_v1";
    private static final String MODE_KEY = "layered_mode_v1";
    private static final String ERROR_KEY = "layered_error_v1";

    /** Null means the app has no live service from which to read the OS setting. */
    static Boolean currentLockdownState() {
        LayeredVpnService service = currentService.get();
        if (service == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return null;
        synchronized (service.tunAccess) {
            ParcelFileDescriptor descriptor = service.tunDescriptor != null ? service.tunDescriptor : service.lockdownAdmissionDescriptor;
            return descriptor == null || !descriptor.getFileDescriptor().valid() ? null : service.isLockdownEnabled();
        }
    }


    /** Qualification observes the real service; it never grants
     * permission, changes lockdown, substitutes a server, or writes readiness. */
    private static volatile ServiceQualification serviceQualification;
    private volatile QualificationAttempt qualificationAttempt;
    static final class ServiceQualification {
        final String run;
        final java.util.List<QualificationAttempt> attempts = new java.util.ArrayList<>();
        final java.util.List<LayeredVpnService> hosts = new java.util.ArrayList<>();
        synchronized void created(LayeredVpnService host) { hosts.add(host); }
        synchronized java.util.List<LayeredVpnService> capturedHosts() { return new java.util.ArrayList<>(hosts); }
        boolean invalid;
        ServiceQualification(String run) { this.run = run; }
        synchronized QualificationAttempt start(LayeredVpnService host, long generation, String session, String mode) {
            if (attempts.size() >= 2 || !"wg".equals(mode)) invalid = true;
            QualificationAttempt value = new QualificationAttempt(host, generation, session, mode);
            attempts.add(value);
            return value;
        }
        synchronized java.util.List<QualificationAttempt> captured() { return new java.util.ArrayList<>(attempts); }
        synchronized boolean valid() { return !invalid; }
        org.json.JSONObject snapshot() throws Exception {
            org.json.JSONArray rows = new org.json.JSONArray();
            for (QualificationAttempt value : captured()) rows.put(value.snapshot());
            org.json.JSONArray services=new org.json.JSONArray();
            for(LayeredVpnService host:capturedHosts()) synchronized(host.lock) {
                services.put(new org.json.JSONObject().put("host_destroyed",host.hostDestroyed)
                    .put("framework_start_retirement",host.retiringUnownedFrameworkStart)
                    .put("executor_terminated",host.executor.isTerminated())
                    .put("observation_executor_terminated",host.nodeChainObservations.isTerminated())
                    .put("current",currentService.get()==host).put("native_absent",host.commandServer==null)
                    .put("tun_absent",host.tunDescriptor==null).put("admission_absent",host.lockdownAdmissionDescriptor==null)
                    .put("session_absent",host.activeSession==null));
            }
            return new org.json.JSONObject().put("run_id", run).put("valid", valid()).put("attempts", rows).put("services",services);
        }
        boolean allJoined() throws Exception {
            if (!valid()) return false;
            for (QualificationAttempt value : captured()) if (!value.snapshot().getBoolean("joined")) return false;
            for (LayeredVpnService host : capturedHosts()) {
                synchronized(host.lock) {
                    if(!host.hostDestroyed || !host.executor.isTerminated() || !host.nodeChainObservations.isTerminated()
                            || currentService.get()==host || host.activeSession!=null || host.commandServer!=null
                            || host.tunDescriptor!=null || host.lockdownAdmissionDescriptor!=null)
                        return false;
                }
            }
            return true;
        }
        void stopOriginal() {
            java.util.List<LayeredVpnService> rows = capturedHosts();
            if (rows.isEmpty()) return;
            LayeredVpnService host = rows.get(rows.size()-1);
            // Failure cleanup dispatches the ordinary acknowledged stop only to
            // the still-current captured service. A replacement is never used.
            synchronized (PUBLICATION_LOCK) {
                if (currentService.get() != host || host.hostDestroyed) return;
                AndroidServiceStopConfirmation.request(STATE_KEY, command ->
                    host.startService(new Intent(host, LayeredVpnService.class).setAction(ACTION_STOP)
                        .putExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, command)));
            }
        }
    }
    static final class QualificationAttempt {
        final LayeredVpnService host;
        final long generation;
        final String session, mode;
        CommandServer server;
        ParcelFileDescriptor descriptor, admissionDescriptor;
        boolean admissionClosed, admissionPolicyRead, admissionAlwaysOn, admissionLockdown;
        boolean strictMarker, strictRefused, ready, finished, closeFailed;
        boolean serverServiceClosed, serverClosed, descriptorClosed, alwaysOn, lockdown;
        String tunConfiguration;
        String startupPhase="queued", startupFailurePhase="", startupFailureClass="";
        boolean startupCancelled;
        long stopCommand, acknowledged;
        QualificationAttempt(LayeredVpnService host, long generation, String session, String mode) {
            this.host=host; this.generation=generation; this.session=session; this.mode=mode;
        }
        synchronized void phase(String value) { startupPhase=value; }
        synchronized void failed(Throwable error, boolean cancelled) {
            startupFailurePhase=startupPhase;
            String name=error.getClass().getSimpleName();
            startupFailureClass=name.matches("[A-Za-z0-9_$]{1,80}")?name:"Exception";
            startupCancelled=cancelled;
        }
        synchronized void server(CommandServer value) {
            if (server != null && server != value) closeFailed=true;
            server=value;
        }
        synchronized void descriptor(ParcelFileDescriptor value) {
            if (descriptor != null && descriptor != value) closeFailed=true;
            descriptor=value;
        }
        synchronized void tunConfiguration(int mtu,List<String> addresses,List<String> dns,List<String> routes,List<String> excluded) throws Exception {
            if(tunConfiguration!=null)throw new IllegalStateException("The observed original TUN configuration was replaced.");
            tunConfiguration=new JSONObject().put("mtu",mtu)
                .put("addresses",new org.json.JSONArray(addresses)).put("dns",new org.json.JSONArray(dns))
                .put("routes",new org.json.JSONArray(routes)).put("excluded_routes",new org.json.JSONArray(excluded)).toString();
        }
        synchronized void admission(ParcelFileDescriptor value) {
            if (admissionDescriptor != null && admissionDescriptor != value) closeFailed=true;
            admissionDescriptor=value;
        }
        synchronized void admissionClosed(ParcelFileDescriptor value, boolean ok) {
            if (admissionDescriptor != value || !ok) closeFailed=true;
            else admissionClosed=true;
        }
        synchronized void closed(CommandServer value, boolean service, boolean ok) {
            if (server != value) { closeFailed=true; return; }
            if (!ok) closeFailed=true;
            if (service) serverServiceClosed=ok; else serverClosed=ok;
        }
        synchronized void descriptorClosed(ParcelFileDescriptor value, boolean ok) {
            if (descriptor != value || !ok) closeFailed=true;
            else descriptorClosed=true;
        }
        org.json.JSONObject snapshot() throws Exception {
            // Same lock order as native cleanup: host then observation. Never
            // hold the qualification-list monitor while acquiring host locks.
            synchronized (host.lock) { synchronized (this) {
                boolean fdClosed=descriptor==null || descriptorClosed && !descriptor.getFileDescriptor().valid();
                boolean admissionRetired=admissionDescriptor==null || admissionClosed && !admissionDescriptor.getFileDescriptor().valid();
                boolean nativeClosed=server==null || serverServiceClosed && serverClosed;
                boolean noCurrent=currentService.get()!=host;
                boolean joined=finished && host.hostDestroyed && host.executor.isTerminated()
                    && host.nodeChainObservations.isTerminated() && noCurrent && host.activeSession==null
                    && nativeClosed && fdClosed && admissionRetired && host.lockdownAdmissionDescriptor==null && !closeFailed
                    && !new File(new File(host.getFilesDir(), "layered-sessions"), session).exists();
                return new org.json.JSONObject().put("generation", generation).put("mode", mode)
                    .put("startup_phase",startupPhase).put("startup_failure_phase",startupFailurePhase)
                    .put("startup_failure_class",startupFailureClass).put("startup_cancelled",startupCancelled)
                    .put("strict_marker", strictMarker).put("strict_refused", strictRefused)
                    .put("ready", ready).put("always_on", alwaysOn).put("lockdown", lockdown)
                    .put("start_returned", finished).put("native_created", server!=null)
                    .put("tun_created", descriptor!=null).put("native_closed", nativeClosed)
                    .put("tun_configuration",tunConfiguration==null?JSONObject.NULL:new JSONObject(tunConfiguration))
                    .put("admission_created", admissionDescriptor!=null).put("admission_closed", admissionRetired)
                    .put("admission_policy_read", admissionPolicyRead).put("admission_always_on", admissionAlwaysOn)
                    .put("admission_lockdown", admissionLockdown)
                    .put("tun_closed", fdClosed).put("close_failed", closeFailed)
                    .put("stop_command", stopCommand).put("stop_acknowledged", acknowledged>0 && acknowledged==stopCommand)
                    .put("joined", joined).put("current", currentService.get()==host)
                    .put("service_state", host.state).put("host_destroyed", host.hostDestroyed)
                    .put("executor_terminated", host.executor.isTerminated())
                    .put("observation_executor_terminated", host.nodeChainObservations.isTerminated());
            } }
        }
    }
    static boolean permitsServiceQualification(Context context) {
        return (context.getApplicationInfo().flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE)!=0
                || ("userdebug".equals(Build.TYPE) && "ranchu".equals(Build.HARDWARE)
                    && java.util.Arrays.asList(Build.SUPPORTED_ABIS).contains("x86_64"));
    }
    static synchronized ServiceQualification armServiceQualification(Context context, String run) {
        if (!permitsServiceQualification(context)
                || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || !run.matches("[0-9a-f]{32}")
                || serviceQualification!=null || currentService.get()!=null)
            throw new IllegalStateException("Actual service qualification prerequisites are unavailable.");
        serviceQualification=new ServiceQualification(run);
        return serviceQualification;
    }
    private void qualificationReady() {
        QualificationAttempt value=qualificationAttempt;
        if (value==null) return;
        synchronized(value) {
            value.ready=true;
            try { value.alwaysOn=isAlwaysOn(); value.lockdown=isLockdownEnabled(); }
            catch(RuntimeException failed) { value.closeFailed=true; }
        }
    }

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Object lock = new Object();
    private final Object tunAccess = new Object();
    private volatile AndroidMTUSession mtuSession;
    private volatile AndroidNodeChainSession nodeChainSession;
    private volatile NodeChainCleanup nodeChainCleanup;
    private final Object nodeChainCleanupLock = new Object();
    private Network nodeChainPhysicalNetwork;
    private volatile boolean hostDestroyed;
    private final ExecutorService nodeChainObservations = Executors.newSingleThreadExecutor();
    private final java.util.concurrent.atomic.AtomicBoolean nodeChainObservationPending = new java.util.concurrent.atomic.AtomicBoolean();
    private String mtuMetadata = "";
    private String appRoutingPolicy = "{}";
    static void startAutomaticMTU(){
        LayeredVpnService service=currentService.get();if(service==null)return;
        if(service.nodeChainSession!=null){startNodeChainAutomaticMTU(service.nodeChainSession);return;}
        service.scheduleAutomaticMTU(service.externalSession,service.torSession);
    }

    static boolean nodeChainReady(AndroidNodeChainSession captured) {
        LayeredVpnService service = currentService.get();
        return captured != null && captured.candidatePrefix==null && service != null && service.nodeChainSession == captured
                && !service.explicitStop && "UP".equals(service.state) && service.executionProved
                && service.nodeChainProofCurrent(captured);
    }
    static boolean nodeChainCandidatePrefixReady(AndroidNodeChainSession captured){
        LayeredVpnService service=currentService.get();
        return captured!=null&&captured.candidatePrefix!=null&&service!=null&&service.nodeChainSession==captured
                &&!service.explicitStop&&"UP".equals(service.state)&&service.executionProved&&service.nodeChainCandidatePrefixCurrent(captured);
    }
    private boolean nodeChainCandidatePrefixCurrent(AndroidNodeChainSession captured){
        AndroidMTUSession mtu=mtuSession;
        return mtu!=null&&mtu.candidatePrefixCurrent(captured)&&captured.prefixHealthy()&&mtu==mtuSession&&mtu.candidatePrefixCurrent(captured);
    }
    static Network prepareNodeCandidates(AndroidNodeChainSession captured,Object lease)throws Exception {
        LayeredVpnService service=currentService.get();
        if(service==null||captured==null||service.nodeChainSession!=captured||!(captured.candidatePrefix==null?nodeChainReady(captured):nodeChainCandidatePrefixReady(captured)))
            throw new IllegalStateException("The original temporary native graph is unavailable.");
        AndroidMTUSession mtu=service.mtuSession;Network physical=service.nodeChainPhysicalNetwork;
        if(mtu==null)throw new IllegalStateException("The original temporary graph has no MTU owner.");
        mtu.prepareNodeCandidates(captured,lease);service.requireNodeChainNetwork(physical);
        if(currentService.get()!=service||service.nodeChainSession!=captured||service.mtuSession!=mtu||!(captured.candidatePrefix==null?nodeChainReady(captured):nodeChainCandidatePrefixReady(captured)))
            throw new IllegalStateException("The temporary native owner changed during MTU proof.");
        return physical;
    }
    private boolean nodeChainProofCurrent(AndroidNodeChainSession captured) {
        try {
            captured.requireCurrent();
            AndroidMTUSession mtu = mtuSession;
            if (mtu != null && !mtu.proofOwnerCurrent()) return false;
            Long before = mtu == null ? Long.valueOf(0L) : mtu.proofObservationToken();
            if (before == null) return true;
            boolean healthy = captured.healthy();
            Long after = mtu == null ? Long.valueOf(0L) : mtu.proofObservationToken();
            captured.requireCurrent();
            if (mtu != null && !mtu.proofOwnerCurrent()) return false;
            return after == null || !before.equals(after) || healthy;
        } catch (Exception retired) { return false; }
    }
    static void startNodeChainAutomaticMTU(AndroidNodeChainSession captured) {
        LayeredVpnService service = currentService.get();
        if (service == null || service.nodeChainSession != captured) return;
        AndroidMTUSession mtu = service.mtuSession;
        service.executor.execute(() -> {
            if (mtu != null && service.mtuSession == mtu && service.nodeChainSession == captured && nodeChainReady(captured)
                    && AndroidHomeStateStore.snapshot(service).connected) mtu.activateNodeChain(captured);
        });
    }
    /** The completed graph owns this activation; a delayed caller cannot
     * select a replacement service or its TUN through the global reference. */
    static void startMultihopAutomaticMTU(CapturedMultihop owner)throws Exception{
        if(owner==null)throw new IllegalStateException("The proved multihop MTU owner is missing.");
        LayeredVpnService service=owner.service;
        final AndroidMTUSession captured;final String metadata;
        synchronized(service.lock){
            if(!owner.sameOwner(capturedMultihop(service,owner.homeSession)))throw new IllegalStateException("The multihop owner changed before MTU activation.");
            captured=owner.mtu;metadata=owner.mtuMetadata;
            if(captured==null||metadata==null||metadata.isEmpty())return;
            service.executor.execute(()->{
                synchronized(service.lock){
                    try{
                        if(service.mtuSession!=captured||!metadata.equals(service.mtuMetadata)
                                ||!owner.sameOwner(capturedMultihop(service,owner.homeSession)))return;
                    }catch(Exception retired){return;}
                }
                // The service executor serializes native setup/teardown. Even
                // a late stop retains these exact old objects; no replacement
                // core, configuration or MTU session is read after the check.
                try {
                    if("external".equals(new JSONObject(owner.metadata).optString("entry_kind")))
                        captured.activate(owner.server,owner.config,metadata,owner.plan);
                    else captured.activate(owner.server,owner.config,metadata);
                } catch(Exception invalid) { service.shutdownRetainingOwner("FAILED","The captured multihop MTU source is invalid."); }
            });
        }
    }
    static void startExternalAutomaticMTU(String session,String external,String home){
        LayeredVpnService service=currentService.get();if(service==null)return;
        synchronized(service.lock){
            AndroidExternalSession owned=service.externalSession;
            AndroidHomeStateStore.Snapshot capturedHome=service.externalHomeOwner;
            if(owned==null||capturedHome==null||!owned.sessionID.equals(session)||!owned.externalID.equals(external)
                    ||!capturedHome.sessionId.equals(home))return;
            service.scheduleAutomaticMTU(owned,null);
        }
    }
    static void startTorAutomaticMTU(String session,String external,String home){
        LayeredVpnService service=currentService.get();if(service==null)return;
        synchronized(service.lock){
            AndroidTorSession owned=service.torSession;
            AndroidHomeStateStore.Snapshot captured=AndroidHomeStateStore.snapshot(service);
            if(owned==null||!owned.sessionID.equals(session)||!owned.externalID.equals(external)
                    ||!captured.sessionId.equals(home)||!captured.activeExternalId.equals(external)
                    ||!AndroidTorProfile.isTor(captured.activeExternalProtocol)||!captured.connected
                    ||!"passed".equals(captured.pathProof)||AndroidHomeStateStore.emergencyDisconnectPending(service))return;
            service.torHomeOwner=captured;
            service.scheduleAutomaticMTU(null,owned);
        }
    }
    private boolean ownsTorMTUHome(){
        AndroidHomeStateStore.Snapshot home=torHomeOwner,now=AndroidHomeStateStore.snapshot(this);
        return home!=null&&now.connected&&"passed".equals(now.pathProof)&&!AndroidHomeStateStore.emergencyDisconnectPending(this)
                &&home.sessionId.equals(now.sessionId)&&home.pathGeneration==now.pathGeneration
                &&home.activeExternalId.equals(now.activeExternalId)&&home.activeExternalProtocol.equals(now.activeExternalProtocol)
                &&home.activeEntryId.equals(now.activeEntryId)&&home.activeEntryMode.equals(now.activeEntryMode);
    }
    private void scheduleAutomaticMTU(AndroidExternalSession external,AndroidTorSession tor){
        LayeredVpnService service=this;
        CommandServer core=commandServer;AndroidMTUSession captured=mtuSession;
        long generation=lifecycle.get();
        service.executor.execute(()->{
            if(core==null||captured==null||service.commandServer!=core||service.mtuSession!=captured
                    ||generation!=service.lifecycle.get()||service.explicitStop||!"UP".equals(service.state))return;
            if(external!=null){
                AndroidHomeStateStore.Snapshot home=service.externalHomeOwner;
                AndroidHomeStateStore.Snapshot now=AndroidHomeStateStore.snapshot(service);
                if(service.externalSession!=external||home==null||!now.connected||!"passed".equals(now.pathProof)||!external.healthy()
                        ||!AndroidHomeStateStore.ownsPolicyExternal(service,home))return;
                captured.activateExternal(external);
            }else if(tor!=null){
                if(service.torSession!=tor||!tor.healthy()||!service.ownsTorMTUHome())return;
                captured.activateTor(tor);
            }else if(service.externalSession==null&&service.torSession==null&&service.nodeChainSession==null&&!service.mtuMetadata.isEmpty())captured.activate(core,service.activeConfig,service.mtuMetadata);
        });
    }
    static void quiesceMTUForSpeedLab(java.util.function.Consumer<Throwable> completion){
        LayeredVpnService service=currentService.get();
        if(service==null){completion.accept(null);return;}
        AndroidMTUSession captured=service.mtuSession;
        try{service.executor.execute(()->{
            try{
                if(captured!=service.mtuSession)throw new IllegalStateException("VPN changed while acquiring the Speed Lab path.");
                if(captured!=null)captured.drainForMeasurement();
                completion.accept(null);
            }catch(Throwable error){completion.accept(error);}
        });}catch(java.util.concurrent.RejectedExecutionException error){completion.accept(error);}
    }
    static void requireOrderedTelemetry(String homeSession) throws Exception {
        LayeredVpnService service=currentService.get();
        AndroidNodeChainSession chain=service==null?null:service.nodeChainSession;
        if(chain==null||chain.candidatePrefix!=null||!homeSession.equals(chain.home.sessionId)||!nodeChainReady(chain))
            throw new IllegalStateException("The full ordered path no longer owns the current response.");
    }
    // A live compiled personal graph, not a Home status, admits controller
    // HTTPS measurement. Per-app/native package filters remain unsupported.
    // The caller additionally checks every real TCP source before TLS/payload.
    static AndroidTelemetryNetwork captureSmartPersonalHTTP(String mode) throws Exception {
        LayeredVpnService service=currentService.get();
        if(service==null||!mode.equals(service.activeMode)||service.nodeChainSession!=null||service.externalOwner)
            throw new IllegalStateException("SMART requires its original personal TUN graph.");
        CommandServer core=service.commandServer;AndroidMTUSession tun=service.mtuSession;
        long generation=service.lifecycle.get();String config=service.activeConfig,apps=service.appRoutingPolicy;
        if(!AndroidNativeProfilePolicy.splitPackages(new JSONObject(apps)).isEmpty())
            throw new IllegalStateException("SMART measured ranking is unavailable for per-app paths.");
        JSONObject graph=new JSONObject(config),route=graph.getJSONObject("route");
        if(route.has("rule_set")&&route.getJSONArray("rule_set").length()!=0)
            throw new IllegalStateException("SMART cannot prove this external rule-set output lane.");
        java.util.Set<String> protectedOutputs=new java.util.HashSet<>(),allTags=new java.util.HashSet<>();
        for(String section:new String[]{"outbounds","endpoints"}){
            JSONArray outputs=graph.optJSONArray(section);if(outputs==null)continue;
            for(int i=0;i<outputs.length();i++){
                JSONObject output=outputs.getJSONObject(i);String type=output.getString("type"),tag=output.optString("tag","");
                if(tag.isEmpty()||!allTags.add(tag))throw new IllegalStateException("SMART refuses ambiguous native output tags.");
                if(!java.util.Arrays.asList("direct","block","dns").contains(type)&&!output.optString("tag","").isEmpty())protectedOutputs.add(output.getString("tag"));
            }
        }
        JSONArray groups=graph.optJSONArray("outbounds");
        if(groups!=null)for(int i=0;i<groups.length();i++){
            JSONObject output=groups.getJSONObject(i);String type=output.optString("type");
            if("selector".equals(type)||"urltest".equals(type)){
                JSONArray choices=output.getJSONArray("outbounds");
                for(int n=0;n<choices.length();n++)if(!protectedOutputs.contains(choices.getString(n)))throw new IllegalStateException("SMART output group contains a bypass lane.");
                if(output.has("default")&&!protectedOutputs.contains(output.getString("default")))throw new IllegalStateException("SMART output group defaults to a bypass lane.");
            }
        }
        if(!protectedOutputs.contains(route.getString("final")))throw new IllegalStateException("SMART has no final native transport owner.");
        requireSmartOutputRules(route.optJSONArray("rules"),protectedOutputs,0);
        int tunnels=0;JSONArray inbounds=graph.getJSONArray("inbounds");
        for(int i=0;i<inbounds.length();i++){
            JSONObject inbound=inbounds.getJSONObject(i);if(!"tun".equals(inbound.optString("type")))continue;tunnels++;
            if(!inbound.optBoolean("auto_route",false))throw new IllegalStateException("SMART requires the native default TUN route.");
            for(String field:new String[]{"include_package","exclude_package","include_uid","exclude_uid","include_uid_range","exclude_uid_range","include_android_user"})
                if(inbound.has(field)&&!inbound.isNull(field)&&!"[]".equals(inbound.get(field).toString()))throw new IllegalStateException("SMART cannot prove a native per-app TUN filter.");
        }
        if(tunnels!=1)throw new IllegalStateException("SMART requires one original personal TUN.");
        AndroidTelemetryNetwork network=captureTelemetryNetwork();
        return network.retaining(()->{
            if(currentService.get()!=service||service.commandServer!=core||service.mtuSession!=tun||service.lifecycle.get()!=generation
                    ||service.activeConfig!=config||service.appRoutingPolicy!=apps||!mode.equals(service.activeMode)||service.explicitStop)
                throw new IllegalStateException("SMART's admitted native output graph changed.");
        });
    }
    private static void requireSmartOutputRules(Object value,java.util.Set<String> outputs,int depth)throws Exception {
        if(depth>32)throw new IllegalStateException("SMART output rules exceed the bounded graph depth.");
        if(value==null||value==JSONObject.NULL)return;
        if(value instanceof JSONArray){JSONArray list=(JSONArray)value;for(int i=0;i<list.length();i++)requireSmartOutputRules(list.get(i),outputs,depth+1);return;}
        if(!(value instanceof JSONObject))return;
        JSONObject object=(JSONObject)value;java.util.Iterator<String> keys=object.keys();
        while(keys.hasNext()){
            String key=keys.next();Object nested=object.get(key);
            if(key.startsWith("package_")||key.startsWith("process_")||java.util.Arrays.asList("user_id","user_name","uid","rule_set").contains(key))
                throw new IllegalStateException("SMART cannot prove per-app or external output rules.");
            if("outbound".equals(key)&&(!(nested instanceof String)||!outputs.contains((String)nested)))
                throw new IllegalStateException("SMART refuses an application bypass output.");
            if("action".equals(key)&&(!(nested instanceof String)||!java.util.Arrays.asList("route","route-options","reject","hijack-dns","sniff","resolve").contains((String)nested)))
                throw new IllegalStateException("SMART refuses direct or unknown forwarding actions.");
            requireSmartOutputRules(nested,outputs,depth+1);
        }
    }

    static AndroidTelemetryNetwork captureTelemetryNetwork() throws Exception {
        LayeredVpnService service=currentService.get();
        if(service==null)throw new IllegalStateException("The native VPN service is not retained.");
        CommandServer core=service.commandServer;AndroidMTUSession tun=service.mtuSession;long generation=service.lifecycle.get();
        if(core==null||tun==null||service.explicitStop||!"UP".equals(service.state))throw new IllegalStateException("The native VPN has no proved running TUN owner.");
        AndroidNodeChainSession ordered=service.nodeChainSession;
        return tun.captureTelemetryNetwork().retaining(()->{
            if(currentService.get()!=service||core!=service.commandServer||tun!=service.mtuSession||generation!=service.lifecycle.get()||service.explicitStop||!"UP".equals(service.state))
                throw new IllegalStateException("The captured native VPN service was stopped or replaced.");
            if(ordered!=null&&(ordered!=service.nodeChainSession||ordered.candidatePrefix!=null))
                throw new IllegalStateException("The complete ordered VPN path no longer owns this response.");
        });
    }
    static String provePairedExit(AndroidTelemetryNetwork route) throws Exception {
        LayeredVpnService service = currentService.get();
        if (service == null) throw new IllegalStateException("The paired Libbox owner is unavailable.");
        CommandServer core = service.commandServer;
        AndroidMTUSession tun = service.mtuSession;
        route.check();
        if (core == null || tun == null || !route.network.equals(tun.captureTelemetryNetwork().network))
            throw new IllegalStateException("The selected Libbox TUN changed before proof.");
        String address = Libbox.routerVerifyPairedLibboxSession(core, tun, "");
        route.check();
        if (currentService.get() != service || core != service.commandServer || tun != service.mtuSession)
            throw new IllegalStateException("The selected Libbox owner changed during proof.");
        return address;
    }

    /** One native startup owner, retained while Android publishes the final
     * Network after its unread lockdown admission is retired. */
    static final class StartupProof {
        final LayeredVpnService service;
        final CommandServer core;
        final AndroidMTUSession mtu;
        final ParcelFileDescriptor descriptor;
        final File session;
        final String mode, config, tunIdentity;
        final long generation;
        StartupProof(LayeredVpnService service, String sessionID, String mode) throws Exception {
            this.service=service;this.mode=mode;core=service.commandServer;mtu=service.mtuSession;
            descriptor=service.tunDescriptor;session=service.activeSession;config=service.activeConfig;
            generation=service.lifecycle.get();tunIdentity=mtu==null?"":mtu.startupIdentity();
            if(session==null||!sessionID.equals(session.getName())||tunIdentity.isEmpty())
                throw new IllegalStateException("The requested native startup owner is unavailable.");
            check();
        }
        void check() throws Exception {
            if(Thread.currentThread().isInterrupted())throw new InterruptedException("Native startup proof was cancelled.");
            if(currentService.get()!=service||service.hostDestroyed||service.explicitStop||!"UP".equals(service.state)
                    ||generation!=service.lifecycle.get()||core==null||core!=service.commandServer
                    ||mtu==null||mtu!=service.mtuSession||session!=service.activeSession||!mode.equals(service.activeMode)
                    ||config==null||config.isEmpty()||config!=service.activeConfig
                    ||descriptor==null||descriptor!=service.tunDescriptor||!descriptor.getFileDescriptor().valid()
                    ||service.lockdownAdmissionDescriptor!=null||!tunIdentity.equals(mtu.startupIdentity()))
                throw new IllegalStateException("The original native startup service or TUN was stopped or replaced.");
        }
        AndroidTelemetryNetwork network() throws Exception {
            check();Network published=mtu.startupNetwork(tunIdentity);
            if(published==null)return null;
            AndroidTelemetryNetwork captured=mtu.captureTelemetryNetwork().retaining(this::check);
            if(!published.equals(captured.network))throw new IllegalStateException("The original startup VPN Network changed during capture.");
            check();return captured;
        }
    }
    static StartupProof captureStartupProof(String sessionID,String mode) throws Exception {
        LayeredVpnService service=currentService.get();
        if(service==null||!"UP".equals(service.state))return null;
        AndroidMTUSession mtu=service.mtuSession;
        if(mtu==null||mtu.startupIdentity().isEmpty())return null;
        return new StartupProof(service,sessionID,mode);
    }
    static String mtuRequest(String operation,String session,String request)throws Exception{
        LayeredVpnService service=currentService.get();if(service==null)throw new IllegalStateException("No live AI-Board-VPN session.");
        synchronized(service.lock){
            AndroidMTUSession owned=service.mtuSession;
            if(owned==null||!"UP".equals(service.state)||service.explicitStop)throw new IllegalStateException("Connect a proved AI-Board-VPN path first.");
            if("start".equals(operation)&&service.hopMeasurement!=null){
                JSONObject progress=new JSONObject(service.hopMeasurement.statusJSON());
                if(!progress.optBoolean("drained",false)&&!progress.optString("request_id","").isEmpty())throw new IllegalStateException("Finish hop measurement and its native cleanup before MTU Retest.");
            }
            if("start".equals(operation)&&service.dnsMeasurement!=null){
                JSONObject progress=new JSONObject(service.dnsMeasurement.statusJSON());
                if(!progress.optBoolean("drained",false)&&!progress.optString("request_id","").isEmpty())throw new IllegalStateException("Finish DNS comparison and its native cleanup before MTU Retest.");
            }
            return owned.request(operation,session,request);
        }
    }
    private volatile CommandServer commandServer;
    private volatile boolean performanceActive;
    private final Runnable performanceWatch = new Runnable() { public void run() {
        CommandServer owned = commandServer;
        if (!performanceActive || owned == null || !"UP".equals(state)) return;
        String failure = Libbox.routerPerformanceFailure(owned);
        if (failure == null || !failure.isEmpty()) {
            executor.execute(() -> { if (commandServer == owned && performanceActive) shutdownRetainingOwner("FAILED", "Requested padding stopped or its private path changed."); });
            return;
        }
        executionHandler.postDelayed(this, 500);
    }};
    private volatile io.nekohasekai.libbox.RouterMultihop executionController;
    private volatile io.nekohasekai.libbox.RouterHopMeasurement hopMeasurement;
    private volatile io.nekohasekai.libbox.RouterDNSMeasurement dnsMeasurement;
    private volatile AndroidTorSession torSession;
    private volatile TorCompareTrial torCompareTrial;
    private static final Object TOR_COMPARE_LOCK = new Object();
    private static TorCompareTrial reservedTorCompare;
    interface TorCompareCurrent { boolean current(); }

    /** One candidate keeps its exact service/start generation through native
     * shutdown. A late start intent cannot borrow a newer comparison owner. */
    static final class TorCompareTrial {
        final NativeSingBoxController.SessionInfo prepared;
        final String externalID, execution;
        final AndroidMAXDNSOwner.Physical physical;
        final TorCompareCurrent owner;
        private volatile LayeredVpnService service;
        private volatile long generation;
        private volatile boolean submitted, seen, finished, cancelled, closed, kept, stopping;
        private volatile String failure = "";
        private volatile RuntimeException stopFailure;
        private volatile CommandServer provedServer;
        private volatile AndroidTorSession provedTor;
        private final Object closeLock = new Object();
        private final java.util.concurrent.CountDownLatch stopped = new java.util.concurrent.CountDownLatch(1);

        private TorCompareTrial(NativeSingBoxController.SessionInfo prepared, String externalID, String execution,
                                AndroidMAXDNSOwner.Physical physical, TorCompareCurrent owner) {
            this.prepared=prepared;this.externalID=externalID;this.execution=execution;this.physical=physical;this.owner=owner;
        }
        static TorCompareTrial reserve(NativeSingBoxController.SessionInfo prepared, String externalID, String execution,
                                       AndroidMAXDNSOwner.Physical physical, TorCompareCurrent owner) {
            if(prepared==null||externalID==null||externalID.isEmpty()||!java.util.Arrays.asList("local","server").contains(execution)
                    ||physical==null||owner==null||!owner.current())throw new IllegalStateException("Tor comparison lost its captured candidate.");
            synchronized(TOR_COMPARE_LOCK){
                if(reservedTorCompare!=null&&!reservedTorCompare.closed)throw new IllegalStateException("The preceding Tor candidate has not drained.");
                TorCompareTrial result=new TorCompareTrial(prepared,externalID,execution,physical,owner);
                reservedTorCompare=result;return result;
            }
        }
        void submit() {
            synchronized(this){if(cancelled||closed||submitted||!owner.current())throw new IllegalStateException("Tor comparison launch was cancelled.");submitted=true;}
        }
        private boolean bind(LayeredVpnService value){
            synchronized(this){
                if(seen||closed||cancelled||!submitted||!owner.current())return false;
                // A delayed private Intent must not revoke another native
                // owner before the executor gets a chance to reject it.
                if(value.executor.isShutdown()||value.torCompareTrial!=null||value.commandServer!=null||value.activeSession!=null
                        ||value.torOwner||value.externalOwner||"STARTING".equals(value.state)
                        ||"UP".equals(value.state)||"STOPPING".equals(value.state)) {
                    failure="Another native owner replaced the Tor comparison candidate.";
                    cancelled=true;return false;
                }
                service=value;generation=value.lifecycle.incrementAndGet();seen=true;
                value.explicitStop=false;value.torCompareTrial=this;return true;
            }
        }
        private void finished(boolean success,String reason){
            if(success){
                LayeredVpnService captured=service;AndroidTorSession tor=captured==null?null:captured.torSession;
                if(captured==null||tor==null||!prepared.sessionId.equals(tor.sessionID)||!externalID.equals(tor.externalID))reason="Tor comparison did not retain its native proof.";
                else{provedServer=captured.commandServer;provedTor=tor;}
            }
            if(reason!=null&&!reason.isEmpty())failure=reason;
            finished=true;
        }
        String failure(){return failure.isEmpty()&&closed&&!kept?"The Tor candidate has already stopped.":failure;}
        boolean current(){
            AndroidTorSession captured=provedTor;
            return captured!=null&&retainedCurrent()&&captured.comparisonCurrent()&&captured==provedTor&&retainedCurrent();
        }
        private boolean retainedCurrent(){
            LayeredVpnService captured=service;AndroidTorSession tor=provedTor;CommandServer server=provedServer;
            return !cancelled&&!closed&&owner.current()&&captured!=null&&currentService.get()==captured&&tor!=null&&server!=null&&finished
                    &&generation==captured.lifecycle.get()&&!captured.explicitStop&&"UP".equals(captured.state)
                    &&(kept||captured.torCompareTrial==this)&&captured.commandServer==server&&captured.torSession==tor
                    &&captured.activeSession!=null&&prepared.sessionId.equals(captured.activeSession.getName())
                    &&physical.network.equals(captured.torPhysicalNetwork);
        }
        CommandServer server(){return current()?provedServer:null;}
        io.nekohasekai.libbox.RouterTorProofRequest proof(){
            if(!current())return null;try{return provedTor.comparisonProof();}catch(Exception changed){return null;}
        }
        void cancel(){
            synchronized(this){if(kept)return;cancelled=true;}
            LayeredVpnService captured=service;
            if(captured!=null&&captured.torCompareTrial==this){
                captured.lifecycle.compareAndSet(generation,generation+1);
                captured.executionProved=false;
                captured.executionHandler.removeCallbacks(captured.executionWatch);
                captured.executionHandler.removeCallbacks(captured.performanceWatch);
                AndroidTorSession tor=captured.torSession;
                if(tor!=null&&prepared.sessionId.equals(tor.sessionID))tor.cancel();
                AndroidMAXProfilePreparation.Adopted max=captured.maxSession;
                if(max!=null&&captured.activeSession!=null&&prepared.sessionId.equals(captured.activeSession.getName()))max.cancel();
            }
        }
        private void requestStop(){
            final LayeredVpnService captured=service;
            synchronized(this){if(closed||kept||stopping||stopFailure!=null||captured==null)return;stopping=true;}
            try{captured.executor.execute(()->{
                try{captured.closeTorCompareTrial(this,"");}
                catch(RuntimeException pending){stopFailure=pending;}
                finally{stopping=false;}
            });}catch(RuntimeException unavailable){stopFailure=unavailable;stopping=false;}
        }
        void abortUnsubmitted(){
            synchronized(this){if(submitted||seen)return;cancelled=true;finished=true;}
            completeClose();
        }
        void close() throws Exception {
            synchronized(closeLock){closeRetained();}
        }
        private void closeRetained() throws Exception {
            if(kept||closed)return;
            cancel();
            synchronized(this){
                // Revocation precedes removing the registry. Every comparison
                // Intent is explicitly marked, so a late delivery cannot enter
                // the ordinary launch path after this unseen owner is gone.
                if(!seen){finished=true;completeClose();return;}
                if(!stopping)stopFailure=null;
            }
            long deadline=System.nanoTime()+25_000_000_000L;boolean interrupted=Thread.interrupted();
            try{
                while(!closed){
                    requestStop();
                    RuntimeException pending=stopFailure;if(pending!=null)throw pending;
                    long remaining=deadline-System.nanoTime();if(remaining<=0)throw new IllegalStateException("The exact Tor candidate teardown is still pending.");
                    try{stopped.await(Math.min(remaining,100_000_000L),java.util.concurrent.TimeUnit.NANOSECONDS);}
                    catch(InterruptedException ignored){interrupted=true;}
                }
            }finally{if(interrupted)Thread.currentThread().interrupt();}
        }
        void keep() throws Exception {
            if(!retainedCurrent())throw new IllegalStateException("The proved Tor winner changed before adoption.");
            LayeredVpnService captured=service;
            synchronized(captured.lock){
                synchronized(this){
                    if(!retainedCurrent()||captured.torCompareTrial!=this)throw new IllegalStateException("The Tor winner lost its native service.");
                    kept=true;captured.torCompareTrial=null;
                }
            }
            synchronized(TOR_COMPARE_LOCK){if(reservedTorCompare==this)reservedTorCompare=null;}
        }
        private void completeClose(){
            closed=true;provedServer=null;provedTor=null;
            synchronized(TOR_COMPARE_LOCK){if(reservedTorCompare==this)reservedTorCompare=null;}
            stopped.countDown();
        }
    }
    private static final class TorCleanup {
        final AndroidTorSession tor;
        final CommandServer server;
        final AndroidMAXProfilePreparation.Adopted max;
        final Network network;
        final String networkIdentity;
        // The native Close request has the same eight-second maximum.
        final long deadline = System.nanoTime() + 8_000_000_000L;
        TorCleanup(AndroidTorSession tor, CommandServer server, AndroidMAXProfilePreparation.Adopted max,
                   Network network, String networkIdentity) {
            this.tor=tor;this.server=server;this.max=max;this.network=network;this.networkIdentity=networkIdentity;
        }
    }
    private volatile TorCleanup torCleanup;
    private static final class NodeChainCleanup {
        final AndroidNodeChainSession chain;
        final CommandServer server;
        final Network network;
        final String networkIdentity;
        final NodeChainCleanup previous;
        volatile boolean closed;
        // Exact native RouterNodeChainExecution.Close budget. This scope grants
        // only original cleanup sockets while the native close token is live.
        final long deadline = System.nanoTime() + 5_000_000_000L;
        NodeChainCleanup(AndroidNodeChainSession chain, CommandServer server, Network network, String identity) {
            this(chain, server, network, identity, null);
        }
        NodeChainCleanup(AndroidNodeChainSession chain, CommandServer server, Network network, String identity,
                         NodeChainCleanup previous) {
            this.chain = chain; this.server = server; this.network = network; networkIdentity = identity;
            this.previous = previous;
        }
    }
    private NodeChainCleanup beginNodeChainCleanup(AndroidNodeChainSession chain, CommandServer server) {
        synchronized (nodeChainCleanupLock) {
            if (chain == null || chain != nodeChainSession || server == null || server != commandServer
                    || nodeChainPhysicalNetwork == null || executionNetwork.isEmpty())
                throw new IllegalStateException("The original ordered cleanup owners changed.");
            NodeChainCleanup previous = currentNodeChainCleanup();
            if (previous != null && (previous.chain != chain || previous.server != server
                    || previous.network != nodeChainPhysicalNetwork || !previous.networkIdentity.equals(executionNetwork)))
                throw new IllegalStateException("Another ordered cleanup call remains owned.");
            NodeChainCleanup value = new NodeChainCleanup(chain, server, nodeChainPhysicalNetwork, executionNetwork, nodeChainCleanup);
            nodeChainCleanup = value;
            return value;
        }
    }
    private void endNodeChainCleanup(NodeChainCleanup original) {
        synchronized (nodeChainCleanupLock) {
            original.closed = true;
            while (nodeChainCleanup != null && nodeChainCleanup.closed) nodeChainCleanup = nodeChainCleanup.previous;
        }
    }
    private NodeChainCleanup currentNodeChainCleanup() {
        synchronized (nodeChainCleanupLock) {
            NodeChainCleanup original = null;
            // A later Close may join the MTU worker. It cannot refresh the
            // older call's cleanup deadline while that worker is outstanding.
            for (NodeChainCleanup item = nodeChainCleanup; item != null; item = item.previous)
                if (!item.closed) original = item;
            return original;
        }
    }
    private volatile AndroidHomeStateStore.Snapshot torHomeOwner;
    private volatile AndroidExternalSession externalSession;
    private volatile boolean externalOwner;
    private volatile AndroidHomeStateStore.Snapshot externalHomeOwner;
    private volatile Network externalPhysicalNetwork;
    private volatile AndroidMAXProfilePreparation.Adopted maxSession;
    private volatile boolean torOwner;
    private volatile Network torPhysicalNetwork;
    private final java.util.concurrent.atomic.AtomicLong lifecycle = new java.util.concurrent.atomic.AtomicLong();
    private static final Object PUBLICATION_LOCK = new Object();
    private static volatile java.lang.ref.WeakReference<LayeredVpnService> currentService=new java.lang.ref.WeakReference<>(null);
    private final android.os.Handler executionHandler=new android.os.Handler(android.os.Looper.getMainLooper());
    private volatile String executionNetwork="";
    private volatile boolean executionProved;
    private volatile String multihopMetadata;
    private volatile AndroidHomeStateStore.Snapshot multihopHomeOwner;
    static String multihopProgressJSON(){LayeredVpnService service=currentService.get();io.nekohasekai.libbox.RouterMultihop plan=service==null?null:service.executionController;return plan==null?"":plan.progressJSON();}
    /** A runtime-only receipt. Public pins remain bound to this exact proved owner. */
    static final class CapturedMultihop {
        final String homeSession, entryId, exitId, entryMode, exitMode, execution, serverIdentityPins;
        final long pathGeneration;
        private final LayeredVpnService service;
        private final CommandServer server;
        private final io.nekohasekai.libbox.RouterMultihop plan;
        private final AndroidMTUSession mtu;
        private final File session;
        private final long generation;
        private final String config, metadata, mtuMetadata;
        private CapturedMultihop(LayeredVpnService service, AndroidHomeStateStore.Snapshot home, CommandServer server,
                                 io.nekohasekai.libbox.RouterMultihop plan, File session, long generation,
                                 String config, String metadata, AndroidMTUSession mtu, String mtuMetadata, String execution, String serverIdentityPins) {
            this.service=service;this.server=server;this.plan=plan;this.session=session;this.generation=generation;
            this.config=config;this.metadata=metadata;this.execution=execution;this.serverIdentityPins=serverIdentityPins;
            this.mtu=mtu;this.mtuMetadata=mtuMetadata;
            homeSession=home.sessionId;pathGeneration=home.pathGeneration;entryId=home.activeEntryId;exitId=home.activeExitId;
            entryMode=home.activeEntryMode;exitMode=home.runtimeMode;
        }
        boolean matchesHome(AndroidHomeStateStore.Snapshot home) {
            return home!=null&&home.connected&&"connected".equals(home.phase)&&"passed".equals(home.pathProof)
                    &&"multihop".equals(home.logicalMode)&&homeSession.equals(home.sessionId)&&pathGeneration==home.pathGeneration
                    &&entryId.equals(home.activeEntryId)&&exitId.equals(home.activeExitId)
                    &&entryMode.equals(home.activeEntryMode)&&exitMode.equals(home.runtimeMode);
        }
        boolean sameOwner(CapturedMultihop other) {
            return other!=null&&service==other.service&&server==other.server&&plan==other.plan&&session==other.session&&mtu==other.mtu
                    &&generation==other.generation&&config.equals(other.config)&&metadata.equals(other.metadata)
                    &&java.util.Objects.equals(mtuMetadata,other.mtuMetadata)
                    &&homeSession.equals(other.homeSession)&&pathGeneration==other.pathGeneration
                    &&entryId.equals(other.entryId)&&exitId.equals(other.exitId)&&entryMode.equals(other.entryMode)&&exitMode.equals(other.exitMode)
                    &&execution.equals(other.execution)&&serverIdentityPins.equals(other.serverIdentityPins);
        }
    }
    /** A previous score is never reused; this only freezes the live route choice. */
    static String capturedMultihopExecution(String homeSession) throws Exception {
        return capturedMultihop(homeSession).execution;
    }
    static CapturedMultihop capturedMultihop(String homeSession) throws Exception {
        return capturedMultihop(currentService.get(),homeSession);
    }
    private static CapturedMultihop capturedMultihop(LayeredVpnService service,String homeSession) throws Exception {
        return capturedMultihop(service, homeSession, false);
    }
    private static boolean multihopHomePhase(AndroidHomeStateStore.Snapshot home, boolean pending) {
        return pending ? !home.connected && "connecting".equals(home.phase) && "pending".equals(home.pathProof)
                : home.connected && "connected".equals(home.phase) && "passed".equals(home.pathProof);
    }
    private static CapturedMultihop capturedMultihop(LayeredVpnService service,String homeSession, boolean pending) throws Exception {
        if(service==null||homeSession==null||homeSession.isEmpty())throw new IllegalStateException("The original multihop service is unavailable.");
        synchronized(service.lock){
            long generation=service.lifecycle.get();CommandServer server=service.commandServer;
            AndroidMTUSession mtu=service.mtuSession;String mtuMetadata=service.mtuMetadata;
            File nativeSession=service.activeSession;String config=service.activeConfig,metadataSource=service.multihopMetadata;
            AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(service),owner=service.multihopHomeOwner;
            if(owner==null||!homeSession.equals(home.sessionId)||!homeSession.equals(owner.sessionId)||owner.pathGeneration>home.pathGeneration
                    ||!owner.activeEntryId.equals(home.activeEntryId)||!owner.activeExitId.equals(home.activeExitId)
                    ||!owner.activeEntryMode.equals(home.activeEntryMode)||!owner.runtimeMode.equals(home.runtimeMode)
                    ||!multihopHomePhase(home,pending)||!"multihop".equals(home.logicalMode)
                    ||AndroidHomeStateStore.emergencyDisconnectPending(service)||service.explicitStop||!"UP".equals(service.state)
                    ||!service.executionProved||service.commandServer==null||service.activeSession==null||service.hopMeasurement==null
                    ||service.executionNetwork.isEmpty()||"[]".equals(service.executionNetwork)||!service.executionNetwork.equals(service.executionNetworkIdentity())
                    ||config==null||config.isEmpty()||metadataSource==null||metadataSource.length()>16384)throw new IllegalStateException("The original multihop path is no longer proved and owned.");
            JSONObject metadata=new JSONObject(metadataSource);
            String requested=metadata.optString("execution","local");
            if(!home.runtimeMode.equals(metadata.getString("exit_mode"))||!home.activeEntryMode.equals(metadata.optString("entry_mode","wg")))throw new IllegalStateException("The original multihop transport changed.");
            io.nekohasekai.libbox.RouterMultihop plan=service.executionController;
            if("external".equals(metadata.optString("entry_kind"))&&plan==null)
                throw new IllegalStateException("The imported entry lost its original source-bound native owner.");
            String selected="local",pins="{}";
            if(plan==null){if(!"local".equals(requested))throw new IllegalStateException("The multihop comparison owner is missing.");}
            else{
                String raw=plan.progressJSON();if(raw==null||raw.length()>65536||!plan.healthy())throw new IllegalStateException("The selected multihop lease or native owner changed.");
                JSONObject progress=new JSONObject(raw);selected=progress.getString("execution");
                if(!progress.optBoolean("complete",false)||!"selected".equals(progress.optString("stage",""))||!progress.optString("failure","").isEmpty()
                        ||!java.util.Arrays.asList("local","server").contains(selected)||!"auto".equals(requested)&&!requested.equals(selected))throw new IllegalStateException("Multihop has no retained valid Local or Server selection.");
                pins=plan.serverIdentityPinsJSON();
            }
            pins=AndroidMultihopController.validatedServerIdentityPins(selected,home.runtimeMode,pins);
            AndroidHomeStateStore.Snapshot after=AndroidHomeStateStore.snapshot(service);
            if(currentService.get()!=service||service.explicitStop||!"UP".equals(service.state)||!service.executionProved||generation!=service.lifecycle.get()
                    ||server!=service.commandServer||owner!=service.multihopHomeOwner||plan!=service.executionController
                    ||mtu!=service.mtuSession||!java.util.Objects.equals(mtuMetadata,service.mtuMetadata)
                    ||nativeSession!=service.activeSession||!config.equals(service.activeConfig)||!metadataSource.equals(service.multihopMetadata)
                    ||!multihopHomePhase(after,pending)||!home.sessionId.equals(after.sessionId)||home.pathGeneration!=after.pathGeneration
                    ||!home.activeEntryId.equals(after.activeEntryId)||!home.activeExitId.equals(after.activeExitId)
                    ||!home.activeEntryMode.equals(after.activeEntryMode)||!home.runtimeMode.equals(after.runtimeMode)
                    ||!"multihop".equals(after.logicalMode)
                    ||!service.executionNetwork.equals(service.executionNetworkIdentity())||plan!=null&&!plan.healthy())throw new IllegalStateException("Multihop changed during route capture.");
            return new CapturedMultihop(service,home,server,plan,nativeSession,generation,config,metadataSource,mtu,mtuMetadata,selected,pins);
        }
    }

    static AndroidPathProbe.PairedExit multihopExit(AndroidHomeStateStore.Snapshot home, String preparedSession,
                                                     File finalBundle, boolean fresh) throws Exception {
        LayeredVpnService service = currentService.get();
        boolean pending = !home.connected;
        CapturedMultihop original = capturedMultihop(service, home.sessionId, pending);
        if (original.pathGeneration != home.pathGeneration || !original.exitId.equals(home.activeExitId)
                || preparedSession != null && !preparedSession.equals(original.session.getName()))
            throw new IllegalStateException("The selected final graph changed before exit proof.");
        AndroidTelemetryNetwork network = AndroidPathProbe.awaitNetwork(LayeredVpnService::captureTelemetryNetwork);
        AndroidPathProbe.PairedExit proof;
        if (fresh || original.plan == null) {
            proof = AndroidPathProbe.pairedExit(finalBundle, network, true);
        } else {
            AndroidPathProbe.privateOnNetwork(finalBundle, network);
            proof = AndroidPathProbe.graphExit(original.plan.progressJSON(), "", network, false, 65536);
        }
        if (!original.sameOwner(capturedMultihop(service, home.sessionId, pending)))
            throw new IllegalStateException("The selected final graph changed during exit proof.");
        return proof;
    }
    static String hopMeasurementRequest(String operation,String id) throws Exception {
        LayeredVpnService service=currentService.get();
        if(service==null||id==null||!id.matches("[0-9a-f]{32}"))throw new IllegalStateException("No captured hop measurement session.");
        synchronized(service.lock){
            io.nekohasekai.libbox.RouterHopMeasurement probe=service.hopMeasurement;
            if(probe==null||!"UP".equals(service.state)||service.explicitStop)throw new IllegalStateException("The proved native path measurement runtime is unavailable.");
            if("start".equals(operation)){
                if(service.mtuSession!=null&&service.mtuSession.running())throw new IllegalStateException("Finish MTU Retest before measuring hops.");
                probe.start(id,8388608);
            }
            else if("cancel".equals(operation))probe.cancel(id);
            else if(!"status".equals(operation))throw new IllegalArgumentException("Unknown hop measurement operation.");
            String response=probe.statusJSON();
            if(response==null||response.length()>16384)throw new IllegalStateException("Oversized measurement status.");
            return response;
        }
    }

    /** Retains the old native probe so cancellation can drain it after replacement. */
    static final class HopMeasurementOwner {
        private final LayeredVpnService service;
        private final io.nekohasekai.libbox.RouterHopMeasurement probe;
        private final CommandServer server;
        private final long generation;
        private final String request,network;
        private final String exitID,nativeSession,config;
        private final File sessionFile;
        private final AndroidTorSession tor;
        private final AndroidExternalSession external;
        private final AndroidMTUSession mtu;
        private final AndroidNodeChainSession chain;
        private final AndroidHomeStateStore.Snapshot home;
        private final Network physical;
        private volatile boolean started;
        private org.json.JSONArray localThroughputRoles;
        private String measuredExecution="";
        private HopMeasurementOwner(LayeredVpnService service,String request){this(service,request,"","",null);}
        private HopMeasurementOwner(LayeredVpnService service,String request,String exitID,String nativeSession,AndroidHomeStateStore.Snapshot home){
            this.service=service;probe=service.hopMeasurement;server=service.commandServer;generation=service.lifecycle.get();network=service.executionNetwork;this.request=request;
            this.exitID=exitID;this.nativeSession=nativeSession;this.home=home;config=service.activeConfig;sessionFile=service.activeSession;tor=service.torSession;external=service.externalSession;mtu=service.mtuSession;chain=service.nodeChainSession;
            physical=tor!=null?service.torPhysicalNetwork:service.externalPhysicalNetwork;
        }
        private void requireCurrent(){requireCurrent(null);}
        private void requireCurrent(AndroidNodeStore.HistoryReadback readback){
            if(readback!=null&&chain==null)throw new IllegalStateException("No original ordered history source owner.");
            if(probe==null||server==null||service.hopMeasurement!=probe||service.commandServer!=server||service.mtuSession!=mtu||generation!=service.lifecycle.get()
                    ||service.explicitStop||!"UP".equals(service.state)||!network.equals(service.executionNetworkIdentity()))throw new IllegalStateException("The captured path measurement session changed.");
            if(chain!=service.nodeChainSession || chain!=null&&!(readback==null?chain.healthy():chain.healthyForHistory(readback)))throw new IllegalStateException("The ordered measurement lost its captured nodes or native proof.");
            if(!exitID.isEmpty()){
                AndroidHomeStateStore.Snapshot now=AndroidHomeStateStore.snapshot(service),proofHome=tor!=null?service.torHomeOwner:service.externalHomeOwner;
                if(currentService.get()!=service||network.isEmpty()||"[]".equals(network)||!service.executionProved
                        ||sessionFile==null||sessionFile!=service.activeSession||config==null||config.isEmpty()||!config.equals(service.activeConfig)
                        ||(tor==null)==(external==null)||tor!=service.torSession||external!=service.externalSession
                        ||tor!=null&&(!nativeSession.equals(tor.sessionID)||!exitID.equals(tor.externalID)||!tor.healthy())
                        ||external!=null&&(!nativeSession.equals(external.sessionID)||!exitID.equals(external.externalID)||!external.healthy())
                        ||home==null||proofHome==null||!home.sessionId.equals(proofHome.sessionId)||home.pathGeneration!=proofHome.pathGeneration
                        ||!home.sessionId.equals(now.sessionId)||home.pathGeneration!=now.pathGeneration||!now.connected
                        ||!"connected".equals(now.phase)||!"passed".equals(now.pathProof)||!"external".equals(now.logicalMode)
                        ||!exitID.equals(now.activeExternalId)||!home.activeExternalProtocol.equals(now.activeExternalProtocol)
                        ||!home.activeEntryId.equals(now.activeEntryId)||!home.activeEntryMode.equals(now.activeEntryMode)
                        ||!home.runtimeMode.equals(now.runtimeMode)||!home.actualBase.equals(now.actualBase)
                        ||!home.expectedExternalIp.equals(now.expectedExternalIp)||!now.activeNodeId.isEmpty()||!now.activeExitId.isEmpty()
                        ||AndroidHomeStateStore.emergencyDisconnectPending(service))
                    throw new IllegalStateException("The external measurement lost its native path or DNS proof.");
            }
        }
        void start()throws Exception{
            synchronized(service.lock){
                requireCurrent();
                if(service.mtuSession!=null&&service.mtuSession.running())throw new IllegalStateException("MTU Retest has not drained.");
                if(exitID.isEmpty()){
                    if(chain!=null&&(chain.execution==null||chain.capture.externalFinal)&&chain.candidatePrefix==null&&chain.capture.plan!=null) {
                        localThroughputRoles=captureLocalRoles(chain);
                        if(chain.execution!=null) {
                            measuredExecution=chain.provedExecution();
                            if(!"local".equals(measuredExecution)&&!"server".equals(measuredExecution))throw new IllegalStateException("The selected public-exit measurement has no proved execution.");
                        }
                    }
                    probe.start(request,8388608);
                }else{
                    probe.startLatency(request,exitID);
                }
                started=true;
                requireCurrent();
            }
        }
        static final class ResponseNode {
            final String id,profileId; final boolean imported;
            ResponseNode(String id,String profileId,boolean imported){this.id=id;this.profileId=profileId;this.imported=imported;}
            String key(){return (imported?"external:":"router-vpn:")+id;}
            double median(JSONObject row,String role)throws Exception{
                JSONObject response=row.getJSONObject("response"),stats=response.getJSONObject("distribution");
                if(!profileId.equals(row.get("node_id"))||!role.equals(row.get("role"))
                        ||!(imported?"public-path":"private-node").equals(row.get("kind"))||!Boolean.TRUE.equals(row.get("ready"))
                        ||!row.optString("failure").isEmpty()||row.has("idle")||row.has("download")||row.has("upload")||row.has("benchmark")
                        ||number(response,"schema")!=1||number(response,"attempts")!=3||number(stats,"samples")!=3
                        ||!(imported?AndroidExternalNodeStatistics.MEASUREMENT:"routed-private-response-including-connection").equals(response.get("measurement"))
                        ||!(imported?AndroidExternalNodeStatistics.ENDPOINT:"").equals(response.get("endpoint")))
                    throw new IllegalStateException("The response lost an original measured prefix.");
                exactKeys(response,"schema","measurement","endpoint","attempts","distribution");
                exactKeys(stats,"samples","min_ms","median_ms","average_ms","p90_ms","max_ms","jitter_ms");
                double min=number(stats,"min_ms"),median=number(stats,"median_ms"),average=number(stats,"average_ms"),
                        p90=number(stats,"p90_ms"),max=number(stats,"max_ms"),jitter=number(stats,"jitter_ms");
                if(min<=0||max>10000||min>median||median>p90||p90>max||average<min||average>max||jitter<0||jitter>max-min)
                    throw new IllegalStateException("The response has incomplete or inconsistent measurements.");
                return median;
            }
            private static double number(JSONObject value,String key)throws Exception{Object item=value.get(key);if(!(item instanceof Number))throw new IllegalArgumentException("Invalid live response number.");double result=((Number)item).doubleValue();if(!Double.isFinite(result))throw new IllegalArgumentException("Non-finite live response number.");return result;}
            private static void exactKeys(JSONObject value,String...names){java.util.Set<String> expected=new java.util.HashSet<>(java.util.Arrays.asList(names));if(value.length()!=expected.size())throw new IllegalArgumentException("Unexpected live response fields.");java.util.Iterator<String> keys=value.keys();while(keys.hasNext())if(!expected.contains(keys.next()))throw new IllegalArgumentException("Unexpected live response field.");}
        }
        private CapturedMultihop legacyResponse;
        java.util.List<ResponseNode> orderedResponseNodes(){
            synchronized(service.lock){
                requireCurrent();
                if(chain==null){
                    try{
                        CapturedMultihop current=capturedMultihop(service,AndroidHomeStateStore.snapshot(service).sessionId);
                        if(legacyResponse!=null&&!legacyResponse.sameOwner(current))
                            throw new IllegalStateException("The original pair changed during live response.");
                        JSONObject metadata=new JSONObject(current.metadata);
                        String entry=metadata.getString("entry_id"),exit=metadata.getString("exit_id");
                        if(entry.isEmpty()||exit.isEmpty()||entry.equals(exit)||current.entryId.isEmpty()||current.exitId.isEmpty()||current.entryId.equals(current.exitId))
                            throw new IllegalStateException("The captured pair lost its distinct identities.");
                        legacyResponse=current;
                        return java.util.Arrays.asList(new ResponseNode(current.entryId,entry,"external".equals(metadata.optString("entry_kind"))),
                                new ResponseNode(current.exitId,exit,false));
                    }catch(Exception stale){throw new IllegalStateException("No captured complete legacy pair.",stale);}
                }
                if(chain.source.measurementOnly()||chain.candidatePrefix!=null||
                        !nodeChainReady(chain)||!AndroidHomeStateStore.ownsNodeChain(service,chain.home))
                    throw new IllegalStateException("No captured complete ordered path.");
                java.util.List<ResponseNode> nodes=new java.util.ArrayList<>();
                for(AndroidNodeStore.ChainSource member:chain.source.members)
                    nodes.add(new ResponseNode(member.id,member.profileId,member.imported));
                return nodes;
            }
        }
        void startResponse()throws Exception{
            synchronized(service.lock){
                requireResponseIdle();
                if(exitID.isEmpty())probe.startOrderedResponse(request);else probe.startResponse(request,exitID);
                started=true;requireCurrent();
            }
        }
        void requireResponseIdle(){
            synchronized(service.lock){
                requireCurrent();if(exitID.isEmpty())orderedResponseNodes();
                if(service.mtuSession!=null&&service.mtuSession.running())throw new IllegalStateException("Live HTTPS responses wait for the captured MTU operation.");
            }
        }
        void resumeResponseMTU(){
            synchronized(service.lock){requireCurrent();if(exitID.isEmpty())orderedResponseNodes();if(mtu!=null)mtu.resumeAfterResponse();}
        }
        boolean started(){return started;}
        int maximumRows(){
            if (chain == null || chain.capture.plan == null || chain.candidatePrefix != null) return 8;
            return Math.max(8, chain.execution == null ? chain.capture.plan.extendedLocalNodeCount() : chain.execution.plan.extendedOriginalNodeCount());
        }
        int maximumStatusBytes(){
            if (chain == null || chain.capture.plan == null || chain.candidatePrefix != null) return 16384;
            return Math.max(16384, chain.execution == null ? chain.capture.plan.extendedLocalStatusLimit() : chain.execution.plan.extendedOriginalStatusLimit());
        }
        private static org.json.JSONArray captureLocalRoles(AndroidNodeChainSession chain)throws Exception {
            org.json.JSONArray roles=new org.json.JSONArray();
            for(AndroidNodeStore.ChainSource member:chain.source.members)roles.put(member.imported?"public-path":"private-node");
            int count=roles.length();
            boolean graph=chain.capture.plan.registeredGraphNodeCount()==count || chain.capture.plan.originalPairedGraphNodeCount()==count;
            if((count>8||graph)&&(!graph && chain.capture.plan.extendedLocalNodeCount()!=count ||
                    !roles.toString().equals(chain.capture.plan.extendedLocalRolesJSON())))
                throw new IllegalStateException("The native measurement inventory differs from the original Local path.");
            return roles;
        }
        private void verifyLocalThroughput(String raw)throws Exception {
            if(localThroughputRoles==null)return;
            JSONObject status=new JSONObject(raw);
            org.json.JSONArray results=status.getJSONArray("results");
            int count=localThroughputRoles.length();
            if(!measuredExecution.isEmpty()&&!measuredExecution.equals(chain.provedExecution()))
                throw new IllegalStateException("The selected public-exit measurement changed execution.");
            if(!request.equals(status.get("request_id"))||results.length()>count||
                    status.getBoolean("complete")&&status.optString("failure").isEmpty()&&results.length()!=count)
                throw new IllegalStateException("The throughput result lost its original request or Local path.");
            for(int i=0;i<results.length();i++){
                JSONObject row=results.getJSONObject(i);
                String kind=localThroughputRoles.getString(i),role=i==0?"entry":i==count-1?"exit":"intermediate";
                boolean imported="public-path".equals(kind);
                String label="Cumulative "+(measuredExecution.isEmpty()?"":measuredExecution+" ")+"path through "+(imported?"custom node ":"node ")+(i+1)+" of "+count+(imported?" → Cloudflare edge":"");
                if(!chain.source.members.get(i).profileId.equals(row.get("node_id"))||!kind.equals(row.get("kind"))||
                        !role.equals(row.get("role"))||!label.equals(row.get("label"))||
                        row.has("benchmark")||row.has("response")||!(row.get("ready") instanceof Boolean))
                    throw new IllegalStateException("The throughput result identifies another original Local node.");
                if(row.getBoolean("ready")&&(!Integer.valueOf(8388608).equals(row.getJSONObject("download").get("bytes"))||
                        !Integer.valueOf(8388608).equals(row.getJSONObject("upload").get("bytes"))))
                    throw new IllegalStateException("The reported transfer differs from the original 8 MiB request.");
            }
        }
        String status()throws Exception{
            synchronized(service.lock){
                requireCurrent();
                String response=probe.statusJSON();
                requireCurrent();
                if(response==null||response.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>maximumStatusBytes())
                    throw new IllegalStateException("Oversized measurement status.");
                verifyLocalThroughput(response);
                return response;
            }
        }
        void cancel(){probe.cancel(request);}
        void drain()throws Exception{probe.drain(request);}
        interface Commit {void run()throws Exception;}
        void commit(Commit write)throws Exception{synchronized(service.lock){requireCurrent();write.run();}}
        /** Read-only receipt from this exact proved Home/native owner. */
        Network physicalNetwork(){
            synchronized(service.lock){
                requireCurrent();
                if(exitID.isEmpty())throw new IllegalStateException("An exact external path receipt is required.");
                if(physical==null||physical!=(tor!=null?service.torPhysicalNetwork:service.externalPhysicalNetwork))throw new IllegalStateException("The captured native physical owner changed.");
                if(tor!=null)service.requireTorNetwork(physical);else service.requireExternalNetwork(physical);
                requireCurrent();return physical;
            }
        }
        String requestID(){return request;}
        String configIdentity()throws Exception{return AndroidTorProfile.digest(config.getBytes(java.nio.charset.StandardCharsets.UTF_8));}
        String networkIdentity()throws Exception{return AndroidTorProfile.digest(network.getBytes(java.nio.charset.StandardCharsets.UTF_8));}
    }
    static boolean hasOrderedResponse(){
        LayeredVpnService service=currentService.get();
        AndroidNodeChainSession chain=service==null?null:service.nodeChainSession;
        return service!=null&&service.hopMeasurement!=null&&(chain!=null
                ?!chain.source.measurementOnly()&&chain.candidatePrefix==null
                :service.multihopMetadata!=null&&service.multihopHomeOwner!=null&&service.executionProved);
    }
    static HopMeasurementOwner captureHopMeasurement(String request)throws Exception{
        LayeredVpnService service=currentService.get();if(service==null||request==null||!request.matches("[0-9a-f]{32}"))throw new IllegalStateException("No captured path measurement session.");
        synchronized(service.lock){HopMeasurementOwner owner=new HopMeasurementOwner(service,request);owner.requireCurrent();return owner;}
    }
    static HopMeasurementOwner captureExternalHopMeasurement(String request,String exitID,String nativeSession,String homeSession,long pathGeneration)throws Exception{
        LayeredVpnService service=currentService.get();
        if(service==null||request==null||!request.matches("[0-9a-f]{32}")||exitID==null||exitID.isEmpty()||nativeSession==null||nativeSession.isEmpty())throw new IllegalStateException("No captured external measurement session.");
        synchronized(service.lock){
            AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(service);
            if(!home.sessionId.equals(homeSession)||home.pathGeneration!=pathGeneration)throw new IllegalStateException("The external request belongs to another Home owner.");
            HopMeasurementOwner owner=new HopMeasurementOwner(service,request,exitID,nativeSession,home);owner.requireCurrent();return owner;
        }
    }

    /** An immutable original member selection. Native profile IDs are distinct
     * from local store IDs and from paired cryptographic proof IDs. */
    static final class OrderedLatencyTarget {
        final AndroidNodeChainSession chain;
        final AndroidHomeStateStore.Snapshot home;
        final String source,config,node,kind,role,label,namespaceSource,namespaceConfig,requested,selected;
        final AndroidNodeChainExecutionCapture execution;
        final int position,count,extendedCount,pairedPrefixNodes;final String originalRoles;
        void requireOriginal(AndroidOrderedExecutionLatencyCapture captured)throws Exception {
            if(captured.registered) {
                if (chain.capture.plan==null || chain.capture.plan.registeredGraphNodeCount()!=count && chain.capture.plan.originalPairedGraphNodeCount()!=count
                        || !source.equals(captured.originalSource) || captured.externalFinal!=chain.source.members.get(count-1).imported)
                    throw new IllegalStateException("The selected benchmark changed its original registered inventory.");
                if (execution == null) throw new IllegalStateException("The original elected route has closed.");
                execution.plan.validateRegisteredGraphLatencyCapture(captured.raw);
                return;
            }
            if(captured.externalFinal!=chain.capture.externalFinal || (captured.originalSource!=null)!=(chain.capture.multipleImported||chain.capture.externalFinal))
                throw new IllegalStateException("The selected benchmark changed its original source family.");
            if(chain.capture.multipleImported||chain.capture.externalFinal){
                if(!source.equals(captured.originalSource))throw new IllegalStateException("The selected benchmark identifies a different ordered source.");
                if(captured.externalFinal)chain.capture.plan.validateExternalFinalLatencyCapture(captured.raw);
                else chain.capture.plan.validateMultipleImportedLatencyCapture(captured.raw);
            }
        }
        private OrderedLatencyTarget(AndroidNodeChainSession chain,AndroidHomeStateStore.Snapshot home,int position,int extendedCount,int packets,String roles)throws Exception {
            this.chain=chain;this.home=home;this.position=position;this.count=chain.source.members.size();
            AndroidNodeStore.ChainSource member=chain.source.members.get(position);
            source=chain.capture.sourceSHA256;config=chain.capture.configSHA256;node=member.profileId;
            execution=chain.execution;requested=chain.source.execution;selected=chain.provedExecution();
            this.extendedCount=extendedCount;
            pairedPrefixNodes=packets;originalRoles=roles;
            namespaceSource=execution==null?source:execution.sourceSHA256;
            namespaceConfig=execution==null?config:execution.configSHA256;
            kind=member.imported?"public-path":"private-node";
            role=position==0?"entry":position==chain.source.members.size()-1?"exit":"intermediate";
            String name=member.profile().optString("name",node).trim();if(name.isEmpty())name=node;if(name.length()>100)name=name.substring(0,100);
            label=(position+1)+". "+name+" ["+node+"] • "+chain.source.modes.get(position)+(member.imported?" • public HTTPS response":" • private Router response")
                    +(execution==null?"":" • "+("auto".equals(requested)?"Compare both; selected ":"Selected ")+("server".equals(selected)?"Server":"Local"));
        }
    }
    static java.util.List<OrderedLatencyTarget> orderedLatencyTargets() throws Exception {
        LayeredVpnService service=currentService.get();if(service==null)throw new IllegalStateException("Connect the ordered path before measuring its nodes.");
        synchronized(service.lock){
            AndroidNodeChainSession chain=service.nodeChainSession;AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(service);
            if(chain==null||!chain.orderedLatencyEligible()||!chain.healthy()||!home.connected||!"passed".equals(home.pathProof)||!home.sessionId.equals(chain.home.sessionId)||!"UP".equals(service.state)||service.explicitStop)
                throw new IllegalStateException("Fifty-response measurements require the complete proved typed ordered path.");
            java.util.List<OrderedLatencyTarget> targets=new java.util.ArrayList<>();
            int count=chain.source.members.size(),extendedCount=0;
            if(count>8){
                if(chain.candidatePrefix!=null||chain.capture.plan==null||chain.capture.plan.extendedLocalNodeCount()!=count && chain.capture.plan.registeredGraphNodeCount()!=count && chain.capture.plan.originalPairedGraphNodeCount()!=count
                        ||(chain.execution==null ? !"local".equals(chain.source.execution) : chain.execution.plan.extendedOriginalNodeCount()!=count))
                    throw new IllegalStateException("The sealed original plan does not own this extended benchmark inventory.");
                extendedCount=count;
            }
            int packets=0;String roles="";
            if (chain.execution==null && chain.capture.plan!=null &&
                    (chain.capture.plan.registeredGraphNodeCount()==count || chain.capture.plan.originalPairedGraphNodeCount()==count)) {
                roles=HopMeasurementOwner.captureLocalRoles(chain).toString();
            } else if(chain.execution==null && chain.source.members.get(count-1).imported) {
                roles=HopMeasurementOwner.captureLocalRoles(chain).toString();
                packets=1;
            } else if(extendedCount>8&&chain.execution==null){
                packets=chain.capture.plan.extendedMixedLocalPacketCount();
                boolean privateStream=false;
                for(int i=0;i<count;i++){
                    AndroidNodeStore.ChainSource member=chain.source.members.get(i);
                    if(i>0&&i<count-1&&!member.imported&&"shadowsocks".equals(chain.source.modes.get(i)))privateStream=true;
                }
                String captured=HopMeasurementOwner.captureLocalRoles(chain).toString();
                if(privateStream&&packets<1)
                    throw new IllegalStateException("The native benchmark roles differ from the original saved nodes.");
                if(privateStream)roles=captured;
            }
            for(int i=0;i<count;i++)targets.add(new OrderedLatencyTarget(chain,home,i,extendedCount,packets,roles));
            return java.util.Collections.unmodifiableList(targets);
        }
    }
    static final class OrderedLatencyOwner {
        private final LayeredVpnService service;
        private final HopMeasurementOwner original;
        private final OrderedLatencyTarget target;
        private final io.nekohasekai.libbox.RouterOrderedLatency facade;
        private final String request;
        private volatile boolean attempted,started,ended;
        private Long mtuObservation;
        private AndroidOrderedExecutionLatencyCapture executionCapture;
        private AndroidOrderedLatencyStore.Record completedRecord;
        private OrderedLatencyOwner(LayeredVpnService service,OrderedLatencyTarget target,String request)throws Exception {
            this.service=service;this.target=target;this.request=request;original=new HopMeasurementOwner(service,request);
            requireCurrent();
            facade=target.chain.newOrderedLatency(original.probe);
        }
        private void requireCurrent()throws Exception {requireCurrent(null);}
        private void requireCurrent(AndroidNodeStore.HistoryReadback readback)throws Exception {
            original.requireCurrent(readback);
            AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(service);
            if(currentService.get()!=service||target.chain!=service.nodeChainSession||target.chain!=original.chain
                    ||target.chain.sessionId==null||original.sessionFile!=service.activeSession||original.sessionFile==null
                    ||!target.chain.sessionId.equals(original.sessionFile.getName())||!original.config.equals(service.activeConfig)
                    ||!target.source.equals(target.chain.capture.sourceSHA256)||!target.config.equals(target.chain.capture.configSHA256)
                    ||target.execution!=target.chain.execution||!target.requested.equals(target.chain.source.execution)
                    ||!target.selected.equals(readback==null?target.chain.provedExecution():target.chain.provedExecutionForHistory(readback))
                    ||!target.namespaceSource.equals(target.execution==null?target.chain.capture.sourceSHA256:target.execution.sourceSHA256)
                    ||!target.namespaceConfig.equals(target.execution==null?target.chain.capture.configSHA256:target.execution.configSHA256)
                    ||!target.home.sessionId.equals(home.sessionId)||target.home.pathGeneration!=home.pathGeneration
                    ||!home.connected||!"node-chain".equals(home.logicalMode)||!"connected".equals(home.phase)||!"passed".equals(home.pathProof)
                    ||AndroidHomeStateStore.emergencyDisconnectPending(service)
                    ||!target.node.equals(target.chain.source.members.get(target.position).profileId))
                throw new IllegalStateException("The ordered fifty request lost its exact source, path or Home generation.");
            if(mtuObservation!=null&&!mtuObservation.equals(original.mtu==null?Long.valueOf(0L):original.mtu.proofObservationToken()))
                throw new IllegalStateException("The ordered benchmark MTU proof generation changed.");
            if(readback==null)target.chain.requireCurrent();else target.chain.requireHistoryCurrent(readback);
            // The UI/source namespace remains the preparation identity. The
            // actual receipt identity comes only from this original facade's
            // discovered projection, selected trial and generation.
            if(executionCapture!=null&&!ended&&!executionCapture.raw.equals(facade.captureJSON()))
                throw new IllegalStateException("The original execution benchmark capture changed.");
        }
        private void captureExecution()throws Exception {
            if(target.execution==null)return;
            AndroidOrderedExecutionLatencyCapture captured=new AndroidOrderedExecutionLatencyCapture(facade.captureJSON(),target.extendedCount);
            captured.requireSelection(target.requested,target.selected);
            target.requireOriginal(captured);
            for(int i=0;i<target.chain.source.members.size();i++){
                AndroidNodeStore.ChainSource member=target.chain.source.members.get(i);
                captured.requireNode(i,member.profileId,i==0?"entry":i==target.count-1?"exit":"intermediate",
                        member.imported?"public-path":"private-node",target.count);
            }
            executionCapture=captured;requireCurrent();
        }
        void start()throws Exception{synchronized(service.lock){
            requireCurrent();if(ended||attempted||service.mtuSession!=null&&service.mtuSession.running())throw new IllegalStateException("The captured MTU or benchmark worker has not joined.");
            mtuObservation=original.mtu==null?Long.valueOf(0L):original.mtu.proofObservationToken();
            if(mtuObservation==null)throw new IllegalStateException("The original ordered MTU proof is changing.");
            // The owner has already been returned to the retained worker. A
            // failed/changed capture therefore still leaves its exact facade
            // reachable for cancellation and joined cleanup.
            attempted=true;captureExecution();facade.start(request,target.node);started=true;requireCurrent();
        }}
        boolean started(){return started;}
        String status()throws Exception{synchronized(service.lock){requireCurrent();String result=facade.statusJSON();requireCurrent();return result;}}
        String saved()throws Exception{synchronized(service.lock){requireCurrent();String result=facade.savedJSON(target.node);requireCurrent();return result;}}
        AndroidOrderedLatencyStore.Record completed()throws Exception{synchronized(service.lock){
            requireCurrent();
            if(ended||!started)throw new IllegalStateException("The original benchmark has no active completed receipt.");
            String status=status(),saved=saved();
            AndroidOrderedLatencyStore.Record record=executionCapture==null
                    ?AndroidOrderedLatencyStore.completed(status,saved,request,target.source,target.config,target.position,target.node,target.kind,"",false,target.extendedCount,target.extendedCount>8 && target.chain.execution==null && !target.chain.capture.multipleImported && !target.chain.source.members.get(target.count-1).imported,target.pairedPrefixNodes,target.originalRoles)
                    :AndroidOrderedLatencyStore.completed(status,saved,request,executionCapture.source,executionCapture.config,target.position,target.node,target.kind,executionCapture.selected,executionCapture.originalSource!=null,target.extendedCount,false,0,executionCapture.privateStreamRoles,executionCapture.externalFinal);
            if(target.execution!=null&&executionCapture==null)throw new IllegalStateException("The actual execution capture is missing.");
            if(executionCapture!=null)executionCapture.requireRecord(record);
            if(!record.role.equals(target.role)||record.count!=target.count)throw new IllegalStateException("The receipt names another ordered inventory.");
            requireCurrent();completedRecord=record;return record;
        }}
        void cancel(){facade.cancel(request);}
        void drain()throws Exception{if(started)facade.drain(request);}
        void close()throws Exception{synchronized(service.lock){if(!ended){target.chain.closeOrderedLatency(facade);ended=true;}}}
        void requireDelivery()throws Exception{synchronized(service.lock){requireCurrent();}}
        /** Called on the retained benchmark worker, never for a UI-only
         * history lookup. A successful Close is cleanup, not current proof.
         * This read-only native check observes the same borrowed measurement
         * after close; it cannot construct a new facade or rerun Compare. */
        private void requireHistoryAuthority()throws Exception {
            requireCurrent();
            if(target.execution!=null){
                if(!ended||executionCapture==null||completedRecord==null)throw new IllegalStateException("The original execution receipt has not joined.");
                facade.validateClosedCapture(request,executionCapture.raw);
                requireCurrent();
            }
        }
        void commit(AndroidOrderedLatencyStore.Record record,AndroidOrderedLatencyStore.Guard cancellation)throws Exception {
            synchronized(service.lock){
                // Fresh native proof may protect a socket through the Java
                // source/Home callbacks. Join it before taking either Home or
                // private-file monitors, so those callbacks can make progress.
                // The original service and MTU lease remain owned throughout.
                cancellation.require();requireHistoryAuthority();
                AndroidOrderedLatencySourceTransaction.run(target.chain.source,readback->{
                requireCurrent(readback);if(!ended||!started)throw new IllegalStateException("The original ordered benchmark facade has not joined.");
                if(record==null||record!=completedRecord)throw new IllegalStateException("The result is not this original worker's completed receipt.");
                record.require(executionCapture==null?target.source:executionCapture.source,executionCapture==null?target.config:executionCapture.config,target.position,target.node,target.kind,request);
                if(!record.role.equals(target.role)||record.count!=target.chain.source.members.size())throw new IllegalStateException("The receipt names another ordered inventory.");
                if(executionCapture==null){
                    if(target.execution!=null)throw new IllegalStateException("The selected execution lost its native capture.");
                    AndroidOrderedLatencyStore.save(service,record,()->{cancellation.require();requireCurrent(readback);});
                }else{
                    executionCapture.requireRecord(record);
                    AndroidOrderedExecutionLatencyStore.Entry entry=new AndroidOrderedExecutionLatencyStore.Entry(
                            target.namespaceSource,target.namespaceConfig,target.requested,executionCapture,record);
                    AndroidOrderedExecutionLatencyStore.save(service,entry,()->{cancellation.require();requireCurrent(readback);});
                }
                return null;
                });
            }
        }
        String requestID(){return request;}
    }
    static OrderedLatencyOwner captureOrderedLatency(String request,OrderedLatencyTarget target)throws Exception {
        LayeredVpnService service=currentService.get();if(service==null||target==null||request==null||!request.matches("[0-9a-f]{32}"))throw new IllegalStateException("No captured ordered fifty request.");
        synchronized(service.lock){return new OrderedLatencyOwner(service,target,request);}
    }

    /** The request retains its exact old DNS handle after network/Box replacement.
     * Status/start require the live owner; cancel/drain always reach that handle. */
    static final class DNSMeasurementOwner {
        private final LayeredVpnService service;
        private final io.nekohasekai.libbox.RouterDNSMeasurement probe;
        private final CommandServer server;
        private final AndroidTorSession tor;
        private final AndroidExternalSession external;
        private final long generation;
        final String request,nodeID,sessionID;
        private final String network;
        private volatile boolean attempted;
        private DNSMeasurementOwner(LayeredVpnService service,String request,String nodeID){
            this.service=service;this.request=request;this.nodeID=nodeID;
            probe=service.dnsMeasurement;server=service.commandServer;generation=service.lifecycle.get();network=service.executionNetwork;
            tor=service.torSession;external=service.externalSession;
            sessionID=tor!=null?tor.sessionID:external!=null?external.sessionID:"";
        }
        private void requireCurrent(){
            if(probe==null||server==null||service.dnsMeasurement!=probe||service.commandServer!=server||generation!=service.lifecycle.get()
                    ||service.explicitStop||!"UP".equals(service.state)||network.isEmpty()||"[]".equals(network)||!network.equals(service.executionNetworkIdentity())
                    ||(tor==null)==(external==null)||tor!=service.torSession||external!=service.externalSession
                    ||tor!=null&&(!nodeID.equals(tor.externalID)||!tor.healthy())||external!=null&&(!nodeID.equals(external.externalID)||!external.healthy()))
                throw new IllegalStateException("Connect and prove this external DNS path before comparing resolvers.");
        }
        void start(String transport)throws Exception{
            synchronized(service.lock){
                requireCurrent();
                if(service.mtuSession!=null&&service.mtuSession.running())throw new IllegalStateException("MTU Retest has not drained.");
                attempted=true;probe.start(request,transport);requireCurrent();
            }
        }
        boolean attempted(){return attempted;}
        String status()throws Exception{
            synchronized(service.lock){requireCurrent();String response=probe.statusJSON();requireCurrent();if(response==null||response.length()>65536)throw new IllegalStateException("Oversized native DNS measurement status.");return response;}
        }
        void cancel(){probe.cancel(request);}
        void drain()throws Exception{probe.drain(request);}
    }
    static DNSMeasurementOwner captureDNSMeasurement(String request,String nodeID)throws Exception{
        LayeredVpnService service=currentService.get();
        if(service==null||request==null||!request.matches("[0-9a-f]{32}")||nodeID==null||nodeID.isEmpty())throw new IllegalStateException("No captured external DNS measurement session.");
        synchronized(service.lock){DNSMeasurementOwner owner=new DNSMeasurementOwner(service,request,nodeID);owner.requireCurrent();return owner;}
    }
    static String torProofJSON(String sessionID, String externalID) throws Exception {
        LayeredVpnService service = currentService.get();
        AndroidTorSession captured = service == null ? null : service.torSession;
        if (captured == null || !"UP".equals(service.state) || service.explicitStop) throw new IllegalStateException("The captured Tor VPN proof is unavailable.");
        return captured.result(sessionID, externalID);
    }
    static String torExitIP(String sessionID, String externalID) throws Exception {
        return new JSONObject(torProofJSON(sessionID, externalID)).getString("ip");
    }
    static String torExecution(String sessionID, String externalID) throws Exception {
        LayeredVpnService service = currentService.get();
        AndroidTorSession captured = service == null ? null : service.torSession;
        if (captured == null || !"UP".equals(service.state) || service.explicitStop) throw new IllegalStateException("The captured Tor execution receipt is unavailable.");
        return captured.execution(sessionID, externalID);
    }
    static String externalExitIP(String sessionID, String externalID) throws Exception {
        LayeredVpnService service = currentService.get();
        AndroidExternalSession captured = service == null ? null : service.externalSession;
        if (captured == null || !"UP".equals(service.state) || service.explicitStop) throw new IllegalStateException("The captured external VPN proof is unavailable.");
        return new JSONObject(captured.result(sessionID, externalID)).getString("ip");
    }
    static String externalExecution(String sessionID,String externalID)throws Exception {
        LayeredVpnService service=currentService.get();AndroidExternalSession captured=service==null?null:service.externalSession;
        if(captured==null||!"UP".equals(service.state)||service.explicitStop)throw new IllegalStateException("The captured external execution receipt is unavailable.");
        return captured.execution(sessionID,externalID);
    }
    private Runnable captureMultihopCancellation(){
        final AndroidNodeChainSession chain=nodeChainSession;
        final AndroidMAXProfilePreparation.Adopted max=maxSession;
        final AndroidTorSession tor=torSession;
        final AndroidExternalSession external=externalSession;
        final AndroidMTUSession mtu=mtuSession;
        final CommandServer owned=commandServer;
        final io.nekohasekai.libbox.RouterHopMeasurement probe=hopMeasurement;
        final io.nekohasekai.libbox.RouterDNSMeasurement dns=dnsMeasurement;
        final io.nekohasekai.libbox.RouterMultihop plan=executionController;
        return ()->{
            if(chain!=null)chain.cancel();if(max!=null)max.cancel();if(tor!=null)tor.cancel();if(external!=null)external.cancel();
            if(mtu!=null)mtu.networkChanged();if(owned!=null)Libbox.routerInvalidatePerformance(owned);
            if(probe!=null)probe.networkChanged();if(dns!=null)dns.networkChanged();if(plan!=null)plan.networkChanged();
        };
    }
    private void cancelMultihopComparison(){captureMultihopCancellation().run();}
    private String executionNetworkIdentity(){
        java.util.ArrayList<String> values=new java.util.ArrayList<>();
        try{for(Network network:connectivity.getAllNetworks()){
            NetworkCapabilities caps=connectivity.getNetworkCapabilities(network);
            LinkProperties links=connectivity.getLinkProperties(network);
            if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||links==null)continue;
            values.add(network.toString()+":"+links.getInterfaceName()+":"+links.getLinkAddresses());
        }}catch(Exception failure){return "";}
        java.util.Collections.sort(values);return values.toString();
    }
    private final Runnable executionWatch=new Runnable(){public void run(){
        io.nekohasekai.libbox.RouterMultihop plan=executionController;AndroidTorSession tor=torSession;AndroidExternalSession external=externalSession;AndroidMAXProfilePreparation.Adopted max=maxSession;AndroidNodeChainSession chain=nodeChainSession;if(plan==null&&hopMeasurement==null&&dnsMeasurement==null&&tor==null&&external==null&&max==null&&chain==null)return;
        if(chain!=null){observeNodeChain(chain);executionHandler.postDelayed(this,500);return;}
        if(max!=null&&!max.current(false)||!executionNetwork.equals(executionNetworkIdentity())||(executionProved&&plan!=null&&!plan.healthy())||(executionProved&&tor!=null&&!tor.healthy())||(executionProved&&external!=null&&!external.healthy())||(chain!=null&&executionProved&&!nodeChainProofCurrent(chain))){
            if(external!=null)AndroidHomeStateStore.failedPolicyExternal(LayeredVpnService.this,externalHomeOwner,"The captured external exit, entry, DNS or network changed; reconnect to prove the path.",false);
            if(chain!=null)AndroidHomeStateStore.failedNodeChain(LayeredVpnService.this,chain.home,"The original ordered source, native proof or physical network changed; reconnect to prove every member.",false);
            cancelMultihopComparison();executor.execute(()->{if(tor!=null&&torSession!=tor||external!=null&&externalSession!=external||max!=null&&maxSession!=max||chain!=null&&nodeChainSession!=chain)return;shutdownRetainingOwner("FAILED",chain!=null?"The complete ordered path lost its original source, network or native proof.":max!=null?"The captured MAX source or physical network changed; reconnect to prove the path.":tor!=null?"The captured Tor network or circuit changed; reconnect to prove the path.":external!=null?"The captured external exit, entry, DNS or network changed; reconnect to prove the path.":"Multihop network or server lease changed; reconnect to compare again.");});return;
        }
        executionHandler.postDelayed(this,500);
    }};
    private void observeNodeChain(AndroidNodeChainSession captured) {
        if (hostDestroyed || !nodeChainObservationPending.compareAndSet(false, true)) return;
        final long generation=lifecycle.get();final CommandServer server=commandServer;final AndroidMTUSession mtu=mtuSession;
        try { nodeChainObservations.execute(() -> {
            boolean current;
            try {
                captured.requireCurrent();
                current = !executionProved || (captured.candidatePrefix==null?nodeChainProofCurrent(captured):nodeChainCandidatePrefixCurrent(captured));
            } catch(Exception retired) { current=false; }
            final boolean proved=current;
            nodeChainObservationPending.set(false);
            executionHandler.post(() -> {
                if(hostDestroyed||nodeChainSession!=captured||commandServer!=server||mtuSession!=mtu||generation!=lifecycle.get())return;
                if(proved)return;
                AndroidHomeStateStore.failedNodeChain(this,captured.home,"The original ordered source, network or native proof changed; reconnect to prove every member.",false);
                captured.cancel();
                executor.execute(()->{if(nodeChainSession==captured&&commandServer==server&&generation==lifecycle.get())shutdownRetainingOwner("FAILED","The complete ordered path lost its original native proof.");});
            });
        }); } catch(java.util.concurrent.RejectedExecutionException stopped) { nodeChainObservationPending.set(false); }
    }
    private volatile ParcelFileDescriptor tunDescriptor;
    private volatile ParcelFileDescriptor lockdownAdmissionDescriptor;
    private volatile File strictPolicySession;
    private AndroidStartLayerRelay startLayerRelay;
    private volatile File activeSession;
    private String activeMode = "";
    private String activeConfig = "";
    private volatile String state = "DOWN";
    private volatile NativeSingBoxController.SessionInfo stateOwner;
    private volatile boolean explicitStop;
    private volatile boolean appCommandReceived, retiringUnownedFrameworkStart;

    private ConnectivityManager connectivity;
    private Network initialPhysicalNetwork;
    private volatile PhysicalInterfaceMonitor interfaceMonitor;

    @Override public void onCreate() {
        super.onCreate();
        connectivity = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        ensureNotificationChannel();
        synchronized (PUBLICATION_LOCK) {
            currentService=new java.lang.ref.WeakReference<>(this);
        }
        ServiceQualification observed=serviceQualification;
        if(observed!=null)observed.created(this);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if(ACTION_START.equals(action)||ACTION_STOP.equals(action)||ACTION_STOP_NODE_CHAIN.equals(action))
            appCommandReceived=true;
        if(SERVICE_INTERFACE.equals(action)) {
            retireUnownedFrameworkStart(startId);
            return Service.START_NOT_STICKY;
        }
        if (ACTION_STOP_NODE_CHAIN.equals(action)) {
            final String id = intent.getStringExtra(EXTRA_SESSION_ID);
            final long command = intent.getLongExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, 0L);
            final AndroidNodeChainSession captured = AndroidNodeChainSession.pending(id);
            final long stopGeneration = lifecycle.get();
            if (captured != null) captured.cancel();
            executor.execute(() -> {
                try {
                if (captured != null && !captured.released()) {
                    if (captured.hasHost()) {
                        captured.requestStop(() -> completeNodeChainStop(captured, command, stopGeneration));
                        return;
                    }
                    else captured.discardUnstarted();
                }
                completeNodeChainStop(captured, command, stopGeneration);
                } catch (Exception pending) { reportCleanupPending(pending); }
            });
            return Service.START_NOT_STICKY;
        }
        if (ACTION_STOP.equals(action)) {
            AndroidNodeChainSession retained = AndroidNodeChainSession.retained();
            if (retained != null && retained.hasHost() && nodeChainSession != retained) {
                final long command = intent.getLongExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, 0L);
                final long stopGeneration = lifecycle.get();
                retained.cancel();
                retained.requestStop(() -> completeNodeChainStop(retained, command, stopGeneration));
                return Service.START_NOT_STICKY;
            }
            lifecycle.incrementAndGet();
            explicitStop = true;
            AndroidMAXProfilePreparation.cancelActive();
            cancelMultihopComparison();
            final long command = intent.getLongExtra(AndroidServiceStopConfirmation.EXTRA_COMMAND, 0L);
            executor.execute(() -> {
                if (!shutdownRetainingOwner("DOWN", "")) return;
                // Do not acknowledge in finally: failed teardown must remain busy.
                AndroidServiceStopConfirmation.acknowledge(STATE_KEY, command);
                QualificationAttempt observed=qualificationAttempt;
                if(observed!=null)synchronized(observed){observed.stopCommand=command;observed.acknowledged=command;}
            });
            return Service.START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) return Service.START_NOT_STICKY;

        final String sessionId = intent.getStringExtra(EXTRA_SESSION_ID);
        final String modeId = intent.getStringExtra(EXTRA_MODE_ID);
        final String maxOwner = intent.getStringExtra(AndroidMAXProfilePreparation.EXTRA_OWNER);
        final String homeSession = intent.getStringExtra(EXTRA_HOME_SESSION_ID);
        final String comparisonSession = intent.getStringExtra(EXTRA_TOR_COMPARISON);
        if (nodeChainSession != null) { rejectTorComparisonStart(startId); return Service.START_NOT_STICKY; }
        AndroidNodeChainSession retained = AndroidNodeChainSession.retained();
        if (retained != null && (!retained.sessionId.equals(sessionId) || !retained.permitsStart(modeId, homeSession))) {
            rejectTorComparisonStart(startId); return Service.START_NOT_STICKY;
        }
        if (AndroidNodeChainSession.MODE.equals(modeId)) {
            AndroidNodeChainSession captured = AndroidNodeChainSession.pending(sessionId);
            if (captured == null || !captured.permitsStart(modeId, homeSession)) {
                rejectTorComparisonStart(startId); return Service.START_NOT_STICKY;
            }
        }
        TorCompareTrial trial;
        synchronized(TOR_COMPARE_LOCK){trial=reservedTorCompare!=null&&reservedTorCompare.prepared.sessionId.equals(sessionId)?reservedTorCompare:null;}
        final long generation;
        if(comparisonSession!=null){
            if(!comparisonSession.equals(sessionId)||trial==null||!trial.bind(this)){
                rejectTorComparisonStart(startId);return Service.START_NOT_STICKY;
            }
            generation=trial.generation;
        }else{
            boolean reserved; synchronized(TOR_COMPARE_LOCK){reserved=reservedTorCompare!=null;}
            if(reserved){rejectTorComparisonStart(startId);return Service.START_NOT_STICKY;}
            generation=lifecycle.incrementAndGet();explicitStop=false;
        }
        startForeground(NOTIFICATION_ID, buildNotification("Starting layered VPN…"));
        final String deviceMTU=intent.getStringExtra(AndroidDeviceMTU.KEY);
        ServiceQualification observed=serviceQualification;
        final QualificationAttempt attempt=observed==null?null:observed.start(this,generation,sessionId,modeId);
        qualificationAttempt=attempt;
        executor.execute(() -> {
            try { startLayered(sessionId, modeId, generation, maxOwner, homeSession, deviceMTU, attempt); }
            finally { if(attempt!=null)synchronized(attempt){attempt.finished=true;} }
        });
        return Service.START_NOT_STICKY;
    }

    private void retireUnownedFrameworkStart(int startId) {
        // This main-thread callback must not wait behind native startup or
        // teardown once this host's monotonic state already forbids retirement.
        // Keep the complete locked recheck for any change after this fast read.
        if(appCommandReceived||hostDestroyed||lifecycle.get()!=0)return;
        synchronized(lock) {
            // Settings can start an empty Always-on host while changing only
            // lockdown. START_NOT_STICKY does not retire that started instance.
            // Any accepted app command, including a queued stop acknowledgment,
            // keeps its original host even before native resources are assigned.
            if(currentService.get()!=this||hostDestroyed||appCommandReceived||lifecycle.get()!=0
                    ||executor.isShutdown()||nodeChainObservations.isShutdown()||!"DOWN".equals(state)
                    ||stateOwner!=null||activeSession!=null||commandServer!=null
                    ||tunDescriptor!=null||lockdownAdmissionDescriptor!=null||strictPolicySession!=null
                    ||mtuSession!=null||nodeChainSession!=null||nodeChainCleanup!=null||executionController!=null
                    ||hopMeasurement!=null||dnsMeasurement!=null||startLayerRelay!=null||interfaceMonitor!=null
                    ||torSession!=null||torCompareTrial!=null||torCleanup!=null||externalSession!=null||maxSession!=null
                    ||torOwner||externalOwner||executionProved||performanceActive
                    ||torHomeOwner!=null||externalHomeOwner!=null||multihopHomeOwner!=null)return;
            retiringUnownedFrameworkStart=true;
            // The framework uses startService here; no VPN or foreground owner
            // is created. A later start ID cannot be stopped by this request.
            stopSelf(startId);
        }
    }

    private void rejectTorComparisonStart(int startId){
        // A cancelled startForegroundService delivery still has to satisfy
        // Android's foreground-start contract. Never touch a retained path;
        // stopSelf(startId) also cannot stop a later framework start command.
        if(commandServer==null&&activeSession==null&&torCompareTrial==null
                &&!("UP".equals(state)||"STARTING".equals(state)||"STOPPING".equals(state))){
            startForeground(NOTIFICATION_ID,buildNotification("Cancelled Tor comparison…"));
            stopForeground(STOP_FOREGROUND_REMOVE);stopSelf(startId);
        }
    }

    private void startLayered(String sessionId, String modeId, long generation, String maxOwner, String homeSession, String deviceMTUSource, QualificationAttempt observedStart) {
        TorCompareTrial comparison=torCompareTrial;
        if(comparison!=null&&!comparison.prepared.sessionId.equals(sessionId))comparison=null;
        final TorCompareTrial capturedComparison=comparison;
        final boolean rejected;
        synchronized (lock) {
            rejected=generation != lifecycle.get() || explicitStop || capturedComparison!=null&&(capturedComparison.cancelled||!capturedComparison.owner.current())
                    || "STARTING".equals(state) || "UP".equals(state) || torOwner || externalOwner || nodeChainSession != null;
            if(!rejected){
                stateOwner=new NativeSingBoxController.SessionInfo(sessionId,modeId);
                publish("STARTING", modeId, "");
            }
        }
        if(rejected){
            if(observedStart!=null)observedStart.phase("rejected-before-start");
            AndroidMAXProfilePreparation.discardPrepared(sessionId,maxOwner);
            AndroidNodeChainSession chain = AndroidNodeChainSession.pending(sessionId);
            if (chain != null && nodeChainSession != chain) {
                try { chain.discardUnstarted(); }
                catch (Exception pending) { Log.w(TAG, "Rejected ordered source retains its pending cleanup", pending); }
            } else if (chain == null) discardPreparedSession(this,sessionId);
            if(capturedComparison!=null){capturedComparison.finished(false,"Tor candidate was cancelled before native startup.");closeTorCompareTrial(capturedComparison,"");}
            return;
        }
        AndroidMAXProfilePreparation.Adopted preparedMAX = null;
        io.nekohasekai.libbox.RouterMultihop preparedExecution=null;
        AndroidNodeChainSession preparedChain = null;
        boolean executionAdopted=false;
        try {
            if(observedStart!=null)observedStart.phase("launch-admission");
            AndroidDeviceMTU deviceMTU=AndroidDeviceMTU.fromLaunch(this,deviceMTUSource);
            if (VpnService.prepare(this) != null) throw new RevokedException("Android VPN permission is missing or was revoked.");
            if (!safeToken(sessionId) || !safeToken(modeId)) throw new IllegalArgumentException("Invalid layered session metadata.");

            File sessionsRoot = new File(getFilesDir(), "layered-sessions").getCanonicalFile();
            File session = new File(sessionsRoot, sessionId).getCanonicalFile();
            if (!session.getParentFile().equals(sessionsRoot) || !session.isDirectory()) throw new IllegalStateException("Layered session is missing or unsafe.");
            final boolean strictRequested = new File(session, AndroidKillSwitchPolicy.SESSION_MARKER).isFile();
            if (strictRequested) {
                QualificationAttempt observed=qualificationAttempt;
                if(observed!=null)synchronized(observed){observed.strictMarker=true;}
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    throw new IllegalStateException("Strict Android kill switch requires Android 10 or newer lockdown APIs.");
                }
                // Android's live policy APIs require an established VPN interface.
                // Read them on the owned, unread admission TUN before native startup.
            }
            File configFile = new File(session, "sing-box.json").getCanonicalFile();
            if (!configFile.getParentFile().equals(session) || !configFile.isFile()) throw new IllegalStateException("Layered session has no sing-box.json.");
            String config = new String(readLimited(configFile, MAX_CONFIG), java.nio.charset.StandardCharsets.UTF_8);
            File chainFile = new File(session, AndroidNodeChainCapture.SESSION_FILE);
            if (AndroidNodeChainSession.MODE.equals(modeId)) {
                preparedChain = AndroidNodeChainSession.claim(this, session, sessionId, modeId, config, homeSession);
            } else if (chainFile.exists()) throw new IllegalStateException("Ordered source metadata cannot be adopted by another native mode.");
            File torFile = new File(session, AndroidTorProfile.SESSION_FILE).getCanonicalFile();
            JSONObject torMetadata = null;
            if (torFile.exists()) {
                if (!torFile.isFile() || !torFile.getParentFile().equals(session)) throw new IllegalStateException("Tor metadata has no private session owner.");
                torMetadata = AndroidTorProfile.session(config, AndroidTorProfile.strictText(readLimited(torFile, AndroidTorProfile.MAX_METADATA)), sessionId, modeId);
            } else if ("standard-tor".equals(modeId) || "standard-tor-bridge".equals(modeId)
                    || "standard-direct-tor".equals(modeId) || "standard-direct-tor-bridge".equals(modeId)) {
                throw new IllegalStateException("The requested Tor VPN has no captured proof metadata.");
            }
            File externalFile = new File(session, AndroidExternalPolicy.SESSION_FILE).getCanonicalFile();
            JSONObject externalMetadata = null;
            AndroidHomeStateStore.Snapshot externalHome = null;
            String externalProtocol = modeId.startsWith("standard-direct-") ? modeId.substring("standard-direct-".length())
                    : modeId.startsWith("standard-") ? modeId.substring("standard-".length()) : "";
            if (externalFile.exists()) {
                if (torMetadata != null || !externalFile.isFile() || !externalFile.getParentFile().equals(session)) throw new IllegalStateException("External policy has no exclusive private session owner.");
                externalMetadata = AndroidExternalPolicy.session(config, AndroidTorProfile.strictText(readLimited(externalFile, AndroidExternalPolicy.MAX_METADATA)), sessionId, modeId);
                externalHome = captureExternalHome(externalMetadata, homeSession);
            } else if (AndroidExternalPolicy.supports(externalProtocol)) {
                throw new IllegalStateException("The ordinary external VPN has no captured policy and proof metadata.");
            }
            if (externalMetadata != null || torMetadata != null) {
                boolean required = externalMetadata != null
                        ? AndroidExternalProtection.externalCapture(new JSONObject(externalMetadata.getString("capture_json")))
                        : AndroidExternalProtection.torCapture(torMetadata);
                AndroidExternalProtection.requireSession(strictRequested, required, Build.VERSION.SDK_INT);
            }
            preparedMAX = AndroidMAXProfilePreparation.claim(this, session, sessionId, modeId, config, maxOwner);

            File base = new File(getFilesDir(), "libbox-base");
            File temp = new File(getCacheDir(), "libbox-temp");
            if ((!base.isDirectory() && !base.mkdirs()) || (!temp.isDirectory() && !temp.mkdirs())) throw new IllegalStateException("Cannot create libbox runtime directories.");
            SetupOptions setup = new SetupOptions();
            setup.setBasePath(base.getAbsolutePath());
            setup.setWorkingPath(session.getAbsolutePath());
            setup.setTempPath(temp.getAbsolutePath());
            setup.setFixAndroidStack(true);
            setup.setLogMaxLines(2000);
            setup.setDebug(false);
            if(observedStart!=null)observedStart.phase("native-setup");
            Libbox.setup(setup);
            if (torMetadata != null) {
                File noBackup = getNoBackupFilesDir().getCanonicalFile();
                if (!noBackup.isDirectory() && !noBackup.mkdirs()) throw new IllegalStateException("Cannot create private Tor state storage.");
                Libbox.routerTorSetStateDirectory(new File(noBackup, "routervpn-tor").getAbsolutePath());
            }
            // The immutable factory owns no peer or network. Each compiled PQ
            // endpoint creates its own protocol under this service's VPN owner.
            RouterPQNative.install();
            String hopMetadata=null;
            File executionFile=new File(session,"routervpn-multihop.json").getCanonicalFile();
            File entryLayerFile=new File(session,AndroidMultihopStartLayer.SESSION_FILE).getCanonicalFile();
            File exitLayerFile=new File(session,AndroidMultihopStartLayer.EXIT_SESSION_FILE).getCanonicalFile();
            File importedEntryFile=new File(session,AndroidImportedRouterPath.SESSION_FILE).getCanonicalFile();
            requireOwnedImportedFiles(session,modeId,executionFile,entryLayerFile,exitLayerFile,importedEntryFile);
            if(exitLayerFile.exists()&&(!executionFile.isFile()||!exitLayerFile.getParentFile().equals(session)))throw new IllegalStateException("Exit Start Layer has no owned multihop session.");
            if (entryLayerFile.exists() && (!executionFile.isFile() || !entryLayerFile.getParentFile().equals(session))) {
                throw new IllegalStateException("Entry Start Layer has no owned multihop session.");
            }
            if(executionFile.isFile()){
                if (torMetadata != null || externalMetadata != null) throw new IllegalStateException("A captured external path cannot adopt a second multihop execution owner.");
                if(!modeId.startsWith("multihop-")||!executionFile.getParentFile().equals(session))throw new IllegalStateException("Unowned multihop metadata.");
                String metadata=new String(readLimited(executionFile,16384),java.nio.charset.StandardCharsets.UTF_8);
                hopMetadata=metadata;
                String execution=new JSONObject(metadata).optString("execution","local");
                if(!java.util.Arrays.asList("local","server","auto").contains(execution))throw new IllegalArgumentException("Unknown multihop execution.");
                String captured=null;
                if(entryLayerFile.exists()) {
                    if(!entryLayerFile.isFile())throw new IllegalStateException("Captured entry layer is not a private file.");
                    byte[] raw=readLimited(entryLayerFile,AndroidMultihopStartLayer.MAX_BYTES);
                    captured=java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(raw)).toString();
                }
                String capturedExit=null;
                if(exitLayerFile.exists()){
                    if(!exitLayerFile.isFile())throw new IllegalStateException("Captured exit layer is not a private file.");
                    byte[] raw=readLimited(exitLayerFile,AndroidMultihopStartLayer.MAX_BYTES);
                    capturedExit=java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(raw)).toString();
                }
                if(importedEntryFile.isFile()){
                    AndroidImportedRouterPath.requireSessionMode(modeId,metadata);
                    String original=AndroidTorProfile.strictText(readLimited(importedEntryFile,AndroidImportedRouterPath.MAX_INPUT));
                    AndroidExternalProtection.requireSession(strictRequested,
                            AndroidImportedRouterPath.requiresProtection(original),Build.VERSION.SDK_INT);
                    preparedExecution=AndroidImportedRouterPath.prepareExecution(config,metadata,original);
                }else preparedExecution=AndroidMultihopStartLayer.prepareExecution(config,metadata,captured,capturedExit);
                if(preparedExecution!=null)config=preparedExecution.config();
            }
            String capturedMTU="";
            File mtuFile=new File(session,"routervpn-mtu.json").getCanonicalFile();
            if(mtuFile.isFile()){
                if(!mtuFile.getParentFile().equals(session))throw new IllegalStateException("Unowned MTU profile file.");
                capturedMTU=new String(readLimited(mtuFile,256*1024),java.nio.charset.StandardCharsets.UTF_8);
            }
            Libbox.checkConfig(config);
            final String chainNetwork = preparedChain == null ? "" : executionNetworkIdentity();
            if (preparedChain != null && (chainNetwork.isEmpty() || "[]".equals(chainNetwork))) throw new IllegalStateException("The ordered path requires its original physical network before native startup.");
            Network chainPhysical = preparedChain == null ? null : connectivity.getActiveNetwork();
            if (preparedChain != null && (chainPhysical == null || connectivity.getNetworkCapabilities(chainPhysical) == null
                    || connectivity.getNetworkCapabilities(chainPhysical).hasTransport(NetworkCapabilities.TRANSPORT_VPN)))
                throw new IllegalStateException("The ordered graph requires its captured physical socket owner before the VPN starts.");
            String torNetwork = torMetadata == null ? "" : executionNetworkIdentity();
            if (torMetadata != null && (torNetwork.isEmpty() || "[]".equals(torNetwork))) throw new IllegalStateException("Tor requires the captured underlying network before startup.");
            Network torPhysical = torMetadata == null ? null : capturedComparison==null?connectivity.getActiveNetwork():capturedComparison.physical.network;
            if (torMetadata != null && (torPhysical == null || connectivity.getNetworkCapabilities(torPhysical) == null
                    || connectivity.getNetworkCapabilities(torPhysical).hasTransport(NetworkCapabilities.TRANSPORT_VPN))) throw new IllegalStateException("Tor requires an owned physical network before the VPN starts.");
            if(capturedComparison!=null&&(torMetadata==null||!capturedComparison.physical.current(true)||!capturedComparison.owner.current()
                    ||!capturedComparison.execution.equals(AndroidTorProfile.execution(torMetadata))||!capturedComparison.externalID.equals(torMetadata.getString("external_id"))))
                throw new IllegalStateException("Tor comparison candidate differs from its captured source or physical network.");
            String externalNetwork = externalMetadata == null ? "" : executionNetworkIdentity();
            Network externalPhysical = externalMetadata == null ? null : connectivity.getActiveNetwork();
            if (externalMetadata != null && (externalNetwork.isEmpty() || "[]".equals(externalNetwork) || externalPhysical == null
                    || connectivity.getNetworkCapabilities(externalPhysical) == null
                    || connectivity.getNetworkCapabilities(externalPhysical).hasTransport(NetworkCapabilities.TRANSPORT_VPN))) throw new IllegalStateException("External VPN requires its captured physical network before startup.");
            if (preparedMAX != null && (!preparedMAX.current(true)
                    || torPhysical != null && !preparedMAX.physical.network.equals(torPhysical)
                    || externalPhysical != null && !preparedMAX.physical.network.equals(externalPhysical))) throw new IllegalStateException("Complete MAX lost its captured physical network before native startup.");

            synchronized (lock) {
                if (generation != lifecycle.get() || explicitStop) throw new IllegalStateException("VPN launch was cancelled before native startup.");
                closeCoreLocked();
                if (preparedChain != null) preparedChain.requireSource();
                nodeChainSession = preparedChain;
                if (preparedChain != null) preparedChain.adoptHost(this::requestNodeChainStop);
                nodeChainPhysicalNetwork = chainPhysical;
                if (preparedMAX != null && !preparedMAX.current(true)) throw new IllegalStateException("Complete MAX source changed before native startup.");
                maxSession = preparedMAX;
                activeSession = session;
                if (new File(session, AndroidKillSwitchPolicy.SESSION_MARKER).isFile() != strictRequested)
                    throw new IllegalStateException("The captured protection policy changed before native startup.");
                strictPolicySession = strictRequested ? session : null;
                activeMode = modeId;
                activeConfig = config;
                mtuMetadata=capturedMTU;
                JSONObject routingProfile=preparedChain!=null
                    ? preparedChain.source.members.get(preparedChain.source.members.size()-1).profile()
                    : torMetadata!=null?torMetadata.getJSONObject("tor_profile")
                    : externalMetadata!=null?new JSONObject(externalMetadata.getString("capture_json")).getJSONObject("profile")
                    : capturedMTU.isEmpty()?new JSONObject():new JSONObject(capturedMTU);
                JSONObject appPolicy=new JSONObject();
                AndroidNativeProfilePolicy.copySplitPolicy(routingProfile,appPolicy);
                appRoutingPolicy=appPolicy.toString();
                mtuSession=new AndroidMTUSession(this,owner->executor.execute(()->{
                    if(mtuSession==owner)shutdownRetainingOwner("FAILED","MTU transaction could not retain the verified VPN interface.");
                }));
                executionController=preparedExecution;executionAdopted=true;executionProved=false;
                multihopMetadata=hopMetadata;multihopHomeOwner=hopMetadata==null?null:AndroidHomeStateStore.snapshot(this);
                torPhysicalNetwork = torPhysical;
                externalPhysicalNetwork = externalPhysical;
                externalOwner = externalMetadata != null;
                externalHomeOwner = externalHome;
                if(externalHome!=null&&!AndroidHomeStateStore.ownsPolicyExternal(this,externalHome))throw new IllegalStateException("External Home owner changed before native startup.");
                if(torMetadata!=null)executionNetwork=torNetwork;
                else if(externalMetadata!=null)executionNetwork=externalNetwork;
                else if(preparedChain!=null)executionNetwork=chainNetwork;
                else if(preparedMAX!=null)executionNetwork=executionNetworkIdentity();
                torOwner = torMetadata != null;
                if(observedStart!=null)observedStart.phase("physical-network");
                initialPhysicalNetwork=connectivity.getActiveNetwork();
                NetworkCapabilities initialCapabilities=initialPhysicalNetwork==null?null:connectivity.getNetworkCapabilities(initialPhysicalNetwork);
                if(initialCapabilities==null||initialCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                    throw new IllegalStateException("The native transport requires its original physical default before VPN admission.");
                if(observedStart!=null)observedStart.phase("lockdown-admission");
                openLockdownAdmission(generation);
                startLayerRelay = AndroidStartLayerRelay.prepareIfConfigured(this, session, message -> executor.execute(() -> {
                    if (!explicitStop && activeSession == session) shutdownRetainingOwner("FAILED", message);
                }));
                if(startLayerRelay!=null)startLayerRelay.start();
                if(observedStart!=null)observedStart.phase("native-create");
                commandServer = preparedChain==null?new CommandServer(this, this):preparedChain.newCommandServer(this,this);
                if(qualificationAttempt!=null)qualificationAttempt.server(commandServer);
                if (preparedChain != null) preparedChain.bindNative(commandServer);
                commandServer.start();
                if(observedStart!=null)observedStart.phase("native-start");
                commandServer.startOrReloadService(config, new OverrideOptions());
                if (tunDescriptor == null || tunDescriptor.getFileDescriptor() == null || !tunDescriptor.getFileDescriptor().valid()) {
                    throw new IllegalStateException("sing-box started without establishing an Android VPN TUN.");
                }
            }
            if(observedStart!=null)observedStart.phase("native-post-start");
            io.nekohasekai.libbox.RouterMultihop ownedExecution=executionController;
            CommandServer ownedServer=commandServer;
            if (preparedChain != null) {
                final AndroidNodeChainSession capturedChain = preparedChain;
                capturedChain.attach(ownedServer, new AndroidNodeChainSession.Owner() {
                    @Override public boolean current(AndroidNodeChainSession candidate, CommandServer nativeServer) {
                        return nodeChainSession == candidate && commandServer == nativeServer && generation == lifecycle.get() && !explicitStop
                                && activeSession != null && sessionId.equals(activeSession.getName());
                    }
                    @Override public String network() { return executionNetworkIdentity(); }
                    @Override public AutoCloseable beginMTUCleanup(AndroidNodeChainSession candidate, CommandServer nativeServer,
                                                                  io.nekohasekai.libbox.RouterMTUPlatform platform) {
                        if (candidate != capturedChain || !current(candidate, nativeServer) || platform != mtuSession)
                            throw new IllegalStateException("MTU cleanup lost its original host, server, or interface owner.");
                        NodeChainCleanup original = beginNodeChainCleanup(candidate, nativeServer);
                        return () -> endNodeChainCleanup(original);
                    }
                }, chainNetwork);
                executionNetwork = chainNetwork;
                executionHandler.post(executionWatch);
                if(capturedChain.candidatePrefix!=null){
                    updateForeground("Testing selected packet prefix; application and DNS traffic remain closed…");
                    capturedChain.prepareCandidates();
                }else{
                    updateForeground("Proving every ordered member and selected DNS…");
                    capturedChain.prove();
                    adoptHopMeasurement(capturedChain.newHopMeasurement(), ownedServer, generation);
                }
            }
            if (preparedMAX != null) executionHandler.post(executionWatch);
            if (torMetadata != null) {
                final CommandServer capturedServer = ownedServer;
                final AndroidTorSession capturedTor = new AndroidTorSession(torMetadata, config, capturedServer, new AndroidTorSession.Owner() {
                    @Override public boolean current(AndroidTorSession candidate, CommandServer nativeServer) {
                        return torSession == candidate && commandServer == nativeServer && generation == lifecycle.get() && !explicitStop
                                && activeSession != null && sessionId.equals(activeSession.getName());
                    }
                    @Override public String network() { return executionNetworkIdentity(); }
                });
                synchronized (lock) {
                    torSession = capturedTor;
                    if (generation != lifecycle.get() || explicitStop || !torNetwork.equals(executionNetworkIdentity())) { capturedTor.cancel(); throw new IllegalStateException("Tor VPN launch was cancelled or its captured network changed."); }
                }
                executionNetwork = torNetwork;
                executionHandler.post(executionWatch);
                updateForeground("Proving Tor circuit and selected DNS…");
                capturedTor.prove();
                adoptHopMeasurement(capturedTor.newHopMeasurement(), ownedServer, generation);
                adoptDNSMeasurement(capturedTor.newDNSMeasurement(), ownedServer, generation);
            }
            if (externalMetadata != null) {
                final AndroidExternalSession capturedExternal = new AndroidExternalSession(externalMetadata, ownedServer, new AndroidExternalSession.Owner() {
                    @Override public boolean current(AndroidExternalSession candidate, CommandServer nativeServer) {
                        return externalSession == candidate && commandServer == nativeServer && generation == lifecycle.get() && !explicitStop
                                && activeSession != null && sessionId.equals(activeSession.getName())
                                && AndroidHomeStateStore.ownsPolicyExternal(LayeredVpnService.this,externalHomeOwner);
                    }
                    @Override public String network() { return executionNetworkIdentity(); }
                });
                synchronized (lock) {
                    externalSession = capturedExternal;
                    if (generation != lifecycle.get() || explicitStop || !externalNetwork.equals(executionNetworkIdentity())) {
                        capturedExternal.cancel(); throw new IllegalStateException("External launch was cancelled or its captured network changed.");
                    }
                }
                executionNetwork = externalNetwork;
                executionHandler.post(executionWatch);
                updateForeground("Proving captured entry, selected DNS and public exit…");
                capturedExternal.prove();
                adoptHopMeasurement(capturedExternal.newHopMeasurement(), ownedServer, generation);
                adoptDNSMeasurement(capturedExternal.newDNSMeasurement(), ownedServer, generation);
            }
            if(hopMetadata!=null){
                executionNetwork=executionNetworkIdentity();
                if(executionNetwork.isEmpty())throw new IllegalStateException("Underlying network identity is unavailable.");
                executionHandler.post(executionWatch);
                if(ownedExecution!=null)ownedExecution.run(ownedServer);
                adoptHopMeasurement("external".equals(new JSONObject(hopMetadata).optString("entry_kind"))
                        ?ownedExecution.newHopMeasurement(ownedServer):Libbox.newRouterHopMeasurement(ownedServer,hopMetadata),ownedServer,generation);
                executionHandler.removeCallbacks(executionWatch);executionHandler.post(executionWatch);
            }
            if(deviceMTU.value!=0){
                io.nekohasekai.libbox.RouterMultihop imported=hopMetadata!=null&&"external".equals(new JSONObject(hopMetadata).optString("entry_kind"))?ownedExecution:null;
                mtuSession.applyDeviceFixed(deviceMTU,ownedServer,config,capturedMTU,preparedChain,externalSession,torSession,imported);
            }
            deviceMTU.requireCurrent(this);
            long performanceServices = preparedChain!=null&&preparedChain.candidatePrefix!=null?0:Libbox.routerStartPerformance(ownedServer);
            synchronized(lock){
                if(explicitStop||generation!=lifecycle.get()||commandServer!=ownedServer||executionController!=ownedExecution
                        ||nodeChainSession!=null&&!(nodeChainSession.candidatePrefix==null?nodeChainSession.healthy():nodeChainSession.prefixHealthy())
                        ||torSession!=null&&!torSession.healthy()||externalSession!=null&&!externalSession.healthy()||maxSession!=null&&!maxSession.current(true))throw new IllegalStateException("VPN ownership changed during path proof.");
                performanceActive = performanceServices > 0 && (nodeChainSession==null||nodeChainSession.candidatePrefix==null);
                executionProved=true;publish("UP",modeId,"");qualificationReady();
                if(observedStart!=null)observedStart.phase("native-up");
            }
            if(capturedComparison!=null)capturedComparison.finished(true,"");
            if (performanceActive) executionHandler.post(performanceWatch);
            updateForeground(preparedChain!=null&&preparedChain.candidatePrefix!=null?"Testing candidates through the saved packet prefix; application and DNS traffic remain closed.":"Layered VPN active: " + modeId);
        } catch (RevokedException revoked) {
            if(observedStart!=null)observedStart.failed(revoked,generation!=lifecycle.get()||explicitStop);
            Log.w(TAG, revoked.getMessage());
            if(capturedComparison!=null)capturedComparison.finished(false,revoked.getMessage());
            shutdownRetainingOwner("REVOKED", revoked.getMessage());
        } catch (Throwable error) {
            if(observedStart!=null)observedStart.failed(error,generation!=lifecycle.get()||explicitStop);
            Log.e(TAG, "Layered VPN start failed", error);
            if(capturedComparison!=null)capturedComparison.finished(false,safeMessage(error));
            shutdownRetainingOwner("FAILED", safeMessage(error));
        } finally {
            AndroidNodeChainSession unadoptedChain = preparedChain == null ? AndroidNodeChainSession.pending(sessionId) : preparedChain;
            if (unadoptedChain != null && nodeChainSession != unadoptedChain && !unadoptedChain.hasHost() && !unadoptedChain.released()) {
                try { unadoptedChain.discardUnstarted(); }
                catch (Exception pending) { Log.w(TAG, "Unstarted ordered cleanup remains owned for retry", pending); }
            }
            if(preparedExecution!=null&&!executionAdopted)try{preparedExecution.close();}
                catch(Exception invalid){Log.w(TAG,"Unstarted multihop preparation did not close",invalid);}
            if (preparedMAX != null && maxSession != preparedMAX) preparedMAX.cancel();
            AndroidMAXProfilePreparation.discardPrepared(sessionId,maxOwner);
            // This requested directory is retained only after actual runtime
            // adoption. Lockdown, permission and network failures happen earlier.
            if (AndroidNodeChainSession.pending(sessionId) == null) discardPreparedSession(this,sessionId);
        }
    }

    private void adoptHopMeasurement(io.nekohasekai.libbox.RouterHopMeasurement measurement, CommandServer server, long generation) throws Exception {
        if (measurement == null) throw new IllegalStateException("The captured path measurement owner is unavailable.");
        synchronized (lock) {
            if (!explicitStop && generation == lifecycle.get() && commandServer == server && hopMeasurement == null
                    && executionNetwork.equals(executionNetworkIdentity())
                    && (torSession == null || torSession.healthy()) && (externalSession == null || externalSession.healthy())) {
                hopMeasurement = measurement;
                return;
            }
        }
        measurement.close();
        throw new IllegalStateException("VPN ownership changed before path measurement adoption.");
    }

    private void adoptDNSMeasurement(io.nekohasekai.libbox.RouterDNSMeasurement measurement, CommandServer server, long generation) throws Exception {
        if(measurement==null)throw new IllegalStateException("The captured DNS measurement owner is unavailable.");
        synchronized(lock){
            if(!explicitStop&&generation==lifecycle.get()&&commandServer==server&&dnsMeasurement==null
                    &&executionNetwork.equals(executionNetworkIdentity())&&(torSession==null)!=(externalSession==null)
                    &&(torSession==null||torSession.healthy())&&(externalSession==null||externalSession.healthy())){
                dnsMeasurement=measurement;return;
            }
        }
        measurement.close();
        throw new IllegalStateException("VPN ownership changed before DNS measurement adoption.");
    }
    private void closeDNSMeasurementLocked(){
        if(dnsMeasurement==null)return;
        try{dnsMeasurement.close();}
        catch(Exception pending){publish("STOPPING",activeMode,"DNS measurement cleanup is still pending; its native owner is retained.");throw new IllegalStateException("DNS measurement teardown has not drained.",pending);}
        dnsMeasurement=null;
    }

    static boolean discardPreparedSession(android.content.Context context, String sessionId) {
        if(!safeToken(sessionId))return false;
        LayeredVpnService service=currentService.get();
        synchronized(service==null?LayeredVpnService.class:service.lock){
            try{
                File root=new File(context.getFilesDir(),"layered-sessions").getCanonicalFile();
                File folder=new File(root,sessionId).getCanonicalFile();
                if(!folder.getParentFile().equals(root))return false;
                if(service!=null&&service.activeSession!=null&&folder.equals(service.activeSession.getCanonicalFile()))return false;
                removePreparedTree(folder);
                return !folder.exists();
            }catch(Exception cleanup){return false;}
        }
    }

    private static void removePreparedTree(File file) {
        if(!java.nio.file.Files.isSymbolicLink(file.toPath())){
            File[] children=file.listFiles();
            if(children!=null)for(File child:children)removePreparedTree(child);
        }
        file.delete();
    }

    private AndroidHomeStateStore.Snapshot captureExternalHome(JSONObject metadata, String homeSession) throws Exception {
        AndroidHomeStateStore.Snapshot home = AndroidHomeStateStore.snapshot(this);
        JSONObject capture = new JSONObject(metadata.getString("capture_json"));
        boolean entry = capture.optString("entry_tag", "").length() != 0;
        if (homeSession == null || homeSession.isEmpty() || !homeSession.equals(home.sessionId)
                || !metadata.getString("external_id").equals(home.activeExternalId)
                || !metadata.getString("protocol").equals(home.activeExternalProtocol)
                || !capture.getString("expected_public_ip").equals(home.expectedExternalIp)
                || entry != !home.activeEntryId.isEmpty()
                || entry && !metadata.getString("entry_mode").equals(home.activeEntryMode)
                || !"connecting".equals(home.phase) || !"pending".equals(home.pathProof)
                || !AndroidHomeStateStore.ownsPolicyExternal(this,home)) throw new IllegalStateException("External launch does not own the captured Home selection.");
        return home;
    }

    @Override public void onRevoke() {
        lifecycle.incrementAndGet();
        AndroidMAXProfilePreparation.cancelActive();
        cancelMultihopComparison();
        explicitStop = false;
        executor.execute(() -> shutdownRetainingOwner("REVOKED", "Android revoked VPN permission."));
        super.onRevoke();
    }

    @Override public void onDestroy() {
        hostDestroyed = true;
        nodeChainObservations.shutdownNow();
        long previousLifecycle=lifecycle.getAndIncrement();
        // A never-owned framework host must not cancel a MAX preparation that
        // appeared globally after its original stop request. App-owned teardown
        // retains the existing cancellation, including queued stop commands.
        if(!retiringUnownedFrameworkStart||previousLifecycle!=0||appCommandReceived)
            AndroidMAXProfilePreparation.cancelActive();
        cancelMultihopComparison();
        String terminal = state;
        String mode = activeMode;
        File session;
        AndroidHomeStateStore.Snapshot home = externalHomeOwner;
        AndroidHomeStateStore.Snapshot torHome = torHomeOwner;
        AndroidNodeChainSession chain = nodeChainSession;
        AndroidHomeStateStore.failedPolicyExternal(this,home,"The captured external VPN service stopped; its path proof is no longer valid.",false);
        AndroidHomeStateStore.failedTorExternal(this,torHome,"The captured Tor VPN service stopped; its path proof is no longer valid.",false);
        if(chain!=null)AndroidHomeStateStore.failedNodeChain(this,chain.home,"The original ordered VPN service stopped; its native proof is no longer valid.",false);
        synchronized (lock) {
            session = activeSession;
            try {
                closeCoreLocked();
                activeSession = null;
                finishNodeChainCleanupLocked();
            }
            catch (RuntimeException pending) {
                publish("STOPPING", mode, "VPN teardown remains unconfirmed; runtime ownership is retained.");
                // A retained ordered host remains the only authority that can
                // retry its exact Box/plan/TUN drain after Service recreation.
                if (nodeChainSession == null) executor.shutdown();
                super.onDestroy();
                return;
            }
            activeSession = null;
            activeConfig = "";
            TorCompareTrial trial=torCompareTrial;torCompareTrial=null;
            if(trial!=null&&!trial.kept)trial.completeClose();
        }
        AndroidHomeStateStore.failedPolicyExternal(this,home,"The captured external VPN service stopped; reconnect to prove the path.",true);
        AndroidHomeStateStore.failedTorExternal(this,torHome,"The captured Tor VPN service stopped; reconnect to prove the path.",true);
        if (!explicitStop && ("UP".equals(terminal) || "STARTING".equals(terminal))) {
            publish("FAILED", mode, "Layered VPN service stopped unexpectedly.");
        }
        synchronized (PUBLICATION_LOCK) {
            if(currentService.get()==this)currentService.clear();
        }
        if (session != null) deleteTree(session);
        executor.shutdown();
        super.onDestroy();
    }

    private void shutdown(String terminalState, String error) {
        TorCompareTrial trial=torCompareTrial;
        if(trial!=null&&!trial.kept){closeTorCompareTrial(trial,error);return;}
        String mode;
        File session;
        AndroidHomeStateStore.Snapshot home;
        AndroidHomeStateStore.Snapshot torHome;
        synchronized (lock) {
            if (!"DOWN".equals(terminalState) && !"FAILED".equals(terminalState) && !"REVOKED".equals(terminalState)) terminalState = "FAILED";
            if ("DOWN".equals(terminalState)) publish("STOPPING", activeMode, "");
            mode = activeMode;
            session = activeSession;
            home = externalHomeOwner;
            torHome = torHomeOwner;
            AndroidNodeChainSession chain = nodeChainSession;
            AndroidHomeStateStore.failedPolicyExternal(this,home,error.isEmpty()?"The captured external VPN is stopping; its path proof is no longer valid.":error,false);
            AndroidHomeStateStore.failedTorExternal(this,torHome,error.isEmpty()?"The captured Tor VPN is stopping; its path proof is no longer valid.":error,false);
            if(chain!=null)AndroidHomeStateStore.failedNodeChain(this,chain.home,error.isEmpty()?"The original ordered path is stopping; its native proof is no longer valid.":error,false);
            closeCoreLocked();
            activeSession = null;
            finishNodeChainCleanupLocked();
            activeMode = "";
            activeConfig = "";
            publish(terminalState, "DOWN".equals(terminalState) ? "" : mode, error);
            AndroidHomeStateStore.failedPolicyExternal(this,home,error.isEmpty()?"The captured external VPN stopped.":error,true);
            AndroidHomeStateStore.failedTorExternal(this,torHome,error.isEmpty()?"The captured Tor VPN stopped.":error,true);
        }
        if (session != null) deleteTree(session);
        if (currentService.get() == this) {
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private boolean shutdownRetainingOwner(String terminalState, String error) {
        try { shutdown(terminalState,error); return true; }
        catch (RuntimeException pending) { reportCleanupPending(pending); return false; }
    }

    private void reportCleanupPending(Exception pending) {
        // An exception escaping execute() reaches Android's process-fatal
        // uncaught handler. Keep the exact native handles reachable instead.
        Log.w(TAG,"Native cleanup remains owned for retry",pending);
        publish("STOPPING",activeMode,"VPN teardown remains unconfirmed; Disconnect retries the original native owner.");
    }

    private void requestNodeChainStop(AndroidNodeChainSession captured, Runnable complete) {
        synchronized (lock) {
            if (captured.released()) { complete.run(); return; }
            if (nodeChainSession != captured) throw new IllegalStateException("An ordered stop cannot retire a replacement native host.");
            lifecycle.incrementAndGet(); explicitStop = true; cancelMultihopComparison();
        }
        executor.execute(() -> {
            try {
            if (!captured.released()) {
                if (nodeChainSession != captured) throw new IllegalStateException("The original ordered teardown host changed.");
                if (!shutdownRetainingOwner("DOWN", "")) return;
            }
            if (captured.released()) complete.run();
            if (hostDestroyed && captured.released()) executor.shutdown();
            } catch (RuntimeException pending) { reportCleanupPending(pending); }
        });
    }

    private void completeNodeChainStop(AndroidNodeChainSession captured, long command, long generation) {
        if (captured != null && !captured.released()) return;
        synchronized (lock) {
            // A recreated idle service may receive the old host's exact drain
            // receipt. Only this unchanged receiver can clear its inherited
            // STOPPING state; an old worker cannot publish for a new graph.
            if (currentService.get() == this && lifecycle.get() == generation && nodeChainSession == null
                    && commandServer == null && activeSession == null && !"UP".equals(state) && !"STARTING".equals(state)) {
                publish("DOWN", "", "");
            }
        }
        AndroidServiceStopConfirmation.acknowledge(STATE_KEY, command);
    }

    /** Stop only this round's candidate. Trials keep the same service and
     * pending Home owner; normal Stop/revocation still retires the service. */
    private void closeTorCompareTrial(TorCompareTrial trial,String failure) {
        if(trial.kept||trial.closed)return;
        trial.cancel();
        File session;
        synchronized(lock){
            if(torCompareTrial!=trial){
                if(trial.provedServer==null&&trial.finished){trial.completeClose();return;}
                throw new IllegalStateException("The retained Tor candidate no longer owns its service cleanup.");
            }
            if(activeSession!=null&&!trial.prepared.sessionId.equals(activeSession.getName()))
                throw new IllegalStateException("An old Tor comparison cannot close a replacement session.");
            session=activeSession;
            publish("STOPPING",activeMode,failure==null?"":failure);
            closeCoreLocked();
            activeSession=null;activeMode="";activeConfig="";torCompareTrial=null;
            publish("DOWN","",failure==null?"":failure);
        }
        if(session!=null)deleteTree(session);
        else discardPreparedSession(this,trial.prepared.sessionId);
        trial.completeClose();
        if(explicitStop){stopForeground(STOP_FOREGROUND_REMOVE);stopSelf();}
        else updateForeground("Comparing Tor Local and Server execution…");
    }

    private void closeCoreLocked() {
        AndroidNodeChainSession chain = nodeChainSession;
        if (chain != null) {
            // Revocation, Service destruction and generic engine Stop must use
            // the same original candidate join as the process runtime. Never
            // close its Box/TUN merely because a candidate callback is late.
            chain.requireTemporaryDrain();
            final CommandServer capturedServer = commandServer;
            chain.cancel();
            AndroidMTUSession mtu = mtuSession;
            if (mtu != null) mtu.networkChanged();
            if(chain.candidatePrefix!=null){
                // Prefix proof workers and denied ingress retain this Box.
                // No failed inner join permits the ordinary Local shortcut
                // of closing the graph to unblock an outstanding operation.
                closeNodeChainMeasurementsLocked();
                try{
                    chain.closePlan();chain.requireNativeBindingDrain();
                    if(capturedServer!=null){Libbox.routerStrategyCloseService(capturedServer);capturedServer.close();}
                    chain.nativeServiceClosed();
                    if(mtu!=null)mtu.close();
                }catch(Exception pending){
                    publish("STOPPING",activeMode,"The original candidate prefix cleanup is pending; its VPN and MTU hold remain owned.");
                    throw new IllegalStateException("The original candidate prefix has not acknowledged native cleanup.",pending);
                }
            } else if (chain.execution != null || chain.typedNative()) {
                // Typed cleanup joins its original workers before Box close.
                // Server cleanup owns authenticated DELETE through the original
                // lower path. Destroying that Box first would discard its only
                // cleanup authority; every failed join must remain retryable.
                closeNodeChainMeasurementsLocked();
                if (capturedServer == null) {
                    // The fresh server constructor failed before BindNative.
                    // No native instance or remote cleanup authority was lent.
                    try { if (mtu != null) mtu.close(); chain.closePlan(); chain.nativeServiceClosed(); }
                    catch (Exception pending) { throw new IllegalStateException("The unbound ordered preparation has not drained.", pending); }
                } else {
                if (mtu != null) {
                    NodeChainCleanup mtuCleanup = beginNodeChainCleanup(chain, capturedServer);
                    try { mtu.close(); }
                    catch (Exception pending) { throw new IllegalStateException("Ordered execution MTU cleanup has not drained.", pending); }
                    finally { endNodeChainCleanup(mtuCleanup); }
                }
                NodeChainCleanup cleanup = beginNodeChainCleanup(chain, capturedServer);
                try { chain.closePlan(); chain.requireNativeBindingDrain(); }
                catch (Exception pending) {
                    publish("STOPPING", activeMode, "The original ordered execution cleanup is pending; its native Box and source remain owned.");
                    throw new IllegalStateException("The original ordered Server execution has not acknowledged cleanup.", pending);
                } finally { endNodeChainCleanup(cleanup); }
                try {
                    if (capturedServer != null) { Libbox.routerStrategyCloseService(capturedServer); capturedServer.close(); }
                    chain.nativeServiceClosed();
                } catch (Exception pending) {
                    throw new IllegalStateException("The original ordered execution Box has not acknowledged cleanup.", pending);
                }
                }
            } else {
            // Native graph/MTU drains can need the exact service to close its
            // sockets. Retain all owners, close that Box, then retry both joins.
            try { chain.closePlan(); } catch (Exception pending) { /* retry after core close */ }
            if (mtu != null) try { mtu.close(); } catch (Exception pending) { /* retain for retry */ }
            try {
                if (capturedServer != null) {
                    Libbox.routerStrategyCloseService(capturedServer);
                    capturedServer.close();
                }
                chain.nativeServiceClosed();
                chain.closePlan();
                if (mtu != null) mtu.close();
            } catch (Exception pending) {
                publish("STOPPING", activeMode, "The original ordered native cleanup is still pending; its owners are retained for retry.");
                throw new IllegalStateException("The complete ordered native drain has not been acknowledged.", pending);
            }
            }
            commandServer = null;
        }
        AndroidMAXProfilePreparation.Adopted capturedMAX = maxSession;
        if (capturedMAX != null) capturedMAX.cancel();
        AndroidTorSession capturedTor = torSession;
        if(capturedTor!=null){
            // Revoke data first. Only the exact native Server lease can use
            // its retained lower path while this bounded DELETE is running.
            capturedTor.cancel();
            // Native Tor Close waits for retained measurement sockets. Join
            // their retryable owners first, while keeping the entry and TUN.
            closeTorMeasurementsLocked();
            torCleanup=new TorCleanup(capturedTor,commandServer,capturedMAX,torPhysicalNetwork,executionNetwork);
            try{capturedTor.close();}
            catch(Exception pending){publish("STOPPING",activeMode,"Tor server lease cleanup remains pending; the captured native path is retained for retry.");throw new IllegalStateException("Tor execution cleanup has not been acknowledged.",pending);}
            finally{torCleanup=null;}
        }
        AndroidExternalSession capturedExternal = externalSession;
        if(capturedExternal!=null){
            try{capturedExternal.close();}
            catch(Exception pending){publish("STOPPING",activeMode,"External server lease cleanup remains pending; the captured native path is retained for retry.");throw new IllegalStateException("External execution cleanup has not been acknowledged.",pending);}
        }
        if(hopMeasurement!=null)hopMeasurement.networkChanged();
        if(dnsMeasurement!=null)dnsMeasurement.networkChanged();
        if(startLayerRelay!=null){
            try{startLayerRelay.close();}
            catch(RuntimeException pending){
                publish("STOPPING",activeMode,"Start Layer teardown remains unconfirmed; runtime ownership is retained.");
                throw new IllegalStateException("Start Layer teardown has not completed.");
            }
        }
        if (torOwner || externalOwner || capturedMAX != null) {
            try {
                // Checked native close keeps the Box owned on timeout. A stop
                // acknowledgment and a new graph must wait for its real drain.
                if (commandServer != null) {
                    Libbox.routerStrategyCloseService(commandServer);
                    commandServer.close();
                }
            } catch (Throwable pending) {
                publish("STOPPING", activeMode, "Native captured-path teardown remains unconfirmed; runtime ownership is retained.");
                throw new IllegalStateException("Native captured-path teardown has not completed.");
            }
            closeDNSMeasurementLocked();
            commandServer = null;
            torSession = null;
            torOwner = false;
            torPhysicalNetwork = null;
            externalSession = null;
            externalOwner = false;
            externalPhysicalNetwork = null;
            maxSession = null;
        }
        AndroidMTUSession oldMTU=mtuSession;
        if(oldMTU!=null){
            oldMTU.networkChanged();
            try{oldMTU.close();}
            catch(Exception error){publish("STOPPING",activeMode,"MTU cleanup is still pending; its native owner is retained.");throw new IllegalStateException("MTU controller teardown has not drained.");}
        }
        mtuSession=null;mtuMetadata="";appRoutingPolicy="{}";
        performanceActive = false;
        executionHandler.removeCallbacks(performanceWatch);
        if (commandServer != null) Libbox.routerInvalidatePerformance(commandServer);
        executionHandler.removeCallbacks(executionWatch);
        closeDNSMeasurementLocked();
        if(hopMeasurement!=null){
            try{hopMeasurement.close();}
            catch(Exception error){publish("STOPPING",activeMode,"Hop measurement cleanup is still pending; its native owner is retained.");throw new IllegalStateException("Hop measurement teardown has not drained.");}
            hopMeasurement=null;
        }
        if(executionController!=null){
            try{executionController.close();}catch(Exception failure){Log.w(TAG,"Server lease cleanup was not confirmed; bounded server expiry remains in force.");}
            executionController=null;executionProved=false;
        }
        multihopMetadata=null;multihopHomeOwner=null;executionProved=false;
        if (commandServer != null) {
            QualificationAttempt observed=qualificationAttempt;
            boolean serviceClosed=false, serverClosed=false;
            try { commandServer.closeService(); serviceClosed=true; } catch (Throwable ignored) { }
            if(observed!=null)observed.closed(commandServer,true,serviceClosed);
            try { commandServer.close(); serverClosed=true; } catch (Throwable ignored) { }
            if(observed!=null)observed.closed(commandServer,false,serverClosed);
            commandServer = null;
        }
        startLayerRelay = null;
        synchronized(tunAccess){
            if (tunDescriptor != null) {
                boolean closed=false;
                try { tunDescriptor.close(); closed=true; } catch (Throwable ignored) { }
                if(qualificationAttempt!=null)qualificationAttempt.descriptorClosed(tunDescriptor,closed);
                tunDescriptor=null;
            }
            closeLockdownAdmissionLocked();
            strictPolicySession=null;
        }
        unregisterInterfaceMonitorLocked();
        externalHomeOwner = null;
        torHomeOwner = null;
    }

    private void finishNodeChainCleanupLocked() {
        AndroidNodeChainSession chain = nodeChainSession;
        if (chain == null) return;
        try { chain.finishCleanup(); }
        catch (Exception pending) {
            publish("STOPPING", activeMode, "The original ordered private-source cleanup is still pending; its owner is retained.");
            throw new IllegalStateException("Ordered private cleanup has not completed.", pending);
        }
        AndroidHomeStateStore.failedNodeChain(this, chain.home, "The original ordered native path stopped.", true);
        nodeChainSession = null;
        nodeChainPhysicalNetwork = null;
    }

    private void closeNodeChainMeasurementsLocked() {
        if(nodeChainSession!=null)try{nodeChainSession.closeOrderedLatency();}
        catch(Exception pending){throw new IllegalStateException("The original ordered fifty request has not joined.",pending);}
        if (hopMeasurement != null) {
            hopMeasurement.networkChanged();
            try { hopMeasurement.close(); }
            catch (Exception pending) { throw new IllegalStateException("The original ordered execution measurement has not drained.", pending); }
            hopMeasurement = null;
        }
        if (dnsMeasurement != null) dnsMeasurement.networkChanged();
        closeDNSMeasurementLocked();
    }

    private void closeTorMeasurementsLocked(){
        if(hopMeasurement!=null){
            hopMeasurement.networkChanged();
            try{hopMeasurement.close();}
            catch(Exception pending){publish("STOPPING",activeMode,"Tor hop measurement cleanup is still pending; its native owner is retained.");throw new IllegalStateException("Tor hop measurement teardown has not drained.",pending);}
            hopMeasurement=null;
        }
        if(dnsMeasurement!=null)dnsMeasurement.networkChanged();
        closeDNSMeasurementLocked();
        AndroidMTUSession captured=mtuSession;
        if(captured!=null){
            captured.networkChanged();
            try{captured.close();}
            catch(Exception pending){publish("STOPPING",activeMode,"Tor MTU cleanup is still pending; its native owner is retained.");throw new IllegalStateException("Tor MTU teardown has not drained.",pending);}
            mtuSession=null;mtuMetadata="";appRoutingPolicy="{}";
        }
    }

    private void publish(String newState, String mode, String error) {
        state = newState;
        // A drained old worker may unwind after Android has created another
        // service. It still retires its own resources, but cannot publish that
        // old result into the replacement's shared engine state.
        // Keep the identity check and in-memory preference publication atomic
        // with service replacement. No native work or Home callbacks run here.
        synchronized (PUBLICATION_LOCK) {
            if (currentService.get() != this) return;
            NativeSingBoxController.SessionInfo owner=stateOwner;
            getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                    .putString(STATE_KEY, newState)
                    .putString(MODE_KEY, mode == null ? "" : mode)
                    .putString(NativeSingBoxController.SESSION_KEY, owner==null?"":owner.sessionId)
                    .putString(NativeSingBoxController.SESSION_MODE_KEY, owner==null?"":owner.modeId)
                    .putString(ERROR_KEY, error == null ? "" : error)
                    .apply();
        }
    }

    @Override public LocalDNSTransport localDNSTransport() { return null; }
    @Override public boolean usePlatformAutoDetectInterfaceControl() { return true; }
    @Override public void autoDetectInterfaceControl(int fd) throws Exception {
        requireStrictLockdown(false);
        if (!protect(fd)) throw new IllegalStateException("Android refused to protect an outbound socket from the VPN loop.");
        AndroidMAXProfilePreparation.Adopted max = maxSession;
        if (max != null) {
            requireMAXNetwork(max);
            try (ParcelFileDescriptor borrowed = ParcelFileDescriptor.fromFd(fd)) { max.physical.network.bindSocket(borrowed.getFileDescriptor()); }
            requireMAXNetwork(max);
        } else if(torOwner){
            Network captured=torPhysicalNetwork;requireTorNetwork(captured);
            // fromFd duplicates the borrowed descriptor. Closing this wrapper
            // cannot close the sole native socket; binding applies to both FDs.
            try(ParcelFileDescriptor borrowed=ParcelFileDescriptor.fromFd(fd)){captured.bindSocket(borrowed.getFileDescriptor());}
            requireTorNetwork(captured);
        } else if(externalOwner){
            Network capturedExternal=externalPhysicalNetwork;requireExternalNetwork(capturedExternal);
            try(ParcelFileDescriptor borrowed=ParcelFileDescriptor.fromFd(fd)){capturedExternal.bindSocket(borrowed.getFileDescriptor());}
            requireExternalNetwork(capturedExternal);
        } else if(nodeChainSession!=null){
            Network physical=nodeChainPhysicalNetwork;requireNodeChainNetwork(physical);
            try(ParcelFileDescriptor borrowed=ParcelFileDescriptor.fromFd(fd)){physical.bindSocket(borrowed.getFileDescriptor());}
            requireNodeChainNetwork(physical);
        }
    }

    @Override public void protectRelaySocket(java.net.Socket socket)throws Exception{
        requireStrictLockdown(false);
        if(!protect(socket))throw new IllegalStateException("Android refused the protected entry socket.");
        AndroidMAXProfilePreparation.Adopted max=maxSession;
        if(max!=null){requireMAXNetwork(max);max.physical.network.bindSocket(socket);requireMAXNetwork(max);}
        else if(torOwner){Network captured=torPhysicalNetwork;requireTorNetwork(captured);captured.bindSocket(socket);requireTorNetwork(captured);}
        else if(externalOwner){Network captured=externalPhysicalNetwork;requireExternalNetwork(captured);captured.bindSocket(socket);requireExternalNetwork(captured);}
        else if(nodeChainSession!=null){Network captured=nodeChainPhysicalNetwork;requireNodeChainNetwork(captured);captured.bindSocket(socket);requireNodeChainNetwork(captured);}
    }
    @Override public void protectRelaySocket(java.net.DatagramSocket socket)throws Exception{
        requireStrictLockdown(false);
        if(!protect(socket))throw new IllegalStateException("Android refused the protected entry socket.");
        AndroidMAXProfilePreparation.Adopted max=maxSession;
        if(max!=null){requireMAXNetwork(max);max.physical.network.bindSocket(socket);requireMAXNetwork(max);}
        else if(torOwner){Network captured=torPhysicalNetwork;requireTorNetwork(captured);captured.bindSocket(socket);requireTorNetwork(captured);}
        else if(externalOwner){Network captured=externalPhysicalNetwork;requireExternalNetwork(captured);captured.bindSocket(socket);requireExternalNetwork(captured);}
        else if(nodeChainSession!=null){Network captured=nodeChainPhysicalNetwork;requireNodeChainNetwork(captured);captured.bindSocket(socket);requireNodeChainNetwork(captured);}
    }
    private void requireNodeChainNetwork(Network captured) throws Exception {
        AndroidNodeChainSession chain=nodeChainSession;
        NetworkCapabilities caps=captured==null?null:connectivity.getNetworkCapabilities(captured);
        NodeChainCleanup cleanup = currentNodeChainCleanup();
        boolean closing = cleanup != null && !cleanup.closed && System.nanoTime() < cleanup.deadline && cleanup.chain == chain
                && cleanup.server != null && cleanup.server == commandServer && cleanup.network == captured
                && cleanup.networkIdentity.equals(executionNetwork) && chain != null && chain.retainsServerCleanup(cleanup.server);
        if(chain==null||explicitStop&&!closing||captured!=nodeChainPhysicalNetwork||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ||!executionNetwork.equals(executionNetworkIdentity()))throw new IllegalStateException("The ordered physical socket owner changed.");
        if (!closing) chain.requireSource();
    }
    private void requireMAXNetwork(AndroidMAXProfilePreparation.Adopted captured) {
        boolean cleanup=torCleanupCurrent();
        if (captured != maxSession || (cleanup ? !captured.cleanupCurrent() : explicitStop || !captured.current(false))) throw new IllegalStateException("The captured MAX physical network changed; reconnect before opening traffic.");
        if (torOwner) requireTorNetwork(torPhysicalNetwork);
        if (externalOwner) requireExternalNetwork(externalPhysicalNetwork);
    }
    private boolean torCleanupCurrent(){
        TorCleanup captured=torCleanup;
        return captured!=null&&System.nanoTime()<captured.deadline&&torOwner
                &&captured.tor==torSession&&captured.server!=null&&captured.server==commandServer
                &&captured.max==maxSession&&captured.network!=null&&captured.network==torPhysicalNetwork
                &&captured.networkIdentity.equals(executionNetwork)&&captured.tor.retainsServerCleanup(captured.server);
    }
    private void requireTorNetwork(Network captured){
        NetworkCapabilities caps=captured==null?null:connectivity.getNetworkCapabilities(captured);
        AndroidTorSession tor=torSession;
        boolean stopped=explicitStop||torCleanup!=null||tor!=null&&tor.dataCancelled();
        if((stopped&&!torCleanupCurrent())||!torOwner||captured!=torPhysicalNetwork||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ||!executionNetwork.equals(executionNetworkIdentity()))throw new IllegalStateException("The captured Tor physical network changed; reconnect before opening traffic.");
    }
    private void requireExternalNetwork(Network captured){
        NetworkCapabilities caps=captured==null?null:connectivity.getNetworkCapabilities(captured);
        if(explicitStop||!externalOwner||captured!=externalPhysicalNetwork||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                ||!executionNetwork.equals(executionNetworkIdentity()))throw new IllegalStateException("The captured external physical network changed; reconnect before opening traffic.");
    }

    // Android 15 answers the live Always-on/lockdown queries only for an
    // established VPN owner. This unread TUN blocks both families while those
    // APIs are checked, before any relay or native transport can start.
    private void openLockdownAdmission(long generation) throws Exception {
        if (strictPolicySession == null) return;
        if (generation != lifecycle.get() || explicitStop || hostDestroyed || currentService.get()!=this
                || tunDescriptor!=null || lockdownAdmissionDescriptor!=null)
            throw new IllegalStateException("The protection admission lost its original service.");
        ParcelFileDescriptor original = new Builder().setSession("AI-Board-VPN — checking protection").setMtu(1280)
                .addAddress("192.0.2.1",32).addAddress("2001:db8::1",128)
                .addRoute("0.0.0.0",0).addRoute("::",0).setMetered(false).establish();
        if (original == null) throw new RevokedException("Android refused the protection admission interface.");
        synchronized (tunAccess) {
            // Retain immediately: every later failure uses the same cleanup owner.
            lockdownAdmissionDescriptor=original;
            if(qualificationAttempt!=null)qualificationAttempt.admission(original);
            if (generation != lifecycle.get() || explicitStop || hostDestroyed || currentService.get()!=this)
                throw new IllegalStateException("The protection admission was cancelled.");
            requireStrictLockdown(true);
        }
    }

    private void requireStrictLockdown(boolean admission) {
        File expected = strictPolicySession;
        if (expected == null) return;
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || activeSession != expected
                || !new File(expected,AndroidKillSwitchPolicy.SESSION_MARKER).isFile())
            throw new IllegalStateException("The original strict protection policy is unavailable.");
        boolean alwaysOn=isAlwaysOn(), lockdown=isLockdownEnabled();
        QualificationAttempt observed=qualificationAttempt;
        if(observed!=null)synchronized(observed){
            if(admission){observed.admissionPolicyRead=true;observed.admissionAlwaysOn=alwaysOn;observed.admissionLockdown=lockdown;}
            if(!alwaysOn||!lockdown)observed.strictRefused=true;
        }
        if(!alwaysOn||!lockdown)throw new IllegalStateException(AndroidKillSwitchPolicy.requirementMessage());
    }

    // Called under tunAccess, after native handoff or by original service cleanup.
    private void closeLockdownAdmissionLocked() {
        ParcelFileDescriptor original=lockdownAdmissionDescriptor;
        if(original==null)return;
        boolean closed=false;
        try {
            original.close();
            closed=!original.getFileDescriptor().valid();
        } catch(Exception failure) {
            throw new IllegalStateException("The original protection interface did not close.",failure);
        } finally {
            if(qualificationAttempt!=null)qualificationAttempt.admissionClosed(original,closed);
        }
        if(!closed)throw new IllegalStateException("The original protection interface is still open.");
        lockdownAdmissionDescriptor=null;
    }

    @Override public int openTun(TunOptions options) throws Exception {
        if (VpnService.prepare(this) != null) throw new RevokedException("Android VPN permission was revoked before TUN creation.");
        AndroidMTUSession opening=mtuSession;
        if(opening==null||explicitStop)throw new IllegalStateException("TUN owner stopped before establishment.");
        opening.beforeOpen();
        Builder builder = new Builder().setSession("AI-Board-VPN — " + (activeMode.isEmpty() ? "layered" : activeMode)).setMtu(options.getMTU());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false);

        QualificationAttempt observed=qualificationAttempt;
        List<String> configuredAddresses=new ArrayList<>(),observedDNS=observed==null?null:new ArrayList<>();
        List<String> observedRoutes=observed==null?null:new ArrayList<>(),observedExcluded=observed==null?null:new ArrayList<>();

        RoutePrefixIterator inet4 = options.getInet4Address();
        while (inet4.hasNext()) { RoutePrefix route = inet4.next(); builder.addAddress(route.address(), route.prefix()); configuredAddresses.add(route.address()+"/"+route.prefix()); }
        RoutePrefixIterator inet6 = options.getInet6Address();
        while (inet6.hasNext()) { RoutePrefix route = inet6.next(); builder.addAddress(route.address(), route.prefix()); configuredAddresses.add(route.address()+"/"+route.prefix()); }

        JSONObject appPolicy=new JSONObject(appRoutingPolicy);
        List<String> selectedApps=AndroidNativeProfilePolicy.splitPackages(appPolicy);
        if(!selectedApps.isEmpty()&&!options.getAutoRoute())throw new IllegalStateException("This native TUN does not own application routing.");
        if (options.getAutoRoute()) {
            StringIterator dns = options.getDNSServerAddress();
            int dnsCount = 0;
            if (dns == null) throw new IllegalStateException("Libbox did not provide in-tunnel DNS.");
            while (dns.hasNext()) {
                String address = dns.next();
                if (++dnsCount > 16 || address == null || address.trim().isEmpty()) {
                    throw new IllegalStateException("Libbox returned an invalid or oversized in-tunnel DNS list.");
                }
                // Builder accepts numeric addresses; no hostname resolution or
                // system-DNS fallback is introduced by this binding adapter.
                builder.addDnsServer(address.trim());
                if(observed!=null)observedDNS.add(address.trim());
            }
            if (dnsCount == 0) throw new IllegalStateException("Libbox did not provide in-tunnel DNS.");
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                boolean has4 = addRoutes33(builder, options.getInet4RouteAddress(), false,observedRoutes);
                boolean has6 = addRoutes33(builder, options.getInet6RouteAddress(), false,observedRoutes);
                if (!has4 && options.getInet4Address().hasNext()) {builder.addRoute(new IpPrefix(InetAddress.getByName("0.0.0.0"), 0));if(observed!=null)observedRoutes.add("0.0.0.0/0");}
                if (!has6 && options.getInet6Address().hasNext()) {builder.addRoute(new IpPrefix(InetAddress.getByName("::"), 0));if(observed!=null)observedRoutes.add("::/0");}
                addRoutes33(builder, options.getInet4RouteExcludeAddress(), true,observedExcluded);
                addRoutes33(builder, options.getInet6RouteExcludeAddress(), true,observedExcluded);
            } else {
                addLegacyRoutes(builder, options.getInet4RouteRange(),observedRoutes);
                addLegacyRoutes(builder, options.getInet6RouteRange(),observedRoutes);
            }
            StringIterator includes=options.getIncludePackage(),excludes=options.getExcludePackage();
            if(selectedApps.isEmpty()){
                applyPackageRules(builder,includes,true);
                applyPackageRules(builder,excludes,false);
            } else {
                if(strictPolicySession!=null || Build.VERSION.SDK_INT < 29)
                    throw new IllegalStateException("Per-app routing requires Android 10+ with Block connections without VPN disabled.");
                if(includes.hasNext()||excludes.hasNext())
                    throw new IllegalStateException("The native transport already owns a different package filter.");
                boolean include="include".equals(appPolicy.getString("split_tunnel_mode"));
                if(include)builder.addAllowedApplication(getPackageName());
                for(String name:selectedApps){
                    if(name.equals(getPackageName()))throw new IllegalStateException("AI-Board-VPN owns its tunnel and private proof connection.");
                    if(include)builder.addAllowedApplication(name);else builder.addDisallowedApplication(name);
                }
            }
        }

        if(observed!=null)observed.tunConfiguration(options.getMTU(),configuredAddresses,observedDNS,observedRoutes,observedExcluded);

        ParcelFileDescriptor pfd = builder.establish();
        if (pfd == null) throw new RevokedException("Android refused to establish the VPN interface.");
        synchronized (tunAccess) {
            if(opening!=mtuSession||explicitStop){pfd.close();throw new IllegalStateException("TUN establishment became stale.");}
            try{
                if(!selectedApps.isEmpty()&&isLockdownEnabled())throw new IllegalStateException("Disable Android lockdown before enabling per-app routing.");
                opening.established(options.getMTU(),configuredAddresses);
            }catch(Exception error){pfd.close();throw error;}
            ParcelFileDescriptor previous=tunDescriptor;tunDescriptor=pfd;
            if(qualificationAttempt!=null)qualificationAttempt.descriptor(pfd);
            if(previous!=null)previous.close();
            requireStrictLockdown(false);
            closeLockdownAdmissionLocked();
            if(opening!=mtuSession||explicitStop||hostDestroyed)
                throw new IllegalStateException("The native TUN handoff was cancelled.");
            return pfd.getFd();
        }
    }

    private static boolean addRoutes33(Builder builder, RoutePrefixIterator iterator, boolean exclude,List<String> observed) throws Exception {
        boolean any = false;
        while (iterator.hasNext()) {
            RoutePrefix route = iterator.next();
            IpPrefix prefix = new IpPrefix(InetAddress.getByName(route.address()), route.prefix());
            if (exclude) builder.excludeRoute(prefix); else builder.addRoute(prefix);
            if(observed!=null)observed.add(route.address()+"/"+route.prefix());
            any = true;
        }
        return any;
    }

    private static void addLegacyRoutes(Builder builder, RoutePrefixIterator iterator,List<String> observed) {
        while (iterator.hasNext()) { RoutePrefix route = iterator.next(); builder.addRoute(route.address(), route.prefix());if(observed!=null)observed.add(route.address()+"/"+route.prefix()); }
    }

    private void applyPackageRules(Builder builder, StringIterator iterator, boolean include) {
        while (iterator.hasNext()) {
            String packageName = iterator.next();
            try {
                if (include) builder.addAllowedApplication(packageName); else builder.addDisallowedApplication(packageName);
            } catch (PackageManager.NameNotFoundException missing) {
                Log.w(TAG, "Ignoring missing package rule: " + packageName);
            }
        }
    }

    @Override public boolean useProcFS() { return Build.VERSION.SDK_INT < Build.VERSION_CODES.Q; }

    @Override public ConnectionOwner findConnectionOwner(int ipProtocol, String sourceAddress, int sourcePort, String destinationAddress, int destinationPort) throws Exception {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) throw new IllegalStateException("Connection owner lookup is unavailable before Android 10.");
        int uid = connectivity.getConnectionOwnerUid(ipProtocol, new InetSocketAddress(sourceAddress, sourcePort), new InetSocketAddress(destinationAddress, destinationPort));
        if (uid == Process.INVALID_UID) throw new IllegalStateException("Android connection owner was not found.");
        String[] packages = getPackageManager().getPackagesForUid(uid);
        ConnectionOwner owner = new ConnectionOwner();
        owner.setUserId(uid);
        owner.setUserName(packages != null && packages.length > 0 ? packages[0] : "");
        List<String> packageList = new ArrayList<>();
        if (packages != null) Collections.addAll(packageList, packages);
        owner.setAndroidPackageNames(new Strings(packageList));
        return owner;
    }

    @Override public void startDefaultInterfaceMonitor(InterfaceUpdateListener listener) throws Exception {
        synchronized (lock) {
            if(interfaceMonitor!=null)throw new IllegalStateException("The native interface monitor already has an owner.");
            PhysicalInterfaceMonitor original=new PhysicalInterfaceMonitor(listener,initialPhysicalNetwork);
            interfaceMonitor=original;
            original.start();
        }
    }

    @Override public void closeDefaultInterfaceMonitor(InterfaceUpdateListener listener) {
        synchronized (lock) {
            PhysicalInterfaceMonitor original=interfaceMonitor;
            // Gomobile can wrap the same Go listener in a new Java proxy.
            // Native Close/Start is serialized by this retained server; Java
            // proxy identity must not strand its monitor across a native reload.
            if(original!=null&&original.server==commandServer)unregisterInterfaceMonitorLocked();
        }
    }

    private void unregisterInterfaceMonitorLocked() {
        PhysicalInterfaceMonitor original=interfaceMonitor;
        if(original!=null)original.close();
        interfaceMonitor=null;
    }

    /** The platform's application default becomes our own VPN. It is not a
     * physical-interface change and must not reset the first private proof. */
    private final class PhysicalInterfaceMonitor extends ConnectivityManager.NetworkCallback {
        final InterfaceUpdateListener listener;
        final CommandServer server=commandServer;
        final long generation=lifecycle.get();
        final Map<Network,LinkProperties> links=new HashMap<>();
        final Map<Network,NetworkCapabilities> capabilities=new HashMap<>();
        final boolean best=Build.VERSION.SDK_INT>=Build.VERSION_CODES.S;
        Network selected;
        PhysicalInterfaceState announced;
        volatile boolean closed;
        boolean registered,defaultRegistered;
        final ConnectivityManager.NetworkCallback defaults=new ConnectivityManager.NetworkCallback(){
            @Override public void onCapabilitiesChanged(Network network,NetworkCapabilities caps){
                // Legacy getActiveNetworkInfo exposes the VPN's underlying
                // default, while this callback itself may name our own TUN.
                changed();
            }
            @Override public void onLinkPropertiesChanged(Network network,LinkProperties properties){changed();}
        };
        PhysicalInterfaceMonitor(InterfaceUpdateListener listener,Network network)throws Exception{
            this.listener=listener;selected=network;
            NetworkCapabilities caps=network==null?null:connectivity.getNetworkCapabilities(network);
            LinkProperties properties=network==null?null:connectivity.getLinkProperties(network);
            if(server==null||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||properties==null||properties.getInterfaceName()==null)
                throw new IllegalStateException("The original physical interface disappeared before native startup.");
            capabilities.put(network,caps);links.put(network,properties);
            announced=new PhysicalInterfaceState(network,properties,caps);
        }
        boolean current(){return !closed&&interfaceMonitor==this&&commandServer==server&&generation==lifecycle.get()&&!explicitStop;}
        void start(){
            NetworkRequest request=new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build();
            if(best)connectivity.registerBestMatchingNetworkCallback(request,this,executionHandler);
            else connectivity.registerNetworkCallback(request,this);
            registered=true;
            if(!best){connectivity.registerDefaultNetworkCallback(defaults);defaultRegistered=true;}
            deliver(announced,false);
        }
        @Override public void onAvailable(Network network){
            boolean transition;
            synchronized(this){
                if(closed)return;
                transition=best&&selected!=null&&!network.equals(selected);
                // A best-match A -> B -> A transition need not lose A. Its old
                // payloads cannot stand in for this new callback generation.
                if(best){links.clear();capabilities.clear();selected=network;}
                else{links.remove(network);capabilities.remove(network);}
            }
            if(transition){
                final Runnable invalidate;
                synchronized(lock){if(!current())return;invalidate=captureMultihopCancellation();}
                invalidate.run();
            }
        }
        @Override public void onCapabilitiesChanged(Network network,NetworkCapabilities caps){
            synchronized(this){if(closed||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return;capabilities.put(network,caps);}
            changed();
        }
        @Override public void onLinkPropertiesChanged(Network network,LinkProperties properties){
            synchronized(this){if(closed)return;links.put(network,properties);}
            changed();
        }
        @Override public void onLost(Network network){
            final boolean lostOriginal;
            synchronized(this){
                if(closed)return;
                lostOriginal=network.equals(selected);
                links.remove(network);capabilities.remove(network);if(lostOriginal)selected=null;
            }
            if(lostOriginal){
                // Loss invalidates the old path immediately even while a
                // replacement network still awaits its complete link payload.
                final Runnable invalidate;
                synchronized(lock){if(!current())return;invalidate=captureMultihopCancellation();}
                invalidate.run();
            }
            changed();
        }
        void changed(){
            final PhysicalInterfaceState next;
            synchronized(this){
                if(!current())return;
                if(!best&&!selectLegacyPhysical())return;
                LinkProperties properties=links.get(selected);NetworkCapabilities caps=capabilities.get(selected);
                // Wait for both callback payloads for a new physical network.
                if(selected!=null&&(properties==null||caps==null||properties.getInterfaceName()==null))return;
                next=selected==null?null:new PhysicalInterfaceState(selected,properties,caps);
                if(PhysicalInterfaceState.same(announced,next))return;
                announced=next;
            }
            // Invalidate the captured source on every real transition, even if
            // it returns before the retained service executor processes it.
            final Runnable invalidate;
            synchronized(lock){
                if(!current())return;
                // A late callback retains only these original owners. Native
                // cancellation runs after releasing the service's monitor.
                invalidate=captureMultihopCancellation();
            }
            invalidate.run();
            try{executor.execute(()->deliver(next,true));}
            catch(java.util.concurrent.RejectedExecutionException stopped){ }
        }
        @SuppressWarnings("deprecation")
        boolean selectLegacyPhysical(){
            android.net.NetworkInfo active=connectivity.getActiveNetworkInfo();
            Network found=null;int matches=0;
            if(active!=null&&active.isConnected()&&active.getType()!=ConnectivityManager.TYPE_VPN){
                for(Map.Entry<Network,NetworkCapabilities> entry:capabilities.entrySet()){
                    if(entry.getValue().hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
                    android.net.NetworkInfo info=connectivity.getNetworkInfo(entry.getKey());
                    if(info==null||!info.isConnected()||info.getType()!=active.getType()||info.getSubtype()!=active.getSubtype()
                            ||!java.util.Objects.equals(info.getExtraInfo(),active.getExtraInfo()))continue;
                    // Wait for its fresh link callback instead of publishing a
                    // false loss while registration or handover is incomplete.
                    if(!links.containsKey(entry.getKey()))return false;
                    found=entry.getKey();matches++;
                }
                if(matches==0&&!links.containsKey(selected)&&selected!=null)return false;
            }
            // Never guess among multiple physical networks with the same
            // legacy identity. Missing/ambiguous default remains unavailable.
            selected=matches==1?found:null;return true;
        }
        void deliver(PhysicalInterfaceState value,boolean changed){
            if(!current())return;
            try{
                if(value==null)listener.updateDefaultInterface("",-1,false,false);
                else{
                    java.net.NetworkInterface iface=java.net.NetworkInterface.getByName(value.links.getInterfaceName());
                    if(iface==null||iface.getIndex()<=0)throw new IllegalStateException("The observed physical interface disappeared.");
                    listener.updateDefaultInterface(value.links.getInterfaceName(),iface.getIndex(),value.expensive,value.constrained);
                }
                // Libbox deduplicates index/cost updates. A changed IP, route,
                // DNS or MTU on that same index still needs its native reset.
                if(changed&&current())server.resetNetwork();
            }catch(Throwable error){Log.w(TAG,"Physical-interface update failed",error);}
        }
        void close(){
            synchronized(this){closed=true;}
            RuntimeException failure=null;
            if(registered)try{connectivity.unregisterNetworkCallback(this);registered=false;}catch(RuntimeException error){failure=error;}
            if(defaultRegistered)try{connectivity.unregisterNetworkCallback(defaults);defaultRegistered=false;}catch(RuntimeException error){if(failure==null)failure=error;else failure.addSuppressed(error);}
            if(failure!=null)throw failure;
        }
    }
    private static final class PhysicalInterfaceState {
        final Network network;
        final LinkProperties links;
        final boolean expensive,constrained;
        final int transports;
        PhysicalInterfaceState(Network network,LinkProperties links,NetworkCapabilities caps){
            this.network=network;
            android.os.Parcel parcel=android.os.Parcel.obtain();
            try{
                links.writeToParcel(parcel,0);parcel.setDataPosition(0);
                this.links=LinkProperties.CREATOR.createFromParcel(parcel);
                if(!links.equals(this.links))throw new IllegalStateException("The complete physical link state could not be retained.");
            }finally{parcel.recycle();}
            expensive=!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
            constrained=!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED);
            // The public API returns false for unknown transport values. Keep
            // every current transport bit without the hidden getTransportTypes.
            int transportBits=0;
            for(int transport=0;transport<Integer.SIZE;transport++)
                if(caps.hasTransport(transport))transportBits|=1<<transport;
            transports=transportBits;
        }
        static boolean same(PhysicalInterfaceState a,PhysicalInterfaceState b){
            return a==b||a!=null&&b!=null&&a.network.equals(b.network)&&a.links.equals(b.links)
                &&a.expensive==b.expensive&&a.constrained==b.constrained&&a.transports==b.transports;
        }
    }

    @Override public NetworkInterfaceIterator getInterfaces() throws Exception {
        Map<String, LinkProperties> linksByName = new HashMap<>();
        Map<String, NetworkCapabilities> capsByName = new HashMap<>();
        for (Network network : connectivity.getAllNetworks()) {
            LinkProperties links = connectivity.getLinkProperties(network);
            if (links == null || links.getInterfaceName() == null) continue;
            linksByName.put(links.getInterfaceName(), links);
            NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
            if (caps != null) capsByName.put(links.getInterfaceName(), caps);
        }

        List<io.nekohasekai.libbox.NetworkInterface> result = new ArrayList<>();
        Enumeration<java.net.NetworkInterface> enumeration = java.net.NetworkInterface.getNetworkInterfaces();
        while (enumeration != null && enumeration.hasMoreElements()) {
            java.net.NetworkInterface netIf = enumeration.nextElement();
            io.nekohasekai.libbox.NetworkInterface box = new io.nekohasekai.libbox.NetworkInterface();
            box.setName(netIf.getName());
            box.setIndex(netIf.getIndex());
            try { box.setMTU(netIf.getMTU()); } catch (Throwable ignored) { box.setMTU(0); }
            List<String> addresses = new ArrayList<>();
            netIf.getInterfaceAddresses().forEach(item -> {
                if (item != null && item.getAddress() != null) addresses.add(interfacePrefix(item));
            });
            box.setAddresses(new Strings(addresses));
            int flags = 0;
            try { if (netIf.isUp()) flags |= OsConstants.IFF_UP | OsConstants.IFF_RUNNING; } catch (Throwable ignored) { }
            try { if (netIf.isLoopback()) flags |= OsConstants.IFF_LOOPBACK; } catch (Throwable ignored) { }
            try { if (netIf.isPointToPoint()) flags |= OsConstants.IFF_POINTOPOINT; } catch (Throwable ignored) { }
            try { if (netIf.supportsMulticast()) flags |= OsConstants.IFF_MULTICAST; } catch (Throwable ignored) { }
            box.setFlags(flags);

            LinkProperties links = linksByName.get(netIf.getName());
            NetworkCapabilities caps = capsByName.get(netIf.getName());
            List<String> dns = new ArrayList<>();
            if (links != null) links.getDnsServers().forEach(server -> { if (server.getHostAddress() != null) dns.add(server.getHostAddress()); });
            box.setDNSServer(new Strings(dns));
            int type = Libbox.InterfaceTypeOther;
            if (caps != null) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) type = Libbox.InterfaceTypeWIFI;
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) type = Libbox.InterfaceTypeCellular;
                else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) type = Libbox.InterfaceTypeEthernet;
            }
            box.setType(type);
            box.setMetered(caps == null || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED));
            result.add(box);
        }
        return new Interfaces(result);
    }

    @Override public boolean underNetworkExtension() { return false; }
    @Override public boolean includeAllNetworks() { return false; }
    @Override public WIFIState readWIFIState() { return null; }

    public StringIterator systemCertificates() {
        List<String> certs = new ArrayList<>();
        try {
            KeyStore store = KeyStore.getInstance("AndroidCAStore");
            store.load(null, null);
            Enumeration<String> aliases = store.aliases();
            while (aliases.hasMoreElements()) {
                Certificate cert = store.getCertificate(aliases.nextElement());
                if (cert == null) continue;
                certs.add("-----BEGIN CERTIFICATE-----\n" + Base64.encodeToString(cert.getEncoded(), Base64.NO_WRAP) + "\n-----END CERTIFICATE-----");
            }
        } catch (Throwable error) { Log.w(TAG, "Unable to enumerate Android CA store", error); }
        return new Strings(certs);
    }

    @Override public void clearDNSCache() { }
    @Override public void sendNotification(io.nekohasekai.libbox.Notification notification) { }

    @Override public void serviceStop() {
        executor.execute(() -> {
            if ("FAILED".equals(state) || "REVOKED".equals(state)) return;
            shutdownRetainingOwner(explicitStop ? "DOWN" : "FAILED", explicitStop ? "" : "sing-box stopped unexpectedly.");
        });
    }

    @Override public void serviceReload() {
        executor.execute(() -> {
            synchronized (lock) {
                if (commandServer == null || activeConfig.isEmpty()) return;
                if(torOwner||executionController!=null||nodeChainSession!=null||hopMeasurement!=null||dnsMeasurement!=null||mtuSession!=null){cancelMultihopComparison();shutdownRetainingOwner("FAILED","Native reload needs fresh path and MTU ownership.");return;}
                try {
                    commandServer.startOrReloadService(activeConfig, new OverrideOptions());
                } catch (Throwable error) {
                    Log.e(TAG, "libbox reload failed", error);
                    publish("FAILED", activeMode, safeMessage(error));
                }
            }
        });
    }

    @Override public SystemProxyStatus getSystemProxyStatus() { return new SystemProxyStatus(); }
    @Override public void setSystemProxyEnabled(boolean enabled) { }
    @Override public void writeDebugMessage(String message) { Log.d(TAG, message == null ? "" : message); }

    @Override public void cancelNotification(String identifier, int typeID) { }
    @Override public void startNeighborMonitor(io.nekohasekai.libbox.NeighborUpdateListener listener) throws Exception { throw unsupportedPlatformService(); }
    @Override public void closeNeighborMonitor(io.nekohasekai.libbox.NeighborUpdateListener listener) { }
    @Override public void registerMyInterface(String name) { AndroidMTUSession owned=mtuSession;if(owned!=null)owned.registered(name); }
    @Override public boolean usePlatformShell() { return false; }
    @Override public void checkPlatformShell() throws Exception { throw unsupportedPlatformService(); }
    @Override public io.nekohasekai.libbox.ShellSession openShellSession(io.nekohasekai.libbox.PlatformUser user, String command, StringIterator environ, String term, int rows, int cols) throws Exception { throw unsupportedPlatformService(); }
    @Override public io.nekohasekai.libbox.PlatformUser lookupUser(String username) throws Exception { throw unsupportedPlatformService(); }
    @Override public String lookupSFTPServer() throws Exception { throw unsupportedPlatformService(); }
    @Override public String readSystemSSHHostKey() throws Exception { throw unsupportedPlatformService(); }
    @Override public String tailscaleHostname() { return "router-vpn"; }
    @Override public boolean usePlatformBridge() { return false; }
    @Override public io.nekohasekai.libbox.BridgeSession createBridge(io.nekohasekai.libbox.BridgeOptions options) throws Exception { throw unsupportedPlatformService(); }
    @Override public void triggerNativeCrash() throws Exception { throw unsupportedPlatformService(); }
    @Override public int connectSSHAgent() throws Exception { throw unsupportedPlatformService(); }
    private static UnsupportedOperationException unsupportedPlatformService() { return new UnsupportedOperationException("AI-Board-VPN does not expose shell, SSH, neighbor or platform-bridge services"); }

    private void ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            manager.createNotificationChannel(new NotificationChannel(CHANNEL, "AI-Board-VPN layered tunnel", NotificationManager.IMPORTANCE_LOW));
        }
    }

    private android.app.Notification buildNotification(String text) {
        android.app.Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O ? new android.app.Notification.Builder(this, CHANNEL) : new android.app.Notification.Builder(this);
        return builder.setContentTitle("AI-Board-VPN").setContentText(text).setSmallIcon(android.R.drawable.ic_dialog_info).setOngoing(true).build();
    }

    private void updateForeground(String text) { startForeground(NOTIFICATION_ID, buildNotification(text)); }

    private static String interfacePrefix(java.net.InterfaceAddress item) {
        java.net.InetAddress address = item.getAddress();
        String host = address.getHostAddress();
        if (address instanceof Inet6Address) {
            try { host = Inet6Address.getByAddress(address.getAddress()).getHostAddress(); } catch (Throwable ignored) { }
        }
        return host + "/" + item.getNetworkPrefixLength();
    }

    private static boolean safeToken(String value) { return value != null && value.matches("[A-Za-z0-9._-]{1,96}") && !value.equals(".") && !value.equals("..") && !value.contains(".."); }

    static void requireOwnedImportedFiles(File session,String modeId,File executionFile,File entryLayerFile,File exitLayerFile,File importedEntryFile) {
            if(importedEntryFile.exists()&&(!importedEntryFile.isFile()||!importedEntryFile.getParentFile().equals(session)
                    ||!executionFile.isFile()||!java.util.Arrays.asList("multihop-imported-shadowsocks","multihop-imported-hysteria2","multihop-imported-wg","multihop-imported-awg2-fast","multihop-imported-awg2-strong","multihop-imported-reality-vision","multihop-imported-reality-pq-vision","multihop-imported-reality-xhttp","multihop-imported-naive-h2","multihop-imported-naive-h3").contains(modeId)
                    ||entryLayerFile.exists()||exitLayerFile.exists()))throw new IllegalStateException("Imported entry sources have no exclusive original multihop owner.");
            if(modeId.startsWith("multihop-imported-")&&!importedEntryFile.isFile())throw new IllegalStateException("The imported entry lost its original private sources.");
    }

    private static byte[] readLimited(File file, int max) throws Exception {
        try (FileInputStream input = new FileInputStream(file); ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192]; int total = 0, read;
            while ((read = input.read(buffer)) != -1) { total += read; if (total > max) throw new IllegalStateException("Config exceeds safety limit."); output.write(buffer, 0, read); }
            return output.toByteArray();
        }
    }

    private static void deleteTree(File file) {
        if (file == null) return;
        File[] children = file.listFiles();
        if (children != null) for (File child : children) deleteTree(child);
        if (!file.delete() && file.exists()) Log.w(TAG, "Could not delete layered session path: " + file);
    }

    private static String safeMessage(Throwable error) {
        String value = error == null ? "unknown error" : error.getMessage();
        if (value == null || value.trim().isEmpty()) value = error == null ? "unknown error" : error.getClass().getSimpleName();
        return value.replace('\n', ' ').replace('\r', ' ').trim();
    }

    private static final class RevokedException extends Exception { RevokedException(String message) { super(message); } }

    private static final class Strings implements StringIterator {
        private final java.util.Iterator<String> iterator;
        private final int size;
        Strings(List<String> values) { List<String> copy = new ArrayList<>(values); iterator = copy.iterator(); size = copy.size(); }
        @Override public int len() { return size; }
        @Override public boolean hasNext() { return iterator.hasNext(); }
        @Override public String next() { return iterator.next(); }
    }

    private static final class Interfaces implements NetworkInterfaceIterator {
        private final java.util.Iterator<io.nekohasekai.libbox.NetworkInterface> iterator;
        Interfaces(List<io.nekohasekai.libbox.NetworkInterface> values) { iterator = values.iterator(); }
        @Override public boolean hasNext() { return iterator.hasNext(); }
        @Override public io.nekohasekai.libbox.NetworkInterface next() { return iterator.next(); }
    }
}

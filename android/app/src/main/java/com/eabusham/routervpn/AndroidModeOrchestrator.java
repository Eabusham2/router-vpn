package com.eabusham.routervpn;

import android.content.Context;

import com.wireguard.android.backend.Tunnel;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/** Android AUTO/SMART/CUSTOM/ALL/logical mode chooser. Every success requires selected-node path proof. */
final class AndroidModeOrchestrator {
    interface Callback { void progress(String message); void finished(boolean success, String modeId, String message); default void owned(String homeSession) {} default void proved(String homeSession,String raw,String source) {} }
    private enum Kind { WG, AWG, LIBBOX, XRAY }
    private static final class Candidate {
        final Kind kind; final String id,name; final List<String> layers,simplify; final int order;
        AndroidPathProbe.PairedExit exitProof;
        Candidate(Kind kind,String id,String name,List<String>layers,List<String>simplify,int order){this.kind=kind;this.id=id;this.name=name;this.layers=layers;this.simplify=simplify;this.order=order;}
    }

    private final Context context;
    private final NativeWireGuardController wg;
    private final NativeAmneziaWGController awg;
    private final NativeSingBoxController sing;
    private final NativeXrayController xray;
    private final ExecutorService executor=Executors.newSingleThreadExecutor();
    private volatile boolean running, stopping;
    private boolean revalidationStopping;
    private volatile Thread selectionWorker;
    private volatile AndroidViaEntryProbeIO selectionProof;
    // A submitted service intent is owned before it publishes STARTING.
    private volatile NativeSingBoxController.SessionInfo pendingLibboxStart;
    private volatile String activeSource;
    private volatile Candidate current;
    private AndroidDeviceMTU selectionDeviceMTU;
    private String selectionSessionId="", selectionNodeId="", selectionSource;
    private AndroidHomeStateStore.Snapshot selectionOwner;
    private long selectionPathGeneration;
    private volatile AndroidSpeedLab smartMeter;
    private CountDownLatch smartMeasurementDone;
    private final Map<String,JSONObject> smartSamples=new LinkedHashMap<>();
    private boolean smartMeasured;

    private static final class SelectionAbortedException extends Exception {
        private static final long serialVersionUID=1L;
        SelectionAbortedException(String message){super(message);}
    }

    AndroidModeOrchestrator(Context context,NativeWireGuardController wg,NativeAmneziaWGController awg,NativeSingBoxController sing,NativeXrayController xray){this.context=context.getApplicationContext();this.wg=wg;this.awg=awg;this.sing=sing;this.xray=xray;}
    boolean isRunning(){return running||stopping||selectionProof!=null||pendingLibboxStart!=null;}
    boolean isActive(){return selectionProof!=null||pendingLibboxStart!=null||current!=null||wg.getState()==Tunnel.State.UP||awg.getState()==org.amnezia.awg.backend.Tunnel.State.UP||runtimeBusy(sing.getState())||runtimeBusy(xray.getState());}
    void close(){AndroidViaEntryProbeIO proof=selectionProof;if(proof!=null)proof.cancel();AndroidSpeedLab meter=smartMeter;if(meter!=null)meter.cancel();executor.shutdownNow();}

    void auto(File bundle,boolean smart,Callback cb){if(rejectSavedCustom(bundle,smart?"SMART AUTO":"AUTO",cb))return;run(bundle,smart,null,cb);}
    void startup(File bundle,String mode,String lastRaw,String capturedSource,Callback cb){
        if(!java.util.Arrays.asList("smart-auto","auto","last").contains(mode)||capturedSource==null||capturedSource.isEmpty()){
            cb.finished(false,"","The captured startup strategy is invalid.");return;
        }
        try {
            JSONObject captured=load(bundle);if(!capturedSource.equals(captured.toString()))throw new IllegalStateException("The captured startup source changed before ordered CUSTOM dispatch.");
            JSONObject policy=selectedProfile(captured);
            if (AndroidCustomPresetCommit.orderedForMode(policy,mode,lastRaw)) { orderedCustom(bundle,AndroidCustomPresetCommit.transports(policy.getJSONArray("custom_transports")),capturedSource,cb); return; }
        } catch(Exception invalid) { cb.finished(false,"",safe(invalid)); return; }
        run(bundle,"smart-auto".equals(mode),null,cb,capturedSource,"last".equals(mode)?(lastRaw==null?"":lastRaw):null);
    }
    void custom(File bundle,List<String>requested,Callback cb){if(rejectSavedCustom(bundle,"legacy CUSTOM layers",cb))return;run(bundle,false,new ArrayList<>(requested),cb);}
    private boolean rejectSavedCustom(File bundle,String requested,Callback callback){
        try{AndroidCustomPresetCommit.orderedForMode(selectedProfile(load(bundle)),requested,"");return false;}
        catch(Exception invalid){callback.finished(false,"",safe(invalid));return true;}
    }
    void orderedCustom(File bundle,List<String> expected,Callback cb){orderedCustom(bundle,expected,null,cb);}
    synchronized void orderedCustom(File bundle, List<String> expected, String capturedSource, Callback cb) {
        if (running || stopping || selectionProof != null || pendingLibboxStart != null) { cb.finished(false,"","Another native path still owns cleanup."); return; }
        final String original;
        try { JSONObject captured=load(bundle);original=captured.toString();if(capturedSource!=null&&!capturedSource.equals(original))throw new IllegalStateException("The exact captured CUSTOM source changed before launch.");AndroidCustomPresetCommit.orderedForMode(selectedProfile(captured),"custom",""); }
        catch(Exception invalid){cb.finished(false,"",safe(invalid));return;}
        running=true; selectionNodeId=nodeId(bundle); selectionSource=original;
        beginSelection("CUSTOM ordered transports",selectionNodeId);
        executor.execute(() -> {
            selectionWorker=Thread.currentThread();
            try {
                cb.owned(selectionSessionId);
                JSONObject root=checkedBundle(bundle);
                List<String> units=AndroidCustomPresetCommit.transports(selectedProfile(root).getJSONArray("custom_transports"));
                if (expected != null && !expected.equals(units)) throw new IllegalStateException("The captured CUSTOM transport order changed.");
                // Validate the exact native graph before starting its only owner.
                AndroidCustomPresetCommit.compile(root);
                Candidate candidate=new Candidate(Kind.LIBBOX,"custom",String.join(" → ",units),units,Collections.emptyList(),0);
                cb.progress("CUSTOM starting " + candidate.name + "…");
                if (!startAndProve(bundle,candidate,cb)) throw new IllegalStateException("The exact CUSTOM graph failed its node, DNS or public exit proof.");
                synchronized(AndroidModeOrchestrator.this) {
                    synchronized(AndroidHomeStateStore.class) {
                        checkedBundle(bundle); current=candidate; activeSource=selectionSource;
                        AndroidHomeStateStore.connectedPaired(context,selectionOwner,"custom","libbox","",candidate.exitProof);
                        reportProved(candidate,cb);
                    }
                    LayeredVpnService.startAutomaticMTU();
                    cb.finished(true,"custom","CUSTOM connected • " + candidate.name + " • selected node, DNS and public exit verified.");
                }
            } catch(Throwable error) { cb.finished(false,"",failClosedAfterError(error)); }
            finally { selectionSource=null; selectionWorker=null; running=false; }
        });
    }
    void all(File bundle,Callback cb){if(rejectSavedCustom(bundle,"ALL",cb))return;runAll(bundle,cb);}
    void logical(File bundle,String logicalId,Callback cb){if(rejectSavedCustom(bundle,"logical mode "+logicalId,cb))return;runLogical(bundle,logicalId,cb);}
    synchronized void disconnect(Callback cb){
        if(stopping){
            if(!revalidationStopping&&(selectionProof!=null||pendingLibboxStart!=null)&&selectionWorker==null){disconnectCaptured(selectionSessionId,cb);return;}
            cb.finished(false,"","The captured AI-Board-VPN transition is still draining.");return;
        }
        if(running){
            AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
            if(!selectionSessionId.isEmpty()&&selectionSessionId.equals(home.sessionId)){
                disconnectCaptured(selectionSessionId,cb);return;
            }
            cb.finished(false,"","A newer AI-Board-VPN transition owns cleanup.");return;
        }
        running=true;
        AndroidHomeStateStore.beginPathRevalidation(context,"AI-Board-VPN disconnect requested; retaining logical runtime ownership until every child proves terminal.");
        executor.execute(()->{
            try{
                stopCurrent(true);
                cb.finished(true,"","Disconnected AI-Board-VPN native transports.");
            }catch(Throwable error){
                String message="Disconnect incomplete; runtime ownership retained: "+safe(error);
                AndroidHomeStateStore.failedPreservingOwnership(context,message);
                cb.finished(false,"",message);
            }finally{running=false;}
        });
    }

    /** Network revalidation only owns the original selected embedded transport. */
    boolean failClosedForRevalidation(AndroidHomeStateStore.Snapshot token) throws Exception {
        final boolean layered;
        final long command;
        final AndroidSpeedLab meter;
        final CountDownLatch measurementDone;
        final Thread selector;
        synchronized (this) {
            if (stopping || !selectionSessionId.equals(token.sessionId) || current == null
                    || !token.runtimeMode.equals(current.id) || current.kind != Kind.LIBBOX && current.kind != Kind.XRAY)
                throw new IllegalStateException("The original selected transport is unavailable for cleanup.");
            layered = current.kind == Kind.LIBBOX;
            String channel = layered ? NativeSingBoxController.STATE_KEY : NativeXrayController.STATE_KEY;
            command = AndroidHomeStateStore.reserveRevalidationStop(context, token, channel);
            if (command == 0L) return false;
            stopping = true;
            revalidationStopping = true;
            meter=smartMeter;measurementDone=smartMeasurementDone;selector=selectionWorker;
        }
        boolean interrupted=false;
        try {
            if(meter!=null)meter.cancel();
            if(selector!=null)selector.interrupt();
            if(measurementDone!=null)while(true)try{measurementDone.await();break;}catch(InterruptedException waiting){interrupted=true;}
            if (layered) sing.stopReserved(command); else xray.stopReserved(command);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
            while (!terminal(layered ? sing.getState() : xray.getState())) {
                if (System.nanoTime() >= deadline)
                    throw new IllegalStateException("The original embedded transport did not prove terminal.");
                Thread.sleep(150L);
            }
            synchronized (this) { current = null; activeSource = null; }
        } finally {
            synchronized (this) { revalidationStopping = false; stopping = false; }
            if(interrupted)Thread.currentThread().interrupt();
        }
        return true;
    }

    synchronized boolean rawRevalidates(AndroidHomeStateStore.Snapshot owner) {
        return selectionSessionId.equals(owner.sessionId) && current != null && current.id.equals(owner.runtimeMode)
                && (current.kind == Kind.WG || current.kind == Kind.AWG);
    }

    AndroidPathProbe.PairedExit reproveEmbedded(File bundle, AndroidHomeStateStore.Snapshot owner) throws Exception {
        final Candidate original;
        final String source;
        synchronized (this) {
            original = current;
            source = activeSource;
            if (original == null || source == null || !selectionSessionId.equals(owner.sessionId) || !original.id.equals(owner.runtimeMode)
                    || original.kind != Kind.LIBBOX && original.kind != Kind.XRAY)
                throw new IllegalStateException("The original paired native transport is unavailable.");
        }
        if (!source.equals(load(bundle).toString())) throw new IllegalStateException("The paired node source changed.");
        AndroidTelemetryNetwork nativeNetwork = original.kind == Kind.LIBBOX
                ? LayeredVpnService.captureTelemetryNetwork() : XrayVpnService.captureTelemetryNetwork();
        AndroidTelemetryNetwork network = nativeNetwork.retaining(() -> {
            if (current != original || activeSource != source || !transportUp(original))
                throw new IllegalStateException("The original paired native transport was replaced.");
        });
        AndroidPathProbe.PairedExit proof = AndroidPathProbe.pairedExit(bundle, network, original.kind == Kind.LIBBOX);
        if (!source.equals(load(bundle).toString())) throw new IllegalStateException("The paired node source changed during revalidation.");
        return proof;
    }

    /** Capture only a currently proved runtime; its exact selected source is
     * retained through temporary tests, without changing saved selection. */
    synchronized String captureSource(File bundle, String session, String raw) throws Exception {
        AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
        if(running||stopping||!home.connected||!session.equals(home.sessionId)||!raw.equals(home.runtimeMode)
                ||!nodeId(bundle).equals(home.activeNodeId))throw new IllegalStateException("The original AI-Board-VPN path changed before capture.");
        String source=load(bundle).toString();Candidate candidate=current;
        if(candidate!=null){if(!candidate.id.equals(raw)||!transportUp(candidate)||activeSource==null||!activeSource.equals(source))throw new IllegalStateException("The captured runtime or selected node changed.");}
        else if(!("wg".equals(raw)&&wg.getState()==Tunnel.State.UP)
                &&!(NativeAmneziaWGController.supportedRawProfile(raw)&&awg.getState()==org.amnezia.awg.backend.Tunnel.State.UP))
            throw new IllegalStateException("No owned native runtime matches the original path.");
        return source;
    }

    synchronized void restoreCaptured(File bundle,String raw,String logical,String fallback,String source,Callback cb){
        if(running||stopping||isActive()){cb.finished(false,"","Another AI-Board-VPN owner prevents restoration.");return;}
        try{if(source==null||source.isEmpty()||!source.equals(load(bundle).toString()))throw new IllegalStateException("Original node settings changed; restoration was cancelled.");}
        catch(Exception error){cb.finished(false,"",safe(error));return;}
        running=true;selectionNodeId=nodeId(bundle);selectionSource=source;
        beginSelection(logical,selectionNodeId);
        executor.execute(()->{
            selectionWorker=Thread.currentThread();
            try{
                cb.owned(selectionSessionId);
                Candidate captured=null;
                if("custom".equals(raw)){
                    List<String> units=AndroidCustomPresetCommit.transports(selectedProfile(checkedBundle(bundle)).getJSONArray("custom_transports"));
                    captured=new Candidate(Kind.LIBBOX,"custom",String.join(" → ",units),units,Collections.emptyList(),0);
                }
                else for(Candidate candidate:collect(bundle,false,false))if(raw.equals(candidate.id)){
                    if(captured!=null)throw new IllegalStateException("Original runtime selection is ambiguous.");captured=candidate;
                }
                if(captured==null||!startAndProve(bundle,captured,cb))throw new IllegalStateException("The original exact runtime failed its fresh node proof.");
                synchronized(AndroidModeOrchestrator.this){
                synchronized(AndroidHomeStateStore.class){
                checkedBundle(bundle);current=captured;activeSource=selectionSource;
                AndroidHomeStateStore.connectedPaired(context,selectionOwner,captured.id,baseFor(captured),fallback,captured.exitProof);
                reportProved(captured,cb);
                }
                if(captured.kind==Kind.LIBBOX)LayeredVpnService.startAutomaticMTU();
                cb.finished(true,captured.id,"Restored the original exact runtime after fresh selected-node proof.");
                }
            }catch(Throwable error){cb.finished(false,"",failClosedAfterError(error));}
            finally{selectionSource=null;selectionWorker=null;running=false;}
        });
    }

    /** Serialized after the captured selector's actual worker completion. */
    synchronized void disconnectCaptured(String session,Callback cb){
        if(revalidationStopping){cb.finished(false,"","The captured AI-Board-VPN transition is still draining.");return;}
        AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
        if(session==null||session.isEmpty()||!session.equals(home.sessionId)){
            cb.finished(false,"","The captured AI-Board-VPN owner was replaced; its replacement is unchanged.");return;
        }
        stopping=true;
        AndroidHomeStateStore.beginPathRevalidation(context,"Stopping the captured temporary AI-Board-VPN path and joining its native worker.");
        AndroidViaEntryProbeIO proof=selectionProof;if(proof!=null)proof.cancel();
        AndroidSpeedLab meter=smartMeter;if(meter!=null)meter.cancel();
        Thread worker=selectionWorker;if(worker!=null)worker.interrupt();
        executor.execute(()->{
            boolean stopped=false;
            try{
                if(!session.equals(AndroidHomeStateStore.snapshot(context).sessionId)){cb.finished(false,"","The captured AI-Board-VPN owner was replaced; its replacement is unchanged.");return;}
                stopCurrent(false);
                synchronized(AndroidHomeStateStore.class){
                    if(!session.equals(AndroidHomeStateStore.snapshot(context).sessionId)){cb.finished(false,"","A newer Home owner is unchanged.");return;}
                    AndroidHomeStateStore.disconnected(context);
                }
                stopped=true;running=false;stopping=false;cb.finished(true,"","Captured AI-Board-VPN path and selector have drained.");
            }catch(Throwable error){
                if(session.equals(AndroidHomeStateStore.snapshot(context).sessionId))AndroidHomeStateStore.failedPreservingOwnership(context,"Captured path cleanup remains pending: "+safe(error));
                cb.finished(false,"",safe(error));
            }finally{if(stopped||!session.equals(AndroidHomeStateStore.snapshot(context).sessionId))stopping=false;}
        });
    }

    private synchronized void run(File bundle,boolean smart,List<String>custom,Callback cb){
        run(bundle,smart,custom,cb,null,null);
    }

    private synchronized void run(File bundle,boolean smart,List<String>custom,Callback cb,String capturedSource,String lastRaw){
        if(running||stopping||selectionProof!=null||pendingLibboxStart!=null){cb.finished(false,"","Another Android mode selection or retained startup/proof cleanup is already running.");return;}
        if(capturedSource!=null)try{if(!capturedSource.equals(load(bundle).toString()))throw new IllegalStateException("The captured startup node changed before strategy dispatch.");}
        catch(Exception changed){cb.finished(false,"",safe(changed));return;}
        running=true;
        final String requested=custom!=null?"CUSTOM":lastRaw!=null?"LAST / AUTO":smart?"SMART AUTO":"AUTO";
        final String activeNodeId=nodeId(bundle);
        selectionNodeId=activeNodeId;selectionSource=capturedSource;
        beginSelection(requested,activeNodeId);
        executor.execute(()->{
            selectionWorker=Thread.currentThread();
            try{
                cb.owned(selectionSessionId);
                List<Candidate> candidates=collect(bundle,true,custom==null);
                if(lastRaw!=null){
                    Candidate previous=null;
                    for(Candidate candidate:collect(bundle,false,true))if(lastRaw.equals(candidate.id)){
                        if(previous!=null)throw new IllegalStateException("The saved last runtime is ambiguous under the current catalog.");
                        previous=candidate;
                    }
                    if(previous!=null){
                        candidates.removeIf(candidate->lastRaw.equals(candidate.id));candidates.add(0,previous);
                        cb.progress("Trying the last proven runtime with fresh current-policy and selected-node proof; ordinary failure proceeds to AUTO after cleanup.");
                    }else cb.progress("No matching last proven runtime satisfies the current node and policy; using AUTO.");
                }
                if(custom!=null){
                    Set<String>wanted=new HashSet<>();for(String layer:custom){String v=layer==null?"":layer.trim().toLowerCase();if(!v.isEmpty())wanted.add(v);}
                    if(wanted.isEmpty())throw new IllegalStateException("CUSTOM requires at least one layer.");
                    candidates.removeIf(c->!c.layers.containsAll(wanted));
                    candidates.sort(Comparator.<Candidate>comparingInt(c->c.layers.size()-wanted.size()).thenComparingInt(c->c.order));
                }
                if(candidates.isEmpty()){
                    JSONObject profile=selectedProfile(load(bundle));
                    String requirement=autoRequirementLabel(profile);
                    String start=profile==null?AndroidStartLayer.OFF:AndroidStartLayer.selectedMode(load(bundle));
                    String startSuffix=AndroidStartLayer.OFF.equals(start)?"":" with Start Layer "+start;
                    throw new IllegalStateException(custom==null?"No compliant native Android AUTO candidate is available"+(requirement.isEmpty()?"":" after "+requirement+" filtering")+startSuffix+".":"No compliant native Android candidate contains every requested CUSTOM layer"+startSuffix+".");
                }
                Candidate best=null;
                for(Candidate c:candidates){cb.progress(requested+" trying "+c.name+"…");if(startAndProve(bundle,c,cb)){best=c;break;}}
                if(best==null)throw new IllegalStateException("No candidate passed selected-node path proof.");
                Candidate initial=best;
                if(smart){
                    best=smartReduce(bundle,best,candidates,cb);
                    completeSmart(bundle,best,initial,cb);
                    return;
                }
                synchronized(AndroidModeOrchestrator.this){
                synchronized(AndroidHomeStateStore.class){
                checkedBundle(bundle);current=best;activeSource=selectionSource;
                String transition=smart&&!initial.id.equals(best.id)?initial.id+" -> "+best.id:lastRaw!=null&&!lastRaw.isEmpty()&&!lastRaw.equals(best.id)?lastRaw+" -> "+best.id:"";
                AndroidHomeStateStore.connectedPaired(context,selectionOwner,best.id,baseFor(best),transition,best.exitProof);
                reportProved(best,cb);
                }
                if(best.kind==Kind.LIBBOX)LayeredVpnService.startAutomaticMTU();
                cb.finished(true,best.id,requested+" selected "+best.name+" after real selected-node path proof.");
                }
            }catch(Throwable error){String message=failClosedAfterError(error);cb.finished(false,"",message);}finally{AndroidHomeStateStore.finishSmartOptimizing(context,selectionSessionId);selectionSource=null;selectionWorker=null;running=false;}
        });
    }

    private synchronized void runLogical(File bundle,String logicalId,Callback cb){
        if("all".equals(logicalId)){runAll(bundle,cb);return;}
        if(running||stopping||selectionProof!=null||pendingLibboxStart!=null){cb.finished(false,"","Another Android mode selection or retained startup/proof cleanup is already running.");return;}
        final String activeNodeId=nodeId(bundle);
        running=true;selectionNodeId=activeNodeId;selectionSource=null;
        beginSelection(logicalId,activeNodeId);
        executor.execute(()->{
            selectionWorker=Thread.currentThread();
            try{
                cb.owned(selectionSessionId);
                JSONObject root=checkedBundle(bundle);
                JSONObject logical=findLogical(root.optJSONArray("logicalModes"),logicalId);
                if(logical==null)logical=findLogical(root.optJSONArray("logical_modes"),logicalId);
                if(logical==null)throw new IllegalStateException("Unknown logical mode: "+logicalId);
                List<Candidate> available=collect(bundle,false,false);
                Map<String,Candidate> byId=new HashMap<>();for(Candidate c:available)byId.put(c.id,c);
                JSONObject variants=logical.optJSONObject("variants");
                if(variants==null||variants.length()==0)throw new IllegalStateException("Logical mode has no runtime variants: "+logicalId);
                List<String> candidateIds=new ArrayList<>();
                String nativeId=variants.optString("native","");
                if(!nativeId.isEmpty())candidateIds.add(nativeId);
                else if(!logical.optBoolean("base_selector",variants.has("wg")&&variants.has("awg"))){
                    // An AWG-only mode owns its base; an unrelated saved WG
                    // preference must not make that explicit mode disappear.
                    for(String base:new String[]{"wg","awg"}){String id=variants.optString(base,"");if(!id.isEmpty())candidateIds.add(id);}
                    if(candidateIds.size()!=1)throw new IllegalStateException("Logical mode without a base selector requires exactly one runtime variant.");
                }else{
                    for(String base:baseOrder(selectedProfile(root),logical.optBoolean("fallback",false))){String id=variants.optString(base,"");if(!id.isEmpty()&&!candidateIds.contains(id))candidateIds.add(id);}
                }
                Candidate winner=null;List<String> failures=new ArrayList<>();
                for(String rawId:candidateIds){Candidate c=byId.get(rawId);if(c==null){failures.add(rawId+": unavailable on Android under current node/Start Layer policy");continue;}cb.progress(logical.optString("name",logicalId)+" trying "+c.name+"…");if(startAndProve(bundle,c,cb)){winner=c;break;}failures.add(rawId+": selected-node proof or Start Layer requirement failed");}
                if(winner==null)throw new IllegalStateException("Logical mode "+logical.optString("name",logicalId)+" failed closed: "+String.join(" • ",failures));
                synchronized(AndroidModeOrchestrator.this){
                synchronized(AndroidHomeStateStore.class){
                checkedBundle(bundle);current=winner;activeSource=selectionSource;
                String transition=candidateIds.get(0).equals(winner.id)?"":candidateIds.get(0)+" -> "+winner.id;
                AndroidHomeStateStore.connectedPaired(context,selectionOwner,winner.id,baseFor(winner),transition,winner.exitProof);
                reportProved(winner,cb);
                }
                if(winner.kind==Kind.LIBBOX)LayeredVpnService.startAutomaticMTU();
                cb.finished(true,winner.id,logical.optString("name",logicalId)+" connected with runtime "+winner.id+" after selected-node proof.");
                }
            }catch(Throwable error){String message=failClosedAfterError(error);cb.finished(false,"",message);}finally{selectionSource=null;selectionWorker=null;running=false;}
        });
    }

    private synchronized void runAll(File bundle,Callback cb){
        if(running||stopping||selectionProof!=null||pendingLibboxStart!=null){cb.finished(false,"","Another Android mode selection or retained startup/proof cleanup is already running.");return;}
        final String activeNodeId=nodeId(bundle);
        running=true;selectionNodeId=activeNodeId;selectionSource=null;
        beginSelection("ALL",activeNodeId);
        executor.execute(()->{
            selectionWorker=Thread.currentThread();
            try{
                cb.owned(selectionSessionId);
                List<String> bases=baseOrder(selectedProfile(checkedBundle(bundle)),true);
                List<Candidate> candidates=collect(bundle,false,false);
                candidates.removeIf(c->protectionRank(c)==0||!bases.contains(baseFor(c)));
                candidates.sort(Comparator.<Candidate>comparingInt(AndroidModeOrchestrator::protectionRank).reversed().thenComparingInt(c->bases.indexOf(baseFor(c))).thenComparingInt(c->c.order));
                if(candidates.isEmpty())throw new IllegalStateException("ALL requires a complete MAX TLS/QUIC branch under the selected base, fallback and Start Layer policy.");
                Candidate best=null;for(Candidate c:candidates){cb.progress("ALL testing protected Android-native branch "+c.name+"…");if(startAndProve(bundle,c,cb)){best=c;break;}}
                if(best==null)throw new IllegalStateException("ALL failed closed because no Android-native branch passed Start Layer requirements and selected-node path proof.");
                synchronized(AndroidModeOrchestrator.this){
                String preferred="max-tls-"+bases.get(0),transition=preferred.equals(best.id)?"":preferred+" -> "+best.id;
                synchronized(AndroidHomeStateStore.class){
                checkedBundle(bundle);current=best;activeSource=selectionSource;
                AndroidHomeStateStore.connectedPaired(context,selectionOwner,best.id,baseFor(best),transition,best.exitProof);
                reportProved(best,cb);
                }
                if(best.kind==Kind.LIBBOX)LayeredVpnService.startAutomaticMTU();
                cb.finished(true,best.id,"ALL selected complete MAX branch "+best.name+" after selected-node path proof."+(transition.isEmpty()?"":" Fallback: "+transition+"."));
                }
            }catch(Throwable error){String message=failClosedAfterError(error);cb.finished(false,"",message);}finally{selectionSource=null;selectionWorker=null;running=false;}
        });
    }

    private static JSONObject findLogical(JSONArray values,String id){if(values==null)return null;for(int i=0;i<values.length();i++){JSONObject x=values.optJSONObject(i);if(x!=null&&id.equals(x.optString("id")))return x;}return null;}
    private void reportProved(Candidate candidate,Callback callback)throws Exception{
        if(current!=candidate||!ownsSelection()||!transportUp(candidate)||activeSource==null)
            throw new SelectionAbortedException("The proved runtime changed before its startup receipt could be recorded.");
        callback.proved(selectionSessionId,candidate.id,activeSource);
    }
    private static String baseFor(Candidate c){if(c==null)return"";if(c.kind==Kind.WG||"wg".equals(c.id)||"wg-pq".equals(c.id)||c.id.endsWith("-wg"))return"wg";if(c.kind==Kind.AWG||c.id.startsWith("awg2-")||c.id.endsWith("-awg"))return"awg";if(c.kind==Kind.LIBBOX)return"libbox";return"xray";}
    private static int protectionRank(Candidate c){switch(c.id){case"max-tls-wg":case"max-tls-awg":return 2;case"max-quic-wg":case"max-quic-awg":return 1;default:return 0;}}

    private static List<String> baseOrder(JSONObject profile,boolean logicalFallback){
        Object raw=profile==null?null:profile.opt("base_tunnel");
        if(raw!=null&&!(raw instanceof String))throw new IllegalStateException("Base preference must be a string.");
        String preferred=raw==null?"auto":((String)raw).trim().toLowerCase(Locale.ROOT);
        if(preferred.isEmpty())preferred="auto";
        if(!java.util.Arrays.asList("auto","wg","awg").contains(preferred))throw new IllegalStateException("Unknown base preference.");
        Object fallback=profile==null?null:profile.opt("base_fallback");
        if(fallback!=null&&!(fallback instanceof Boolean))throw new IllegalStateException("Base fallback must be a boolean.");
        String first="awg".equals(preferred)?"awg":"wg";
        List<String> order=new ArrayList<>();order.add(first);
        if("auto".equals(preferred)||(logicalFallback&&!Boolean.FALSE.equals(fallback)))order.add("wg".equals(first)?"awg":"wg");
        return order;
    }


    private final class SmartScope {
        final String source,network,identity;
        SmartScope()throws Exception{
            source=selectionSource;network=AndroidTelemetryNetwork.physicalIdentity(context);
            if(source==null||selectionDeviceMTU==null)throw new SelectionAbortedException("SMART lost its exact source capture.");
            identity=AndroidTelemetryNetwork.digest((network+"\u0000"+source+"\u0000"+selectionDeviceMTU.source).getBytes(StandardCharsets.UTF_8));
        }
        String key(String mode)throws Exception{return AndroidTelemetryNetwork.digest((identity+"\u0000"+mode).getBytes(StandardCharsets.UTF_8));}
    }

    private static boolean validSmartSample(JSONObject value,long now){
        if(value==null||value.optString("mode","").isEmpty())return false;
        long stamp=value.optLong("observed_unix_ms",0);
        if(stamp<=0||stamp>now||now-stamp>15*60*1000L)return false;
        for(String key:new String[]{"download_mbps","upload_mbps","idle_ms","download_loaded_ms","upload_loaded_ms"}){
            double number=value.optDouble(key,0);
            if(number<=0||Double.isNaN(number)||Double.isInfinite(number))return false;
        }
        return true;
    }
    private static JSONObject smartSample(String mode,AndroidSpeedLab.Result value)throws Exception{
        if(value==null||value.idle.samples<3||value.idle.failed!=0||value.download.loadedLatency.samples<2||value.download.loadedLatency.failed!=0
                ||value.upload.loadedLatency.samples<2||value.upload.loadedLatency.failed!=0)return null;
        for(double number:new double[]{value.download.mbps,value.upload.mbps,value.idle.medianMs,value.download.loadedLatency.medianMs,value.upload.loadedLatency.medianMs})
            if(number<=0||Double.isNaN(number)||Double.isInfinite(number))return null;
        JSONObject sample=new JSONObject().put("mode",mode).put("download_mbps",value.download.mbps).put("upload_mbps",value.upload.mbps)
                .put("idle_ms",value.idle.medianMs).put("download_loaded_ms",value.download.loadedLatency.medianMs)
                .put("upload_loaded_ms",value.upload.loadedLatency.medianMs).put("observed_unix_ms",value.finishedAt);
        return validSmartSample(sample,System.currentTimeMillis())?sample:null;
    }
    private static List<String> rankSmart(Map<String,JSONObject> samples)throws Exception{
        JSONArray values=new JSONArray();for(JSONObject value:samples.values())values.put(value);
        String response=io.nekohasekai.libbox.Libbox.routerRankSmartPerformance(new JSONObject().put("schema",1).put("samples",values).toString());
        if(response==null||response.getBytes(StandardCharsets.UTF_8).length>16*1024)throw new IllegalStateException("Invalid native SMART ranking response.");
        JSONObject result=new JSONObject(response);JSONArray ids=result.optJSONArray("ranked_modes");
        if(result.length()!=2||result.optInt("schema")!=1||ids==null||ids.length()>128)throw new IllegalStateException("Invalid native SMART ranking schema.");
        List<String> order=new ArrayList<>();
        for(int i=0;i<ids.length();i++){
            String id=ids.getString(i);
            if(!samples.containsKey(id)||order.contains(id))throw new IllegalStateException("SMART rank named another candidate.");
            order.add(id);
        }
        return order;
    }
    private void rememberSmart(SmartScope scope,String mode,JSONObject value)throws Exception{
        long now=System.currentTimeMillis();
        smartSamples.entrySet().removeIf(entry->!validSmartSample(entry.getValue(),now));
        String key=scope.key(mode);
        if(!smartSamples.containsKey(key)&&smartSamples.size()>=128){
            String oldest=null;long stamp=Long.MAX_VALUE;
            for(Map.Entry<String,JSONObject> entry:smartSamples.entrySet())if(entry.getValue().optLong("observed_unix_ms")<stamp){oldest=entry.getKey();stamp=entry.getValue().optLong("observed_unix_ms");}
            if(oldest!=null)smartSamples.remove(oldest);
        }
        smartSamples.put(key,new JSONObject(value.toString()));
    }
    private void requireSmartSource(File bundle,SmartScope scope)throws Exception{
        if(stopping||Thread.currentThread().isInterrupted()||executor.isShutdown()||!running)
            throw new InterruptedException("SMART optimization was cancelled.");
        try{
            selectionDeviceMTU.requireCurrent(context);
            if(!scope.source.equals(selectionSource)||!scope.source.equals(load(bundle).toString())
                    ||!scope.network.equals(AndroidTelemetryNetwork.physicalIdentity(context)))
                throw new SelectionAbortedException("SMART's captured network, profile or assets changed.");
        }catch(SelectionAbortedException changed){throw changed;}
        catch(Exception changed){throw new SelectionAbortedException("SMART's captured source or device policy changed.");}
    }
    private void requireSmartProved(File bundle,Candidate candidate,SmartScope scope)throws Exception{
        requireSmartSource(bundle,scope);
        requireSmartPublished(bundle,candidate);
    }
    private void requireSmartPublished(File bundle,Candidate candidate)throws Exception{
        if(stopping||Thread.currentThread().isInterrupted()||executor.isShutdown()||!running)
            throw new InterruptedException("SMART optimization was cancelled.");
        try{selectionDeviceMTU.requireCurrent(context);}
        catch(Exception changed){throw new SelectionAbortedException("SMART's device MTU request changed.");}
        AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
        if(!ownsSelection(home)||home.pathGeneration!=selectionPathGeneration||!home.connected||!"connected".equals(home.phase)
                ||!"passed".equals(home.pathProof)||!home.smartOptimizing||!candidate.id.equals(home.runtimeMode)
                ||current!=candidate||activeSource==null||!activeSource.equals(selectionSource)||!activeSource.equals(load(bundle).toString())||!transportUp(candidate)
                ||AndroidHomeStateStore.emergencyDisconnectPending(context))
            throw new SelectionAbortedException("SMART's exact proved runtime was replaced.");
        try{candidate.exitProof.network.check();}
        catch(Exception changed){throw new SelectionAbortedException("SMART's retained VPN route changed.");}
    }
    private void publishSmart(File bundle,Candidate candidate,Callback cb)throws Exception{
        synchronized(this){synchronized(AndroidHomeStateStore.class){
            checkedBundle(bundle);current=candidate;activeSource=selectionSource;
            AndroidHomeStateStore.connectedPaired(context,selectionOwner,candidate.id,baseFor(candidate),"",candidate.exitProof);
            selectionOwner=AndroidHomeStateStore.snapshot(context);
            if(!AndroidHomeStateStore.smartOptimizing(context,selectionOwner,true))throw new SelectionAbortedException("SMART lost proof before publication.");
            reportProved(candidate,cb);
        }}
        cb.progress("SMART AUTO connected • "+candidate.name+" • comparing speed and latency; trials reconnect the VPN.");
    }
    private void beginSmartTrial(File bundle,Candidate current,SmartScope scope)throws Exception{
        synchronized(this){synchronized(AndroidHomeStateStore.class){
            if(scope==null)requireSmartPublished(bundle,current);else requireSmartProved(bundle,current,scope);
            AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
            if(AndroidHomeStateStore.beginPathRevalidation(context,home,"SMART is comparing a captured alternative.")==null)
                throw new SelectionAbortedException("SMART lost its original proof before a trial.");
            selectionOwner=AndroidHomeStateStore.snapshot(context);selectionPathGeneration=selectionOwner.pathGeneration;
            checkSelection();
        }}
    }
    private JSONObject observeSmart(File bundle,Candidate candidate,SmartScope scope)throws Exception{
        requireSmartProved(bundle,candidate,scope);
        final AndroidTelemetryNetwork socketRoute;
        try{
            JSONObject captured=new JSONObject(scope.source),profile=selectedProfile(captured);
            if(profile==null||!AndroidNativeProfilePolicy.splitPackages(profile).isEmpty())return null;
            if(candidate.kind==Kind.LIBBOX)socketRoute=LayeredVpnService.captureSmartPersonalHTTP(candidate.id);
            else if(candidate.kind==Kind.WG||candidate.kind==Kind.AWG){
                String file=candidate.kind==Kind.WG?"wg.conf":"awg.conf";
                byte[] body=android.util.Base64.decode(captured.getJSONObject("profiles").getJSONObject(candidate.id).getString(file),android.util.Base64.DEFAULT);
                try{
                    if(body.length<=0||body.length>512*1024)return null;
                    String config=new String(body,StandardCharsets.UTF_8);
                    if(java.util.regex.Pattern.compile("(?im)^\\s*(IncludedApplications|ExcludedApplications)\\s*=").matcher(config).find())return null;
                }finally{java.util.Arrays.fill(body,(byte)0);}
                socketRoute=candidate.exitProof.network;
            }
            else return null; // No source-supported raw-Xray final-output receipt yet.
            socketRoute.requireSmartFullRoutes();
        }catch(Exception unavailable){requireSmartProved(bundle,candidate,scope);return null;}
        final Object lease;
        try{lease=AndroidMTUMeasurementGate.acquire();}catch(IllegalStateException busy){return null;}
        AndroidSpeedLab meter=new AndroidSpeedLab(context);CountDownLatch measurementDone=new CountDownLatch(1);
        synchronized(this){smartMeter=meter;smartMeasurementDone=measurementDone;}
        boolean interrupted=false;
        try{
            CountDownLatch quiesced=new CountDownLatch(1);final Throwable[] quietError={null};
            LayeredVpnService.quiesceMTUForSpeedLab(error->{quietError[0]=error;quiesced.countDown();});
            while(true)try{quiesced.await();break;}catch(InterruptedException cancelled){interrupted=true;meter.cancel();}
            if(interrupted)throw new InterruptedException("SMART cancelled while joining MTU work.");
            requireSmartProved(bundle,candidate,scope);
            if(quietError[0]!=null)return null;
            CountDownLatch drained=new CountDownLatch(1);final AndroidSpeedLab.Result[] result={null};final Throwable[] failure={null};
            meter.runSmart(()->{
                requireSmartProved(bundle,candidate,scope);
                socketRoute.check();
                if(!AndroidMTUMeasurementGate.owns(lease))throw new SelectionAbortedException("SMART's MTU lease changed.");
            },socketRoute,(value,error)->{result[0]=value;failure[0]=error;drained.countDown();});
            // Disconnect interrupts the selector, then waits behind this exact
            // worker. Never release the MTU lease or stop TUN before HTTP drain.
            while(true)try{drained.await();break;}catch(InterruptedException cancelled){interrupted=true;meter.cancel();}
            if(interrupted)throw new InterruptedException("SMART measurement cancelled and drained.");
            requireSmartProved(bundle,candidate,scope);
            if(failure[0] instanceof SelectionAbortedException)throw(SelectionAbortedException)failure[0];
            if(failure[0]!=null)return null;
            JSONObject value=smartSample(candidate.id,result[0]);
            if(value!=null)rememberSmart(scope,candidate.id,value);
            return value;
        }finally{
            synchronized(this){if(smartMeter==meter){smartMeter=null;smartMeasurementDone=null;}}
            AndroidMTUMeasurementGate.release(lease);
            measurementDone.countDown();
            if(interrupted)Thread.currentThread().interrupt();
        }
    }
    private Candidate smartReduce(File bundle,Candidate best,List<Candidate>all,Callback cb)throws Exception{
        smartMeasured=false;
        publishSmart(bundle,best,cb);
        SmartScope scope;
        try{scope=new SmartScope();}catch(Exception unavailable){cb.progress("SMART retained the first proved path; current measurements are unavailable.");return best;}
        Map<String,Candidate> byId=new LinkedHashMap<>();for(Candidate candidate:all)byId.put(candidate.id,candidate);
        Map<String,JSONObject> history=new LinkedHashMap<>(),measured=new LinkedHashMap<>();
        for(Candidate candidate:all){JSONObject value=smartSamples.get(scope.key(candidate.id));if(validSmartSample(value,System.currentTimeMillis()))history.put(candidate.id,value);}
        JSONObject baseline=observeSmart(bundle,best,scope);
        boolean nativeRank=true;
        if(baseline!=null){measured.put(best.id,baseline);history.put(best.id,baseline);try{nativeRank=rankSmart(measured).contains(best.id);}catch(Exception|LinkageError unavailable){nativeRank=false;}}
        if(baseline==null||!nativeRank||all.size()>128){
            cb.progress("SMART retained the first proved path; measured comparison is unavailable.");
            return best;
        }
        smartMeasured=true;
        Set<String> visited=new HashSet<>(),revisited=new HashSet<>();visited.add(best.id);
        List<String> pending=new ArrayList<>();for(Candidate candidate:all)pending.add(candidate.id);
        for(int trials=0;trials<Math.min(256,all.size()*2);trials++){
            requireSmartProved(bundle,best,scope);
            if(!validSmartSample(measured.get(best.id),System.currentTimeMillis())){
                JSONObject refreshed=observeSmart(bundle,best,scope);
                if(refreshed==null)return best;
                measured.put(best.id,refreshed);history.put(best.id,refreshed);
            }
            List<String> ids=new ArrayList<>(best.simplify);ids.addAll(pending);
            List<String> historical=rankSmart(history);ids.addAll(historical);
            List<String> unvisited=new ArrayList<>();
            for(String id:ids){id=id.trim();if(byId.containsKey(id)&&!visited.contains(id)&&!unvisited.contains(id))unvisited.add(id);}
            unvisited.sort((a,b)->{int x=historical.indexOf(a),y=historical.indexOf(b);return x<0?(y<0?0:1):(y<0?-1:Integer.compare(x,y));});
            String next=unvisited.isEmpty()?null:unvisited.get(0);
            if(next==null){List<String> ranked=rankSmart(measured);String winner=ranked.isEmpty()?"":ranked.get(0);if(!winner.isEmpty()&&!winner.equals(best.id)&&revisited.add(winner))next=winner;}
            if(next==null)return best;
            Candidate candidate=byId.get(next),last=best;visited.add(next);
            beginSmartTrial(bundle,last,scope);
            cb.progress("SMART comparing "+candidate.name+" with the retained measured path…");
            boolean proved=startAndProve(bundle,candidate,cb),keep=false;
            if(proved){
                publishSmart(bundle,candidate,cb);pending.addAll(candidate.simplify);
                JSONObject value=observeSmart(bundle,candidate,scope);
                if(value!=null){measured.put(candidate.id,value);history.put(candidate.id,value);List<String> order=rankSmart(measured);keep=!order.isEmpty()&&candidate.id.equals(order.get(0));}
                else{measured.remove(candidate.id);history.remove(candidate.id);}
                if(keep){best=candidate;continue;}
                beginSmartTrial(bundle,candidate,scope);
            }else{measured.remove(candidate.id);history.remove(candidate.id);}
            requireSmartSource(bundle,scope);checkSelection();
            cb.progress("SMART restoring and re-proving retained path "+last.name+"…");
            if(!startAndProve(bundle,last,cb))throw new IllegalStateException("SMART AUTO could not restore its last-known-good mode.");
            publishSmart(bundle,last,cb);best=last;
        }
        return best;
    }
    private void completeSmart(File bundle,Candidate best,Candidate initial,Callback cb)throws Exception{
        // Finalization can only retain the still-proved published owner.
        // Missing measurements never authorize an unmeasured reduction.
        requireSmartPublished(bundle,best);
        synchronized(this){synchronized(AndroidHomeStateStore.class){
            requireSmartPublished(bundle,best);
            String transition=initial.id.equals(best.id)?"":initial.id+" -> "+best.id;
            if(!AndroidHomeStateStore.completeSmartOptimizing(context,selectionOwner,transition))throw new SelectionAbortedException("SMART lost proof before final adoption.");
            selectionOwner=AndroidHomeStateStore.snapshot(context);
            reportProved(best,cb);
        }}
        if(best.kind==Kind.LIBBOX)LayeredVpnService.startAutomaticMTU();
        cb.finished(true,best.id,"SMART AUTO retained "+best.name+(smartMeasured?" after guarded measured speed/latency comparisons.":"; current measurements were unavailable, so the first proved path was kept."));
    }

    private boolean startAndProve(File bundle,Candidate c,Callback cb)throws Exception{
        JSONObject currentBundle=checkedBundle(bundle);
        String startReason="custom".equals(c.id) ? "" : AndroidStartLayer.nativeCapabilityReason(currentBundle,c.id);
        if(!startReason.isEmpty()){cb.progress(c.name+" rejected before launch: "+startReason);return false;}
        // A teardown failure is an operation failure. It must never be caught
        // as an ordinary bad candidate and followed by another live engine.
        stopCurrent(false);checkSelection();boolean up;AndroidTelemetryNetwork capturedNetwork=null;
        try{
            if(c.kind==Kind.WG)up=startWg(bundle);else if(c.kind==Kind.AWG)up=startAwg(bundle,c.id);else if(c.kind==Kind.XRAY){capturedNetwork=startXray(bundle,c.id);up=capturedNetwork!=null;}
            else{capturedNetwork=startLibbox(bundle,c.id);up=capturedNetwork!=null;}
        }catch(Exception error){
            rethrowCancellation(error);checkedBundle(bundle);
            if(revoked(c))throw new SelectionAbortedException("Android VPN permission was revoked; mode selection stopped.");
            stopCurrent(false);checkedBundle(bundle);
            cb.progress(c.name+" could not prepare or start its native transport ("+AndroidPathProbe.failureSummary(error)+"); the failed attempt was stopped.");
            return false;
        }
        checkedBundle(bundle);
        if(revoked(c))throw new SelectionAbortedException("Android VPN permission was revoked; mode selection stopped.");
        if(!up){cb.progress(c.name+" failed to establish a native VPN TUN.");stopCurrent(false);return false;}
        c.exitProof=null;
        String proofFailure="transport stopped";
        try{
            final AndroidTelemetryNetwork retained=capturedNetwork!=null?capturedNetwork:
                    c.kind==Kind.WG?wg.captureTelemetryNetwork():awg.captureTelemetryNetwork();
            AndroidViaEntryProbeIO route=new AndroidViaEntryProbeIO(()->{
                checkSelection();retained.check();
                if(!transportUp(c))throw new IllegalStateException("The original proof transport stopped.");
            },retained.network::getAllByName,retained.network.getSocketFactory());
            route.attach();selectionProof=route;
            try{c.exitProof=AndroidPathProbe.pairedExit(bundle,retained,route,c.kind==Kind.LIBBOX);}
            finally{
                boolean interrupted=Thread.currentThread().isInterrupted();
                try{
                    route.drain();
                    if(selectionProof==route)selectionProof=null;
                    if(route.failure()!=null)throw route.failure();
                }finally{if(interrupted)Thread.currentThread().interrupt();}
            }
        }catch(Exception error){rethrowCancellation(error);checkedBundle(bundle);proofFailure=AndroidPathProbe.failureSummary(error);c.exitProof=null;}
        checkedBundle(bundle);
        if(revoked(c))throw new SelectionAbortedException("Android VPN permission was revoked; mode selection stopped.");
        if(c.exitProof==null||!transportUp(c)){cb.progress(c.name+" failed its selected node, DNS or public exit proof ("+proofFailure+"); rejecting it.");stopCurrent(false);return false;}current=c;return true;
    }
    private boolean startWg(File bundle)throws Exception{CountDownLatch latch=new CountDownLatch(1);final Tunnel.State[]state={Tunnel.State.DOWN};final Throwable[]error={null};wg.connectManaged(bundle,(s,m,e)->{state[0]=s;error[0]=e;latch.countDown();});boolean completed=latch.await(20,TimeUnit.SECONDS);if(error[0]!=null)rethrowCancellation(error[0]);return completed&&error[0]==null&&state[0]==Tunnel.State.UP;}
    private boolean startAwg(File bundle,String rawProfileID)throws Exception{CountDownLatch latch=new CountDownLatch(1);final org.amnezia.awg.backend.Tunnel.State[]state={org.amnezia.awg.backend.Tunnel.State.DOWN};final Throwable[]error={null};awg.connectManaged(bundle,rawProfileID,(s,m,e)->{state[0]=s;error[0]=e;latch.countDown();});boolean completed=latch.await(20,TimeUnit.SECONDS);if(error[0]!=null)rethrowCancellation(error[0]);return completed&&error[0]==null&&state[0]==org.amnezia.awg.backend.Tunnel.State.UP;}
    static long libboxStartupTimeoutMillis(String id) {
        // One captured single-node PQ/MAX owner can use its native 30-second
        // initial-key phase. Raw Xray MAX and PQ REALITY have no Rosenpass phase.
        boolean initialKey = "custom".equals(id) || java.util.Arrays.asList("wg-pq", "awg2-pq", "max-tls-wg", "max-tls-awg", "max-quic-wg", "max-quic-awg").contains(id);
        return 20_000L + (initialKey ? 30_000L : 0L);
    }
    private AndroidTelemetryNetwork startLibbox(File bundle,String id)throws Exception{
        NativeSingBoxController.SessionInfo session=sing.prepareSession(bundle,id);
        checkedBundle(bundle);
        final long timeout=TimeUnit.MILLISECONDS.toNanos(libboxStartupTimeoutMillis(id));
        final long started=System.nanoTime();
        pendingLibboxStart=session;
        sing.start(session);
        LayeredVpnService.StartupProof captured=null;
        while(System.nanoTime()-started<timeout){
            checkSelection();
            if(captured!=null)captured.check();
            String state=sing.getStartupState(session);
            if("UP".equals(state)){
                if(captured==null)captured=LayeredVpnService.captureStartupProof(session.sessionId,id);
                AndroidTelemetryNetwork network=captured==null?null:captured.network();
                checkSelection();
                if(network!=null){
                    network.check();
                    if(System.nanoTime()-started>=timeout)break;
                    if(pendingLibboxStart==session)pendingLibboxStart=null;
                    return network;
                }
            }
            if("FAILED".equals(state)||"REVOKED".equals(state))return null;
            Thread.sleep(200);
        }
        throw new java.util.concurrent.TimeoutException("The original VPN Network was not ready within the native startup bound.");
    }
    private AndroidTelemetryNetwork startXray(File bundle,String id)throws Exception{NativeXrayController.SessionInfo session=xray.prepareSession(bundle,id);checkedBundle(bundle);xray.start(session);long end=System.nanoTime()+TimeUnit.SECONDS.toNanos(25);while(System.nanoTime()<end){checkSelection();String s=xray.getState();if("UP".equals(s))return XrayVpnService.captureTelemetryNetwork(session.sessionId);if("FAILED".equals(s)||"REVOKED".equals(s))return null;Thread.sleep(200);}return null;}

    private boolean revoked(Candidate c){return(c.kind==Kind.LIBBOX&&"REVOKED".equals(sing.getState()))||(c.kind==Kind.XRAY&&"REVOKED".equals(xray.getState()));}
    private boolean transportUp(Candidate c){if(c.kind==Kind.WG)return wg.getState()==Tunnel.State.UP;if(c.kind==Kind.AWG)return awg.getState()==org.amnezia.awg.backend.Tunnel.State.UP;return"UP".equals(c.kind==Kind.XRAY?xray.getState():sing.getState());}
    private static void rethrowCancellation(Throwable error)throws Exception{
        for(int depth=0;error!=null&&depth<16;depth++,error=error.getCause()){
            if(error instanceof AndroidViaEntryProbeIO.RetirementException)throw(AndroidViaEntryProbeIO.RetirementException)error;
            if(error instanceof InterruptedException){Thread.currentThread().interrupt();throw new InterruptedException("Android mode selection was interrupted.");}
            if(error instanceof SelectionAbortedException)throw(SelectionAbortedException)error;
            if(error instanceof CancellationException||error instanceof SecurityException)throw new SelectionAbortedException("Android mode selection was cancelled or VPN permission was lost.");
        }
    }
    private void beginSelection(String logical,String node){
        synchronized(AndroidHomeStateStore.class){
            try{selectionDeviceMTU=AndroidDeviceMTU.capture(context);}catch(RuntimeException invalid){selectionDeviceMTU=null;}
            selectionOwner=AndroidHomeStateStore.beginPaired(context,logical,"","auto",node);
            selectionSessionId=selectionOwner.sessionId;
            selectionPathGeneration=selectionOwner.pathGeneration;
        }
    }
    private boolean ownsSelection(){return ownsSelection(AndroidHomeStateStore.snapshot(context));}
    private boolean ownsSelection(AndroidHomeStateStore.Snapshot state){return!selectionSessionId.isEmpty()&&selectionSessionId.equals(state.sessionId)&&selectionNodeId.equals(state.activeNodeId);}
    private void checkSelection()throws Exception{
        if(stopping||Thread.currentThread().isInterrupted()||executor.isShutdown())throw new InterruptedException("Android mode selection was cancelled.");
        if(selectionDeviceMTU==null)throw new SelectionAbortedException("The device MTU preference is invalid.");
        try{selectionDeviceMTU.requireCurrent(context);}catch(RuntimeException changed){
            throw new SelectionAbortedException("Device MTU changed during mode selection.");
        }
        AndroidHomeStateStore.Snapshot state=AndroidHomeStateStore.snapshot(context);
        if(!ownsSelection(state)||state.pathGeneration!=selectionPathGeneration||AndroidHomeStateStore.emergencyDisconnectPending(context)||!"connecting".equals(state.phase))throw new SelectionAbortedException("Android selection lost its captured session ownership; no fallback was started.");
    }
    private JSONObject checkedBundle(File bundle)throws Exception{
        checkSelection();JSONObject root=load(bundle);String source=root.toString();checkSelection();
        if(selectionSource==null)selectionSource=source;
        else if(!selectionSource.equals(source))throw new SelectionAbortedException("Selected node or policy changed; no fallback was started.");
        return root;
    }

    private String failClosedAfterError(Throwable error){
        String message=safe(error);
        // A superseded operation cannot stop or overwrite the newer session.
        if(!ownsSelection())return message;
        if(AndroidHomeStateStore.snapshot(context).pathGeneration!=selectionPathGeneration)
            return message+"; a newer native path-validation generation owns the runtime.";
        synchronized(this){if(revalidationStopping)return message+"; the original network revalidation owner is retiring this runtime.";}
        boolean cleanupComplete=true;
        boolean interrupted=Thread.interrupted();
        try{stopCurrent(false);}catch(Throwable cleanup){cleanupComplete=false;message += "; runtime cleanup failed: "+safe(cleanup);}finally{if(interrupted)Thread.currentThread().interrupt();}
        if(ownsSelection()){
            if(cleanupComplete)AndroidHomeStateStore.failed(context,message);
            else AndroidHomeStateStore.failedPreservingOwnership(context,message);
        }
        return message;
    }

    private void stopCurrent(boolean clearHomeState)throws Exception{
        AndroidViaEntryProbeIO proof=selectionProof;
        if(proof!=null){
            // Native teardown and another candidate must wait for this exact
            // proof worker and every socket whose earlier Close failed.
            proof.drain();
            if(selectionProof==proof)selectionProof=null;
        }
        Candidate c=current;
        if(c==null){
            if(wg.getState()==Tunnel.State.UP)stopWg();
            if(awg.getState()==org.amnezia.awg.backend.Tunnel.State.UP)stopAwg();
            if(pendingLibboxStart!=null||runtimeBusy(sing.getState()))stopLibbox();
            if(runtimeBusy(xray.getState()))stopXray();
            if(clearHomeState)AndroidHomeStateStore.disconnected(context);
            return;
        }
        if(c.kind==Kind.WG)stopWg();else if(c.kind==Kind.AWG)stopAwg();else if(c.kind==Kind.XRAY)stopXray();else stopLibbox();
        current=null;activeSource=null;
        if(clearHomeState)AndroidHomeStateStore.disconnected(context);
    }
    private void stopWg()throws Exception{CountDownLatch l=new CountDownLatch(1);wg.disconnectManaged((s,m,e)->l.countDown());if(!l.await(8,TimeUnit.SECONDS)||wg.getState()!=Tunnel.State.DOWN)throw new IllegalStateException("WireGuard teardown did not prove DOWN before timeout.");}
    private void stopAwg()throws Exception{CountDownLatch l=new CountDownLatch(1);awg.disconnectManaged((s,m,e)->l.countDown());if(!l.await(8,TimeUnit.SECONDS)||awg.getState()!=org.amnezia.awg.backend.Tunnel.State.DOWN)throw new IllegalStateException("AmneziaWG teardown did not prove DOWN before timeout.");}
    private void stopLibbox()throws Exception{
        NativeSingBoxController.SessionInfo pending=pendingLibboxStart;
        sing.stop();
        long end=System.currentTimeMillis()+8000;
        while(System.currentTimeMillis()<end){
            // getState remains STOPPING until this newly reserved stop command
            // is acknowledged after the service's queued work and teardown.
            if(terminal(sing.getState())){
                if(pendingLibboxStart==pending)pendingLibboxStart=null;
                return;
            }
            Thread.sleep(150);
        }
        throw new IllegalStateException("Libbox teardown did not reach DOWN/FAILED/REVOKED before timeout.");
    }
    private void stopXray()throws Exception{xray.stop();long end=System.currentTimeMillis()+8000;while(System.currentTimeMillis()<end){String s=xray.getState();if(terminal(s))return;Thread.sleep(150);}throw new IllegalStateException("Xray teardown did not reach DOWN/FAILED/REVOKED before timeout.");}
    private static boolean terminal(String state){if(state==null)return false;String s=state.trim().toUpperCase();return"DOWN".equals(s)||"FAILED".equals(s)||"REVOKED".equals(s);}
    private static boolean runtimeBusy(String state){return!terminal(state);}

    private List<Candidate> collect(File bundle,boolean autoOnly,boolean applyAutoRequirements)throws Exception{
        JSONObject root=checkedBundle(bundle);JSONObject profiles=root.optJSONObject("profiles");JSONArray catalog=root.optJSONArray("modes");boolean strict=AndroidKillSwitchPolicy.strictRequested(root);JSONObject profile=selectedProfile(root);
        boolean requireEncrypted=applyAutoRequirements&&profile!=null&&profile.optBoolean("auto_require_encrypted",false);
        boolean requireObfuscation=applyAutoRequirements&&profile!=null&&profile.optBoolean("auto_require_obfuscation",false);
        String startLayer=profile==null?AndroidStartLayer.OFF:AndroidStartLayer.selectedMode(root);
        boolean startLayerEnabled=!AndroidStartLayer.OFF.equals(startLayer);
        Set<String>direct=new HashSet<>();for(NativeSingBoxController.ModeInfo m:sing.listDirectLibboxModes(bundle))direct.add(m.id);Set<String>directXray=new HashSet<>();for(NativeXrayController.ModeInfo m:xray.listDirectXrayModes(bundle))directXray.add(m.id);
        List<Candidate>out=new ArrayList<>();if(catalog==null)return out;
        for(int i=0;i<catalog.length();i++){
            JSONObject m=catalog.optJSONObject(i);if(m==null||(autoOnly&&!m.optBoolean("auto_eligible",false)))continue;String id=m.optString("id","");List<String>layers=strings(m.optJSONArray("layers"));
            if(profile!=null&&AndroidNativeProfilePolicy.booleanPolicy(profile,"auto_require_pq",false)&&!AndroidNativeProfilePolicy.quantumMode(id))continue;
            if(requireEncrypted&&!hasEncrypted(layers))continue;if(requireObfuscation&&!hasObfuscation(layers))continue;
            Kind kind=null;if(!strict&&"wg".equals(id)&&!AndroidNativeProfilePolicy.requiresLibbox(root)&&has(profiles,"wg","wg.conf"))kind=Kind.WG;else if(!strict&&NativeAmneziaWGController.supportedRawProfile(id)&&has(profiles,id,"awg.conf")&&!AndroidNativeProfilePolicy.requiresLibbox(root))kind=Kind.AWG;else if(direct.contains(id))kind=Kind.LIBBOX;else if(directXray.contains(id)&&!AndroidStartLayer.nativeXray(id))kind=Kind.XRAY;if(kind==null)continue;
            if(startLayerEnabled){
                if(kind!=Kind.LIBBOX||!AndroidStartLayer.supportsRawMode(id))continue;
            }
            out.add(new Candidate(kind,id,m.optString("name",id),layers,strings(m.optJSONArray("smart_simplify")),i));
        }
        return out;
    }

    private static boolean hasEncrypted(List<String>layers){for(String v:new String[]{"wireguard","amneziawg","amneziawg2","shadowsocks2022","reality","hysteria2","tls","https","xtls-vision","naive","vless-pq","rosenpass-pq"})if(layers.contains(v))return true;return false;}
    private static boolean hasObfuscation(List<String>layers){for(String v:new String[]{"light-obfuscation","strong-obfuscation","reality","salamander","v2ray-plugin","websocket","utls-chrome","finalmask","xhttp","naive","https","protocol-split"})if(layers.contains(v))return true;return false;}
    private static String autoRequirementLabel(JSONObject p){if(p==null)return"";boolean e=p.optBoolean("auto_require_encrypted",false),o=p.optBoolean("auto_require_obfuscation",false);if(e&&o)return"Require encrypted + Require obfuscation";if(e)return"Require encrypted";if(o)return"Require obfuscation";return"";}
    private static JSONObject selectedProfile(JSONObject bundle){return AndroidProfileSelection.selectedRouterProfile(bundle);}
    private static boolean has(JSONObject profiles,String id,String name){JSONObject p=profiles==null?null:profiles.optJSONObject(id);return p!=null&&!p.optString(name,"").trim().isEmpty();}
    private static List<String>strings(JSONArray values){if(values==null)return Collections.emptyList();List<String>out=new ArrayList<>();for(int i=0;i<values.length();i++){String v=values.optString(i,"").trim().toLowerCase();if(!v.isEmpty())out.add(v);}return out;}
    private static JSONObject load(File file)throws Exception{if(file==null||!file.isFile()||file.length()<=0||file.length()>64L*1024L*1024L)throw new IllegalStateException("Private node bundle is missing or invalid.");try(FileInputStream in=new FileInputStream(file)){ByteArrayOutputStream out=new ByteArrayOutputStream();byte[]b=new byte[8192];int n,total=0;while((n=in.read(b))!=-1){total+=n;if(total>64*1024*1024)throw new IllegalStateException("Bundle exceeds safety limit.");out.write(b,0,n);}return new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));}}
    private static String nodeId(File bundle){return AndroidHomeStateStore.nodeIdFromBundleFile(bundle);}
    private static String safe(Throwable error){String m=error==null?"unknown error":error.getMessage();if(m==null||m.trim().isEmpty())m=error==null?"unknown error":error.getClass().getSimpleName();return m.replace('\n',' ').replace('\r',' ').trim();}
}

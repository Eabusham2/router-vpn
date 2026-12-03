package com.eabusham.routervpn;

import android.app.Activity;

import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/** Captured connect-test-restore transaction; every traffic owner drains before reuse. */
final class AndroidSpeedLabController {
    interface Callback { void progress(String message); void finished(AndroidSpeedLab.Result result, Throwable error); }
    interface ExternalCallback {
        void validate()throws Exception;
        default void validateCommit(LayeredVpnService.HopMeasurementOwner owner)throws Exception{}
        default void permissionDenied(){}
        default void beforeStart()throws Exception{}
        default void proved(AndroidUnifiedConnectionController.RestorePoint path)throws Exception{}
        void progress(String message);
        default void owned(String session){}
        default void adopted(AndroidUnifiedConnectionController.RestorePoint path,String session)throws Exception{}
        void finished(ExternalResult result,Throwable error);
    }
    static final class ExternalResult {
        final AndroidExternalNodeStatistics.Record measurement;
        final AndroidUnifiedConnectionController.RestorePoint measuredPath;
        final AndroidHomeStateStore.Snapshot returnedHome;
        final boolean adopted;
        ExternalResult(AndroidExternalNodeStatistics.Record measurement,AndroidUnifiedConnectionController.RestorePoint path,AndroidHomeStateStore.Snapshot home,boolean adopted){this.measurement=measurement;measuredPath=path;returnedHome=home;this.adopted=adopted;}
    }
    private static final class ExternalWork {
        final AndroidUnifiedConnectionController.RestorePoint target;
        final ExternalCallback callback;
        AndroidExternalNodeStatistics.Record measurement;
        AndroidUnifiedConnectionController.RestorePoint measuredPath;
        AndroidHomeStateStore.Snapshot returnedHome;
        boolean adopted;
        ExternalWork(AndroidUnifiedConnectionController.RestorePoint target,ExternalCallback callback){this.target=target;this.callback=callback;}
    }

    static final class Request {
        String entryMode="wg", execution="local";
        String scope="current", topology="router", mode="smart-auto", exitMode="shadowsocks", durationMode="auto";
        AndroidNodeStore.Node node,entry,exit;
        AndroidStandardExitStore.Entry standardExit;
        AndroidStandardExitStore.Entry ordinaryEntry;
        List<String> customLayers=Collections.emptyList();
        List<String> customTransports=Collections.emptyList();
        double minSeconds=4,maxSeconds=12;
        boolean externalDirect=true;
    }

    private final Activity activity;
    private final AndroidUnifiedConnectionController connection;
    private final AndroidSpeedLab meter;
    private final AndroidNativeHopMeasurement nativeHopMeter=new AndroidNativeHopMeasurement();
    private final AtomicBoolean running=new AtomicBoolean(false);
    private Object mtuLease;
    private volatile Callback activeCallback;
    private long generation;
    private String temporaryHome="",phase="idle";
    private String temporaryExecution="";
    private boolean externalTemporary, completionStarted, originalSuspended;
    private volatile boolean cancelled, pathDecisionChanged;
    private AndroidUnifiedConnectionController.RestorePoint original;
    private AndroidHomeStateStore.Snapshot idle;
    private AndroidUnifiedConnectionController.Callback connectingCallback;
    private Request activeRequest;
    private File temporarySourceFile;
    private boolean temporarySourceRetired=true;
    private Map<File,String> capturedFiles=Collections.emptyMap();
    private final AndroidExternalNodeBenchmark externalMeter;
    private ExternalWork externalWork;
    private boolean borrowedMTULease;
    private volatile boolean orderedCapturePending;
    private boolean orderedCaptureCancelled;
    private long orderedCaptureGeneration;

    private static Request capture(Request input)throws Exception{
        Request q=new Request();q.scope=normalize(input.scope,"current");q.topology=normalize(input.topology,"router");q.mode=normalize(input.mode,"smart-auto");q.entryMode=normalize(input.entryMode,"");q.exitMode=normalize(input.exitMode,"");q.execution=normalize(input.execution,"");q.externalDirect=input.externalDirect;
        if(!java.util.Arrays.asList("current","temporary").contains(q.scope))throw new IllegalArgumentException("Choose Current path or Temporary config.");
        if("temporary".equals(q.scope)&&!java.util.Arrays.asList("router","multihop","external","system-direct").contains(q.topology))throw new IllegalArgumentException("Choose a supported temporary topology.");
        if("temporary".equals(q.scope)&&"multihop".equals(q.topology)&&q.exitMode.isEmpty())throw new IllegalArgumentException("Choose an available final transport for this path.");
        if("temporary".equals(q.scope)&&("multihop".equals(q.topology)||"external".equals(q.topology))&&!java.util.Arrays.asList("local","server","auto").contains(q.execution))throw new IllegalArgumentException("Choose Local, Server, or Compare both for the exact test path.");
        q.node=input.node;q.entry=input.entry;q.exit=input.exit;q.standardExit=input.standardExit==null?null:AndroidStandardExitStore.copy(input.standardExit);q.ordinaryEntry=input.ordinaryEntry==null?null:AndroidStandardExitStore.copy(input.ordinaryEntry);
        q.customLayers=input.customLayers==null?Collections.emptyList():Collections.unmodifiableList(new ArrayList<>(input.customLayers));
        q.customTransports=input.customTransports==null?Collections.emptyList():Collections.unmodifiableList(new ArrayList<>(input.customTransports));
        if(!q.customTransports.isEmpty()){
            if(!"temporary".equals(q.scope)||!"router".equals(q.topology)||!"custom-ordered".equals(q.mode)||!q.customLayers.isEmpty())throw new IllegalArgumentException("Ordered CUSTOM is a separate temporary Router graph.");
            AndroidCustomPresetCommit.transports(new org.json.JSONArray(q.customTransports));
        }else if("temporary".equals(q.scope)&&"custom-ordered".equals(q.mode))throw new IllegalArgumentException("Temporary CUSTOM requires 1–8 complete transports.");
        AndroidSpeedLab.DurationPolicy time=AndroidSpeedLab.DurationPolicy.normalize(input.durationMode,input.minSeconds,input.maxSeconds);q.durationMode=time.mode;q.minSeconds=time.minSeconds;q.maxSeconds=time.maxSeconds;
        if(q.ordinaryEntry!=null){
            if(!"temporary".equals(q.scope)||q.entry!=null||!"local".equals(q.execution)
                    ||!q.entryMode.equals(AndroidExternalPolicy.protocol(q.ordinaryEntry.protocol)))throw new IllegalArgumentException("Choose the exact imported entry and Local execution.");
            if("multihop".equals(q.topology)){
                AndroidImportedRouterPath.requireEntry(q.ordinaryEntry);
                if(q.exit==null||q.ordinaryEntry.id.equals(q.exit.id)||!AndroidImportedRouterPath.supports(q.ordinaryEntry.protocol,q.exitMode))throw new IllegalArgumentException("Choose a distinct paired final node and a supported Local transport.");
            }else if(!"external".equals(q.topology)||q.externalDirect||q.standardExit==null
                    ||!AndroidTorProfile.isTor(q.standardExit.protocol)||!AndroidExternalPolicy.supports(q.ordinaryEntry.protocol)
                    ||q.ordinaryEntry.id.equals(q.standardExit.id))throw new IllegalArgumentException("Choose a distinct ordinary entry and exact Local Tor path.");
        }else if("temporary".equals(q.scope)&&("multihop".equals(q.topology)||"external".equals(q.topology)&&!q.externalDirect)&&!NativeSingBoxController.nativeMultihopEntry(q.entryMode))throw new IllegalArgumentException("Choose the exact saved native entry mode.");
        return q;
    }
    private static String digest(File file)throws Exception{return AndroidTorProfile.digest(AndroidPrivateFileStore.read(file,AndroidNodeStore.MAX_BUNDLE));}
    private static void captureNode(Map<File,String> values,AndroidNodeStore.Node node)throws Exception{if(node==null||node.file==null)throw new IllegalArgumentException("Choose a valid saved AI-Board-VPN node.");values.put(node.file,digest(node.file));}
    private synchronized boolean current(long owner){return running.get()&&generation==owner;}


    AndroidSpeedLabController(Activity activity,AndroidUnifiedConnectionController connection){this.activity=activity;this.connection=connection;this.meter=new AndroidSpeedLab(activity);this.externalMeter=new AndroidExternalNodeBenchmark(activity,AndroidRuntimeRegistry.get(activity).standardExit);}
    boolean isRunning(){return running.get()||orderedCapturePending;}

    void run(Request request,Callback callback){
        run(request,callback,null,null);
    }

    void runExternalLatency(Request request,Object lease,ExternalCallback callback){runExternal(request,lease,new ExternalWork(null,callback));}
    void adoptExternal(AndroidUnifiedConnectionController.RestorePoint path,Object lease,ExternalCallback callback){
        if(path==null||!"external".equals(path.topology)||path.external==null){callback.finished(null,new IllegalArgumentException("A measured external restoration receipt is required."));return;}
        Request request=new Request();request.scope="temporary";request.topology="external";request.standardExit=path.external;
        request.entry=path.entry;request.ordinaryEntry=path.ordinaryEntry;request.externalDirect=path.entry==null&&path.ordinaryEntry==null;
        request.entryMode=request.externalDirect?"wg":path.home.activeEntryMode;request.execution=path.execution;
        runExternal(request,lease,new ExternalWork(path,callback));
    }
    private void runExternal(Request request,Object lease,ExternalWork work){
        if(!AndroidMTUMeasurementGate.owns(lease)){work.callback.finished(null,new IllegalStateException("The external comparison lost its MTU lease."));return;}
        run(request,new Callback(){
            public void progress(String message){work.callback.progress(message);}
            public void finished(AndroidSpeedLab.Result ignored,Throwable error){work.callback.finished(new ExternalResult(error==null?work.measurement:null,error==null?work.measuredPath:null,work.returnedHome,work.adopted),error);}
        },lease,work);
    }

    private void run(Request request,Callback callback,Object borrowedLease,ExternalWork work){
        AndroidHomeStateStore.Snapshot expected=AndroidHomeStateStore.snapshot(activity);
        if(request!=null&&"temporary".equals(normalize(request.scope,"current"))&&expected.connected&&"node-chain".equals(expected.logicalMode)){
            final Request frozen;final long ticket;
            synchronized(this){
                if(running.get()||orderedCapturePending){callback.finished(null,new IllegalStateException("Another Speed Lab test is already running."));return;}
                try{frozen=capture(request);}catch(Throwable error){callback.finished(null,error);return;}
                orderedCapturePending=true;orderedCaptureCancelled=false;ticket=++orderedCaptureGeneration;
            }
            callback.progress("Capturing every original ordered node before the temporary test…");
            new Thread(()->{
                AndroidUnifiedConnectionController.RestorePoint captured=null;Throwable failure=null;
                try{if(!connection.pathCurrent(expected))throw new IllegalStateException("A newer connection replaced the original ordered capture.");captured=connection.captureRestorePoint();if(!connection.pathCurrent(expected))throw new IllegalStateException("The original ordered owner changed during capture.");}
                catch(Throwable error){failure=error;}
                final AndroidUnifiedConnectionController.RestorePoint originalCapture=captured;final Throwable error=failure;
                activity.runOnUiThread(()->{synchronized(AndroidSpeedLabController.this){
                    if(!orderedCapturePending||ticket!=orderedCaptureGeneration)return;
                    orderedCapturePending=false;
                    if(orderedCaptureCancelled){callback.finished(null,cancelled());return;}
                    if(error!=null){callback.finished(null,error);return;}
                    if(!connection.pathCurrent(expected)||!connection.restoreChoiceCurrent(originalCapture)){callback.finished(null,new IllegalStateException("A newer connection decision cancelled the ordered test capture."));return;}
                    runCaptured(frozen,callback,borrowedLease,work,originalCapture);
                }});
            },"routervpn-speedlab-ordered-capture").start();
            return;
        }
        synchronized(this){if(orderedCapturePending){callback.finished(null,new IllegalStateException("The original ordered path is still being captured."));return;}}
        runCaptured(request,callback,borrowedLease,work,null);
    }

    private void runCaptured(Request request,Callback callback,Object borrowedLease,ExternalWork work,AndroidUnifiedConnectionController.RestorePoint preparedOriginal){
        if(request==null){callback.finished(null,new IllegalArgumentException("Speed Lab request is required."));return;}
        final long owner;final Request captured;final Map<File,String> sources=new LinkedHashMap<>();final Object lease;
        synchronized(this){
            if(!running.compareAndSet(false,true)){callback.finished(null,new IllegalStateException("Another Speed Lab test is already running."));return;}
            owner=++generation;temporaryHome="";temporaryExecution="";externalTemporary=false;completionStarted=false;originalSuspended=false;cancelled=false;pathDecisionChanged=false;original=null;idle=null;connectingCallback=null;phase="quiescing";temporarySourceFile=null;temporarySourceRetired=true;
            try{
                captured=capture(request);
                if(work!=null){if(!"temporary".equals(captured.scope)||!"external".equals(captured.topology))throw new IllegalArgumentException("External comparison requires a captured temporary external graph.");work.callback.validate();}
                if("temporary".equals(captured.scope)){
                    if("router".equals(captured.topology)){
                        captureNode(sources,captured.node);
                        captured.node=AndroidCustomPresetCommit.temporaryNode(activity,captured.node,captured.customTransports);
                        temporarySourceFile=captured.node.file;
                        captureNode(sources,captured.node);
                    }
                    if("multihop".equals(captured.topology)){
                        captureNode(sources,captured.exit);
                        if(captured.ordinaryEntry!=null){
                            requireOrdinaryCurrent(captured);
                            AndroidImportedRouterPath.compile(captured.ordinaryEntry,AndroidImportedRouterPath.finalBundle(captured.exit.file),captured.exitMode,captured.execution);
                        }else{captureNode(sources,captured.entry);if(captured.entry.id.equals(captured.exit.id))throw new IllegalArgumentException("Choose different entry and exit nodes.");}
                    }
                    if("external".equals(captured.topology)){
                        if(captured.standardExit==null)throw new IllegalArgumentException("Choose a stored custom exit.");
                        AndroidStandardExitStore.validate(captured.standardExit);
                        AndroidStandardExitStore.validateExecution(captured.standardExit,!captured.externalDirect,captured.execution);
                        if(captured.ordinaryEntry!=null){AndroidStandardExitStore.validate(captured.ordinaryEntry);requireOrdinaryCurrent(captured);}
                        else if(!captured.externalDirect)captureNode(sources,captured.entry);
                    }
                }
                if("temporary".equals(captured.scope))original=preparedOriginal!=null?preparedOriginal:connection.captureRestorePoint();
                activeRequest=captured;capturedFiles=Collections.unmodifiableMap(new LinkedHashMap<>(sources));
                lease=borrowedLease==null?AndroidMTUMeasurementGate.acquire():borrowedLease;
                if(!AndroidMTUMeasurementGate.owns(lease))throw new IllegalStateException("The original MTU lease changed.");
                mtuLease=lease;borrowedMTULease=borrowedLease!=null;externalWork=work;
            }catch(Throwable error){try{removeTemporarySource();}catch(Exception cleanup){error.addSuppressed(cleanup);}running.set(false);callback.finished(null,error);return;}
        }
        Callback ownedCallback=new Callback(){
            public void progress(String message){if(current(owner))callback.progress(message);}
            public void finished(AndroidSpeedLab.Result result,Throwable error){if(generation==owner)callback.finished(result,error);}
        };
        activeCallback=ownedCallback;final AtomicBoolean quiesced=new AtomicBoolean();
        LayeredVpnService.quiesceMTUForSpeedLab(error->activity.runOnUiThread(()->{
            if(!current(owner)||mtuLease!=lease||!quiesced.compareAndSet(false,true))return;
            if(error!=null){finish(ownedCallback,null,error);return;}
            try{for(Map.Entry<File,String> source:sources.entrySet())if(!source.getValue().equals(digest(source.getKey())))throw new IllegalStateException("The captured Speed Lab node changed while MTU work was draining.");requireOrdinaryCurrent(captured);if(work!=null)work.callback.validate();}
            catch(Throwable changed){finish(ownedCallback,null,changed);return;}
            runOwned(captured,ownedCallback,owner);
        }));
    }

    private void runOwned(Request request,Callback callback,long owner){
        if(cancelled){complete(callback,null,cancelled());return;}
        if("current".equals(request.scope)){callback.progress("Testing the actual current Android path…");measure(request,callback);return;}
        if(!"temporary".equals(request.scope)){complete(callback,null,new IllegalArgumentException("Speed Lab scope must be current or temporary."));return;}
        if(original!=null&&"node-chain".equals(original.topology)){
            new Thread(()->{boolean valid=connection.restorePointCurrent(original);activity.runOnUiThread(()->runWithOriginal(request,callback,owner,valid));},"routervpn-speedlab-ordered-admission").start();return;
        }
        runWithOriginal(request,callback,owner,connection.restorePointCurrent(original));
    }

    private void runWithOriginal(Request request,Callback callback,long owner,boolean valid){
        if(!current(owner))return;
        try{
            if(!valid||!connection.pathCurrent(original.home)||!connection.restoreChoiceCurrent(original))throw new IllegalStateException("The original connection changed before the temporary test could start.");
            if(cancelled){complete(callback,null,cancelled());return;}
            if(!original.connected()){idle=connection.captureIdle();startTemporary(request,callback,owner);return;}
            phase="suspending";callback.progress("Saving the exact running connection and draining its native path…");
            stopAndDrain(original.home.sessionId,original.topology,owner,new AndroidUnifiedConnectionController.Callback(){
                public void progress(String message){callback.progress(message);}
                public void finished(boolean ok,String message){
                    if(!current(owner))return;
                    if(!ok||pathDecisionChanged){finish(callback,null,new IllegalStateException(message));return;}
                    originalSuspended=true;
                    try{idle=connection.captureIdle();}catch(Exception changed){finish(callback,null,changed);return;}
                    if(cancelled){complete(callback,null,cancelled());return;}
                    startTemporary(request,callback,owner);
                }
            });
        }catch(Throwable error){complete(callback,null,error);}
    }

    private void startTemporary(Request request,Callback callback,long owner){
        try{
            if(!connection.idleCurrent(idle))throw new IllegalStateException("A newer connection decision cancelled this temporary test.");
            requireOrdinaryCurrent(request);
            if(externalWork!=null){externalWork.callback.validate();externalWork.callback.beforeStart();}
            for(Map.Entry<File,String> source:capturedFiles.entrySet())if(!source.getValue().equals(digest(source.getKey())))throw new IllegalStateException("A captured test node changed before startup.");
            if(cancelled){complete(callback,null,cancelled());return;}
            if("system-direct".equals(request.topology)){callback.progress("Testing raw Android system Internet; the captured original path will be restored…");measure(request,callback);return;}
            phase="connecting";externalTemporary="external".equals(request.topology);
            final AtomicBoolean connectedCallback=new AtomicBoolean();
            AndroidUnifiedConnectionController.Callback bridge=new AndroidUnifiedConnectionController.Callback(){
                public void permissionDenied(){if(externalWork!=null&&current(owner)&&!completionStarted){cancelled=true;externalWork.callback.permissionDenied();}}
                public void validate()throws Exception{
                    if(!current(owner)||cancelled||completionStarted||!connection.idleCurrent(idle))throw new IllegalStateException("The captured temporary permission request was cancelled or replaced.");
                    for(Map.Entry<File,String> source:capturedFiles.entrySet())if(!source.getValue().equals(digest(source.getKey())))throw new IllegalStateException("The captured test node changed while Android permission was pending.");
                    requireOrdinaryCurrent(request);
                    if(externalWork!=null){externalWork.callback.validate();externalWork.callback.beforeStart();}
                }
                public void owned(String homeSession){
                    if(!current(owner)||completionStarted)return;
                    if(homeSession==null||homeSession.isEmpty()||(!temporaryHome.isEmpty()&&!temporaryHome.equals(homeSession))){complete(callback,null,new IllegalStateException("Temporary path ownership changed."));return;}
                    temporaryHome=homeSession;temporarySourceRetired=false;
                    if(externalWork!=null)externalWork.callback.owned(homeSession);
                    if(cancelled)complete(callback,null,cancelled());
                }
                public void progress(String message){if(current(owner)&&!completionStarted)callback.progress(message);}
                public void finished(boolean ok,String message){
                    if(!current(owner)||completionStarted||!connectedCallback.compareAndSet(false,true))return;
                    connectingCallback=null;
                    if(cancelled){complete(callback,null,cancelled());return;}
                    if(!ok){complete(callback,null,new IllegalStateException(message));return;}
                    if(!temporaryCurrent(request)){complete(callback,null,new IllegalStateException("The temporary path changed before measurement."));return;}
                    if(externalWork!=null)try{externalWork.callback.proved(connection.captureRestorePoint());}catch(Throwable changed){complete(callback,null,changed);return;}
                    if(externalWork!=null&&externalWork.target!=null){
                        try{
                            synchronized(AndroidSpeedLabController.this){
                                if(cancelled||!current(owner)||!connection.restoredCurrent(externalWork.target,temporaryHome))throw cancelled();
                                externalWork.callback.validate();
                                externalWork.callback.adopted(externalWork.target,temporaryHome);
                                externalWork.adopted=true;externalWork.measuredPath=externalWork.target;
                                externalWork.returnedHome=AndroidHomeStateStore.snapshot(activity);
                                finish(callback,null,null);
                            }
                        }catch(Throwable changed){complete(callback,null,changed);}
                        return;
                    }
                    callback.progress("Temporary path is proven. Running Speed Lab without changing saved profiles…");measure(request,callback);
                }
            };
            connectingCallback=bridge;
            if(externalWork!=null&&externalWork.target!=null){connection.restoreCaptured(externalWork.target,idle,bridge);return;}
            switch(request.topology){
                case "router":String mode=request.mode;if("custom-ordered".equals(mode)){connection.connectNode(request.node,"custom-transports:speed-lab",request.customTransports,bridge);}else{if("custom".equals(mode))mode="custom-legacy-speed-lab";connection.connectNode(request.node,mode,request.customLayers,bridge);}break;
                case "multihop":if(request.ordinaryEntry!=null)connection.connectImportedMultihop(request.ordinaryEntry,request.exit,request.exitMode,request.execution,bridge);else connection.connectMultihop(request.entry,request.exit,request.exitMode,request.execution,request.entryMode,bridge);break;
                case "external":if(request.ordinaryEntry!=null)connection.connectOrdinaryTor(request.ordinaryEntry,request.standardExit,request.execution,bridge);else connection.connectExternal(request.entry,request.standardExit,request.externalDirect,request.entryMode,request.execution,bridge);break;
                default:throw new IllegalArgumentException("Unsupported Android Speed Lab topology: "+request.topology);
            }
        }catch(Throwable error){complete(callback,null,error);}
    }

    void cancel(){
        final Callback callback;final long owner;
        synchronized(this){if(orderedCapturePending){orderedCaptureCancelled=true;return;}if(!running.get())return;cancelled=true;callback=activeCallback;owner=generation;}
        if(callback==null)return;
        callback.progress("Cancelling test traffic; keeping connection ownership until cleanup and restoration finish…");
        activity.runOnUiThread(()->{
            if(!current(owner))return;
            String stage=phase;
            if("measuring".equals(stage)){meter.cancel();return;}
            if("hops".equals(stage)){nativeHopMeter.cancel();return;}
            if("external-latency".equals(stage)){externalMeter.cancel();return;}
            if("connecting".equals(stage)){
                if(connection.cancelPending(connectingCallback))return;
                if(!temporaryHome.isEmpty())complete(callback,null,cancelled());
            }
            // Quiescence, native stop and restoration each own their completion.
            // Their callback observes cancelled and retains the MTU lease until joined.
        });
    }
    private static Throwable cancelled(){return new java.util.concurrent.CancellationException("Speed Lab was cancelled; any captured original connection is restored only while its owner remains current.");}

    private void measure(Request request,Callback callback){
        final long owner=generation;phase="measuring";
        if(externalWork!=null){
            final ExternalWork work=externalWork;phase="external-latency";
            if(cancelled){complete(callback,null,cancelled());return;}
            externalMeter.run(request.standardExit.id,mtuLease,new AndroidExternalNodeBenchmark.OwnedCallback(){
                public void validateCommit(LayeredVpnService.HopMeasurementOwner nativeOwner)throws Exception{if(!current(owner)||cancelled||completionStarted)throw new java.util.concurrent.CancellationException("The captured comparison was cancelled before statistics commit.");work.callback.validateCommit(nativeOwner);}
                public void progress(String status){if(current(owner))callback.progress("Measuring 50 routed HTTPS responses after TLS; the batch MTU lease remains held…");}
                public void finished(AndroidExternalNodeStatistics.Record record,AndroidStandardExitRuntime.MeasurementSource source,Throwable error){activity.runOnUiThread(()->{
                    if(!current(owner)||completionStarted)return;
                    try{
                        if(cancelled)throw cancelled();if(error!=null)throw error;
                        if(record==null||source==null||!temporaryCurrent(request))throw new IllegalStateException("The measured external owner changed before capture.");
                        work.callback.validate();
                        AndroidUnifiedConnectionController.RestorePoint point=connection.captureRestorePoint();
                        if(point.externalSource!=source)throw new IllegalStateException("The completed measurements belong to another native launch source.");
                        work.measurement=record;work.measuredPath=point;complete(callback,null,null);
                    }catch(Throwable failure){complete(callback,null,failure);}
                });}
            });return;
        }
        if(cancelled){complete(callback,null,cancelled());return;}
        meter.run(request.durationMode,request.minSeconds,request.maxSeconds,(result,error)->activity.runOnUiThread(()->{
            if(!current(owner)||completionStarted)return;
            if(cancelled){complete(callback,null,cancelled());return;}
            if(error!=null){complete(callback,null,error);return;}
            if("temporary".equals(request.scope)&&!temporaryCurrent(request)){complete(callback,null,new IllegalStateException("The temporary path changed during measurement."));return;}
            try{meter.requireFresh(result.pathOwner);}catch(Exception changed){complete(callback,null,changed);return;}
            String mode=result.pathOwner.logicalMode;
            if(!result.pathOwner.connected||!("external".equals(mode)||"multihop".equals(mode)||"node-chain".equals(mode))){complete(callback,result,null);return;}
            phase="hops";callback.progress("Measuring the nodes on the captured VPN path…");
            nativeHopMeter.run(mtuLease,new AndroidNativeHopMeasurement.Callback(){
                private LayeredVpnService.HopMeasurementOwner completedOwner;
                public void commit(LayeredVpnService.HopMeasurementOwner retained,String status){completedOwner=retained;}
                public void progress(String status){if(current(owner))callback.progress("Measuring captured native paths; MTU remains held until cleanup drains…");}
                public void finished(String status,Throwable hopError){activity.runOnUiThread(()->{
                    if(!current(owner)||completionStarted)return;
                    if(cancelled){complete(callback,null,cancelled());return;}
                    if(hopError!=null){complete(callback,null,hopError);return;}
                    if("temporary".equals(request.scope)&&!temporaryCurrent(request)){complete(callback,null,new IllegalStateException("The temporary path changed during native measurement."));return;}
                    try{
                        meter.requireFresh(result.pathOwner);
                        String rows=new org.json.JSONObject(status).getJSONArray("results").toString();
                        AndroidHopMeasurementDialog.publishRetained(completedOwner,status,true,text->result.includeRoutedHops(rows,text));
                    }catch(Exception invalid){complete(callback,null,invalid);return;}
                    complete(callback,result,null);
                });}
            });
        }));
    }

    private void complete(Callback callback,AndroidSpeedLab.Result result,Throwable error){
        final long owner;
        synchronized(this){if(callback!=activeCallback||completionStarted||!running.get())return;completionStarted=true;owner=generation;}
        if(!"temporary".equals(activeRequest.scope)){finish(callback,result,error);return;}
        phase="cleanup";
        if(temporaryHome.isEmpty()){restoreOriginal(callback,owner,result,error);return;}
        callback.progress("Test traffic has drained. Stopping the captured temporary native path…");
        stopAndDrain(temporaryHome,activeRequest.topology,owner,new AndroidUnifiedConnectionController.Callback(){
            public void progress(String message){callback.progress(message);}
            public void finished(boolean ok,String message){
                if(!current(owner))return;
                if(!ok){finish(callback,null,withCause("A newer path decision cancelled restoration, or cleanup could not retire the captured owner: "+message,error));return;}
                temporarySourceRetired=true;
                try{idle=connection.captureIdle();}catch(Throwable changed){finish(callback,null,withCause("The idle restoration owner changed.",changed));return;}
                restoreOriginal(callback,owner,result,error);
            }
        });
    }

    private void stopAndDrain(String home,String topology,long owner,AndroidUnifiedConnectionController.Callback callback){
        connection.stopCaptured(home,topology,new AndroidUnifiedConnectionController.Callback(){
            public void progress(String message){if(current(owner))callback.progress(message);}
            public void superseded(){pathDecisionChanged=true;}
            public void finished(boolean ok,String message){
                if(!current(owner))return;
                if(!ok&&home.equals(AndroidHomeStateStore.snapshot(activity).sessionId)&&connection.capturedCleanupPending(home,topology)){
                    callback.progress("The captured native owner is still draining; its MTU hold is retained…");
                    new Thread(()->{try{Thread.sleep(250L);}catch(InterruptedException ignored){}activity.runOnUiThread(()->{if(current(owner))stopAndDrain(home,topology,owner,callback);});},"routervpn-speedlab-cleanup-retry").start();
                    return;
                }
                callback.finished(ok,message);
            }
        });
    }

    private void restoreOriginal(Callback callback,long owner,AndroidSpeedLab.Result result,Throwable error){
        if(pathDecisionChanged||!connection.idleCurrent(idle)){finish(callback,null,withCause("A newer connection or Disconnect cancelled automatic restoration.",error));return;}
        if(!originalSuspended||original==null||!original.connected()){if(externalWork!=null)externalWork.returnedHome=idle;finish(callback,result,error);return;}
        phase="restoring";callback.progress("Restoring the exact original connection and obtaining fresh path proof…");
        final String[] restoredOwner={""};
        connection.restoreCaptured(original,idle,new AndroidUnifiedConnectionController.Callback(){
            public void owned(String session){if(current(owner)&&restoredOwner[0].isEmpty())restoredOwner[0]=session;}
            public void progress(String message){if(current(owner))callback.progress(message);}
            public void finished(boolean ok,String message){
                if(!current(owner))return;
                AndroidHomeStateStore.Snapshot observed=AndroidHomeStateStore.snapshot(activity);
                if("node-chain".equals(original.topology)){
                    new Thread(()->{boolean proved=ok&&connection.restoredCurrent(original,restoredOwner[0]);activity.runOnUiThread(()->finishRestored(proved,message,observed,callback,owner,result,error,restoredOwner[0]));},"routervpn-speedlab-ordered-restored").start();return;
                }
                finishRestored(ok&&connection.restoredCurrent(original,restoredOwner[0]),message,observed,callback,owner,result,error,restoredOwner[0]);
            }
        });
    }

    private void finishRestored(boolean proved,String message,AndroidHomeStateStore.Snapshot observed,Callback callback,long owner,AndroidSpeedLab.Result result,Throwable error,String restoredOwner){
                if(!current(owner))return;
                if(!proved||!connection.pathCurrent(observed)||!connection.restoreChoiceCurrent(original)){finish(callback,null,withCause("The original captured connection could not be restored or its fresh proof was superseded: "+message,error));return;}
                if(externalWork!=null){
                    AndroidHomeStateStore.Snapshot restored=AndroidHomeStateStore.snapshot(activity);
                    if(!restoredOwner.equals(restored.sessionId)){finish(callback,null,new IllegalStateException("The restored Home owner changed before the comparison could retain it."));return;}
                    externalWork.returnedHome=restored;
                }
                callback.progress("Original connection restored and proved. All temporary test owners have drained.");
                finish(callback,cancelled?null:result,cancelled?cancelled():error);
    }
    private static Throwable withCause(String message,Throwable cause){IllegalStateException failure=new IllegalStateException(message);if(cause!=null)failure.addSuppressed(cause);return failure;}

    private boolean temporaryCurrent(Request q){
        if("system-direct".equals(q.topology))return connection.idleCurrent(idle);
        try{for(Map.Entry<File,String> source:capturedFiles.entrySet())if(!source.getValue().equals(digest(source.getKey())))return false;}catch(Exception changed){return false;}
        AndroidHomeStateStore.Snapshot state=AndroidHomeStateStore.snapshot(activity);
        if(temporaryHome.isEmpty()||!temporaryHome.equals(state.sessionId)||!state.connected||!"connected".equals(state.phase)||!"passed".equals(state.pathProof))return false;
        if("router".equals(q.topology))return q.node.id.equals(state.activeNodeId)&&!"multihop".equals(state.logicalMode)&&!"external".equals(state.logicalMode);
        if("multihop".equals(q.topology)){
            if(!"multihop".equals(state.logicalMode)||!(q.ordinaryEntry!=null?q.ordinaryEntry.id:q.entry.id).equals(state.activeEntryId)
                    ||!q.exit.id.equals(state.activeExitId)||!q.exitMode.equals(state.runtimeMode)||!q.entryMode.equals(state.activeEntryMode))return false;
            try{requireOrdinaryCurrent(q);return connection.capturedOrdinaryEntryMatches(state,q.ordinaryEntry);}catch(Exception changed){return false;}
        }
        if(!"external".equals(state.logicalMode)||!q.standardExit.id.equals(state.activeExternalId)||!q.standardExit.protocol.equals(state.activeExternalProtocol)
                ||!(q.externalDirect?state.activeEntryId.isEmpty():(q.ordinaryEntry!=null?q.ordinaryEntry.id:q.entry.id).equals(state.activeEntryId)&&q.entryMode.equals(state.activeEntryMode)))return false;
        try{
            requireOrdinaryCurrent(q);
            if(!connection.capturedOrdinaryEntryMatches(state,q.ordinaryEntry))return false;
            String selected=connection.capturedExternalExecution(state,q.execution);
            if(!java.util.Arrays.asList("local","server").contains(selected))return false;
            if(temporaryExecution.isEmpty())temporaryExecution=selected;
            return temporaryExecution.equals(selected);
        }catch(Exception changed){return false;}
    }

    private void requireOrdinaryCurrent(Request request)throws Exception{
        if(request.ordinaryEntry==null)return;
        AndroidStandardExitStore store=new AndroidStandardExitStore(activity);
        if(!AndroidStandardExitStore.snapshot(request.ordinaryEntry).equals(AndroidStandardExitStore.snapshot(store.get(request.ordinaryEntry.id)))
                ||"external".equals(request.topology)&&!AndroidStandardExitStore.snapshot(request.standardExit).equals(AndroidStandardExitStore.snapshot(store.get(request.standardExit.id))))throw new IllegalStateException("A captured imported test node changed or was removed.");
    }

    private static AndroidNodeStore.Node find(List<AndroidNodeStore.Node>nodes,String id){if(nodes==null||id==null)return null;for(AndroidNodeStore.Node node:nodes)if(node!=null&&id.equals(node.id))return node;return null;}
    private void finish(Callback callback,AndroidSpeedLab.Result result,Throwable error){
        if(externalWork!=null&&externalWork.returnedHome==null&&original!=null&&"node-chain".equals(original.topology)){
            final ExternalWork work=externalWork;final AndroidUnifiedConnectionController.RestorePoint captured=original;
            new Thread(()->{boolean owned=connection.restorePointCurrent(captured);activity.runOnUiThread(()->{
                if(externalWork==work&&owned&&connection.pathCurrent(captured.home)&&connection.restoreChoiceCurrent(captured))work.returnedHome=captured.home;
                finishOwned(callback,result,error);
            });},"routervpn-speedlab-ordered-finish").start();return;
        }
        if(externalWork!=null&&externalWork.returnedHome==null&&original!=null&&connection.restorePointCurrent(original))externalWork.returnedHome=original.home;
        finishOwned(callback,result,error);
    }

    private void finishOwned(Callback callback,AndroidSpeedLab.Result result,Throwable error){
        final Object lease;final boolean borrowed;
        synchronized(this){if(callback!=activeCallback||!running.get())return;lease=mtuLease;borrowed=borrowedMTULease;mtuLease=null;activeCallback=null;running.set(false);}
        phase="idle";
        if(temporarySourceRetired)try{removeTemporarySource();}catch(Exception cleanup){if(error==null)error=cleanup;else error.addSuppressed(cleanup);}
        if(!borrowed){AndroidMTUMeasurementGate.release(lease);
            try{LayeredVpnService.startAutomaticMTU();}catch(RuntimeException unavailable){if(error==null)error=unavailable;else error.addSuppressed(unavailable);}}
        callback.finished(cancelled?null:result,cancelled&&error==null?cancelled():error);
    }
    private void removeTemporarySource() throws Exception {
        File staged=temporarySourceFile;if(staged==null)return;
        if(!staged.getParentFile().getParentFile().equals(new File(activity.getFilesDir(),"speed-lab-sources")))throw new IllegalStateException("The temporary source escaped its private owner.");
        AndroidPrivateFileStore.remove(staged,AndroidNodeStore.MAX_BUNDLE);staged.getParentFile().delete();temporarySourceFile=null;
    }
    private static String normalize(String value,String fallback){String out=value==null?"":value.trim().toLowerCase(Locale.US);return out.isEmpty()?fallback:out;}
}

package com.eabusham.routervpn;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.Locale;

/** Short current-path HTTPS responses. This owner never writes benchmark history. */
final class AndroidExternalLiveTelemetry {
    static final long MAX_AGE_NANOS=10_000_000_000L;
    interface Callback {void finished(Result result,Throwable error);}
    private final Context context;
    private final AndroidStandardExitRuntime runtime;
    private final AndroidNativeHopMeasurement measurement=new AndroidNativeHopMeasurement();
    private volatile long cancellation;

    final class Result {
        final String id;
        final double medianMs,minMs,averageMs,p90Ms,maxMs,jitterMs;
        final java.util.Map<String,Double> hopMilliseconds=new java.util.HashMap<>();
        private final AndroidExternalNodeStatistics.Captured source;
        private final LayeredVpnService.HopMeasurementOwner owner;
        private final long epoch,completedAt;
        private Result(AndroidExternalNodeStatistics.Captured source,LayeredVpnService.HopMeasurementOwner owner,long epoch,String raw)throws Exception{
            this.source=source;this.owner=owner;this.epoch=epoch;completedAt=System.nanoTime();id=source.path.home.activeExternalId;
            if(raw==null||raw.length()>16384)throw new IllegalArgumentException("Invalid live HTTPS response.");
            JSONObject status=new JSONObject(raw);
            if(!owner.requestID().equals(text(status,"request_id"))||!"complete".equals(text(status,"stage"))||!bool(status,"complete")||!bool(status,"drained")||!status.optString("failure","").isEmpty())
                throw new IllegalStateException("The live response did not complete and drain.");
            boolean pair=!source.path.home.activeEntryId.isEmpty();
            JSONArray rows=status.getJSONArray("results");if(rows.length()!=(pair?2:1))throw new IllegalStateException("The live response returned another path.");
            if(pair){
                String storeID=source.path.home.activeEntryId,nativeID=storeID;
                boolean imported="external".equals(source.path.entryKind);
                if(!imported){
                    if(!"router-vpn".equals(source.path.entryKind)||source.routerFile==null)throw new IllegalStateException("The measured entry lost its original source.");
                    byte[] bundle=AndroidPrivateFileStore.read(source.routerFile,AndroidNodeStore.MAX_BUNDLE);
                    JSONObject profile=AndroidProfileSelection.selectedRouterProfile(new JSONObject(new String(bundle,java.nio.charset.StandardCharsets.UTF_8)));
                    if(profile==null)throw new IllegalStateException("The measured entry lost its selected profile.");
                    nativeID=profile.getString("id");
                }
                LayeredVpnService.HopMeasurementOwner.ResponseNode entry=new LayeredVpnService.HopMeasurementOwner.ResponseNode(storeID,nativeID,imported);
                hopMilliseconds.put(entry.key(),entry.median(rows.getJSONObject(0),"entry"));
            }
            JSONObject row=rows.getJSONObject(rows.length()-1);
            medianMs=new LayeredVpnService.HopMeasurementOwner.ResponseNode(id,id,true).median(row,"exit");
            JSONObject stats=row.getJSONObject("response").getJSONObject("distribution");
            minMs=stats.getDouble("min_ms");averageMs=stats.getDouble("average_ms");p90Ms=stats.getDouble("p90_ms");maxMs=stats.getDouble("max_ms");jitterMs=stats.getDouble("jitter_ms");
            hopMilliseconds.put("external:"+id,medianMs);
        }
        /** Check again after UI queueing and before every reuse of this in-memory value. */
        void requireCurrent()throws Exception{
            requireFresh();
            synchronized(runtime){
                runtime.requireMeasurementSource(source.path);
                owner.commit(()->{
                    owner.requireResponseIdle();
                    synchronized(AndroidHomeStateStore.class){
                        source.path.requireHome(AndroidHomeStateStore.snapshot(context));
                        if(AndroidHomeStateStore.emergencyDisconnectPending(context))throw new IllegalStateException("Disconnect cancelled the live response.");
                        synchronized(AndroidPrivateFileStore.class){source.requireCurrent();requireFresh();}
                    }
                });
            }
        }
        private void requireFresh(){long age=System.nanoTime()-completedAt;if(epoch!=cancellation||age<0||age>MAX_AGE_NANOS)throw new IllegalStateException("The live HTTPS response expired or was cancelled.");}
        String detail(){return String.format(Locale.US,"Live current path • 3 HTTPS responses\nMedian %.1f ms • min %.1f • avg %.1f • p90 %.1f • max %.1f • jitter %.1f\n\n%s\nEach response is timed after routed DNS, TCP and TLS preparation through the current proved VPN path. The number expires after 10 seconds. It measures the public endpoint's HTTPS response, not ICMP RTT or the VPN node's own response. Saved 50-sample statistics and direct TCP rankings remain separate.",medianMs,minMs,averageMs,p90Ms,maxMs,jitterMs,AndroidExternalNodeStatistics.ENDPOINT);}
    }

    AndroidExternalLiveTelemetry(Context context,AndroidStandardExitRuntime runtime){this.context=context.getApplicationContext();this.runtime=runtime;}
    boolean isRunning(){return measurement.isRunning();}
    synchronized void measure(String exitID,Callback callback){
        if(measurement.isRunning()){callback.finished(null,new IllegalStateException("The previous live response is still draining."));return;}
        final AndroidExternalNodeStatistics.Captured source;
        final long epoch=cancellation;
        try{
            AndroidStandardExitRuntime.MeasurementSource path=runtime.captureMeasurementSource(exitID);
            source=AndroidExternalNodeStatistics.capture(context,path);runtime.requireMeasurementSource(path);
        }catch(Throwable error){callback.finished(null,error);return;}
        final Result[] result={null};
        measurement.runResponse(exitID,source.path.nativeSession,source.path.home.sessionId,source.path.home.pathGeneration,new AndroidNativeHopMeasurement.Callback(){
            public void progress(String status){}
            public void commit(LayeredVpnService.HopMeasurementOwner owner,String status)throws Exception{
                Result value=new Result(source,owner,epoch,status);value.requireCurrent();result[0]=value;
            }
            public void finished(String status,Throwable error){
                Throwable failure=error;
                if(failure==null)try{if(result[0]==null)throw new IllegalStateException("No current HTTPS response.");result[0].requireCurrent();}catch(Throwable unavailable){failure=unavailable;}
                callback.finished(failure==null?result[0]:null,failure);
            }
        });
    }
    void cancel(){synchronized(this){cancellation++;}measurement.cancel();}
    private static String text(JSONObject value,String key)throws Exception{Object item=value.get(key);if(!(item instanceof String))throw new IllegalArgumentException("Invalid live response identity.");return (String)item;}
    private static boolean bool(JSONObject value,String key)throws Exception{Object item=value.get(key);if(!(item instanceof Boolean))throw new IllegalArgumentException("Invalid live response state.");return (Boolean)item;}
}

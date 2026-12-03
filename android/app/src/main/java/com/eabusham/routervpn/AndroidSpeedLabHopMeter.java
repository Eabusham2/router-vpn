package com.eabusham.routervpn;

import android.content.Context;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Independent per-hop RTT/Mbps for Speed Lab on one unchanged proven Android multihop graph. */
final class AndroidSpeedLabHopMeter {
    interface Callback { void finished(List<Hop> value, Throwable error); }
    interface SingleCallback { void finished(Hop value, Throwable error); }

    static final class Hop {
        final String role,id,name;
        final double medianMs,downloadMbps,uploadMbps;
        final int latencySamples,latencyFailed,bytes;
        Hop(String role,String id,String name,double medianMs,double downloadMbps,double uploadMbps,int latencySamples,int latencyFailed,int bytes){
            this.role=role;this.id=id;this.name=name;this.medianMs=medianMs;this.downloadMbps=downloadMbps;this.uploadMbps=uploadMbps;this.latencySamples=latencySamples;this.latencyFailed=latencyFailed;this.bytes=bytes;
        }
        String summary(){return String.format(Locale.US,"%s • %s • %.1f ms • ↓ %.1f / ↑ %.1f Mbps",role.toUpperCase(Locale.US),name==null||name.isEmpty()?id:name,medianMs,downloadMbps,uploadMbps);}
    }

    private static final int DEFAULT_BYTES=8<<20,MIN_BYTES=1<<20,MAX_BYTES=16<<20;
    private static final int ENTRY_PROOF_PORT=1098;
    private static final int EXIT_PROOF_PORT=1099;
    private final Context context;

    AndroidSpeedLabHopMeter(Context context){this.context=context.getApplicationContext();}

    void measure(AndroidNodeStore.Node entry,AndroidNodeStore.Node exit,Callback callback){measure(entry,exit,DEFAULT_BYTES,callback);}

    void measure(AndroidNodeStore.Node entry,AndroidNodeStore.Node exit,int requestedBytes,Callback callback){
        final int bytes=boundedBytes(requestedBytes);
        new Thread(()->{
            try{
                if(entry==null||exit==null||entry.id.equals(exit.id))throw new IllegalArgumentException("Choose different AI-Board-VPN entry and exit nodes for per-hop Speed Lab metrics.");
                AndroidHomeStateStore.Snapshot identity=requireGraph(entry.id,exit.id,null);
                List<Hop>out=new ArrayList<>(2);
                out.add(measureHop("entry",entry,identity,ENTRY_PROOF_PORT,bytes));
                requireGraph(entry.id,exit.id,identity);
                out.add(measureHop("exit",exit,identity,EXIT_PROOF_PORT,bytes));
                requireGraph(entry.id,exit.id,identity);
                callback.finished(out,null);
            }catch(Throwable error){callback.finished(null,error);}
        },"routervpn-speedlab-hops").start();
    }

    void measureOne(AndroidNodeStore.Node entry,AndroidNodeStore.Node exit,AndroidNodeStore.Node requested,int requestedBytes,SingleCallback callback){
        final int bytes=boundedBytes(requestedBytes);
        new Thread(()->{
            try{
                if(entry==null||exit==null||requested==null||entry.id.equals(exit.id))throw new IllegalArgumentException("Active AI-Board-VPN entry/exit nodes are required for routed hop metrics.");
                final String role;
                final int proofPort;
                if(requested.id.equals(entry.id)){role="entry";proofPort=ENTRY_PROOF_PORT;}
                else if(requested.id.equals(exit.id)){role="exit";proofPort=EXIT_PROOF_PORT;}
                else throw new IllegalArgumentException("Requested hop is not part of the active Android multihop graph.");
                AndroidHomeStateStore.Snapshot identity=requireGraph(entry.id,exit.id,null);
                Hop value=measureHop(role,requested,identity,proofPort,bytes);
                requireGraph(entry.id,exit.id,identity);
                callback.finished(value,null);
            }catch(Throwable error){callback.finished(null,error);}
        },"routervpn-one-hop-speed").start();
    }

    private static int boundedBytes(int requestedBytes){return Math.max(MIN_BYTES,Math.min(MAX_BYTES,requestedBytes<=0?DEFAULT_BYTES:requestedBytes));}

    private Hop measureHop(String role,AndroidNodeStore.Node node,AndroidHomeStateStore.Snapshot identity,int proofPort,int bytes)throws Exception{
        PrivateNode captured=privateNode(node);
        AndroidTelemetryIO io=new AndroidTelemetryIO(javax.net.SocketFactory.getDefault(),
                ()->requireGraph(identity.activeEntryId,identity.activeExitId,identity),90000);
        io.attach();
        Hop result;
        try{
            AndroidTelemetryHttp http=new AndroidTelemetryHttp(io,captured.base,captured.token,captured.expectedNode,()->{
                PrivateNode current=privateNode(node);
                if(!captured.base.equals(current.base)||!captured.token.equals(current.token)||!captured.expectedNode.equals(current.expectedNode))
                    throw new IllegalStateException("The captured hop source changed; restart the measurement.");
            },proofPort);
            http.health();
            List<Double>latencies=new ArrayList<>();int failed=0;
            for(int i=0;i<4;i++){
                io.check();
                try{latencies.add(http.health());}catch(Exception error){io.check();failed++;}
                if(i!=3)Thread.sleep(35);
            }
            if(latencies.isEmpty())throw new IllegalStateException(role+" hop exact node-proof lane produced no successful RTT samples.");
            Collections.sort(latencies);
            AndroidTelemetry.SpeedResult speed=http.speed(bytes);
            http.health();io.check();
            result=new Hop(role,node.id,node.name,round(percentile(latencies,.5)),round(speed.downloadMbps),round(speed.uploadMbps),latencies.size(),failed,bytes);
        }finally{io.drain();}
        if(io.failure()!=null)throw new IllegalStateException("The captured hop measurement failed.",io.failure());
        requireGraph(identity.activeEntryId,identity.activeExitId,identity);
        return result;
    }

    private PrivateNode privateNode(AndroidNodeStore.Node node)throws Exception{
        JSONObject bundle=readBundle(node);
        AndroidNodeStore.validateBundle(bundle);
        JSONObject profile=AndroidProfileSelection.selectedRouterProfile(bundle);
        String api=profile.optString("router_api","").trim();
        if(api.isEmpty())api=bundle.optString("routerAPI","").trim();
        String token=profile.optString("api_token","").trim();
        if(token.isEmpty())token=bundle.optString("apiToken","").trim();
        String expected=AndroidNodeStore.stableNodeIdentity(bundle);
        if(api.isEmpty()||token.isEmpty())throw new IllegalStateException("AI-Board-VPN "+node.name+" has no private benchmark API/token.");
        if(!expected.matches("[0-9a-f]{64}"))throw new IllegalStateException("AI-Board-VPN "+node.name+" has no valid stable node proof identity.");
        return new PrivateNode(AndroidPrivateBenchmarkHttp.requireBase(api),token,expected);
    }

    private JSONObject readBundle(AndroidNodeStore.Node node)throws Exception{
        byte[] data=AndroidPrivateFileStore.read(node.file,AndroidNodeStore.MAX_BUNDLE);
        return new JSONObject(new String(data,StandardCharsets.UTF_8));
    }

    private AndroidHomeStateStore.Snapshot requireGraph(String entry,String exit,AndroidHomeStateStore.Snapshot expected){AndroidHomeStateStore.Snapshot s=AndroidHomeStateStore.snapshot(context);if(!s.connected||!"connected".equals(s.phase)||!"passed".equals(s.pathProof)||!"multihop".equals(s.logicalMode)||!entry.equals(s.activeEntryId)||!exit.equals(s.activeExitId))throw new IllegalStateException("Android multihop graph changed while Speed Lab hop metrics were running; stale results were discarded.");if(expected!=null&&(!expected.sessionId.equals(s.sessionId)||expected.pathGeneration!=s.pathGeneration||!expected.runtimeMode.equals(s.runtimeMode)||!expected.actualBase.equals(s.actualBase)))throw new IllegalStateException("Android multihop session identity changed while Speed Lab hop metrics were running; stale results were discarded.");return s;}

    private static double percentile(List<Double>v,double p){if(v.size()==1)return v.get(0);double x=p*(v.size()-1),lo=Math.floor(x),hi=Math.ceil(x);if(lo==hi)return v.get((int)lo);return v.get((int)lo)*(hi-x)+v.get((int)hi)*(x-lo);}
    private static double round(double value){return Math.round(value*1000d)/1000d;}
    private static final class PrivateNode{final String base,token,expectedNode;PrivateNode(String base,String token,String expectedNode){this.base=base;this.token=token;this.expectedNode=expectedNode;}}
}

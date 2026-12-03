package com.eabusham.routervpn;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** One cold-process startup decision. Permission state contains only its nonce;
 * exact private sources remain in this process and must still match at launch. */
final class AndroidStartupPolicy {
    private static final String PREFS="router-vpn-unified", LAST_FILE="startup-last-v1.json", EXTERNAL_LAST_FILE="startup-tor-last-v1.json", MULTIHOP_LAST_FILE="startup-multihop-last-v1.json", ORDERED_LAST_FILE="startup-ordered-last-v1.json";
    // Retain the original receipt filename for upgrades. Its complete path
    // digest already binds the exact exit protocol and all private sources.
    private static final int MAX_LAST=4096, MAX_ORDERED_LAST=40*1024;
    private static final String[] CHOICES={"smart-auto","auto","last","manual"};
    private static boolean coldLaunchClaimed;
    private static String claimedStartupNode;
    private static long startupEpoch;
    private static Attempt pending;

    static final class Attempt {
        final String nonce=UUID.randomUUID().toString().replace("-", "");
        final String mode, source, lastRaw, lastExecution, entryMode, exitMode, execution;
        final AndroidNodeStore.Node node, entry, exit;
        final AndroidStandardExitStore.Entry external, ordinaryEntry;
        final AndroidMultihopRuntime.StartupCapture lastMultihop;
        final AndroidNodeStore.ChainCapture ordered;
        private final String nodeKind, externalSnapshot, ordinaryEntrySnapshot, orderedLastReceipt;
        private final String selectedID, activeID;
        private final AndroidHomeStateStore.Snapshot idle;
        private final Map<String,Object> preferences;
        private final Map<String,byte[]> files;
        private long epoch;
        private boolean retired;

        private Attempt(String mode, AndroidNodeStore.Node node, AndroidNodeStore.Node entry, AndroidNodeStore.Node exit, AndroidStandardExitStore.Entry external,
                        String entryMode, String exitMode, String execution, String source, String lastRaw,
                        String selectedID, String activeID, AndroidHomeStateStore.Snapshot idle,
                        Map<String,Object> preferences, Map<String,byte[]> files)throws Exception {
            this(mode,node,entry,exit,external,null,entryMode,exitMode,execution,source,lastRaw,selectedID,activeID,idle,preferences,files);
        }

        private Attempt(String mode, AndroidNodeStore.Node node, AndroidNodeStore.Node entry, AndroidNodeStore.Node exit, AndroidStandardExitStore.Entry external,
                        AndroidStandardExitStore.Entry ordinaryEntry, String entryMode, String exitMode, String execution, String source, String lastRaw,
                        String selectedID, String activeID, AndroidHomeStateStore.Snapshot idle,
                        Map<String,Object> preferences, Map<String,byte[]> files)throws Exception {
            this(mode,node,entry,exit,external,ordinaryEntry,entryMode,exitMode,execution,source,lastRaw,selectedID,activeID,idle,preferences,files,"");
        }

        private Attempt(String mode, AndroidNodeStore.Node node, AndroidNodeStore.Node entry, AndroidNodeStore.Node exit, AndroidStandardExitStore.Entry external,
                        AndroidStandardExitStore.Entry ordinaryEntry, String entryMode, String exitMode, String execution, String source, String lastRaw,
                        String selectedID, String activeID, AndroidHomeStateStore.Snapshot idle,
                        Map<String,Object> preferences, Map<String,byte[]> files,String lastExecution)throws Exception {
            this(mode,node,entry,exit,external,ordinaryEntry,entryMode,exitMode,execution,source,lastRaw,selectedID,activeID,idle,preferences,files,lastExecution,null);
        }

        private Attempt(String mode, AndroidNodeStore.Node node, AndroidNodeStore.Node entry, AndroidNodeStore.Node exit, AndroidStandardExitStore.Entry external,
                        AndroidStandardExitStore.Entry ordinaryEntry, String entryMode, String exitMode, String execution, String source, String lastRaw,
                        String selectedID, String activeID, AndroidHomeStateStore.Snapshot idle,
                        Map<String,Object> preferences, Map<String,byte[]> files,String lastExecution,AndroidMultihopRuntime.StartupCapture lastMultihop)throws Exception {
            if(ordinaryEntry!=null&&(entry!=null||external==null&&exit==null
                    ||external!=null&&ordinaryEntry.id.equals(external.id)||exit!=null&&ordinaryEntry.id.equals(exit.id)
                    ||external==null&&(!AndroidImportedRouterPath.supports(entryMode,exitMode)||!entryMode.equals(AndroidExternalPolicy.protocol(ordinaryEntry.protocol))||!"local".equals(execution))))
                throw new IllegalArgumentException("Startup must retain two distinct exact path owners.");
            this.mode=mode;this.node=node;this.entry=entry;this.exit=exit;this.entryMode=entryMode;this.exitMode=exitMode;
            this.execution=execution;this.source=source;this.lastRaw=lastRaw;this.lastExecution=lastExecution;this.selectedID=selectedID;this.activeID=activeID;
            this.lastMultihop=lastMultihop;
            this.ordered=null;orderedLastReceipt="";
            this.idle=idle;this.preferences=Collections.unmodifiableMap(new LinkedHashMap<>(preferences));
            this.external=external==null?null:AndroidStandardExitStore.copy(external);
            this.nodeKind=external==null?"router-vpn":"external";
            this.externalSnapshot=external==null?"":AndroidStandardExitStore.snapshot(this.external);
            this.ordinaryEntry=ordinaryEntry==null?null:AndroidStandardExitStore.copy(ordinaryEntry);
            this.ordinaryEntrySnapshot=ordinaryEntry==null?"":AndroidStandardExitStore.snapshot(this.ordinaryEntry);
            Map<String,byte[]> copy=new LinkedHashMap<>();
            for(Map.Entry<String,byte[]> value:files.entrySet())copy.put(value.getKey(),value.getValue().clone());
            this.files=Collections.unmodifiableMap(copy);
        }

        private Attempt(String mode,AndroidNodeStore.Node node,AndroidNodeStore.ChainCapture ordered,
                        String activeID,AndroidHomeStateStore.Snapshot idle,Map<String,Object> preferences,OrderedStartup last)throws Exception {
            this.mode=mode;this.node=node;this.ordered=ordered;this.activeID=activeID;this.idle=idle;
            entry=null;exit=null;external=null;ordinaryEntry=null;lastMultihop=null;
            entryMode="";exitMode="";execution=ordered.execution;lastRaw=last==null?"":last.nativeRecord;lastExecution=last==null?"":last.selected;orderedLastReceipt=last==null?"":last.receipt;
            selectedID=ordered.control.id;nodeKind="router-vpn";externalSnapshot="";ordinaryEntrySnapshot="";
            source=ordered.control.bundle().toString();
            this.preferences=Collections.unmodifiableMap(new LinkedHashMap<>(preferences));
            Map<String,byte[]> captured=new LinkedHashMap<>();
            // Imported members live in their own private store; ChainCapture
            // checks their exact bytes and publication owner below.
            for(AndroidNodeStore.ChainSource member:ordered.members)if(!member.imported)captured.put(member.id,member.bytes());
            captured.put(ordered.control.id,ordered.control.bytes());
            files=Collections.unmodifiableMap(captured);
        }

        boolean multihop(){return entry!=null||ordinaryEntry!=null;}
        boolean external(){return external!=null;}
        boolean ordered(){return ordered!=null;}
        AndroidHomeStateStore.Snapshot idleOwner(){return idle;}
        boolean current(){synchronized(AndroidStartupPolicy.class){return !retired&&pending==this&&epoch==startupEpoch;}}

        void requireCurrent(Context context, AndroidNodeStore nodes, AndroidUnifiedConnectionController connection)throws Exception {
            synchronized(AndroidStartupPolicy.class){
                if(retired||pending!=this||epoch!=startupEpoch)throw new IllegalStateException("The startup decision was cancelled or belongs to an earlier app process.");
            }
            requireNoVPN(context);
            if(!connection.startupIdleCurrent(idle,this))throw new IllegalStateException("A newer VPN decision cancelled automatic startup.");
            if(!activeID.equals(nodes.activeId())||!preferences.equals(selectionPreferences(context)))
                throw new IllegalStateException("The selected node or connection preferences changed during startup permission.");
            SharedPreferences prefs=prefs(context);
            if(!nodeKind.equals(prefs.getString("selected_kind","router-vpn"))
                    ||!selectedID.equals(prefs.getString("selected_id",nodes.activeId())))
                throw new IllegalStateException("The selected startup node changed.");
            if(external!=null&&(!externalSnapshot.equals(AndroidStandardExitStore.snapshot(external))
                    ||!externalSnapshot.equals(AndroidStandardExitStore.snapshot(new AndroidStandardExitStore(context).get(selectedID)))))
                throw new IllegalStateException("The selected external startup profile or its credentials changed.");
            if(ordinaryEntry!=null&&(!ordinaryEntrySnapshot.equals(AndroidStandardExitStore.snapshot(ordinaryEntry))
                    ||!ordinaryEntrySnapshot.equals(AndroidStandardExitStore.snapshot(new AndroidStandardExitStore(context).get(ordinaryEntry.id)))))
                throw new IllegalStateException("The captured ordinary startup entry or its credentials changed.");
            for(Map.Entry<String,byte[]> captured:files.entrySet()){
                File current=nodes.file(captured.getKey());
                if(!Arrays.equals(captured.getValue(),AndroidPrivateFileStore.read(current,AndroidNodeStore.MAX_BUNDLE)))
                    throw new IllegalStateException("A captured startup node or path policy changed; choose Connect again.");
            }
            if(lastMultihop!=null)lastMultihop.require(entry,exit);
            if(ordered!=null){
                ordered.requireCurrent();requireOrderedChoice(context,ordered);
                if(!execution.equals(ordered.execution))throw new IllegalStateException("The original ordered execution changed during startup permission.");
                if("last".equals(mode)){
                    OrderedStartup current=requireLastOrdered(context,ordered);
                    if(!orderedLastReceipt.equals(current.receipt)||!lastRaw.equals(current.nativeRecord)||!lastExecution.equals(current.selected))
                        throw new IllegalStateException("The saved Last choice changed during startup permission.");
                }
            }
            requireNoVPN(context);
            if(!connection.startupIdleCurrent(idle,this))throw new IllegalStateException("A newer VPN owner replaced the startup decision.");
            if(!current())throw new IllegalStateException("The startup request was cancelled while its sources were checked.");
        }

        /** Called once, immediately before the existing permission-approved dispatch. */
        void dispatched()throws Exception {
            synchronized(AndroidStartupPolicy.class){
                if(retired||pending!=this||epoch!=startupEpoch)throw new IllegalStateException("The startup request was already consumed or cancelled.");
                retired=true;pending=null;
            }
        }

        void cancel(){synchronized(AndroidStartupPolicy.class){retired=true;if(pending==this)pending=null;}}
    }

    static synchronized long captureEpoch(){return startupEpoch;}

    /** Claim this process's decision before a new node can be selected. Rotation
     * cannot replay it and an empty installation has no startup path to prepare. */
    static synchronized String claimColdLaunch(Context context,AndroidNodeStore nodes,boolean restoredActivity,long expectedEpoch){
        if(expectedEpoch!=startupEpoch||coldLaunchClaimed)return null;
        coldLaunchClaimed=true;
        if(restoredActivity)return null;
        String selected=prefs(context).getString("selected_id",nodes.activeId());
        if(selected==null||selected.isEmpty())return null;
        claimedStartupNode=selected;
        return selected;
    }

    static Attempt captureColdLaunch(Context context,AndroidNodeStore nodes,AndroidUnifiedConnectionController connection,String selected,long expectedEpoch)throws Exception {
        synchronized(AndroidStartupPolicy.class){
            if(expectedEpoch!=startupEpoch||selected==null||!selected.equals(claimedStartupNode))return null;
            claimedStartupNode=null;
        }
        SharedPreferences prefs=prefs(context);
        if(!selected.equals(prefs.getString("selected_id",nodes.activeId())))
            throw new IllegalStateException("The selected node changed during the startup decision.");
        String kind=prefs.getString("selected_kind","router-vpn");
        if("external".equals(kind))return captureExternal(context,nodes,connection,selected,expectedEpoch);
        if(!"router-vpn".equals(kind))throw new IllegalStateException("The selected startup node kind is unsupported.");
        AndroidNodeStore.Node node=requiredNode(nodes,selected);
        byte[] bytes=AndroidPrivateFileStore.read(node.file,AndroidNodeStore.MAX_BUNDLE);
        JSONObject bundle=new JSONObject(AndroidTorProfile.strictText(bytes));AndroidNodeStore.validateBundle(bundle);
        JSONObject profile=AndroidProfileSelection.selectedRouterProfile(bundle);
        if(profile==null)throw new IllegalStateException("The selected startup node has no exact Router profile.");
        Object auto=profile.opt("auto_connect");
        if(auto!=null&&!(auto instanceof Boolean))throw new IllegalStateException("Auto-connect must be On or Off.");
        if(!Boolean.TRUE.equals(auto))return null;
        String mode=startupMode(profile);
        if("manual".equals(mode))return null;
        // Startup selects its explicit strategy or exact proved Last runtime;
        // a saved named CUSTOM preset cannot replace another requested mode.
        List<String> customOrder=profile.has("custom_transports")?AndroidCustomPresetCommit.transports(profile.getJSONArray("custom_transports")):Collections.emptyList();
        if(!customOrder.isEmpty()&&!"last".equals(mode))AndroidCustomPresetCommit.orderedForMode(profile,mode,"");
        requireNoVPN(context);
        AndroidHomeStateStore.Snapshot idle=connection.captureIdle();
        if(!selected.equals(nodes.activeId()))throw new IllegalStateException("The selected Router and active private node disagree; select the node before connecting.");
        Map<String,Object> preferences=selectionPreferences(context);
        if(prefs.getBoolean("multihop_on",false)&&!prefs.getString("multihop_nodes","").trim().isEmpty()){
            AndroidNodeStore.ChainCapture ordered=nodes.captureChain(node.id);
            requireOrderedChoice(context,ordered);
            OrderedStartup last="last".equals(mode)?requireLastOrdered(context,ordered):null;
            Attempt capture=new Attempt(mode,node,ordered,nodes.activeId(),idle,preferences,last);
            publish(capture,expectedEpoch);
            try{capture.requireCurrent(context,nodes,connection);return capture;}catch(Exception changed){capture.cancel();throw changed;}
        }
        Map<String,byte[]> files=new LinkedHashMap<>();files.put(node.id,bytes);
        AndroidNodeStore.Node entry=null,exit=null;AndroidStandardExitStore.Entry ordinaryEntry=null;String entryMode="wg",exitMode="",execution="local";
        if(prefs.getBoolean("multihop_on",false)){
            String entryKind=prefs.getString("multihop_entry_kind","router-vpn");
            if("external".equals(entryKind))ordinaryEntry=AndroidStandardExitStore.copy(new AndroidStandardExitStore(context).get(prefs.getString("multihop_entry","")));
            else if("router-vpn".equals(entryKind))entry=requiredNode(nodes,prefs.getString("multihop_entry",""));
            else throw new IllegalStateException("The saved startup entry kind is unsupported.");
            exit=requiredNode(nodes,prefs.getString("multihop_exit",""));
            if((entry==null?ordinaryEntry.id:entry.id).equals(exit.id))throw new IllegalStateException("Saved startup multihop requires two different nodes.");
            entryMode=prefs.getString("multihop_entry_mode","wg");exitMode=prefs.getString("multihop_exit_mode","");execution=prefs.getString("multihop_execution","local");
            if((ordinaryEntry==null?!NativeSingBoxController.nativeMultihopEntry(entryMode)
                    :!AndroidImportedRouterPath.supports(entryMode,exitMode))||exitMode.isEmpty()
                    ||!Arrays.asList("local","server","auto").contains(execution))
                throw new IllegalStateException("The saved multihop startup path is incomplete; it cannot become a single-node connection.");
            if(ordinaryEntry!=null){
                if(!selected.equals(exit.id)||!entryMode.equals(AndroidExternalPolicy.protocol(ordinaryEntry.protocol)))throw new IllegalStateException("The imported startup path lost its selected final node or entry transport.");
                AndroidImportedRouterPath.compile(ordinaryEntry,AndroidImportedRouterPath.finalBundle(exit.file),exitMode,execution);
            }else files.putIfAbsent(entry.id,AndroidPrivateFileStore.read(entry.file,AndroidNodeStore.MAX_BUNDLE));
            files.putIfAbsent(exit.id,AndroidPrivateFileStore.read(exit.file,AndroidNodeStore.MAX_BUNDLE));
        }
        String source=bundle.toString();
        String last="last".equals(mode)&&entry==null&&ordinaryEntry==null?lastRaw(context,node.id,bundle):"";
        AndroidCustomPresetCommit.orderedForMode(profile,mode,last);
        AndroidMultihopRuntime.StartupCapture lastMultihop="last".equals(mode)&&entry!=null&&"auto".equals(execution)
                ?lastMultihop(context,node.id,bytes,entry,files.get(entry.id),exit,files.get(exit.id),entryMode,exitMode,execution):null;
        Attempt capture=new Attempt(mode,node,entry,exit,null,ordinaryEntry,entryMode,exitMode,execution,source,last,selected,nodes.activeId(),idle,preferences,files,"",lastMultihop);
        publish(capture,expectedEpoch);
        try{capture.requireCurrent(context,nodes,connection);return capture;}catch(Exception changed){capture.cancel();throw changed;}
    }

    private static Attempt captureExternal(Context context,AndroidNodeStore nodes,AndroidUnifiedConnectionController connection,String selected,long expectedEpoch)throws Exception{
        AndroidStandardExitStore exits=new AndroidStandardExitStore(context);
        AndroidStandardExitStore.Entry saved=AndroidStandardExitStore.copy(exits.get(selected));
        AndroidStandardExitStore.validate(saved);
        if(!saved.autoConnect||"manual".equals(saved.startupMode))return null;
        requireNoVPN(context);
        AndroidHomeStateStore.Snapshot idle=connection.captureIdle();
        Map<String,Object> preferences=selectionPreferences(context);
        AndroidConnectionProfileStore.ExternalSelection path=new AndroidConnectionProfileStore(context,nodes,exits).currentExternalPath(selected);
        if(!AndroidStandardExitStore.snapshot(saved).equals(AndroidStandardExitStore.snapshot(path.exit)))
            throw new IllegalStateException("The external startup selection changed while its complete path was captured.");
        Map<String,byte[]> files=new LinkedHashMap<>();
        if(path.entry!=null)files.put(path.entry.id,AndroidPrivateFileStore.read(path.entry.file,AndroidNodeStore.MAX_BUNDLE));
        String lastExecution="";
        if("last".equals(saved.startupMode)&&path.entry!=null&&"auto".equals(path.execution)){
            lastExecution=lastExternalExecution(context,path.entry.id,files.get(path.entry.id),saved,path.entryMode,path.execution);
            if(lastExecution.isEmpty())throw new IllegalStateException("Startup Last has no matching proved external execution. Choose Connect to run Compare both for this saved path.");
        }
        Attempt capture=new Attempt(saved.startupMode,null,path.entry,null,saved,path.ordinaryEntry,path.entryMode,saved.protocol,path.execution,"","",selected,nodes.activeId(),idle,preferences,files,lastExecution);
        publish(capture,expectedEpoch);
        try{capture.requireCurrent(context,nodes,connection);return capture;}catch(Exception changed){capture.cancel();throw changed;}
    }

    private static synchronized void publish(Attempt capture,long expectedEpoch)throws Exception {
        if(expectedEpoch!=startupEpoch)throw new IllegalStateException("The startup capture was cancelled before its source was ready.");
        if(pending!=null)throw new IllegalStateException("Another startup permission request is pending.");
        capture.epoch=expectedEpoch;pending=capture;
    }
    static synchronized Attempt restore(String nonce){return nonce!=null&&nonce.matches("[0-9a-f]{32}")&&pending!=null&&pending.current()&&nonce.equals(pending.nonce)?pending:null;}
    static synchronized void cancelPending(){startupEpoch++;coldLaunchClaimed=true;claimedStartupNode=null;if(pending!=null)pending.cancel();}

    static String startupMode(JSONObject profile)throws Exception {
        Object value=profile.opt("startup_mode");
        if(value==null)return "smart-auto";
        if(!(value instanceof String))throw new IllegalArgumentException("Startup behavior must be a saved choice.");
        String mode=((String)value).trim().toLowerCase(Locale.ROOT);
        if(mode.isEmpty())return "smart-auto";
        if(!Arrays.asList(CHOICES).contains(mode))throw new IllegalArgumentException("Unsupported saved startup behavior.");
        return mode;
    }

    /** Called only by the ordinary controller's proved-runtime callback. A test
     * callback has no receipt hook. The Home lock joins proof identity with the
     * atomic, secret-free record write, so Disconnect cannot bless an old owner. */
    static boolean recordProven(Context context,AndroidNodeStore nodes,File file,String session,String raw,String source){
        try{
            synchronized(AndroidHomeStateStore.class){
                AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
                SharedPreferences prefs=prefs(context);
                String selected=prefs.getString("selected_id",nodes.activeId());
                if(session==null||session.isEmpty()||!session.equals(home.sessionId)||!home.connected
                        ||!"connected".equals(home.phase)||!"passed".equals(home.pathProof)
                        ||raw==null||!raw.matches("[a-z0-9][a-z0-9-]{0,95}")||!raw.equals(home.runtimeMode)
                        ||!home.activeEntryId.isEmpty()||!home.activeExternalId.isEmpty()
                        ||!"router-vpn".equals(prefs.getString("selected_kind","router-vpn"))||prefs.getBoolean("multihop_on",false)
                        ||!selected.equals(home.activeNodeId)||!selected.equals(nodes.activeId())
                        ||!file.getCanonicalFile().equals(nodes.file(selected).getCanonicalFile()))return false;
                JSONObject bundle=new JSONObject(AndroidTorProfile.strictText(AndroidPrivateFileStore.read(file,AndroidNodeStore.MAX_BUNDLE)));
                AndroidNodeStore.validateBundle(bundle);
                if(source==null||!source.equals(bundle.toString()))return false;
                JSONObject record=new JSONObject().put("schema",1).put("node_id",selected)
                        .put("profile_sha256",profileIdentity(bundle)).put("raw_id",raw);
                AndroidPrivateFileStore.write(new File(context.getApplicationContext().getFilesDir(),LAST_FILE),record.toString().getBytes(StandardCharsets.UTF_8),MAX_LAST);
                return true;
            }
        }catch(Exception unavailable){return false;}
    }

    /** History binds every original ordered source. It owns no native service,
     * current discovery, proof, TUN, MTU result or reusable response lease. */
    static final class OrderedLast {
        private final String controlID,members,pathSHA,requested;
        private final int localBytes,nativeBytes;
        private final Map<String,Object> preferences;
        private OrderedLast(AndroidNodeStore.ChainCapture source,String pathSHA,Map<String,Object> preferences)throws Exception {
            controlID=source.control.id;members=orderedMembers(source);this.pathSHA=pathSHA;requested=source.execution;
            localBytes=localLastLimit(source.members.size(),members);
            nativeBytes=source.executionLastLimit();
            this.preferences=Collections.unmodifiableMap(new LinkedHashMap<>(preferences));
        }
    }
    private static final class OrderedStartup {
        final String receipt,nativeRecord,selected;
        private OrderedStartup(String receipt,String nativeRecord,String selected){this.receipt=receipt;this.nativeRecord=nativeRecord;this.selected=selected;}
    }

    static OrderedLast prepareOrderedExecution(Context context,AndroidNodeStore.ChainCapture source){
        try{
            if(source==null||AndroidMTUMeasurementGate.held())return null;
            source.requireCurrent();requireOrderedChoice(context,source);
            Map<String,Object> preferences=selectionPreferences(context);
            String identity=orderedPathIdentity(source);
            source.requireCurrent();requireOrderedChoice(context,source);
            if(!preferences.equals(selectionPreferences(context)))return null;
            return new OrderedLast(source,identity,preferences);
        }catch(Exception unavailable){return null;}
    }

    /** Legacy Local callers cannot manufacture a Server/Compare Last choice. */
    static boolean recordOrderedExecution(Context context,OrderedLast record,AndroidHomeStateStore.Snapshot captured){
        return recordOrderedExecution(context,record,captured,"local","");
    }
    /** The native capsule is captured and source-validated by the exact session
     * before entering runtime/Home adoption. Only that proved selected result
     * is stored; no native call runs while holding the Home transaction. */
    static boolean recordOrderedExecution(Context context,OrderedLast record,AndroidHomeStateStore.Snapshot captured,String selected,String nativeRecord){
        try{
            if(record==null||AndroidMTUMeasurementGate.held()||nativeRecord==null
                    ||!Arrays.asList("local","server").contains(selected)
                    ||!"auto".equals(record.requested)&&!record.requested.equals(selected))return false;
            JSONObject receipt=new JSONObject().put("schema","local".equals(record.requested)?1:2)
                    .put("control_id",record.controlID).put("nodes_json",record.members)
                    .put("path_sha256",record.pathSHA).put("selected_execution",selected);
            if("local".equals(record.requested)){
                if(!nativeRecord.isEmpty())return false;
            }else{
                if(nativeRecord.isEmpty()||nativeRecord.getBytes(StandardCharsets.UTF_8).length>record.nativeBytes)return false;
                io.nekohasekai.libbox.Libbox.routerValidatePrivateNodeJSON(nativeRecord);
                JSONObject nativeChoice=new JSONObject(nativeRecord);
                if(!record.requested.equals(nativeChoice.getString("setting"))||!selected.equals(nativeChoice.getString("execution")))return false;
                receipt.put("requested_execution",record.requested).put("native_last",nativeRecord);
            }
            byte[] bytes=receipt.toString().getBytes(StandardCharsets.UTF_8);
            int limit="local".equals(record.requested)?record.localBytes:orderedLastEnvelopeLimit(record.nativeBytes,record.localBytes);
            if(bytes.length>limit)return false;
            synchronized(AndroidHomeStateStore.class){
                AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
                if(captured==null||captured.sessionId.isEmpty()||!captured.sessionId.equals(home.sessionId)
                        ||captured.pathGeneration!=home.pathGeneration||!home.connected||!"connected".equals(home.phase)||!"passed".equals(home.pathProof)
                        ||!"node-chain".equals(home.logicalMode)||!"node-chain".equals(home.runtimeMode)
                        ||!record.controlID.equals(home.activeNodeId)||!record.members.equals(home.activeChain)
                        ||!home.activeEntryId.isEmpty()||!home.activeExitId.isEmpty()||!home.activeExternalId.isEmpty()
                        ||AndroidHomeStateStore.emergencyDisconnectPending(context)||!record.preferences.equals(selectionPreferences(context)))return false;
                // The storage transaction also checks the previous file, which
                // can belong to a different valid route with a larger Last.
                AndroidPrivateFileStore.write(new File(context.getApplicationContext().getFilesDir(),ORDERED_LAST_FILE),bytes,orderedLastEnvelopeLimit(64*1024,MAX_ORDERED_LAST));
                return true;
            }
        }catch(Exception unavailable){return false;}
    }

    private static OrderedStartup requireLastOrdered(Context context,AndroidNodeStore.ChainCapture source)throws Exception {
        try{
            boolean local="local".equals(source.execution);
            String members=orderedMembers(source);
            int localLimit=localLastLimit(source.members.size(),members);
            int limit=local?localLimit:orderedLastEnvelopeLimit(source.executionLastLimit(),localLimit);
            String raw=AndroidTorProfile.strictText(AndroidPrivateFileStore.read(new File(context.getApplicationContext().getFilesDir(),ORDERED_LAST_FILE),limit));
            io.nekohasekai.libbox.Libbox.routerValidatePrivateNodeJSON(raw);
            JSONObject receipt=new JSONObject(raw);Object schema=receipt.opt("schema");
            if(!(schema instanceof Integer||schema instanceof Long)||((Number)schema).longValue()!=(local?1:2)
                    ||receipt.length()!=(local?5:7))
                throw new IllegalStateException("The historical ordered schema does not match the saved execution.");
            for(String field:new String[]{"control_id","nodes_json","path_sha256","selected_execution"})
                if(!(receipt.opt(field) instanceof String))throw new IllegalStateException("Last requires exact historical text fields.");
            String selected=receipt.getString("selected_execution"),nativeRecord="";
            if(!source.control.id.equals(receipt.getString("control_id"))||!members.equals(receipt.getString("nodes_json"))
                    ||!orderedPathIdentity(source).equals(receipt.getString("path_sha256"))
                    ||!Arrays.asList("local","server").contains(selected)||!"auto".equals(source.execution)&&!source.execution.equals(selected))
                throw new IllegalStateException("The historical ordered choice differs from its complete original sources.");
            if(!local){
                if(!(receipt.opt("requested_execution") instanceof String)||!(receipt.opt("native_last") instanceof String)
                        ||!source.execution.equals(receipt.getString("requested_execution")))
                    throw new IllegalStateException("Last lost the exact saved execution request.");
                nativeRecord=receipt.getString("native_last");
                // Pure native validation binds all original members, DNS and
                // server constraints. The later owned run discovers and proves
                // the captured winner afresh without executing Compare again.
                try(AndroidNodeChainCapture original=AndroidNodeChainCapture.compile(source);
                    AndroidNodeChainExecutionCapture validated=AndroidNodeChainExecutionCapture.fromLast(original,source.execution,nativeRecord)){
                    if(!selected.equals(new JSONObject(nativeRecord).getString("execution")))
                        throw new IllegalStateException("The historical native choice changed its selected execution.");
                }
            }
            source.requireCurrent();
            return new OrderedStartup(raw,nativeRecord,selected);
        }catch(Exception absent){throw new IllegalStateException("Startup Last has no matching proved ordered path. Connect the complete saved path once before using Last.",absent);}
    }

    private static void requireOrderedChoice(Context context,AndroidNodeStore.ChainCapture source)throws Exception {
        SharedPreferences saved=prefs(context);String raw=saved.getString("multihop_nodes","");
        JSONArray original=AndroidNodeStore.orderedSelection(source.control.profile());
        if(!"router-vpn".equals(saved.getString("selected_kind","router-vpn"))||!source.control.id.equals(saved.getString("selected_id",""))
                ||!saved.getBoolean("multihop_on",false)||!source.execution.equals(saved.getString("multihop_execution","local"))
                ||!"router-vpn".equals(saved.getString("multihop_entry_kind","router-vpn"))||raw.isEmpty()
                ||raw.getBytes(StandardCharsets.UTF_8).length>localLastLimit(source.members.size(),original.toString()))
            throw new IllegalStateException("The saved ordered startup selection lost its exact requested execution or source.");
        io.nekohasekai.libbox.Libbox.routerValidatePrivateNodeJSON("{\"nodes\":"+raw+"}");
        if(!canonical(new JSONArray(raw)).equals(canonical(original)))
            throw new IllegalStateException("The saved ordered modes or member order changed.");
    }

    private static int localLastLimit(int count,String members){
        if(count<=8 || count>AndroidNodeStore.PHYSICAL_TRAVERSAL_DEPTH)return MAX_LAST;
        return Math.min(MAX_ORDERED_LAST,MAX_LAST+JSONObject.quote(members).getBytes(StandardCharsets.UTF_8).length);
    }

    private static int orderedLastEnvelopeLimit(int nativeBytes,int localBytes){
        return nativeBytes<=16*1024?MAX_ORDERED_LAST:localBytes+2*nativeBytes;
    }

    private static String orderedMembers(AndroidNodeStore.ChainCapture source)throws Exception {
        JSONArray members=new JSONArray();
        for(int i=0;i<source.members.size();i++)members.put(new JSONObject().put("id",source.members.get(i).id).put("mode",source.modes.get(i)));
        return members.toString();
    }

    private static String orderedPathIdentity(AndroidNodeStore.ChainCapture source)throws Exception {
        JSONArray members=new JSONArray();
        for(int i=0;i<source.members.size();i++)members.put(new JSONObject().put("id",source.members.get(i).id)
                .put("profile_sha256",orderedMemberIdentity(source.members.get(i))).put("mode",source.modes.get(i)));
        JSONObject identity=new JSONObject().put("control_id",source.control.id).put("control_sha256",profileIdentity(source.control.bundle()))
                .put("nodes",members).put("execution",source.execution);
        return AndroidTorProfile.digest(canonical(identity).getBytes(StandardCharsets.UTF_8));
    }

    private static String orderedMemberIdentity(AndroidNodeStore.ChainSource source)throws Exception {
        if(!source.imported)return profileIdentity(source.bundle());
        JSONObject external=new JSONObject(AndroidStandardExitStore.snapshot(source.external()));
        external.remove("startup_mode");external.remove("auto_connect");
        return AndroidTorProfile.digest(canonical(external).getBytes(StandardCharsets.UTF_8));
    }

    /** Complete source identity prepared outside the native/Home adoption.
     * The final selected leaf and public Server constraints come only from the
     * exact fresh native capture; this record owns no native session or lease. */
    static final class MultihopLast {
        private final String entryID,exitID,entryMode,exitMode,requested,pathSHA;
        private final Map<String,Object> preferences;
        private MultihopLast(String entryID,String exitID,String entryMode,String exitMode,String requested,String pathSHA,Map<String,Object> preferences){
            this.entryID=entryID;this.exitID=exitID;this.entryMode=entryMode;this.exitMode=exitMode;this.requested=requested;this.pathSHA=pathSHA;
            this.preferences=Collections.unmodifiableMap(new LinkedHashMap<>(preferences));
        }
    }

    static MultihopLast prepareMultihopExecution(Context context,AndroidNodeStore.Node entry,AndroidNodeStore.Node exit,
                                                String entryMode,String exitMode,String requested,
                                                AndroidMultihopController.Source entrySource,AndroidMultihopController.Source exitSource){
        try{
            if(AndroidMTUMeasurementGate.held()||entry==null||exit==null||entry.id.equals(exit.id)||entrySource==null||exitSource==null
                    ||!NativeSingBoxController.nativeMultihopEntry(entryMode)||exitMode==null||exitMode.isEmpty()
                    ||!Arrays.asList("local","server","auto").contains(requested))return null;
            Map<String,Object> preferences=selectionPreferences(context);SharedPreferences prefs=prefs(context);
            AndroidNodeStore nodes=new AndroidNodeStore(context);String selected=prefs.getString("selected_id",nodes.activeId());
            if(!"router-vpn".equals(prefs.getString("selected_kind","router-vpn"))||selected==null||selected.isEmpty()||!selected.equals(nodes.activeId())
                    ||!prefs.getBoolean("multihop_on",false)||!"router-vpn".equals(prefs.getString("multihop_entry_kind","router-vpn"))
                    ||!entry.id.equals(prefs.getString("multihop_entry",""))||!exit.id.equals(prefs.getString("multihop_exit",""))
                    ||!entryMode.equals(prefs.getString("multihop_entry_mode","wg"))||!exitMode.equals(prefs.getString("multihop_exit_mode",""))
                    ||!requested.equals(prefs.getString("multihop_execution","local")))return null;
            entrySource.require(nodes.file(entry.id));exitSource.require(nodes.file(exit.id));
            if(!entrySource.file.equals(entry.file.getCanonicalFile())||!exitSource.file.equals(exit.file.getCanonicalFile())||entrySource.file.equals(exitSource.file))return null;
            byte[] entryBytes=AndroidPrivateFileStore.read(entrySource.file,AndroidNodeStore.MAX_BUNDLE),exitBytes=AndroidPrivateFileStore.read(exitSource.file,AndroidNodeStore.MAX_BUNDLE);
            if(!entrySource.digest.equals(AndroidTorProfile.digest(entryBytes))||!exitSource.digest.equals(AndroidTorProfile.digest(exitBytes)))return null;
            byte[] selectedBytes=AndroidPrivateFileStore.read(nodes.file(selected),AndroidNodeStore.MAX_BUNDLE);
            String identity=multihopPathIdentity(selected,selectedBytes,entry.id,entryBytes,exit.id,exitBytes,entryMode,exitMode,requested);
            if(!preferences.equals(selectionPreferences(context))||!selected.equals(nodes.activeId()))return null;
            return new MultihopLast(entry.id,exit.id,entryMode,exitMode,requested,identity,preferences);
        }catch(Exception unavailable){return null;}
    }

    /** Write only inside the exact runtime's fresh Connected adoption. Pins
     * constrain a later authenticated catalog; they are not a reused lease,
     * proof, key pair, or cached performance result. */
    static boolean recordMultihopExecution(Context context,MultihopLast record,AndroidHomeStateStore.Snapshot capturedHome,String selected,String pins){
        try{
            if(record==null||!Arrays.asList("local","server").contains(selected)||!"auto".equals(record.requested)&&!record.requested.equals(selected))return false;
            String canonicalPins=AndroidMultihopController.validatedServerIdentityPins(selected,record.exitMode,pins);
            if(!canonicalPins.equals(pins))return false;
            synchronized(AndroidHomeStateStore.class){
                AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
                if(capturedHome==null||capturedHome.sessionId.isEmpty()||!capturedHome.sessionId.equals(home.sessionId)
                        ||capturedHome.pathGeneration!=home.pathGeneration||!home.connected||!"connected".equals(home.phase)||!"passed".equals(home.pathProof)
                        ||!"multihop".equals(home.logicalMode)||!record.entryID.equals(home.activeEntryId)||!record.exitID.equals(home.activeExitId)
                        ||!record.exitID.equals(home.activeNodeId)||!record.entryMode.equals(home.activeEntryMode)||!record.exitMode.equals(home.runtimeMode)
                        ||!home.activeExternalId.isEmpty()||AndroidHomeStateStore.emergencyDisconnectPending(context)
                        ||!record.preferences.equals(selectionPreferences(context)))return false;
                JSONObject receipt=new JSONObject().put("schema",1).put("entry_id",record.entryID).put("exit_id",record.exitID)
                        .put("path_sha256",record.pathSHA).put("selected_execution",selected).put("server_identity_pins",canonicalPins);
                AndroidPrivateFileStore.write(new File(context.getApplicationContext().getFilesDir(),MULTIHOP_LAST_FILE),receipt.toString().getBytes(StandardCharsets.UTF_8),MAX_LAST);
                return true;
            }
        }catch(Exception unavailable){return false;}
    }

    private static AndroidMultihopRuntime.StartupCapture lastMultihop(Context context,String selectedID,byte[] selectedBytes,
                                                                    AndroidNodeStore.Node entry,byte[] entryBytes,AndroidNodeStore.Node exit,byte[] exitBytes,
                                                                    String entryMode,String exitMode,String requested)throws Exception{
        try{
            JSONObject receipt=lastObject(context,MULTIHOP_LAST_FILE,"entry_id","exit_id","path_sha256","selected_execution","server_identity_pins");
            if(!entry.id.equals(receipt.getString("entry_id"))||!exit.id.equals(receipt.getString("exit_id"))
                    ||!multihopPathIdentity(selectedID,selectedBytes,entry.id,entryBytes,exit.id,exitBytes,entryMode,exitMode,requested).equals(receipt.getString("path_sha256")))
                throw new IllegalArgumentException("The saved Last graph no longer matches its complete private sources.");
            String selected=receipt.getString("selected_execution"),pins=receipt.getString("server_identity_pins");
            io.nekohasekai.libbox.Libbox.routerValidatePrivateNodeJSON(pins);
            return AndroidMultihopRuntime.startupCapture(entry,exit,exitMode,requested,entryMode,selected,pins,entryBytes,exitBytes);
        }catch(Exception missing){throw new IllegalStateException("Startup Last has no matching proved multihop execution. Choose Connect to run Compare both for this saved path.");}
    }

    private static String multihopPathIdentity(String selectedID,byte[] selectedBytes,String entryID,byte[] entryBytes,String exitID,byte[] exitBytes,
                                               String entryMode,String exitMode,String requested)throws Exception{
        JSONObject selected=new JSONObject(AndroidTorProfile.strictText(selectedBytes)),entry=new JSONObject(AndroidTorProfile.strictText(entryBytes)),exit=new JSONObject(AndroidTorProfile.strictText(exitBytes));
        AndroidNodeStore.validateBundle(selected);AndroidNodeStore.validateBundle(entry);AndroidNodeStore.validateBundle(exit);
        JSONObject identity=new JSONObject().put("selected_id",selectedID).put("selected_sha256",profileIdentity(selected))
                .put("entry_id",entryID).put("entry_sha256",profileIdentity(entry)).put("exit_id",exitID).put("exit_sha256",profileIdentity(exit))
                .put("entry_mode",entryMode).put("exit_mode",exitMode).put("execution",requested);
        return AndroidTorProfile.digest(canonical(identity).getBytes(StandardCharsets.UTF_8));
    }

    /** Immutable, secret-free record prepared without native/Home locks. The
     * private stores have their own mutation locks and must never be read while
     * holding the runtime adoption transaction. This choice is historical;
     * it is neither current path proof nor a cached measurement. */
    static final class ExternalLast {
        private final String entryID,exitID,protocol,entryMode,record;
        private final Map<String,Object> preferences;
        private ExternalLast(String entryID,AndroidStandardExitStore.Entry exit,String entryMode,JSONObject record,Map<String,Object> preferences){
            this.entryID=entryID;exitID=exit.id;protocol=exit.protocol;this.entryMode=entryMode;this.record=record.toString();
            this.preferences=Collections.unmodifiableMap(new LinkedHashMap<>(preferences));
        }
    }

    static ExternalLast prepareExternalExecution(Context context,File entryFile,AndroidStandardExitStore.Entry capturedExit,
                                       String entryMode,String requested,String selected,String entryDigest){
        try{
            if(AndroidMTUMeasurementGate.held()||entryFile==null||capturedExit==null||!AndroidTorProfile.isTor(capturedExit.protocol)&&!AndroidExternalPolicy.supports(capturedExit.protocol)
                    ||!Arrays.asList("local","server").contains(selected)||!Arrays.asList("local","server","auto").contains(requested)
                    ||!"auto".equals(requested)&&!requested.equals(selected))return null;
            Map<String,Object> preferences=selectionPreferences(context);
            SharedPreferences prefs=prefs(context);
            if(!"external".equals(prefs.getString("selected_kind","router-vpn"))||!capturedExit.id.equals(prefs.getString("selected_id","")))return null;
            AndroidNodeStore nodes=new AndroidNodeStore(context);AndroidStandardExitStore exits=new AndroidStandardExitStore(context);
            AndroidConnectionProfileStore.ExternalSelection path=new AndroidConnectionProfileStore(context,nodes,exits).currentExternalPath(capturedExit.id);
            if(path.entry==null||path.ordinaryEntry!=null||!path.entryMode.equals(entryMode)||!path.execution.equals(requested)
                    ||!entryFile.getCanonicalFile().equals(path.entry.file.getCanonicalFile())
                    ||!AndroidStandardExitStore.snapshot(capturedExit).equals(AndroidStandardExitStore.snapshot(path.exit)))return null;
            byte[] entry=AndroidPrivateFileStore.read(entryFile,AndroidNodeStore.MAX_BUNDLE);
            if(entryDigest==null||!entryDigest.equals(AndroidTorProfile.digest(entry)))return null;
            JSONObject record=new JSONObject().put("schema",1).put("entry_id",path.entry.id).put("exit_id",capturedExit.id)
                    .put("path_sha256",externalPathIdentity(path.entry.id,entry,capturedExit,entryMode,requested)).put("selected_execution",selected);
            if(!preferences.equals(selectionPreferences(context)))return null;
            return new ExternalLast(path.entry.id,capturedExit,entryMode,record,preferences);
        }catch(Exception unavailable){return null;}
    }

    /** Called only inside the exact runtime's Connected adoption. Temporary and
     * restored paths never prepare a record. No store or native call can wait
     * under this Home lock; Disconnect cannot bless an earlier owner. */
    static boolean recordExternalExecution(Context context,ExternalLast record,AndroidHomeStateStore.Snapshot capturedHome){
        try{
            if(record==null)return false;
            synchronized(AndroidHomeStateStore.class){
                AndroidHomeStateStore.Snapshot home=AndroidHomeStateStore.snapshot(context);
                if(capturedHome==null||capturedHome.sessionId.isEmpty()||!capturedHome.sessionId.equals(home.sessionId)
                        ||capturedHome.pathGeneration!=home.pathGeneration||!home.connected||!"connected".equals(home.phase)||!"passed".equals(home.pathProof)
                        ||!"external".equals(home.logicalMode)||!record.exitID.equals(home.activeExternalId)||!record.protocol.equals(home.activeExternalProtocol)
                        ||!record.entryID.equals(home.activeEntryId)||!record.entryMode.equals(home.activeEntryMode)
                        ||AndroidHomeStateStore.emergencyDisconnectPending(context)||AndroidHomeStateStore.actualExitForCurrentSession(context).isEmpty()
                        ||!record.preferences.equals(selectionPreferences(context)))return false;
                AndroidPrivateFileStore.write(new File(context.getApplicationContext().getFilesDir(),EXTERNAL_LAST_FILE),record.record.getBytes(StandardCharsets.UTF_8),MAX_LAST);
                return true;
            }
        }catch(Exception unavailable){return false;}
    }

    private static String lastExternalExecution(Context context,String entryID,byte[] entry,AndroidStandardExitStore.Entry exit,String mode,String requested){
        try{
            JSONObject saved=lastObject(context,EXTERNAL_LAST_FILE,"entry_id","exit_id","path_sha256","selected_execution");
            String selected=saved.getString("selected_execution");
            if(!entryID.equals(saved.getString("entry_id"))||!exit.id.equals(saved.getString("exit_id"))
                    ||!externalPathIdentity(entryID,entry,exit,mode,requested).equals(saved.getString("path_sha256"))
                    ||!Arrays.asList("local","server").contains(selected))return "";
            return selected;
        }catch(Exception absentOrStale){return "";}
    }

    private static String externalPathIdentity(String entryID,byte[] entry,AndroidStandardExitStore.Entry exit,String mode,String requested)throws Exception{
        JSONObject bundle=new JSONObject(AndroidTorProfile.strictText(entry));AndroidNodeStore.validateBundle(bundle);
        JSONObject external=new JSONObject(AndroidStandardExitStore.snapshot(exit));
        external.remove("startup_mode");external.remove("auto_connect");
        JSONObject identity=new JSONObject().put("entry_id",entryID).put("entry_sha256",profileIdentity(bundle))
                .put("exit",external).put("entry_mode",mode).put("execution",requested);
        return AndroidTorProfile.digest(canonical(identity).getBytes(StandardCharsets.UTF_8));
    }

    private static String lastRaw(Context context,String nodeID,JSONObject bundle){
        try{
            JSONObject saved=lastObject(context,LAST_FILE,"node_id","profile_sha256","raw_id");
            String raw=saved.getString("raw_id");
            if(!nodeID.equals(saved.getString("node_id"))
                    ||!profileIdentity(bundle).equals(saved.getString("profile_sha256"))||!raw.matches("[a-z0-9][a-z0-9-]{0,95}"))return "";
            return raw;
        }catch(Exception absentOrStale){return "";}
    }

    private static JSONObject lastObject(Context context,String name,String...strings)throws Exception{
        String raw=AndroidTorProfile.strictText(AndroidPrivateFileStore.read(new File(context.getApplicationContext().getFilesDir(),name),MAX_LAST));
        // JSONObject otherwise collapses duplicate keys and coerces scalar
        // types. Use the same raw parser as the private node store first.
        io.nekohasekai.libbox.Libbox.routerValidatePrivateNodeJSON(raw);
        JSONObject object=new JSONObject(raw);Object schema=object.opt("schema");
        if(object.length()!=strings.length+1||!(schema instanceof Integer||schema instanceof Long)||((Number)schema).longValue()!=1)
            throw new IllegalArgumentException("Invalid historical connection receipt schema.");
        for(String key:strings)if(!(object.opt(key) instanceof String))throw new IllegalArgumentException("Historical connection receipt requires exact text fields.");
        return object;
    }

    private static String profileIdentity(JSONObject source)throws Exception {
        JSONObject copy=new JSONObject(source.toString());
        // Startup controls choose when to reconnect, not how a raw path runs.
        // All actual node credentials, generated graphs and path policy remain
        // in the digest. Direct statistics are stored in a separate file.
        JSONObject profile=AndroidProfileSelection.selectedRouterProfile(copy);
        if(profile==null)throw new IllegalArgumentException("Missing selected Router profile.");
        profile.remove("startup_mode");profile.remove("auto_connect");
        byte[] bytes=MessageDigest.getInstance("SHA-256").digest(canonical(copy).getBytes(StandardCharsets.UTF_8));
        StringBuilder out=new StringBuilder(64);for(byte value:bytes)out.append(String.format(Locale.ROOT,"%02x",value&255));return out.toString();
    }

    private static String canonical(Object value)throws Exception {
        if(value instanceof JSONObject){JSONObject object=(JSONObject)value;List<String> keys=new ArrayList<>();for(java.util.Iterator<String> it=object.keys();it.hasNext();)keys.add(it.next());Collections.sort(keys);StringBuilder out=new StringBuilder("{");for(String key:keys){if(out.length()>1)out.append(',');out.append(JSONObject.quote(key)).append(':').append(canonical(object.get(key)));}return out.append('}').toString();}
        if(value instanceof JSONArray){JSONArray array=(JSONArray)value;StringBuilder out=new StringBuilder("[");for(int i=0;i<array.length();i++){if(i>0)out.append(',');out.append(canonical(array.get(i)));}return out.append(']').toString();}
        if(value instanceof String)return JSONObject.quote((String)value);
        return String.valueOf(value);
    }

    private static Map<String,Object> selectionPreferences(Context context){
        return AndroidConnectionSelection.preferences(context);
    }

    private static AndroidNodeStore.Node requiredNode(AndroidNodeStore nodes,String id)throws Exception{
        if(id==null||id.isEmpty())throw new IllegalStateException("A saved startup node is missing.");
        for(AndroidNodeStore.Node node:nodes.list())if(id.equals(node.id))return node;
        throw new IllegalStateException("A saved startup node is missing or invalid.");
    }

    private static void requireNoVPN(Context context){
        ConnectivityManager connectivity=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if(connectivity==null)throw new IllegalStateException("Android VPN ownership is unavailable; startup remains disconnected.");
        Network active=connectivity.getActiveNetwork();
        if(active!=null){NetworkCapabilities caps=connectivity.getNetworkCapabilities(active);if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IllegalStateException("An existing VPN owns the active network; automatic startup will not replace it.");}
        Network[] networks=connectivity.getAllNetworks();
        if(networks==null)throw new IllegalStateException("Android network ownership is unavailable.");
        for(Network network:networks){NetworkCapabilities caps=connectivity.getNetworkCapabilities(network);if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))throw new IllegalStateException("An existing or changing VPN network prevents automatic startup.");}
    }

    private static SharedPreferences prefs(Context context){return context.getApplicationContext().getSharedPreferences(PREFS,Context.MODE_PRIVATE);}
    private AndroidStartupPolicy(){}
}

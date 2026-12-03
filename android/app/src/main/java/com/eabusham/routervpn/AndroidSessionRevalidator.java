package com.eabusham.routervpn;

import android.content.Context;

import java.io.File;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Revalidates frozen session identity after the non-VPN Internet network changes. */
final class AndroidSessionRevalidator {
    private final Context context;
    private final AndroidRuntimeRegistry engines;
    private final AndroidUnderlyingNetworkMonitor monitor;
    private final ExecutorService executor=Executors.newSingleThreadExecutor();
    // Captured beside Home state so another network change cannot race proof adoption.
    private long networkRevision;

    AndroidSessionRevalidator(Context context,AndroidRuntimeRegistry engines){
        this.context=context.getApplicationContext();this.engines=engines;this.monitor=new AndroidUnderlyingNetworkMonitor(this.context);
    }

    void start(){
        monitor.start(() -> {
            synchronized (AndroidHomeStateStore.class) {
                networkRevision++;
                AndroidHomeStateStore.Snapshot observed = AndroidHomeStateStore.snapshot(context);
                if (observed.connected && "passed".equals(observed.pathProof))
                    executor.execute(() -> revalidate(observed));
            }
        });
    }

    private void revalidate(AndroidHomeStateStore.Snapshot observed){
        if("node-chain".equals(observed.logicalMode)){
            // An ordered graph owns every dependency on the original physical network.
            engines.nodeChain.networkChanged(observed);return;
        }
        // Libbox can own a logical WG/AWG base. Only the original raw backend
        // performs its own teardown, restart and private/DNS/public revalidation.
        if ("raw-tunnel".equals(observed.logicalMode) || engines.orchestrator.rawRevalidates(observed)) return;
        AndroidHomeStateStore.Snapshot token=AndroidHomeStateStore.beginPathRevalidation(
                context, observed,
                "Underlying network changed; re-proving the frozen AI-Board-VPN session before keeping Connected.");
        if(token==null)return;
        try {
            Thread.sleep(650L);
            final AndroidHomeStateStore.Snapshot current;
            final long revision;
            synchronized (AndroidHomeStateStore.class) {
                if (!AndroidHomeStateStore.pendingRevalidation(context, token)) return;
                current = AndroidHomeStateStore.snapshot(context);
                revision = networkRevision;
            }
            boolean externalGraph = "external".equals(current.logicalMode);
            AndroidPathProbe.PairedExit paired = null;
            String external = null;
            if (externalGraph) external = proveExternal(current);
            else if ("multihop".equals(current.logicalMode)) paired = engines.multihop.reproveExit(current);
            else {
                File bundle = current.activeNodeId.isEmpty() ? context.getFileStreamPath(AndroidNodeStore.ACTIVE_BUNDLE)
                        : new AndroidNodeStore(context).file(current.activeNodeId);
                paired = engines.orchestrator.reproveEmbedded(bundle, current);
            }
            synchronized (AndroidHomeStateStore.class) {
                if (revision != networkRevision)
                    throw new IllegalStateException("The physical network changed during its selected-path proof.");
                boolean adopted = externalGraph ? AndroidHomeStateStore.completePathRevalidation(context, token, external)
                        : AndroidHomeStateStore.completePairedRevalidation(context, token, paired);
                if (!adopted)
                    throw new IllegalStateException("The selected path or observed exit changed before proof adoption.");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            failClosedOwnedRuntime(token, interrupted);
        } catch (Throwable error) {
            failClosedOwnedRuntime(token, error);
        }
    }

    private String proveExternal(AndroidHomeStateStore.Snapshot current) throws Exception {
        if (AndroidTorProfile.isTor(current.activeExternalProtocol))
            return engines.standardExit.capturedTorExit(current);
        if (current.expectedExternalIp.isEmpty() || !AndroidExternalPolicy.supports(current.activeExternalProtocol))
            throw new IllegalStateException("External session has no captured native proof target.");
        return engines.standardExit.capturedExternalExit(current);
    }

    private void failClosedOwnedRuntime(AndroidHomeStateStore.Snapshot token, Throwable error) {
        String message = "Network-change revalidation failed closed: " + safe(error);
        try {
            boolean released;
            if ("multihop".equals(token.logicalMode)) released = engines.multihop.failClosedForRevalidation(token);
            else if ("external".equals(token.logicalMode)) released = engines.standardExit.failClosedForRevalidation(token);
            else released = engines.orchestrator.failClosedForRevalidation(token);
            if (released) AndroidHomeStateStore.failRevalidation(context, token, message, true);
        } catch (Throwable cleanupError) {
            AndroidHomeStateStore.failRevalidation(context, token, message + "; owner cleanup failed: " + safe(cleanupError), false);
        }
    }

    private static String safe(Throwable e){String value=e==null?"":e.getMessage();return value==null||value.trim().isEmpty()?"session proof failed":value.replace('\n',' ').replace('\r',' ').trim();}
}

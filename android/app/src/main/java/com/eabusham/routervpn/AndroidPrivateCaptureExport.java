package com.eabusham.routervpn;

import android.content.Context;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;

import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Explicit user-selected export of one original private imported source. */
final class AndroidPrivateCaptureExport {
    static final class Prepared implements AutoCloseable {
        private final AndroidStandardExitStore owner;
        private final String id, snapshot;
        private final long generation;
        private byte[] payload;

        private Prepared(AndroidStandardExitStore owner, String id, String snapshot,
                         long generation, byte[] payload) {
            this.owner = owner;
            this.id = id;
            this.snapshot = snapshot;
            this.generation = generation;
            this.payload = payload;
        }

        private synchronized byte[] take(AndroidStandardExitStore store) {
            if (owner != store || payload == null) {
                throw new IllegalStateException("Reopen the original node before exporting its private capture.");
            }
            byte[] original = payload;
            payload = null;
            return original;
        }

        @Override public synchronized void close() {
            if (payload != null) {
                Arrays.fill(payload, (byte) 0);
                payload = null;
            }
        }
    }

    /** A menu preview only; preparation repeats the complete native admission. */
    static boolean eligible(AndroidStandardExitStore.Entry entry) {
        try {
            if (entry == null || !entry.wasPersisted || !"shadowsocks".equals(entry.protocol)) return false;
            AndroidNodeStore.ChainSource.requireImported(entry);
            AndroidNumericAddress.parse(entry.server);
            return true;
        } catch (Exception unavailable) {
            return false;
        }
    }

    static Prepared prepare(Context context, AndroidStandardExitStore store,
                            AndroidNodeStore nodes, AndroidStandardExitStore.Entry selected) throws Exception {
        if (!eligible(selected) || AndroidVpnMutationGuard.isBusy(context)) {
            throw new IllegalStateException("Disconnect and open a saved literal Shadowsocks 2022 node with Start Layer Off.");
        }
        long generation = AndroidStandardExitStore.publicationGeneration();
        // Store mutators take the instance monitor before STORE_LOCK. Keep the
        // same order when publishOrdered calls the reentrant snapshot method.
        synchronized (store) {
            return AndroidStandardExitStore.publishOrdered(generation, () -> {
                String snapshot = AndroidStandardExitStore.snapshot(selected);
                if (snapshot.isEmpty() || !snapshot.equals(store.storedSnapshot(selected.id))) {
                    throw new IllegalStateException("The saved node changed. Reopen it before exporting.");
                }
                AndroidNodeStore.ChainSource member = nodes.candidateSource(selected.id, selected);
                AndroidNodeChainCapture.requireLiteralImportedSS(member);
                AndroidExternalPolicy.Captured original = AndroidExternalPolicy.captureImportedEntry(member.external());
                String admitted = io.nekohasekai.libbox.Libbox.routerNodeChainImportedMemberInput(original.source, original.capture);
                if (admitted == null || admitted.isEmpty()) {
                    throw new IllegalStateException("The original imported source could not be captured.");
                }
                byte[] payload = (new JSONObject().put("config", original.source).put("capture", original.capture)
                        .toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
                if (payload.length == 0 || payload.length > AndroidStandardExitStore.MAX_STORE) {
                    Arrays.fill(payload, (byte) 0);
                    throw new IllegalStateException("The private capture exceeds its file size limit.");
                }
                return new Prepared(store, selected.id, snapshot, generation, payload);
            });
        }
    }

    private static final class OriginalDocument implements AutoCloseable {
        private final ParcelFileDescriptor descriptor;
        private boolean retained = true;

        OriginalDocument(ParcelFileDescriptor descriptor) { this.descriptor = descriptor; }

        void write(byte[] payload) throws Exception {
            if (!retained) throw new IOException("The selected document was already closed.");
            ParcelFileDescriptor.AutoCloseOutputStream stream = new ParcelFileDescriptor.AutoCloseOutputStream(descriptor);
            retained = false; // Exactly this stream now owns the original descriptor's Close.
            try (ParcelFileDescriptor.AutoCloseOutputStream original = stream) {
                original.write(payload);
                original.flush();
                StructStat written = Os.fstat(descriptor.getFileDescriptor());
                if (!OsConstants.S_ISREG(written.st_mode) || written.st_size != payload.length) {
                    throw new IOException("The original private document was not saved completely.");
                }
            }
        }

        @Override public void close() throws IOException {
            if (retained) {
                retained = false;
                descriptor.close();
            }
        }
    }

    /** Run on a worker after ACTION_CREATE_DOCUMENT returns its one new URI. */
    static void save(Context context, AndroidStandardExitStore store, Prepared capture, Uri uri) throws Exception {
        if (capture == null || uri == null || !"content".equals(uri.getScheme())
                || !DocumentsContract.isDocumentUri(context, uri)) {
            throw new IllegalStateException("Choose a new local document for this private capture.");
        }
        byte[] payload = capture.take(store);
        boolean complete = false;
        boolean originalEmptyDocument = false;
        try {
            // Do not truncate before validating the descriptor supplied for the
            // new document. A nonempty/replaced target is never overwritten.
            ParcelFileDescriptor descriptor = context.getContentResolver().openFileDescriptor(uri, "rw");
            if (descriptor == null) throw new IOException("The selected document could not be opened.");
            try (OriginalDocument document = new OriginalDocument(descriptor)) {
                StructStat stat = Os.fstat(descriptor.getFileDescriptor());
                if (!OsConstants.S_ISREG(stat.st_mode) || stat.st_size != 0
                        || Os.lseek(descriptor.getFileDescriptor(), 0, OsConstants.SEEK_CUR) != 0) {
                    throw new IOException("Choose a new empty local document.");
                }
                originalEmptyDocument = true;
                synchronized (store) {
                    AndroidStandardExitStore.publishOrdered(capture.generation, () -> {
                        if (capture.owner != store || !capture.snapshot.equals(store.storedSnapshot(capture.id))
                                || AndroidVpnMutationGuard.isBusy(context)) {
                            throw new IllegalStateException("The original node or connection state changed while choosing the file.");
                        }
                        // Publication, including the original stream's Close,
                        // finishes before any saved-source writer can proceed.
                        document.write(payload);
                        return null;
                    });
                }
            }
            complete = true;
        } finally {
            Arrays.fill(payload, (byte) 0);
            capture.close();
            if (!complete && originalEmptyDocument) {
                boolean removed = false;
                try { removed = DocumentsContract.deleteDocument(context.getContentResolver(), uri); }
                catch (Exception ignored) { /* Report incomplete cleanup without provider/private details. */ }
                if (!removed) {
                    throw new IOException("The private capture was not saved completely. Remove the unfinished document from the selected location.");
                }
            }
        }
    }

    private AndroidPrivateCaptureExport() {}
}

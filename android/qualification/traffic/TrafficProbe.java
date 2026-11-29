package com.eabusham.routervpn.traffic;

import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import android.os.Bundle;
import android.os.Process;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;

/** Qualification-only ordinary application. It has no VPN service, protection
 * permission, shared UID, socket binding or alternate connection API. */
public final class TrafficProbe extends Instrumentation {
    private Bundle arguments;

    @Override public void onCreate(Bundle values) {
        super.onCreate(values);
        arguments = values;
        start();
    }

    private static String sha(byte[] value) throws Exception {
        StringBuilder result = new StringBuilder();
        for (byte part : MessageDigest.getInstance("SHA-256").digest(value))
            result.append(String.format(Locale.ROOT, "%02x", part & 255));
        return result.toString();
    }

    private void requireNetwork(long expected) {
        if (expected == 0) return;
        ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
        Network network = manager.getActiveNetwork();
        NetworkCapabilities capabilities = network == null ? null : manager.getNetworkCapabilities(network);
        if (network == null || network.getNetworkHandle() != expected || capabilities == null
                || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IllegalStateException("The ordinary application lost the original VPN network.");
    }

    private static String failureClass(Throwable failure) {
        switch (failure.getClass().getName()) {
            case "java.net.UnknownHostException": return "UnknownHostException";
            case "android.system.GaiException": case "libcore.io.GaiException": return "GaiException";
            case "android.system.ErrnoException": return "ErrnoException";
            case "java.net.SocketException": return "SocketException";
            case "java.net.SocketTimeoutException": return "SocketTimeoutException";
            case "java.lang.SecurityException": return "SecurityException";
            case "java.lang.IllegalArgumentException": return "IllegalArgumentException";
            case "java.lang.IllegalStateException": return "IllegalStateException";
            case "java.io.IOException": return "IOException";
            default: return "other";
        }
    }

    private JSONObject failureDiagnostic(Throwable failure) throws Exception {
        JSONObject detail = new JSONObject();
        JSONArray causes = new JSONArray();
        for (Throwable cause = failure; cause != null && causes.length() < 6; cause = cause.getCause()) {
            JSONObject item = new JSONObject().put("class", failureClass(cause));
            // GaiException is hidden from the public Android SDK. Read only its
            // fixed EAI token; do not reflect on it or retain exception messages.
            if ("GaiException".equals(failureClass(cause))) {
                String message = cause.getMessage();
                if (message != null && message.length() <= 1024) {
                    java.util.regex.Matcher token = java.util.regex.Pattern.compile(
                            "\\bEAI_(?:ADDRFAMILY|AGAIN|BADFLAGS|FAIL|FAMILY|MEMORY|NODATA|NONAME|SERVICE|SOCKTYPE|SYSTEM|BADHINTS|PROTOCOL|OVERFLOW)\\b").matcher(message);
                    if (token.find()) item.put("eai", token.group());
                }
            }
            if (cause instanceof android.system.ErrnoException)
                item.put("errno", ((android.system.ErrnoException)cause).errno);
            causes.put(item);
            if (cause.getCause() == cause) break;
        }
        detail.put("causes", causes);
        try {
            ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
            Network active = manager.getActiveNetwork(), bound = manager.getBoundNetworkForProcess();
            detail.put("active_network", active == null ? 0 : active.getNetworkHandle())
                    .put("bound_network", bound == null ? 0 : bound.getNetworkHandle());
            NetworkCapabilities capabilities = active == null ? null : manager.getNetworkCapabilities(active);
            detail.put("vpn", capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN));
            LinkProperties links = active == null ? null : manager.getLinkProperties(active);
            if (links != null) {
                String name = links.getInterfaceName();
                detail.put("interface", name != null && name.matches("[A-Za-z0-9_.-]{1,32}") ? name : "unavailable")
                        .put("mtu", links.getMtu()).put("private_dns_active", links.isPrivateDnsActive())
                        .put("private_dns_named", links.getPrivateDnsServerName() != null);
                JSONArray dns = new JSONArray(), addresses = new JSONArray();
                for (InetAddress address : links.getDnsServers()) {
                    if (dns.length() == 16) break;
                    dns.put(address.getHostAddress());
                }
                for (android.net.LinkAddress address : links.getLinkAddresses()) {
                    if (addresses.length() == 16) break;
                    addresses.put(address.getAddress().getHostAddress()+"/"+address.getPrefixLength());
                }
                detail.put("dns", dns).put("addresses", addresses);
            }
        } catch (Throwable unavailable) {
            detail.put("network_readback_failure", failureClass(unavailable));
        }
        return detail;
    }

    @Override public void onStart() {
        JSONObject result = new JSONObject();
        Socket socket = null;
        boolean passed = false;
        boolean socketConnected = false;
        String stage = "fixture";
        long started = android.os.SystemClock.elapsedRealtime();
        try {
            JSONObject fixture = new JSONObject(new String(Base64.decode(arguments.getString("fixture"), Base64.NO_WRAP), StandardCharsets.UTF_8));
            String run = fixture.getString("run_id"), phase = fixture.getString("phase"), kind = fixture.getString("kind");
            String privateAddress = fixture.getString("private_address"), payload = fixture.getString("payload_sha256");
            int port = fixture.getInt("port"), expectedUid = fixture.getInt("uid");
            boolean expected = fixture.getBoolean("expected");
            long network = fixture.getLong("network");
            if (fixture.getInt("schema") != 1 || fixture.length() != 10 || !run.matches("[0-9a-f]{32}")
                    || !phase.matches("before|strict-refused|connected|loss|disconnected|restored")
                    || !kind.matches("control|private") || !payload.matches("[0-9a-f]{64}")
                    || !privateAddress.matches("10\\.253\\.(24[0-9]|25[0-4])\\.1")
                    || port < 1024 || port > 65535 || expectedUid != Process.myUid()
                    || !Process.isApplicationUid(Process.myUid()))
                throw new IllegalArgumentException("Invalid ordinary application probe.");
            result.put("schema", 1).put("run_id", run).put("phase", phase).put("kind", kind)
                    .put("uid", Process.myUid()).put("pid", Process.myPid()).put("network", network);
            stage = "network";
            requireNetwork(network);
            String target = "control".equals(kind) ? "10.0.2.2" : privateAddress;
            boolean dns = "private".equals(kind) && "connected".equals(phase);
            String hostname = dns ? run + ".app.desktop-smoke.invalid" : target;
            stage = "dns";
            InetAddress[] addresses = InetAddress.getAllByName(hostname);
            if (addresses.length == 0) throw new IllegalStateException("The original probe has no destination.");
            for (InetAddress address : addresses)
                if (!target.equals(address.getHostAddress())) throw new IllegalStateException("The ordinary application's selected DNS changed the peer.");
            result.put("dns_nonce", dns);
            socket = new Socket();
            boolean received = false;
            try {
                stage = "connect";
                socket.connect(new InetSocketAddress(addresses[0], port), 4000);
                socketConnected = true;
                socket.setSoTimeout(4000);
                stage = "response";
                String path = ("control".equals(kind) ? "/control/" : "/desktop-connect/") + run;
                byte[] request = ("GET " + path + " HTTP/1.1\r\nHost: " + hostname + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
                socket.getOutputStream().write(request);
                socket.getOutputStream().flush();
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                byte[] block = new byte[4096];
                int count;
                while ((count = socket.getInputStream().read(block)) != -1) {
                    if (bytes.size() + count > 65536) throw new IllegalStateException("The original response exceeded its bound.");
                    bytes.write(block, 0, count);
                }
                byte[] raw = bytes.toByteArray();
                int split = -1;
                for (int i = 0; i + 3 < raw.length; i++)
                    if (raw[i] == 13 && raw[i+1] == 10 && raw[i+2] == 13 && raw[i+3] == 10) { split = i+4; break; }
                String responseSHA = split < 0 ? "" : sha(Arrays.copyOfRange(raw, split, raw.length));
                if (split < 0 || !new String(raw, 0, split, StandardCharsets.US_ASCII).matches("(?s)HTTP/1\\.[01] 200 [^\\r\\n]*\\r\\n.*")
                        || !payload.equals(responseSHA))
                    throw new IllegalStateException("The ordinary application received another response.");
                result.put("response_sha256", responseSHA);
                received = true;
            } catch (IOException denied) {
                result.put("network_error", denied.getClass().getSimpleName());
            }
            stage = "verification";
            requireNetwork(network);
            result.put("received", received);
            if (received != expected) throw new IllegalStateException("The ordinary application traffic did not match the original phase.");
            // With the VPN absent there is no virtual TCP acceptor. A native
            // connection here would itself escape the retained OS lockdown.
            if (!expected && "disconnected".equals(phase) && socketConnected)
                throw new IllegalStateException("The ordinary application connected outside OS lockdown.");
            passed = true;
        } catch (Throwable failure) {
            try { result.put("failure", failureClass(failure)).put("failure_stage", stage)
                    .put("elapsed_ms", android.os.SystemClock.elapsedRealtime()-started)
                    .put("failure_diagnostic", failureDiagnostic(failure)); } catch (Exception ignored) { }
        } finally {
            try {
                if (socket != null) socket.close();
                boolean closed = socket != null && socket.isClosed();
                result.put("socket_closed", closed).put("socket_connected", socketConnected)
                        .put("status", passed && closed ? "passed" : "failed");
                Bundle output = new Bundle();
                output.putString("routervpn_probe", Base64.encodeToString(result.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
                finish(-1, output);
            } catch (Throwable failure) {
                finish(0, new Bundle());
            }
        }
    }
}

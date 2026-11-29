package com.eabusham.routervpn.traffic;

import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.Process;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.util.Base64;
import org.json.JSONObject;
import org.json.JSONArray;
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

    private Network requireNetwork(long expected) {
        if (expected == 0) return null;
        ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
        Network network = manager.getActiveNetwork();
        NetworkCapabilities capabilities = network == null ? null : manager.getNetworkCapabilities(network);
        if (network == null || network.getNetworkHandle() != expected || capabilities == null
                || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
            throw new IllegalStateException("The ordinary application lost the original VPN network.");
        return network;
    }

    private static String failureClass(Throwable failure) {
        switch (failure.getClass().getName()) {
            case "java.net.UnknownHostException": return "UnknownHostException";
            case "java.net.SocketException": return "SocketException";
            case "java.net.SocketTimeoutException": return "SocketTimeoutException";
            case "java.io.IOException": return "IOException";
            case "java.lang.IllegalStateException": return "IllegalStateException";
            case "java.lang.IllegalArgumentException": return "IllegalArgumentException";
            case "java.lang.SecurityException": return "SecurityException";
            case "android.system.GaiException": case "libcore.io.GaiException": return "GaiException";
            case "android.system.ErrnoException": return "ErrnoException";
            default: return "Other";
        }
    }

    private static JSONArray failureChain(Throwable failure) throws Exception {
        JSONArray chain = new JSONArray();
        for (int depth = 0; failure != null && depth < 4; depth++, failure = failure.getCause()) {
            String category = failureClass(failure);
            JSONObject item = new JSONObject().put("class", category);
            if (failure instanceof ErrnoException) item.put("errno", ((ErrnoException)failure).errno);
            if ("GaiException".equals(category)) {
                // GaiException is hidden in the public SDK. Read no hidden
                // field and publish only an allowlisted standard error token.
                String message = failure.getMessage();
                if (message != null && message.length() <= 512)
                    for (String name : new String[] { "EAI_ADDRFAMILY", "EAI_AGAIN", "EAI_BADFLAGS", "EAI_FAIL", "EAI_FAMILY",
                            "EAI_MEMORY", "EAI_NODATA", "EAI_NONAME", "EAI_SERVICE", "EAI_SOCKTYPE",
                            "EAI_SYSTEM", "EAI_BADHINTS", "EAI_PROTOCOL", "EAI_OVERFLOW" })
                        if (message.startsWith("android_getaddrinfo failed: " + name + " (")) item.put("gai_name", name);
            }
            chain.put(item);
        }
        return chain;
    }

    private JSONObject dnsObservation(Network original, LinkProperties links, LinkProperties baseline) throws Exception {
        ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
        Network active = manager.getActiveNetwork();
        Network bound = manager.getBoundNetworkForProcess();
        NetworkCapabilities capabilities = manager.getNetworkCapabilities(original);
        JSONObject value = new JSONObject().put("active_original", original.equals(active))
                .put("process_bound", bound != null).put("bound_original", original.equals(bound))
                .put("capabilities_present", capabilities != null).put("links_present", links != null);
        if (capabilities != null) value.put("vpn", capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN))
                .put("internet", capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
                .put("validated", capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
                .put("not_restricted", capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED));
        if (links != null) {
            int ipv4 = 0, ipv6 = 0;
            for (InetAddress server : links.getDnsServers()) {
                if (server.getAddress().length == 4) ipv4++;
                if (server.getAddress().length == 16) ipv6++;
            }
            value.put("dns_ipv4", ipv4).put("dns_ipv6", ipv6).put("private_dns", links.isPrivateDnsActive())
                    .put("private_dns_name_present", links.getPrivateDnsServerName() != null);
            if (baseline != null) value.put("dns_equal_original", links.getDnsServers().equals(baseline.getDnsServers()));
        }
        return value;
    }

    @Override public void onStart() {
        JSONObject result = new JSONObject();
        Socket socket = null;
        boolean passed = false;
        boolean socketConnected = false;
        String operation = "fixture";
        Network originalNetwork = null;
        LinkProperties originalDnsLinks = null;
        JSONObject dnsBefore = null;
        long resolutionStarted = 0;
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
            operation = "network";
            originalNetwork = requireNetwork(network);
            String target = "control".equals(kind) ? "10.0.2.2" : privateAddress;
            boolean dns = "private".equals(kind) && "connected".equals(phase);
            String hostname = dns ? run + ".app.desktop-smoke.invalid" : target;
            if (dns) {
                try {
                    ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
                    originalDnsLinks = manager.getLinkProperties(originalNetwork);
                    dnsBefore = dnsObservation(originalNetwork, originalDnsLinks, null);
                } catch (Throwable ignored) { /* Passive diagnostics never replace the original probe. */ }
            }
            operation = "inet-address";
            resolutionStarted = SystemClock.elapsedRealtime();
            InetAddress[] addresses = InetAddress.getAllByName(hostname);
            operation = "dns-result";
            if (addresses.length == 0) throw new IllegalStateException("The original probe has no destination.");
            for (InetAddress address : addresses)
                if (!target.equals(address.getHostAddress())) throw new IllegalStateException("The ordinary application's selected DNS changed the peer.");
            result.put("dns_nonce", dns);
            operation = "socket";
            socket = new Socket();
            boolean received = false;
            try {
                socket.connect(new InetSocketAddress(addresses[0], port), 4000);
                socketConnected = true;
                socket.setSoTimeout(4000);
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
            operation = "final-network";
            requireNetwork(network);
            operation = "outcome";
            result.put("received", received);
            if (received != expected) throw new IllegalStateException("The ordinary application traffic did not match the original phase.");
            // With the VPN absent there is no virtual TCP acceptor. A native
            // connection here would itself escape the retained OS lockdown.
            if (!expected && "disconnected".equals(phase) && socketConnected)
                throw new IllegalStateException("The ordinary application connected outside OS lockdown.");
            passed = true;
        } catch (Throwable failure) {
            try {
                result.put("failure", failureClass(failure)).put("failure_phase", operation)
                        .put("failure_chain", failureChain(failure));
                if ("inet-address".equals(operation)) {
                    result.put("resolve_elapsed_ms", SystemClock.elapsedRealtime() - resolutionStarted);
                    if (dnsBefore != null) result.put("dns_before", dnsBefore);
                    if (originalNetwork != null) {
                        try {
                            ConnectivityManager manager = (ConnectivityManager)getTargetContext().getSystemService(Context.CONNECTIVITY_SERVICE);
                            result.put("dns_after", dnsObservation(originalNetwork, manager.getLinkProperties(originalNetwork), originalDnsLinks));
                        } catch (Throwable unavailable) { result.put("dns_observation_failure", failureClass(unavailable)); }
                    }
                }
            } catch (Throwable ignored) { }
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

package com.eabusham.routervpn;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;

/** Proves traffic reached the selected private Router VPN node; a TUN UP state alone is not success. */
final class AndroidPathProbe {
    interface Route {
        void check() throws Exception;
        InetAddress[] resolve(String host) throws Exception;
        Socket open() throws Exception;
        void release(Socket socket);
    }
    private static final int MAX_BUNDLE = 64 * 1024 * 1024;
    private static final int MAX_RESPONSE = 16 * 1024;
    private static final String PROOF_KIND = "router-vpn-private-agent-v1";
    private static final class Failure extends Exception {
        final String phase;
        Failure(String phase,Exception cause){super("Selected-node private proof failed at "+phase+".",cause);this.phase=phase;}
    }
    /** Fixed phase and exception classes retain diagnostic cause without
     * exposing the private endpoint, profile content or socket error text. */
    static String failureSummary(Throwable failure) {
        String phase=failure instanceof Failure?((Failure)failure).phase:"native-start";
        Throwable cause=failure;
        for(int i=0;i<8&&cause!=null&&cause.getCause()!=null&&cause.getCause()!=cause;i++)cause=cause.getCause();
        String kind=cause==null?"Unknown":cause.getClass().getSimpleName();
        if(!kind.matches("[A-Za-z][A-Za-z0-9_]{0,63}"))kind="Unknown";
        return phase+"/"+kind;
    }

    static boolean prove(File privateBundle, int timeoutMillis) throws Exception {
        return prove(privateBundle, timeoutMillis, null);
    }

    /** A temporary measurement supplies its retained VPN network and socket owner. */
    static boolean prove(File privateBundle, int timeoutMillis, Route route) throws Exception {
        String phase="source";
        try {
        if (route != null) route.check();
        JSONObject bundle = load(privateBundle);
        AndroidNodeStore.validateBundle(bundle);
        JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
        String expectedNode = AndroidNodeStore.stableNodeIdentity(bundle);
        if (!expectedNode.matches("[0-9a-f]{64}")) throw new IllegalStateException("Router bundle cannot derive a valid stable node proof id.");
        String target = profile.optString("path_probe_url", "").trim();
        if (target.isEmpty()) target = "http://10.77.0.1:8787/health";
        URI uri = new URI(target);
        if (!"http".equalsIgnoreCase(uri.getScheme())) throw new IllegalStateException("Android selected-node proof currently requires the private HTTP health endpoint.");
        String host = uri.getHost();
        if (host == null || host.trim().isEmpty()) throw new IllegalStateException("Selected-node proof URL has no host.");
        phase="resolve";
        InetAddress[] addresses = route == null ? InetAddress.getAllByName(host) : route.resolve(host);
        if (addresses == null || addresses.length == 0) throw new IllegalStateException("Selected-node proof host did not resolve on its captured path.");
        InetAddress address = addresses[0];
        if (!isPrivate(address)) throw new IllegalStateException("Selected-node proof host must resolve to a private/link-local/loopback address.");
        int port = uri.getPort() > 0 ? uri.getPort() : 80;
        String path = uri.getRawPath(); if (path == null || path.isEmpty()) path = "/";
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) path += "?" + uri.getRawQuery();
        phase="socket";
        Socket owned = route == null ? new Socket() : route.open();
        try (Socket socket = owned) {
            if (route != null) route.check();
            phase="connect";
            socket.connect(new InetSocketAddress(address, port), timeoutMillis);
            socket.setSoTimeout(timeoutMillis);
            phase="request";
            OutputStream out = socket.getOutputStream();
            String request = "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\nAccept: application/json\r\n\r\n";
            out.write(request.getBytes(StandardCharsets.US_ASCII)); out.flush();
            phase="response";
            byte[] response = readLimited(socket.getInputStream(), MAX_RESPONSE);
            String text = new String(response, StandardCharsets.UTF_8);
            int split = text.indexOf("\r\n\r\n");
            if (split < 0) return false;
            String headers = text.substring(0, split);
            if (!(headers.startsWith("HTTP/1.1 200 ") || headers.startsWith("HTTP/1.0 200 "))) return false;
            phase="identity";
            JSONObject body = new JSONObject(text.substring(split + 4).trim());
            if (route != null) route.check();
            return body.optBoolean("ok", false)
                    && expectedNode.equals(body.optString("node_id", "").trim())
                    && PROOF_KIND.equals(body.optString("proof", "").trim());
        } finally { if (route != null) route.release(owned); }
        } catch(Exception failure) { throw new Failure(phase,failure); }
    }

    private static boolean isPrivate(InetAddress value) {
        if (value.isAnyLocalAddress() || value.isLoopbackAddress() || value.isLinkLocalAddress() || value.isSiteLocalAddress()) return true;
        byte[] b=value.getAddress();
        if(b.length==16) return (b[0]&0xfe)==0xfc;
        if(b.length==4){int a=b[0]&255,c=b[1]&255;return a==10||(a==172&&c>=16&&c<=31)||(a==192&&c==168)||(a==169&&c==254);}
        return false;
    }

    private static JSONObject load(File file) throws Exception {
        if(file==null||!file.isFile()||file.length()<=0||file.length()>MAX_BUNDLE) throw new IllegalStateException("Private node bundle is missing or invalid.");
        try(FileInputStream in=new FileInputStream(file)){return new JSONObject(new String(readLimited(in,MAX_BUNDLE),StandardCharsets.UTF_8));}
    }
    private static byte[] readLimited(InputStream input,int max)throws Exception{ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] b=new byte[4096];int total=0,n;while((n=input.read(b))!=-1){total+=n;if(total>max)throw new IllegalStateException("Selected-node proof response exceeded safety limit.");out.write(b,0,n);}return out.toByteArray();}
    private AndroidPathProbe() {}
}

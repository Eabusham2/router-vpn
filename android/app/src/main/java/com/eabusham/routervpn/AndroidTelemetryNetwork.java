package com.eabusham.routervpn;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Process;

import java.net.NetworkInterface;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** A retained native owner plus one exact Android Network, on every supported API. */
final class AndroidTelemetryNetwork {
    interface Check { void run() throws Exception; }
    final Network network;
    final String interfaceName;
    private final Context context;
    private final ConnectivityManager connectivity;
    private final Check owner;
    private final boolean vpn;
    private final String links, physical;

    private AndroidTelemetryNetwork(Context context, Network network, boolean vpn, Check owner) throws Exception {
        this.context=context.getApplicationContext();
        this.connectivity=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        this.network=network;this.vpn=vpn;this.owner=owner;
        LinkProperties value=connectivity.getLinkProperties(network);
        if(value==null||value.getInterfaceName()==null)throw new IllegalStateException("The captured network has no live interface.");
        interfaceName=value.getInterfaceName();links=linkIdentity(value);physical=physicalIdentity(connectivity);
        check();
    }

    static AndroidTelemetryNetwork currentVpn(Context context) throws Exception {
        AndroidRuntimeRegistry engines=AndroidRuntimeRegistry.get(context);
        ArrayList<AndroidTelemetryNetwork> candidates=new ArrayList<>();
        if("UP".equals(engines.singBox.getState()))candidates.add(LayeredVpnService.captureTelemetryNetwork());
        if("UP".equals(engines.xray.getState()))candidates.add(XrayVpnService.captureTelemetryNetwork());
        if(engines.wireGuard.getState()==com.wireguard.android.backend.Tunnel.State.UP)candidates.add(engines.wireGuard.captureTelemetryNetwork());
        if(engines.amneziaWG.getState()==org.amnezia.awg.backend.Tunnel.State.UP)candidates.add(engines.amneziaWG.captureTelemetryNetwork());
        if(candidates.size()!=1||candidates.get(0)==null)throw new IllegalStateException("The current path does not have one unambiguous retained native VPN owner.");
        return candidates.get(0);
    }

    static Network ownedVpn(Context context) {
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        Network active=cm==null?null:cm.getActiveNetwork();
        NetworkCapabilities caps=active==null?null:cm.getNetworkCapabilities(active);
        if(caps==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))return null;
        if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.R)return caps.getOwnerUid()==Process.myUid()?active:null;
        // API 24–29 has no owner UID. The live backend and its interface must
        // agree with the OS before this network can carry a private operation.
        try{return active.equals(currentVpn(context).network)?active:null;}
        catch(Exception unavailable){return null;}
    }

    static boolean vpnRemovalVerified(Context context) {
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if(cm==null)return false;
        for(Network network:cm.getAllNetworks()){
            NetworkCapabilities caps=cm.getNetworkCapabilities(network);
            if(caps==null)return false;
            if(!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            // Once an engine has stopped we cannot recover its interface from
            // it. On older Android, an unidentified VPN is still inconclusive.
            if(Build.VERSION.SDK_INT<Build.VERSION_CODES.R||caps.getOwnerUid()<0||
                    caps.getOwnerUid()==Process.myUid())return false;
        }
        return true;
    }

    static AndroidTelemetryNetwork direct(Context context) throws Exception {
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        Network active=cm==null?null:cm.getActiveNetwork();
        NetworkCapabilities caps=active==null?null:cm.getNetworkCapabilities(active);
        if(caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||AndroidVpnMutationGuard.isBusy(context))
            throw new IllegalStateException("Disconnect the VPN before measuring direct node latency; routed RTT is never saved as a direct benchmark.");
        return new AndroidTelemetryNetwork(context,active,false,()->{
            if(AndroidVpnMutationGuard.isBusy(context))throw new IllegalStateException("A VPN operation replaced the captured direct path.");
        });
    }

    static AndroidTelemetryNetwork named(Context context,String name,Check owner) throws Exception {
        if(name==null||name.isEmpty()||owner==null)throw new IllegalStateException("The native tunnel has no retained interface owner.");
        owner.run();
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        Network found=null;
        for(Network candidate:cm.getAllNetworks()){
            NetworkCapabilities caps=cm.getNetworkCapabilities(candidate);LinkProperties lp=cm.getLinkProperties(candidate);
            if(caps==null||lp==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)||!name.equals(lp.getInterfaceName()))continue;
            if(found!=null)throw new IllegalStateException("More than one VPN network claims the retained tunnel interface.");
            found=candidate;
        }
        if(found==null)throw new IllegalStateException("The retained native tunnel has no matching Android VPN network.");
        return new AndroidTelemetryNetwork(context,found,true,owner);
    }

    static AndroidTelemetryNetwork addressed(Context context,Collection<String> addresses,Check owner) throws Exception {
        if(addresses==null||addresses.isEmpty()||owner==null)throw new IllegalStateException("Native tunnel address readback is unavailable.");
        owner.run();
        Set<String> expected=new HashSet<>();
        for(String address:addresses)expected.add(literalAddressIdentity(address));
        ConnectivityManager cm=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        String found=null;
        for(Network candidate:cm.getAllNetworks()){
            NetworkCapabilities caps=cm.getNetworkCapabilities(candidate);LinkProperties lp=cm.getLinkProperties(candidate);
            if(caps==null||lp==null||!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            Set<String> actual=new HashSet<>();
            for(LinkAddress address:lp.getLinkAddresses())
                actual.add(addressIdentity(address.getAddress().getAddress(),address.getPrefixLength()));
            if(!actual.equals(expected))continue;
            if(found!=null)throw new IllegalStateException("Native tunnel addresses match more than one VPN interface.");
            found=lp.getInterfaceName();
        }
        if(found==null)throw new IllegalStateException("Native tunnel addresses do not match a live VPN interface.");
        return named(context,found,owner);
    }

    static String literalAddressIdentity(String value) throws Exception {
        int slash=value==null?-1:value.indexOf('/');
        if(slash<=0||!value.substring(slash+1).matches("[0-9]{1,3}"))
            throw new IllegalArgumentException("Native tunnel address must include a numeric prefix length.");
        return addressIdentity(AndroidNumericAddress.parse(value.substring(0,slash)).getAddress(),
                Integer.parseInt(value.substring(slash+1)));
    }

    static String addressIdentity(byte[] address,int prefix) {
        if((address.length!=4&&address.length!=16)||prefix<0||prefix>address.length*8)
            throw new IllegalArgumentException("Native tunnel address prefix is out of range.");
        // LinkAddress has no public CIDR-string constructor. Its API21 getters expose the
        // same exact address/prefix identity without parsing hostnames or
        // depending on compressed versus expanded IPv6 display formatting.
        return java.util.Arrays.toString(address)+"/"+prefix;
    }

    void check() throws Exception {
        owner.run();
        Network active=connectivity.getActiveNetwork();NetworkCapabilities caps=connectivity.getNetworkCapabilities(network);
        LinkProperties current=connectivity.getLinkProperties(network);
        if(active==null||!network.equals(active)||caps==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)!=vpn
                ||current==null||!links.equals(linkIdentity(current))||!physical.equals(physicalIdentity(connectivity)))
            throw new IllegalStateException("The captured Android network or physical path changed; telemetry was discarded.");
        if(vpn){
            if(VpnService.prepare(context)!=null)throw new IllegalStateException("Android VPN ownership was revoked.");
            if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.R&&caps.getOwnerUid()!=Process.myUid())
                throw new IllegalStateException("The VPN network belongs to another application.");
            NetworkInterface actual=NetworkInterface.getByName(interfaceName);
            if(actual==null||!actual.isUp())throw new IllegalStateException("The retained native VPN interface is no longer up.");
        }
        owner.run();
    }

    // Check the actual connected TCP source before an SSL wrapper can send
    // TLS or HTTP bytes. A healthy Home/Network status alone is not this proof.
    void requireSmartSocket(java.net.Socket socket) throws Exception {
        requireSmartFullRoutes();
        if(!vpn||socket==null||!socket.isConnected()||socket.isClosed())throw new IllegalStateException("SMART requires a live captured VPN socket.");
        java.net.InetAddress address=socket.getLocalAddress();
        if(address==null||address.isAnyLocalAddress()||address.isLoopbackAddress())throw new IllegalStateException("SMART socket has no native TUN source.");
        NetworkInterface original=NetworkInterface.getByName(interfaceName);boolean found=false;
        if(original==null||!original.isUp())throw new IllegalStateException("SMART's original native TUN disappeared.");
        java.util.Enumeration<java.net.InetAddress> owned=original.getInetAddresses();
        while(owned.hasMoreElements())if(address.equals(owned.nextElement()))found=true;
        if(!found)throw new IllegalStateException("SMART HTTPS socket bypassed the captured native TUN; no statistics were adopted.");
        java.util.Enumeration<NetworkInterface> interfaces=NetworkInterface.getNetworkInterfaces();
        while(interfaces.hasMoreElements()){
            NetworkInterface other=interfaces.nextElement();if(other.getIndex()==original.getIndex())continue;
            java.util.Enumeration<java.net.InetAddress> values=other.getInetAddresses();
            while(values.hasMoreElements())if(address.equals(values.nextElement()))throw new IllegalStateException("SMART TCP source is ambiguous across interfaces.");
        }
        check();
    }
    void requireSmartFullRoutes() throws Exception {
        check();
        LinkProperties actual=connectivity.getLinkProperties(network);
        boolean default4=false,default6=false,has6=false;
        if(!vpn||actual==null)throw new IllegalStateException("SMART requires a retained VPN route table.");
        for(LinkAddress address:actual.getLinkAddresses())if(address.getAddress() instanceof java.net.Inet6Address)has6=true;
        for(android.net.RouteInfo route:actual.getRoutes()){
            android.net.IpPrefix destination=route.getDestination();
            if(destination.getPrefixLength()!=0)continue;
            if(destination.getAddress() instanceof java.net.Inet4Address)default4=true;
            if(destination.getAddress() instanceof java.net.Inet6Address)default6=true;
        }
        if(!default4||has6&&!default6)throw new IllegalStateException("SMART has no full native VPN route receipt.");
        check();
    }

    void requirePlainDNS(String expected) throws Exception {
        check();
        LinkProperties properties = connectivity.getLinkProperties(network);
        if (properties == null || !properties.getDnsServers().equals(
                Collections.singletonList(AndroidNumericAddress.parse(expected))))
            throw new IllegalStateException("The captured Android VPN did not install its selected resolver.");
        check();
    }

    void requireInterfaceMTU(int requested) throws Exception {
        check();
        NetworkInterface actual=NetworkInterface.getByName(interfaceName);
        if(actual==null||!actual.isUp()||actual.getMTU()!=requested)
            throw new IllegalStateException("Android did not confirm the device MTU on the captured VPN interface.");
        check();
    }

    String pathIdentity(){return network.getNetworkHandle()+":"+interfaceName+":"+physical;}
    AndroidTelemetryNetwork retaining(Check extra)throws Exception{return new AndroidTelemetryNetwork(context,network,vpn,()->{owner.run();extra.run();});}
    private static String linkIdentity(LinkProperties value)throws Exception{
        ArrayList<String> addresses=new ArrayList<>();for(Object address:value.getLinkAddresses())addresses.add(address.toString());Collections.sort(addresses);
        final int mtu;
        if(Build.VERSION.SDK_INT>=Build.VERSION_CODES.Q)mtu=value.getMtu();
        else{
            // API 24–28 exposes the exact kernel MTU through NetworkInterface.
            String name=value.getInterfaceName();
            NetworkInterface actual=name==null?null:NetworkInterface.getByName(name);
            if(actual==null)throw new IllegalStateException("The captured Android interface is unavailable.");
            mtu=actual.getMTU();
            if(mtu<=0)throw new IllegalStateException("The captured Android interface MTU is unavailable.");
        }
        return value.getInterfaceName()+":"+addresses+":"+value.getRoutes()+":"+value.getDnsServers()+":"+mtu;
    }
    static String physicalIdentity(Context context) throws Exception {
        ConnectivityManager manager=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if(manager==null)throw new IllegalStateException("Physical network capture unavailable.");
        return physicalIdentity(manager);
    }
    private static String physicalIdentity(ConnectivityManager connectivity) throws Exception {
        ArrayList<String> values=new ArrayList<>();
        for(Network network:connectivity.getAllNetworks()){
            NetworkCapabilities caps=connectivity.getNetworkCapabilities(network);LinkProperties links=connectivity.getLinkProperties(network);
            if(caps==null||links==null||caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN))continue;
            values.add(network.getNetworkHandle()+":"+linkIdentity(links)+":"+caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)+":"+caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)+":"+caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
        }
        if(values.isEmpty())throw new IllegalStateException("The current physical network cannot be captured.");
        Collections.sort(values);return digest(values.toString().getBytes(StandardCharsets.UTF_8));
    }
    static String digest(byte[] bytes) throws Exception {
        byte[] sum=MessageDigest.getInstance("SHA-256").digest(bytes);StringBuilder out=new StringBuilder(64);
        for(byte b:sum)out.append(String.format(java.util.Locale.ROOT,"%02x",b&255));return out.toString();
    }
}

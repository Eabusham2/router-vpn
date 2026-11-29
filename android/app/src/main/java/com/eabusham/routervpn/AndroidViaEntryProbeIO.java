package com.eabusham.routervpn;

import java.net.InetAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.Map;
import java.util.concurrent.CancellationException;
import javax.net.SocketFactory;

/** All proof and candidate sockets belong to one captured temporary VPN path. */
final class AndroidViaEntryProbeIO implements AndroidPathProbe.Route {
    interface Check { void run() throws Exception; }
    interface Resolver { InetAddress[] resolve(String host) throws Exception; }
    static final class RetirementException extends IllegalStateException {
        RetirementException(String message,Throwable cause){super(message,cause);}
    }
    private final Check current;
    private final Resolver resolver;
    private final SocketFactory factory;
    private final Map<Socket,Owned> sockets=new IdentityHashMap<>();
    private volatile boolean cancelled;
    private volatile RetirementException closeFailure;
    private Thread worker;

    private final class Owned {
        final Socket socket;
        boolean closed;
        Owned(Socket socket){this.socket=socket;}
        synchronized void close(){
            if(closed)return;
            try{
                socket.close();
                closed=true;
                synchronized(AndroidViaEntryProbeIO.this){sockets.remove(socket);}
            }catch(Exception failure){
                synchronized(AndroidViaEntryProbeIO.this){
                    if(closeFailure==null)closeFailure=new RetirementException("The captured proof socket did not retire; its original owner is retained.",failure);
                    cancelled=true;
                }
            }
        }
    }

    AndroidViaEntryProbeIO(Check current, Resolver resolver, SocketFactory factory) {
        if(current==null||resolver==null||factory==null)throw new IllegalArgumentException("A captured VPN route is required.");
        this.current=current;this.resolver=resolver;this.factory=factory;
    }
    synchronized void attach() { worker=Thread.currentThread(); }
    boolean cancelled() { return cancelled; }
    public void check() throws Exception {
        RetirementException failure=closeFailure;if(failure!=null)throw failure;
        if(cancelled||Thread.currentThread().isInterrupted())throw new CancellationException("Via-entry candidate measurement cancelled.");
        current.run();
    }
    public InetAddress[] resolve(String host) throws Exception {
        check();
        InetAddress[] values=resolver.resolve(host);
        check();
        if(values==null||values.length==0||values.length>16)throw new IllegalStateException("The captured VPN resolver returned no bounded candidate addresses.");
        return values.clone();
    }
    public Socket open() throws Exception {
        check();
        Socket socket=factory.createSocket();
        if(socket==null)throw new IllegalStateException("The captured proof socket factory returned no socket.");
        synchronized(this){
            // A socket returned after cancellation still has an original owner
            // if its first Close fails. Never close an unrecorded late result.
            sockets.put(socket,new Owned(socket));
        }
        try{check();return socket;}catch(Exception error){release(socket);throw error;}
    }
    public void release(Socket socket) {
        if(socket==null)return;
        Owned owned;synchronized(this){owned=sockets.get(socket);}
        if(owned!=null)owned.close();
    }
    void cancel() {
        ArrayList<Owned> owned;Thread running;
        synchronized(this){cancelled=true;owned=new ArrayList<>(sockets.values());running=worker;}
        try{for(Owned socket:owned)socket.close();}
        finally{
            synchronized(this){
                if(running!=null&&worker==running)running.interrupt();
            }
        }
    }
    void drain() {
        // Called by the actual worker only after its resolver/proof/connect has
        // returned. Cancelling a Future alone never authorizes entry teardown.
        ArrayList<Owned> owned;
        synchronized(this){
            if(worker!=null&&worker!=Thread.currentThread())
                throw new RetirementException("The captured proof worker has not returned; its original owner is retained.",null);
            cancelled=true;worker=null;owned=new ArrayList<>(sockets.values());
        }
        try{
            for(Owned socket:owned)socket.close();
            synchronized(this){
                if(!sockets.isEmpty())throw closeFailure!=null?closeFailure:
                        new RetirementException("The captured proof sockets have not retired; their original owner is retained.",null);
            }
        }finally{Thread.interrupted();}
    }
    RetirementException failure(){return closeFailure;}
}

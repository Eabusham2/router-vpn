package com.eabusham.routervpn;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.InputType;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

/** Edits only non-secret AI-Board-VPN node policy fields in the private app store. */
final class AndroidProfileSettingsDialog {
    static void show(Activity activity, AndroidNodeStore store, Runnable onSaved, Runnable onForwarding) {
        try {
            if (AndroidVpnMutationGuard.isBusy(activity)) throw new IllegalStateException("Disconnect AI-Board-VPN or let the active transition finish before changing persistent AI-Board-VPN profile settings.");
            final AndroidNodeStore.SelectionSnapshot source=store.snapshotSelection();
            if(source.activeBundle==null)throw new IllegalStateException("Select a AI-Board-VPN node first.");
            final String originalNodeId=source.id;
            JSONObject bundle=new JSONObject(new String(source.activeBundle,StandardCharsets.UTF_8));
            JSONObject profile = AndroidProfileSelection.selectedRouterProfile(bundle);
            if (profile == null) throw new IllegalStateException("Pair/import and select a AI-Board-VPN node first.");
            if ("external".equalsIgnoreCase(profile.optString("node_kind", "router-vpn"))) throw new IllegalStateException("External exits own their protocol settings.");

            LinearLayout body = new LinearLayout(activity); body.setOrientation(LinearLayout.VERTICAL); int p=dp(activity,16); body.setPadding(p,p,p,p);
            TextView note = new TextView(activity); note.setText("Persistent settings for the selected AI-Board-VPN node. SMART AUTO, IPv6 On and Auto measured MTU are the unified defaults. An active or transitioning VPN blocks mutation. Saved values are preferences for supported runtimes, not runtime proof."); body.addView(note);
            CheckBox lan=check(activity,"Allow home LAN access",profile.optBoolean("home_lan_access",true)); body.addView(lan);
            Spinner kill=spinner(activity,new String[]{"Off","On connect","Always / strict"},index(new String[]{"off","on-connect","always"},AndroidKillSwitchPolicy.savedPolicy(profile))); body.addView(label(activity,"Kill switch policy")); body.addView(kill);
            Spinner ipv6=spinner(activity,new String[]{"On — default","Auto","Off"},index(new String[]{"on","auto","off"},profile.optString("ipv6_mode","on"))); body.addView(label(activity,"IPv6 policy")); body.addView(ipv6);
            Spinner base=spinner(activity,new String[]{"Auto","WireGuard","AmneziaWG"},index(new String[]{"auto","wg","awg"},profile.optString("base_tunnel","auto"))); body.addView(label(activity,"WG/AWG base preference")); body.addView(base);
            CheckBox fallback=check(activity,"Allow WG/AWG base fallback",profile.optBoolean("base_fallback",false)); body.addView(fallback);

            String[] startupValues={"smart-auto","auto","last","manual"};
            Spinner startup=spinner(activity,new String[]{"SMART AUTO — default","AUTO — first proved path","Last proven mode, then AUTO","Manual / stay disconnected"},index(startupValues,AndroidStartupPolicy.startupMode(profile)));
            body.addView(label(activity,"Startup behavior"));body.addView(startup);
            CheckBox autoConnect=check(activity,"Auto-connect once when the app starts",profile.optBoolean("auto_connect",false));body.addView(autoConnect);
            startup.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
                public void onNothingSelected(android.widget.AdapterView<?> parent){}
                public void onItemSelected(android.widget.AdapterView<?> parent,android.view.View view,int position,long id){boolean manualStartup=position==3;if(manualStartup)autoConnect.setChecked(false);autoConnect.setEnabled(!manualStartup);}
            });
            body.addView(label(activity,"Auto-connect is Off by default. Startup runs once per cold app launch, preserves saved multihop hops and execution, and never retries on resume or after Disconnect. Last mode requires fresh proof under current policy; an ordinary failure continues with AUTO. Manual stays disconnected."));

            body.addView(label(activity,"AUTO / SMART AUTO filters"));
            CheckBox requireEncrypted=check(activity,"Require encrypted AUTO candidates",profile.optBoolean("auto_require_encrypted",false)); body.addView(requireEncrypted);
            CheckBox requireObfuscation=check(activity,"Require obfuscation for AUTO candidates",profile.optBoolean("auto_require_obfuscation",false)); body.addView(requireObfuscation);
            CheckBox requirePQ=check(activity,"Require quantum-resistant transport",profile.optBoolean("auto_require_pq",false));body.addView(requirePQ);
            CheckBox parallel=check(activity,"Query selected DNS resolvers in parallel",profile.optBoolean("dns_parallel",false));body.addView(parallel);
            Button resolvers=new Button(activity);resolvers.setText("Edit DNS resolvers");body.addView(resolvers);
            resolvers.setOnClickListener(v->{try{editResolvers(activity,profile);}catch(Exception error){Toast.makeText(activity,safe(error),Toast.LENGTH_LONG).show();}});
            AppRoutingControls apps=new AppRoutingControls(activity,body,profile);
            TextView filterNote=label(activity,"These requirements are off by default. AUTO and SMART only try modes that meet your requirements."); body.addView(filterNote);

            String[] startLayerValues={AndroidStartLayer.OFF,AndroidStartLayer.AES,AndroidStartLayer.AES_XOR};
            Spinner startLayer=spinner(activity,new String[]{"Off — default","AES-256-GCM — authenticated Android Libbox modes","AES-256-GCM + XOR whitening — authenticated AES plus protected obfuscation relay"},index(startLayerValues,profile.optString("start_layer",AndroidStartLayer.OFF))); body.addView(label(activity,"Start encryption / obfuscation layer")); body.addView(startLayer);
            TextView startLayerNote=label(activity,"Start Layer uses Shadowsocks 2022 BLAKE3 AES-256-GCM on supported native paths. AES+XOR adds reversible whitening through the VPN service’s protected relay. The selected node and transport must support the layer."); body.addView(startLayerNote);

            Spinner mtu=spinner(activity,new String[]{"Auto measured — default","Fixed / manual","Runtime default"},index(new String[]{"auto","manual","default"},profile.optString("mtu_policy","auto"))); body.addView(label(activity,"MTU policy")); body.addView(mtu);
            EditText manual=new EditText(activity); manual.setHint("Fixed MTU 576–9000"); manual.setInputType(InputType.TYPE_CLASS_NUMBER); int m=profile.optInt("manual_mtu",0); if(m>0)manual.setText(String.valueOf(m)); body.addView(manual);
            CheckBox daita=check(activity,"DAITA-like traffic padding (bounded; supported modes only)",profile.optBoolean("daita_enabled",false)); body.addView(daita);
            CheckBox jumbo=check(activity,"Jumbo TUN / jumbo packet mode (compatible paths only)",profile.optBoolean("jumbo_tun",false)); body.addView(jumbo);
            CheckBox socks=check(activity,"Local SOCKS5 TCP utility (127.0.0.1:1080)",profile.optBoolean("socks_enabled",false)); body.addView(socks);
            final boolean socksSupported=profile.has("custom_transports")&&!profile.optBoolean("multihop_enabled",false)
                    &&java.util.Arrays.asList("","off").contains(profile.optString("split_tunnel_mode","off"));
            if(!socksSupported){
                socks.setEnabled(socks.isChecked());
                socks.setOnCheckedChangeListener((button,enabled)->{if(!enabled)socks.setEnabled(false);});
                body.addView(label(activity,"The local TCP utility requires saved ordered CUSTOM transports, with Multihop and app split routing off. Ordinary Android adapters do not provide this listener; an imported enabled request must be turned off before connecting them."));
            }
            TextView effective=label(activity,"Saved MTU fields are history, not current measurements. Use the home-screen MTU control on the active VPN for Retest and live results.");body.addView(effective);

            Button forwarding=new Button(activity); forwarding.setAllCaps(false); forwarding.setText("Port forwarding / Protected DMZ"); body.addView(forwarding);
            Button mtuRetest=new Button(activity);mtuRetest.setAllCaps(false);mtuRetest.setText("Live MTU / Retest…");mtuRetest.setOnClickListener(v->AndroidMTUDialog.show(activity));body.addView(mtuRetest);
            Button connectionProfiles=new Button(activity);connectionProfiles.setAllCaps(false);connectionProfiles.setText("Connection profiles — Add / Load / Update / Delete");body.addView(connectionProfiles);
            TextView profileNote=label(activity,"Connection profiles reference the selected Router/Custom node and copy only non-secret Mode/CUSTOM, DNS, kill-switch, IPv6, WG/AWG base/fallback, Start Layer, encryption, obfuscation and post-quantum requirements, MTU, DAITA/Jumbo/SOCKS policy where supported, and multihop choices. Node keys, API tokens and external credentials stay in their private node stores. Loading a profile never counts as runtime proof.");body.addView(profileNote);

            ScrollView scroll=new ScrollView(activity);scroll.addView(body);
            AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("Settings").setView(scroll).setPositiveButton("Save",null).setNegativeButton("Cancel",null).create();
            forwarding.setOnClickListener(v->{dialog.dismiss();onForwarding.run();});
            connectionProfiles.setOnClickListener(v->AndroidConnectionProfilesDialog.show(activity,store,new AndroidStandardExitStore(activity),onSaved,dialog::dismiss));
            dialog.setOnShowListener(x->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                try {
                    if (AndroidVpnMutationGuard.isBusy(activity)) throw new IllegalStateException("VPN became active or began transitioning while settings were open; disconnect and try again.");
                    String[] killValues={"off","on-connect","always"}, ipv6Values={"on","auto","off"}, baseValues={"auto","wg","awg"}, mtuValues={"auto","manual","default"};
                    String startLayerValue=startLayerValues[startLayer.getSelectedItemPosition()];
                    int manualValue=manual.getText().toString().trim().isEmpty()?0:Integer.parseInt(manual.getText().toString().trim()); String mtuPolicy=mtuValues[mtu.getSelectedItemPosition()];
                    if("manual".equals(mtuPolicy)&&(manualValue<576||manualValue>9000))throw new IllegalArgumentException("Fixed MTU must be 576–9000."); if(!"manual".equals(mtuPolicy))manualValue=0;
                    profile.put("home_lan_access",lan.isChecked());
                    profile.put("kill_switch_policy",killValues[kill.getSelectedItemPosition()]); profile.put("kill_switch",!"off".equals(killValues[kill.getSelectedItemPosition()]));
                    profile.put("ipv6_mode",ipv6Values[ipv6.getSelectedItemPosition()]);
                    profile.put("base_tunnel",baseValues[base.getSelectedItemPosition()]); profile.put("base_fallback",fallback.isChecked());
                    profile.put("auto_require_encrypted",requireEncrypted.isChecked()); profile.put("auto_require_obfuscation",requireObfuscation.isChecked());
                    profile.put("auto_require_pq",requirePQ.isChecked());
                    apps.apply(profile,kill.getSelectedItemPosition()!=0);
                    applyDNSResolvers(profile,parallel.isChecked());
                    profile.put("start_layer",startLayerValue);
                    profile.put("mtu_policy",mtuPolicy); profile.put("manual_mtu",manualValue);
                    profile.put("daita_enabled",daita.isChecked()); profile.put("jumbo_tun",jumbo.isChecked()); profile.put("socks_enabled",socks.isChecked());
                    String startupValue=startupValues[startup.getSelectedItemPosition()];
                    profile.put("startup_mode",startupValue);profile.put("auto_connect",!"manual".equals(startupValue)&&autoConnect.isChecked());
                    if (AndroidVpnMutationGuard.isBusy(activity)) throw new IllegalStateException("VPN became active or began transitioning before settings commit; refusing to rewrite node policy.");
                    byte[] updated=bundle.toString().getBytes(StandardCharsets.UTF_8);
                    String updatedId=AndroidNodeStore.deriveId(bundle,updated);
                    if(originalNodeId==null||originalNodeId.isEmpty()||!originalNodeId.equals(updatedId))throw new IllegalStateException("This legacy Router node has no stable proof-bound identity, so rewriting settings would change its local node ID. Re-import a current AI-Board-VPN bundle before editing persistent settings.");
                    store.applySettings(source,updated);
                    Toast.makeText(activity,"Settings saved for the next supported connection.",Toast.LENGTH_LONG).show(); dialog.dismiss(); if(onSaved!=null)onSaved.run();
                } catch(Throwable error){Toast.makeText(activity,"Settings save failed: "+safe(error),Toast.LENGTH_LONG).show();}
            }));
            dialog.show();
        } catch(Throwable error){
            new AlertDialog.Builder(activity).setTitle("Settings").setMessage("Router-node settings unavailable: "+safe(error)+"\n\nConnection profiles remain available for linked Router or Custom/external nodes while disconnected.")
                    .setPositiveButton("Connection profiles",(d,w)->AndroidConnectionProfilesDialog.show(activity,store,new AndroidStandardExitStore(activity),onSaved)).setNegativeButton("Close",null).show();
        }
    }

    static void applyDNSResolvers(JSONObject profile, boolean parallel) throws Exception {
        profile.put("dns_parallel",parallel);
        if(!parallel)return;
        org.json.JSONArray upstreams=profile.optJSONArray("dns_upstreams");
        if(upstreams==null || upstreams.length()<2)throw new IllegalArgumentException("Choose at least two DNS resolvers.");
        JSONObject first=upstreams.getJSONObject(0);
        profile.put("dns_mode","custom").put("dns_host",first.getString("host")).put("dns_protocol",first.getString("protocol"))
                .put("dns_port",first.getInt("port")).put("dns_server_name",first.optString("server_name")).put("dns_path",first.optString("path"));
        profile.remove("dns_bootstrap");
    }

    static void editResolvers(Activity activity,JSONObject profile)throws Exception {
        editResolvers(activity, profile, false);
    }
    static void editResolvers(Activity activity, JSONObject profile, boolean tor)throws Exception {
        String[] protocols = tor ? new String[]{"tcp","tls","https"} : new String[]{"udp","tcp","tls","https","h3"};
        LinearLayout list=new LinearLayout(activity);list.setOrientation(LinearLayout.VERTICAL);
        list.addView(label(activity,"Set two to four servers. The first valid answer wins; all requests stay inside the selected VPN."));
        org.json.JSONArray saved=profile.optJSONArray("dns_upstreams");
        Spinner[] choices=new Spinner[4];EditText[][] fields=new EditText[4][4];
        String[] keys={"host","port","server_name","path"};
        String[] labels={"IP address (leave unused rows blank)","Port","TLS server name","HTTPS path"};
        for(int row=0;row<4;row++){
            JSONObject item=saved==null?null:saved.optJSONObject(row);
            list.addView(label(activity,"Resolver "+(row+1)));
            choices[row]=spinner(activity,protocols,index(protocols,item==null?"udp":item.optString("protocol")));list.addView(choices[row]);
            for(int col=0;col<4;col++){
                EditText f=new EditText(activity);fields[row][col]=f;f.setSingleLine(true);f.setHint(labels[col]);
                if(col==1)f.setInputType(InputType.TYPE_CLASS_NUMBER);
                if(item!=null)f.setText(item.optString(keys[col],""));list.addView(f);
            }
        }
        ScrollView scroll=new ScrollView(activity);scroll.addView(list);
        AlertDialog dialog=new AlertDialog.Builder(activity).setTitle("DNS resolvers").setView(scroll)
            .setNegativeButton("Cancel",null).setPositiveButton("Use list",null).create();
        dialog.setOnShowListener(ignored->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            try{
                org.json.JSONArray result=new org.json.JSONArray();
                java.util.HashSet<String> unique=new java.util.HashSet<>();
                for(int row=0;row<4;row++){
                    String host=fields[row][0].getText().toString().trim();if(host.isEmpty())continue;
                    java.net.InetAddress ip=AndroidNumericAddress.parse(host);
                    if(ip.isAnyLocalAddress()||ip.isLoopbackAddress()||ip.isMulticastAddress())throw new IllegalArgumentException("Use a unicast resolver address.");
                    String protocol=protocols[choices[row].getSelectedItemPosition()];
                    boolean encrypted=protocol.equals("tls")||protocol.equals("https")||protocol.equals("h3");
                    boolean web=protocol.equals("https")||protocol.equals("h3");
                    String portText=fields[row][1].getText().toString().trim();
                    int port=portText.isEmpty()?(web?443:encrypted?853:53):Integer.parseInt(portText);
                    String name=fields[row][2].getText().toString().trim(),path=fields[row][3].getText().toString().trim();
                    if(web && path.isEmpty())path="/dns-query";
                    if(port<1||port>65535||encrypted && !AndroidNativeProfilePolicy.dnsHostname(name)||!encrypted&&!name.isEmpty()
                            ||web&&(!path.startsWith("/")||path.contains("#")||path.contains(" "))||!web&&!path.isEmpty())
                        throw new IllegalArgumentException("Check the port, TLS server name and HTTPS path for resolver "+(row+1)+".");
                    JSONObject value=new JSONObject().put("protocol",protocol).put("host",AndroidNumericAddress.canonical(host))
                        .put("port",port).put("server_name",name).put("path",path);
                    if(!unique.add(value.toString()))throw new IllegalArgumentException("Choose distinct DNS resolvers.");
                    result.put(value);
                }
                profile.put("dns_upstreams",result);dialog.dismiss();
            }catch(Exception error){Toast.makeText(activity,safe(error),Toast.LENGTH_LONG).show();}
        }));dialog.show();
    }

    static final class AppRoutingControls {
        private static final String[] MODES={"off","include","exclude"};
        private final Activity activity;
        private final JSONObject draft;
        private final Spinner mode;
        AppRoutingControls(Activity activity,LinearLayout form,JSONObject draft){
            this.activity=activity;this.draft=draft;
            mode=spinner(activity,new String[]{"All apps use VPN","Only selected apps use VPN","Selected apps bypass VPN"},index(MODES,draft.optString("split_tunnel_mode","off")));
            form.addView(label(activity,"Per-app routing"));form.addView(mode);
            Button select=new Button(activity);select.setText("Select installed apps");form.addView(select);
            select.setOnClickListener(v->{try{editApps(activity,draft);}catch(Exception error){Toast.makeText(activity,safe(error),Toast.LENGTH_LONG).show();}});
            form.addView(label(activity,"Per-app routing requires Android 10+, the kill switch Off and Android Block connections without VPN disabled. A strict entry keeps its independent protection. AI-Board-VPN stays in the tunnel for connection checks."));
        }
        void apply(JSONObject target,boolean strict)throws Exception{
            target.put("split_tunnel_mode",MODES[mode.getSelectedItemPosition()]);
            if(draft.has("split_tunnel_apps"))target.put("split_tunnel_apps",new org.json.JSONArray(draft.getJSONArray("split_tunnel_apps").toString()));
            java.util.List<String> selected=AndroidNativeProfilePolicy.splitPackages(target);
            if(selected.contains(activity.getPackageName()))throw new IllegalArgumentException("AI-Board-VPN owns its tunnel and connection checks; choose other apps.");
            if(!selected.isEmpty()&&(android.os.Build.VERSION.SDK_INT<29||strict))
                throw new IllegalArgumentException("Per-app routing requires Android 10+ and the kill switch Off. Disable Android Block connections without VPN before connecting.");
        }
    }

    private static void editApps(Activity activity,JSONObject profile)throws Exception{
        android.content.pm.PackageManager packages=activity.getPackageManager();
        java.util.TreeMap<String,String> apps=new java.util.TreeMap<>();
        org.json.JSONArray saved=profile.optJSONArray("split_tunnel_apps");
        java.util.LinkedHashSet<String> selected=new java.util.LinkedHashSet<>();
        if(saved!=null)for(int i=0;i<saved.length();i++){String id=saved.getString(i);selected.add(id);apps.put(id,id);}
        android.content.Intent launchable=new android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_LAUNCHER);
        for(android.content.pm.ResolveInfo application:packages.queryIntentActivities(launchable,0)){
            String id=application.activityInfo.packageName;
            if(!id.equals(activity.getPackageName()))apps.put(id,application.loadLabel(packages)+" • "+id);
        }
        String[] ids=apps.keySet().toArray(new String[0]);boolean[] checked=new boolean[ids.length];
        for(int i=0;i<ids.length;i++)checked[i]=selected.contains(ids[i]);
        new AlertDialog.Builder(activity).setTitle("Apps on this device").setMultiChoiceItems(apps.values().toArray(new String[0]),checked,(d,i,on)->checked[i]=on)
            .setNegativeButton("Cancel",null).setPositiveButton("Use selection",(d,w)->{
                org.json.JSONArray result=new org.json.JSONArray();
                for(int i=0;i<ids.length;i++)if(checked[i])result.put(ids[i]);
                try{profile.put("split_tunnel_apps",result);}catch(Exception error){Toast.makeText(activity,safe(error),Toast.LENGTH_LONG).show();}
            }).show();
    }

    private static Spinner spinner(Activity a,String[]items,int selected){Spinner s=new Spinner(a);s.setAdapter(new ArrayAdapter<>(a,android.R.layout.simple_spinner_dropdown_item,items));s.setSelection(Math.max(0,Math.min(selected,items.length-1)));return s;}
    private static CheckBox check(Activity a,String text,boolean value){CheckBox c=new CheckBox(a);c.setText(text);c.setChecked(value);return c;}
    private static TextView label(Activity a,String text){TextView v=new TextView(a);v.setText(text);v.setPadding(0,dp(a,8),0,0);return v;}
    private static int index(String[]values,String value){for(int i=0;i<values.length;i++)if(values[i].equalsIgnoreCase(value))return i;return 0;}
    private static int dp(Activity a,int v){return Math.round(v*a.getResources().getDisplayMetrics().density);}
    private static String safe(Throwable e){String v=e==null?"":e.getMessage();return v==null||v.trim().isEmpty()?"AI-Board-VPN error":v.trim();}
    private AndroidProfileSettingsDialog(){}
}

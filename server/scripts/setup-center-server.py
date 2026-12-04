#!/usr/bin/env python3
"""AI-Board-VPN Setup Center server with authenticated admin proxy/UI.

The browser talks only to authenticated same-origin Setup Center routes on LAN
port 8786. Router-agent administration remains server-side on loopback:
- 127.0.0.1:8789: live/read-only status
- 127.0.0.1:8790: persistent, authenticated mutations
Neither loopback admin port nor the Setup Center token is exposed to browser JS.
"""
from __future__ import annotations

import argparse
import copy
from importlib.util import module_from_spec, spec_from_file_location
import hashlib
import io
import json
import ipaddress
import os
from pathlib import Path
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SCRIPT_DIR = Path(__file__).resolve().parent
BROKER_PATH = SCRIPT_DIR / "download-broker.py"
_spec = spec_from_file_location("router_vpn_download_broker", BROKER_PATH)
if _spec is None or _spec.loader is None:
    raise RuntimeError(f"cannot load {BROKER_PATH}")
_broker = module_from_spec(_spec)
_spec.loader.exec_module(_broker)
_masking_spec = spec_from_file_location("routervpn_hysteria2_settings", SCRIPT_DIR / "hysteria2_settings.py")
_masking = module_from_spec(_masking_spec)
_masking_spec.loader.exec_module(_masking)

ADMIN_READ_BASE = "http://127.0.0.1:8789"
ADMIN_MUTATION_BASE = "http://127.0.0.1:8790"
ADMIN_READ_ROUTES = {"/api/admin/clients", "/api/admin/status"}
ADMIN_MUTATION_EXACT = {
    "/api/admin/settings": {"GET", "PUT"},
    "/api/admin/forwarding": {"GET", "POST"},
    "/api/admin/clients/ban": {"POST"},
    "/api/admin/clients/unban": {"POST"},
    "/api/admin/clients/revoke": {"POST"},
    "/api/admin/proxy-connections/close": {"POST"},
}
MAX_ADMIN_RESPONSE = 2 * 1024 * 1024
MAX_ADMIN_REQUEST = 16 * 1024


class _NoAdminRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

ADMIN_PANEL = r'''
<style id="routerVpnAdminStyle">
button,.btn{appearance:none;-webkit-appearance:none;background-color:#15213a!important;background-image:none!important;color:var(--text)!important;opacity:1}
button:hover,.btn:hover{background-color:#1c2d4d!important;border-color:#426c92!important}
button:focus-visible,.btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
button:disabled,.btn:disabled{opacity:.55;cursor:not-allowed;background-color:#10192c!important}
.switchrow{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px;border:1px solid var(--line);border-radius:12px;margin:8px 0}.admin-actions{display:flex;gap:6px;flex-wrap:wrap}.danger-note{border-left:3px solid var(--bad);padding-left:10px}.admin-form{display:grid;grid-template-columns:repeat(6,minmax(100px,1fr));gap:8px;align-items:end}.admin-form label{font-size:12px;color:var(--muted)}.admin-form input,.admin-form select{width:100%}@media(max-width:980px){.admin-form{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
<section class="panel" data-tab="server-admin">
  <div class="card hero">
    <div class="row"><div class="grow"><h2 style="margin-bottom:4px">Server status & administration</h2><div class="small">Live state and persistent server controls are proxied through this authenticated LAN-only Setup Center. Router-agent admin ports stay loopback-only.</div></div><button class="btn primary" onclick="refreshServerAdmin()">Refresh now</button></div>
    <div id="adminSummary" class="grid3" style="margin-top:12px"></div>
  </div>
  <div class="card"><h2>Server policy</h2><div id="adminPolicy"><div class="small">Loading…</div></div><p class="small">Forwarding master is a real forward-path gate. LAN access blocks tunnel-to-home-LAN forwarding while leaving the tunnel itself available.</p></div>
  <div class="card"><h2>Hysteria2</h2><div class="switchrow"><label for="hy2Masking"><b>Traffic masking</b><div class="small">Salamander disguises QUIC traffic. TLS encryption, authentication and certificate verification stay enabled when masking is off. This changes the shared Hysteria2 listener; individually enrolled devices keep their own settings.</div></label><input id="hy2Masking" type="checkbox" role="switch" disabled style="width:auto"></div><p class="small">Download the updated profile <b>before Apply</b>. Apply briefly reloads shared Hysteria2 and Shadowsocks, disconnecting their current sessions and modes using them. Then import/select the updated Hysteria2 profile to reconnect; an old profile with the other masking setting cannot connect.</p><div class="admin-actions"><select id="hy2ProfileFormat"><option value="uri">Potatso / Hysteria share link</option><option value="sing-box">sing-box configuration</option><option value="official">Official Hysteria profile + CA ZIP</option><option value="bundle">AI-Board-VPN node bundle</option></select><button id="hy2Prepare" class="btn" type="button" disabled>1. Download updated profile</button><button id="hy2Apply" class="btn primary" type="button" disabled>2. Apply masking setting</button></div><div id="hy2LinkBox" hidden><label for="hy2LinkText">Private import link</label><textarea id="hy2LinkText" rows="3" readonly spellcheck="false"></textarea><button id="hy2CopyLink" class="btn" type="button">Copy link</button><p class="small">Save/copy this link before Apply, then import it in Potatso or another Hysteria2 client that supports the included certificate fingerprint. Certificate verification stays on.</p></div><p id="hy2Feedback" class="small" role="status">Loading Hysteria2 settings…</p></div>
  <div class="card"><h2>Connected clients</h2><p class="small">WireGuard/AmneziaWG peer state uses real handshake age and transfer counters. <b>Ban</b> is reversible network blocking. <b>Revoke</b> also removes the live WireGuard-family peer and persists that revocation; it is intentionally harder to undo.</p><div id="adminClients" class="scroll"><div class="small">Loading…</div></div></div>
  <div class="card"><h2>Individually enrolled devices</h2><p class="small">Enroll a device, download its private bundle, and import that bundle on that device. Each enrollment has independent WG/AWG peers and native protocol instances. Ban pauses it, Unban restores it, Disconnect restarts only its sessions, and Revoke permanently disables this enrollment. Existing shared profiles remain working; previously held shared credentials retain access and cannot be revoked by naming a device.</p><div class="row"><label class="grow">Device name<input id="enrollmentName" maxlength="96" placeholder="Living room laptop"></label><button class="btn primary" id="enrollmentCreate">Enroll device</button><button class="btn" onclick="refreshEnrolledDevices()">Refresh devices</button></div><p id="enrollmentFeedback" class="small" role="status"></p><p class="small">At most 32 active devices. Only active enrollments run native processes. Dedicated public ports shown below must be forwarded to this server when it is behind another router. A bundle becomes available after all required native owners confirm its source and listeners.</p><div id="enrolledDevices" class="scroll"><p class="small">Loading…</p></div></div>
  <div class="card"><h2>Proxy connections</h2><p class="small">Native Shadowsocks 2022, Hysteria2 and private SOCKS5 flows report source endpoints and payload counters. One device can open many flows. Shared credentials and source addresses do not identify a device. <b>Disconnect</b> closes only the selected flow, and the client can reconnect.</p><div id="adminProxyCoverage" class="small" aria-live="polite">Loading observation coverage…</div><p id="adminProxyAction" class="small" role="status"></p><div id="adminProxyFlows" class="scroll"></div><h3>Other proxy TCP activity</h3><p class="small">These are established TCP transport observations on the configured Xray, Naive, V2Ray, OverTLS and SSR listener ports. Authentication is unknown. Socket bytes include transport framing. UDP clients and device identities are unavailable through this observation.</p><div id="adminProxyTransports" class="scroll"></div></div>
  <div class="card"><h2>Persistent port forwarding</h2><p class="small">Rules here are server-owned and survive router-agent restarts. Reserved AI-Board-VPN/management ports cannot be selected, and target IP must be a tunnel peer.</p>
    <div class="admin-form">
      <label>Protocol<select id="adminFwdProto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP + UDP</option></select></label>
      <label>External from<input id="adminFwdFrom" type="number" min="1" max="65535" placeholder="25565"></label>
      <label>External to<input id="adminFwdTo" type="number" min="1" max="65535" placeholder="25565"></label>
      <label>Target tunnel IP<input id="adminFwdIP" placeholder="10.77.0.2"></label>
      <label>Target port<input id="adminFwdTarget" type="number" min="0" max="65535" value="0"></label>
      <button class="btn primary" onclick="addAdminForwardRule()">Add rule</button>
    </div><div id="adminForwardRules" class="scroll" style="margin-top:12px"></div>
  </div>
  <div class="card"><h2>Protected ports & listeners</h2><p class="small">Reserved AI-Board-VPN/management ports stay protected from generic forwarding. This view reports listeners the node can actually see.</p><div id="adminListeners" class="scroll"><div class="small">Loading…</div></div></div>
  <div class="card"><h2>Administration capability boundary</h2><div id="adminCapabilities" class="small">Loading…</div><p class="small">Authenticated exact-SHA update is available from Release & recovery. Portainer preserves the existing stack environment, core health is revalidated after apply, and a failed update automatically restores the prior stack; Emergency Stop/Resume remains a separate runtime safety control.</p></div>
</section>
'''

ADMIN_SCRIPT = r'''
<script id="routerVpnServerAdminScript">
(function(){
  const tab=document.createElement('button');tab.textContent='Server';tab.dataset.tab='server-admin';tab.onclick=()=>{gotoTab('server-admin');refreshServerAdmin()};document.getElementById('tabs').appendChild(tab);
  let adminPeers=[],adminFlows=[],adminTransports=[],adminCoverage=[],adminPeerSources=[],adminPeerErrors=[],adminSettings={},adminForwarding={rules:[]},adminBanned=new Set(),adminRevoked=new Set(),adminRefreshEpoch=0;
  function esc(v){return String(v??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',"'":'&#39;'}[c]))}
  function fmtBytes(n){n=Number(n||0);const u=['B','KiB','MiB','GiB','TiB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return `${n.toFixed(i?1:0)} ${u[i]}`}
  function fmtAge(n,state){if(state==='never-handshaken')return 'Never';n=Number(n||0);if(n<60)return `${n}s`;if(n<3600)return `${Math.floor(n/60)}m`;if(n<86400)return `${Math.floor(n/3600)}h`;return `${Math.floor(n/86400)}d`}
  function stateClass(s){return s==='recent-handshake'?'ok':s==='idle'?'warn':s==='stale'||s==='never-handshaken'?'bad':''}
  function card(title,value,note,kind=''){return `<div class="card" style="margin:0"><div class="small">${esc(title)}</div><div class="${kind}" style="font-size:24px;font-weight:750;margin:4px 0">${esc(value)}</div><div class="small">${esc(note||'')}</div></div>`}
  async function api(path,opt={}){const options={cache:'no-store',...opt};if(options.body&&typeof options.body!=='string'){options.headers={...(options.headers||{}),'Content-Type':'application/json'};options.body=JSON.stringify(options.body)}const r=await fetch(path,options);let d={};try{d=await r.json()}catch{}if(!r.ok||d.ok===false)throw new Error(d.error||`HTTP ${r.status}`);return d}
  function peerPayload(p){return {interface:p.interface,public_key:p.public_key,allowed_ips:p.allowed_ips||[]}}
  function renderPolicy(){const el=document.getElementById('adminPolicy');const f=!!adminSettings.forwarding_master,l=!!adminSettings.lan_access;el.innerHTML=`<div class="switchrow"><div><b>Port-forwarding master</b><div class="small">${f?'WAN-to-tunnel forwarding allowed by master policy.':'Blocked at the forward path even if a NAT rule exists.'}</div></div><button class="btn ${f?'':'danger'}" onclick="setAdminSetting('forwarding_master',${!f})">${f?'Turn off':'Turn on'}</button></div><div class="switchrow"><div><b>Home LAN access</b><div class="small">${l?'Tunnel peers may reach permitted home-LAN destinations.':'Tunnel-to-home-LAN forwarding is blocked by policy.'}</div></div><button class="btn ${l?'':'danger'}" onclick="setAdminSetting('lan_access',${!l})">${l?'Turn off':'Turn on'}</button></div>`}
  function renderClients(){const el=document.getElementById('adminClients');if(!adminPeers.length){el.innerHTML='<p class="small">No WireGuard/AmneziaWG peers were returned by the node yet.</p>';return}el.innerHTML='<table><thead><tr><th>State</th><th>Interface</th><th>Allowed IPs</th><th>Endpoint</th><th>Last handshake</th><th>RX</th><th>TX</th><th>Actions</th></tr></thead><tbody>'+adminPeers.map(p=>{const banned=adminBanned.has(p.public_key),revoked=adminRevoked.has(p.public_key);return `<tr><td class="${stateClass(p.state)}"><b>${esc(revoked?'revoked':banned?'banned':p.state)}</b></td><td>${esc(p.interface)}<div class="small">${esc(p.source)}</div></td><td>${esc((p.allowed_ips||[]).join(', '))}</td><td>${esc(p.endpoint||'—')}</td><td>${esc(fmtAge(p.handshake_age_seconds,p.state))}</td><td>${esc(fmtBytes(p.rx_bytes))}</td><td>${esc(fmtBytes(p.tx_bytes))}</td><td><div class="admin-actions">${revoked?'<span class="bad">Revoked</span>':banned?`<button class="btn" onclick="unbanAdminPeer('${esc(p.public_key)}')">Unban</button>`:`<button class="btn" onclick="banAdminPeer('${esc(p.public_key)}')">Ban</button>`}${revoked?'':`<button class="btn danger" onclick="revokeAdminPeer('${esc(p.public_key)}')">Revoke</button>`}</div></td></tr>`}).join('')+'</tbody></table>'}
  function renderForwardRules(){const el=document.getElementById('adminForwardRules'),rules=Array.isArray(adminForwarding.rules)?adminForwarding.rules:[];if(!rules.length){el.innerHTML='<p class="small">No persistent server-owned forwarding rules.</p>';return}el.innerHTML='<table><thead><tr><th>Enabled</th><th>Protocol</th><th>External</th><th>Target</th><th>Actions</th></tr></thead><tbody>'+rules.map(r=>`<tr><td>${r.enabled?'<span class="ok">On</span>':'<span class="warn">Off</span>'}</td><td>${esc(r.protocol)}</td><td>${esc(r.from)}${Number(r.to)!==Number(r.from)?'–'+esc(r.to):''}</td><td>${esc(r.target_ip)}${Number(r.target_port)>0?':'+esc(r.target_port):' (same port)'}</td><td class="admin-actions"><button class="btn" onclick="toggleAdminForward('${esc(r.id)}')">${r.enabled?'Disable':'Enable'}</button><button class="btn danger" onclick="deleteAdminForward('${esc(r.id)}')">Delete</button></td></tr>`).join('')+'</tbody></table>'}
  function renderProxyConnections(){
    const coverage=document.getElementById('adminProxyCoverage'),flows=document.getElementById('adminProxyFlows'),transports=document.getElementById('adminProxyTransports');
    coverage.innerHTML=adminCoverage.length?adminCoverage.map(c=>`<p class="${c.state==='available'?'':'warn'}"><b>${esc(c.backend)}</b> · ${c.state==='available'?`${esc(c.count)} observed · ${esc(c.observed_at)}`:'Observation unavailable'}<br>${esc(c.detail)}</p>`).join(''):'<p class="warn">Proxy observation coverage is unavailable.</p>';
    const nativeAvailable=adminCoverage.some(c=>c.backend!=='other-proxy-tcp'&&c.state==='available'),tcpAvailable=adminCoverage.some(c=>c.backend==='other-proxy-tcp'&&c.state==='available');
    flows.innerHTML=adminFlows.length?'<table><thead><tr><th>Protocol</th><th>Source endpoint</th><th>Started</th><th>Upload</th><th>Download</th><th>Identity</th><th>Action</th></tr></thead><tbody>'+adminFlows.map((f,index)=>`<tr><td>${esc(f.protocol)}<div class="small">${esc(f.network)}</div></td><td><code>${esc(f.source_endpoint)}</code></td><td>${esc(f.started_at)}</td><td>${esc(fmtBytes(f.upload_bytes))}</td><td>${esc(fmtBytes(f.download_bytes))}</td><td class="small">${esc(f.identity)}</td><td><button class="btn" data-proxy-flow-index="${index}">Disconnect</button></td></tr>`).join('')+'</tbody></table>':`<p class="small">${nativeAvailable?'No active flows returned by available native controllers.':'Live native flows are unavailable.'}</p>`;
    flows.querySelectorAll('[data-proxy-flow-index]').forEach(button=>button.addEventListener('click',async()=>{const flow=adminFlows[Number(button.dataset.proxyFlowIndex)];if(!flow)return;button.disabled=true;const feedback=document.getElementById('adminProxyAction');feedback.textContent='Disconnecting the selected flow…';try{await api('/api/admin/proxy-connections/close',{method:'POST',body:{backend:flow.backend,id:flow.id}});await refreshServerAdmin();feedback.textContent='Selected flow stopped. The client can reconnect.'}catch(e){await refreshServerAdmin();feedback.textContent='Disconnect could not be confirmed. '+e.message}}));
    transports.innerHTML=adminTransports.length?'<table><thead><tr><th>Configured protocol</th><th>Source endpoint</th><th>Local endpoint</th><th>TCP upload</th><th>TCP download</th><th>Observed process</th><th>Authentication</th></tr></thead><tbody>'+adminTransports.map(t=>`<tr><td>${esc(t.protocol)}</td><td><code>${esc(t.source_endpoint)}</code></td><td><code>${esc(t.local_endpoint)}</code></td><td>${t.upload_bytes==null?'Unavailable':esc(fmtBytes(t.upload_bytes))}</td><td>${t.download_bytes==null?'Unavailable':esc(fmtBytes(t.download_bytes))}</td><td>${esc(t.process||'Unavailable in this PID namespace')}</td><td>Unknown</td></tr>`).join('')+'</tbody></table>':`<p class="small">${tcpAvailable?'No established TCP sockets observed on these configured proxy ports.':'TCP transport observation is unavailable.'}</p>`;
  }
  window.setAdminSetting=async function(key,value){try{await api('/api/admin/settings',{method:'PUT',body:{[key]:value}});await refreshServerAdmin()}catch(e){alert('Setting failed: '+e.message)}};
  let hy2Prepared=null,hy2Busy=false;
  const hy2=id=>document.getElementById('hy2'+id);
  function resetHy2(keepLink=false){hy2Prepared=null;hy2('Apply').disabled=true;if(!keepLink){hy2('LinkBox').hidden=true;hy2('LinkText').value=''}}
  hy2('Masking').onchange=()=>resetHy2();hy2('ProfileFormat').onchange=()=>resetHy2();
  hy2('CopyLink').onclick=()=>{const input=hy2('LinkText');input.select();input.setSelectionRange(0,input.value.length);try{if(!document.execCommand('copy'))throw new Error('Select and copy the link above.');hy2('Feedback').textContent='Link copied. Apply, then import/select this link in your Hysteria2 app to reconnect.'}catch(e){hy2('Feedback').textContent='Select and copy the private link above before Apply.'}};
  async function refreshHy2(){if(hy2Busy)return;try{const d=await api('/api/admin/hysteria2');hy2('Masking').checked=d.masking;hy2('Masking').disabled=!d.apply_available;hy2('Prepare').disabled=!d.apply_available;hy2('Feedback').textContent=d.apply_available?`Traffic masking is ${d.masking?'on':'off'}. Choose a setting, then download its updated profile before Apply.`:d.reason;resetHy2()}catch(e){hy2('Masking').disabled=true;hy2('Prepare').disabled=true;hy2('Feedback').textContent=e.message;resetHy2()}}
  hy2('Prepare').onclick=async()=>{hy2Busy=true;resetHy2();hy2('Prepare').disabled=true;hy2('Masking').disabled=true;hy2('ProfileFormat').disabled=true;hy2('Feedback').textContent='Preparing the profile for your chosen setting…';try{const masking=hy2('Masking').checked,format=hy2('ProfileFormat').value,d=await api('/api/admin/hysteria2/preview',{method:'POST',body:{masking}});const r=await fetch('/api/admin/hysteria2/profile?'+new URLSearchParams({masking:masking?'1':'0',revision:d.revision,format}),{cache:'no-store'});if(!r.ok){let error={};try{error=await r.json()}catch{}throw new Error(error.error||`HTTP ${r.status}`)}const blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=format==='uri'?'ai-board-hysteria2-link.txt':format==='bundle'?'router-vpn-bundle.json':format==='official'?'ai-board-hysteria2-official.zip':'router-vpn-hysteria2.json';if(format==='uri'){hy2('LinkText').value=(await blob.text()).trim();hy2('LinkBox').hidden=false}a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);hy2Prepared={masking,revision:d.revision};hy2('Apply').disabled=false;hy2('Feedback').textContent='Profile downloaded. Keep it available. Apply will briefly disconnect Hysteria2; then import/select this profile to reconnect.'}catch(e){hy2('Feedback').textContent='Profile preparation failed: '+e.message}finally{hy2Busy=false;hy2('Prepare').disabled=false;hy2('Masking').disabled=false;hy2('ProfileFormat').disabled=false}};
  hy2('Apply').onclick=async()=>{if(!hy2Prepared||hy2Prepared.masking!==hy2('Masking').checked)return;hy2Busy=true;hy2('Apply').disabled=true;hy2('Prepare').disabled=true;hy2('Masking').disabled=true;hy2('Feedback').textContent='Applying and verifying Hysteria2. If this tunnel disconnects, reconnect using the profile you already downloaded.';try{await api('/api/admin/hysteria2',{method:'POST',body:{...hy2Prepared,profile_downloaded:true}});hy2('Feedback').textContent='Applied and verified. Import/select the downloaded profile on every client using shared Hysteria2. Reload this page for current method downloads.';resetHy2(true)}catch(e){hy2('Feedback').textContent='Apply could not be confirmed: '+e.message+'. Reconnect using the downloaded profile, or check the server from your home LAN.'}finally{hy2Busy=false;hy2('Prepare').disabled=false;hy2('Masking').disabled=false}};
  window.banAdminPeer=async function(key){const p=adminPeers.find(x=>x.public_key===key);if(!p)return;try{await api('/api/admin/clients/ban',{method:'POST',body:peerPayload(p)});await refreshServerAdmin()}catch(e){alert('Ban failed: '+e.message)}};
  window.unbanAdminPeer=async function(key){try{await api('/api/admin/clients/unban',{method:'POST',body:{public_key:key}});await refreshServerAdmin()}catch(e){alert('Unban failed: '+e.message)}};
  window.revokeAdminPeer=async function(key){const p=adminPeers.find(x=>x.public_key===key);if(!p)return;if(!confirm('Revoke this peer? This removes the live WireGuard-family peer and persists the revocation. Use a newly issued node/client profile to restore access.'))return;try{await api('/api/admin/clients/revoke',{method:'POST',body:peerPayload(p)});await refreshServerAdmin()}catch(e){alert('Revoke failed: '+e.message)}};
  window.addAdminForwardRule=async function(){const from=Number(document.getElementById('adminFwdFrom').value),to=Number(document.getElementById('adminFwdTo').value||from),target=Number(document.getElementById('adminFwdTarget').value||0),ip=document.getElementById('adminFwdIP').value.trim(),protocol=document.getElementById('adminFwdProto').value;try{await api('/api/admin/forwarding',{method:'POST',body:{protocol,from,to,target_ip:ip,target_port:target,enabled:true}});document.getElementById('adminFwdFrom').value='';document.getElementById('adminFwdTo').value='';document.getElementById('adminFwdIP').value='';document.getElementById('adminFwdTarget').value='0';await refreshServerAdmin()}catch(e){alert('Forwarding rule failed: '+e.message)}};
  window.toggleAdminForward=async function(id){const r=(adminForwarding.rules||[]).find(x=>x.id===id);if(!r)return;try{await api('/api/admin/forwarding',{method:'POST',body:{...r,enabled:!r.enabled}});await refreshServerAdmin()}catch(e){alert('Forwarding update failed: '+e.message)}};
  window.deleteAdminForward=async function(id){if(!confirm('Delete this persistent forwarding rule?'))return;try{await api('/api/admin/forwarding/'+encodeURIComponent(id),{method:'DELETE'});await refreshServerAdmin()}catch(e){alert('Delete failed: '+e.message)}};
  window.refreshServerAdmin=async function(){
    refreshHy2();
    const epoch=++adminRefreshEpoch;
    const summary=document.getElementById('adminSummary'),clientsEl=document.getElementById('adminClients'),listenersEl=document.getElementById('adminListeners'),capsEl=document.getElementById('adminCapabilities');
    adminFlows=[];adminTransports=[];adminCoverage=[];renderProxyConnections();
    summary.innerHTML=card('Status','Loading…','Reading router-agent');
    try{
      const [clients,status,settings,forwarding]=await Promise.all([api('/api/admin/clients'),api('/api/admin/status'),api('/api/admin/settings'),api('/api/admin/forwarding')]);
      if(epoch!==adminRefreshEpoch)return;
      adminPeers=Array.isArray(clients.clients)?clients.clients:[];adminSettings=settings.settings||{};adminForwarding=forwarding||{rules:[]};adminBanned=new Set((settings.banned_peers||[]).map(x=>x.public_key));adminRevoked=new Set((settings.revoked_peers||[]).map(x=>x.public_key));
      adminFlows=Array.isArray(clients.proxy_connections)?clients.proxy_connections:[];adminTransports=Array.isArray(clients.proxy_transports)?clients.proxy_transports:[];adminCoverage=Array.isArray(clients.proxy_coverage)?clients.proxy_coverage:[];adminPeerSources=Array.isArray(clients.coverage?.sources)?clients.coverage.sources:[];adminPeerErrors=Array.isArray(clients.errors)?clients.errors:[];
      const listeners=Array.isArray(status.listeners)?status.listeners:[],recent=adminPeers.filter(x=>x.state==='recent-handshake'&&!adminBanned.has(x.public_key)).length,reserved=Array.isArray(status.reserved_ports)?status.reserved_ports:[],active=Array.isArray(status.active_reserved_ports)?status.active_reserved_ports:[],rules=Array.isArray(adminForwarding.rules)?adminForwarding.rules:[];
      summary.innerHTML=card('Recently active peers',adminPeerSources.length?recent:'Unavailable',adminPeerSources.length?`${adminPeers.length} WireGuard-family peer(s) discovered`:'No successful WireGuard-family observation',adminPeerSources.length?(recent?'ok':''):'warn')+card('Forwarding master',adminSettings.forwarding_master?'ON':'OFF',`${rules.filter(x=>x.enabled).length}/${rules.length} persistent rule(s) enabled`,adminSettings.forwarding_master?'ok':'warn')+card('Home LAN access',adminSettings.lan_access?'ON':'OFF',`${active.length}/${reserved.length} protected port(s) listening`,adminSettings.lan_access?'ok':'warn');
      renderPolicy();renderClients();renderForwardRules();renderProxyConnections();if(!adminPeerSources.length)clientsEl.innerHTML='<p class="warn">WireGuard-family peer observation is unavailable.</p>';if(adminPeerErrors.length)clientsEl.insertAdjacentHTML('beforeend',`<p class="warn">${esc(adminPeerErrors.join(' • '))}</p>`);
      listenersEl.innerHTML='<table><thead><tr><th>Protocol</th><th>Address</th><th>Port</th><th>Protected</th></tr></thead><tbody>'+listeners.map(x=>`<tr><td>${esc(x.protocol)}</td><td><code>${esc(x.address)}</code></td><td>${esc(x.port)}</td><td>${reserved.includes(Number(x.port))?'<span class="ok">Yes</span>':'No'}</td></tr>`).join('')+'</tbody></table>';
      const caps={...(status.capabilities||{}),...(settings.capabilities||{})};delete caps.server_update;delete caps.recovery_actions;capsEl.innerHTML=Object.entries(caps).map(([k,v])=>`<span class="pill ${v?'ok':'warn'}">${esc(k.replaceAll('_',' '))}: ${v?'ready':'unavailable in this admin plane'}</span>`).join('')+(status.errors?.length?`<p class="warn">Diagnostics: ${esc(status.errors.join(' • '))}</p>`:'');
    }catch(e){if(epoch!==adminRefreshEpoch)return;adminFlows=[];adminTransports=[];adminCoverage=[];renderProxyConnections();summary.innerHTML=card('Server admin','Unavailable',e.message,'bad');clientsEl.innerHTML=`<p class="bad">${esc(e.message)}</p>`;listenersEl.innerHTML='<p class="small">No live listener data.</p>';capsEl.textContent='Server administration could not be loaded.'}
  };
  if(location.hash==='#server-admin'){gotoTab('server-admin');refreshServerAdmin()}
})();
</script>
<script id="routerVpnEnrollmentScript">
(()=>{
 const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 let epoch=0;
 async function request(path,method='GET',body){const response=await fetch(path,{method,credentials:'same-origin',cache:'no-store',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});let value={};try{value=await response.json()}catch{}if(!response.ok||value.ok!==true)throw Error(value.error||`HTTP ${response.status}`);return value}
 const feedback=()=>document.getElementById('enrollmentFeedback');
 window.refreshEnrolledDevices=async()=>{const current=++epoch,element=document.getElementById('enrolledDevices');if(!element)return;try{const value=await request('/api/admin/enrollments');if(current!==epoch)return;const rows=Array.isArray(value.devices)?value.devices:[],target=value.forwarding_target_lan_ip||'this server’s LAN IP';if(!rows.length){element.innerHTML='<p class="small">No individually enrolled devices. Legacy shared profiles appear in the observations above.</p>';return}element.innerHTML='<table><thead><tr><th>Device</th><th>Policy / native owners</th><th>Activity</th><th>Dedicated public ports</th><th>Actions</th></tr></thead><tbody>'+rows.map(row=>{const ports=[...new Set((row.ports||[]).filter(p=>p.port>=30000&&p.port<=31999).map(p=>`${p.port}/${p.network}`))];const owners=(row.runtime||[]).map(r=>`${r.family}: ${r.state}`).join(' · ');const flows=row.native_flows||[];return `<tr><td><b>${esc(row.name)}</b><div class="small">${esc(row.id.slice(0,8))} · generation ${esc(row.revision)}</div></td><td>${esc(row.state)}<div class="small">${esc(owners)}</div>${row.error?`<div class="warn">${esc(row.error)}</div>`:''}</td><td>${Number(row.native_sources_available)>0?(flows.length?`${esc(row.native_flow_count??flows.length)} accepted native flow(s)`:'No accepted flows returned by available native controllers'):'Native flow observation unavailable'}<div class="small">${esc(row.native_sources_available||0)}/${esc(row.native_sources_total||2)} native controllers available${row.activity_truncated?' · showing at most 16 details per kind':''}</div><div class="small">${esc(row.activity_detail||'Other protocol transports do not prove authentication.')}</div><div class="small">${row.tcp_observation_available?esc(row.tcp_activity_count??(row.tcp_activity||[]).length)+' TCP transport observation(s)':'TCP observation unavailable'} · ${row.udp_observation_available?esc(row.udp_activity_count??(row.udp_activity||[]).length)+' recent UDP tuple(s)':'UDP observation unavailable'}, authentication unknown</div>${(row.tcp_activity||[]).slice(0,12).map(t=>`<div class="small">TCP ${esc(t.source_endpoint)} → ${esc(t.local_endpoint)}</div>`).join('')}${(row.udp_activity||[]).slice(0,12).map(t=>`<div class="small">UDP ${esc(t.source_endpoint)} → ${esc(t.local_endpoint)} · expires in ${esc(t.timeout_seconds)}s</div>`).join('')}${flows.map(f=>`<div class="small">${esc(f.protocol)} ${esc(f.network)} · ${esc(f.source_endpoint)} · ↑${esc(f.upload_bytes)} B ↓${esc(f.download_bytes)} B</div>`).join('')}</td><td class="small">${esc(ports.join(', '))}<div class="small">Forward these exact WAN ports to ${esc(target)} at the same ports. Add these extra mappings on the upstream router; the original ASUS helper does not add them automatically.</div></td><td><div class="admin-actions">${row.bundle_available?`<a class="btn" download="router-vpn-device-${esc(row.id.slice(0,8))}.json" href="/api/admin/enrollments/${esc(row.id)}/bundle">Private bundle</a>`:''}${row.state!=='revoked'?`<button class="btn" data-device="${esc(row.id)}" data-action="${row.state==='banned'||row.state==='failed'||row.state==='pending'?'unban':'ban'}">${row.state==='banned'||row.state==='failed'||row.state==='pending'?'Unban':'Ban'}</button><button class="btn" data-device="${esc(row.id)}" data-action="disconnect">Disconnect</button><button class="btn danger" data-device="${esc(row.id)}" data-action="revoke">Revoke</button>`:'<span class="bad">Revoked permanently</span>'}</div></td></tr>`}).join('')+'</tbody></table>';element.querySelectorAll('[data-device]').forEach(button=>button.onclick=async()=>{const action=button.dataset.action;if(action==='revoke'&&!confirm('Permanently revoke this enrollment and stop its native sessions? Previously held legacy shared credentials retain their existing access.'))return;button.disabled=true;feedback().textContent='Applying device policy and verifying native owners…';try{await request(`/api/admin/enrollments/${button.dataset.device}/${action}`,'POST',{});feedback().textContent=action==='disconnect'?'This enrollment’s sessions restarted. Its credentials can reconnect.':'Device policy verified.'}catch(error){feedback().textContent='Policy could not be fully confirmed: '+error.message}await window.refreshEnrolledDevices()})}catch(error){if(current===epoch)element.innerHTML=`<p class="warn">Device enrollment unavailable: ${esc(error.message)}</p>`}};
 const create=document.getElementById('enrollmentCreate');create.onclick=async()=>{const name=document.getElementById('enrollmentName').value.trim();if(!name){feedback().textContent='Enter a device name.';return}create.disabled=true;feedback().textContent='Creating independent credentials and verifying native owners…';try{await request('/api/admin/enrollments','POST',{name});document.getElementById('enrollmentName').value='';feedback().textContent='Device enrolled. Import its private bundle on that device.'}catch(error){feedback().textContent='Enrollment was not published: '+error.message}finally{create.disabled=false;await window.refreshEnrolledDevices()}};
 const refreshAdmin=window.refreshServerAdmin;if(typeof refreshAdmin==='function')window.refreshServerAdmin=async(...args)=>{const results=await Promise.all([refreshAdmin(...args),window.refreshEnrolledDevices()]);return results[0]};
 if(location.hash==='#server-admin')window.refreshEnrolledDevices();
})();
</script>
'''


def _inject_admin_ui(text: str) -> str:
    if 'data-tab="server-admin"' in text:
        return text
    marker = '<div id="wizard" class="overlay"'
    if marker not in text:
        raise RuntimeError("Setup Center HTML no longer has the wizard marker")
    text = text.replace(marker, ADMIN_PANEL + "\n" + marker, 1)
    if "</body>" not in text:
        raise RuntimeError("Setup Center HTML has no body terminator")
    return text.replace("</body>", ADMIN_SCRIPT + "\n</body>", 1)


def _mutation_route(path: str, method: str) -> bool:
    allowed = ADMIN_MUTATION_EXACT.get(path)
    if allowed and method in allowed:
        return True
    prefix = "/api/admin/forwarding/"
    return method == "DELETE" and path.startswith(prefix) and bool(path[len(prefix):]) and "/" not in path[len(prefix):]


class Handler(_broker.Handler):
    server_version = "RouterVPNSetupCenter/6"

    def _hysteria2(self, path: str, method: str) -> bool:
        if path not in ("/api/admin/hysteria2", "/api/admin/hysteria2/preview", "/api/admin/hysteria2/profile"):
            return False
        if not self._require_auth():
            return True
        try:
            selected = _masking.selection(self.server.base_dir)
            if method == "GET" and path == "/api/admin/hysteria2":
                try:
                    _masking.owner(selected)
                    available, reason = True, ""
                except ValueError as error:
                    available, reason = False, str(error)
                self._json(200, {"ok": True, "masking": selected["masking"], "revision": selected["revision"],
                                 "apply_available": available, "reason": reason})
            elif method == "POST" and path in ("/api/admin/hysteria2", "/api/admin/hysteria2/preview"):
                body = self._read_body_json(4096)
                expected = {"masking"} if path.endswith("/preview") else {"masking", "revision", "profile_downloaded"}
                if set(body) != expected or type(body.get("masking")) is not bool:
                    raise ValueError("Supply the supported traffic masking setting")
                if path.endswith("/preview"):
                    self._json(200, {"ok": True, "masking": body["masking"], "revision": selected["revision"]})
                else:
                    if body.get("profile_downloaded") is not True:
                        raise ValueError("Download the updated profile before Apply")
                    result = _masking.apply(self.server.base_dir, body["masking"], body.get("revision"))
                    self._json(200, {"ok": True, "masking": result["masking"], "revision": result["revision"]})
            elif method == "GET" and path.endswith("/profile"):
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
                if (set(query) != {"masking", "revision", "format"} or any(len(v) != 1 for v in query.values())
                        or query["masking"][0] not in ("0", "1") or query["revision"][0] != selected["revision"]):
                    raise ValueError("The profiles changed. Prepare the updated profile again")
                masking, format = query["masking"][0] == "1", query["format"][0]
                raw, name, content_type = self._hysteria2_profile(selected, masking, format)
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers(); self.wfile.write(raw)
            else:
                self.send_error(405)
        except ValueError as error:
            self._json(409, {"ok": False, "error": str(error)})
        except Exception as error:
            self._json(503, {"ok": False, "error": str(error)})
        return True

    def _hysteria2_profile(self, selected, masking, format):
        if format == "bundle":
            bundle = json.loads(_broker.read_verified_regular(self.server.base_dir / "client-bundle/router-vpn-bundle.json", private=True))
            return _masking.encoded(_masking.overlay_bundle(bundle, selected["proxy"], masking, selected["ca_bytes"], selected["server_pin"])), "router-vpn-bundle.json", "application/json"
        config = copy.deepcopy(selected["client"])
        _masking.overlay_config(config, selected["proxy"], masking)
        proxy = next(v for v in config["outbounds"] if v.get("tag") == "proxy")
        certificate = selected["ca_bytes"].decode()
        proxy["tls"].pop("certificate_path", None)
        proxy["tls"]["certificate"] = [certificate]
        if format == "sing-box":
            return _masking.encoded(config), "router-vpn-hysteria2.json", "application/json"
        if format not in ("official", "uri"):
            raise ValueError("Choose a supported Hysteria2 profile format")
        pin = selected["server_pin"]
        dns = config["dns"]["servers"][0]
        profile, ca = _masking._imports.hysteria2_official_profile(config, pin, {"protocol": "udp", "host": dns["server"], "port": 53})
        if format == "uri":
            return (profile["server"] + "\n").encode(), "ai-board-hysteria2-link.txt", "text/plain; charset=utf-8"
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
            output.writestr("router-vpn-hysteria2-official.json", _masking.encoded(profile))
            output.writestr("router-vpn-hysteria2-ca.pem", ca)
        return archive.getvalue(), "ai-board-hysteria2-official.zip", "application/zip"

    def _metadata_bytes(self, name: str) -> bytes:
        raw = _broker.read_verified_regular(Path(self.server.static_dir) / name, private=True)
        if name == "setup-assets.json":
            selected = _masking.selection(self.server.base_dir)
            value = _masking.overlay_setup(json.loads(raw), selected["proxy"], selected["masking"], selected["ca_bytes"], selected["server_pin"])
            return json.dumps(value, separators=(",", ":")).encode() + b"\n"
        if name in ("index.html", "router-vpn-device-setup.html"):
            render = getattr(self, "_inject_product_ui", None)
            text = (render(raw.decode()) if render else
                    _inject_admin_ui(_masking.overlay_html(raw.decode(), self.server.base_dir)))
            return text.encode()
        return raw

    def _proxy_enrollment(self, path: str, method: str) -> bool:
        valid = path == "/api/admin/enrollments" and method in ("GET", "POST")
        valid = valid or bool(re.fullmatch(r"/api/admin/enrollments/[0-9a-f]{32}/bundle", path)) and method == "GET"
        valid = valid or bool(re.fullmatch(r"/api/admin/enrollments/[0-9a-f]{32}/(?:ban|unban|revoke|disconnect)", path)) and method == "POST"
        if not valid:
            return False
        if not self._require_auth():
            return True
        try:
            source = Path(os.environ.get("ROUTER_VPN_ENROLLMENT_DISCOVERY", "/run/router-vpn-enrollment-discovery/manager.json")).absolute()
            before = source.lstat()
            if before.st_uid != os.geteuid() or before.st_nlink != 1:
                raise ValueError("unowned enrollment discovery")
            for parent in source.parents:
                info = parent.lstat()
                sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
                if info.st_uid not in (0, os.geteuid()) or stat.S_IMODE(info.st_mode) & 0o022 and not sticky_root:
                    raise ValueError("unsafe enrollment discovery directory")
            raw = _broker.read_verified_regular(source, limit=8192, private=True)
            after = source.lstat()
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_uid, before.st_nlink) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_uid, after.st_nlink):
                raise ValueError("enrollment discovery changed during read")
            descriptor = json.loads(raw)
            if set(descriptor) != {"version", "address"} or type(descriptor["version"]) is not int or not isinstance(descriptor["address"], str):
                raise ValueError("invalid enrollment discovery")
            address = descriptor["address"]
            host, port = address.rsplit(":", 1)
            if descriptor.get("version") != 1 or not ipaddress.ip_address(host.strip("[]")).is_loopback or not port.isdecimal() or not 1024 <= int(port) <= 65535:
                raise ValueError("invalid enrollment manager address")
            self._proxy_admin("http://" + address, path, method, timeout=100, limit=32 << 20 if path.endswith("/bundle") else MAX_ADMIN_RESPONSE)
        except Exception:
            self._json(503, {"ok": False, "error": "The private device enrollment manager is unavailable."})
        return True

    def _proxy_admin(self, base: str, path: str, method: str = "GET", *, timeout: int = 5, limit: int = MAX_ADMIN_RESPONSE) -> None:
        body = None
        headers = {"Authorization": f"Bearer {self.server.setup_token}", "Accept": "application/json"}
        if method in ("POST", "PUT", "PATCH"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._json(400, {"ok": False, "error_code": "bad_request", "error": "invalid Content-Length"})
                return
            if length <= 0 or length > MAX_ADMIN_REQUEST:
                self._json(400, {"ok": False, "error_code": "bad_request", "error": "admin request body size is invalid"})
                return
            body = self.rfile.read(length)
            try:
                parsed = json.loads(body)
            except Exception as exc:
                self._json(400, {"ok": False, "error_code": "bad_request", "error": f"invalid JSON: {exc}"})
                return
            if not isinstance(parsed, dict):
                self._json(400, {"ok": False, "error_code": "bad_request", "error": "admin request must be a JSON object"})
                return
            body = json.dumps(parsed, separators=(",", ":")).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=body, headers=headers, method=method)
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoAdminRedirect())
            with opener.open(req, timeout=timeout) as response:
                response_body = response.read(limit + 1)
                status = int(response.status)
                content_type = response.headers.get("Content-Type", "application/json")
            if len(response_body) > limit:
                raise RuntimeError("router-agent admin response exceeds safety limit")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(16384).decode("utf-8", "replace").strip()
            except Exception:
                detail = ""
            self._json(exc.code, {"ok": False, "error_code": "router_admin_rejected", "error": detail or f"router-agent returned HTTP {exc.code}"})
        except Exception as exc:
            self._json(503, {"ok": False, "error_code": "router_admin_unavailable", "error": f"router-agent admin plane unavailable: {type(exc).__name__}: {exc}"})

    def _serve_setup_html(self, name: str) -> None:
        path = Path(self.server.static_dir) / name
        try:
            raw = _broker.read_verified_regular(path, private=True)
            text = _inject_admin_ui(_masking.overlay_html(raw.decode("utf-8"), self.server.base_dir))
        except FileNotFoundError:
            self.send_error(404)
            return
        except Exception as exc:
            self._json(500, {"ok": False, "error_code": "setup_ui_error", "error": str(exc)})
            return
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if self._hysteria2(path, "GET"):
            return
        if path in ("/setup-assets.json", "/SHA256SUMS"):
            if self._require_auth():
                try:
                    if path == "/setup-assets.json":
                        body = self._metadata_bytes("setup-assets.json")
                        content_type = "application/json"
                    else:
                        # These three responses include current node state/UI;
                        # their served bytes, rather than an older publication,
                        # must match the authenticated static-file manifest.
                        lines = _broker.read_verified_regular(Path(self.server.static_dir) / "SHA256SUMS", private=True).decode().splitlines()
                        rendered = {"setup-assets.json", "index.html", "router-vpn-device-setup.html"}
                        result = []
                        for line in lines:
                            digest, name = line.split(None, 1)
                            if name in rendered:
                                digest = hashlib.sha256(self._metadata_bytes(name)).hexdigest()
                            result.append(digest + "  " + name)
                        body = ("\n".join(result) + "\n").encode()
                        content_type = "text/plain; charset=utf-8"
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers(); self.wfile.write(body)
                except Exception as error:
                    self._json(503, {"ok": False, "error": str(error)})
            return
        if self._proxy_enrollment(path, "GET"):
            return
        if path in ADMIN_READ_ROUTES:
            if not self._require_auth():
                return
            self._proxy_admin(ADMIN_READ_BASE, path)
            return
        if _mutation_route(path, "GET"):
            if not self._require_auth():
                return
            self._proxy_admin(ADMIN_MUTATION_BASE, path)
            return
        if path in ("/", "/index.html", "/router-vpn-device-setup.html"):
            if self._bootstrap_cookie():
                return
            if not self._require_auth():
                return
            self._serve_setup_html("index.html" if path in ("/", "/index.html") else "router-vpn-device-setup.html")
            return
        super().do_GET()

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if self._hysteria2(path, "POST"):
            return
        if self._proxy_enrollment(path, "POST"):
            return
        if _mutation_route(path, "POST"):
            if not self._require_auth():
                return
            self._proxy_admin(ADMIN_MUTATION_BASE, path, "POST")
            return
        super().do_POST()

    def do_PUT(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if not _mutation_route(path, "PUT"):
            self.send_error(404)
            return
        if not self._require_auth():
            return
        self._proxy_admin(ADMIN_MUTATION_BASE, path, "PUT")

    def do_DELETE(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if _mutation_route(path, "DELETE"):
            if not self._require_auth():
                return
            self._proxy_admin(ADMIN_MUTATION_BASE, path, "DELETE")
            return
        super().do_DELETE()


class Server(_broker.Server):
    pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="/opt/router-vpn")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8786)
    args = ap.parse_args()
    base = Path(os.path.abspath(os.path.expanduser(args.base)))
    _broker.validate_private_directory(base)
    static = _broker.validate_private_directory(base / "downloads")
    _broker.cleanup_stale_temp()
    server = Server((args.bind, args.port), Handler, base, static)
    print(f"AI-Board-VPN Setup Center on {args.bind}:{args.port}; authenticated downloads + loopback read/mutation admin proxy", flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

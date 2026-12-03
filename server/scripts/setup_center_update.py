#!/usr/bin/env python3
"""Authenticated Setup Center UI for rollback-safe exact-SHA Portainer updates."""

UPDATE_PANEL = r'''
<style id="rvpn-update-style">
#rvpn-update-card .rvpn-update-grid{display:grid;grid-template-columns:1.1fr 1fr 1fr;gap:10px;margin-top:12px}
#rvpn-update-card .rvpn-update-state{font-size:20px;font-weight:800;margin:4px 0}
#rvpn-update-card input{width:100%;box-sizing:border-box}
@media(max-width:760px){#rvpn-update-card .rvpn-update-grid{grid-template-columns:1fr}}
</style>
<script id="rvpn-update-script">
(()=>{
 let installed=false, checkedSha='', checkVersion=0, applying=false;
 const el=id=>document.getElementById('rvpn-update-'+id);
 const exactSHA=value=>typeof value==='string'&&/^[0-9a-f]{40}$/.test(value);
 const pendingKey='routervpn.update.pending.v1';
 function rememberPending(value){
   try{if(value)sessionStorage.setItem(pendingKey,JSON.stringify(value));else sessionStorage.removeItem(pendingKey)}catch{}
 }
 async function api(path,body){
   const options={credentials:'same-origin',cache:'no-store'};
   if(body) Object.assign(options,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
   const response=await fetch('/api/admin/update/'+path,options);
   const raw=await response.text();
   let data;
   try{data=JSON.parse(raw)}catch{}
   if(!response.ok||data?.ok!==true){
     const error=new Error(data?.error||raw.slice(0,512)||'HTTP '+response.status);
     error.uncertain=data?.error_code==='router_admin_unavailable'||(!data&&response.status>=500);
     throw error;
   }
   return data;
 }
 function setNote(text,kind=''){const el=document.getElementById('rvpn-update-note');if(!el)return;el.textContent=text||'';el.className='small '+kind}
 function install(){
   if(installed)return true;
   const panel=document.querySelector('section[data-tab="release-status"]');if(!panel)return false;
   const card=document.createElement('div');card.className='card';card.id='rvpn-update-card';card.innerHTML=`<div class="row"><div class="grow"><h2 style="margin-bottom:4px">Update AI-Board-VPN</h2><div class="small">Portainer-owned exact-SHA update. The controller requires production approval for the exact release commit. Docker prune is disabled and failed core health automatically restores the previous stack.</div></div><button class="btn" type="button" onclick="refreshRouterVpnUpdate()">Refresh</button></div><div class="rvpn-update-grid"><div><div class="small">Update controller</div><div id="rvpn-update-state" class="rvpn-update-state">Loading…</div><div id="rvpn-update-current" class="small">Current SHA: —</div></div><div><div class="small">Exact target SHA (optional)</div><input id="rvpn-update-sha" autocomplete="off" spellcheck="false" maxlength="40" placeholder="Leave blank for latest verified release"><div class="admin-actions" style="margin-top:8px"><button class="btn" type="button" onclick="routerVpnCheckUpdate()">Check release</button></div></div><div><div class="small">Verified target</div><div id="rvpn-update-target" style="overflow-wrap:anywhere">Not checked</div><div class="admin-actions" style="margin-top:8px"><button id="rvpn-update-apply" class="btn primary" type="button" onclick="routerVpnApplyUpdate()" disabled>Apply verified SHA</button></div></div></div><div id="rvpn-update-note" class="small" style="margin-top:10px"></div>`;
   const hero=panel.querySelector('.card.hero');if(hero&&hero.nextSibling)panel.insertBefore(card,hero.nextSibling);else panel.appendChild(card);
   for(const tab of document.querySelectorAll('#tabs [data-tab="release-status"]'))tab.addEventListener('click',()=>setTimeout(window.refreshRouterVpnUpdate,0));
   el('sha').addEventListener('input',()=>{++checkVersion;checkedSha='';el('target').textContent='Not checked';el('apply').disabled=true});
   installed=true;
   let pending;
   try{pending=JSON.parse(sessionStorage.getItem(pendingKey))}catch{}
   if(exactSHA(pending?.target)&&typeof pending.id==='string'&&/^[0-9a-f]{32}$/.test(pending.id)){
     applying=true;el('target').textContent=pending.target;setNote('Checking the pending update request…','warn');
     pollAfterApply(pending.target,pending.id).finally(()=>{applying=false;rememberPending(null)});
   }
   return true;
 }
 function render(d){
   const s=d.state||{}, ready=d.configured===true&&exactSHA(d.current_sha);
   el('state').textContent=d.busy?String(s.status).toUpperCase():ready?'READY':d.configured?'STACK UNAVAILABLE':'SETUP REQUIRED';
   el('state').className='rvpn-update-state '+(d.busy?'warn':ready?'ok':'bad');
   el('current').textContent='Current SHA: '+(d.current_sha||'unknown');
   el('apply').disabled=applying||!ready||!!d.busy||!checkedSha;
   if(!applying&&!ready)setNote(d.configuration_reason||'The controller could not verify the current stack revision.','bad');
 }
 window.refreshRouterVpnUpdate=async()=>{
   if(!install())return;
   try{
     const d=await api('status');
     render(d);
     if(!applying&&d.configured===true&&exactSHA(d.current_sha)&&d.state?.message)setNote(d.state.message,d.state.status==='failed'?'bad':'');
   }catch(e){
     el('state').textContent='UNAVAILABLE';el('state').className='rvpn-update-state bad';el('apply').disabled=true;
     if(!applying)setNote(e.message,'bad');
   }
 };
 window.routerVpnCheckUpdate=async()=>{
   if(!install()||applying)return;
   const version=++checkVersion, raw=el('sha').value.trim().toLowerCase();
   checkedSha='';el('apply').disabled=true;el('target').textContent='Checking…';
   setNote('Checking same-commit production approval…');
   try{
     const d=await api('check',{sha:raw});
     if(version!==checkVersion)return;
     if(d.verified!==true||!exactSHA(d.sha)||!exactSHA(d.current_sha)||(raw&&d.sha!==raw))throw new Error('Invalid release verification response.');
     el('target').textContent=d.sha;
     if(d.sha===d.current_sha){setNote('This revision is already deployed.','ok');return}
     checkedSha=d.sha;el('apply').disabled=false;setNote('Production approval verified for this revision.','ok');
   }catch(e){if(version===checkVersion){el('target').textContent='Not verified';setNote(e.message,'bad')}}
 };
 async function pollAfterApply(target,id){
   for(let i=0;i<100;i++){
     await new Promise(resolve=>setTimeout(resolve,3000));
     let d;
     try{d=await api('status')}catch{continue}
     render(d);
     const s=d.state||{};
     if(s.request_id!==id||s.target_sha!==target)continue;
     if(s.status==='failed'){setNote(s.message||'Update failed.','bad');return}
     if(s.status==='complete'){
       if(d.current_sha!==target){setNote('Controller completed the request. Current stack revision could not be confirmed.','warn');return}
       setNote(s.from_sha===target?'This revision was already deployed.':s.message||'Update completed.','ok');return;
     }
     if(s.message)setNote(s.message,'warn');
   }
   setNote('The controller has not confirmed the outcome of this request. Refresh to see its latest state.','warn');
 }
 window.routerVpnApplyUpdate=async()=>{
   const target=checkedSha;
   if(applying||!target||!confirm('Apply the verified release '+target+' through Portainer?'))return;
   const id=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
   applying=true;checkedSha='';++checkVersion;el('apply').disabled=true;
   rememberPending({target,id});
   setNote('Applying the verified release…','warn');
   try{
     let d;
     try{d=await api('apply',{sha:target,request_id:id})}catch(e){
       if(!e.uncertain&&!(e instanceof TypeError))throw e;
       setNote('Update reply interrupted. Checking this request with the controller…','warn');
       await pollAfterApply(target,id);return;
     }
     if(d.sha!==target||d.request_id!==id)throw new Error('Controller reply does not identify this request.');
     if(d.tracked===true){await pollAfterApply(target,id);return}
     if(d.no_change===true&&d.from_sha===target)setNote('This revision was already deployed.','ok');
     else if(d.core_health_verified===true&&d.exact_compose_verified===true)setNote('Exact revision and core service health verified.','ok');
     else throw new Error('Controller reply did not confirm release health and revision.');
     el('current').textContent='Current SHA: '+target;
   }catch(e){setNote(e.message,'bad')}
   finally{applying=false;rememberPending(null)}
 };
 let tries=0;const timer=setInterval(()=>{tries++;if(install()||tries>40){clearInterval(timer);if(installed)window.refreshRouterVpnUpdate()}},50);
})();
</script>
'''

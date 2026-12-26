"""Fixed same-origin read-only operational monitoring assets."""

HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Operational monitoring</title><link rel="stylesheet" href="/dashboard-assets/dashboard.css">
<script src="/dashboard-assets/operations.js" defer></script></head>
<body><main><header><h1>Operational monitoring</h1>
<p>Last published readiness samples, not live probes or service control.</p>
<a href="/dashboard">Management dashboard</a></header>
<section><h2>Access</h2><form id="auth"><label for="token">Host operator access token</label>
<div class="controls"><input id="token" type="password" autocomplete="off" spellcheck="false" required maxlength="4096">
<button id="connect" type="submit">Connect</button><button id="refresh" type="button" disabled>Refresh snapshot</button>
<button id="disconnect" type="button">Disconnect</button></div></form>
<p id="status" role="status" aria-live="polite">Disconnected</p></section>
<section><h2>Readiness snapshot</h2><p id="summary" role="status"></p><p id="coverage"></p><p id="sample-time"></p>
<div id="services"></div><p class="muted">Counts and alerts describe the monitor's last committed round. No inference about unmonitored services, external availability, or production uptime is made.</p></section>
</main></body></html>"""

JS = """'use strict';
const $=id=>document.getElementById(id);
let token='',epoch=0,request=null,expiry=null;
function clearReport(){
  clearTimeout(expiry); expiry=null;
  for(const id of ['summary','coverage','sample-time','services']) $(id).textContent='';
}
function cancel(){
  ++epoch; if(request) request.abort(); request=null; clearReport();
}
function disconnect(){
  cancel(); token=''; $('token').value=''; $('refresh').disabled=true;
  $('status').textContent='Disconnected';
}
function render(data){
  const stale=()=>{$('summary').textContent='Stale snapshot: historical readiness only';};
  $('coverage').textContent=data.complete_inventory?'Full native inventory (17 listeners)':'Partial legacy inventory (9 of 17 listeners)';
  $('sample-time').textContent='Sampled '+new Date(data.checked_at*1000).toISOString()+
    ' · age at retrieval: '+data.age_seconds+' s · alert threshold: '+data.failure_threshold;
  $('summary').textContent=data.ready_services+' / '+data.monitored_services+
    ' monitored listeners ready; '+data.active_alerts+' active alerts at sampling';
  if(data.stale) stale();
  else expiry=setTimeout(stale,Math.max(0,(data.stale_after_seconds-data.age_seconds)*1000));
  const table=document.createElement('table'),thead=table.createTHead(),head=thead.insertRow();
  for(const label of ['Service','Status','Latency (ms)','Samples','Successful','Failure streak','Alert']){
    const th=document.createElement('th'); th.scope='col'; th.textContent=label; head.append(th);
  }
  const body=table.createTBody();
  for(const [name,row] of Object.entries(data.services)){
    const tr=body.insertRow();
    for(const value of [name,row.status,row.latency_ms,row.samples,row.successful_samples,
                         row.consecutive_failures,row.alert_active?'Active':'Inactive']){
      tr.insertCell().textContent=String(value);
    }
  }
  $('services').append(table);
}
async function refresh(){
  if(!token)return;
  cancel(); const current=epoch; request=new AbortController();
  $('status').textContent='Loading snapshot'; $('refresh').disabled=true;
  try{
    const response=await fetch('/v1/dashboard/operations',{headers:{Authorization:'Bearer '+token},
      cache:'no-store',credentials:'omit',redirect:'error',signal:request.signal});
    if(current!==epoch)return;
    if(!response.ok){
      if([401,403,404].includes(response.status)){token='';$('status').textContent='Not authorized';}
      else $('status').textContent='Snapshot unavailable';
      return;
    }
    const data=await response.json();
    if(current!==epoch)return;
    render(data); $('status').textContent='Snapshot loaded';
  }catch(error){
    if(current===epoch){clearReport();$('status').textContent='Snapshot unavailable';}
  }finally{
    if(current===epoch){request=null;$('refresh').disabled=!token;}
  }
}
$('auth').addEventListener('submit',event=>{
  event.preventDefault();token=$('token').value;$('token').value='';refresh();
});
$('refresh').addEventListener('click',refresh);
$('disconnect').addEventListener('click',disconnect);
window.addEventListener('pagehide',disconnect);
"""

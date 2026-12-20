"""Supervised loopback human workflow monitoring and quarantine console."""
from fastapi import Header, Request
from starlette.responses import Response


_CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
_HTML="""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Workflow recovery</title><link rel="stylesheet" href="/workflow-assets/dashboard.css">
<script src="/workflow-assets/dashboard.js" defer></script></head>
<body><main><header><h1>Workflow recovery</h1><p>Inspect recorded task and claim states. Quarantine expired claims only after review.</p></header>
<section><h2>Connect to a workflow</h2><form id="pin-form">
<label for="token">Human access token</label><input id="token" type="password" autocomplete="off" spellcheck="false" maxlength="4096">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off" spellcheck="false">
<label for="workflow">Workflow ID</label><input id="workflow" required maxlength="128" autocomplete="off" spellcheck="false">
<label for="digest">Pinned graph digest</label><input id="digest" required maxlength="71" autocomplete="off" spellcheck="false">
<div class="actions"><button id="load" type="submit">Load snapshot</button><button id="disconnect" type="button" class="secondary">Disconnect</button></div>
</form><p id="message" role="status" aria-live="polite">No workflow loaded.</p></section>
<section><h2>Discover workflows</h2>
<form id="catalog-form"><label for="search">Workflow ID contains</label><input id="search" maxlength="128" autocomplete="off" spellcheck="false">
<label for="state-filter">Workflow state</label><select id="state-filter"><option value="">All states</option><option>pending</option><option>in_progress</option><option>blocked</option><option>completed</option><option>closed</option></select>
<div class="actions"><button id="discover" type="submit">Search workflows</button><button id="next" type="button" class="secondary" disabled>Next page</button></div></form>
<div id="catalog" class="table-wrap"></div></section>
<section aria-label="Workflow status"><h2>Workflow status</h2><dl id="summary"></dl><p id="snapshot-time"></p></section>
<section><h2>Tasks and claims</h2><div id="tasks" class="table-wrap"></div>
<p>Quarantine records an irreversible unknown outcome. It never retries or releases a claim. Snapshot status is not live provider status.</p></section>
<section><h2>Task execution history</h2><form id="history-form">
<label for="history-task">Task ID (optional)</label><input id="history-task" maxlength="128" autocomplete="off" spellcheck="false">
<label for="history-kind">Event</label><select id="history-kind"><option value="">All events</option>
<option>intent.approval</option><option>intent.approved</option><option>intent.cancelled</option>
<option>execution.admitted</option><option>execution.claimed</option><option>execution.started</option>
<option>execution.completed</option><option>execution.unknown</option></select>
<div class="actions"><button id="history-load" type="submit">Load history</button></div></form>
<p id="history-time"></p><div id="history" class="table-wrap"></div>
<p>History shows shared native task records, not events exclusive to this workflow.</p></section>
</main></body></html>"""
_CSS="""*{box-sizing:border-box}body{margin:0;background:#f3f5f8;color:#182333;font:15px/1.55 system-ui,sans-serif}
main{max-width:1120px;margin:0 auto;padding:32px 24px}header{margin-bottom:24px}h1{font-size:30px;line-height:1.2;margin:0 0 8px}h2{font-size:18px;margin:0 0 16px}
p{color:#526176;margin:8px 0 0}section{padding:22px;background:#fff;border:1px solid #dce2eb;border-radius:10px;margin:0 0 16px}
form{display:grid;grid-template-columns:minmax(145px,1fr) 3fr;gap:10px 16px;align-items:center}label{font-weight:600}input,select{width:100%;min-width:0;padding:9px;border:1px solid #adb8c8;border-radius:5px;font:inherit;color:inherit}
button{cursor:pointer;background:#2156a5;border:1px solid #2156a5;border-radius:6px;color:white;padding:9px 14px;font:inherit;font-weight:600}button.secondary{background:white;color:#2156a5}button.danger{background:#a32e24;border-color:#a32e24}button:disabled{opacity:.55;cursor:not-allowed}
button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #508ae0;outline-offset:2px}.actions{grid-column:2;display:flex;gap:8px;flex-wrap:wrap}
dl{display:grid;grid-template-columns:auto 1fr;gap:8px 20px;margin:0}dt{color:#526176}dd{margin:0;font-weight:600;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:10px 8px;border-bottom:1px solid #dce2eb;vertical-align:top;overflow-wrap:anywhere}th{font-size:13px;color:#526176}td:first-child{min-width:145px}td:last-child{min-width:110px}
small{display:block;color:#526176;font-size:12px}#message{min-height:24px;font-weight:600;color:#334862}
@media(max-width:640px){main{padding:16px 12px}section{padding:16px}form{grid-template-columns:1fr}.actions{grid-column:1}dl{gap:6px 10px}}
"""
_JS=r""" "use strict";
(() => {
 const $=id=>document.getElementById(id);
 let token="",epoch=0,busy=false,mutating=false,controller=new AbortController(),cursor=null;
 const msg=text=>{$("message").textContent=text;};
 const states=new Set(["awaiting_approval","ready_for_admission","blocked","admitted","claimed","started","completed","unknown","expired","cancelled","dependency_violation"]);
 const claimStates=new Set(["claimed","started","expired","unknown","completed"]);
 const workflowStates=new Set(["pending","in_progress","blocked","completed","closed"]);
 const id=value=>typeof value==="string"&&value.length>0&&value.length<=128;
 const integer=value=>Number.isSafeInteger(value)&&value>=0&&value<=32;
 function clearHistory(){$("history").replaceChildren();$("history-time").textContent="";}
 function clear(){$("summary").replaceChildren();$("tasks").replaceChildren();$("snapshot-time").textContent="";clearHistory();}
 function clearCatalog(){$("catalog").replaceChildren();cursor=null;$("next").disabled=true;}
 function captureToken(){const supplied=$("token").value.trim();if(supplied)token=supplied;$("token").value="";}

 function lock(value){busy=value;
   for(const field of ["load","discover","history-load","search","state-filter","history-task","history-kind"])$(field).disabled=value;
   $("next").disabled=value||cursor===null;
   for(const area of ["tasks","catalog"])for(const b of $(area).querySelectorAll("button"))b.disabled=value;}

 function invalidate(text="Load the selected workflow again."){
   const uncertain=mutating;++epoch;controller.abort();controller=new AbortController();
   mutating=false;clear();clearCatalog();lock(false);msg(uncertain?"Quarantine may have committed. Inspect current state before any further action.":text);
 }
 function disconnect(){invalidate("Disconnected.");token="";$("token").value="";}
 function pin(){return {project:$("project").value.trim(),workflow:$("workflow").value.trim(),digest:$("digest").value.trim()};}
 function route(p){return "/v1/workflow-admin/projects/"+encodeURIComponent(p.project)+"/workflows/"+encodeURIComponent(p.workflow);}
 async function request(path,body,signal){
   return fetch(path,{method:"POST",headers:{"Content-Type":"application/json",Authorization:"Bearer "+token},
     body:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",signal});
 }
 function validate(data,p){
   if(!data||data.workflow_id!==p.workflow||data.content_hash!==p.digest||
      !workflowStates.has(data.state)||typeof data.scheduling_closed!=="boolean"||
      (data.state==="closed")!==data.scheduling_closed||data.dispatch_enabled!==false||
      !Array.isArray(data.tasks)||!integer(data.task_count)||data.task_count<1||data.tasks.length!==data.task_count||
      !integer(data.ready_for_admission)||!integer(data.quarantine_available)||
      typeof data.as_of!=="string"||!Number.isFinite(Date.parse(data.as_of)))throw Error("Invalid snapshot");
   const ids=new Set(),counts=new Map();let expired=0,ready=0;
   for(const row of data.tasks){
     if(!row||!id(row.task_id)||ids.has(row.task_id)||!id(row.agent_id)||!states.has(row.status)||
        !Array.isArray(row.depends_on)||!Array.isArray(row.blocked_by)||
        row.depends_on.length>32||row.blocked_by.length>32||
        !row.depends_on.every(id)||!row.blocked_by.every(id))throw Error("Invalid task");
     ids.add(row.task_id);counts.set(row.status,(counts.get(row.status)||0)+1);
     if(row.status==="ready_for_admission")ready++;
     if(row.claim!==null){
       const c=row.claim;
       if(!c||!id(c.claim_id)||!claimStates.has(c.status)||typeof c.deadline!=="string"||
          !Number.isFinite(Date.parse(c.deadline))||c.quarantine_available!==(c.status==="expired"))throw Error("Invalid claim");
       if(c.quarantine_available)expired++;
     }
   }
   if(!data.counts||Object.keys(data.counts).length!==counts.size||
      [...counts].some(([k,v])=>data.counts[k]!==v)||
      data.quarantine_available!==expired||data.ready_for_admission!==(data.scheduling_closed?0:ready)||
      data.tasks.some(row=>row.depends_on.some(x=>!ids.has(x))||row.blocked_by.some(x=>!row.depends_on.includes(x))))
     throw Error("Inconsistent snapshot");
 }
 function render(data,p,session){
   validate(data,p);
   for(const [label,value] of [["State",data.state.replaceAll("_"," ")],["Tasks",data.task_count],
     ["Completed",data.counts.completed||0],["Ready for admission",data.ready_for_admission],
     ["Expired claims",data.quarantine_available]]){
     const dt=document.createElement("dt"),dd=document.createElement("dd");dt.textContent=label;dd.textContent=String(value);$("summary").append(dt,dd);
   }
   $("snapshot-time").textContent="Snapshot: "+data.as_of;
   const table=document.createElement("table"),head=table.createTHead().insertRow();
   for(const label of ["Task / agent","Graph status","Blocked by","Claim / deadline","Recovery"]){
     const th=document.createElement("th");th.scope="col";th.textContent=label;head.append(th);
   }
   const body=table.createTBody();
   for(const row of data.tasks){
     const tr=body.insertRow(),task=tr.insertCell();task.textContent=row.task_id;
     const agent=document.createElement("small");agent.textContent=row.agent_id;task.append(agent);
     tr.insertCell().textContent=row.status.replaceAll("_"," ");
     tr.insertCell().textContent=row.blocked_by.join(", ")||"—";
     const claim=tr.insertCell();claim.textContent=row.claim?row.claim.status:"—";
     if(row.claim){const detail=document.createElement("small");detail.textContent=row.claim.claim_id+" · "+row.claim.deadline;claim.append(detail);}
     const action=tr.insertCell();
     if(row.claim?.quarantine_available){
       const button=document.createElement("button");button.type="button";button.className="danger";button.textContent="Quarantine";
       button.addEventListener("click",()=>quarantine(p,row,session));action.append(button);
     }else action.textContent="—";
   }
   $("tasks").append(table);
 }
 async function quarantine(p,row,session){
   if(busy||session!==epoch||!row.claim?.quarantine_available)return;
   if(!window.confirm("Quarantine this expired claim? This irreversibly records an unknown outcome and does not retry the task."))return;
   const operation=++epoch;clear();lock(true);mutating=true;msg("Submitting quarantine…");
   try{
     const response=await request(route(p)+"/tasks/"+encodeURIComponent(row.task_id)+"/quarantine",
       {expected_digest:p.digest,claim_id:row.claim.claim_id,consent:true},controller.signal);
     if(operation!==epoch)return;
     if(response.status===401){token="";msg("Session expired. Reconnect and inspect current state.");return;}
     if(!response.ok)throw Error("Not confirmed");
     const receipt=await response.json();
     if(operation!==epoch)return;
     if(receipt.workflow_id!==p.workflow||receipt.content_hash!==p.digest||receipt.task_id!==row.task_id||
        receipt.claim_id!==row.claim.claim_id||receipt.status!=="unknown"||receipt.dispatch_enabled!==false)throw Error("Invalid receipt");
     msg("Quarantine recorded. Load a new snapshot to inspect current state.");
   }catch(e){if(operation===epoch)msg("Quarantine not confirmed. Load a new snapshot; do not retry blindly.");}
   finally{if(operation===epoch){mutating=false;lock(false);}}
 }
 $("pin-form").addEventListener("submit",async event=>{
   event.preventDefault();if(busy)return;
   captureToken();
   const p=pin();clear();clearCatalog();if(!token||!id(p.project)||!id(p.workflow)||!/^sha256:[a-f0-9]{64}$/.test(p.digest)){
     msg("Supply a token, project, workflow and pinned SHA-256 digest.");return;
   }
   const session=++epoch;lock(true);msg("Loading workflow…");
   try{
     const response=await request(route(p)+"/snapshot",{expected_digest:p.digest},controller.signal);
     if(session!==epoch)return;
     if(response.status===401){disconnect();msg("Session expired. Reconnect.");return;}
     if(!response.ok)throw Error("Unavailable");
     const data=await response.json();if(session!==epoch)return;render(data,p,session);msg("Workflow snapshot loaded.");
   }catch(e){if(session===epoch){clear();msg("Workflow unavailable or not authorized.");}}
   finally{if(session===epoch)lock(false);}
 });
 const eventKinds=new Set(["intent.approval","intent.approved","intent.cancelled","execution.admitted",
   "execution.claimed","execution.started","execution.completed","execution.unknown"]);
 const digestValid=value=>typeof value==="string"&&/^sha256:[a-f0-9]{64}$/.test(value);
 async function discover(after=null){
   if(busy)return;captureToken();const p=pin(),query=$("search").value.trim()||null,state=$("state-filter").value||null;
   clear();clearCatalog();
   if(!token||!id(p.project)||(query!==null&&!id(query))||(state!==null&&!workflowStates.has(state))){
     msg("Supply a token, project and valid workflow search.");return;}
   const session=++epoch;lock(true);msg("Searching workflows…");
   try{
     const response=await request("/v1/workflow-admin/projects/"+encodeURIComponent(p.project)+"/workflows/discover",
        {query,state,limit:10,after},controller.signal);
     if(session!==epoch)return;
     if(response.status===401){disconnect();msg("Session expired. Reconnect.");return;}
     if(!response.ok)throw Error("Unavailable");
     const data=await response.json();
     if(session!==epoch)return;
     if(!data||data.dispatch_enabled!==false||!Array.isArray(data.items)||data.items.length>10||
        !(data.next_cursor===null||id(data.next_cursor)))throw Error("Invalid catalog");
     let previous=after||"";
     for(const row of data.items){
       if(!row||!id(row.workflow_id)||row.workflow_id<=previous||!digestValid(row.content_hash)||
          !workflowStates.has(row.state)||!integer(row.task_count)||row.task_count<1||
          !integer(row.quarantine_available)||row.quarantine_available>row.task_count||
          !row.counts||!integer(row.counts.completed||0))throw Error("Invalid workflow");
       previous=row.workflow_id;
     }
     if(data.next_cursor!==null&&(!data.items.length||data.next_cursor!==previous))throw Error("Invalid cursor");
     const table=document.createElement("table"),head=table.createTHead().insertRow();
     for(const label of ["Workflow","State","Completed","Expired","Open"]){
       const th=document.createElement("th");th.scope="col";th.textContent=label;head.append(th);}
     const tbody=table.createTBody();
     for(const row of data.items){
       const tr=tbody.insertRow();
       for(const value of [row.workflow_id,row.state,(row.counts.completed||0)+" / "+row.task_count,row.quarantine_available])
         tr.insertCell().textContent=String(value);
       const b=document.createElement("button");b.type="button";b.className="secondary";b.textContent="Select";
       b.addEventListener("click",()=>{if(busy||session!==epoch)return;
         $("workflow").value=row.workflow_id;$("digest").value=row.content_hash;
         invalidate("Workflow selected. Load snapshot or history.");});
       tr.insertCell().append(b);
     }
     $("catalog").append(table);cursor=data.next_cursor;
     msg(data.items.length?"Workflow page loaded. Select a workflow to inspect.":"No matching visible workflows.");
   }catch(e){if(session===epoch){clearCatalog();msg("Workflow discovery unavailable. Narrow the ID search or check authorization.");}}
   finally{if(session===epoch)lock(false);}
 }
 $("catalog-form").addEventListener("submit",event=>{event.preventDefault();discover();});
 $("next").addEventListener("click",()=>{if(cursor!==null)discover(cursor);});
 $("history-form").addEventListener("submit",async event=>{
   event.preventDefault();if(busy)return;captureToken();
   const p=pin(),task_id=$("history-task").value.trim()||null,event_kind=$("history-kind").value||null;clearHistory();
   if(!token||!id(p.project)||!id(p.workflow)||!digestValid(p.digest)||(task_id!==null&&!id(task_id))||
      (event_kind!==null&&!eventKinds.has(event_kind))){msg("Supply a valid workflow pin and history filters.");return;}
   const session=epoch;lock(true);msg("Loading history…");
   try{
     const response=await request(route(p)+"/history",{expected_digest:p.digest,task_id,event_kind},controller.signal);
     if(session!==epoch)return;
     if(response.status===401){disconnect();msg("Session expired. Reconnect.");return;}
     if(!response.ok)throw Error("Unavailable");
     const data=await response.json();if(session!==epoch)return;
     if(!data||data.workflow_id!==p.workflow||data.content_hash!==p.digest||data.dispatch_enabled!==false||
        data.history_basis!=="shared_native_task_records"||!Array.isArray(data.events)||data.events.length>224||
        !Number.isFinite(Date.parse(data.as_of)))throw Error("Invalid history");
     const table=document.createElement("table"),head=table.createTHead().insertRow();
     for(const label of ["Recorded time","Task","Agent","Event"]){
       const th=document.createElement("th");th.scope="col";th.textContent=label;head.append(th);}
     const tbody=table.createTBody();
     for(const row of data.events){
       if(!row||!id(row.task_id)||!id(row.agent_id)||!eventKinds.has(row.kind)||
          !Number.isFinite(Date.parse(row.recorded_at))||(task_id!==null&&row.task_id!==task_id)||
          (event_kind!==null&&row.kind!==event_kind))throw Error("Invalid event");
       const tr=tbody.insertRow();for(const value of [row.recorded_at,row.task_id,row.agent_id,row.kind])
          tr.insertCell().textContent=value;
     }
     $("history").append(table);$("history-time").textContent="History snapshot: "+data.as_of;
     msg(data.events.length?"Execution history loaded.":"No matching history events.");
   }catch(e){if(session===epoch){clearHistory();msg("Execution history unavailable or not authorized.");}}
   finally{if(session===epoch)lock(false);}
 });
 for(const field of ["search","state-filter"])$(field).addEventListener("input",()=>clearCatalog());
 for(const field of ["history-task","history-kind"])$(field).addEventListener("input",clearHistory);
 for(const field of ["project","workflow","digest"])$(field).addEventListener("input",()=>invalidate());
 $("token").addEventListener("input",()=>{token="";invalidate();});
 $("disconnect").addEventListener("click",disconnect);
 window.addEventListener("pagehide",disconnect);
})();"""


def install_workflow_dashboard(app,port,read_snapshot,quarantine,SnapshotBody,RecoveryBody,*,
                               read_catalog=None,read_history=None,CatalogBody=None,HistoryBody=None):
    if type(port) is not int or not 1024<=port<=65535:
        raise ValueError("explicit workflow dashboard loopback port required")
    host=f"127.0.0.1:{port}"
    origin="https://"+host

    @app.middleware("http")
    async def workflow_boundary(request:Request,call_next):
        path=request.url.path
        if not (path=="/workflow-recovery" or path.startswith("/workflow-assets/")
                or path.startswith("/v1/workflow-admin/")):
            return await call_next(request)
        origins=request.headers.getlist("origin")
        denied=(request.headers.getlist("host")!=[host] or (origins and origins!=[origin])
                or request.headers.get("sec-fetch-site")=="cross-site")
        response=Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy":_CSP,"Cache-Control":"no-store",
            "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer",
            "Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/workflow-recovery")
    async def page():
        return Response(_HTML,media_type="text/html")

    @app.get("/workflow-assets/dashboard.css")
    async def css():
        return Response(_CSS,media_type="text/css")

    @app.get("/workflow-assets/dashboard.js")
    async def js():
        return Response(_JS,media_type="text/javascript")

    @app.post("/v1/workflow-admin/projects/{project_id}/workflows/{workflow_id}/snapshot")
    async def snapshot(project_id:str,workflow_id:str,body:SnapshotBody,
                       authorization:list[str]|None=Header(default=None)):
        return await read_snapshot(project_id,workflow_id,body,authorization)

    @app.post("/v1/workflow-admin/projects/{project_id}/workflows/{workflow_id}/tasks/{task_id}/quarantine")
    async def quarantine_claim(project_id:str,workflow_id:str,task_id:str,body:RecoveryBody,
                               authorization:list[str]|None=Header(default=None)):
        return await quarantine(project_id,workflow_id,task_id,body,authorization)


    if read_catalog is not None and read_history is not None:
        @app.post("/v1/workflow-admin/projects/{project_id}/workflows/discover")
        async def discover(project_id:str,body:CatalogBody,authorization:list[str]|None=Header(default=None)):
            return await read_catalog(project_id,body,authorization)

        @app.post("/v1/workflow-admin/projects/{project_id}/workflows/{workflow_id}/history")
        async def history(project_id:str,workflow_id:str,body:HistoryBody,
                          authorization:list[str]|None=Header(default=None)):
            return await read_history(project_id,workflow_id,body,authorization)

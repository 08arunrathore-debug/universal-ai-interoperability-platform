"""Human-only admission and dispatch approval console; no claim, run or recovery."""
from typing import Annotated

from fastapi import Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr
from starlette.responses import Response

from .native_application_console import _CSP, _CSS
from .native_task_review import _detail, _execution
from .postgres_execution_attempts import MAX_EXECUTION_PAGE

Identifier = Annotated[StrictStr, Field(min_length=1, max_length=128)]
Binding = Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]


class Worker(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker: Identifier


class Admission(Worker):
    binding: Binding
    consent: StrictBool


class Claim(BaseModel):
    model_config = ConfigDict(extra="forbid")
    claim_id: Identifier


class Dispatch(Claim):
    dispatch_binding: Binding
    consent: StrictBool


def _exact(value):
    """Do not round bigint budgets, revisions or other bound metadata in JS."""
    if type(value) is int:
        return str(value)
    if isinstance(value, dict):
        return {key: _exact(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_exact(item) for item in value]
    return value


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Execution review</title>
<link rel="stylesheet" href="/execution-review-assets/review.css"><script src="/execution-review-assets/review.js" defer></script>
</head><body><main><header><h1>Execution admission and dispatch review</h1>
<p>Discover visible tasks by recorded execution state or enter a known task ID after intent approval. Neither consent starts inference; the assigned workload must claim and run separately.</p>
<p><a href="/worker-recovery">Separate worker recovery console</a></p></header>
<section><form id="inspect-form"><label for="token">Human task-service token</label><input id="token" type="password" autocomplete="off" maxlength="4096">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off">
<label for="task">Task ID</label><input id="task" required maxlength="128" autocomplete="off">
<button id="inspect" type="submit">Inspect task</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No task inspected.</p>
<h2>Project execution inventory</h2><p>Recorded state is not readiness to run. Select a task ID, then inspect its current details.</p>
<button id="browse" type="button">Browse executions</button><button id="next" type="button" disabled>Next page</button>
<div id="inventory" class="scroll"></div>
<h2>Task details</h2><dl id="details"></dl>
<button id="status" type="button" disabled>Inspect recorded execution</button><dl id="state"></dl></section>
<section><h2>1. Admission consent</h2><label for="worker">Assigned service worker ID</label><input id="worker" maxlength="128" autocomplete="off">
<button id="admission-preview" type="button" disabled>Review admission</button><dl id="admission"></dl>
<label class="check"><input id="admission-consent" type="checkbox" disabled> I reviewed the exact task, pinned references, model deployment, worker and output allowance. Reserve this admission.</label>
<button id="admission-approve" type="button" disabled>Confirm admission</button>
<dl id="admission-result"></dl><p>The assigned workload retrieves its exact recorded admission over its authenticated listener. Admission cannot be repeated.</p></section>
<section><h2>2. Dispatch consent</h2><button id="refresh-claim" type="button" disabled>Retrieve assigned claim</button><dl id="claim-handoff"></dl>
<label for="claim">Claim ID (retrieve or enter a known ID)</label><input id="claim" maxlength="128" autocomplete="off">
<button id="dispatch-preview" type="button" disabled>Review dispatch</button><dl id="dispatch"></dl>
<p>Review exact pinned inputs separately in the authorized content service; this preview exposes the payload hash and size, not the full prompt. Handoff metadata is untrusted.</p>
<label class="check"><input id="dispatch-consent" type="checkbox" disabled> I reviewed the exact claim, worker, model, payload binding and deadline and authorize this local dispatch.</label>
<button id="dispatch-approve" type="button" disabled>Confirm dispatch</button><dl id="dispatch-result"></dl>
<p>The assigned workload retrieves the exact consent over its authenticated listener. No execution, replay, or recovery is available here.</p></section>
</main></body></html>"""

_STYLE = _CSS + """
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.9rem}
td,th{text-align:left;padding:8px;border-bottom:1px solid #354858;overflow-wrap:anywhere}
td button{margin:0;padding:5px 8px}
main{max-width:1040px}dd{white-space:pre-wrap}dl{grid-template-columns:minmax(100px,1fr) minmax(0,3fr)}
@media(max-width:600px){main,section{padding:12px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}
"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id),msg=s=>{$("message").textContent=s;};
 let token="",item=null,epoch=0,busy=false,controller=new AbortController(),review=null,cursor=null;
 const kinds=["admission","dispatch"],field=k=>k==="admission"?"worker":"claim";
 const hash=s=>typeof s==="string"&&/^sha256:[a-f0-9]{64}$/.test(s);
 const root=p=>"/v1/execution-review/projects/"+encodeURIComponent(p)+"/tasks";
 const path=(p,t)=>root(p)+"/"+encodeURIComponent(t);
 function controls(){
   $("inspect").disabled=busy;$("status").disabled=busy||!item;$("browse").disabled=busy;$("next").disabled=busy||!cursor;
   $("refresh-claim").disabled=busy||!item||item.status!=="approved";
   for(const k of kinds){
     $(k+"-preview").disabled=busy||!item||item.status!=="approved"||!$(field(k)).value.trim();
     const allowed=!busy&&review?.kind===k;
     $(k+"-consent").disabled=!allowed;$(k+"-approve").disabled=!allowed||!$(k+"-consent").checked;
   }
 }
 function clearReview(){review=null;for(const k of kinds){$(k).replaceChildren();$(k+"-consent").checked=false;}controls();}
 function clearAll(){item=null;$("details").replaceChildren();$("state").replaceChildren();$("claim-handoff").replaceChildren();
   for(const k of kinds)$(k+"-result").replaceChildren();clearReview();}
 function clearInventory(){cursor=null;$("inventory").replaceChildren();controls();}
 function invalidate(){++epoch;controller.abort();controller=new AbortController();busy=false;clearAll();
   msg("Inspect again. Any interrupted consent requires a fresh inspection.");}
 function disconnect(text="Disconnected."){invalidate();clearInventory();token="";$("token").value="";$("worker").value="";$("claim").value="";msg(text);}
 function render(target,data){const el=$(target);el.replaceChildren();
   for(const [key,value] of Object.entries(data)){const dt=document.createElement("dt"),dd=document.createElement("dd");
     dt.textContent=key;dd.textContent=typeof value==="string"?value:JSON.stringify(value,null,2);el.append(dt,dd);}
 }
 async function request(url,method,body,session){
   if(session!==epoch||!token)throw Error("Disconnected.");
   const headers={Authorization:"Bearer "+token};if(body!==undefined)headers["Content-Type"]="application/json";
   const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
     cache:"no-store",credentials:"omit",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw Error("Disconnected.");
   if(response.status===401){disconnect("Session expired. Supply a fresh token.");throw Error("Disconnected.");}
   if(!response.ok)throw Error(response.status===409?"Task state or bound configuration changed. Inspect again.":
     response.status===403||response.status===404?"Task, claim or authorization unavailable.":"Request unavailable. Inspect again.");
   const result=await response.json();if(session!==epoch)throw Error("Disconnected.");return result;
 }
 async function perform(work){if(busy)return;const session=++epoch;busy=true;controls();
   try{await work(session);}catch(e){if(session===epoch){clearAll();clearInventory();$("claim").value="";msg(e.message+" No automatic retry.");}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 function browse(after=null){
   if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){msg("Supply a human task-service token.");return;}
   const project=$("project").value.trim();if(!project){msg("Enter a project ID.");return;}
   clearAll();clearInventory();
   perform(async session=>{
     const query=new URLSearchParams({limit:"25"});if(after!==null)query.set("after",after);
     const data=await request(root(project)+"?"+query,"GET",undefined,session);
     if(!Array.isArray(data.items)||data.items.length>25||
        (data.next_cursor!==null&&(typeof data.next_cursor!=="string"||!data.items.length||
          data.next_cursor!==data.items[data.items.length-1].task_id)))throw Error("Invalid inventory response.");
     const table=document.createElement("table"),head=table.createTHead().insertRow(),body=table.createTBody();
     for(const label of ["Task ID","Intent status","Execution status","Reserved output tokens","Deadline"]){
       const th=document.createElement("th");th.scope="col";th.textContent=label;head.append(th);}
     for(const record of data.items){
       if(typeof record.task_id!=="string"||!["approval","approved","cancelled"].includes(record.intent_status)||
          !["not_admitted","admitted","claimed","started","expired","completed","unknown"].includes(record.execution_status)||
          !Number.isInteger(record.reserved_output_tokens)||record.reserved_output_tokens<0||record.reserved_output_tokens>4096||
          (record.deadline!==null&&typeof record.deadline!=="string"))throw Error("Invalid inventory item.");
       const row=body.insertRow(),button=document.createElement("button");button.type="button";button.textContent=record.task_id;
       button.addEventListener("click",()=>{if(busy)return;invalidate();$("task").value=record.task_id;
         $("worker").value="";$("claim").value="";$("inspect").focus();msg("Selected task. Inspect current details.");});
       row.insertCell().append(button);
       for(const value of [record.intent_status,record.execution_status,record.reserved_output_tokens,record.deadline])
         row.insertCell().textContent=value===null?"Not claimed":String(value);
     }
     if(data.items.length)$("inventory").append(table);else $("inventory").textContent="No visible tasks on this page.";
     cursor=data.next_cursor;msg("Inventory loaded. Select and inspect a task before reviewing.");
   });
 }
 $("browse").addEventListener("click",()=>browse());
 $("next").addEventListener("click",()=>{if(cursor)browse(cursor);});
 $("inspect-form").addEventListener("submit",event=>{event.preventDefault();if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){msg("Supply a human task-service token.");return;}
   const project=$("project").value.trim(),task=$("task").value.trim();if(!project||!task)return;
   clearAll();perform(async session=>{const data=await request(path(project,task),"GET",undefined,session);
     if(data.task_id!==task||data.project_id!==project||!hash(data.binding))throw Error("Invalid task response.");
     item=Object.freeze({project,task,status:data.status,binding:data.binding});render("details",data);
     msg(data.status==="approved"?"Review admission or an existing worker claim.":"Intent approval is required first.");});
 });
 $("status").addEventListener("click",()=>{if(busy||!item)return;const selected=item;clearReview();
   perform(async session=>{const data=await request(path(selected.project,selected.task)+"/execution","GET",undefined,session);
     if(data.task_id!==selected.task)throw Error("Invalid execution response.");render("state",data);msg("Recorded execution inspected; result is untrusted.");});
 });
 $("refresh-claim").addEventListener("click",()=>{if(busy||!item||item.status!=="approved")return;
   const selected=item;clearReview();$("claim").value="";$("claim-handoff").replaceChildren();
   perform(async session=>{
     const data=await request(path(selected.project,selected.task)+"/claim/handoff","GET",undefined,session);
     if(data.task_id!==selected.task||typeof data.claim_id!=="string"||!data.claim_id||data.claim_id.length>128||
        typeof data.worker!=="string"||typeof data.deadline!=="string"||data.dispatch_enabled!==false)
       throw Error("Invalid assigned claim response.");
     $("claim").value=data.claim_id;render("claim-handoff",data);
     msg("Assigned claim retrieved. Review the exact dispatch separately.");
   });
 });
 for(const k of kinds){
   $(k+"-preview").addEventListener("click",()=>{if(busy||!item||item.status!=="approved")return;
     const selected=item,value=$(field(k)).value.trim();if(!value)return;clearReview();$(k+"-result").replaceChildren();
     perform(async session=>{
       const body=k==="admission"?{worker:value}:{claim_id:value};
       const data=await request(path(selected.project,selected.task)+"/"+k+"/preview","POST",body,session);
       const binding=k==="admission"?data.binding:data.dispatch_binding;
       if(!hash(binding)||(k==="admission"?(data.task.task_id!==selected.task||data.task.project_id!==selected.project||
         data.task.binding!==selected.binding||data.worker!==value):(data.task_id!==selected.task||data.claim_id!==value)))
         throw Error("Review binding changed. Inspect again.");
       render(k,data);review=Object.freeze({kind:k,selected,value,binding});msg("Review the exact "+k+" binding before confirming.");
     });
   });
   $(k+"-consent").addEventListener("change",controls);
   $(k+"-approve").addEventListener("click",()=>{if(busy||review?.kind!==k||!$(k+"-consent").checked)return;
     const r=review;clearReview();clearInventory();perform(async session=>{
       const body=k==="admission"?{worker:r.value,binding:r.binding,consent:true}:{claim_id:r.value,dispatch_binding:r.binding,consent:true};
       const data=await request(path(r.selected.project,r.selected.task)+"/"+k+"/approve","POST",body,session);
       if(data.task_id!==r.selected.task||(k==="admission"?(data.binding!==r.binding||data.worker!==r.value||data.dispatch_enabled!==false):
         (data.dispatch_binding!==r.binding||data.consented!==true)))throw Error("Unexpected consent response. Inspect again.");
       render(k+"-result",data);msg(k==="admission"?"Admission recorded. The workload must claim separately.":"Dispatch consent recorded. No inference was started.");
     });
   });
 }
 $("project").addEventListener("input",()=>{invalidate();clearInventory();$("claim").value="";});
 $("task").addEventListener("input",()=>{invalidate();$("claim").value="";});
 for(const id of ["worker","claim"])$(id).addEventListener("input",()=>{if(busy)invalidate();else clearReview();$("claim-handoff").replaceChildren();});
 $("token").addEventListener("input",()=>{token="";invalidate();clearInventory();$("claim").value="";});
 $("disconnect").addEventListener("click",()=>disconnect());window.addEventListener("pagehide",()=>disconnect());controls();
})();"""


def install_execution_review(app, port, *, get_task, execution, inventory, admission_preview, admission_approve,
                             dispatch_preview, dispatch_approve, claim_handoff):
    """Delegate to the native human handlers, retaining every independent check."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit execution review loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/execution-review" or path.startswith("/execution-review-assets/")
                or path.startswith("/v1/execution-review/")):
            return await call_next(request)
        origins = request.headers.getlist("origin")
        denied = (request.headers.getlist("host") != [host] or (origins and origins != [origin])
                  or request.headers.get("sec-fetch-site") == "cross-site"
                  or (request.method not in ("GET", "HEAD") and origins != [origin]))
        response = Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy": _CSP, "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/execution-review")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/execution-review-assets/review.css")
    async def css():
        return Response(_STYLE, media_type="text/css")

    @app.get("/execution-review-assets/review.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    root = "/v1/execution-review/projects/{project_id}/tasks"

    @app.get(root)
    async def browse(project_id: str, limit: Annotated[int, Query(ge=1, le=MAX_EXECUTION_PAGE)]=25,
                     after: str | None=None, authorization: list[str] | None=Header(default=None)):
        return await inventory(project_id, limit, after, authorization)

    path = root + "/{task_id}"

    @app.get(path)
    async def inspect(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return _exact(_detail(await get_task(project_id, task_id, authorization)))

    @app.get(path + "/execution")
    async def read_outcome(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return _execution(await execution(project_id, task_id, authorization))

    @app.post(path + "/admission/preview")
    async def preview_admission(project_id: str, task_id: str, body: Worker, authorization: list[str] | None = Header(default=None)):
        data = await admission_preview(project_id, task_id, body, authorization)
        return _exact({key: data[key] for key in ("deployment", "binding", "worker", "token_limit",
            "reserved_tokens", "remaining_tokens")} | {"task": _detail(data["task"])})

    @app.post(path + "/admission/approve")
    async def approve_admission(project_id: str, task_id: str, body: Admission, authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit admission consent required")
        return _exact(await admission_approve(project_id, task_id, body, authorization))

    @app.get(path + "/claim/handoff")
    async def retrieve_claim(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return await claim_handoff(project_id, task_id, authorization)

    @app.post(path + "/dispatch/preview")
    async def preview_dispatch(project_id: str, task_id: str, body: Claim, authorization: list[str] | None = Header(default=None)):
        return _exact(await dispatch_preview(project_id, task_id, body, authorization))

    @app.post(path + "/dispatch/approve")
    async def approve_dispatch(project_id: str, task_id: str, body: Dispatch, authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit dispatch consent required")
        return await dispatch_approve(project_id, task_id, body, authorization)

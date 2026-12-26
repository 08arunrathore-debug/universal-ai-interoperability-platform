"""Human-only, same-origin review of a known native external action."""
from typing import Annotated

from fastapi import Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr
from starlette.responses import Response

from .native_application_console import _CSP, _CSS
from .postgres_approved_actions import MAX_ACTION_PAGE


class Worker(BaseModel):
    model_config = ConfigDict(extra="forbid")
    worker: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class Confirmation(Worker):
    approval_binding: Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    approved: StrictBool
    consent: StrictBool


def _intent(item):
    return {key: item[key] for key in ("action_id", "requester", "kind", "destination",
                                       "config_digest", "payload", "binding", "created_at")}


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>External action review</title><link rel="stylesheet" href="/action-review-assets/review.css">
<script src="/action-review-assets/review.js" defer></script></head><body><main>
<header><h1>External action review</h1><p>Discover visible project actions or inspect a known action and review the exact worker assignment. Approval does not execute the action.</p></header>
<section><form id="inspect-form"><label for="token">Human action-service access token</label>
<input id="token" type="password" autocomplete="off" maxlength="4096" spellcheck="false">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off">
<label for="action">Action ID</label><input id="action" required maxlength="128" autocomplete="off">
<button id="inspect" type="submit">Inspect action</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No action inspected.</p></section>
<section><h2>Project action inventory</h2><p>Only currently visible actions are listed. Select an ID to inspect its current details before approval.</p>
<button id="browse" type="button">Browse actions</button><button id="next" type="button" disabled>Next page</button>
<div id="inventory" class="scroll"></div></section>
<section><h2>Recorded action</h2><dl id="details"></dl><p>Payload, result and reconciliation evidence are untrusted data. A reconciliation finding is not provider verification.</p>
<label for="worker">Assigned service worker ID</label><input id="worker" maxlength="128" autocomplete="off">
<button id="preview" type="button" disabled>Review assignment</button></section>
<section><h2>Exact approval preview</h2><dl id="review"></dl>
<label for="choice">Decision</label><select id="choice" disabled><option value="">Choose a decision</option>
<option value="approve">Approve action</option><option value="reject">Reject action</option></select>
<label class="check"><input id="consent" type="checkbox" disabled> I reviewed the exact payload, destination, configuration and worker and confirm this decision.</label>
<button id="apply" type="button" disabled>Confirm decision</button>
<p>Execution, recovery and reconciliation are separate authorized operations. No automatic retry. <a href="/action-recovery">Open recovery console</a>.</p></section>
</main></body></html>"""

_STYLE = _CSS + """
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:.9rem}
td,th{text-align:left;padding:8px;border-bottom:1px solid #354858;overflow-wrap:anywhere}
td button{margin:0;padding:5px 8px}
dd{white-space:pre-wrap}select{display:block;padding:10px;color:inherit;background:#111b24;border:1px solid #607989;border-radius:6px;font:inherit}
@media(max-width:600px){main,section{padding:12px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}
"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id);
 let token="",epoch=0,busy=false,controller=new AbortController(),item=null,snapshot=null,cursor=null;
 const message=text=>{$("message").textContent=text;};
 const path=(p,a)=>"/v1/action-review/projects/"+encodeURIComponent(p)+"/actions/"+encodeURIComponent(a);
 function controls(){
   $("inspect").disabled=busy; $("browse").disabled=busy; $("next").disabled=busy||!cursor;
   $("preview").disabled=busy||!item||item.status!=="approval"||!$("worker").value.trim();
   $("choice").disabled=busy||!snapshot;
   $("consent").disabled=busy||!snapshot||!$("choice").value;
   $("apply").disabled=busy||!snapshot||!$("choice").value||!$("consent").checked;
 }
 function clearReview(){snapshot=null;$("review").replaceChildren();$("choice").value="";$("consent").checked=false;controls();}
 function clearInventory(){cursor=null;$("inventory").replaceChildren();controls();}
 function clearAll(){item=null;$("details").replaceChildren();clearReview();}
 function invalidate(){++epoch;controller.abort();controller=new AbortController();busy=false;clearAll();
   message("Inspect again. Any interrupted decision requires a fresh inspection.");}
 function reset(text="Disconnected."){invalidate();clearInventory();token="";$("token").value="";message(text);}
 function render(id,rows){
   const target=$(id);target.replaceChildren();
   for(const [key,value] of rows){
     const dt=document.createElement("dt"),dd=document.createElement("dd");dt.textContent=key;
     dd.textContent=typeof value==="string"?value:JSON.stringify(value,null,2);target.append(dt,dd);
   }
 }
 const fields=x=>[["Action",x.action_id],["Requester",x.requester],["Kind",x.kind],["Destination",x.destination],
   ["Configuration digest",x.config_digest],["Payload (untrusted)",x.payload],["Intent binding",x.binding],["Created",x.created_at]];
 async function request(url,method,body,session){
   if(session!==epoch||!token)throw Error("Disconnected.");
   const headers={Authorization:"Bearer "+token};
   if(body!==undefined)headers["Content-Type"]="application/json";
   const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
     credentials:"omit",cache:"no-store",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw Error("Disconnected.");
   if(response.status===401){reset("Session expired. Supply a fresh token.");throw Error("Disconnected.");}
   if(!response.ok)throw Error(response.status===409?"Action state changed. Inspect again.":
     response.status===403||response.status===404?"Action or authorization unavailable.":"Request unavailable. Inspect again; no automatic retry.");
   return response.json();
 }
 async function perform(work){
   if(busy)return;const session=++epoch;busy=true;controls();
   try{await work(session);}catch(e){if(session===epoch){clearAll();clearInventory();message(e.message);}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 function browse(after=null){
   if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){message("Supply a human action-service token.");return;}
   const project=$("project").value.trim();if(!project){message("Enter a project ID.");return;}
   clearAll();clearInventory();
   perform(async session=>{
     const query=new URLSearchParams({limit:"25"});
     if(after!==null)query.set("after",after);
     const data=await request("/v1/action-review/projects/"+encodeURIComponent(project)+"/actions?"+query,"GET",undefined,session);
     if(session!==epoch)return;
     if(!Array.isArray(data.items)||data.items.length>25||
        (data.next_cursor!==null&&(typeof data.next_cursor!=="string"||!data.items.length||
         data.next_cursor!==data.items[data.items.length-1].action_id)))throw Error("Invalid inventory response.");
     const table=document.createElement("table"),head=table.createTHead().insertRow(),body=table.createTBody();
     for(const label of ["Action ID","Kind","Status","Created"]){const th=document.createElement("th");
       th.scope="col";th.textContent=label;head.append(th);}
     for(const record of data.items){
       if(typeof record.action_id!=="string"||!["approval","approved","rejected","running","expired","completed","unknown"].includes(record.status))
         throw Error("Invalid inventory item.");
       const row=body.insertRow(),button=document.createElement("button");
       button.type="button";button.textContent=record.action_id;
       button.addEventListener("click",()=>{if(busy)return;invalidate();$("action").value=record.action_id;
         $("inspect").focus();message("Selected action. Inspect current details.");});
       row.insertCell().append(button);
       for(const value of [record.kind,record.status,record.created_at])row.insertCell().textContent=String(value);
     }
     if(data.items.length)$("inventory").append(table);
     else $("inventory").textContent="No visible actions on this page.";
     cursor=data.next_cursor;
     message("Inventory loaded. Inspect a selected action before deciding.");
   });
 }
 $("browse").addEventListener("click",()=>browse());
 $("next").addEventListener("click",()=>{if(cursor)browse(cursor);});
 $("inspect-form").addEventListener("submit",event=>{
   event.preventDefault();if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){message("Supply a human action-service token.");return;}
   const project=$("project").value.trim(),action=$("action").value.trim();
   if(!project||!action)return;
   clearAll();perform(async session=>{
     const data=await request(path(project,action),"GET",undefined,session);
     if(session!==epoch)return;
     if(data.action_id!==action)throw Error("Invalid inspection response.");
     item=Object.freeze({project,action,status:data.status,binding:data.binding});
     render("details",[["Project",project],...fields(data),["Status",data.status],["Result (untrusted)",data.result],["Reconciliation (unverified)",data.reconciliation]]);
     message(data.status==="approval"?"Enter the assigned worker to review.":"Recorded action inspected.");
   });
 });
 $("preview").addEventListener("click",()=>{
   if(busy||!item||item.status!=="approval")return;
   const selected=item,worker=$("worker").value.trim();if(!worker)return;clearReview();
   perform(async session=>{
     const data=await request(path(selected.project,selected.action)+"/preview","POST",{worker},session);
     if(session!==epoch)return;
     if(data.action.action_id!==selected.action||data.action.binding!==selected.binding||data.worker!==worker||
        !/^sha256:[a-f0-9]{64}$/.test(data.approval_binding))throw Error("Review binding changed. Inspect again.");
     render("review",[["Project",selected.project],...fields(data.action),["Assigned worker",worker],
       ["Approval binding",data.approval_binding],["Approval validity after decision (seconds)",data.validity_seconds]]);
     snapshot=Object.freeze({...selected,worker,approval_binding:data.approval_binding});
     message("Review the exact assignment below before deciding.");
   });
 });
 $("choice").addEventListener("change",()=>{$("consent").checked=false;controls();});
 $("consent").addEventListener("change",controls);
 $("apply").addEventListener("click",()=>{
   if(busy||!snapshot||!$("consent").checked||!["approve","reject"].includes($("choice").value))return;
   const selected=snapshot,approved=$("choice").value==="approve";clearAll();clearInventory();
   perform(async session=>{
     const data=await request(path(selected.project,selected.action)+"/decision","POST",
       {worker:selected.worker,approval_binding:selected.approval_binding,approved,consent:true},session);
     if(session!==epoch)return;
     if(data.approval_binding!==selected.approval_binding||data.approved!==approved)throw Error("Unexpected decision response. Inspect again.");
     message("Decision recorded: "+(approved?"approved":"rejected")+". Inspect current state again. No action executed.");
   });
 });
 $("project").addEventListener("input",()=>{invalidate();clearInventory();});
 $("action").addEventListener("input",invalidate);
 $("worker").addEventListener("input",()=>{if(busy)invalidate();else clearReview();});
 $("token").addEventListener("input",()=>{token="";invalidate();clearInventory();});
 $("disconnect").addEventListener("click",()=>reset());
 window.addEventListener("pagehide",()=>reset());controls();
})();"""


def install_action_review(app, port, *, get_action, preview, decide, list_actions):
    """Delegate all resource access and decisions to the native human handlers."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit action review loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/action-review" or path.startswith("/action-review-assets/")
                or path.startswith("/v1/action-review/")):
            return await call_next(request)
        origins = request.headers.getlist("origin")
        denied = (request.headers.getlist("host") != [host]
                  or (origins and origins != [origin])
                  or request.headers.get("sec-fetch-site") == "cross-site"
                  or (request.method not in ("GET", "HEAD") and origins != [origin]))
        response = Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy": _CSP, "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/action-review")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/action-review-assets/review.css")
    async def css():
        return Response(_STYLE, media_type="text/css")

    @app.get("/action-review-assets/review.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    root = "/v1/action-review/projects/{project_id}/actions"

    @app.get(root)
    async def inventory(project_id: str, limit: Annotated[int, Query(ge=1, le=MAX_ACTION_PAGE)]=25,
                        after: str | None=None, authorization: list[str] | None=Header(default=None)):
        return await list_actions(project_id, limit, after, authorization)

    path = root + "/{action_id}"

    @app.get(path)
    async def inspect(project_id: str, action_id: str, authorization: list[str] | None = Header(default=None)):
        item = await get_action(project_id, action_id, authorization)
        return _intent(item) | {key: item[key] for key in ("status", "result", "reconciliation", "trust_level")}

    @app.post(path + "/preview")
    async def review(project_id: str, action_id: str, body: Worker, authorization: list[str] | None = Header(default=None)):
        data = await preview(project_id, action_id, body, authorization)
        item = await get_action(project_id, action_id, authorization)
        if item["status"] != "approval" or data["action"]["binding"] != item["binding"]:
            raise HTTPException(409, "Action state changed; inspect current state")
        return {"action": _intent(data["action"]), "worker": data["worker"],
                "approval_binding": data["approval_binding"], "validity_seconds": data["validity_seconds"]}

    @app.post(path + "/decision")
    async def confirm(project_id: str, action_id: str, body: Confirmation, authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit decision consent required")
        return await decide(project_id, action_id, body, authorization)

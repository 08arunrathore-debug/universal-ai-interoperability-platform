"""Opt-in human recovery console; never dispatch or verify provider effects."""
from typing import Annotated, Literal

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr
from starlette.responses import Response

from .native_action_review import _STYLE
from .native_application_console import _CSP


class RecoveryPreview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["recover", "reconcile"]
    finding: Literal["reported_applied", "reported_not_applied"] | None = None
    evidence: Annotated[StrictStr, Field(min_length=1, max_length=4096)] | None = None


class RecoveryConfirmation(RecoveryPreview):
    review_digest: Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    consent: StrictBool


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>External effect recovery</title><link rel="stylesheet" href="/action-recovery-assets/recovery.css">
<script src="/action-recovery-assets/recovery.js" defer></script></head><body><main>
<header><h1>External effect recovery</h1><p><a href="/action-review">Action inventory and approval</a></p>
<p>Quarantine an expired claim or record an operator finding about an unknown effect.
Neither operation verifies the provider or permits dispatch or replay.</p></header>
<section><form id="form"><label for="token">Human action-service access token</label>
<input id="token" type="password" autocomplete="off" maxlength="4096" spellcheck="false">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off">
<label for="action">Action ID</label><input id="action" required maxlength="128" autocomplete="off">
<label for="operation">Operation</label><select id="operation">
<option value="recover">Quarantine expired claim</option><option value="reconcile">Record unverified finding</option></select>
<div id="finding-fields" hidden><label for="finding">Operator finding</label><select id="finding">
<option value="">Choose a finding</option><option value="reported_applied">Reported applied</option>
<option value="reported_not_applied">Reported not applied</option></select>
<label for="evidence">Evidence (untrusted, no secrets)</label><textarea id="evidence" maxlength="4096" rows="5"></textarea></div>
<button id="preview" type="submit">Review operation</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No recovery reviewed.</p></section>
<section><h2>Exact recovery review</h2><dl id="details"></dl>
<label class="check"><input id="consent" type="checkbox" disabled> I reviewed the exact claim, operation and any evidence.
I understand the external effect remains unknown and must not be retried.</label>
<button id="confirm" type="button" disabled>Confirm reviewed operation</button></section>
</main></body></html>"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id);
 let token="",epoch=0,busy=false,snapshot=null,controller=new AbortController();
 const message=text=>{$("message").textContent=text;};
 const path=(p,a)=>"/v1/action-recovery/projects/"+encodeURIComponent(p)+"/actions/"+encodeURIComponent(a);
 function controls(){
   $("finding-fields").hidden=$("operation").value!=="reconcile";
   $("preview").disabled=busy; $("consent").disabled=busy||!snapshot;
   $("confirm").disabled=busy||!snapshot||!$("consent").checked;
 }
 function clear(){snapshot=null;$("details").replaceChildren();$("consent").checked=false;controls();}
 function invalidate(){++epoch;controller.abort();controller=new AbortController();busy=false;clear();
   message("Review again. Interrupted operations must be inspected; no automatic retry.");}
 function reset(text="Disconnected."){invalidate();token="";$("token").value="";$("evidence").value="";
   $("finding").value="";message(text);}
 async function request(url,body,session){
   if(session!==epoch||!token)throw Error("Disconnected.");
   const response=await fetch(url,{method:"POST",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
     body:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw Error("Disconnected.");
   if(response.status===401){reset("Session expired. Supply a fresh token.");throw Error("Disconnected.");}
   if(!response.ok)throw Error(response.status===409?"Action state changed or operation unavailable. Review again.":
     response.status===403||response.status===404?"Action or authorization unavailable.":
     "Request unavailable. Inspect current state before any further decision.");
   return response.json();
 }
 async function perform(work){
   if(busy)return;const session=++epoch;busy=true;controls();
   try{await work(session);}catch(e){if(session===epoch){clear();message(e.message);}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 function render(data){
   const rows=[["Project",data.project_id],["Action",data.action_id],["Operator",data.operator],
     ["Operation",data.operation],["Kind",data.kind],["Destination",data.destination],
     ["Configuration digest",data.config_digest],["Intent binding",data.intent_binding],
     ["Claim",data.claim_id],["Worker",data.worker],["Claim deadline (Unix seconds)",data.claim_deadline],
     ["Recorded status",data.status],["Outcome binding",data.outcome_binding],["Finding (unverified)",data.finding],
     ["Evidence (untrusted)",data.evidence],["Review digest",data.review_digest],
     ["Provider verified",false],["Dispatch enabled",false]];
   for(const [key,value] of rows){const dt=document.createElement("dt"),dd=document.createElement("dd");
     dt.textContent=key;dd.textContent=value===null?"Not applicable":String(value);$("details").append(dt,dd);}
 }
 function matches(data,selected){
   return data.project_id===selected.project&&data.action_id===selected.action&&
     data.operation===selected.body.operation&&data.finding===selected.body.finding&&
     data.provider_verified===false&&data.dispatch_enabled===false;
 }
 $("form").addEventListener("submit",event=>{
   event.preventDefault();if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){message("Supply a human action-service token.");return;}
   const project=$("project").value.trim(),action=$("action").value.trim(),operation=$("operation").value;
   if(!project||!action)return;
   const finding=operation==="reconcile"?$("finding").value:null,evidence=operation==="reconcile"?$("evidence").value:null;
   clear();
   if(operation==="reconcile"&&(!finding||!evidence.trim())){message("Choose a finding and supply evidence.");return;}
   const body=Object.freeze({operation,finding,evidence}),selected=Object.freeze({project,action,body});
   perform(async session=>{
     const data=await request(path(project,action)+"/preview",body,session);
     if(session!==epoch)return;
     if(!matches(data,selected)||data.evidence!==evidence||
        data.status!==(operation==="recover"?"expired":"unknown")||
        !/^sha256:[a-f0-9]{64}$/.test(data.review_digest))throw Error("Invalid recovery review response.");
     render(data);snapshot=Object.freeze({...selected,review_digest:data.review_digest});
     message("Review the exact operation and consent before confirming.");
   });
 });
 $("confirm").addEventListener("click",()=>{
   if(busy||!snapshot||!$("consent").checked)return;
   const selected=snapshot;clear();
   perform(async session=>{
     const data=await request(path(selected.project,selected.action)+"/confirm",
       {...selected.body,review_digest:selected.review_digest,consent:true},session);
     if(session!==epoch)return;
     if(!matches(data,selected)||data.status!=="unknown"||data.review_digest!==selected.review_digest)
       throw Error("Unexpected response. Inspect current state.");
     $("evidence").value="";$("finding").value="";
     message("Recorded. External effect remains unknown, provider unverified. No dispatch or replay.");
   });
 });
 for(const id of ["project","action","operation","finding","evidence"])$(id).addEventListener("input",invalidate);
 $("token").addEventListener("input",()=>{token="";invalidate();});
 $("consent").addEventListener("change",controls);
 $("disconnect").addEventListener("click",()=>reset());
 window.addEventListener("pagehide",()=>reset());controls();
})();"""


def install_action_recovery(app, port, *, preview, confirm):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit action recovery loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def recovery_boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/action-recovery" or path.startswith("/action-recovery-assets/")
                or path.startswith("/v1/action-recovery/")):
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

    @app.get("/action-recovery")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/action-recovery-assets/recovery.css")
    async def css():
        return Response(_STYLE + "textarea{width:100%;font:inherit;color:inherit;background:#111b24} a{color:#8ccbf2}",
                        media_type="text/css")

    @app.get("/action-recovery-assets/recovery.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    root = "/v1/action-recovery/projects/{project_id}/actions/{action_id}"

    @app.post(root+"/preview")
    async def review(project_id: str, action_id: str, body: RecoveryPreview,
                     authorization: list[str] | None = Header(default=None)):
        return await preview(project_id, action_id, authorization, **body.model_dump())

    @app.post(root+"/confirm")
    async def apply(project_id: str, action_id: str, body: RecoveryConfirmation,
                    authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit recovery consent required")
        return await confirm(project_id, action_id, authorization, **body.model_dump())

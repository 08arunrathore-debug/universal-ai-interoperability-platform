"""Private, metadata-only native identity and document governance consoles."""
import re

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr
from starlette.responses import Response

from .context_store import AccessDenied, NotFound
from .native_application_console import _CSS, _CSP

_JS = r"""
"use strict";
(() => {
 const $=id=>document.getElementById(id), mode=document.body.dataset.mode;
 let token="", snapshot=null, epoch=0, busy=false, controller=new AbortController();
 const message=text=>{$("message").textContent=text;};
 function clear(){snapshot=null;$("reviewed").textContent="";$("consent").checked=false;
   $("consent").disabled=true;$("apply").disabled=true;}
 function lock(value){busy=value;$("review").disabled=value;}
 function reset(text="Disconnected."){
   ++epoch;controller.abort();controller=new AbortController();token="";$("token").value="";
   clear();lock(false);message(text);
 }
 function invalidate(){
   if(busy){reset("Request interrupted. Inspect current state before retrying.");return;}
   ++epoch;controller.abort();controller=new AbortController();clear();message("Review the exact request again.");
 }
 async function request(path,method,body,session){
   if(!token||session!==epoch)throw new Error("Disconnected.");
   const headers={Authorization:"Bearer "+token};
   if(body!==undefined)headers["Content-Type"]="application/json";
   const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
     credentials:"omit",cache:"no-store",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw new Error("Disconnected.");
   if(response.status===401){reset("Session expired. Connect again.");throw new Error("Disconnected.");}
   if(!response.ok)throw new Error(response.status===409?"State changed. Review again.":
     response.status===403||response.status===404?"Operation denied or unavailable.":
     "Request invalid or unavailable. Inspect current state before retrying.");
   return response.json();
 }
 function route(){
   const p=$("project").value.trim(), ident=$("ident")?.value.trim();
   if(!p||(mode!=="dlp"&&!ident))throw new Error("Enter the required identifiers.");
   const base="/v1/"+mode+"-console/projects/"+encodeURIComponent(p);
   return mode==="identity"?base+"/identities/"+encodeURIComponent(ident):
     mode==="document"?base+"/labels/"+encodeURIComponent($("kind").value)+"/"+encodeURIComponent(ident):
     base+"/dlp-policy";
 }
 $("review-form").addEventListener("submit",async event=>{
   event.preventDefault();if(busy)return;let session;
   try{
     const supplied=$("token").value.trim();if(supplied)token=supplied;$("token").value="";
     if(!token)throw new Error("Supply a service-specific token.");
     const path=route(), draft=mode==="document"?{classification:Number($("classification").value)}:undefined;
     clear();lock(true);session=++epoch;message("Reviewing current state…");
     const result=await request(path+"/review",mode==="document"?"POST":"GET",draft,session);
     if(session!==epoch)return;
     $("reviewed").textContent=JSON.stringify(result,null,2);
     if(!result.can_confirm){message("No further restrictive change is available.");return;}
     const body={...result.confirmation,consent:true};
     snapshot=Object.freeze({path,body:JSON.stringify(body)});
     $("consent").disabled=false;message("Review the complete operation before confirming.");
   }catch(e){if(session===undefined||session===epoch){clear();message(e.message);}}
   finally{if(session===epoch)lock(false);}
 });
 $("consent").addEventListener("change",()=>{$("apply").disabled=busy||!snapshot||!$("consent").checked;});
 $("apply").addEventListener("click",async()=>{
   if(busy||!snapshot||!$("consent").checked)return;
   const selected=snapshot,session=++epoch;clear();lock(true);message("Submitting confirmed operation…");
   try{
     const result=await request(selected.path+"/confirm","POST",JSON.parse(selected.body),session);
     if(session!==epoch)return;
     $("reviewed").textContent=JSON.stringify(result,null,2);
     message("Operation confirmed. Review current state before another change.");
   }catch(e){if(session===epoch)message(e.message+" No automatic retry.");}
   finally{if(session===epoch)lock(false);}
 });
 for(const id of ["token","project","ident","kind","classification"])$(id)?.addEventListener("input",invalidate);
 $("disconnect").addEventListener("click",()=>reset());
 window.addEventListener("pagehide",()=>reset());
})();
"""

def _html(mode):
    title, warning = {
        "identity": ("Identity deprovisioning", "One-way tenant-wide suspension removes all current memberships, not just the audit anchor. External tokens and in-flight effects are not revoked here."),
        "document": ("Document classification", "Classification can only increase. Context labels apply to all revisions and inherited references. No payload is displayed."),
        "dlp": ("Data loss prevention", "Enable bounded personal-data pattern checks. Secret checks remain mandatory. This does not delete, redact or comprehensively classify historical data."),
    }[mode]
    fields = ""
    if mode != "dlp":
        fields = '<label for="ident">Identity ID</label>' if mode == "identity" else '<label for="ident">Resource ID</label>'
        fields += '<input id="ident" required maxlength="256" autocomplete="off">'
    if mode == "document":
        fields += ('<label for="kind">Resource type</label><select id="kind"><option>context</option>'
                   '<option>artifact</option><option>handoff</option></select>'
                   '<label for="classification">Proposed classification</label><select id="classification">'
                   '<option>1</option><option>2</option><option>3</option></select>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<link rel="stylesheet" href="/{mode}-console-assets/console.css">
<script src="/{mode}-console-assets/console.js" defer></script></head>
<body data-mode="{mode}"><main><header><h1>{title}</h1><p>{warning}</p></header>
<section><form id="review-form"><label for="token">Service-specific access token</label>
<input id="token" type="password" autocomplete="off" spellcheck="false" maxlength="4096">
<label for="project">Project ID (audit anchor for identity suspension)</label>
<input id="project" required maxlength="256" autocomplete="off">{fields}
<button id="review" type="submit">Review</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No request reviewed.</p></section>
<section><h2>Exact server-validated review</h2><pre id="reviewed"></pre>
<label class="check"><input id="consent" type="checkbox" disabled>I authorize this exact restrictive operation.</label>
<button id="apply" type="button" disabled>Confirm</button></section>
<footer>Separate private service. No automatic retries or background actions.</footer></main></body></html>"""


class Confirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_tenant: StrictStr
    expected_project: StrictStr
    consent: StrictBool

    def check(self, actor):
        if self.expected_tenant != actor.tenant_id:
            raise AccessDenied("tenant review mismatch")
        if self.consent is not True:
            raise ValueError("explicit consent required")


class IdentityConfirmation(Confirmation):
    binding: StrictStr

    def checked_binding(self):
        if not re.fullmatch(r"[0-9a-f]{64}", self.binding):
            raise ValueError("exact review binding required")
        return self.binding


class LabelDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    classification: StrictInt


class RevisionConfirmation(Confirmation):
    expected_revision: StrictStr

    def revision(self):
        if not re.fullmatch(r"(0|[1-9][0-9]{0,18})", self.expected_revision):
            raise ValueError("exact decimal revision required")
        value = int(self.expected_revision)
        if value >= 2**63-1:
            raise ValueError("invalid revision")
        return value


class LabelConfirmation(RevisionConfirmation):
    classification: StrictInt
    expected_kind: StrictStr
    expected_resource: StrictStr


class DLPConfirmation(RevisionConfirmation):
    personal_data: StrictBool

    def check(self, actor):
        super().check(actor)
        if self.personal_data is not True:
            raise ValueError("only explicit enablement is supported")


def _wire(state):
    return {k: str(v) if k == "revision" else v for k, v in state.items()}


def install_console(app, principal_for, invoke, factory, database, port, *, mode):
    if mode not in ("identity", "document", "dlp") or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("fixed console configuration required")
    prefix = "/" + mode + "-console"
    assets = prefix + "-assets/"
    api = "/v1" + prefix
    host = f"127.0.0.1:{port}"
    origin = "https://" + host
    scopes = {
        "identity": ("project.manage", "identity.manage", "identity.console.manage"),
        "document": ("project.manage", "policy.manage", "document.policy.manage", "document.console.manage"),
        "dlp": ("project.manage", "policy.manage", "dlp.manage", "dlp.console.manage"),
    }[mode]

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == prefix or path.startswith(assets) or path.startswith(api + "/")):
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

    @app.get(prefix)
    async def page():
        return Response(_html(mode), media_type="text/html")

    @app.get(assets + "console.css")
    async def css():
        return Response(_CSS + "\npre{white-space:pre-wrap;overflow-wrap:anywhere}select{font:inherit}", media_type="text/css")

    @app.get(assets + "console.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    async def call(authorization, method, project, *args, body=None, **kwargs):
        actor = await principal_for(authorization, scopes)
        try:
            if body is not None:
                body.check(actor)
                if body.expected_project != project:
                    raise AccessDenied("project review mismatch")
                if mode == "identity":
                    kwargs.update(consent=True, expected_binding=body.checked_binding())
                elif mode == "document":
                    if (body.expected_kind, body.expected_resource) != args:
                        raise AccessDenied("document review mismatch")
                    args += (body.classification,)
                    kwargs["expected_revision"] = body.revision()
                else:
                    args += (True,)
                    kwargs["expected_revision"] = body.revision()
            result = await invoke(factory, database, method, actor, project, *args, **kwargs)
        except (AccessDenied, NotFound):
            raise HTTPException(404, "Governance operation denied or unavailable") from None
        except ValueError:
            raise HTTPException(422, "Invalid governance console request") from None
        return actor, result

    def review(actor, project, current, proposed, confirmation, allowed):
        return {"tenant_id": actor.tenant_id, "project": project, "current": _wire(current),
                "proposed": proposed, "can_confirm": allowed,
                "confirmation": {"expected_tenant": actor.tenant_id, "expected_project": project, **confirmation} if allowed else None}

    route = api + "/projects/{project}"
    if mode == "identity":
        @app.get(route + "/identities/{user}/review")
        async def identity_review(project: str, user: str, authorization: list[str] | None = Header(default=None)):
            actor, result = await call(authorization, "preview_suspension", project, user)
            binding = result.pop("binding")
            return review(actor, project, result, {"user_id": user, "suspended": True, "scope": "tenant-wide"},
                          {"binding": binding}, not result["suspended"])

        @app.post(route + "/identities/{user}/confirm")
        async def identity_confirm(project: str, user: str, body: IdentityConfirmation, authorization: list[str] | None = Header(default=None)):
            _, result = await call(authorization, "suspend", project, user, body=body)
            return result
    elif mode == "document":
        @app.post(route + "/labels/{kind}/{ident}/review")
        async def label_review(project: str, kind: str, ident: str, body: LabelDraft, authorization: list[str] | None = Header(default=None)):
            actor, result = await call(authorization, "preview_label", project, kind, ident, body.classification)
            return review(actor, project, result, {"kind": kind, "resource_id": ident, "classification": body.classification},
                          {"classification": body.classification, "expected_revision": str(result["revision"]),
                           "expected_kind": kind, "expected_resource": ident},
                          body.classification > result["classification"])

        @app.post(route + "/labels/{kind}/{ident}/confirm")
        async def label_confirm(project: str, kind: str, ident: str, body: LabelConfirmation, authorization: list[str] | None = Header(default=None)):
            _, result = await call(authorization, "restrict_label", project, kind, ident, body=body)
            return _wire(result)
    else:
        @app.get(route + "/dlp-policy/review")
        async def dlp_review(project: str, authorization: list[str] | None = Header(default=None)):
            actor, result = await call(authorization, "get_dlp", project)
            return review(actor, project, result, {"personal_data": True},
                          {"personal_data": True, "expected_revision": str(result["revision"])}, not result["personal_data"])

        @app.post(route + "/dlp-policy/confirm")
        async def dlp_confirm(project: str, body: DLPConfirmation, authorization: list[str] | None = Header(default=None)):
            _, result = await call(authorization, "enable_dlp", project, body=body)
            return _wire(result)

"""Private human knowledge workspace, using the existing native resource handlers."""
from typing import Annotated

from fastapi import Header, HTTPException, Request
from pydantic import Field, StrictBool, StrictInt, StrictStr
from starlette.responses import Response

from .knowledge_api import KnowledgeWrite, KnowledgeUpdate, PromotionDecision
from .native_application_console import _CSP, _CSS


class Publish(KnowledgeWrite):
    consent: StrictBool


class Update(KnowledgeUpdate):
    expected_version: Annotated[StrictInt, Field(ge=1, lt=2**63-1)]
    consent: StrictBool


class Decision(PromotionDecision):
    binding_hash: Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    consent: StrictBool


_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Knowledge workspace</title>
<link rel="stylesheet" href="/knowledge-workspace-assets/workspace.css">
<script src="/knowledge-workspace-assets/workspace.js" defer></script></head><body><main>
<header><h1>Knowledge workspace</h1><p>Browse authorized knowledge and review exact revisions. All stored content is untrusted.</p></header>
<section><form id="connect"><label for="token">Human content-service token</label><input id="token" type="password" autocomplete="off" maxlength="4096">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off">
<button id="load" type="submit">Load namespaces</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No project loaded.</p>
<label for="namespace">Namespace</label><select id="namespace" disabled><option value="">Select a namespace</option></select></section>
<section><h2>Knowledge items</h2><label for="query">Literal search (empty to browse)</label><input id="query" maxlength="256">
<button id="browse" disabled>Browse / search</button><button id="more" disabled>Next page</button><div id="items"></div>
<h3>Selected revision</h3><dl id="detail"></dl><button id="history" disabled>Revision history</button>
<button id="history-more" disabled>Next history page</button><div id="versions"></div></section>
<section><h2>Publish or update</h2><button id="new" disabled>New item</button><button id="edit" disabled>Update selected revision</button>
<p id="draft-status">Select a publishing operation.</p><label for="title">Title</label><input id="title" disabled>
<label for="content">Content</label><textarea id="content" rows="8" disabled></textarea>
<label class="check"><input type="checkbox" id="write-consent" disabled> Confirm publishing this exact draft to the selected namespace.</label>
<button id="publish" disabled>Publish confirmed draft</button></section>
<section><h2>Independent promotion review</h2><button id="queue" disabled>Load pending requests</button>
<button id="queue-more" disabled>Next page</button><div id="promotions"></div>
<dl id="review"></dl><label for="decision">Decision</label><select id="decision" disabled><option value="">Choose a decision</option>
<option value="approve">Approve reference</option><option value="reject">Reject request</option></select>
<label class="check"><input type="checkbox" id="decision-consent" disabled> I reviewed this exact content, revision and binding and confirm the decision.</label>
<button id="confirm" disabled>Confirm decision</button></section>
</main></body></html>"""

_STYLE = _CSS + """
main{max-width:1040px}select,textarea{display:block;width:100%;padding:10px;background:#111b24;color:inherit;border:1px solid #607989;border-radius:6px;font:inherit}
dd{white-space:pre-wrap}#items button,#versions button,#promotions button{display:block;text-align:left;overflow-wrap:anywhere;max-width:100%}
@media(max-width:600px){main,section{padding:12px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}
"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id),msg=s=>{$("message").textContent=s;};
 let token="",project="",ns="",epoch=0,busy=false,controller=new AbortController(),selected=null,draft=null,review=null;
 let cursor=null,historyCursor=null,queueCursor=null,query="";
 const root=()=>"/v1/knowledge-workspace/projects/"+encodeURIComponent(project)+"/knowledge";
 const base=()=>root()+"/"+encodeURIComponent(ns);
 const itemPath=id=>base()+"/items/"+encodeURIComponent(id);
 const exactVersion=n=>Number.isSafeInteger(n)&&n>0;
 function controls(){
   const active=!!ns&&!busy;
   $("load").disabled=busy;$("namespace").disabled=busy||!project;
   for(const id of ["browse","new","queue"])$(id).disabled=!active;
   $("more").disabled=!active||!cursor;$("queue-more").disabled=!active||!queueCursor;
   $("history").disabled=!active||!selected;$("history-more").disabled=!active||!selected||historyCursor===null;
   $("edit").disabled=!active||!selected||!!selected.promotion_binding||!exactVersion(selected.version);
   for(const id of ["title","content","write-consent"])$(id).disabled=!active||!draft;
   $("publish").disabled=!active||!draft||!$("write-consent").checked;
   $("decision").disabled=!active||!review;
   $("decision-consent").disabled=!active||!review||!$("decision").value;
   $("confirm").disabled=!active||!review||!$("decision").value||!$("decision-consent").checked;
   for(const area of ["items","versions","promotions"])for(const b of $(area).querySelectorAll("button"))b.disabled=busy;
 }
 function clearDraft(){draft=null;$("title").value="";$("content").value="";$("write-consent").checked=false;$("draft-status").textContent="Select a publishing operation.";}
 function clearReview(){review=null;$("decision").value="";$("decision-consent").checked=false;$("review").replaceChildren();}
 function clearItem(){selected=null;historyCursor=null;$("detail").replaceChildren();$("versions").replaceChildren();clearDraft();}
 function clearNamespace(){ns="";cursor=null;queueCursor=null;$("items").replaceChildren();$("promotions").replaceChildren();clearItem();clearReview();}
 function invalidate(){++epoch;controller.abort();controller=new AbortController();busy=false;clearNamespace();controls();}
 function disconnect(text="Disconnected."){invalidate();project="";token="";$("token").value="";$("namespace").replaceChildren(new Option("Select a namespace",""));controls();msg(text);}
 async function request(url,method="GET",body){
   const session=epoch;if(!token)throw Error("Supply a token.");
   const headers={Authorization:"Bearer "+token};if(body!==undefined)headers["Content-Type"]="application/json";
   const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),cache:"no-store",credentials:"omit",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw Error("Disconnected.");
   if(response.status===401){disconnect("Session expired. Supply a fresh token.");throw Error("Disconnected.");}
   if(!response.ok)throw Error(response.status===409?"Revision or request changed. Reload before deciding.":
     response.status===403||response.status===404?"Knowledge or authorization unavailable.":"Request unavailable. Reload before retrying.");
   const result=await response.json();if(session!==epoch)throw Error("Disconnected.");return result;
 }
 async function perform(work){if(busy)return;const session=++epoch;busy=true;controls();
   try{await work();}catch(e){if(session===epoch){clearItem();clearReview();msg(e.message+" No automatic retry.");}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 function render(target,record){const el=$(target);el.replaceChildren();
   for(const [key,value] of Object.entries(record)){const dt=document.createElement("dt"),dd=document.createElement("dd");
     dt.textContent=key;dd.textContent=typeof value==="string"?value:JSON.stringify(value,null,2);el.append(dt,dd);}
 }
 function button(area,label,click){const b=document.createElement("button");b.type="button";b.textContent=label;b.addEventListener("click",click);$(area).append(b);}
 $("connect").addEventListener("submit",event=>{event.preventDefault();if(busy)return;
   if($("token").value.trim())token=$("token").value.trim();$("token").value="";
   if(!token){msg("Supply a token.");return;}
   invalidate();project=$("project").value.trim();$("namespace").replaceChildren(new Option("Select a namespace",""));
   perform(async()=>{const data=await request(root());for(const row of data.items)
       $("namespace").append(new Option(row.namespace_id+" ("+row.kind+", "+row.classification+")",row.namespace_id));
     msg("Select an authorized namespace.");});
 });
 $("namespace").addEventListener("change",()=>{invalidate();ns=$("namespace").value;controls();msg(ns?"Namespace selected.":"Select a namespace.");});
 for(const id of ["token","project"])$(id).addEventListener("input",()=>{if(id==="token")token="";invalidate();project="";$("namespace").replaceChildren(new Option("Select a namespace",""));controls();msg("Load namespaces again.");});
 $("disconnect").addEventListener("click",()=>disconnect());window.addEventListener("pagehide",()=>disconnect());
 function openItem(id,version){clearItem();perform(async()=>{if(!exactVersion(version))throw Error("Revision outside supported browser integer range.");
   const data=await request(itemPath(id)+"?version="+version);
   if(data.knowledge_id!==id||data.namespace_id!==ns||data.version!==version||(data.source_version!==undefined&&!exactVersion(data.source_version)))throw Error("Unexpected revision.");
   selected=Object.freeze(data);render("detail",data);msg("Exact revision loaded. Content is untrusted.");});}
 function listItems(next){if(!next){cursor=null;query=$("query").value;$("items").replaceChildren();clearItem();}
   perform(async()=>{const params=new URLSearchParams({limit:"20"});if(cursor)params.set("after",cursor);
     const data=query?await request(base()+"/search","POST",{query,limit:20,after:cursor}):await request(base()+"/items?"+params);
     for(const row of data.items)button("items",row.title+" · v"+row.version,()=>openItem(row.knowledge_id,row.version));
     cursor=data.next_cursor;msg("Knowledge page loaded.");});}
 $("browse").addEventListener("click",()=>listItems(false));$("more").addEventListener("click",()=>listItems(true));
 function listHistory(next){if(!selected)return;const id=selected.knowledge_id;
   if(!next){historyCursor=0;$("versions").replaceChildren();}
   perform(async()=>{const data=await request(itemPath(id)+"/history?limit=20&after="+historyCursor);
     for(const row of data.items)button("versions","Revision "+row.version+" · "+row.title,()=>openItem(id,row.version));
     historyCursor=exactVersion(data.next_cursor)?data.next_cursor:null;msg("Revision history loaded.");});}
 $("history").addEventListener("click",()=>listHistory(false));$("history-more").addEventListener("click",()=>listHistory(true));
 function startDraft(data){clearDraft();draft=Object.freeze({id:data?.knowledge_id||null,version:data?.version||null,key:crypto.randomUUID()});
   $("title").value=data?.title||"";$("content").value=data?.content||"";
   $("draft-status").textContent=data?"Update exact revision "+data.version+" of "+data.knowledge_id:"Publish a new item.";controls();}
 $("new").addEventListener("click",()=>startDraft(null));$("edit").addEventListener("click",()=>startDraft(selected));
 for(const id of ["title","content"])$(id).addEventListener("input",()=>{$("write-consent").checked=false;controls();});
 $("write-consent").addEventListener("change",controls);
 $("publish").addEventListener("click",()=>{if(!draft||!$("write-consent").checked||busy)return;
   const d=draft,body={title:$("title").value,content:$("content").value,request_key:d.key,consent:true};if(d.id)body.expected_version=d.version;
   clearItem();perform(async()=>{const result=await request(d.id?itemPath(d.id):base()+"/items",d.id?"PUT":"POST",body);
     if(result.namespace_id!==ns||!exactVersion(result.version)||d.id&&(result.knowledge_id!==d.id||result.version!==d.version+1))throw Error("Unexpected publication response.");
     selected=Object.freeze(result);render("detail",result);msg("Publication recorded. Reload inventory before further changes.");});});
 function openReview(id){clearReview();perform(async()=>{const data=await request(base()+"/promotions/"+encodeURIComponent(id));
   if(data.namespace_id!==ns||data.promotion_id!==id||data.status!=="pending"||!exactVersion(data.revision)||!exactVersion(data.source_version)||!/^sha256:[a-f0-9]{64}$/.test(data.binding_hash))throw Error("Invalid review response.");
   review=Object.freeze(data);render("review",data);msg("Review the displayed content and binding.");});}
 function listQueue(next){clearReview();if(!next){queueCursor=null;$("promotions").replaceChildren();}
   perform(async()=>{const params=new URLSearchParams({limit:"20"});if(queueCursor)params.set("after",queueCursor);
     const data=await request(base()+"/promotions?"+params);for(const row of data.items)
       button("promotions",row.promotion_id+" · revision "+row.revision,()=>openReview(row.promotion_id));
     queueCursor=data.next_cursor;msg("Pending promotion metadata loaded.");});}
 $("queue").addEventListener("click",()=>listQueue(false));$("queue-more").addEventListener("click",()=>listQueue(true));
 $("decision").addEventListener("change",()=>{$("decision-consent").checked=false;controls();});
 $("decision-consent").addEventListener("change",controls);
 $("confirm").addEventListener("click",()=>{if(busy||!review||!$("decision-consent").checked||!["approve","reject"].includes($("decision").value))return;
   const r=review,approved=$("decision").value==="approve";clearReview();$("promotions").replaceChildren();queueCursor=null;
   perform(async()=>{const result=await request(base()+"/promotions/"+encodeURIComponent(r.promotion_id)+"/decision","POST",
     {approved,expected_revision:r.revision,binding_hash:r.binding_hash,consent:true});
     if(result.promotion_id!==r.promotion_id||result.status!==(approved?"approved":"rejected")||result.revision!==r.revision+1)throw Error("Unexpected decision response.");
     msg("Decision recorded: "+result.status+". Reload queue and knowledge inventory.");});});
 controls();
})();"""


def install_knowledge_workspace(app, port, *, handlers):
    """Mount a strict same-origin browser alias; never change existing native API clients."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit knowledge workspace loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/knowledge-workspace" or path.startswith("/knowledge-workspace-assets/")
                or path.startswith("/v1/knowledge-workspace/")):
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

    @app.get("/knowledge-workspace")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/knowledge-workspace-assets/workspace.css")
    async def css():
        return Response(_STYLE, media_type="text/css")

    @app.get("/knowledge-workspace-assets/workspace.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    root = "/v1/knowledge-workspace/projects/{project_id}/knowledge"
    ns = root + "/{namespace_id}"
    for suffix, method, name in (
        ("", "GET", "namespaces"),
        ("/{namespace_id}/items", "GET", "browse"),
        ("/{namespace_id}/search", "POST", "search"),
        ("/{namespace_id}/items/{knowledge_id}", "GET", "get"),
        ("/{namespace_id}/items/{knowledge_id}/history", "GET", "history"),
        ("/{namespace_id}/promotions", "GET", "pending"),
        ("/{namespace_id}/promotions/{promotion_id}", "GET", "review"),
    ):
        app.add_api_route(root + suffix, handlers[name], methods=[method], name="workspace_" + name)

    def consent(body, model):
        if body.consent is not True:
            raise HTTPException(422, "Explicit workspace consent required")
        return model(**body.model_dump(exclude={"consent"}))

    @app.post(ns + "/items", status_code=201)
    async def publish(project_id: str, namespace_id: str, body: Publish, authorization: list[str] | None = Header(default=None)):
        return await handlers["publish"](project_id, namespace_id, consent(body, KnowledgeWrite), authorization)

    @app.put(ns + "/items/{knowledge_id}")
    async def update(project_id: str, namespace_id: str, knowledge_id: str, body: Update,
                     authorization: list[str] | None = Header(default=None)):
        return await handlers["update"](project_id, namespace_id, knowledge_id, consent(body, KnowledgeUpdate), authorization)

    @app.post(ns + "/promotions/{promotion_id}/decision")
    async def decide(project_id: str, namespace_id: str, promotion_id: str, body: Decision,
                     authorization: list[str] | None = Header(default=None)):
        return await handlers["decide"](project_id, namespace_id, promotion_id, consent(body, PromotionDecision), authorization)

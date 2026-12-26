"""Human-only native task review console; no admission, claim or dispatch controls."""
from typing import Annotated

from fastapi import Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr
from starlette.responses import Response

from .native_application_console import _CSP, _CSS


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    approved: StrictBool
    consent: StrictBool
    expected_revision: Annotated[StrictInt, Field(ge=1, le=3)]
    binding: Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]


def _summary(item):
    return {key: item[key] for key in ("task_id", "target_agent", "requester", "status",
                                       "revision", "updated_at")}


def _detail(item):
    return _summary(item) | {key: item[key] for key in
        ("project_id", "objective", "binding", "capabilities", "max_tokens",
         "max_runtime_seconds", "approval_by")} | {
        "context_refs": [{"context_id": ref["context_id"], "version": str(ref["version"])}
                         for ref in item["context_refs"]]}


def _execution(item):
    outcome = item["outcome"]
    return {"task_id": item["task_id"], "status": item["status"], "deadline": item["deadline"],
            "result": outcome["result"] if outcome and outcome["status"] == "completed" else None,
            "trust_level": "untrusted"}


_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Task review</title><link rel="stylesheet" href="/task-review-assets/review.css">
<script src="/task-review-assets/review.js" defer></script></head>
<body><main><header><h1>Task review</h1><p>Review native task intents and recorded outcomes. Approval does not enable execution.</p></header>
<section><form id="load-form"><label for="token">Human task-service access token</label>
<input id="token" type="password" autocomplete="off" spellcheck="false" maxlength="4096">
<label for="project">Authorized project ID</label><input id="project" required maxlength="128" autocomplete="off" spellcheck="false">
<button id="load" type="submit">Load tasks</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No project loaded.</p></section>
<section><h2>Task intents</h2><div id="tasks"></div><button id="next" type="button" disabled>Next page</button></section>
<section><h2>Selected task</h2><dl id="details"></dl><h3>Intent history</h3><div id="history"></div>
<p>Review the exact pinned context revisions separately in the authorized content service before deciding.</p>
<label for="choice">Decision</label><select id="choice" disabled><option value="">Choose a decision</option>
<option value="approve">Approve intent</option><option value="reject">Reject intent</option></select>
<label class="check"><input id="consent" type="checkbox" disabled> I have reviewed the displayed objective, pinned inputs, limits and revision and confirm this exact decision.</label>
<button id="apply" type="button" disabled>Confirm decision</button>
<button id="execution" type="button" disabled>Inspect recorded execution</button><dl id="outcome"></dl>
<p>Results are untrusted data. Admission, worker claim and dispatch require separate authorization.</p></section>
</main></body></html>"""

_STYLE = _CSS + """
main{max-width:1040px}select{display:block;max-width:100%;padding:10px;background:#111b24;color:inherit;
border:1px solid #607989;border-radius:6px;font:inherit}
table{width:100%;border-collapse:collapse}th,td{text-align:left;border-bottom:1px solid #354858;padding:8px;
overflow-wrap:anywhere}td button{margin:0;max-width:100%;overflow-wrap:anywhere}
#tasks,#history{overflow-x:auto}dd{white-space:pre-wrap}
@media(max-width:600px){main{padding:12px}section{padding:12px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}
"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id);
 let token="",epoch=0,busy=false,controller=new AbortController(),snapshot=null,cursor=null;
 const message=text=>{$("message").textContent=text;};
 const root=project=>"/v1/task-review/projects/"+encodeURIComponent(project)+"/tasks";
 const path=(project,id)=>root(project)+"/"+encodeURIComponent(id);
 function controls(){
   $("load").disabled=busy;$("next").disabled=busy||!cursor;
   for(const button of $("tasks").querySelectorAll("button"))button.disabled=busy;
   const can=!!snapshot&&snapshot.status==="approval"&&!busy;
   $("choice").disabled=!can;$("consent").disabled=!can||!$("choice").value;
   $("apply").disabled=!can||!$("choice").value||!$("consent").checked;
   $("execution").disabled=busy||!snapshot;
 }
 function clearReview(){
   snapshot=null;$("details").replaceChildren();$("history").replaceChildren();$("outcome").replaceChildren();
   $("choice").value="";$("consent").checked=false;controls();
 }
 function clearAll(){cursor=null;$("tasks").replaceChildren();clearReview();}
 function invalidate(){
   ++epoch;controller.abort();controller=new AbortController();busy=false;clearAll();
   message("Load the selected project again. Any interrupted decision requires a fresh review.");
 }
 function reset(text="Disconnected."){
   invalidate();token="";$("token").value="";message(text);
 }
 async function request(url,method,body,session){
   if(session!==epoch||!token)throw Error("Disconnected.");
   const headers={Authorization:"Bearer "+token};
   if(body!==undefined)headers["Content-Type"]="application/json";
   const response=await fetch(url,{method,headers,body:body===undefined?undefined:JSON.stringify(body),
      credentials:"omit",cache:"no-store",redirect:"error",signal:controller.signal});
   if(session!==epoch)throw Error("Disconnected.");
   if(response.status===401){reset("Session expired. Supply a fresh token.");throw Error("Disconnected.");}
   if(!response.ok)throw Error(response.status===409?"Task changed. Review again.":
      response.status===403||response.status===404?"Task or authorization unavailable.":"Request unavailable. Review current state.");
   return response.json();
 }
 function fields(target,entries){
   for(const [name,value] of entries){
     const dt=document.createElement("dt"),dd=document.createElement("dd");
     dt.textContent=name;dd.textContent=String(value??"—");target.append(dt,dd);
   }
 }
 function table(target,headings,rows){
   const t=document.createElement("table"),head=t.createTHead().insertRow();
   for(const name of headings){const th=document.createElement("th");th.scope="col";th.textContent=name;head.append(th);}
   const body=t.createTBody();for(const row of rows){const tr=body.insertRow();
     for(const value of row){const cell=tr.insertCell();
       if(value instanceof HTMLElement)cell.append(value);else cell.textContent=String(value);}}
   target.append(t);
 }
 async function loadPage(after=null){
   if(busy)return;
   const project=$("project").value.trim();
   if(!project||!token){message("Supply a token and project ID.");return;}
   clearAll();const session=++epoch;busy=true;controls();message("Loading tasks…");
   try{
     const data=await request(root(project)+"?limit=25"+(after?"&after="+encodeURIComponent(after):""),"GET",undefined,session);
     if(session!==epoch)return;
     const rows=data.items.map(item=>{
       const button=document.createElement("button");button.type="button";button.textContent=item.task_id;
       button.addEventListener("click",()=>inspect(project,item.task_id));
       return [button,item.target_agent,item.status,item.revision];
     });
     table($("tasks"),["Task ID","Agent","Intent state","Revision"],rows);
     cursor=data.next_cursor;message(rows.length?"Select a task to review.":"No accessible tasks on this page.");
   }catch(e){if(session===epoch){clearAll();message(e.message);}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 async function inspect(project,id){
   if(busy)return;clearReview();const session=++epoch;busy=true;controls();message("Loading task…");
   try{
     const item=await request(path(project,id),"GET",undefined,session);
     const events=await request(path(project,id)+"/events","GET",undefined,session);
     if(session!==epoch)return;
     if(item.project_id!==project||item.task_id!==id||!["approval","approved","cancelled"].includes(item.status)||
        !Number.isInteger(item.revision)||item.revision<1||item.revision>3||
        !/^sha256:[a-f0-9]{64}$/.test(item.binding)||!Array.isArray(events)||!events.length||
        events[events.length-1].revision!==item.revision||events[events.length-1].status!==item.status)
         throw Error("Task changed or invalid response. Review again.");
     fields($("details"),[["Project",project],["Task",id],["Requester",item.requester],
       ["Agent",item.target_agent],["Objective",item.objective],["Capabilities",item.capabilities.join(", ")],
       ["Pinned contexts",item.context_refs.map(ref=>ref.context_id+" @ "+ref.version).join("\n")||"None"],
       ["Maximum output tokens",item.max_tokens],["Maximum runtime (seconds)",item.max_runtime_seconds],
       ["Intent status",item.status],["Revision",item.revision],["Input binding",item.binding],["Approver",item.approval_by]]);
     table($("history"),["Revision","Status","Actor","Recorded at"],events.map(event=>
         [event.revision,event.status,event.actor_id,event.created_at]));
     snapshot=Object.freeze({project,id,status:item.status,revision:item.revision,binding:item.binding});
     message(item.status==="approval"?"Review the exact task before confirming a decision.":"Task intent loaded.");
   }catch(e){if(session===epoch){clearReview();message(e.message);}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 $("load-form").addEventListener("submit",event=>{
   event.preventDefault();if(busy)return;
   const supplied=$("token").value.trim();if(supplied)token=supplied;$("token").value="";loadPage();
 });
 $("next").addEventListener("click",()=>{if(!busy&&cursor)loadPage(cursor);});
 $("choice").addEventListener("change",()=>{$("consent").checked=false;controls();});
 $("consent").addEventListener("change",controls);
 $("apply").addEventListener("click",async()=>{
   if(busy||!snapshot||snapshot.status!=="approval"||!$("consent").checked||
      !["approve","reject"].includes($("choice").value))return;
   const item=snapshot,approved=$("choice").value==="approve",session=++epoch;
   busy=true;clearAll();controls();message("Submitting confirmed decision…");
   try{
     const data=await request(path(item.project,item.id)+"/decision","POST",
       {approved,consent:true,expected_revision:item.revision,binding:item.binding},session);
     if(session===epoch)message("Recorded intent status: "+data.status+". Load tasks to review again. Execution not enabled.");
   }catch(e){if(session===epoch)message(e.message+" No automatic retry.");}
   finally{if(session===epoch){busy=false;controls();}}
 });
 $("execution").addEventListener("click",async()=>{
   if(busy||!snapshot)return;const item=snapshot,session=++epoch;busy=true;controls();$("outcome").replaceChildren();
   try{
     const result=await request(path(item.project,item.id)+"/execution","GET",undefined,session);
     if(session===epoch){
       if(result.task_id!==item.id||result.trust_level!=="untrusted")throw Error("Invalid execution record.");
       fields($("outcome"),[["Recorded execution state",result.status],["Deadline",result.deadline],
         ["Result (untrusted)",result.result]]);message("Recorded execution loaded.");
     }
   }catch(e){if(session===epoch){$("outcome").replaceChildren();message(e.message);}}
   finally{if(session===epoch){busy=false;controls();}}
 });
 $("project").addEventListener("input",invalidate);
 $("token").addEventListener("input",()=>{token="";invalidate();});
 $("disconnect").addEventListener("click",()=>reset());
 window.addEventListener("pagehide",()=>reset());
 controls();
})();"""


def install_task_review(app, port, *, list_tasks, get_task, read_events, read_execution, decide):
    """Reuse the native human resource handlers, with no new authority."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit task review loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/task-review" or path.startswith("/task-review-assets/")
                or path.startswith("/v1/task-review/")):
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

    @app.get("/task-review")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/task-review-assets/review.css")
    async def css():
        return Response(_STYLE, media_type="text/css")

    @app.get("/task-review-assets/review.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    root = "/v1/task-review/projects/{project_id}/tasks"
    item = root + "/{task_id}"

    @app.get(root)
    async def listing(project_id: str, limit: Annotated[int, Query(ge=1, le=100)] = 25,
                      after: str | None = None, authorization: list[str] | None = Header(default=None)):
        data = await list_tasks(project_id, limit, after, authorization)
        return {"items": [_summary(task) for task in data["items"]], "next_cursor": data["next_cursor"]}

    @app.get(item)
    async def inspect(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return _detail(await get_task(project_id, task_id, authorization))

    @app.get(item + "/events")
    async def history(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return [{key: event[key] for key in ("revision", "status", "actor_id", "created_at")}
                for event in await read_events(project_id, task_id, authorization)]

    @app.get(item + "/execution")
    async def execution(project_id: str, task_id: str, authorization: list[str] | None = Header(default=None)):
        return _execution(await read_execution(project_id, task_id, authorization))

    @app.post(item + "/decision")
    async def confirm(project_id: str, task_id: str, body: ReviewDecision,
                      authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit task decision consent required")
        result = await decide(project_id, task_id, body, authorization)
        return {key: result[key] for key in ("task_id", "status", "revision")}

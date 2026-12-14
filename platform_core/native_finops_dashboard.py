"""Read-only project allowance dashboard on the supervised human task listener."""
from fastapi import Header, Request
from starlette.responses import Response

from .native_application_console import _CSS, _CSP

_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Execution usage dashboard</title>
<link rel="stylesheet" href="/finops-assets/dashboard.css">
<script src="/finops-assets/dashboard.js" defer></script></head>
<body><main><header><h1>Execution usage</h1>
<p>Read-only project output allowance. This is not an invoice or a live provider usage meter.</p></header>
<section><form id="review-form">
<label for="token">Human task-service access token</label>
<input id="token" type="password" autocomplete="off" spellcheck="false" maxlength="4096">
<label for="project">Authorized project ID</label>
<input id="project" required maxlength="256" autocomplete="off" spellcheck="false">
<button id="review" type="submit">Load usage</button>
<button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No project loaded.</p></section>
<section><h2>Output-token allowance</h2><dl id="totals"></dl>
<p>Completed output reports are unverified. All admissions retain their reservations, including completed and unknown outcomes.</p></section>
<section><h2>Durable execution records</h2><div id="states"></div>
<p>Recorded state is not a live provider status. Expired claims retain their recorded state until quarantine.</p></section>
<footer>No provider pricing, billed charges, prompt-token history or automatic refresh.</footer>
</main></body></html>"""

_JS = r""" "use strict";
(() => {
 const $=id=>document.getElementById(id);
 let token="",epoch=0,busy=false,controller=new AbortController();
 const states=["admitted","claimed","started","completed","unknown"];
 const msg=text=>{$("message").textContent=text;};
 function clear(){$("totals").replaceChildren();$("states").replaceChildren();}
 function lock(value){busy=value;$("review").disabled=value;}
 function invalidate(){
   ++epoch;controller.abort();controller=new AbortController();clear();lock(false);
   msg("Load the selected project again.");
 }
 function reset(text="Disconnected."){
   invalidate();token="";$("token").value="";msg(text);
 }
 function valid(n){return Number.isSafeInteger(n)&&n>=0&&n<=1000000000;}
 function render(data){
   const values=[data.token_limit,data.reserved_output_tokens,data.remaining_output_tokens,
     data.reported_completed_output_tokens,data.unknown_reserved_output_tokens];
   if(data.accounting_basis!=="cumulative_output_allowance"||data.billing_status!=="not_accounted"||
       !values.every(valid)||data.token_limit===0||
       data.reserved_output_tokens+data.remaining_output_tokens!==data.token_limit||
       data.reported_completed_output_tokens>data.reserved_output_tokens||
       !data.states||Object.keys(data.states).length!==states.length)throw Error("Invalid usage report.");
   let reserved=0;
   for(const state of states){
     const entry=data.states[state];
     if(!entry||!valid(entry.count)||!valid(entry.reserved_output_tokens)||
        entry.reserved_output_tokens<entry.count||entry.reserved_output_tokens>4096*entry.count)
       throw Error("Invalid execution counters.");
     reserved+=entry.reserved_output_tokens;
   }
   if(reserved!==data.reserved_output_tokens||
       data.states.unknown.reserved_output_tokens!==data.unknown_reserved_output_tokens||
       data.reported_completed_output_tokens>data.states.completed.reserved_output_tokens)
     throw Error("Inconsistent usage report.");
   const entries=[["Cumulative output limit",values[0]],["Reserved output tokens",values[1]],
     ["Remaining output allowance",values[2]],["Reported completed output tokens (unverified)",values[3]],
     ["Unknown outcome reservations",values[4]],["Billing status","Not accounted"]];
   for(const [label,value] of entries){
     const dt=document.createElement("dt"),dd=document.createElement("dd");
     dt.textContent=label;dd.textContent=String(value);$("totals").append(dt,dd);
   }
   const table=document.createElement("table"),head=table.createTHead().insertRow();
   for(const label of ["Recorded state","Admissions","Reserved output tokens"]){
     const th=document.createElement("th");th.scope="col";th.textContent=label;head.append(th);
   }
   const body=table.createTBody();
   for(const state of states){
     const row=body.insertRow(),entry=data.states[state];
     for(const value of [state,entry.count,entry.reserved_output_tokens])row.insertCell().textContent=String(value);
   }
   $("states").append(table);
 }
 $("review-form").addEventListener("submit",async event=>{
   event.preventDefault();if(busy)return;
   const supplied=$("token").value.trim();if(supplied)token=supplied;$("token").value="";
   const project=$("project").value.trim();clear();
   if(!token||!project){msg("Supply a token and project ID.");return;}
   const session=++epoch;lock(true);msg("Loading usage…");
   try{
     const response=await fetch("/v1/finops/projects/"+encodeURIComponent(project)+"/usage",
       {method:"GET",headers:{Authorization:"Bearer "+token},credentials:"omit",
        cache:"no-store",redirect:"error",signal:controller.signal});
     if(session!==epoch)return;
     if(response.status===401){reset("Session expired. Connect again.");return;}
     if(!response.ok)throw Error(response.status===403||response.status===404?
       "Usage unavailable or not authorized.":"Usage report unavailable.");
     const data=await response.json();if(session!==epoch)return;
     render(data);msg("Usage loaded for the selected project.");
   }catch(e){if(session===epoch){clear();msg("Usage unavailable or not authorized.");}}
   finally{if(session===epoch)lock(false);}
 });
 $("project").addEventListener("input",invalidate);
 $("token").addEventListener("input",()=>{token="";invalidate();});
 $("disconnect").addEventListener("click",()=>reset());
 window.addEventListener("pagehide",()=>reset());
})();"""

_TABLE_CSS = """
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:8px;
border-bottom:1px solid #354858;overflow-wrap:anywhere}dl{margin:0}
"""


def install_finops_dashboard(app, port, read_usage):
    """Mount only on a fixed, supervised human listener; no token forwarding."""
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit FinOps loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def finops_boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/finops" or path.startswith("/finops-assets/")
                or path.startswith("/v1/finops/")):
            return await call_next(request)
        origins = request.headers.getlist("origin")
        denied = (request.headers.getlist("host") != [host]
                  or (origins and origins != [origin])
                  or request.headers.get("sec-fetch-site") == "cross-site")
        response = Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy": _CSP, "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/finops")
    async def page():
        return Response(_HTML, media_type="text/html")

    @app.get("/finops-assets/dashboard.css")
    async def css():
        return Response(_CSS + _TABLE_CSS, media_type="text/css")

    @app.get("/finops-assets/dashboard.js")
    async def js():
        return Response(_JS, media_type="text/javascript")

    @app.get("/v1/finops/projects/{project_id}/usage")
    async def usage(project_id: str, authorization: list[str] | None = Header(default=None)):
        return await read_usage(project_id, authorization)

"""Human-only bounded worker recovery; never executes or retries work."""
from typing import Annotated

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr
from starlette.responses import Response

from .native_application_console import _CSP, _CSS
from .postgres_worker_recovery import MAX_WORKERS

Identifier = Annotated[StrictStr, Field(min_length=1, max_length=128)]


class Cohort(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project: Identifier
    workers: Annotated[list[Identifier], Field(min_length=1, max_length=MAX_WORKERS)]


class Confirmation(Cohort):
    expected_review_digest: Annotated[StrictStr, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
    consent: StrictBool


HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Worker recovery</title>
<link rel="stylesheet" href="/worker-recovery-assets/console.css">
<script src="/worker-recovery-assets/console.js" defer></script></head>
<body><main><header><h1>Worker recovery</h1><p>Inspect pending claims for explicitly selected workers in one project.
Expired claims may be quarantined as unknown; this does not establish whether an external effect occurred.</p>
<a href="/execution-review">Execution review</a></header>
<section><form id="review-form"><label for="token">Human task-service token</label>
<input id="token" type="password" autocomplete="off" maxlength="4096">
<label for="project">Project ID</label><input id="project" required maxlength="128" autocomplete="off">
<label for="workers">Exact worker IDs, one per line (maximum 32)</label>
<textarea id="workers" required rows="4" maxlength="4128" autocomplete="off" spellcheck="false"></textarea>
<button id="review" type="submit">Inspect claims</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No recovery inventory inspected.</p></section>
<section><h2>Reviewed inventory</h2><dl id="summary"></dl><div id="claims" class="scroll"></div>
<label class="check"><input type="checkbox" id="consent" disabled> I reviewed this exact project, worker cohort, claim inventory and deadlines.
Mark only expired claims unknown, retaining their reservations. This is not a retry or cancellation.</label>
<button type="button" id="apply" disabled>Quarantine expired claims</button>
<p id="result" role="status"></p></section>
<footer>No automatic replay, dispatch, reservation release or retry. An interrupted request may have committed; inspect again.</footer>
</main></body></html>"""

CSS = _CSS + """
main{max-width:1040px}textarea{display:block;width:100%;padding:10px;background:#111b24;color:inherit;
border:1px solid #607989;border-radius:6px;font:inherit}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;padding:8px;border-bottom:1px solid #354858;overflow-wrap:anywhere}
@media(max-width:600px){main,section{padding:12px}dl{grid-template-columns:1fr}}
"""

JS = r"""'use strict';
(()=>{
 const $=id=>document.getElementById(id),msg=text=>{$('message').textContent=text;};
 let token='',snapshot=null,busy=false,epoch=0,controller=new AbortController();
 const path='/v1/worker-recovery/';
 function controls(){
   $('review').disabled=busy;
   $('consent').disabled=busy||!snapshot||snapshot.expired===0;
   $('apply').disabled=$('consent').disabled||!$('consent').checked;
 }
 function clearReview(){
   snapshot=null;$('summary').replaceChildren();$('claims').replaceChildren();
   $('consent').checked=false;$('result').textContent='';controls();
 }
 function invalidate(message='Inspect again before confirming. An interrupted request may have committed.'){
   ++epoch;controller.abort();controller=new AbortController();busy=false;clearReview();msg(message);
 }
 function disconnect(){
   token='';$('token').value='';$('project').value='';$('workers').value='';
   invalidate('Disconnected. Inspect again before taking any further action.');
 }
 async function request(action,body,session){
   const response=await fetch(path+action,{method:'POST',headers:{Authorization:'Bearer '+token,
      'Content-Type':'application/json'},body:JSON.stringify(body),cache:'no-store',credentials:'omit',
      redirect:'error',signal:controller.signal});
   if(session!==epoch)throw Error('Interrupted.');
   if(response.status===401){token='';throw Error('Session expired. Supply a fresh token.');}
   if(!response.ok)throw Error(response.status===409?'Inventory changed or no expired claims. Inspect again.':
      [403,404].includes(response.status)?'Project or authorization unavailable.':
      'Request unavailable. Inspect current state before trying again.');
   return response.json();
 }
 function render(data,project,workers){
   if(data.project!==project||data.dispatch_enabled!==false||
      !Array.isArray(data.workers)||data.workers.length!==workers.length||
      new Set(data.workers).size!==workers.length||!workers.every(w=>data.workers.includes(w))||
      !Array.isArray(data.claims)||data.claims.length>64||
      !Number.isInteger(data.expired_count)||data.expired_count!==data.claims.filter(c=>c.state==='expired').length||
      !/^sha256:[a-f0-9]{64}$/.test(data.review_digest))throw Error('Invalid inventory response.');
   for(const [label,value] of [['Project',project],['Workers',data.workers.join(', ')],
       ['Observed at',data.observed_at],['Pending claims',data.claims.length],
       ['Expired claims',data.expired_count],['Review digest',data.review_digest]]){
     const dt=document.createElement('dt'),dd=document.createElement('dd');
     dt.textContent=label;dd.textContent=String(value);$('summary').append(dt,dd);
   }
   const table=document.createElement('table'),head=table.createTHead().insertRow(),body=table.createTBody();
   for(const label of ['Task','Claim','Worker','Deadline','State','Attempt started']){
     const th=document.createElement('th');th.scope='col';th.textContent=label;head.append(th);
   }
   for(const claim of data.claims){
     if(!workers.includes(claim.worker)||!['claimed','started','expired'].includes(claim.state)||
        typeof claim.attempt_started!=='boolean')throw Error('Invalid claim response.');
     const row=body.insertRow();
     for(const value of [claim.task_id,claim.claim_id,claim.worker,claim.deadline,claim.state,
          claim.attempt_started?'Yes':'No'])row.insertCell().textContent=String(value);
   }
   $('claims').append(table);
   snapshot=Object.freeze({project,workers:Object.freeze([...workers]),digest:data.review_digest,expired:data.expired_count});
 }
 async function perform(operation){
   busy=true;const session=++epoch;controls();
   try{await operation(session);}
   catch(error){if(session===epoch){clearReview();msg(error.message+' No automatic retry.');}}
   finally{if(session===epoch){busy=false;controls();}}
 }
 $('review-form').addEventListener('submit',event=>{
   event.preventDefault();if(busy)return;
   if($('token').value)token=$('token').value;$('token').value='';
   clearReview();
   if(!token){msg('Supply a human task-service token.');return;}
   const project=$('project').value,workers=$('workers').value.split('\n');
   if(workers.length>32||workers.some(w=>!w||w!==w.trim()||w.length>128)||new Set(workers).size!==workers.length){
     msg('Enter 1–32 unique exact worker IDs, one per line.');return;
   }
   msg('Inspecting current claims…');
   perform(async session=>{
     const data=await request('preview',{project,workers},session);
     if(session!==epoch)return;
     render(data,project,workers);
     msg(data.expired_count?'Review the exact inventory before confirming.':'No expired claims in this inventory.');
   });
 });
 $('consent').addEventListener('change',controls);
 $('apply').addEventListener('click',()=>{
   if(busy||!snapshot||!snapshot.expired||!$('consent').checked)return;
   const selected=snapshot;clearReview();msg('Confirming reviewed quarantine…');
   perform(async session=>{
     const data=await request('quarantine',{project:selected.project,workers:selected.workers,
         expected_review_digest:selected.digest,consent:true},session);
     if(session!==epoch)return;
     if(data.status!=='quarantined'||data.dispatch_enabled!==false||data.review_digest!==selected.digest||
       data.quarantined_count!==selected.expired||!Number.isInteger(data.remaining_count))
       throw Error('Unexpected confirmation response.');
     $('result').textContent=data.quarantined_count+' claims quarantined as unknown; '+data.remaining_count+' pending.';
     msg('Quarantine recorded. Inspect again before another confirmation.');
   });
 });
 for(const field of ['project','workers'])$(field).addEventListener('input',()=>invalidate());
 $('token').addEventListener('input',()=>{token='';invalidate();});
 $('disconnect').addEventListener('click',disconnect);window.addEventListener('pagehide',disconnect);
 controls();
})();"""


def install_worker_recovery_console(app, port, *, preview, quarantine):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("explicit recovery console loopback port required")
    host = f"127.0.0.1:{port}"
    origin = "https://" + host

    @app.middleware("http")
    async def boundary(request: Request, call_next):
        path = request.url.path
        if not (path == "/worker-recovery" or path.startswith("/worker-recovery-assets/")
                or path.startswith("/v1/worker-recovery/")):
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

    @app.get("/worker-recovery")
    async def page():
        return Response(HTML, media_type="text/html")

    @app.get("/worker-recovery-assets/console.css")
    async def css():
        return Response(CSS, media_type="text/css")

    @app.get("/worker-recovery-assets/console.js")
    async def js():
        return Response(JS, media_type="text/javascript")

    @app.post("/v1/worker-recovery/preview")
    async def inspect(body: Cohort, authorization: list[str] | None = Header(default=None)):
        data = await preview(authorization, body.project, body.workers)
        return {"project":body.project, **data}

    @app.post("/v1/worker-recovery/quarantine")
    async def confirm(body: Confirmation, authorization: list[str] | None = Header(default=None)):
        if body.consent is not True:
            raise HTTPException(422, "Explicit recovery consent required")
        return await quarantine(authorization, body.project, body.workers,
                                expected_review_digest=body.expected_review_digest, consent=body.consent)

"""Private policy restriction and independent approval browser consoles."""
import re
from typing import Literal

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr
from starlette.responses import Response

from .context_store import AccessDenied, NotFound, _identifier
from .native_application_console import _CSS, _CSP

_JS="\"use strict\";\n(() => {\n const $=id=>document.getElementById(id);\n const kind=document.body.dataset.kind, expansion=kind===\"policy-expansion\", base=\"/v1/\"+kind+\"-console\";\n let token=\"\",snapshot=null,epoch=0,busy=false,controller=new AbortController();\n const msg=text=>{$(\"message\").textContent=text;};\n function clear(){snapshot=null;$(\"reviewed\").textContent=\"\";$(\"consent\").checked=false;$(\"consent\").disabled=true;$(\"apply\").disabled=true;}\n function lock(value){busy=value;$(\"load\").disabled=value;$(\"review\").disabled=value;}\n function reset(text=\"Disconnected.\"){\n   ++epoch;controller.abort();controller=new AbortController();token=\"\";$(\"token\").value=\"\";\n   $(\"payload\").value=\"\";$(\"transfer\").value=\"\";clear();lock(false);msg(text);\n }\n function invalidate(){\n   if(busy){reset(\"Request interrupted. Inspect current state before retrying.\");return;}\n   ++epoch;controller.abort();controller=new AbortController();clear();$(\"transfer\").value=\"\";msg(\"Review the exact request again.\");\n }\n function capture(){const value=$(\"token\").value.trim();if(value)token=value;$(\"token\").value=\"\";\n   if(!token)throw new Error(\"Supply a service-specific token.\");}\n async function request(path,method,body,session){\n   if(!token||session!==epoch)throw new Error(\"Disconnected.\");\n   const headers={Authorization:\"Bearer \"+token};if(body!==undefined)headers[\"Content-Type\"]=\"application/json\";\n   const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:\"omit\",\n     cache:\"no-store\",redirect:\"error\",signal:controller.signal});\n   if(session!==epoch)throw new Error(\"Disconnected.\");\n   if(response.status===401){reset(\"Session expired. Connect again.\");throw new Error(\"Disconnected.\");}\n   if(!response.ok)throw new Error(response.status===409?\"Conflict or expired proposal. Obtain fresh review.\":\n     response.status===403||response.status===404?\"Operation denied or unavailable.\":\"Request unavailable. Inspect current state before retrying.\");\n   return response.json();\n }\n const mode=()=>expansion?$(\"mode\").value:\"restrict\";\n const route=project=>base+\"/projects/\"+encodeURIComponent(project);\n function start(){capture();clear();$(\"transfer\").value=\"\";lock(true);return ++epoch;}\n function project(){const p=$(\"project\").value.trim();if(!p)throw new Error(\"Enter a project ID.\");return p;}\n $(\"load\").addEventListener(\"click\",async()=>{\n   if(busy)return;let session;\n   try{\n     if(mode()===\"approve\")throw new Error(\"Paste the assigned proposal transfer package instead.\");\n     const p=project();session=start();msg(\"Loading current policy…\");\n     const data=await request(route(p)+\"/current\",\"GET\",undefined,session);\n     if(session!==epoch)return;\n     const current=data.current;\n     if(typeof current.revision!==\"string\")throw new Error(\"Invalid policy revision.\");\n     const draft={classification:current.classification,permissions:current.permissions,subject_types:current.subject_types,\n       expected_revision:current.revision,expected_tenant:data.tenant_id};\n     if(expansion)draft.reviewer=\"\";\n     $(\"payload\").value=JSON.stringify(draft,null,2);msg(\"Edit the proposed policy, then select Review.\");\n   }catch(e){if(session===undefined||session===epoch)msg(e.message);}\n   finally{if(session===epoch)lock(false);}\n });\n $(\"review-form\").addEventListener(\"submit\",async event=>{\n   event.preventDefault();if(busy)return;let session;\n   try{\n     const operation=mode(),p=project(),parsed=JSON.parse($(\"payload\").value);\n     if(!parsed||typeof parsed!==\"object\"||Array.isArray(parsed))throw new Error(\"Enter a JSON object.\");\n     let body=parsed,proposal=null;\n     if(operation===\"approve\"){\n       if(parsed.project!==p||typeof parsed.proposal_id!==\"string\"||!parsed.body)throw new Error(\"Package project or proposal mismatch.\");\n       body=parsed.body;proposal=parsed.proposal_id;\n     }\n     session=start();msg(\"Validating exact proposal…\");\n     const suffix=operation===\"approve\"?\"/proposals/\"+encodeURIComponent(proposal)+\"/review\":\"/preview\";\n     const review=await request(route(p)+suffix,\"POST\",body,session);\n     if(session!==epoch)return;\n     $(\"reviewed\").textContent=JSON.stringify(review,null,2);\n     // Bind confirmation to the server-normalized policy, not mutable inputs.\n     const exact={...review.proposed,expected_revision:review.current.revision,expected_tenant:review.tenant_id};\n     if(operation===\"propose\")exact.reviewer=review.reviewer;\n     if(operation===\"approve\")exact.binding=review.binding;\n     snapshot=Object.freeze({project:p,operation,proposal,body:JSON.stringify(exact)});\n     $(\"consent\").disabled=false;msg(\"Review the full current and proposed policy. Confirm only if intended.\");\n   }catch(e){if(session===undefined||session===epoch){clear();msg(e.message);}}\n   finally{if(session===epoch)lock(false);}\n });\n $(\"consent\").addEventListener(\"change\",()=>{$(\"apply\").disabled=busy||!snapshot||!$(\"consent\").checked;});\n $(\"apply\").addEventListener(\"click\",async()=>{\n   if(busy||!snapshot||!$(\"consent\").checked)return;\n   const selected=snapshot,session=++epoch;clear();lock(true);msg(\"Submitting confirmed operation…\");\n   const suffix=selected.operation===\"approve\"?\"/proposals/\"+encodeURIComponent(selected.proposal)+\"/approve\":\n     selected.operation===\"propose\"?\"/proposals\":\"/restrict\";\n   try{\n     const result=await request(route(selected.project)+suffix,\"POST\",{...JSON.parse(selected.body),consent:true},session);\n     if(session!==epoch)return;\n     $(\"reviewed\").textContent=JSON.stringify(result,null,2);\n     if(selected.operation===\"propose\"){\n       $(\"transfer\").value=JSON.stringify(result.transfer,null,2);\n       msg(\"Proposal created; no policy changed. Relay the package securely to the assigned reviewer before expiry.\");\n     }else msg(\"Policy confirmed. Load current state again before another operation.\");\n   }catch(e){if(session===epoch)msg(e.message+\" No automatic retry.\");}\n   finally{if(session===epoch)lock(false);}\n });\n for(const id of [\"token\",\"project\",\"payload\",...(expansion?[\"mode\"]:[])])$(id).addEventListener(\"input\",invalidate);\n $(\"disconnect\").addEventListener(\"click\",()=>reset());window.addEventListener(\"pagehide\",()=>reset());\n})();"


def _html(kind):
    title="Independent policy expansion" if kind=="policy-expansion" else "Restrictive project policy"
    controls=('<label for="mode">Operation</label><select id="mode"><option value="propose">Propose expansion</option>'
              '<option value="approve">Review and approve assigned proposal</option></select>' if kind=="policy-expansion" else "")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<link rel="stylesheet" href="/{kind}-console-assets/console.css">
<script src="/{kind}-console-assets/console.js" defer></script></head>
<body data-kind="{kind}"><main><header><h1>{title}</h1>
<p>Review exact current and proposed policies. Expanding access requires a distinct assigned reviewer; older approvals may become eligible again.</p></header>
<section><form id="review-form"><label for="token">Service access token</label>
<input id="token" type="password" autocomplete="off" maxlength="4096" spellcheck="false">
<label for="project">Project ID</label><input id="project" required maxlength="256" autocomplete="off">{controls}
<button id="load" type="button">Load current policy</button>
<label for="payload">Proposed policy JSON or assigned proposal transfer package</label>
<textarea id="payload" required rows="14" maxlength="65536" spellcheck="false"></textarea>
<button id="review" type="submit">Review</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No request reviewed.</p></section>
<section><h2>Server-validated review</h2><pre id="reviewed"></pre>
<label class="check"><input id="consent" type="checkbox" disabled>I authorize this exact operation.</label>
<button id="apply" type="button" disabled>Confirm</button>
<label for="transfer">Proposal transfer package (if created)</label><textarea id="transfer" rows="8" readonly></textarea>
<p>Transfer only to the assigned reviewer over an approved channel. Never include access tokens. Proposals expire after ten minutes.</p></section>
<footer>Separate private service. No automatic retries or background actions.</footer></main></body></html>"""


class PolicyDraft(BaseModel):
    model_config=ConfigDict(extra="forbid")
    classification:StrictInt
    permissions:dict[str,list[Literal["viewer","writer"]]]
    subject_types:list[Literal["human","service"]]
    expected_revision:StrictStr
    expected_tenant:StrictStr

    def arguments(self):
        _identifier(self.expected_tenant,"expected_tenant")
        if not re.fullmatch(r"(0|[1-9][0-9]{0,18})",self.expected_revision):
            raise ValueError("exact decimal revision required")
        revision=int(self.expected_revision)
        if not 0<=revision<2**63-1:
            raise ValueError("invalid revision")
        return {"classification":self.classification,"permissions":self.permissions,
                "subject_types":self.subject_types,"expected_revision":revision}


class RestrictionConfirmation(PolicyDraft):
    consent:StrictBool


class ProposalDraft(PolicyDraft):
    reviewer:StrictStr

    def arguments(self):
        return super().arguments() | {"reviewer":self.reviewer}


class ProposalConfirmation(ProposalDraft):
    consent:StrictBool


class ApprovalDraft(PolicyDraft):
    binding:StrictStr

    def arguments(self):
        if not re.fullmatch(r"[0-9a-f]{64}",self.binding):
            raise ValueError("exact proposal digest required")
        return super().arguments() | {"binding":self.binding}


class ApprovalConfirmation(ApprovalDraft):
    consent:StrictBool


def _wire(value):
    """Preserve bigint revisions at every policy nesting level."""
    if isinstance(value,dict):
        return {k:str(v) if k=="revision" else _wire(v) for k,v in value.items()}
    if isinstance(value,list):
        return [_wire(v) for v in value]
    return value


def _transfer(project,tenant,result):
    return {"project":project,"proposal_id":result["proposal_id"],
            "body":result["proposed"] | {"expected_revision":str(result["current"]["revision"]),
                                        "expected_tenant":tenant,"binding":result["binding"]}}


def install_console(app,principal_for,invoke,factory,database,port,*,kind):
    if kind not in ("policy","policy-expansion") or type(port) is not int or not 1024<=port<=65535:
        raise ValueError("fixed console configuration required")
    prefix=f"/{kind}-console"
    assets=prefix+"-assets/"
    api="/v1"+prefix
    host=f"127.0.0.1:{port}"
    origin="https://"+host
    expansion=kind=="policy-expansion"
    scopes=("project.manage","policy.manage",kind+".console.manage")

    @app.middleware("http")
    async def boundary(request:Request,call_next):
        path=request.url.path
        if not (path==prefix or path.startswith(assets) or path.startswith(api+"/")):
            return await call_next(request)
        origins=request.headers.getlist("origin")
        denied=(request.headers.getlist("host")!=[host] or (origins and origins!=[origin])
                or request.headers.get("sec-fetch-site")=="cross-site"
                or (request.method not in ("GET","HEAD") and origins!=[origin]))
        response=Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy":_CSP,"Cache-Control":"no-store",
            "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer",
            "Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
        return response

    @app.get(prefix)
    async def page():
        return Response(_html(kind),media_type="text/html")

    @app.get(assets+"console.css")
    async def css():
        return Response(_CSS+"\ntextarea{width:100%;font:inherit;background:#111b24;color:inherit}pre{white-space:pre-wrap;overflow-wrap:anywhere}select{font:inherit}",media_type="text/css")

    @app.get(assets+"console.js")
    async def js():
        return Response(_JS,media_type="text/javascript")

    async def call(authorization,method,project,*args,body=None,extra_scope=None,confirm=False):
        actor=await principal_for(authorization,scopes+((extra_scope,) if extra_scope else ()))
        try:
            kwargs={}
            if body is not None:
                if body.expected_tenant!=actor.tenant_id:
                    raise AccessDenied("tenant review mismatch")
                if confirm and body.consent is not True:
                    raise ValueError("explicit consent required")
                kwargs=body.arguments()
                if method=="approve":
                    kwargs["consent"]=True
            result=await invoke(factory,database,method,actor,project,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Policy operation denied or unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid policy console request") from None
        if method in ("get","current"):
            return {"tenant_id":actor.tenant_id,"project":project,"current":_wire(result)}
        response=_wire(result) | {"tenant_id":actor.tenant_id,"project":project}
        if method=="propose":
            response["transfer"]=_transfer(project,actor.tenant_id,result)
        return response

    route=api+"/projects/{project}"

    @app.get(route+"/current")
    async def current(project:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"current" if expansion else "get",project,
                          extra_scope="policy.expand.propose" if expansion else None)

    if not expansion:
        @app.post(route+"/preview")
        async def preview(project:str,body:PolicyDraft,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"preview_restriction",project,body=body)

        @app.post(route+"/restrict")
        async def restrict(project:str,body:RestrictionConfirmation,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"restrict",project,body=body,confirm=True)
    else:
        @app.post(route+"/preview")
        async def preview_proposal(project:str,body:ProposalDraft,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"preview_proposal",project,body=body,extra_scope="policy.expand.propose")

        @app.post(route+"/proposals",status_code=201)
        async def propose(project:str,body:ProposalConfirmation,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"propose",project,body=body,confirm=True,extra_scope="policy.expand.propose")

        @app.post(route+"/proposals/{proposal}/review")
        async def review(project:str,proposal:str,body:ApprovalDraft,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"review",project,proposal,body=body,extra_scope="policy.expand.approve")

        @app.post(route+"/proposals/{proposal}/approve")
        async def approve(project:str,proposal:str,body:ApprovalConfirmation,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"approve",project,proposal,body=body,confirm=True,extra_scope="policy.expand.approve")

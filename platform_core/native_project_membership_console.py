"""Separate same-origin project and membership browser consoles; no cross-service proxy."""
import re
from typing import Literal

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr
from starlette.responses import Response

from .context_store import AccessDenied, NotFound, _identifier
from .native_application_console import _CSS, _CSP

_JS="\"use strict\";\n(() => {\n const $=id=>document.getElementById(id);\n const kind=document.body.dataset.kind, isProject=kind===\"project\", base=\"/v1/\"+kind+\"-console\";\n let token=\"\",snapshot=null,epoch=0,busy=false,controller=new AbortController();\n const message=text=>{$(\"message\").textContent=text;};\n function clear(){snapshot=null;$(\"details\").replaceChildren();$(\"consent\").checked=false;$(\"consent\").disabled=true;$(\"apply\").disabled=true;}\n function reset(msg=\"Disconnected.\"){\n   ++epoch;controller.abort();controller=new AbortController();token=\"\";busy=false;\n   $(\"token\").value=\"\";$(\"review\").disabled=false;clear();message(msg);\n }\n function invalidate(){\n   if(busy){reset(\"Request interrupted. Inspect current state before taking further action.\");return;}\n   ++epoch;controller.abort();controller=new AbortController();clear();message(\"Review the exact request again.\");\n }\n async function request(path,method,body,session){\n   if(!token||session!==epoch)throw new Error(\"Disconnected.\");\n   const headers={Authorization:\"Bearer \"+token};\n   if(body!==undefined)headers[\"Content-Type\"]=\"application/json\";\n   const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),\n     cache:\"no-store\",credentials:\"omit\",redirect:\"error\",signal:controller.signal});\n   if(session!==epoch)throw new Error(\"Disconnected.\");\n   if(response.status===401){reset(\"Token expired. Connect again.\");throw new Error(\"Disconnected.\");}\n   if(!response.ok)throw new Error(response.status===409?\"Conflict: inspect current state and review again.\":\n     response.status===403||response.status===404?\"Request not authorized or target unavailable.\":\n     \"Request unavailable. Inspect current state before retrying.\");\n   return response.json();\n }\n function render(entries){\n   const dl=$(\"details\");dl.replaceChildren();\n   for(const [k,v] of entries){const dt=document.createElement(\"dt\"),dd=document.createElement(\"dd\");\n     dt.textContent=k;dd.textContent=String(v??\"No membership\");dl.append(dt,dd);}\n   $(\"consent\").disabled=false;\n }\n const memberPath=(p,u)=>base+\"/projects/\"+encodeURIComponent(p)+\"/memberships/\"+encodeURIComponent(u);\n $(\"review-form\").addEventListener(\"submit\",async event=>{\n   event.preventDefault();if(busy)return;\n   const supplied=$(\"token\").value.trim();if(supplied)token=supplied;$(\"token\").value=\"\";\n   if(!token){message(\"Supply a service-specific administration token.\");return;}\n   const project=$(\"project\").value.trim(),target=$(\"target\").value;\n   if(!project)return;\n   const user=isProject?null:$(\"user\").value.trim();\n   if(!isProject&&!user)return;\n   clear();const session=++epoch;busy=true;$(\"review\").disabled=true;message(\"Reviewing…\");\n   try{\n     const data=await request(isProject?base+\"/capabilities\":memberPath(project,user),\"GET\",undefined,session);\n     if(session!==epoch)return;\n     if(typeof data.tenant_id!==\"string\")throw new Error(\"Invalid review response.\");\n     if(isProject){\n       const classification=Number(target);\n       if(data.can_create_project!==true||!Number.isInteger(classification)||classification<0||classification>3)throw new Error(\"Invalid project request.\");\n       snapshot=Object.freeze({project,tenant:data.tenant_id,classification});\n       render([[\"Tenant\",data.tenant_id],[\"New project\",project],[\"Classification\",classification],\n         [\"Initial membership\",\"Creator: writer\"],[\"Initial subject policy\",\"Human only\"]]);\n     }else{\n       const role=target===\"none\"?null:target;\n       if(data.user_id!==user||typeof data.revision!==\"string\"||![\"viewer\",\"writer\",null].includes(data.role))throw new Error(\"Invalid review response.\");\n       if(role===data.role)throw new Error(\"Choose a different membership role.\");\n       snapshot=Object.freeze({project,user,tenant:data.tenant_id,role,expected_role:data.role,revision:data.revision});\n       render([[\"Tenant\",data.tenant_id],[\"Project\",project],[\"User\",user],[\"Current role\",data.role],[\"Revision\",data.revision],[\"Proposed role\",role]]);\n     }\n     message(\"Review the exact request and confirm.\");\n   }catch(e){if(session===epoch){clear();message(e.message);}}\n   finally{if(session===epoch){busy=false;$(\"review\").disabled=false;}}\n });\n $(\"consent\").addEventListener(\"change\",()=>{$(\"apply\").disabled=busy||!snapshot||!$(\"consent\").checked;});\n $(\"apply\").addEventListener(\"click\",async()=>{\n   if(busy||!snapshot||!$(\"consent\").checked)return;\n   const selected=snapshot,session=++epoch;busy=true;clear();$(\"review\").disabled=true;message(\"Submitting confirmed request…\");\n   try{\n     const result=await request(isProject?base+\"/projects\":memberPath(selected.project,selected.user),isProject?\"POST\":\"PUT\",\n       isProject?{project_id:selected.project,classification:selected.classification,expected_tenant:selected.tenant,consent:true}:\n         {role:selected.role,expected_role:selected.expected_role,expected_revision:selected.revision,expected_tenant:selected.tenant,consent:true},session);\n     if(session===epoch)message(isProject?\"Created project: \"+result.project_id+\".\":\"Confirmed membership: \"+(result.role??\"revoked\")+\". Review again for another change.\");\n   }catch(e){if(session===epoch)message(e.message+\" No automatic retry.\");}\n   finally{if(session===epoch){busy=false;$(\"review\").disabled=false;}}\n });\n for(const id of [\"token\",\"project\",\"target\",...(isProject?[]:[\"user\"])])$(id).addEventListener(\"input\",invalidate);\n $(\"disconnect\").addEventListener(\"click\",()=>reset());window.addEventListener(\"pagehide\",()=>reset());\n})();"


def _html(kind):
    project=kind=="project"
    title="Project creation" if project else "Membership administration"
    fields=('<label for="target">Classification</label><select id="target"><option value="0">0</option>'
            '<option value="1">1</option><option value="2">2</option><option value="3">3</option></select>'
            if project else '<label for="user">Existing native user ID</label><input id="user" required maxlength="256" autocomplete="off">'
            '<label for="target">Proposed membership</label><select id="target"><option value="viewer">Viewer</option>'
            '<option value="writer">Writer</option><option value="none">Revoke membership</option></select>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<link rel="stylesheet" href="/{kind}-console-assets/console.css">
<script src="/{kind}-console-assets/console.js" defer></script></head>
<body data-kind="{kind}"><main><header><p>UNIFIED AI PLATFORM / NATIVE ADMINISTRATION</p><h1>{title}</h1>
<p>Review and explicitly confirm one operation. Use a short-lived token for this separate service.</p></header>
<section><form id="review-form"><label for="token">Service access token</label>
<input id="token" type="password" autocomplete="off" maxlength="4096" spellcheck="false">
<label for="project">Project ID</label><input id="project" maxlength="256" required autocomplete="off">{fields}
<button id="review" type="submit">Review</button><button id="disconnect" type="button">Disconnect</button></form>
<p id="message" role="status" aria-live="polite">No operation reviewed.</p></section>
<section><h2>Reviewed request</h2><dl id="details"></dl>
<label class="check"><input id="consent" type="checkbox" disabled>I authorize this exact request.</label>
<button id="apply" type="button" disabled>Confirm</button>
<p>Existing policies and clearance apply. Revocation does not recall disclosed data or cancel in-flight effects.</p></section>
<footer>No automatic retries or background actions.</footer></main></body></html>"""


class ProjectConfirmation(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id:StrictStr
    classification:StrictInt
    expected_tenant:StrictStr
    consent:StrictBool

    def validate_change(self):
        _identifier(self.project_id,"project_id")
        _identifier(self.expected_tenant,"expected_tenant")
        if self.consent is not True or not 0<=self.classification<=3:
            raise ValueError("explicit consent and classification required")


class MembershipConfirmation(BaseModel):
    model_config=ConfigDict(extra="forbid")
    role:Literal["viewer","writer"]|None
    expected_role:Literal["viewer","writer"]|None
    expected_revision:StrictStr
    expected_tenant:StrictStr
    consent:StrictBool

    def revision(self):
        _identifier(self.expected_tenant,"expected_tenant")
        if (self.consent is not True or self.role==self.expected_role
                or not re.fullmatch(r"(0|[1-9][0-9]{0,18})",self.expected_revision)):
            raise ValueError("explicit change, consent and revision required")
        value=int(self.expected_revision)
        if value>=2**63:
            raise ValueError("invalid revision")
        return value


def install_console(app,principal_for,invoke,factory,database,port,*,kind):
    if kind not in ("project","membership") or type(port) is not int or not 1024<=port<=65535:
        raise ValueError("fixed console configuration required")
    prefix=f"/{kind}-console"
    assets=prefix+"-assets/"
    api="/v1"+prefix
    host=f"127.0.0.1:{port}"
    origin="https://"+host
    scopes=("project.manage","project.console.manage") if kind=="project" else (
        "project.manage","membership.manage","membership.console.manage")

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
        return Response(_CSS+"\nselect{font:inherit;padding:8px;max-width:100%;display:block}",media_type="text/css")

    @app.get(assets+"console.js")
    async def js():
        return Response(_JS,media_type="text/javascript")

    async def call(authorization,method,*args,expected_tenant=None,**kwargs):
        actor=await principal_for(authorization,scopes)
        if expected_tenant is not None and expected_tenant!=actor.tenant_id:
            raise HTTPException(403,"Tenant review mismatch")
        try:
            result=await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(403,"Administration denied") from None
        except ValueError:
            raise HTTPException(422,"Invalid console request") from None
        if kind=="membership":
            return {"tenant_id":actor.tenant_id,"user_id":result["user_id"],"role":result["role"],
                    "revision":str(result["revision"])}
        return result

    if kind=="project":
        @app.get(api+"/capabilities")
        async def capabilities(authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"capabilities")

        @app.post(api+"/projects",status_code=201)
        async def create(body:ProjectConfirmation,authorization:list[str]|None=Header(default=None)):
            try:
                body.validate_change()
            except ValueError:
                raise HTTPException(422,"Explicit consent and classification required") from None
            return await call(authorization,"create_project",body.project_id,body.classification,
                              expected_tenant=body.expected_tenant)
    else:
        route=api+"/projects/{project}/memberships/{user}"

        @app.get(route)
        async def review(project:str,user:str,authorization:list[str]|None=Header(default=None)):
            return await call(authorization,"get_membership",project,user)

        @app.put(route)
        async def change(project:str,user:str,body:MembershipConfirmation,authorization:list[str]|None=Header(default=None)):
            try:
                revision=body.revision()
            except ValueError:
                raise HTTPException(422,"Explicit consent and exact revision required") from None
            return await call(authorization,"set_membership",project,user,body.role,
                expected_role=body.expected_role,expected_revision=revision,expected_tenant=body.expected_tenant)

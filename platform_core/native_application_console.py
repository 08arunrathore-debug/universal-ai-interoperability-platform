"""Same-origin application status review/confirmation on the dedicated write listener."""
import re
from typing import Literal

from fastapi import Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr
from starlette.responses import Response

from .context_store import AccessDenied, NotFound

_HTML="<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Application administration console</title><link rel=\"stylesheet\" href=\"/application-console-assets/console.css\">\n<script src=\"/application-console-assets/console.js\" defer></script></head>\n<body><main><header><p>UNIFIED AI PLATFORM / APPLICATION ADMINISTRATION</p><h1>Application lifecycle console</h1>\n<p>Review and explicitly confirm one application status change at a time.</p></header>\n<section><h2>Review current application</h2><form id=\"review-form\">\n<label for=\"token\">Application administration access token</label><input id=\"token\" type=\"password\" autocomplete=\"off\" spellcheck=\"false\" maxlength=\"4096\" required>\n<p>Use a short-lived token issued for this application administration service, not the read-only dashboard token.</p>\n<label for=\"project\">Project ID</label><input id=\"project\" autocomplete=\"off\" maxlength=\"256\" required>\n<label for=\"application\">Application ID</label><input id=\"application\" autocomplete=\"off\" maxlength=\"256\" required>\n<button type=\"submit\" id=\"review\">Review</button><button type=\"button\" id=\"disconnect\">Disconnect</button></form>\n<p id=\"message\" role=\"status\" aria-live=\"polite\">No application reviewed.</p></section>\n<section><h2>Reviewed change</h2><dl id=\"details\"></dl>\n<p id=\"impact\"></p><label class=\"check\"><input type=\"checkbox\" id=\"consent\" disabled> I authorize this exact status change for the displayed application and revision.</label>\n<button type=\"button\" id=\"apply\" disabled>Confirm status change</button>\n<p>Enabling may restore existing authorized private-namespace access. Disabling does not globally revoke tokens, memberships or in-flight operations.</p></section>\n<footer>Separate private listener. No automatic retries or background actions.</footer></main></body></html>"
_CSS=":root{color-scheme:light dark;font:16px/1.55 system-ui,sans-serif;background:#101820;color:#e8eff5}\n*{box-sizing:border-box}body{margin:0}main{max-width:780px;padding:24px;margin:auto}section{background:#18242e;border:1px solid #354858;border-radius:12px;padding:20px;margin:18px 0}\nheader p,footer{color:#b6c5d0}h1{font-size:2rem}h2{font-size:1.2rem}label{display:block;font-weight:600;margin-top:12px}input:not([type=checkbox]){display:block;width:100%;margin:6px 0;padding:10px;background:#111b24;color:inherit;border:1px solid #607989;border-radius:6px;font:inherit}\nbutton{font:inherit;color:inherit;background:#244457;border:1px solid #607989;border-radius:6px;padding:10px 14px;margin:12px 8px 0 0;cursor:pointer}button:disabled{opacity:.5;cursor:default}\n:focus-visible{outline:3px solid #9ce0fa;outline-offset:3px}dl{display:grid;grid-template-columns:1fr 2fr;gap:8px}dd{margin:0;overflow-wrap:anywhere}dt{font-weight:600}p{overflow-wrap:anywhere}.check{display:flex;gap:10px;align-items:baseline}"
_JS="\"use strict\";\n(() => {\n const $=id=>document.getElementById(id);\n let token=\"\", snapshot=null, epoch=0, busy=false, controller=new AbortController();\n const message=text=>{$(\"message\").textContent=text;};\n function clearReview(){snapshot=null;$(\"details\").replaceChildren();$(\"impact\").textContent=\"\";\n   $(\"consent\").checked=false;$(\"consent\").disabled=true;$(\"apply\").disabled=true;}\n function reset(messageText=\"Disconnected.\"){\n   ++epoch;controller.abort();controller=new AbortController();token=\"\";busy=false;\n   $(\"token\").value=\"\";$(\"review\").disabled=false;clearReview();message(messageText);\n }\n function invalidate(){\n   if(busy){reset(\"Request interrupted. Review current status before taking further action.\");return;}\n   ++epoch;controller.abort();controller=new AbortController();clearReview();message(\"Review the current application again.\");\n }\n function render(data,project){\n   const details=$(\"details\");details.replaceChildren();\n   const target=data.status===\"enabled\"?\"disabled\":\"enabled\";\n   for(const [key,value] of [[\"Project\",project],[\"Application\",data.application_id],[\"Client\",data.client_kind],\n       [\"Transport\",data.transport],[\"Current status\",data.status],[\"Revision\",data.revision],[\"Proposed status\",target]]){\n     const dt=document.createElement(\"dt\"),dd=document.createElement(\"dd\");\n     dt.textContent=key;dd.textContent=String(value);details.append(dt,dd);\n   }\n   $(\"impact\").textContent=target===\"disabled\"?\"Bound private namespace access will be denied by subsequent checks.\":\n      \"Existing eligible private namespace access may resume. Connection remains unverified.\";\n   snapshot=Object.freeze({project,application:data.application_id,status:data.status,revision:data.revision,target});\n   $(\"consent\").disabled=false;$(\"consent\").checked=false;$(\"apply\").disabled=true;\n }\n async function request(path,method,body,session){\n   if(session!==epoch||!token)throw new Error(\"Disconnected.\");\n   const headers={Authorization:\"Bearer \"+token};\n   if(body!==undefined)headers[\"Content-Type\"]=\"application/json\";\n   const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),\n      cache:\"no-store\",credentials:\"omit\",redirect:\"error\",signal:controller.signal});\n   if(session!==epoch)throw new Error(\"Disconnected.\");\n   if(response.status===401){reset(\"Session expired. Supply a fresh application token.\");throw new Error(\"Disconnected.\");}\n   if(!response.ok)throw new Error(response.status===409?\"Revision changed. Review again.\":\n      response.status===403||response.status===404?\"Application or authorization unavailable.\":\n      \"Request unavailable. Review current state before retrying.\");\n   return response.json();\n }\n const path=(project,application)=>\"/v1/application-console/projects/\"+encodeURIComponent(project)+\"/applications/\"+encodeURIComponent(application);\n $(\"review-form\").addEventListener(\"submit\",async event=>{\n   event.preventDefault();if(busy)return;\n   const value=$(\"token\").value.trim();if(value)token=value;$(\"token\").value=\"\";\n   if(!token){message(\"Supply an application administration token.\");return;}\n   const project=$(\"project\").value.trim(),application=$(\"application\").value.trim();\n   if(!project||!application)return;\n   clearReview();const session=++epoch;busy=true;$(\"review\").disabled=true;message(\"Loading current status…\");\n   try {\n     const data=await request(path(project,application),\"GET\",undefined,session);\n     if(session!==epoch)return;\n     if(data.application_id!==application||![\"enabled\",\"disabled\"].includes(data.status)||typeof data.revision!==\"string\")throw new Error(\"Invalid review response.\");\n     render(data,project);message(\"Review the exact change below.\");\n   }catch(e){if(session===epoch){clearReview();message(e.message);}}\n   finally{if(session===epoch){busy=false;$(\"review\").disabled=false;}}\n });\n $(\"consent\").addEventListener(\"change\",()=>{$(\"apply\").disabled=busy||!snapshot||!$(\"consent\").checked;});\n $(\"apply\").addEventListener(\"click\",async()=>{\n   if(busy||!snapshot||!$(\"consent\").checked)return;\n   const selected=snapshot,session=++epoch;busy=true;clearReview();$(\"review\").disabled=true;\n   message(\"Submitting the confirmed change…\");\n   try{\n     const result=await request(path(selected.project,selected.application)+\"/status\",\"PUT\",\n       {status:selected.target,expected_status:selected.status,expected_revision:selected.revision,consent:true},session);\n     if(session===epoch)message(\"Confirmed status: \"+result.status+\". Review again before making another change.\");\n   }catch(e){if(session===epoch)message(e.message+\" No automatic retry.\");}\n   finally{if(session===epoch){busy=false;$(\"review\").disabled=false;}}\n });\n for(const id of [\"token\",\"project\",\"application\"])$(id).addEventListener(\"input\",invalidate);\n $(\"disconnect\").addEventListener(\"click\",()=>reset());\n window.addEventListener(\"pagehide\",()=>reset());\n})();"
_CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
_SCOPES=("project.manage","application.manage","application.console.manage")


class ConsoleStatusChange(BaseModel):
    model_config=ConfigDict(extra="forbid")
    status:Literal["enabled","disabled"]
    expected_status:Literal["enabled","disabled"]
    expected_revision:StrictStr
    consent:StrictBool

    def revision(self):
        if (self.consent is not True or self.status==self.expected_status
                or not re.fullmatch(r"(0|[1-9][0-9]{0,18})",self.expected_revision)):
            raise ValueError("explicit change, consent and exact revision required")
        value=int(self.expected_revision)
        if value>=2**63:
            raise ValueError("invalid revision")
        return value


def _safe(item):
    # JSON numbers cannot preserve all PostgreSQL bigint revisions in browsers.
    return {k:item[k] for k in ("application_id","client_kind","transport","status","connection_state")} | {
        "revision":str(item["revision"])}


def install_application_console(app,principal_for,invoke,factory,database,port):
    if type(port) is not int or not 1024<=port<=65535:
        raise ValueError("explicit console loopback port required")
    host=f"127.0.0.1:{port}"
    origin="https://"+host

    @app.middleware("http")
    async def console_boundary(request:Request,call_next):
        path=request.url.path
        if not (path=="/application-console" or path.startswith("/application-console-assets/")
                or path.startswith("/v1/application-console/")):
            return await call_next(request)
        hosts=request.headers.getlist("host")
        origins=request.headers.getlist("origin")
        denied=(hosts!=[host] or (origins and origins!=[origin])
                or request.headers.get("sec-fetch-site")=="cross-site"
                or (request.method not in ("GET","HEAD") and origins!=[origin]))
        response=Response(status_code=403) if denied else await call_next(request)
        response.headers.update({"Content-Security-Policy":_CSP,"Cache-Control":"no-store",
            "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer",
            "Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/application-console")
    async def page():
        return Response(_HTML,media_type="text/html")

    @app.get("/application-console-assets/console.css")
    async def css():
        return Response(_CSS,media_type="text/css")

    @app.get("/application-console-assets/console.js")
    async def js():
        return Response(_JS,media_type="text/javascript")

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,_SCOPES)
        try:
            return _safe(await invoke(factory,database,method,actor,*args,**kwargs))
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Application unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid console request") from None

    @app.get("/v1/application-console/projects/{project}/applications/{application}")
    async def review(project:str,application:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"get",project,application)

    @app.put("/v1/application-console/projects/{project}/applications/{application}/status")
    async def confirm(project:str,application:str,body:ConsoleStatusChange,authorization:list[str]|None=Header(default=None)):
        try:
            revision=body.revision()
        except ValueError:
            raise HTTPException(422,"Explicit consent and exact revision required") from None
        return await call(authorization,"set_status",project,application,body.status,
            expected_status=body.expected_status,expected_revision=revision)

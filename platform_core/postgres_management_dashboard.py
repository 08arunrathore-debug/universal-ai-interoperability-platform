"""Read-only native management dashboard with fixed same-origin browser assets."""
from contextlib import contextmanager

from fastapi import Header, HTTPException, Query, Request
from starlette.responses import Response

from .context_store import AccessDenied, ContextStore, NotFound
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_application_admin import PostgresApplicationAdministration
from .postgres_discovery import _page_args, _page
from .postgres_document_governance import PostgresDocumentGovernance
from .postgres_membership_admin import PostgresMembershipAdministration
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_policy_admin import PostgresPolicyAdministration
from .postgres_project_admin import PostgresProjectAdministration, _admins
from .token_verifier import TokenVerifier

_HTML="<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Native management dashboard</title><link rel=\"stylesheet\" href=\"/dashboard-assets/dashboard.css\">\n<script src=\"/dashboard-assets/dashboard.js\" defer></script></head>\n<body><main><header><p class=\"eyebrow\">UNIFIED AI PLATFORM / NATIVE ADMINISTRATION</p>\n<h1>Management dashboard</h1><p>Read-only administrative inventory. No actions or approvals are submitted here.</p></header>\n<section aria-labelledby=\"auth-title\"><h2 id=\"auth-title\">Access</h2>\n<form id=\"auth\"><label for=\"token\">Dashboard access token</label>\n<div class=\"controls\"><input id=\"token\" type=\"password\" autocomplete=\"off\" spellcheck=\"false\" required maxlength=\"4096\">\n<button type=\"submit\">Connect</button><button type=\"button\" id=\"disconnect\">Disconnect</button></div></form>\n<p class=\"muted\">Use an operator-issued, short-lived token for this dashboard audience. It is not stored by this page.</p>\n<p id=\"status\" role=\"status\" aria-live=\"polite\">Disconnected</p></section>\n<section aria-labelledby=\"project-title\"><h2 id=\"project-title\">Projects</h2>\n<div class=\"controls\"><label for=\"project\">Authorized project</label><select id=\"project\" disabled><option value=\"\">Connect first</option></select>\n<button id=\"more-projects\" type=\"button\" disabled>Next projects</button><button id=\"reload\" type=\"button\" disabled>Refresh project</button></div></section>\n<div class=\"grid\"><section><h2>Members</h2><p id=\"members-status\" role=\"status\"></p><div id=\"members\"></div><button id=\"more-members\" type=\"button\" disabled>Next members</button></section>\n<section><h2>Applications</h2><p id=\"applications-status\" role=\"status\"></p><div id=\"applications\"></div><button id=\"more-applications\" type=\"button\" disabled>Next applications</button></section>\n<section><h2>Access policy</h2><p id=\"policy-status\" role=\"status\"></p><div id=\"policy\"></div></section>\n<section><h2>Data-loss prevention</h2><p id=\"dlp-status\" role=\"status\"></p><div id=\"dlp\"></div><p class=\"muted\">Limited pattern-based scanner; not a compliance certification.</p></section></div>\n<footer>Private loopback service. For application status changes, open /application-console on the separately provisioned application administration listener. Copy the project and application IDs; use a separate service-specific token. For project creation and membership changes, open /project-console or /membership-console on their respective separately provisioned administration listeners. Use separate service-specific tokens. For policy restrictions or independent expansion, open /policy-console or /policy-expansion-console on the corresponding separately provisioned listener. For tenant-wide suspension open /identity-console on the identity administration listener. For restrictive labels or DLP enablement open /document-console or /dlp-console on the document governance listener. Use the corresponding service-specific tokens. For execution usage, open /finops on the separately provisioned human task listener using its own task-service token. Other changes require dedicated administration APIs.</footer></main></body></html>"
_CSS=":root{color-scheme:light dark;font:16px/1.55 system-ui,sans-serif;background:#101820;color:#e8eff5}\n*{box-sizing:border-box}body{margin:0}main{max-width:1120px;margin:auto;padding:32px 20px}\nheader{padding:12px 0 22px}h1{font-size:clamp(1.8rem,4vw,2.5rem);margin:.25rem 0}h2{font-size:1.15rem;margin:0 0 12px}\n.eyebrow{letter-spacing:.09em;font-size:.75rem;color:#8fcbde;font-weight:700}\nsection{background:#18242e;border:1px solid #354858;border-radius:12px;padding:20px;margin-bottom:16px;min-width:0}\n.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,410px),1fr));gap:16px}.grid section{margin:0}\n.controls{display:flex;align-items:center;flex-wrap:wrap;gap:10px;margin-top:8px}\ninput,select,button{font:inherit;border:1px solid #5e7585;border-radius:6px;padding:9px 12px;color:inherit;background:#111b24}\ninput,select{max-width:100%;flex:1;min-width:140px}button{cursor:pointer;background:#244457}button:disabled,select:disabled{opacity:.5;cursor:default}\n:focus-visible{outline:3px solid #9ce0fa;outline-offset:3px}.muted,footer{font-size:.88rem;color:#b6c5d0}\ntable{border-collapse:collapse;width:100%;font-size:.9rem;margin:8px 0 16px}th,td{text-align:left;padding:8px;border-bottom:1px solid #354858;overflow-wrap:anywhere}\ndl{display:grid;grid-template-columns:minmax(100px,1fr) 2fr;gap:6px 12px}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}\nfooter{padding:20px 0}p{overflow-wrap:anywhere}"
_JS="\"use strict\";\n(() => {\n  const $ = id => document.getElementById(id);\n  let token = \"\", epoch = 0, projectEpoch = 0, controller = new AbortController(), projectCursor = null;\n  const cursors = {members:null, applications:null};\n  const sections = [\"members\",\"applications\",\"policy\",\"dlp\"];\n  const status = text => { $(\"status\").textContent = text; };\n  function clearSections() {\n    for (const id of sections) {\n      $(id).replaceChildren(); $(id+\"-status\").textContent = \"\";\n    }\n    for (const id of [\"members\",\"applications\"]) {\n      cursors[id]=null; $(\"more-\"+id).disabled=true;\n    }\n  }\n  function disconnect(message=\"Disconnected\") {\n    ++epoch; ++projectEpoch; controller.abort(); controller = new AbortController();\n    token=\"\"; $(\"token\").value=\"\"; projectCursor=null;\n    $(\"project\").replaceChildren(new Option(\"Connect first\",\"\"));\n    $(\"project\").disabled=true; $(\"more-projects\").disabled=true; $(\"reload\").disabled=true;\n    clearSections(); status(message);\n  }\n  async function api(path,session) {\n    if (!token || session!==epoch) throw new Error(\"Disconnected\");\n    const response=await fetch(path,{method:\"GET\",headers:{Authorization:\"Bearer \"+token},\n      cache:\"no-store\",credentials:\"omit\",redirect:\"error\",signal:controller.signal});\n    if (session!==epoch) throw new Error(\"Disconnected\");\n    if (response.status===401) { disconnect(\"Session expired. Connect again.\"); throw new Error(\"Disconnected\"); }\n    if (!response.ok) throw new Error(response.status===403||response.status===404 ?\n      \"Not authorized for this section.\" : \"Section unavailable.\");\n    return response.json();\n  }\n  function renderTable(id,rows,columns) {\n    const container=$(id); container.replaceChildren();\n    if (!rows.length) { container.textContent=\"No visible entries.\"; return; }\n    const table=document.createElement(\"table\"), head=table.createTHead().insertRow();\n    for (const [label] of columns) { const th=document.createElement(\"th\"); th.scope=\"col\"; th.textContent=label; head.append(th); }\n    const body=table.createTBody();\n    for (const row of rows) {\n      const tr=body.insertRow();\n      for (const [,key] of columns) tr.insertCell().textContent=String(row[key]??\"\");\n    }\n    container.append(table);\n  }\n  function renderDetails(id,entries) {\n    const list=document.createElement(\"dl\");\n    for (const [key,value] of entries) {\n      const dt=document.createElement(\"dt\"),dd=document.createElement(\"dd\");\n      dt.textContent=key; dd.textContent=String(value); list.append(dt,dd);\n    }\n    $(id).replaceChildren(list);\n  }\n  function query(cursor) { return \"?limit=25\"+(cursor===null?\"\":\"&after=\"+encodeURIComponent(cursor)); }\n  async function loadProjects(cursor=null) {\n    const session=epoch;\n    $(\"more-projects\").disabled=true; $(\"project\").disabled=true; $(\"reload\").disabled=true;\n    ++projectEpoch; clearSections(); $(\"project\").replaceChildren(new Option(\"Loading projects\",\"\"));\n    try {\n      const page=await api(\"/v1/dashboard/projects\"+query(cursor),session);\n      if(session!==epoch)return;\n      $(\"project\").replaceChildren(new Option(\"Choose a project\",\"\"));\n      for(const item of page.items) $(\"project\").append(new Option(item.project_id+\" (\"+item.role+\")\",item.project_id));\n      $(\"project\").disabled=!page.items.length; projectCursor=page.next_cursor;\n      $(\"more-projects\").disabled=projectCursor===null; status(page.items.length?\"Connected\":\"No authorized projects on this page.\");\n    } catch(e) { if(session===epoch){$(\"project\").replaceChildren(new Option(\"Projects unavailable\",\"\"));status(e.message);} }\n  }\n  async function loadSection(id,cursor=null) {\n    const session=epoch, selection=projectEpoch, project=$(\"project\").value;\n    if(!project)return;\n    const paged=id===\"members\"||id===\"applications\";\n    $(id).replaceChildren(); $(id+\"-status\").textContent=\"Loading…\";\n    if(paged)$(\"more-\"+id).disabled=true;\n    try {\n      const data=await api(\"/v1/dashboard/projects/\"+encodeURIComponent(project)+\"/\"+id+(paged?query(cursor):\"\"),session);\n      if(session!==epoch||selection!==projectEpoch)return;\n      if(paged) {\n        const columns=id===\"members\"?[[\"User\",\"user_id\"],[\"Role\",\"role\"],[\"Revision\",\"revision\"]]:\n          [[\"Application ID\",\"application_id\"],[\"Client\",\"client_kind\"],[\"Transport\",\"transport\"],[\"Status\",\"status\"],[\"Connection\",\"connection_state\"]];\n        renderTable(id,data.items,columns);cursors[id]=data.next_cursor;$(\"more-\"+id).disabled=data.next_cursor===null;\n      } else if(id===\"policy\") {\n        renderDetails(id,[[\"Configured\",data.configured?\"Yes\":\"No\"],[\"Classification\",data.classification],\n          [\"Revision\",data.revision],[\"Subjects\",data.subject_types.join(\", \")],\n          ...Object.entries(data.permissions).map(([op,roles])=>[op,roles.join(\", \")||\"Denied\"])]);\n      } else renderDetails(id,[[\"Configured\",data.configured?\"Yes\":\"No\"],[\"Personal-data checks\",data.personal_data?\"Enabled\":\"Not enabled\"],[\"Revision\",data.revision]]);\n      $(id+\"-status\").textContent=\"\";\n    } catch(e) {if(session===epoch&&selection===projectEpoch)$(id+\"-status\").textContent=e.message;}\n  }\n  function refresh() {\n    ++projectEpoch; clearSections(); const selected=Boolean($(\"project\").value);$(\"reload\").disabled=!selected;\n    if(selected) for(const id of sections) void loadSection(id);\n  }\n  $(\"auth\").addEventListener(\"submit\",event=>{\n    event.preventDefault();const value=$(\"token\").value.trim(); disconnect();\n    if(!value)return;token=value;void loadProjects();\n  });\n  $(\"disconnect\").addEventListener(\"click\",()=>disconnect());\n  $(\"more-projects\").addEventListener(\"click\",()=>{if(projectCursor!==null)void loadProjects(projectCursor);});\n  $(\"project\").addEventListener(\"change\",refresh);$(\"reload\").addEventListener(\"click\",refresh);\n  for(const id of [\"members\",\"applications\"]) $(\"more-\"+id).addEventListener(\"click\",()=>{if(cursors[id]!==null)void loadSection(id,cursors[id]);});\n  window.addEventListener(\"pagehide\",()=>disconnect());\n})();"
_CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class _DashboardDatabase(_HumanDatabase):
    @contextmanager
    def transaction(self,*,read_only=False,migration=False):
        if not read_only or migration:
            raise PersistenceError("dashboard is read-only")
        with super().transaction(read_only=True) as conn:
            yield conn


class PostgresManagementDashboard:
    def __init__(self,database,administrators):
        self._projects=PostgresProjectAdministration(database,administrators)
        self._members=PostgresMembershipAdministration(database,administrators)
        self._apps=PostgresApplicationAdministration(database,administrators)
        self._policy=PostgresPolicyAdministration(database,administrators)
        self._governance=PostgresDocumentGovernance(database,administrators)

    def projects(self,actor,*,limit,after):
        return self._projects.projects(actor,limit=limit,after=after)

    def members(self,actor,project,*,limit,after):
        return self._members.list_memberships(actor,project,limit=limit,after=after)

    def applications(self,actor,project,*,limit,after):
        _page_args(limit,after)
        with self._apps._tx(read_only=True) as conn:
            self._apps._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            # No application names or free-form fields exposed. Connection
            # status is never inferred from registration.
            rows=conn.execute("""SELECT application_id,client_kind,transport,status
                FROM uai_persistence.applications WHERE tenant_id=%s AND project_id=%s
                AND application_id>%s ORDER BY application_id LIMIT %s""",
                (*key,after or "",limit+1)).fetchall()
            items=[{"application_id":i,"client_kind":k,"transport":t,"status":s,
                    "connection_state":"disabled" if s=="disabled" else "unverified"} for i,k,t,s in rows]
            return _page(items,limit,"application_id")

    def policy(self,actor,project):
        return self._policy.get(actor,project)

    def dlp(self,actor,project):
        return self._governance.get_dlp(actor,project)


def create_postgres_management_dashboard_app(database,bindings,verifier,*,audit_store,administrators,port,
                                              monitor_snapshot=None,monitor_operators=frozenset()):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)
            or type(port) is not int or not 1024<=port<=65535):
        raise ValueError("explicit dashboard configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    from .native_monitor_snapshot import MonitorSnapshot, MonitorError
    if (type(monitor_operators) is not frozenset or not monitor_operators<=administrators
            or (monitor_snapshot is None and monitor_operators)
            or (monitor_snapshot is not None and (type(monitor_snapshot) is not MonitorSnapshot or not monitor_operators))):
        raise ValueError("explicit host operator configuration required")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_DashboardDatabase)
    host=f"127.0.0.1:{port}"
    origin="https://"+host

    @app.middleware("http")
    async def browser_boundary(request:Request,call_next):
        hosts=request.headers.getlist("host")
        origins=request.headers.getlist("origin")
        if hosts!=[host] or (origins and origins!=[origin]) or request.headers.get("sec-fetch-site")=="cross-site":
            response=Response(status_code=403)
        else:
            response=await call_next(request)
        response.headers.update({"Content-Security-Policy":_CSP,"Cache-Control":"no-store",
            "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY",
            "Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
        return response

    @app.get("/dashboard")
    async def dashboard():
        return Response(_HTML if monitor_snapshot is None else _HTML.replace('</footer>',
            ' <a href="/dashboard/operations">Operational monitoring</a></footer>'),media_type="text/html")

    @app.get("/dashboard-assets/dashboard.css")
    async def css():
        return Response(_CSS,media_type="text/css")

    @app.get("/dashboard-assets/dashboard.js")
    async def js():
        return Response(_JS,media_type="text/javascript")

    def factory(db):
        return PostgresManagementDashboard(db,administrators)

    async def call(authorization,scopes,method,*args,**kwargs):
        actor=await principal_for(authorization,("dashboard.read","project.manage",*scopes))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Dashboard section unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid dashboard request") from None

    @app.get("/v1/dashboard/projects")
    async def projects(authorization:list[str]|None=Header(default=None),limit:int=Query(25,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,(),"projects",limit=limit,after=after)

    @app.get("/v1/dashboard/projects/{project}/members")
    async def members(project:str,authorization:list[str]|None=Header(default=None),limit:int=Query(25,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,("membership.manage",),"members",project,limit=limit,after=after)

    @app.get("/v1/dashboard/projects/{project}/applications")
    async def applications(project:str,authorization:list[str]|None=Header(default=None),limit:int=Query(25,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,("application.manage",),"applications",project,limit=limit,after=after)

    @app.get("/v1/dashboard/projects/{project}/policy")
    async def policy(project:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,("policy.manage",),"policy",project)

    @app.get("/v1/dashboard/projects/{project}/dlp")
    async def dlp(project:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,("policy.manage","dlp.manage"),"dlp",project)

    if monitor_snapshot is not None:
        from .native_operations_dashboard import HTML, JS

        class OperationsReader:
            def __init__(self,db):
                self.db=db

            def read(self,actor):
                if actor not in monitor_operators:
                    raise AccessDenied("host operator required")
                with self.db.transaction(read_only=True):
                    return monitor_snapshot.read()

        @app.get("/dashboard/operations")
        async def operations_page():
            return Response(HTML,media_type="text/html")

        @app.get("/dashboard-assets/operations.js")
        async def operations_js():
            return Response(JS,media_type="text/javascript")

        @app.get("/v1/dashboard/operations")
        async def operations(authorization:list[str]|None=Header(default=None)):
            actor=await principal_for(authorization,("dashboard.read","project.manage","dashboard.operations.read"))
            try:
                return await invoke(OperationsReader,database,"read",actor)
            except AccessDenied:
                raise HTTPException(404,"Dashboard section unavailable") from None
            except MonitorError:
                raise HTTPException(503,"Monitoring snapshot unavailable") from None

    return app


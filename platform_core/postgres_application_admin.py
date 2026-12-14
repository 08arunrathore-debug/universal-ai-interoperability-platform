"""Native v18 application inventory administration; no authentication issuance."""
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from fastapi import Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, StrictInt

from .content_policy import check_content, ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_project
from .postgres_context_store import _pg_text
from .postgres_discovery import _page_args, _page
from .postgres_persistence import PostgresDatabase
from .postgres_project_admin import PostgresProjectAdministration, _admins
from .token_verifier import TokenVerifier

_KINDS=("cursor","claude-code","codex","chatgpt","gemini","other")
_TRANSPORTS=("stdio","streamable-http")
_STATUSES=("enabled","disabled")
_COLUMNS=("application_id","name","client_kind","transport","status","registered_by","created_at")


class PostgresApplicationAdministration:
    def __init__(self,database,administrators):
        self._authority=PostgresProjectAdministration(database,administrators)
        self._tx=self._authority._tx

    def _authorize(self,conn,actor,project):
        self._authority._authorize(conn,actor)
        if authorize_project(conn,actor,project,operation="application.write")!="writer":
            raise AccessDenied("application administration denied")
        authorize_project(conn,actor,project,operation="application.read")

    @staticmethod
    def _describe(conn,key,row):
        item=dict(zip(_COLUMNS,row,strict=True))
        event=conn.execute("""SELECT seq FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND resource_id=%s
            AND operation IN ('application.register','application.enabled','application.disabled')
            ORDER BY seq DESC LIMIT 1""",(*key,item["application_id"])).fetchone()
        return item | {"revision":event[0] if event else 0,
            "connection_state":"disabled" if item["status"]=="disabled" else "unverified"}

    def _get(self,conn,key,application):
        row=conn.execute("SELECT "+", ".join(_COLUMNS)+""" FROM uai_persistence.applications
            WHERE tenant_id=%s AND project_id=%s AND application_id=%s""",(*key,application)).fetchone()
        if row is None:
            raise NotFound("application unavailable")
        return self._describe(conn,key,row)

    @staticmethod
    def _audit(conn,actor,key,application,operation):
        conn.execute("""INSERT INTO uai_persistence.audit_events
            (event_id,tenant_id,project_id,actor_id,operation,resource_id,outcome,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,'success',%s)""",
            (str(uuid4()),*key,actor.user_id,operation,application,datetime.now(timezone.utc).isoformat()))

    def register(self,actor,project,name,client_kind,transport):
        _pg_text(name,"name",256)
        if client_kind not in _KINDS or transport not in _TRANSPORTS:
            raise ValueError("unsupported application configuration")
        with self._tx(read_only=False) as conn:
            self._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            dlp=conn.execute("""SELECT personal_data FROM uai_persistence.project_dlp_policies
                WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
            if dlp is not None and (type(dlp[0]) is not int or dlp[0] not in (0,1)):
                raise AccessDenied("invalid content policy")
            check_content(name,personal_data=bool(dlp and dlp[0]))
            ident=str(uuid4())
            conn.execute("""INSERT INTO uai_persistence.applications
                (tenant_id,project_id,application_id,name,client_kind,transport,status,registered_by,created_at)
                VALUES (%s,%s,%s,%s,%s,%s,'disabled',%s,%s)""",
                (*key,ident,name,client_kind,transport,actor.user_id,datetime.now(timezone.utc).isoformat()))
            self._audit(conn,actor,key,ident,"application.register")
            result=self._get(conn,key,ident)
        return result

    def get(self,actor,project,application):
        _identifier(application,"application_id")
        with self._tx(read_only=True) as conn:
            self._authorize(conn,actor,project)
            return self._get(conn,(actor.tenant_id,project),application)

    def list(self,actor,project,*,limit=50,after=None):
        _page_args(limit,after)
        with self._tx(read_only=True) as conn:
            self._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            rows=conn.execute("SELECT "+", ".join(_COLUMNS)+""" FROM uai_persistence.applications
                WHERE tenant_id=%s AND project_id=%s AND application_id>%s
                ORDER BY application_id LIMIT %s""",(*key,after or "",limit+1)).fetchall()
            return _page([self._describe(conn,key,row) for row in rows],limit,"application_id")

    def set_status(self,actor,project,application,status,*,expected_status,expected_revision):
        _identifier(application,"application_id")
        if (status not in _STATUSES or expected_status not in _STATUSES
                or type(expected_revision) is not int or not 0<=expected_revision<2**63):
            raise ValueError("explicit status and revision required")
        with self._tx(read_only=False) as conn:
            self._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            current=self._get(conn,key,application)
            if current["status"]!=expected_status or current["revision"]!=expected_revision:
                raise Conflict("application changed; refresh before editing")
            if current["status"]==status:
                return current
            changed=conn.execute("""UPDATE uai_persistence.applications SET status=%s
                WHERE tenant_id=%s AND project_id=%s AND application_id=%s AND status=%s""",
                (status,*key,application,expected_status))
            if changed.rowcount!=1:
                raise Conflict("application changed")
            self._audit(conn,actor,key,application,"application."+status)
            result=self._get(conn,key,application)
        return result


class ApplicationRegistration(BaseModel):
    model_config=ConfigDict(extra="forbid")
    name:str
    client_kind:Literal["cursor","claude-code","codex","chatgpt","gemini","other"]
    transport:Literal["stdio","streamable-http"]


class ApplicationStatusChange(BaseModel):
    model_config=ConfigDict(extra="forbid")
    status:Literal["enabled","disabled"]
    expected_status:Literal["enabled","disabled"]
    expected_revision:StrictInt


def create_postgres_application_admin_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human application administration configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresApplicationAdministration(db,administrators)

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","application.manage"))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Application or project unavailable") from None
        except (ValueError,ContentRejected):
            raise HTTPException(422,"Invalid application request") from None

    @app.get("/v1/admin/projects/{project}/applications")
    async def applications(project:str,authorization:list[str]|None=Header(default=None),
                           limit:int=Query(50,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,"list",project,limit=limit,after=after)

    @app.post("/v1/admin/projects/{project}/applications",status_code=201)
    async def register(project:str,body:ApplicationRegistration,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"register",project,body.name,body.client_kind,body.transport)

    @app.get("/v1/admin/projects/{project}/applications/{application}")
    async def get(project:str,application:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"get",project,application)

    @app.put("/v1/admin/projects/{project}/applications/{application}/status")
    async def status(project:str,application:str,body:ApplicationStatusChange,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"set_status",project,application,body.status,
            expected_status=body.expected_status,expected_revision=body.expected_revision)

    if browser_port is not None:
        from .native_application_console import install_application_console
        install_application_console(app,principal_for,invoke,factory,database,browser_port)
    return app

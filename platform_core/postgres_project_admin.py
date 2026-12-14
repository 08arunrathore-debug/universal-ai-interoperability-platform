"""Native tenant-scoped project creation, separate from general user identity.

Trusted operators explicitly pin eligible human administrators. No public grant,
tenant enrollment, existing membership mutation or schema migration.
"""
from datetime import datetime, timezone
import json
from uuid import uuid4

from fastapi import Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, StrictInt

from .context_store import AccessDenied, Conflict, ContextStore, Principal, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_discovery import _page_args, _page
from .postgres_persistence import PostgresDatabase, PersistenceError
from .token_verifier import TokenVerifier


def _admins(values):
    if type(values) is not frozenset or not 1<=len(values)<=1000:
        raise ValueError("explicit bounded administrator allowlist required")
    for actor in values:
        if type(actor) is not Principal:
            raise ValueError("explicit principal required")
        _identifier(actor.tenant_id,"tenant")
        _identifier(actor.user_id,"user")
    return values


class PostgresProjectAdministration:
    def __init__(self,database,administrators):
        self._tx=PostgresContextStore(database)._transaction
        self._administrators=_admins(administrators)

    def _authorize(self,conn,actor):
        if type(actor) is not Principal or actor not in self._administrators:
            raise AccessDenied("tenant administration denied")
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_hold",)).fetchone()!=(None,):
            raise PersistenceError("offline recovery hold")
        subject=conn.execute("""SELECT clearance,subject_type FROM uai_persistence.principal_attributes
            WHERE tenant_id=%s AND user_id=%s""",(actor.tenant_id,actor.user_id)).fetchone()
        if (not subject or type(subject[0]) is not int or not 0<=subject[0]<=3 or subject[1]!="human"
                or conn.execute("""SELECT 1 FROM uai_persistence.principal_suspensions
                    WHERE tenant_id=%s AND user_id=%s""",(actor.tenant_id,actor.user_id)).fetchone()):
            raise AccessDenied("tenant administration denied")
        return subject[0]

    def capabilities(self,actor):
        with self._tx(read_only=True) as conn:
            self._authorize(conn,actor)
            return {"tenant_id":actor.tenant_id,"can_create_project":True}

    def create_project(self,actor,project_id,classification):
        _identifier(project_id,"project_id")
        if type(classification) is not int or not 0<=classification<=3:
            raise ValueError("explicit classification required")
        with self._tx(read_only=False) as conn:
            if classification>self._authorize(conn,actor):
                raise AccessDenied("classification exceeds current clearance")
            key=(actor.tenant_id,project_id)
            if conn.execute("SELECT 1 FROM uai_persistence.projects WHERE tenant_id=%s AND project_id=%s",key).fetchone():
                raise Conflict("project already exists")
            conn.execute("INSERT INTO uai_persistence.projects (tenant_id,project_id) VALUES (%s,%s)",key)
            conn.execute("""INSERT INTO uai_persistence.memberships
                (tenant_id,project_id,user_id,role) VALUES (%s,%s,%s,'writer')""",(*key,actor.user_id))
            # Initial access is human-only; later service enrollment needs a
            # separate explicitly reviewed policy and membership operation.
            conn.execute("""INSERT INTO uai_persistence.project_access_policies
                (tenant_id,project_id,classification,permissions,subject_types,revision)
                VALUES (%s,%s,%s,%s,%s,1)""",(*key,classification,
                json.dumps({"*":["viewer","writer"]},separators=(",",":")),'["human"]'))
            conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                VALUES (%s,%s,%s,%s,'project.create',%s,1,'success',%s)""",
                (str(uuid4()),*key,actor.user_id,project_id,datetime.now(timezone.utc).isoformat()))
            result={"project_id":project_id,"role":"writer","classification":classification,"policy_revision":1}
        return result

    def projects(self,actor,*,limit=100,after=None):
        _page_args(limit,after)
        with self._tx(read_only=True) as conn:
            self._authorize(conn,actor)
            items=[]
            cursor=after or ""
            scanned=0
            while len(items)<=limit:
                rows=conn.execute("""SELECT project_id FROM uai_persistence.memberships
                    WHERE tenant_id=%s AND user_id=%s AND project_id>%s
                    ORDER BY project_id LIMIT 100""",(actor.tenant_id,actor.user_id,cursor)).fetchall()
                for (project,) in rows:
                    scanned+=1
                    if scanned>1000:
                        raise PersistenceError("project discovery scan exceeds bound")
                    try:
                        role=authorize_project(conn,actor,project,operation="project.read")
                    except AccessDenied:
                        continue
                    items.append({"project_id":project,"role":role})
                    if len(items)>limit:
                        break
                if len(items)>limit or len(rows)<100:
                    break
                cursor=rows[-1][0]
            return _page(items,limit,"project_id")


class CreateProject(BaseModel):
    model_config=ConfigDict(extra="forbid")
    project_id:str
    classification:StrictInt


def create_postgres_project_admin_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human administration configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresProjectAdministration(db,administrators)

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,"project.manage")
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except AccessDenied:
            raise HTTPException(403,"Administration denied") from None
        except ValueError:
            raise HTTPException(422,"Invalid project request") from None

    @app.get("/v1/admin/capabilities")
    async def capabilities(authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"capabilities")

    @app.get("/v1/admin/projects")
    async def projects(authorization:list[str]|None=Header(default=None),
                       limit:int=Query(100,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,"projects",limit=limit,after=after)

    @app.post("/v1/admin/projects",status_code=201)
    async def create(body:CreateProject,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"create_project",body.project_id,body.classification)

    if browser_port is not None:
        from .native_project_membership_console import install_console
        install_console(app,principal_for,invoke,factory,database,browser_port,kind="project")
    return app

"""One-way native principal deprovisioning, using the reviewed v18 schema.

An explicit tenant operator may suspend an existing principal. No restore,
token issuance, directory federation or claim/outcome mutation is provided.
"""
from datetime import datetime, timezone
import hashlib
import json
import hmac
from uuid import uuid4

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool

from .context_store import AccessDenied, Conflict, ContextStore, NotFound, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_project
from .postgres_persistence import PostgresDatabase
from .postgres_project_admin import PostgresProjectAdministration, _admins
from .token_verifier import TokenVerifier

_MAX_PROJECTS=1000


class PostgresIdentityAdministration:
    def __init__(self,database,administrators):
        self._authority=PostgresProjectAdministration(database,administrators)
        self._tx=self._authority._tx

    def _target(self,conn,actor,project,user):
        clearance=self._authority._authorize(conn,actor)
        if authorize_project(conn,actor,project,operation="project.read")!="writer":
            raise AccessDenied("identity administration denied")
        if actor.user_id==user:
            raise AccessDenied("self deprovisioning forbidden")
        subject=conn.execute("""SELECT clearance,subject_type FROM uai_persistence.principal_attributes
            WHERE tenant_id=%s AND user_id=%s""",(actor.tenant_id,user)).fetchone()
        if (not subject or type(subject[0]) is not int or not 0<=subject[0]<=clearance
                or subject[1] not in ("human","service")):
            raise AccessDenied("identity administration denied")
        return subject

    @staticmethod
    def _state(conn,tenant,user):
        row=conn.execute("""SELECT event_id,created_at FROM uai_persistence.principal_suspensions
            WHERE tenant_id=%s AND user_id=%s""",(tenant,user)).fetchone()
        return {"user_id":user,"suspended":row is not None,
            "event_id":row[0] if row else None,"suspended_at":row[1] if row else None}

    def get(self,actor,project,user):
        _identifier(user,"user_id")
        with self._tx(read_only=True) as conn:
            self._target(conn,actor,project,user)
            return self._state(conn,actor.tenant_id,user)

    @staticmethod
    def _memberships(conn,tenant,user):
        rows=conn.execute("""SELECT project_id,role FROM uai_persistence.memberships
            WHERE tenant_id=%s AND user_id=%s ORDER BY project_id LIMIT %s""",
            (tenant,user,_MAX_PROJECTS+1)).fetchall()
        if len(rows)>_MAX_PROJECTS:
            raise Conflict("membership inventory exceeds reviewed bound")
        return rows

    @staticmethod
    def _binding(actor,project,user,subject,rows):
        data=json.dumps([actor.tenant_id,actor.user_id,project,user,list(subject),[list(row) for row in rows]],
                        ensure_ascii=True,separators=(",",":"))
        return hashlib.sha256(data.encode("ascii")).hexdigest()

    def preview_suspension(self,actor,project,user):
        _identifier(user,"user_id")
        with self._tx(read_only=True) as conn:
            subject=self._target(conn,actor,project,user)
            state=self._state(conn,actor.tenant_id,user)
            rows=self._memberships(conn,actor.tenant_id,user)
            if state["suspended"] and rows:
                raise Conflict("existing suspension needs operator reconciliation")
            return state | {"subject_type":subject[1],"clearance":subject[0],
                            "membership_count":len(rows),
                            "binding":self._binding(actor,project,user,subject,rows)}

    def suspend(self,actor,project,user,*,consent,expected_binding=None):
        _identifier(user,"user_id")
        if consent is not True:
            raise ValueError("explicit tenant-wide suspension consent required")
        with self._tx(read_only=False) as conn:
            subject=self._target(conn,actor,project,user)
            tenant=actor.tenant_id
            state=self._state(conn,tenant,user)
            if state["suspended"]:
                if expected_binding is not None:
                    raise Conflict("identity already suspended; review current state")
                # Never silently claim memberships were removed for a legacy
                # suspension; a separate reviewed repair is required.
                if conn.execute("""SELECT 1 FROM uai_persistence.memberships
                    WHERE tenant_id=%s AND user_id=%s LIMIT 1""",(tenant,user)).fetchone():
                    raise Conflict("existing suspension needs operator reconciliation")
                return state
            rows=self._memberships(conn,tenant,user)
            if expected_binding is not None and (not isinstance(expected_binding,str) or
                    not hmac.compare_digest(expected_binding,self._binding(actor,project,user,subject,rows))):
                raise Conflict("identity review changed")
            event=str(uuid4())
            now=datetime.now(timezone.utc).isoformat()
            conn.execute("""INSERT INTO uai_persistence.principal_suspensions
                (tenant_id,user_id,event_id,created_at) VALUES (%s,%s,%s,%s)""",(tenant,user,event,now))
            deleted=conn.execute("""DELETE FROM uai_persistence.memberships
                WHERE tenant_id=%s AND user_id=%s""",(tenant,user))
            if deleted.rowcount!=len(rows):
                raise Conflict("membership inventory changed")
            # Explicit audit anchor for identities with no memberships.
            # Other affected projects receive an atomic audit record too.
            for affected in sorted({project}|{row[0] for row in rows}):
                conn.execute("""INSERT INTO uai_persistence.audit_events
                    (event_id,tenant_id,project_id,actor_id,operation,resource_id,outcome,created_at)
                    VALUES (%s,%s,%s,%s,'identity.suspend',%s,'success',%s)""",
                    (event if affected==project else str(uuid4()),tenant,affected,actor.user_id,user,now))
            result=self._state(conn,tenant,user)
        return result


class SuspendPrincipal(BaseModel):
    model_config=ConfigDict(extra="forbid")
    consent:StrictBool


def create_postgres_identity_admin_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human identity administration configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresIdentityAdministration(db,administrators)

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","identity.manage"))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Identity or project unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid identity request") from None

    @app.get("/v1/admin/projects/{project}/identities/{user}")
    async def get(project:str,user:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"get",project,user)

    @app.post("/v1/admin/projects/{project}/identities/{user}/suspend")
    async def suspend(project:str,user:str,body:SuspendPrincipal,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"suspend",project,user,consent=body.consent)

    if browser_port is not None:
        from .native_governance_console import install_console
        install_console(app,principal_for,invoke,factory,database,browser_port,mode="identity")
    return app

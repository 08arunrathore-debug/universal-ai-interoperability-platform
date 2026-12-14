"""Explicit project membership administration over the reviewed v18 schema.

No administrator grants, principal provisioning, policy edits or self changes.
Current authorization and the compare-and-set mutation share one transaction.
"""
from datetime import datetime, timezone
from typing import Literal
from uuid import uuid4

from fastapi import Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, StrictInt

from .context_store import AccessDenied, Conflict, ContextStore, Principal, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_project, _policy_allows
from .postgres_discovery import _page_args, _page
from .postgres_persistence import PostgresDatabase
from .postgres_project_admin import PostgresProjectAdministration, _admins
from .token_verifier import TokenVerifier

_ROLES=(None,"viewer","writer")


class PostgresMembershipAdministration:
    def __init__(self,database,administrators):
        self._authority=PostgresProjectAdministration(database,administrators)
        self._tx=self._authority._tx

    def _project(self,conn,actor,project):
        clearance=self._authority._authorize(conn,actor)
        if authorize_project(conn,actor,project,operation="project.read")!="writer":
            raise AccessDenied("membership administration denied")
        return clearance

    @staticmethod
    def _state(conn,key,user):
        row=conn.execute("""SELECT role FROM uai_persistence.memberships
            WHERE tenant_id=%s AND project_id=%s AND user_id=%s""",(*key,user)).fetchone()
        event=conn.execute("""SELECT seq FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND resource_id=%s
            AND operation IN ('membership.viewer','membership.writer','membership.revoke')
            ORDER BY seq DESC LIMIT 1""",(*key,user)).fetchone()
        return {"user_id":user,"role":row[0] if row else None,"revision":event[0] if event else 0}

    def get_membership(self,actor,project,user):
        _identifier(user,"user_id")
        with self._tx(read_only=True) as conn:
            self._project(conn,actor,project)
            return self._state(conn,(actor.tenant_id,project),user)

    def list_memberships(self,actor,project,*,limit=100,after=None):
        _page_args(limit,after)
        with self._tx(read_only=True) as conn:
            self._project(conn,actor,project)
            key=(actor.tenant_id,project)
            rows=conn.execute("""SELECT m.user_id,m.role,COALESCE(e.seq,0)
                FROM uai_persistence.memberships m
                LEFT JOIN LATERAL (SELECT seq FROM uai_persistence.audit_events a
                    WHERE a.tenant_id=m.tenant_id AND a.project_id=m.project_id AND a.resource_id=m.user_id
                    AND a.operation IN ('membership.viewer','membership.writer','membership.revoke')
                    ORDER BY seq DESC LIMIT 1) e ON TRUE
                WHERE m.tenant_id=%s AND m.project_id=%s AND m.user_id>%s
                ORDER BY m.user_id LIMIT %s""",(*key,after or "",limit+1)).fetchall()
            return _page([{"user_id":u,"role":role,"revision":rev} for u,role,rev in rows],limit,"user_id")

    def set_membership(self,actor,project,user,role,*,expected_role,expected_revision):
        _identifier(user,"user_id")
        if role not in _ROLES or expected_role not in _ROLES or type(expected_revision) is not int or not 0<=expected_revision<2**63:
            raise ValueError("explicit role and revision required")
        with self._tx(read_only=False) as conn:
            clearance=self._project(conn,actor,project)
            if user==actor.user_id:
                raise AccessDenied("self membership changes forbidden")
            key=(actor.tenant_id,project)
            current=self._state(conn,key,user)
            if current["role"]!=expected_role or current["revision"]!=expected_revision:
                raise Conflict("membership changed; refresh before editing")
            if role is not None:
                subject=conn.execute("""SELECT clearance,subject_type FROM uai_persistence.principal_attributes
                    WHERE tenant_id=%s AND user_id=%s""",(key[0],user)).fetchone()
                policy=conn.execute("""SELECT classification,permissions,subject_types
                    FROM uai_persistence.project_access_policies WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
                # No implicit identity enrollment or permission broadening of
                # legacy projects without an explicitly configured policy.
                if (not subject or type(subject[0]) is not int or not 0<=subject[0]<=clearance
                        or subject[1] not in ("human","service") or policy is None
                        or not _policy_allows(policy,subject,"project.read",role)
                        or conn.execute("""SELECT 1 FROM uai_persistence.principal_suspensions
                            WHERE tenant_id=%s AND user_id=%s""",(key[0],user)).fetchone()):
                    raise AccessDenied("membership target ineligible")
            if role==current["role"]:
                return current
            if role is None:
                conn.execute("""DELETE FROM uai_persistence.memberships
                    WHERE tenant_id=%s AND project_id=%s AND user_id=%s""",(*key,user))
            elif current["role"] is None:
                conn.execute("""INSERT INTO uai_persistence.memberships
                    (tenant_id,project_id,user_id,role) VALUES (%s,%s,%s,%s)""",(*key,user,role))
            else:
                conn.execute("""UPDATE uai_persistence.memberships SET role=%s
                    WHERE tenant_id=%s AND project_id=%s AND user_id=%s""",(role,*key,user))
            operation="membership."+ (role or "revoke")
            event=conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,outcome,created_at)
                VALUES (%s,%s,%s,%s,%s,%s,'success',%s) RETURNING seq""",
                (str(uuid4()),*key,actor.user_id,operation,user,datetime.now(timezone.utc).isoformat())).fetchone()
            result={"user_id":user,"role":role,"revision":event[0]}
        return result


class MembershipChange(BaseModel):
    model_config=ConfigDict(extra="forbid")
    role:Literal["viewer","writer"]|None
    expected_role:Literal["viewer","writer"]|None
    expected_revision:StrictInt


def create_postgres_membership_admin_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human membership administration configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresMembershipAdministration(db,administrators)

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","membership.manage"))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except AccessDenied:
            raise HTTPException(403,"Administration denied") from None
        except ValueError:
            raise HTTPException(422,"Invalid membership request") from None

    @app.get("/v1/admin/projects/{project}/memberships")
    async def members(project:str,authorization:list[str]|None=Header(default=None),
                      limit:int=Query(100,ge=1,le=100),after:str|None=Query(None)):
        return await call(authorization,"list_memberships",project,limit=limit,after=after)

    @app.get("/v1/admin/projects/{project}/memberships/{user}")
    async def member(project:str,user:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"get_membership",project,user)

    @app.put("/v1/admin/projects/{project}/memberships/{user}")
    async def update(project:str,user:str,body:MembershipChange,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"set_membership",project,user,body.role,
            expected_role=body.expected_role,expected_revision=body.expected_revision)

    if browser_port is not None:
        from .native_project_membership_console import install_console
        install_console(app,principal_for,invoke,factory,database,browser_port,kind="membership")
    return app

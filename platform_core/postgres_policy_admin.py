"""Restricted native project policy administration with monotonic access reduction."""
from datetime import datetime, timezone
import json
from typing import Literal
from uuid import uuid4

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictInt

from .context_store import AccessDenied, Conflict, ContextStore, NotFound
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_project, _OPERATIONS, _pairs
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_project_admin import PostgresProjectAdministration, _admins
from .token_verifier import TokenVerifier


def _validate(classification,permissions,subject_types):
    if (type(classification) is not int or not 0<=classification<=3
            or type(permissions) is not dict or not 1<=len(permissions)<=64
            or type(subject_types) is not list or not subject_types
            or any(t not in ("human","service") for t in subject_types)
            or len(set(subject_types))!=len(subject_types)):
        raise ValueError("invalid project policy")
    for operation,roles in permissions.items():
        if (operation not in _OPERATIONS and operation!="*") or type(roles) is not list:
            raise ValueError("unsupported operation")
        if any(role not in ("viewer","writer") for role in roles) or len(set(roles))!=len(roles):
            raise ValueError("invalid role rule")
    return {"classification":classification,"permissions":{k:sorted(v) for k,v in permissions.items()},
            "subject_types":sorted(subject_types)}


def _restriction(old,new,clearance):
    if (new["classification"]<old["classification"] or new["classification"]>clearance
            or not set(new["subject_types"])<=set(old["subject_types"])):
        raise AccessDenied("policy widening or clearance violation")
    def roles(policy,operation):
        rules=policy["permissions"]
        return set(rules.get(operation,rules.get("*",[])))
    # Compare effective permissions, including wildcard fallback. Comparing
    # explicit keys alone would permit widening by removing a deny override.
    for operation in (*_OPERATIONS,"*"):
        if not roles(new,operation)<=roles(old,operation):
            raise AccessDenied("policy widening requires independent operator review")
    if "human" not in new["subject_types"] or "writer" not in roles(new,"project.read"):
        raise AccessDenied("preserve current administrator recovery access")


class PostgresPolicyAdministration:
    def __init__(self,database,administrators):
        self._authority=PostgresProjectAdministration(database,administrators)
        self._tx=self._authority._tx

    def _authorize(self,conn,actor,project):
        clearance=self._authority._authorize(conn,actor)
        if authorize_project(conn,actor,project,operation="project.read")!="writer":
            raise AccessDenied("policy administration denied")
        return clearance

    @staticmethod
    def _load(conn,key):
        row=conn.execute("""SELECT classification,permissions,subject_types,revision
            FROM uai_persistence.project_access_policies WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
        if row is None:
            # Legacy project has no policy overlay; baseline existing role rules.
            return {"classification":0,"permissions":{"*":["viewer","writer"]},
                    "subject_types":["human","service"],"revision":0,"configured":False}
        try:
            if type(row[3]) is not int or not 1<=row[3]<2**63:
                raise ValueError("invalid policy revision")
            if len(row[1])>65536 or len(row[2])>1024:
                raise ValueError("oversized policy")
            value=_validate(row[0],json.loads(row[1],object_pairs_hook=_pairs),
                            json.loads(row[2],object_pairs_hook=_pairs))
        except (ValueError,TypeError,RecursionError):
            raise PersistenceError("stored policy requires operator review") from None
        return value | {"revision":row[3],"configured":True}

    def get(self,actor,project):
        with self._tx(read_only=True) as conn:
            self._authorize(conn,actor,project)
            return self._load(conn,(actor.tenant_id,project))

    def preview_restriction(self,actor,project,classification,permissions,subject_types,*,expected_revision):
        new=_validate(classification,permissions,subject_types)
        if type(expected_revision) is not int or not 0<=expected_revision<2**63-1:
            raise ValueError("explicit policy revision required")
        with self._tx(read_only=True) as conn:
            clearance=self._authorize(conn,actor,project)
            old=self._load(conn,(actor.tenant_id,project))
            if old["revision"]!=expected_revision:
                raise Conflict("policy revision changed")
            _restriction(old,new,clearance)
            return {"current":old,"proposed":new}

    def restrict(self,actor,project,classification,permissions,subject_types,*,expected_revision):
        new=_validate(classification,permissions,subject_types)
        if type(expected_revision) is not int or not 0<=expected_revision<2**63-1:
            raise ValueError("explicit policy revision required")
        with self._tx(read_only=False) as conn:
            clearance=self._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            old=self._load(conn,key)
            if old["revision"]!=expected_revision:
                raise Conflict("policy revision changed")
            _restriction(old,new,clearance)
            if old["configured"] and all(old[k]==v for k,v in new.items()):
                return old
            revision=expected_revision+1
            args=(classification,json.dumps(new["permissions"],sort_keys=True,separators=(",",":")),
                  json.dumps(new["subject_types"],separators=(",",":")),revision)
            if old["configured"]:
                changed=conn.execute("""UPDATE uai_persistence.project_access_policies
                    SET classification=%s,permissions=%s,subject_types=%s,revision=%s
                    WHERE tenant_id=%s AND project_id=%s AND revision=%s""",(*args,*key,expected_revision))
                if changed.rowcount!=1:
                    raise Conflict("policy revision changed")
            else:
                conn.execute("""INSERT INTO uai_persistence.project_access_policies
                    (tenant_id,project_id,classification,permissions,subject_types,revision)
                    VALUES (%s,%s,%s,%s,%s,%s)""",(*key,*args))
            conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                VALUES (%s,%s,%s,%s,'policy.project_restrict',%s,%s,'success',%s)""",
                (str(uuid4()),*key,actor.user_id,project,revision,datetime.now(timezone.utc).isoformat()))
        return new | {"revision":revision,"configured":True}


class PolicyRestriction(BaseModel):
    model_config=ConfigDict(extra="forbid")
    classification:StrictInt
    permissions:dict[str,list[Literal["viewer","writer"]]]
    subject_types:list[Literal["human","service"]]
    expected_revision:StrictInt


def create_postgres_policy_admin_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human policy administration configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresPolicyAdministration(db,administrators)

    async def call(authorization,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","policy.manage"))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Policy change denied or project unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid policy request") from None

    @app.get("/v1/admin/projects/{project}/policy")
    async def get(project:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"get",project)

    @app.put("/v1/admin/projects/{project}/policy")
    async def restrict(project:str,body:PolicyRestriction,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"restrict",project,body.classification,body.permissions,body.subject_types,
            expected_revision=body.expected_revision)

    if browser_port is not None:
        from .native_policy_console import install_console
        install_console(app,principal_for,invoke,factory,database,browser_port,kind="policy")
    return app

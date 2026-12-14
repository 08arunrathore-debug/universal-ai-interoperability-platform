"""Native document classification and restrictive personal-data policy administration.

Only fixed metadata queries; no payload-returning endpoints, identity grants,
classification reductions, DLP disablement or historical content rewriting.
"""
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt

from .context_store import AccessDenied, Conflict, ContextStore, NotFound, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import authorize_context, authorize_project
from .postgres_document_store import _label, _read_refs
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_policy_admin import PostgresPolicyAdministration
from .postgres_project_admin import _admins
from .token_verifier import TokenVerifier

_TARGETS={"context":("contexts","context_id"),"artifact":("artifacts","artifact_id"),
          "handoff":("handoffs","handoff_id")}


def _revision(value):
    if type(value) is not int or not 0<=value<2**63-1:
        raise ValueError("explicit current revision required")


def _classification(value):
    if type(value) is not int or not 0<=value<=3:
        raise ValueError("classification must be an integer from zero to three")


def _target(kind,ident):
    if not isinstance(kind,str) or kind not in _TARGETS:
        raise ValueError("unsupported document kind")
    _identifier(ident,"resource_id")
    return _TARGETS[kind]


class PostgresDocumentGovernance:
    def __init__(self,database,administrators):
        self._policy=PostgresPolicyAdministration(database,administrators)
        self._tx=self._policy._tx

    def _authorize(self,conn,actor,project,kind,ident):
        table,column=_target(kind,ident)
        clearance=self._policy._authorize(conn,actor,project)
        authorize_project(conn,actor,project,operation=kind+".read")
        _label(conn,actor,project,kind,ident)
        key=(actor.tenant_id,project)
        # SQL identifiers come only from the fixed inventory above.
        if not conn.execute("SELECT 1 FROM uai_persistence."+table+
                " WHERE tenant_id=%s AND project_id=%s AND "+column+"=%s",(*key,ident)).fetchone():
            raise NotFound("document unavailable")
        if kind=="handoff":
            for cid,_ in _read_refs(conn,key,ident):
                authorize_context(conn,actor,project,cid)
        return clearance,key

    @staticmethod
    def _label_state(conn,key,kind,ident):
        row=conn.execute("""SELECT classification,revision FROM uai_persistence.document_labels
            WHERE tenant_id=%s AND project_id=%s AND kind=%s AND resource_id=%s""",(*key,kind,ident)).fetchone()
        if row is None:
            return {"classification":0,"revision":0,"configured":False}
        if type(row[0]) is not int or not 0<=row[0]<=3 or type(row[1]) is not int or not 1<=row[1]<2**63:
            raise PersistenceError("invalid stored document label")
        return {"classification":row[0],"revision":row[1],"configured":True}

    @staticmethod
    def _dlp_state(conn,key):
        row=conn.execute("""SELECT personal_data,revision FROM uai_persistence.project_dlp_policies
            WHERE tenant_id=%s AND project_id=%s""",key).fetchone()
        if row is None:
            return {"personal_data":False,"revision":0,"configured":False}
        if type(row[0]) is not int or row[0] not in (0,1) or type(row[1]) is not int or not 1<=row[1]<2**63:
            raise PersistenceError("invalid stored DLP policy")
        return {"personal_data":bool(row[0]),"revision":row[1],"configured":True}

    @staticmethod
    def _audit(conn,key,actor,operation,ident,revision):
        conn.execute("""INSERT INTO uai_persistence.audit_events
            (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'success',%s)""",
            (str(uuid4()),*key,actor.user_id,operation,ident,revision,datetime.now(timezone.utc).isoformat()))

    def get_label(self,actor,project,kind,ident):
        with self._tx(read_only=True) as conn:
            _,key=self._authorize(conn,actor,project,kind,ident)
            return self._label_state(conn,key,kind,ident) | {"kind":kind,"resource_id":ident}

    def preview_label(self,actor,project,kind,ident,classification):
        _classification(classification)
        with self._tx(read_only=True) as conn:
            clearance,key=self._authorize(conn,actor,project,kind,ident)
            old=self._label_state(conn,key,kind,ident)
            if not old["classification"]<=classification<=clearance:
                raise AccessDenied("classification reduction or clearance violation")
            return old | {"kind":kind,"resource_id":ident}

    def restrict_label(self,actor,project,kind,ident,classification,*,expected_revision):
        _classification(classification)
        _revision(expected_revision)
        with self._tx(read_only=False) as conn:
            clearance,key=self._authorize(conn,actor,project,kind,ident)
            old=self._label_state(conn,key,kind,ident)
            if old["revision"]!=expected_revision:
                raise Conflict("document classification changed")
            if not old["classification"]<=classification<=clearance:
                raise AccessDenied("classification reduction or clearance violation")
            if old["configured"] and old["classification"]==classification:
                return old | {"kind":kind,"resource_id":ident}
            revision=expected_revision+1
            if old["configured"]:
                changed=conn.execute("""UPDATE uai_persistence.document_labels SET classification=%s,revision=%s
                    WHERE tenant_id=%s AND project_id=%s AND kind=%s AND resource_id=%s AND revision=%s""",
                    (classification,revision,*key,kind,ident,expected_revision))
                if changed.rowcount!=1:
                    raise Conflict("document classification changed")
            else:
                conn.execute("""INSERT INTO uai_persistence.document_labels
                    (tenant_id,project_id,kind,resource_id,classification,revision)
                    VALUES (%s,%s,%s,%s,%s,%s)""",(*key,kind,ident,classification,revision))
            self._audit(conn,key,actor,"policy.document_restrict."+kind,ident,revision)
        return {"kind":kind,"resource_id":ident,"classification":classification,"revision":revision,"configured":True}

    def get_dlp(self,actor,project):
        with self._tx(read_only=True) as conn:
            self._policy._authorize(conn,actor,project)
            return self._dlp_state(conn,(actor.tenant_id,project))

    def enable_dlp(self,actor,project,personal_data,*,expected_revision):
        if personal_data is not True:
            raise ValueError("only explicit enablement is supported")
        _revision(expected_revision)
        with self._tx(read_only=False) as conn:
            self._policy._authorize(conn,actor,project)
            key=(actor.tenant_id,project)
            old=self._dlp_state(conn,key)
            if old["revision"]!=expected_revision:
                raise Conflict("DLP policy changed")
            if old["personal_data"]:
                return old
            revision=expected_revision+1
            if old["configured"]:
                changed=conn.execute("""UPDATE uai_persistence.project_dlp_policies SET personal_data=1,revision=%s
                    WHERE tenant_id=%s AND project_id=%s AND revision=%s""",(revision,*key,expected_revision))
                if changed.rowcount!=1:
                    raise Conflict("DLP policy changed")
            else:
                conn.execute("""INSERT INTO uai_persistence.project_dlp_policies
                    (tenant_id,project_id,personal_data,revision) VALUES (%s,%s,1,%s)""",(*key,revision))
            self._audit(conn,key,actor,"policy.dlp_enable",project,revision)
        return {"personal_data":True,"revision":revision,"configured":True}


class LabelRestriction(BaseModel):
    model_config=ConfigDict(extra="forbid")
    classification:StrictInt
    expected_revision:StrictInt


class DLPEnablement(BaseModel):
    model_config=ConfigDict(extra="forbid")
    personal_data:StrictBool
    expected_revision:StrictInt


def create_postgres_document_governance_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human document governance configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresDocumentGovernance(db,administrators)

    async def call(authorization,scope,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","policy.manage",scope))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Governance change denied or unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid governance request") from None

    @app.get("/v1/admin/projects/{project}/document-labels/{kind}/{ident}")
    async def get_label(project:str,kind:str,ident:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"document.policy.manage","get_label",project,kind,ident)

    @app.put("/v1/admin/projects/{project}/document-labels/{kind}/{ident}")
    async def restrict_label(project:str,kind:str,ident:str,body:LabelRestriction,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"document.policy.manage","restrict_label",project,kind,ident,**body.model_dump())

    @app.get("/v1/admin/projects/{project}/dlp-policy")
    async def get_dlp(project:str,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"dlp.manage","get_dlp",project)

    @app.put("/v1/admin/projects/{project}/dlp-policy")
    async def enable_dlp(project:str,body:DLPEnablement,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"dlp.manage","enable_dlp",project,**body.model_dump())

    if browser_port is not None:
        from .native_governance_console import install_console
        for mode in ("document","dlp"):
            install_console(app,principal_for,invoke,factory,database,browser_port,mode=mode)
    return app

"""Two-person expansion of an existing native project policy.

Durable proposal digest in append-only audit; exact policy is carried by
the two operators, not stored as arbitrary audit payload. No unsigned
proposal can be applied and no automatic replay is allowed.
"""
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import re
from uuid import uuid4

from fastapi import Header, HTTPException
from pydantic import StrictBool

from .context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal, _identifier
from .postgres_api import NativeHumanBindings, _HumanDatabase, _native_http_base
from .postgres_authorization import _OPERATIONS
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_policy_admin import PostgresPolicyAdministration, PolicyRestriction, _validate
from .postgres_project_admin import _admins
from .token_verifier import TokenVerifier

_TTL=timedelta(minutes=10)


def _now(conn):
    return conn.execute("SELECT clock_timestamp()").fetchone()[0]


def _binding(key,ident,proposer,reviewer,old,new,created):
    data=["native-policy-expansion-v1",*key,ident,proposer,reviewer,old,new,created]
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def _expansion(old,new,clearance):
    if not old["configured"]:
        raise Conflict("configure a restrictive policy before expansion")
    if max(old["classification"],new["classification"])>clearance:
        raise AccessDenied("administrator clearance insufficient")
    def roles(policy,operation):
        rules=policy["permissions"]
        return set(rules.get(operation,rules.get("*",[])))
    if "human" not in new["subject_types"] or "writer" not in roles(new,"project.read"):
        raise AccessDenied("preserve human management access")
    if not (new["classification"]<old["classification"]
            or not set(new["subject_types"])<=set(old["subject_types"])
            or any(not roles(new,op)<=roles(old,op) for op in (*_OPERATIONS,"*"))):
        raise ValueError("actual expansion required; use restrictive policy interface")


def _fresh(created,now):
    try:
        stamp=datetime.fromisoformat(created)
        if stamp.tzinfo is None or now.tzinfo is None:
            raise ValueError("timezone required")
    except (ValueError,TypeError):
        raise PersistenceError("invalid proposal timestamp") from None
    if not timedelta(0)<=now-stamp<=_TTL:
        raise Conflict("proposal expired; obtain fresh approval")


def _revision(value):
    if type(value) is not int or not 1<=value<2**63-1:
        raise ValueError("configured policy revision required")


class PostgresPolicyExpansion:
    def __init__(self,database,administrators):
        self._policy=PostgresPolicyAdministration(database,administrators)
        self._tx=self._policy._tx

    def _actors(self,conn,proposer,reviewer,project):
        if proposer==reviewer or proposer.tenant_id!=reviewer.tenant_id:
            raise AccessDenied("independent same-tenant administrator required")
        return min(self._policy._authorize(conn,proposer,project),
                   self._policy._authorize(conn,reviewer,project))

    def current(self,actor,project):
        return self._policy.get(actor,project)

    def preview_proposal(self,actor,project,reviewer,classification,permissions,subject_types,*,expected_revision):
        _identifier(reviewer,"reviewer")
        _revision(expected_revision)
        new=_validate(classification,permissions,subject_types)
        with self._tx(read_only=True) as conn:
            key=(actor.tenant_id,project)
            clearance=self._actors(conn,actor,Principal(key[0],reviewer),project)
            old=self._policy._load(conn,key)
            if old["revision"]!=expected_revision:
                raise Conflict("policy revision changed")
            _expansion(old,new,clearance)
            return {"current":old,"proposed":new,"proposer":actor.user_id,"reviewer":reviewer}

    def propose(self,actor,project,reviewer,classification,permissions,subject_types,*,expected_revision):
        _identifier(reviewer,"reviewer")
        _revision(expected_revision)
        new=_validate(classification,permissions,subject_types)
        with self._tx(read_only=False) as conn:
            key=(actor.tenant_id,project)
            clearance=self._actors(conn,actor,Principal(key[0],reviewer),project)
            old=self._policy._load(conn,key)
            if old["revision"]!=expected_revision:
                raise Conflict("policy revision changed")
            _expansion(old,new,clearance)
            ident=str(uuid4())
            now=_now(conn)
            created=now.isoformat()
            binding=_binding(key,ident,actor.user_id,reviewer,old,new,created)
            conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                VALUES (%s,%s,%s,%s,'policy.expansion_propose',%s,%s,'success',%s)""",
                (ident,*key,actor.user_id,binding,expected_revision,created))
        return {"proposal_id":ident,"proposer":actor.user_id,"reviewer":reviewer,
                "binding":binding,"current":old,"proposed":new,"expires_at":(now+_TTL).isoformat()}

    def _review(self,conn,actor,project,proposal,new,expected_revision,binding):
        self._policy._authorize(conn,actor,project)
        key=(actor.tenant_id,project)
        event=conn.execute("""SELECT actor_id,resource_id,resource_version,created_at
            FROM uai_persistence.audit_events WHERE tenant_id=%s AND project_id=%s
            AND event_id=%s AND operation='policy.expansion_propose'""",(*key,proposal)).fetchone()
        if event is None:
            raise NotFound("proposal unavailable")
        proposer,stored,revision,created=event
        clearance=self._actors(conn,Principal(key[0],proposer),actor,project)
        _fresh(created,_now(conn))
        old=self._policy._load(conn,key)
        if old["revision"]!=expected_revision or revision!=expected_revision:
            raise Conflict("policy revision changed")
        _expansion(old,new,clearance)
        actual=_binding(key,proposal,proposer,actor.user_id,old,new,created)
        if not isinstance(stored,str) or not hmac.compare_digest(actual,stored) or not hmac.compare_digest(actual,binding):
            raise AccessDenied("proposal does not match assigned reviewer and policy")
        return key,old,proposer

    def review(self,actor,project,proposal,classification,permissions,subject_types,*,expected_revision,binding):
        _identifier(proposal,"proposal")
        _revision(expected_revision)
        if not isinstance(binding,str) or not re.fullmatch(r"[0-9a-f]{64}",binding):
            raise ValueError("exact proposal digest required")
        new=_validate(classification,permissions,subject_types)
        with self._tx(read_only=True) as conn:
            _,old,proposer=self._review(conn,actor,project,proposal,new,expected_revision,binding)
            return {"proposal_id":proposal,"proposer":proposer,"reviewer":actor.user_id,
                    "binding":binding,"current":old,"proposed":new}

    def approve(self,actor,project,proposal,classification,permissions,subject_types,*,expected_revision,binding,consent):
        _identifier(proposal,"proposal")
        _revision(expected_revision)
        if consent is not True or not isinstance(binding,str) or not re.fullmatch(r"[0-9a-f]{64}",binding):
            raise ValueError("explicit consent and exact proposal digest required")
        new=_validate(classification,permissions,subject_types)
        with self._tx(read_only=False) as conn:
            key,_,_=self._review(conn,actor,project,proposal,new,expected_revision,binding)
            revision=expected_revision+1
            changed=conn.execute("""UPDATE uai_persistence.project_access_policies
                SET classification=%s,permissions=%s,subject_types=%s,revision=%s
                WHERE tenant_id=%s AND project_id=%s AND revision=%s""",
                (classification,json.dumps(new["permissions"],sort_keys=True,separators=(",",":")),
                 json.dumps(new["subject_types"],separators=(",",":")),revision,*key,expected_revision))
            if changed.rowcount!=1:
                raise Conflict("policy revision changed")
            # The successful policy revision is the one-shot fence. Preserve
            # the proposal identifier to link approval to original digest.
            conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                VALUES (%s,%s,%s,%s,'policy.expansion_approve',%s,%s,'success',%s)""",
                (str(uuid4()),*key,actor.user_id,proposal,revision,_now(conn).isoformat()))
        return new | {"revision":revision,"configured":True,"proposal_id":proposal}


class ExpansionProposal(PolicyRestriction):
    reviewer:str


class ExpansionReview(PolicyRestriction):
    binding:str


class ExpansionApproval(ExpansionReview):
    consent:StrictBool


def create_postgres_policy_expansion_app(database,bindings,verifier,*,audit_store,administrators,browser_port=None):
    if (not isinstance(database,PostgresDatabase) or type(bindings) is not NativeHumanBindings
            or not isinstance(verifier,TokenVerifier) or not isinstance(audit_store,ContextStore)):
        raise ValueError("explicit human expansion configuration required")
    administrators=_admins(administrators)
    if not administrators<=frozenset(bindings._bindings.values()):
        raise ValueError("administrators must be explicitly mapped")
    app,principal_for,invoke=_native_http_base(bindings,verifier,audit_store,database_type=_HumanDatabase)
    def factory(db):
        return PostgresPolicyExpansion(db,administrators)

    async def call(authorization,scope,method,*args,**kwargs):
        actor=await principal_for(authorization,("project.manage","policy.manage",scope))
        try:
            return await invoke(factory,database,method,actor,*args,**kwargs)
        except (AccessDenied,NotFound):
            raise HTTPException(404,"Expansion denied or unavailable") from None
        except ValueError:
            raise HTTPException(422,"Invalid expansion request") from None

    @app.post("/v1/admin/projects/{project}/policy-expansions",status_code=201)
    async def propose(project:str,body:ExpansionProposal,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"policy.expand.propose","propose",project,**body.model_dump())

    @app.post("/v1/admin/projects/{project}/policy-expansions/{proposal}/review")
    async def review(project:str,proposal:str,body:ExpansionReview,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"policy.expand.approve","review",project,proposal,**body.model_dump())

    @app.post("/v1/admin/projects/{project}/policy-expansions/{proposal}/approve")
    async def approve(project:str,proposal:str,body:ExpansionApproval,authorization:list[str]|None=Header(default=None)):
        return await call(authorization,"policy.expand.approve","approve",project,proposal,**body.model_dump())

    if browser_port is not None:
        from .native_policy_console import install_console
        install_console(app,principal_for,invoke,factory,database,browser_port,kind="policy-expansion")
    return app

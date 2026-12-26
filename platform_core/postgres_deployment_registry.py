"""Trusted PostgreSQL deployment descriptors and transaction-local authorization.

No gateway invocation, provider credentials, or executable task approval.
The returned binding describes a resolved configuration, not a reusable grant.
"""
from contextlib import contextmanager
import json
from uuid import uuid4

from .agent_registry import _capabilities
from .model_gateway import LocalModelTarget
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_document_store import _digest, _now
from .postgres_persistence import SchemaMigrator, PersistenceError
from .provenance import native_policy

_SCOPE="tenant_id=%s AND project_id=%s"
_MODELS=("model_id","model","digest","max_tokens","enabled","revision")
_AGENTS=("agent_id","model_id","capabilities","enabled","revision")


def _revision(value):
    if type(value) is not int or not 1<=value<2**63-1:
        raise ValueError("positive expected revision required")


def _state(enabled,revision):
    if type(enabled) is not int or enabled not in (0,1) or type(revision) is not int or not 1<=revision<2**63:
        raise IntegrityError("invalid registry state")


def _model(conn,key,ident,*,active=True):
    _identifier(ident,"model_id")
    row=conn.execute("SELECT "+", ".join(_MODELS)+" FROM uai_persistence.model_deployments WHERE "+
        _SCOPE+" AND model_id=%s",(*key,ident)).fetchone()
    if row is None:
        raise NotFound("model deployment unavailable")
    _,model,digest,tokens,enabled,revision=row
    _state(enabled,revision)
    try:
        target=LocalModelTarget(model,digest,tokens)
    except (TypeError,ValueError):
        raise IntegrityError("invalid model deployment") from None
    if active and not enabled:
        raise NotFound("model deployment unavailable")
    return dict(model_id=ident,model=target.model,digest=target.digest,max_tokens=target.max_tokens,
                enabled=bool(enabled),revision=revision)


def _agent(conn,key,ident,*,active=True):
    _identifier(ident,"agent_id")
    row=conn.execute("SELECT "+", ".join(_AGENTS)+" FROM uai_persistence.agents WHERE "+
        _SCOPE+" AND agent_id=%s",(*key,ident)).fetchone()
    if row is None:
        raise NotFound("agent unavailable")
    _,model,caps,enabled,revision=row
    _state(enabled,revision)
    try:
        _identifier(model,"model_id")
        caps=_capabilities(json.loads(caps))
    except (TypeError,ValueError,RecursionError):
        raise IntegrityError("invalid agent descriptor") from None
    if active and not enabled:
        raise NotFound("agent unavailable")
    return dict(agent_id=ident,model_id=model,capabilities=caps,enabled=bool(enabled),revision=revision)


def _audit(conn,key,operation,ident,revision):
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,'registry-operator',%s,%s,%s,'success',%s)""",
        (str(uuid4()),*key,operation,ident,revision,_now()))


class DeploymentAdmin:
    """Trusted owner-only mutations, scoped CAS enablement and immutable descriptors."""
    def __init__(self,database,*,schema_version=None,recovery_activation=None):
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("explicit reviewed v19 admin schema required")
        from .postgres_v19_fresh_scope import validate_recovery_activation
        validate_recovery_activation(schema_version,recovery_activation)
        self._recovery_activation=recovery_activation
        self._schema_version=schema_version
        self._tx=PostgresContextStore(database)._transaction

    @contextmanager
    def _transaction(self,tenant,project,*,allow_archived=False):
        _identifier(tenant,"tenant")
        _identifier(project,"project")
        key=(tenant,project)
        with self._tx(read_only=False) as conn:
            if self._schema_version==19:
                from .postgres_v19_fresh_scope import verify_v19_owner_scope
                verify_v19_owner_scope(conn,tenant,project,self._recovery_activation)
            elif SchemaMigrator._ledger(conn) not in (11,12,13,14,15,16,17,18):
                raise PersistenceError("version-11 through version-18 registry schema required")
            if not conn.execute("SELECT 1 FROM uai_persistence.projects WHERE "+_SCOPE,key).fetchone():
                raise NotFound("project unavailable")
            if not allow_archived and conn.execute("SELECT 1 FROM uai_persistence.project_retention WHERE "+
                _SCOPE+" AND archived_at IS NOT NULL",key).fetchone():
                raise AccessDenied("project unavailable")
            yield conn,key

    def provision_model(self,tenant,project,model_id,target):
        _identifier(model_id,"model_id")
        if not isinstance(target,LocalModelTarget):
            raise TypeError("LocalModelTarget required")
        # Revalidate even trusted inputs before persistence.
        target=LocalModelTarget(target.model,target.digest,target.max_tokens)
        with self._transaction(tenant,project) as (conn,key):
            if conn.execute("SELECT 1 FROM uai_persistence.model_deployments WHERE "+_SCOPE+
                " AND model_id=%s",(*key,model_id)).fetchone():
                raise Conflict("deployment ID already reserved")
            conn.execute("""INSERT INTO uai_persistence.model_deployments
                (tenant_id,project_id,model_id,model,digest,max_tokens,enabled,revision)
                VALUES (%s,%s,%s,%s,%s,%s,1,1)""",(*key,model_id,target.model,target.digest,target.max_tokens))
            _audit(conn,key,"model.provision",model_id,1)
            result=_model(conn,key,model_id)
        return result

    def provision_agent(self,tenant,project,agent_id,model_id,capabilities):
        _identifier(agent_id,"agent_id")
        _identifier(model_id,"model_id")
        caps=_capabilities(capabilities)
        with self._transaction(tenant,project) as (conn,key):
            _model(conn,key,model_id)
            if conn.execute("SELECT 1 FROM uai_persistence.agents WHERE "+_SCOPE+
                " AND agent_id=%s",(*key,agent_id)).fetchone():
                raise Conflict("agent ID already reserved")
            conn.execute("""INSERT INTO uai_persistence.agents
                (tenant_id,project_id,agent_id,model_id,capabilities,enabled,revision)
                VALUES (%s,%s,%s,%s,%s,1,1)""",(*key,agent_id,model_id,json.dumps(caps,separators=(",",":"))))
            _audit(conn,key,"agent.provision",agent_id,1)
            result=_agent(conn,key,agent_id)
        return result

    def _set_enabled(self,tenant,project,ident,enabled,expected_revision,*,kind):
        _identifier(ident,kind+"_id")
        _revision(expected_revision)
        if type(enabled) is not bool:
            raise ValueError("enabled must be boolean")
        table,field,load=(("agents","agent_id",_agent) if kind=="agent" else
                          ("model_deployments","model_id",_model))
        with self._transaction(tenant,project,allow_archived=not enabled) as (conn,key):
            row=load(conn,key,ident,active=False)
            if row["revision"]!=expected_revision:
                raise Conflict("registry revision changed")
            if enabled and kind=="agent":
                _model(conn,key,row["model_id"])
            if row["enabled"]!=enabled:
                updated=conn.execute("UPDATE uai_persistence."+table+" SET enabled=%s,revision=revision+1 WHERE "+
                    _SCOPE+" AND "+field+"=%s AND revision=%s",(int(enabled),*key,ident,expected_revision))
                if updated.rowcount!=1:
                    raise Conflict("registry revision changed")
                _audit(conn,key,kind+".enable" if enabled else kind+".disable",ident,expected_revision+1)
            result=load(conn,key,ident,active=False)
        return result

    def set_model_enabled(self,tenant,project,model_id,enabled,*,expected_revision):
        return self._set_enabled(tenant,project,model_id,enabled,expected_revision,kind="model")

    def set_agent_enabled(self,tenant,project,agent_id,enabled,*,expected_revision):
        return self._set_enabled(tenant,project,agent_id,enabled,expected_revision,kind="agent")


def native_agent_descriptor(agent,model):
    """Exact scoped native deployment rows, including immutable revision state."""
    return {"schema":"native-agent-deployment-v1","agent":dict(agent),"model":dict(model)}


def resolve_deployment(conn,principal,project,agent_id,required_capabilities,*,max_tokens,
                       execute=False,expected_binding=None,provenance=None):
    """Use inside a trusted serializable transaction; repeat before claim/result.

    execute=True checks current execute policies, not a task approval or lease.
    """
    _identifier(agent_id,"agent_id")
    required=_capabilities(required_capabilities)
    if type(max_tokens) is not int or not 1<=max_tokens<=4096 or type(execute) is not bool:
        raise ValueError("invalid deployment request")
    if expected_binding is not None and (not isinstance(expected_binding,str) or len(expected_binding)!=71):
        raise ValueError("invalid deployment binding")
    authorize_project(conn,principal,project,operation="agent.execute" if execute else "agent.read")
    authorize_project(conn,principal,project,operation="model.execute" if execute else "model.read")
    key=(principal.tenant_id,project)
    agent=_agent(conn,key,agent_id)
    model=_model(conn,key,agent["model_id"])
    if not set(required).issubset(agent["capabilities"]):
        raise AccessDenied("agent lacks requested capability")
    if max_tokens>model["max_tokens"]:
        raise ValueError("requested output exceeds deployment limit")
    provenance=native_policy(provenance)
    payload=[*key,agent,model,required,max_tokens]
    receipt=None
    if provenance is not None:
        receipt=provenance.receipt(*key,"agent",agent_id,native_agent_descriptor(agent,model))
        payload.append({"signed_release":receipt})
    binding=_digest(json.dumps(payload,sort_keys=True,separators=(",",":")).encode())
    if expected_binding is not None and binding!=expected_binding:
        raise Conflict("deployment configuration changed; new approval required")
    result={"agent":agent,"model":model,"capabilities":required,"max_tokens":max_tokens,"binding":binding}
    if receipt is not None:
        result["provenance_receipt"]=receipt
    return result


class PostgresDeploymentRegistry:
    """Read-only facade over current model and agent descriptors."""
    def __init__(self,database,*,provenance=None):
        self._provenance=native_policy(provenance)
        self._tx=PostgresContextStore(database)._transaction

    def get_model(self,principal,project,model_id):
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation="model.read")
            result=_model(conn,(principal.tenant_id,project),model_id)
        return result

    def resolve(self,principal,project,agent_id,capabilities,*,max_tokens=256,execute=False,expected_binding=None):
        with self._tx(read_only=True) as conn:
            result=resolve_deployment(conn,principal,project,agent_id,capabilities,max_tokens=max_tokens,
                                      execute=execute,expected_binding=expected_binding,provenance=self._provenance)
        return result

    def _list(self,principal,project,kind,limit,after):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("limit must be 1–100")
        if after is not None:
            _identifier(after,"cursor")
        table,field=(("agents","agent_id") if kind=="agent" else ("model_deployments","model_id"))
        with self._tx(read_only=True) as conn:
            authorize_project(conn,principal,project,operation=kind+".read")
            if kind=="agent":
                authorize_project(conn,principal,project,operation="model.read")
            key=(principal.tenant_id,project)
            rows=conn.execute("SELECT "+field+" FROM uai_persistence."+table+" WHERE "+
                _SCOPE+" AND "+field+">%s ORDER BY "+field+" LIMIT %s",(*key,after or "",limit+1)).fetchall()
            items=[]
            for (ident,) in rows[:limit]:
                if kind=="agent":
                    item=_agent(conn,key,ident,active=False)
                    model=_model(conn,key,item["model_id"],active=False)
                    item["model_enabled"]=model["enabled"]
                else:
                    item=_model(conn,key,ident,active=False)
                    del item["digest"]
                items.append(item)
            result={"items":items,"next_cursor":items[-1][field] if len(rows)>limit else None}
        return result

    def list_models(self,principal,project,*,limit=100,after=None):
        return self._list(principal,project,"model",limit,after)

    def list_agents(self,principal,project,*,limit=100,after=None):
        return self._list(principal,project,"agent",limit,after)

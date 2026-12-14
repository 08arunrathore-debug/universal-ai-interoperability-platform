"""Native credential brokerage for approved external actions.

Only trusted operator providers and fixed built-in connector destinations.
Secrets remain in worker memory. Local revocation cannot recall a sent request.
"""
import asyncio
from dataclasses import dataclass, field
import hashlib
import json
import time
from types import MappingProxyType

from .connectors import GitHubConnector, N8nConnector
from .content_policy import check_content
from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier
from .credential_broker import CredentialMaterial, CredentialUnavailable
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_document_store import _dlp
from .postgres_execution_admission import _audit
from .postgres_persistence import SchemaMigrator, PersistenceError
from .postgres_approved_actions import PostgresApprovedActions, HandlerBinding, _time, _json

_SCOPE="tenant_id=%s AND project_id=%s"
_FIELDS=("binding_id","action_kind","connector","destination","provider_id","reference","material_version","revision","enabled")
_db_call=asyncio.to_thread


def _positive(value):
    if type(value) is not int or not 1<=value<2**63-1:
        raise ValueError("invalid positive version")


def _providers(providers):
    result=dict(providers)
    for name,provider in result.items():
        _identifier(name,"provider")
        if not callable(getattr(provider,"read",None)) or not callable(getattr(provider,"validate_reference",None)):
            raise ValueError("trusted provider with reference validator required")
    return MappingProxyType(result)


def _reference(providers,provider,reference):
    if not isinstance(reference,str) or not 1<=len(reference)<=512 or "\x00" in reference:
        raise ValueError("invalid credential reference")
    check_content(reference)
    source=providers.get(provider)
    if source is None:
        raise ValueError("credential provider unavailable")
    source.validate_reference(reference)


def _connector(kind,destination,token,transport=None):
    if kind=="github":
        return GitHubConnector(destination,token,transport=transport)
    if kind=="n8n":
        return N8nConnector(destination,token,transport=transport)
    raise ValueError("unsupported connector")


def _digest(key,row):
    return hashlib.sha256(json.dumps(["brokered-connector-v1",*key,*[row[k] for k in _FIELDS]],
        ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


def _load(conn,key,binding_id):
    row=conn.execute("SELECT "+", ".join(_FIELDS)+" FROM uai_persistence.connector_credentials WHERE "+
        _SCOPE+" AND binding_id=%s",(*key,binding_id)).fetchone()
    if row is None:
        raise NotFound("credential binding unavailable")
    item=dict(zip(_FIELDS,row,strict=True))
    try:
        _positive(item["revision"])
        _positive(item["material_version"])
        if type(item["enabled"]) is not int or item["enabled"] not in (0,1):
            raise ValueError()
    except ValueError:
        raise IntegrityError("invalid credential configuration") from None
    return item


def _public(key,item):
    return {k:item[k] for k in ("binding_id","action_kind","connector","destination","material_version","revision","enabled")} | {
        "config_digest":_digest(key,item)}


class ConnectorCredentialAdmin:
    """Trusted migration owner; explicit CAS rotation and disable."""

    def __init__(self,database,providers,*,schema_version=None):
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("explicit reviewed v19 admin schema required")
        self._schema_version=schema_version
        self._tx=PostgresContextStore(database)._transaction
        self._providers=_providers(providers)

    def _scope(self,conn,tenant,project,*,active=True):
        for value in (tenant,project):
            _identifier(value,"scope")
        if self._schema_version==19:
            from .postgres_v19_recovery_candidate import _verify_candidate_schema
            _verify_candidate_schema(conn)
            conn.execute("SET LOCAL row_security = off")
            for sidecar in ("uai_recovery_hold","uai_recovery_fence"):
                if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone()!=(None,):
                    raise PersistenceError("v19 recovery activation not authorized")
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                    ("recovery.quarantined",)).fetchone():
                raise PersistenceError("v19 recovery activation not authorized")
        elif SchemaMigrator._ledger(conn) not in (17,18):
            raise PersistenceError("version-17 or version-18 credential schema required")
        key=(tenant,project)
        if not conn.execute("SELECT 1 FROM uai_persistence.projects WHERE "+_SCOPE,key).fetchone():
            raise NotFound("project unavailable")
        if active and conn.execute("SELECT 1 FROM uai_persistence.project_retention WHERE "+_SCOPE+
            " AND archived_at IS NOT NULL",key).fetchone():
            raise AccessDenied("project archived")
        return key

    def provision(self,tenant,project,binding_id,kind,connector,destination,provider,reference,*,material_version):
        for value in (binding_id,kind,provider):
            _identifier(value,"credential binding")
        _positive(material_version)
        _reference(self._providers,provider,reference)
        if not isinstance(destination,str) or len(destination.encode())>512:
            raise ValueError("invalid destination")
        _connector(connector,destination,"validation-placeholder")
        with self._tx(read_only=False) as conn:
            key=self._scope(conn,tenant,project)
            _dlp(conn,key,destination,reference,kind)
            conn.execute("""INSERT INTO uai_persistence.connector_credentials
                (tenant_id,project_id,binding_id,action_kind,connector,destination,provider_id,reference,material_version,revision,enabled)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1,1)""",(*key,binding_id,kind,connector,destination,provider,reference,material_version))
            _audit(conn,key,"credential-operator","credential.provision",binding_id)
            result=_public(key,_load(conn,key,binding_id))
        return result

    def rotate(self,tenant,project,binding_id,*,reference,material_version,enabled,expected_revision):
        _identifier(binding_id,"binding_id")
        _positive(expected_revision)
        _positive(material_version)
        if type(enabled) is not bool:
            raise ValueError("explicit enabled flag required")
        with self._tx(read_only=False) as conn:
            key=self._scope(conn,tenant,project,active=enabled)
            old=_load(conn,key,binding_id)
            if old["revision"]!=expected_revision:
                raise Conflict("credential binding changed")
            # Disable must remain possible even if the provider is unavailable.
            if enabled:
                _reference(self._providers,old["provider_id"],reference)
            elif (reference,material_version)!=(old["reference"],old["material_version"]):
                raise ValueError("disable preserves reference and material version")
            _dlp(conn,key,reference)
            changed=conn.execute("""UPDATE uai_persistence.connector_credentials SET
                reference=%s,material_version=%s,enabled=%s,revision=revision+1 WHERE """+
                _SCOPE+" AND binding_id=%s AND revision=%s",
                (reference,material_version,int(enabled),*key,binding_id,expected_revision))
            if changed.rowcount!=1:
                raise Conflict("credential binding changed")
            _audit(conn,key,"credential-operator","credential.rotate" if enabled else "credential.disable",binding_id)
            result=_public(key,_load(conn,key,binding_id))
        return result


@dataclass(frozen=True)
class BrokeredHandler:
    binding_id: str
    connector: str
    transport: object = field(default=None,repr=False,compare=False)

    def __post_init__(self):
        _identifier(self.binding_id,"binding_id")
        if self.connector not in ("github","n8n"):
            raise ValueError("unsupported connector")

    def validate(self,payload):
        (GitHubConnector if self.connector=="github" else N8nConnector).validate(payload)

    async def execute(self,payload):
        raise AccessDenied("native credential broker required")


def brokered_binding(descriptor,*,transport=None):
    """Trusted startup handler from operator descriptor; transport is test-only."""
    return HandlerBinding(descriptor["destination"],descriptor["config_digest"],
        BrokeredHandler(descriptor["binding_id"],descriptor["connector"],transport))


@dataclass(frozen=True)
class _Lease:
    row: tuple = field(repr=False)
    deadline: float


class PostgresBrokeredActions(PostgresApprovedActions):
    """Dedicated service: all handlers require current pinned credentials."""

    def __init__(self,database,handlers,providers):
        super().__init__(database,handlers)
        self._providers=_providers(providers)
        if any(not isinstance(v.handler,BrokeredHandler) for v in self._handlers.values()):
            raise ValueError("brokered handlers required")

    def _check_handler(self,conn,key,kind,handler):
        value=handler.handler
        row=_load(conn,key,value.binding_id)
        if (not row["enabled"] or row["action_kind"]!=kind or row["connector"]!=value.connector
                or row["destination"]!=handler.destination or _digest(key,row)!=handler.config_digest):
            raise AccessDenied("credential configuration changed or disabled")
        _reference(self._providers,row["provider_id"],row["reference"])
        _dlp(conn,key,row["reference"])
        return row

    def _credential_state(self,conn,worker,project,action,binding,ident):
        key,item,handler,_,claim,now=self._current(conn,worker,project,action,binding)
        authorize_project(conn,worker,project,operation="action.credential.use")
        if claim is None or claim[0]!=ident:
            raise Conflict("credential claim changed")
        row=self._check_handler(conn,key,item["kind"],handler)
        return key,row,claim,now

    def _inspect_credential(self,worker,project,action,binding,ident):
        with self._tx(read_only=True) as conn:
            _,row,_,_=self._credential_state(conn,worker,project,action,binding,ident)
        return row

    def _register(self,worker,project,action,binding,ident,snapshot,version,deadline):
        with self._tx(read_only=False) as conn:
            key,row,claim,now=self._credential_state(conn,worker,project,action,binding,ident)
            remaining=deadline-time.monotonic()
            if row!=snapshot or version!=row["material_version"] or remaining<=0:
                raise AccessDenied("credential version changed or expired")
            expires=min(now+30,claim[4],now+remaining)
            if expires<=now:
                raise AccessDenied("credential authorization expired")
            use=(ident,row["binding_id"],row["revision"],version,now,expires)
            if conn.execute("SELECT 1 FROM uai_persistence.connector_credential_uses WHERE "+_SCOPE+
                " AND action_id=%s",(*key,action)).fetchone():
                raise Conflict("credential already authorized for action")
            conn.execute("""INSERT INTO uai_persistence.connector_credential_uses
                (tenant_id,project_id,action_id,claim_id,binding_id,binding_revision,material_version,authorized_at,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(*key,action,*use))
            _audit(conn,key,worker.user_id,"credential.authorized",row["binding_id"])
        return use

    def _revalidate(self,worker,project,action,binding,ident,lease):
        if time.monotonic()>=lease.deadline:
            raise AccessDenied("credential lease expired")
        with self._tx(read_only=True) as conn:
            key,row,claim,now=self._credential_state(conn,worker,project,action,binding,ident)
            use=conn.execute("""SELECT claim_id,binding_id,binding_revision,material_version,authorized_at,expires_at
                FROM uai_persistence.connector_credential_uses WHERE """+_SCOPE+" AND action_id=%s",(*key,action)).fetchone()
            if (use!=lease.row or use[:4]!=(ident,row["binding_id"],row["revision"],row["material_version"])
                    or not claim[3]<=use[4]<=now<use[5]<=claim[4]
                    or use[5]>use[4]+30 or time.monotonic()>=lease.deadline):
                raise AccessDenied("credential authorization changed")

    async def _invoke(self,handler,payload,worker,project,action,binding,ident):
        snapshot=await _db_call(self._inspect_credential,worker,project,action,binding,ident)
        try:
            async with asyncio.timeout(10):
                material=await self._providers[snapshot["provider_id"]].read(snapshot["reference"])
        except Exception:
            raise CredentialUnavailable("credential provider unavailable") from None
        if not isinstance(material,CredentialMaterial) or material.version!=snapshot["material_version"]:
            raise CredentialUnavailable("approved credential version unavailable")
        deadline=time.monotonic()+30
        if material.expires_at is not None:
            deadline=min(deadline,material.expires_at)
        use=await _db_call(self._register,worker,project,action,binding,ident,snapshot,material.version,deadline)
        lease=_Lease(use,deadline)
        connector=_connector(snapshot["connector"],snapshot["destination"],material.secret,handler.transport)
        connector.validate(payload)
        await _db_call(self._revalidate,worker,project,action,binding,ident,lease)
        remaining=deadline-time.monotonic()
        if remaining<=0:
            raise AccessDenied("credential lease expired")
        async with asyncio.timeout(remaining):
            result=await connector.execute(payload)
        raw,canonical=_json(result)
        if material.secret in raw or json.dumps(material.secret,ensure_ascii=False)[1:-1] in raw:
            raise CredentialUnavailable("unsafe connector response")
        await _db_call(self._revalidate,worker,project,action,binding,ident,lease)
        return canonical

    def _finish(self,worker,project,action,binding,ident,result):
        # Keep the final credential check and terminal record in one transaction.
        with self._tx(read_only=False) as conn:
            key,row,claim,now=self._credential_state(conn,worker,project,action,binding,ident)
            use=conn.execute("""SELECT claim_id,binding_id,binding_revision,material_version,authorized_at,expires_at
                FROM uai_persistence.connector_credential_uses WHERE """+_SCOPE+" AND action_id=%s",(*key,action)).fetchone()
            if (use is None or use[:4]!=(ident,row["binding_id"],row["revision"],row["material_version"])
                    or not claim[3]<=use[4]<=now<use[5]<=claim[4] or use[5]>use[4]+30):
                raise AccessDenied("credential authorization changed")
            from .postgres_approved_actions import _scan
            raw,canonical=_scan(conn,key,result)
            now=_time(conn)
            if not now<use[5]:
                raise Conflict("credential authorization expired")
            self._terminal(conn,key,action,claim,worker.user_id,"completed",raw,now)
        return {"action_id":action,"status":"completed","result":canonical,"trust_level":"untrusted"}

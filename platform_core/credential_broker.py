"""Project-bound credential references for approved running actions.

Credentials are delivered only to trusted connector code, never an HTTP caller,
model prompt or durable action payload. This is not an OAuth exchange endpoint.
"""
import asyncio
from dataclasses import dataclass,field
import time
import math
import json

from .content_policy import check_content

from .context_store import AccessDenied,Conflict,NotFound,Principal,_identifier


class CredentialUnavailable(Exception):
    pass


@dataclass(frozen=True)
class ActionExecution:
    principal: Principal
    project_id: str
    action_id: str
    revision: int
    payload_hash: str


@dataclass(frozen=True)
class CredentialMaterial:
    secret: str = field(repr=False)
    version: int
    expires_at: float | None = field(default=None,repr=False)

    def __post_init__(self):
        if (not isinstance(self.secret,str) or not 16<=len(self.secret)<=8192
                or any(ord(c)<33 or ord(c)>126 for c in self.secret)
                or type(self.version) is not int or self.version<1):
            raise ValueError('invalid credential material')
        if self.expires_at is not None and (type(self.expires_at) not in (int,float) or not math.isfinite(self.expires_at)):
            raise ValueError('invalid credential expiry')


@dataclass(frozen=True)
class CredentialLease:
    material: CredentialMaterial = field(repr=False)
    binding_id: str
    binding_revision: int
    expires_at: float


class CredentialBroker:
    def __init__(self,store,providers):
        self._store,self.providers=store,dict(providers)
        for name,provider in self.providers.items():
            _identifier(name,'provider_id')
            if not callable(getattr(provider,'read',None)): raise ValueError('credential provider must read references')
        with store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS credential_bindings (
                tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,binding_id TEXT NOT NULL,
                action_kind TEXT NOT NULL,provider_id TEXT NOT NULL,reference TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision>0),enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
                PRIMARY KEY(tenant_id,project_id,binding_id),
                FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id))''')

    def provision(self,tenant_id,project_id,binding_id,action_kind,provider_id,reference):
        """Trusted operator only. References, not secrets, are persisted."""
        for value in (tenant_id,project_id,binding_id,action_kind,provider_id,reference): _identifier(value,'binding field')
        if provider_id not in self.providers: raise ValueError('provider unavailable')
        check_content(reference)
        validate=getattr(self.providers[provider_id],'validate_reference',None)
        if callable(validate): validate(reference)
        with self._store._connect() as db:
            db.execute('INSERT INTO credential_bindings VALUES (?,?,?,?,?,?,1,1)',
                       (tenant_id,project_id,binding_id,action_kind,provider_id,reference))

    def rotate(self,tenant_id,project_id,binding_id,*,reference,enabled,expected_revision):
        """Trusted operator CAS: rotate a reference or disable future use."""
        for value in (tenant_id,project_id,binding_id,reference): _identifier(value,'binding field')
        if type(enabled) is not bool or type(expected_revision) is not int or expected_revision<1:
            raise ValueError('invalid binding revision or enabled flag')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT provider_id FROM credential_bindings WHERE tenant_id=? AND project_id=? AND binding_id=?',(tenant_id,project_id,binding_id)).fetchone()
            if row is None: raise Conflict('credential binding missing')
            check_content(reference)
            validate=getattr(self.providers.get(row['provider_id']),'validate_reference',None)
            if callable(validate): validate(reference)
            changed=db.execute('''UPDATE credential_bindings SET reference=?,enabled=?,revision=revision+1
                WHERE tenant_id=? AND project_id=? AND binding_id=? AND revision=?''',
                (reference,int(enabled),tenant_id,project_id,binding_id,expected_revision)).rowcount
            if changed!=1: raise Conflict('credential binding changed or missing')

    def _binding(self,db,execution,binding_id):
        if not isinstance(execution,ActionExecution): raise AccessDenied('approved action execution required')
        principal=execution.principal
        self._store._authorize(db,principal,execution.project_id,write=True,operation='action.execute')
        action=db.execute('SELECT * FROM approved_actions WHERE tenant_id=? AND project_id=? AND action_id=?',
                          (principal.tenant_id,execution.project_id,execution.action_id)).fetchone()
        if (action is None or action['status']!='running' or action['revision']!=execution.revision
                or action['requested_by']!=principal.user_id or action['payload_hash']!=execution.payload_hash):
            raise AccessDenied('approved action execution is no longer current')
        binding=db.execute('SELECT * FROM credential_bindings WHERE tenant_id=? AND project_id=? AND binding_id=? AND enabled=1',
                           (principal.tenant_id,execution.project_id,binding_id)).fetchone()
        if binding is None or binding['action_kind']!=action['kind']:
            raise AccessDenied('credential does not authorize this action kind')
        return dict(binding)

    async def acquire(self,execution,binding_id):
        _identifier(binding_id,'binding_id')
        def inspect():
            with self._store._connect() as db:
                db.execute('BEGIN'); return self._binding(db,execution,binding_id)
        binding=await asyncio.to_thread(inspect)
        provider=self.providers.get(binding['provider_id'])
        if provider is None: raise CredentialUnavailable('credential provider unavailable')
        try:
            async with asyncio.timeout(10):
                authorized=getattr(provider,'read_authorized',None)
                material=await authorized(binding['reference'],execution) if callable(authorized) else await provider.read(binding['reference'])
        except Exception:
            raise CredentialUnavailable('credential provider unavailable') from None
        if not isinstance(material,CredentialMaterial): raise CredentialUnavailable('invalid credential provider response')
        deadline=min(time.monotonic()+30,material.expires_at) if material.expires_at is not None else time.monotonic()+30
        lease=CredentialLease(material,binding_id,binding['revision'],deadline)
        await self.revalidate(execution,lease)
        return lease

    async def revalidate(self,execution,lease):
        if not isinstance(lease,CredentialLease) or time.monotonic()>=lease.expires_at:
            raise AccessDenied('credential authorization expired')
        def inspect():
            with self._store._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                if time.monotonic()>=lease.expires_at: raise AccessDenied('credential authorization expired')
                binding=self._binding(db,execution,lease.binding_id)
                if binding['revision']!=lease.binding_revision: raise AccessDenied('credential binding rotated')
                self._store._audit(db,execution.principal,execution.project_id,'credential.authorized',lease.binding_id,binding['revision'])
        await asyncio.to_thread(inspect)


class BrokeredConnector:
    def __init__(self,broker,binding_id,validator,factory):
        if not isinstance(broker,CredentialBroker) or not callable(validator) or not callable(factory):
            raise TypeError('trusted broker, validator and connector factory required')
        _identifier(binding_id,'binding_id')
        self.broker,self.binding_id,self.validator,self.factory=broker,binding_id,validator,factory

    def validate(self,payload): self.validator(payload)

    async def execute(self,payload):
        raise AccessDenied('a verified action execution context is required')

    async def execute_authorized(self,payload,execution):
        lease=await self.broker.acquire(execution,self.binding_id)
        connector=self.factory(lease.material.secret)
        connector.validate(payload)
        await self.broker.revalidate(execution,lease)
        try:
            result=await connector.execute(payload)
            serialized=json.dumps(result,ensure_ascii=False,allow_nan=False)
            escaped=json.dumps(lease.material.secret,ensure_ascii=False)[1:-1]
            if lease.material.secret in serialized or escaped in serialized:
                raise CredentialUnavailable('connector returned credential material')
            return result
        except Exception:
            raise CredentialUnavailable('brokered connector failed or returned unsafe output') from None

"""Opt-in signed descriptor admission for trusted agent and action composition."""
import base64
import hashlib
import inspect
import json
import re
import sqlite3
import time
from urllib.parse import urlsplit

from .content_policy import check_content
from .context_store import AccessDenied, Conflict, Principal, _identifier


def canonical(value):
    raw=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
    if len(raw)>65536: raise ValueError('provenance document exceeds limit')
    return raw


def descriptor_hash(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def agent_descriptor(entry,target):
    return {'model':{'model':target.model,'digest':target.digest,'max_tokens':target.max_tokens},
            'capabilities':sorted(entry['capabilities'])}


def tool_descriptor(handler,configuration):
    """Configuration must contain non-secret routing/options, never credentials."""
    check_content(canonical(configuration))
    source=inspect.getsourcefile(type(handler))
    if source is None: raise ValueError('handler requires a verifiable Python source module')
    with open(source,'rb') as file: raw=file.read(4194305)
    if len(raw)>4194304: raise ValueError('handler source exceeds limit')
    return {'implementation':type(handler).__module__+'.'+type(handler).__qualname__,
            'implementation_sha256':hashlib.sha256(raw).hexdigest(),'configuration':configuration}


class ProvenanceRegistry:
    def __init__(self,store,trusted_keys):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if not isinstance(trusted_keys,dict) or not 1<=len(trusted_keys)<=32:
            raise ValueError('explicit bounded signing trust required')
        self._keys={}
        for key,value in trusted_keys.items():
            _identifier(key,'key_id')
            self._keys[key]=Ed25519PublicKey.from_public_bytes(value)
        self._store=store
        with store._connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS provenance_statements (
                tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,kind TEXT NOT NULL,subject_id TEXT NOT NULL,
                envelope TEXT NOT NULL,PRIMARY KEY(tenant_id,project_id,kind,subject_id),
                FOREIGN KEY(tenant_id,project_id) REFERENCES projects(tenant_id,project_id));
                CREATE TABLE IF NOT EXISTS provenance_revoked_keys (key_id TEXT PRIMARY KEY);''')

    def _verify(self,envelope):
        from cryptography.exceptions import InvalidSignature
        try:
            canonical(envelope)
            if not isinstance(envelope,dict) or set(envelope)!={'statement','signature'}: raise ValueError()
            statement=envelope['statement']
            fields={'schema','tenant_id','project_id','kind','subject_id','descriptor_hash','source',
                    'artifact_digest','issued_at','expires_at','key_id'}
            if not isinstance(statement,dict) or set(statement)!=fields or statement['schema']!='uaip.provenance.v1': raise ValueError()
            for field in ('tenant_id','project_id','subject_id','key_id'): _identifier(statement[field],field)
            if statement['kind'] not in ('agent','tool'): raise ValueError()
            for field in ('descriptor_hash','artifact_digest'):
                if not isinstance(statement[field],str) or not re.fullmatch('[a-f0-9]{64}',statement[field]): raise ValueError()
            source=urlsplit(statement['source'])
            if source.scheme!='https' or not source.hostname or source.username or source.password or source.query or source.fragment:
                raise ValueError()
            start,end=statement['issued_at'],statement['expires_at']
            if type(start) is not int or type(end) is not int or not start<=time.time()<end or not 0<end-start<=2592000:
                raise ValueError()
            signature=base64.b64decode(envelope['signature'],validate=True)
            self._keys[statement['key_id']].verify(signature,canonical(statement))
            return statement
        except (ValueError,TypeError,KeyError,InvalidSignature,AttributeError,OverflowError,RecursionError):
            raise AccessDenied('provenance verification failed') from None

    @staticmethod
    def _not_revoked(db,statement):
        if db.execute('SELECT 1 FROM provenance_revoked_keys WHERE key_id=?',(statement['key_id'],)).fetchone():
            raise AccessDenied('provenance signing key revoked')

    def admit(self,envelope):
        """Trusted admission only. Newer signed statements may renew an existing ID."""
        statement=self._verify(envelope); raw=canonical(envelope).decode()
        key=tuple(statement[field] for field in ('tenant_id','project_id','kind','subject_id'))
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._not_revoked(db,statement)
            previous=db.execute('SELECT envelope FROM provenance_statements WHERE tenant_id=? AND project_id=? AND kind=? AND subject_id=?',key).fetchone()
            if previous:
                if previous['envelope']==raw: return
                if json.loads(previous['envelope'])['statement']['issued_at']>=statement['issued_at']:
                    raise Conflict('provenance renewal must be newer')
            db.execute('INSERT INTO provenance_statements VALUES (?,?,?,?,?) ON CONFLICT(tenant_id,project_id,kind,subject_id) DO UPDATE SET envelope=excluded.envelope',(*key,raw))
            self._store._audit(db,Principal(key[0],'provenance-operator'),key[1],'provenance.admitted',key[3],None)

    def require(self,db,tenant,project,kind,subject,descriptor):
        row=db.execute('SELECT envelope FROM provenance_statements WHERE tenant_id=? AND project_id=? AND kind=? AND subject_id=?',
                       (tenant,project,kind,subject)).fetchone()
        if row is None: raise AccessDenied('signed provenance required')
        statement=self._verify(json.loads(row['envelope'])); self._not_revoked(db,statement)
        if (tuple(statement[field] for field in ('tenant_id','project_id','kind','subject_id'))!=(tenant,project,kind,subject)
                or statement['descriptor_hash']!=descriptor_hash(descriptor)):
            raise AccessDenied('provenance descriptor mismatch')
        return statement

    def revoke_key(self,key_id):
        """Trusted irreversible revocation; use a new key ID when rotating."""
        _identifier(key_id,'key_id')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('INSERT OR IGNORE INTO provenance_revoked_keys VALUES (?)',(key_id,))
            rows=db.execute('SELECT tenant_id,project_id,subject_id,envelope FROM provenance_statements').fetchall()
            for row in rows:
                if json.loads(row['envelope'])['statement']['key_id']==key_id:
                    self._store._audit(db,Principal(row['tenant_id'],'provenance-operator'),row['project_id'],
                                      'provenance.key_revoked',row['subject_id'],None)


class AttestedHandler:
    """Bind a trusted handler to a signed module hash and non-secret configuration."""
    def __init__(self,registry,tenant,project,subject,handler,configuration):
        self.registry,self.tenant,self.project,self.subject=registry,tenant,project,subject
        self.handler=handler
        if not callable(configuration): raise ValueError('live non-secret configuration reader required')
        self.configuration=configuration

    def _check(self):
        descriptor=tool_descriptor(self.handler,self.configuration())
        with self.registry._store._connect() as db:
            db.execute('BEGIN')
            self.registry.require(db,self.tenant,self.project,'tool',self.subject,descriptor)

    def validate(self,payload):
        self._check(); self.handler.validate(payload)

    async def execute(self,payload):
        self._check()
        return await self.handler.execute(payload)

    async def execute_authorized(self,payload,context):
        if context.principal.tenant_id!=self.tenant or context.project_id!=self.project:
            raise AccessDenied('attested handler binding mismatch')
        self._check()
        authorized=getattr(self.handler,'execute_authorized',None)
        return await authorized(payload,context) if callable(authorized) else await self.handler.execute(payload)


class NativeProvenancePolicy:
    """Explicit native composition backed by the existing operator trust registry.

    The registry is separate from the PostgreSQL action/task journal. Each
    check opens a fresh read transaction; no cached grant or signing key is
    accepted from a request. The receipt binds the exact verified statement.
    """
    def __init__(self, registry):
        if type(registry) is not ProvenanceRegistry:
            raise TypeError("explicit provenance registry required")
        self._registry = registry

    def receipt(self, tenant, project, kind, subject, descriptor):
        try:
            with self._registry._store._connect() as db:
                db.execute("BEGIN")
                statement = self._registry.require(db, tenant, project, kind, subject, descriptor)
                return descriptor_hash(statement)
        except (sqlite3.Error, OSError, ValueError, TypeError, RecursionError):
            raise AccessDenied("native provenance unavailable") from None


def native_policy(policy):
    if policy is not None and type(policy) is not NativeProvenancePolicy:
        raise TypeError("explicit native provenance policy required")
    return policy

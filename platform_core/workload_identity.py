"""Pinned client-certificate workload identities from trusted TLS metadata only."""
import asyncio
from contextvars import ContextVar
from dataclasses import dataclass
import re
import sqlite3
import time
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

from .context_store import AccessDenied,Conflict,Principal,_identifier

_current_workload=ContextVar('uaip_verified_workload',default=None)


@dataclass(frozen=True)
class VerifiedPeer:
    fingerprint: str
    uri_sans: tuple
    not_before: float
    not_after: float


class WorkloadRegistry:
    def __init__(self,store):
        self._store=store
        with store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS workload_certificates (
                fingerprint TEXT PRIMARY KEY,uri TEXT NOT NULL,tenant_id TEXT NOT NULL,user_id TEXT NOT NULL,
                enabled INTEGER NOT NULL CHECK(enabled IN (0,1)))''')

    def provision(self,fingerprint,uri,tenant_id,user_id):
        """Trusted operator: pin one certificate and URI to one local principal."""
        if not isinstance(fingerprint,str) or not re.fullmatch(r'[0-9a-f]{64}',fingerprint):
            raise ValueError('SHA256 certificate fingerprint required')
        _identifier(uri,'workload URI'); _identifier(tenant_id,'tenant_id'); _identifier(user_id,'user_id')
        parts=urlsplit(uri)
        if (parts.scheme!='spiffe' or not parts.hostname or parts.netloc!=parts.hostname
                or parts.query or parts.fragment or parts.path in ('','/') or any(part in ('.','..') for part in parts.path.split('/'))):
            raise ValueError('explicit canonical workload URI required')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE'); self._store._active_principal(db,tenant_id,user_id)
            db.execute('INSERT INTO workload_certificates VALUES (?,?,?,?,1)',(fingerprint,uri,tenant_id,user_id))

    def set_enabled(self,fingerprint,enabled):
        """Trusted operator only; changes apply on the next request, including keepalive."""
        if type(enabled) is not bool: raise ValueError('enabled must be boolean')
        with self._store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM workload_certificates WHERE fingerprint=?',(fingerprint,)).fetchone()
            if row is None: raise Conflict('workload certificate missing')
            if enabled: self._store._active_principal(db,row['tenant_id'],row['user_id'])
            db.execute('UPDATE workload_certificates SET enabled=? WHERE fingerprint=?',(int(enabled),fingerprint))

    def resolve(self,peer):
        if (not isinstance(peer,VerifiedPeer) or not peer.not_before<=time.time()<peer.not_after
                or not isinstance(peer.uri_sans,tuple) or len(peer.uri_sans)!=1):
            raise AccessDenied('verified client certificate required')
        with self._store._connect() as db:
            db.execute('BEGIN')
            row=db.execute('SELECT * FROM workload_certificates WHERE fingerprint=? AND enabled=1',(peer.fingerprint,)).fetchone()
            if row is None or row['uri']!=peer.uri_sans[0]: raise AccessDenied('workload identity unavailable')
            self._store._active_principal(db,row['tenant_id'],row['user_id'])
            return Principal(row['tenant_id'],row['user_id'])


class WorkloadMiddleware:
    def __init__(self,app,registry): self.app,self.registry=app,registry
    async def __call__(self,scope,receive,send):
        if scope['type']!='http': return await self.app(scope,receive,send)
        try:
            principal=await asyncio.to_thread(self.registry.resolve,scope.get('uaip.verified_peer'))
        except AccessDenied:
            response=JSONResponse({'detail':'Workload authentication required'},status_code=401,headers={'Cache-Control':'no-store'})
            return await response(scope,receive,send)
        except (sqlite3.Error,OSError):
            response=JSONResponse({'detail':'Workload authentication unavailable'},status_code=503,headers={'Cache-Control':'no-store'})
            return await response(scope,receive,send)
        token=_current_workload.set(principal)
        try: await self.app(scope,receive,send)
        finally: _current_workload.reset(token)


def require_matching_workload(principal):
    if _current_workload.get()!=principal:
        raise AccessDenied('workload and access-token principals must match')


def main():
    import argparse
    from contextlib import closing
    import hashlib
    import sqlite3
    import ssl
    from urllib.parse import quote
    from .context_store import ContextStore
    from .identity_cli import AdminError,_existing_private_path,_require_schema
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['provision','disable','enable'])
    parser.add_argument('--db',required=True); parser.add_argument('--certificate'); parser.add_argument('--fingerprint')
    parser.add_argument('--uri'); parser.add_argument('--tenant'); parser.add_argument('--user')
    args=parser.parse_args()
    try:
        path=_existing_private_path(args.db)
        with closing(sqlite3.connect('file:'+quote(str(path),safe='/')+'?mode=rw',uri=True)) as db:
            _require_schema(db,identity=True)
        registry=WorkloadRegistry(ContextStore(path))
        if args.command=='provision':
            certificate=_existing_private_path(args.certificate)
            with open(certificate,'rb') as source: pem=source.read(65537)
            if len(pem)>65536: raise ValueError('certificate exceeds limit')
            fingerprint=hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))).hexdigest()
            registry.provision(fingerprint,args.uri,args.tenant,args.user)
        else:
            registry.set_enabled(args.fingerprint,args.command=='enable')
    except (AdminError,ValueError,TypeError,AccessDenied,Conflict,sqlite3.Error,OSError,UnicodeError):
        parser.exit(2,'Unable to change private workload certificate registration safely\n')
    print('Workload certificate registration updated; OAuth and project authority remain separately required.')


def workload_required(store,principal):
    """Registered workload principals cannot downgrade to a bearer-only listener."""
    with store._connect() as db:
        db.execute('BEGIN')
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='workload_certificates'").fetchone():
            return False
        return bool(db.execute('SELECT 1 FROM workload_certificates WHERE tenant_id=? AND user_id=? LIMIT 1',
                               (principal.tenant_id,principal.user_id)).fetchone())


if __name__=='__main__': main()

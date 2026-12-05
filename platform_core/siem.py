"""Trusted at-least-once audit export with acknowledgement and pseudonymous IDs."""
import asyncio
import hashlib
import hmac
import json
import time
from uuid import uuid4

import httpx

from .context_store import Conflict,_identifier
from .egress import EgressTransport,networks

_ALERTS={'identity.suspended':('high','identity'),'provenance.key_revoked':('high','supply-chain'),
         'action.unknown':('high','ambiguous-effect'),'task.failed':('medium','workflow-failure'),
         'http.authentication_failed':('medium','authentication'),'http.access_denied':('medium','authorization'),
         'http.service_failed':('medium','service-failure')}


class DeliveryUnavailable(Exception): pass


class AuditSIEM:
    def __init__(self,store,exporter_id,endpoint,token,pseudonym_key,*,allowed_networks=(),transport=None,stream='audit'):
        _identifier(exporter_id,'exporter_id')
        if stream not in ('audit','security'): raise ValueError('fixed audit or security stream required')
        self._table='audit_events' if stream=='audit' else 'security_events'
        if stream=='security':
            from .http_audit import SecurityEvents
            SecurityEvents(store)
        if (not isinstance(token,str) or not 16<=len(token)<=8192 or any(ord(c)<33 or ord(c)>126 for c in token)
                or not isinstance(pseudonym_key,bytes) or len(pseudonym_key)!=32):
            raise ValueError('explicit private SIEM credential and 32-byte pseudonym key required')
        # Validate trusted destination at construction, including literal HTTP development scope.
        url=httpx.URL(endpoint)
        if url.scheme not in ('https','http') or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError('fixed SIEM destination required')
        if url.scheme=='http':
            import ipaddress
            if not ipaddress.ip_address(url.host).is_loopback: raise ValueError('literal loopback HTTP only')
        self.store,self.exporter,self.endpoint=store,exporter_id,endpoint
        self._token,self._key,self._transport=token,pseudonym_key,transport
        self._networks=tuple(str(value) for value in networks(allowed_networks))
        with store._connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS siem_delivery (
                exporter_id TEXT PRIMARY KEY,seq INTEGER NOT NULL,claim TEXT,expires REAL,binding TEXT NOT NULL)''')
            binding_parts=[endpoint,hashlib.sha256(pseudonym_key).hexdigest(),self._networks]
            if stream=='security': binding_parts.append('security')
            binding=hashlib.sha256(json.dumps(binding_parts,sort_keys=True).encode()).hexdigest()
            db.execute('INSERT OR IGNORE INTO siem_delivery VALUES (?,0,NULL,NULL,?)',(exporter_id,binding))
            if db.execute('SELECT binding FROM siem_delivery WHERE exporter_id=?',(exporter_id,)).fetchone()[0]!=binding:
                raise ValueError('SIEM identity is bound to its destination and pseudonym key')

    def _id(self,kind,value):
        if value is None: return None
        return hmac.new(self._key,(kind+'\0'+str(value)).encode(),hashlib.sha256).hexdigest()

    def _event(self,row):
        event={'schema':'uaip.siem.v1','event_id':self._id('event',row['event_id']),
               'tenant':self._id('tenant',row['tenant_id']),
               'project':self._id('project',row['tenant_id']+'\0'+row['project_id']) if row['project_id'] is not None else None,
               'actor':self._id('actor',row['tenant_id']+'\0'+row['actor_id']) if row['actor_id'] is not None else None,
               'resource':self._id('resource',row['tenant_id']+'\0'+row['project_id']+'\0'+row['resource_id']) if row['resource_id'] is not None else None,
               'operation':row['operation'],'outcome':row['outcome'],'created_at':row['created_at']}
        if self._table=='security_events':
            event.update(schema='uaip.siem.security.v1',request_id=self._id('request',row['request_id']),
                         method=row['method'],status=row['status'])
        if row['operation'] in _ALERTS:
            severity,category=_ALERTS[row['operation']]; event['alert']={'severity':severity,'category':category}
        return event

    async def drain(self,*,limit=100):
        if type(limit) is not int or not 1<=limit<=100: raise ValueError('batch limit must be 1..100')
        claim=str(uuid4())
        with self.store._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state=db.execute('SELECT * FROM siem_delivery WHERE exporter_id=?',(self.exporter,)).fetchone()
            if state['claim'] is not None and state['expires']>time.time(): raise Conflict('SIEM exporter busy')
            rows=db.execute('SELECT * FROM '+self._table+' WHERE seq>? ORDER BY seq LIMIT ?',(state['seq'],limit)).fetchall()
            if not rows: return 0
            db.execute('UPDATE siem_delivery SET claim=?,expires=? WHERE exporter_id=?',(claim,time.time()+60,self.exporter))
            previous,last=state['seq'],rows[-1]['seq']
        events=[self._event(row) for row in rows]
        try:
            transport=self._transport or EgressTransport(self.endpoint,allowed_networks=self._networks,allow_loopback_http=True)
            async with asyncio.timeout(15),httpx.AsyncClient(transport=transport,trust_env=False,follow_redirects=False,timeout=10) as client:
                async with client.stream('POST',self.endpoint,json={'events':events},headers={
                    'Authorization':'Bearer '+self._token,'Accept-Encoding':'identity'}) as response:
                    if response.status_code!=200 or response.headers.get('content-encoding','identity').lower()!='identity':
                        raise DeliveryUnavailable('SIEM acknowledgement unavailable')
                    raw=bytearray()
                    async for chunk in response.aiter_bytes():
                        raw.extend(chunk)
                        if len(raw)>65536: raise DeliveryUnavailable('SIEM acknowledgement exceeds limit')
                    acknowledgement=json.loads(raw)
                    if acknowledgement!={'accepted_event_ids':[event['event_id'] for event in events]}:
                        raise DeliveryUnavailable('SIEM acknowledgement mismatch')
            with self.store._connect() as db:
                db.execute('BEGIN IMMEDIATE')
                updated=db.execute('UPDATE siem_delivery SET seq=?,claim=NULL,expires=NULL WHERE exporter_id=? AND seq=? AND claim=?',
                                   (last,self.exporter,previous,claim))
                if updated.rowcount!=1: raise Conflict('SIEM delivery claim changed')
            return len(events)
        except (httpx.HTTPError,ValueError,TypeError,TimeoutError):
            raise DeliveryUnavailable('SIEM delivery unavailable') from None
        finally:
            with self.store._connect() as db:
                db.execute('UPDATE siem_delivery SET claim=NULL,expires=NULL WHERE exporter_id=? AND claim=?',(self.exporter,claim))

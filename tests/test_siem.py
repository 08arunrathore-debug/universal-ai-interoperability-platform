import asyncio
import json
from pathlib import Path
import tempfile
import unittest

import httpx
from platform_core.context_store import Conflict,ContextStore,Principal
from platform_core.siem import AuditSIEM,DeliveryUnavailable


class SIEMTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite')
        self.store.provision_project('private-tenant','private-project')
        self.store.set_membership('private-tenant','private-project','private-user','writer')
        principal=Principal('private-tenant','private-user')
        self.store.publish(principal,'private-project','Sensitive title','Sensitive payload')
        with self.store._connect() as db:
            self.store._audit(db,principal,'private-project','identity.suspended','private-user')

    def exporter(self,receiver):
        return AuditSIEM(self.store,'primary','https://siem.example/ingest','fixture-private-token',b'k'*32,
                         transport=httpx.MockTransport(receiver))

    async def test_acknowledged_metadata_alerts_and_durable_cursor(self):
        received=[]
        def receiver(request):
            body=json.loads(request.content); received.extend(body['events'])
            raw=request.content.decode()
            for private in ('private-tenant','private-project','private-user','Sensitive','fixture-private-token'):
                self.assertNotIn(private,raw)
            return httpx.Response(200,json={'accepted_event_ids':[event['event_id'] for event in body['events']]})
        exporter=self.exporter(receiver)
        self.assertEqual(await exporter.drain(limit=1),1)
        self.assertEqual(await self.exporter(receiver).drain(),1)
        self.assertEqual(await exporter.drain(),0)
        self.assertEqual(received[1]['alert']['severity'],'high')

    async def test_failed_ack_retries_same_ids_without_advancing(self):
        identifiers=[]
        def receiver(request):
            identifiers.append([event['event_id'] for event in json.loads(request.content)['events']])
            if len(identifiers)==1: return httpx.Response(200,json={'accepted_event_ids':[]})
            return httpx.Response(200,json={'accepted_event_ids':identifiers[-1]})
        exporter=self.exporter(receiver)
        with self.assertRaises(DeliveryUnavailable): await exporter.drain()
        self.assertEqual(await exporter.drain(),2)
        self.assertEqual(identifiers[0],identifiers[1])

    async def test_concurrent_sender_is_fenced_and_cancellation_releases_claim(self):
        entered=asyncio.Event(); release=asyncio.Event()
        async def receiver(request):
            entered.set(); await release.wait()
            return httpx.Response(500)
        exporter=self.exporter(receiver)
        task=asyncio.create_task(exporter.drain()); await entered.wait()
        with self.assertRaises(Conflict): await exporter.drain()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        with self.store._connect() as db:
            self.assertIsNone(db.execute('SELECT claim FROM siem_delivery').fetchone()[0])

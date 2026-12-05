import asyncio
import json
from pathlib import Path
import tempfile
import unittest

import httpx

from platform_core.context_store import ContextStore, Principal
from platform_core.http_audit import HTTPAuditMiddleware, SecurityEvents, verified_actor
from platform_core.siem import AuditSIEM, DeliveryUnavailable


class HTTPAuditTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / 'audit.sqlite')
        SecurityEvents(self.store)

    def rows(self):
        with self.store._connect() as db:
            return [dict(row) for row in db.execute('SELECT * FROM security_events ORDER BY seq')]

    def client(self, app):
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=HTTPAuditMiddleware(app, self.store)),
                                   base_url='https://private.example')
        self.addAsyncCleanup(client.aclose)
        return client

    async def test_read_failures_verified_actor_and_minimized_metadata(self):
        statuses = iter([200, 401, 403, 404, 503])
        async def app(scope, receive, send):
            status = next(statuses)
            if status == 200: verified_actor(Principal('private-tenant', 'private-user'))
            await send({'type': 'http.response.start', 'status': status, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'Sensitive response'})
        client = self.client(app)
        for expected in (200, 401, 403, 404, 503):
            response = await client.get('/Sensitive/path?token=Sensitive', headers={
                'Authorization': 'Bearer Sensitive', 'X-User': 'Spoofed-user'})
            self.assertEqual(response.status_code, expected)
        rows = self.rows(); self.assertEqual(len(rows), 10)
        outcomes = rows[1::2]
        self.assertEqual([row['operation'] for row in outcomes], ['http.read', 'http.authentication_failed',
                         'http.access_denied', 'http.rejected', 'http.service_failed'])
        self.assertEqual(outcomes[0]['actor_id'], 'private-user')
        self.assertTrue(all(row['actor_id'] is None for row in outcomes[1:]))
        self.assertNotIn('Sensitive', json.dumps(rows)); self.assertNotIn('Spoofed', json.dumps(rows))
        for attempt, outcome in zip(rows[::2], outcomes):
            self.assertEqual(attempt['request_id'], outcome['request_id'])

    async def test_admission_failure_prevents_effect_and_response_failure_suppresses_payload(self):
        calls = []
        async def app(scope, receive, send):
            calls.append('effect')
            await send({'type': 'http.response.start', 'status': 200, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'Sensitive'})
        client = self.client(app)
        with self.store._connect() as db:
            db.execute("CREATE TRIGGER deny_audit BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT,'Sensitive failure'); END")
        response = await client.post('/effect')
        self.assertEqual(response.status_code, 503); self.assertEqual(calls, [])
        with self.store._connect() as db:
            db.execute('DROP TRIGGER deny_audit')
            db.execute("""CREATE TRIGGER deny_outcome BEFORE INSERT ON security_events
                WHEN NEW.operation!='http.admitted' BEGIN SELECT RAISE(ABORT,'Sensitive failure'); END""")
        response = await client.post('/effect')
        self.assertEqual(response.status_code, 503); self.assertEqual(calls, ['effect'])
        self.assertNotIn('Sensitive', response.text)
        self.assertEqual([row['operation'] for row in self.rows()], ['http.admitted'])

    async def test_parallel_identities_do_not_leak_and_cancellation_keeps_admission(self):
        entered = asyncio.Event(); release = asyncio.Event(); count = 0
        async def app(scope, receive, send):
            nonlocal count
            actor = 'first' if count == 0 else 'second'; count += 1
            verified_actor(Principal('tenant', actor))
            if count == 2: entered.set()
            await release.wait()
            await send({'type': 'http.response.start', 'status': 200, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'ok'})
        client = self.client(app)
        first = asyncio.create_task(client.get('/one')); second = asyncio.create_task(client.get('/two'))
        await entered.wait(); release.set(); await asyncio.gather(first, second)
        self.assertEqual({row['actor_id'] for row in self.rows() if row['operation']=='http.read'}, {'first', 'second'})
        entered.clear(); release.clear(); count = 1
        cancelled = asyncio.create_task(client.get('/cancel')); await entered.wait(); cancelled.cancel()
        with self.assertRaises(asyncio.CancelledError): await cancelled
        self.assertEqual(self.rows()[-1]['operation'], 'http.interrupted')
        self.assertEqual(self.rows()[-1]['outcome'], 'cancelled')

    async def test_security_stream_pseudonyms_rejected_ack_restart_and_binding(self):
        async def app(scope, receive, send):
            verified_actor(Principal('private-tenant', 'private-user'))
            await send({'type': 'http.response.start', 'status': 403, 'headers': []})
            await send({'type': 'http.response.body', 'body': b'Private response'})
        await self.client(app).get('/private')
        batches = []
        def receiver(request):
            events = json.loads(request.content)['events']; batches.append(events)
            for text in ('private-tenant', 'private-user', 'Private response'):
                self.assertNotIn(text, request.content.decode())
            return httpx.Response(200, json={'accepted_event_ids': [] if len(batches)==1 else [event['event_id'] for event in events]})
        def exporter(stream='security'):
            return AuditSIEM(self.store, 'security-receiver', 'https://siem.example/ingest', 'private-fixture-token',
                             b'k'*32, stream=stream, transport=httpx.MockTransport(receiver))
        with self.assertRaises(DeliveryUnavailable): await exporter().drain()
        self.assertEqual(await exporter().drain(), 2)
        self.assertEqual(batches[0], batches[1]); self.assertEqual(await exporter().drain(), 0)
        self.assertEqual(batches[-1][1]['alert']['category'], 'authorization')
        self.assertEqual(batches[-1][1]['method'], 'GET')
        self.assertEqual(batches[-1][1]['status'], 403)
        self.assertIsNone(batches[-1][0]['actor'])
        with self.assertRaises(ValueError): exporter('audit')

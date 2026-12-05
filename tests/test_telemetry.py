import asyncio
import json
import unittest
from unittest.mock import patch

import httpx
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from platform_core.connectors import GitHubConnector
from platform_core.telemetry import TelemetryMiddleware,configure,observed,shutdown,span,trace_headers


class TelemetryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.exporter=InMemorySpanExporter()
        with patch.dict('os.environ',{'OTEL_RESOURCE_ATTRIBUTES':'secret=must-not-export'}):
            self.provider=configure(self.exporter,batch=False)
        self.addCleanup(shutdown)

    async def test_parent_propagation_fixed_metadata_and_no_sensitive_capture(self):
        calls=[]
        def github(request):
            calls.append(request)
            return httpx.Response(201,json={'number':1})
        handler=GitHubConnector('owner/repo','fixture-sensitive-token',transport=httpx.MockTransport(github))
        async def app(scope,receive,send):
            await handler.execute({'operation':'create_issue','title':'Sensitive title','body':'Sensitive body'})
            await send({'type':'http.response.start','status':200,'headers':[]})
            await send({'type':'http.response.body','body':b'ok'})
        trace='1'*32
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=TelemetryMiddleware(app)),base_url='https://secret.example') as client:
            response=await client.get('/private-path?token=private',headers={'Authorization':'Bearer private',
                'traceparent':f'00-{trace}-'+('2'*16)+'-01','baggage':'secret=private'})
        self.assertEqual(response.status_code,200)
        spans=self.exporter.get_finished_spans()
        self.assertEqual({item.name for item in spans},{'http.request','connector.request'})
        self.assertTrue(all(item.context.trace_id==int(trace,16) for item in spans))
        self.assertTrue(calls[0].headers['traceparent'].startswith('00-'+trace+'-'))
        self.assertNotIn('baggage',calls[0].headers)
        recorded=json.dumps([{'name':item.name,'attributes':dict(item.attributes),'events':[str(event) for event in item.events],
            'resource':dict(item.resource.attributes)} for item in spans])
        for secret in ('Sensitive','private','secret.example','fixture-sensitive-token','must-not-export'):
            self.assertNotIn(secret,recorded)

    async def test_errors_and_cancellation_do_not_record_exception_text(self):
        @observed('task.run')
        async def fails(): raise RuntimeError('secret exception payload')
        with self.assertRaises(RuntimeError): await fails()
        @observed('model.complete')
        async def cancelled(): raise asyncio.CancelledError('secret cancellation')
        with self.assertRaises(asyncio.CancelledError): await cancelled()
        spans=self.exporter.get_finished_spans()
        self.assertEqual([item.attributes['uaip.outcome'] for item in spans],['failed','cancelled'])
        for item in spans:
            self.assertEqual(item.events,())
            self.assertIsNone(item.status.description)

    async def test_disabled_is_noop_and_operation_names_are_fixed(self):
        shutdown()
        with span('task.run') as current: self.assertIsNone(current)
        self.assertEqual(trace_headers(),{})
        with self.assertRaises(ValueError):
            with span('user-controlled-private-data'): pass

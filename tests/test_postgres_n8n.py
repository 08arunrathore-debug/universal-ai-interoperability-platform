"""Native signed ingress HTTP + SQL-shaped intent tests; no real n8n instance."""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore, Principal
from platform_core.postgres_n8n import create_postgres_n8n_app
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import VerifiedPeer, WorkloadRegistry
from test_postgres_execution_admission import AdmissionFixture


def signed(raw, key, timestamp=None):
    stamp = str(int(time.time()) if timestamp is None else timestamp)
    return {"Authorization": "Bearer fixture", "Content-Type": "application/json",
            "X-UAIP-Timestamp": stamp,
            "X-UAIP-Signature": hmac.new(key, stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()}


class N8nIngressTests(AdmissionFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # SQL-shaped fixture runs in the test thread; PG CI uses actual drivers.
        async def inline(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        p = patch("asyncio.to_thread", side_effect=inline)
        p.start()
        self.addCleanup(p.stop)
        execute = self.f.execute

        def dialect(sql, args=()):
            if sql == "SELECT pg_catalog.to_regnamespace(%s)":
                return self.f.db.execute("SELECT NULL")
            return execute(sql, args)
        self.f.execute = dialect
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = ContextStore(Path(tmp.name) / "audit.sqlite")
        self.registry = WorkloadRegistry(self.audit)
        uri = "spiffe://fixture.example/n8n"
        self.registry.provision("a"*64, uri, "t", self.w.user_id)
        self.peer = VerifiedPeer("a"*64, (uri,), time.time()-60, time.time()+600)
        issuer = "https://issuer.example"
        self.claims = {"active": True, "iss": issuer, "sub": "n8n", "aud": "n8n",
                       "scope": "platform.access task.submit task.read", "token_type": "Bearer",
                       "exp": time.time()+3600}
        claims = self.claims

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        self.verifier = TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture", client_secret="fixture", issuer=issuer, audience="n8n",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=Stream())))
        self.bindings = NativeServiceBindings({(issuer, "n8n"): self.w})
        self.key = b"a" * 32
        self.app = self.factory()

        async def adapter(scope, receive, send):
            await self.app({**scope, "uaip.verified_peer": self.peer}, receive, send)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),
                                        base_url="https://n8n.example")
        self.addAsyncCleanup(self.client.aclose)

    def factory(self, **overrides):
        options = dict(audit_store=self.audit, workloads=self.registry, service_principal=self.w,
                       project_id="p", agent_id="agent", capabilities=["text.generate"],
                       signing_key=self.key, max_tokens=32)
        options.update(overrides)
        return create_postgres_n8n_app(self.database, self.bindings, self.verifier, **options)

    async def send(self, raw=None, headers=None):
        if raw is None:
            raw = b'{"event_id":"event-1","objective":"review request"}'
        return await self.client.post("/n8n/events", content=raw,
                                      headers=signed(raw, self.key) if headers is None else headers)

    def count(self):
        return self.f.db.execute("SELECT count(*) FROM uai_persistence.task_intents").fetchone()[0]

    async def test_durable_replay_conflict_and_no_execution(self):
        first = await self.send()
        self.assertEqual(first.status_code, 202, first.text)
        result = first.json()
        self.assertEqual(result["intent_status"], "approval")
        self.assertFalse(result["execution_enabled"])
        self.assertEqual(first.headers["cache-control"], "no-store")
        self.assertEqual(result, (await self.send()).json())
        self.assertEqual(result, (await self.send(b'{"objective":"review request", "event_id":"event-1"}')).json())
        self.assertEqual((await self.send(b'{"event_id":"event-1","objective":"changed"}')).status_code, 409)
        self.assertEqual(self.count(), 1)
        task = self.intents.get(self.w, "p", result["task_id"])
        self.assertEqual((task["requester"], task["target_agent"], task["max_tokens"]),
                         (self.w.user_id, "agent", 32))
        self.assertFalse(task["executable"])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0], 0)
        self.assertNotIn("binding", result)
        self.registry.set_enabled("a"*64, False)
        self.assertEqual((await self.send()).status_code, 401)

    async def test_identity_and_signature_precede_parsing_and_database(self):
        raw = b'{"event_id":"event-1","objective":"review request"}'
        peer = self.peer
        self.peer = None
        self.assertEqual((await self.send(raw)).status_code, 401)
        self.peer = peer
        self.claims["sub"] = "wrong"
        self.assertEqual((await self.send(raw)).status_code, 403)
        self.claims["sub"] = "n8n"
        self.claims["scope"] = "platform.access task.submit"
        self.assertEqual((await self.send(raw)).status_code, 403)
        self.claims["scope"] = "platform.access task.submit task.read"
        # Freeze only the ingress clock: crossing a wall-clock second
        # between signing and verification can make a +301s fixture valid.
        now = int(time.time())
        with patch("platform_core.postgres_n8n.time", wraps=time) as clock:
            clock.time.return_value = now
            cases = (
                ("wrong key", signed(raw, b"b"*32, now)),
                ("expired", signed(raw, self.key, now-301)),
                ("too far in future", signed(raw, self.key, now+301)),
                ("changed bytes", signed(raw+b" ", self.key, now)),
            )
            for label, headers in cases:
                with self.subTest(case=label):
                    self.assertEqual((await self.send(raw, headers)).status_code, 401)
                    self.assertEqual(self.count(), 0)
        headers = signed(raw, self.key)
        headers = list(headers.items()) + [("X-UAIP-Timestamp", headers["X-UAIP-Timestamp"])]
        self.assertEqual((await self.send(raw, headers)).status_code, 401)
        self.assertEqual(self.count(), 0)

    async def test_signature_window_exact_boundaries(self):
        raw = b'{"event_id":"window","objective":"review request"}'
        now = int(time.time())
        with patch("platform_core.postgres_n8n.time", wraps=time) as clock:
            clock.time.return_value = now
            for delta in (-301, 301):
                with self.subTest(delta=delta):
                    response = await self.send(raw, signed(raw, self.key, now+delta))
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(self.count(), 0)
            receipts = []
            for delta in (-300, 300):
                with self.subTest(delta=delta):
                    response = await self.send(raw, signed(raw, self.key, now+delta))
                    self.assertEqual(response.status_code, 202)
                    receipts.append(response.json())
            self.assertEqual(receipts[0], receipts[1])
            self.assertEqual(self.count(), 1)

    async def test_rejects_invalid_payloads_and_native_policy(self):
        for raw in (b'{"event_id":"one","event_id":"two","objective":"review"}',
                    b'{"event_id":"one","objective":"review","agent_id":"other"}',
                    b'{"event_id":"one","objective":42}', b'{"event_id":" bad","objective":"review"}',
                    b'{"event_id":"one","objective":"\\ud800"}', b'\xff',
                    b'{"event_id":"one","objective":"\\u0000"}'):
            self.assertEqual((await self.send(raw)).status_code, 422, raw)
        self.assertEqual((await self.send(b"x"*65537)).status_code, 413)
        raw = json.dumps({"event_id":"secret", "objective":"-----BEGIN PRIVATE KEY-----"}).encode()
        self.assertEqual((await self.send(raw)).status_code, 404)
        self.assertEqual(self.count(), 0)
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id='p' AND user_id='worker'")
        self.f.db.commit()
        self.assertEqual((await self.send()).status_code, 404)
        self.assertEqual(self.count(), 0)

    async def test_factory_fails_closed(self):
        for changes in ({"signing_key": b"short"}, {"service_principal": Principal("t","other")},
                        {"max_tokens": True}, {"capabilities": ["invalid"]}):
            with self.assertRaises(ValueError):
                self.factory(**changes)

    async def test_round_trip_native_broker_fixture(self):
        """Run the same fixture with SQL-shaped roles before the real-PG gate."""
        from native_n8n_fixture import verify_native_n8n
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.external_action_requests(tenant_id,project_id,action_id,requester,request_key,kind,
                destination,config_digest,payload,binding,created_at,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_decisions(tenant_id,project_id,action_id,reviewer,worker,binding,
                approved,decided_at,expires_at,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_claims(tenant_id,project_id,action_id,claim_id,worker,binding,approved,
                claimed_at,deadline,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_outcomes(tenant_id,project_id,action_id,claim_id,status,actor,result,
                recorded_at,binding,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.external_action_reconciliations(tenant_id,project_id,action_id,actor,outcome_status,
                finding,evidence,recorded_at,binding,PRIMARY KEY(tenant_id,project_id,action_id));
            CREATE TABLE uai_persistence.connector_credentials(tenant_id,project_id,binding_id,action_kind,connector,
                destination,provider_id,reference,material_version,revision,enabled,PRIMARY KEY(tenant_id,project_id,binding_id),
                UNIQUE(tenant_id,project_id,action_kind));
            CREATE TABLE uai_persistence.connector_credential_uses(tenant_id,project_id,action_id,claim_id,binding_id,
                binding_revision,material_version,authorized_at,expires_at,PRIMARY KEY(tenant_id,project_id,action_id));
        """)
        async def inline(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        self.claims["sub"] = "worker"
        with patch("platform_core.postgres_approved_actions._db_call", side_effect=inline), \
                patch("platform_core.postgres_credential_broker._db_call", side_effect=inline), \
                patch("platform_core.postgres_approved_actions._time", side_effect=lambda _: time.time()), \
                patch("platform_core.postgres_credential_broker._time", side_effect=lambda _: time.time()), \
                patch("platform_core.postgres_credential_broker.SchemaMigrator._ledger", return_value=18):
            await verify_native_n8n(self, self.database, {"intent":self.database, "broker":self.database},
                self.a, self.r, self.w, "p", "https://issuer.example", self.verifier,
                self.audit, self.registry, self.peer)


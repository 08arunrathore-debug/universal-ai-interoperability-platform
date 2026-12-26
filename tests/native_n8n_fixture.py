"""Required disposable native n8n round trip; n8n transport is a test double."""
import hashlib
import hmac
import json
import time

import httpx

from platform_core.context_store import AccessDenied, Conflict
from platform_core.credential_broker import CredentialMaterial
from platform_core.postgres_approved_actions import ExternalActionUnavailable
from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, PostgresBrokeredActions, brokered_binding
from platform_core.postgres_n8n import create_postgres_n8n_app
from platform_core.postgres_task_intents import PostgresTaskIntentStore
from platform_core.postgres_workload_api import NativeServiceBindings


async def verify_native_n8n(test, database, roles, writer, reviewer, worker,
                            project, issuer, verifier, audit, registry, peer):
    key = b"n" * 32
    app = create_postgres_n8n_app(roles["intent"], NativeServiceBindings({(issuer, "worker"): worker}),
        verifier, audit_store=audit, workloads=registry, service_principal=worker,
        project_id=project, agent_id="agent", capabilities=["text.generate"],
        signing_key=key, max_tokens=32)

    async def tls(scope, receive, send):
        await app({**scope, "uaip.verified_peer": peer}, receive, send)

    class Provider:
        calls = 0

        def validate_reference(self, reference):
            if reference != "uaip/n8n-fixture":
                raise ValueError("unexpected fixture reference")

        async def read(self, reference):
            self.validate_reference(reference)
            self.calls += 1
            return CredentialMaterial("fixture-n8n-header-token", 1)

    provider = Provider()
    providers = {"fixture": provider}
    destination = "https://n8n.example/webhook/native-fixture"
    descriptor = ConnectorCredentialAdmin(database, providers).provision(
        worker.tenant_id, project, "n8n-fixture", "n8n.send", "n8n", destination,
        "fixture", "uaip/n8n-fixture", material_version=1)
    receipts = []
    effects = []
    lose_ack = False

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=tls),
            base_url="https://hub.example") as client:
        async def inbound(event, *, signing_key=key):
            raw = json.dumps(event, separators=(",", ":")).encode()
            stamp = str(int(time.time()))
            signature = hmac.new(signing_key, stamp.encode()+b"."+raw, hashlib.sha256).hexdigest()
            return await client.post("/n8n/events", content=raw, headers={
                "Content-Type": "application/json", "Authorization": "Bearer fixture",
                "X-UAIP-Timestamp": stamp, "X-UAIP-Signature": signature})

        async def webhook(request):
            test.assertEqual((request.method, str(request.url)), ("POST", destination))
            test.assertEqual(request.headers["authorization"], "Bearer fixture-n8n-header-token")
            event = json.loads(request.content)
            test.assertEqual(request.headers["idempotency-key"], event["event_id"])
            effects.append(event["event_id"])
            response = await inbound({"event_id": event["event_id"], "objective": event["data"]["objective"]})
            test.assertEqual(response.status_code, 202, response.text)
            receipt = response.json()
            test.assertEqual(receipt["intent_status"], "approval")
            test.assertFalse(receipt["execution_enabled"])
            receipts.append(receipt)
            if lose_ack:
                raise httpx.ReadTimeout("synthetic lost acknowledgement")
            return httpx.Response(202, json={"accepted": True, "event_id": receipt["event_id"]})

        broker = PostgresBrokeredActions(roles["broker"], {(worker.tenant_id, project, "n8n.send"):
            brokered_binding(descriptor, transport=httpx.MockTransport(webhook))}, providers)
        payload = {"event_id": "native-n8n-roundtrip", "data": {"objective": "Synthetic workflow request"}}

        def prepare(request_key):
            action = broker.submit(writer, project, "n8n.send", payload, request_key)["action_id"]
            binding = broker.preview(reviewer, project, action, worker.user_id)["approval_binding"]
            return action, binding

        first, approval = prepare("native-n8n-send")
        with test.assertRaises(AccessDenied):
            await broker.run(worker, project, first, approval_binding=approval)
        test.assertEqual((provider.calls, effects), (0, []))
        broker.decide(reviewer, project, first, worker.user_id, approval_binding=approval, approved=True)
        delivered = await broker.run(worker, project, first, approval_binding=approval)
        test.assertEqual(delivered["status"], "completed")
        test.assertEqual(delivered["result"], {"accepted": True, "event_id": payload["event_id"],
                                               "trust_level": "untrusted"})
        with test.assertRaises(Conflict):
            await broker.run(worker, project, first, approval_binding=approval)
        test.assertEqual(provider.calls, 1)

        # A separate independently approved delivery may replay the event, but
        # losing its acknowledgement never authorizes retrying the action.
        second, approval = prepare("native-n8n-replay")
        broker.decide(reviewer, project, second, worker.user_id, approval_binding=approval, approved=True)
        lose_ack = True
        with test.assertRaises(ExternalActionUnavailable):
            await broker.run(worker, project, second, approval_binding=approval)
        with test.assertRaises(Conflict):
            await broker.run(worker, project, second, approval_binding=approval)
        test.assertEqual(effects, [payload["event_id"]]*2)
        test.assertEqual(receipts[0], receipts[1])
        test.assertEqual(provider.calls, 2)
        task = PostgresTaskIntentStore(roles["intent"]).get(worker, project, receipts[0]["task_id"])
        test.assertEqual(task["status"], "approval")
        test.assertFalse(task["executable"])
        test.assertEqual(task["requester"], worker.user_id)
        test.assertEqual((await inbound({"event_id": payload["event_id"], "objective": "changed"})).status_code,409)
        test.assertEqual((await inbound({"event_id": "bad-signature", "objective": "fixture"},
                                        signing_key=b"x"*32)).status_code,401)
        with database.transaction(read_only=True) as conn:
            scope = (worker.tenant_id, project)
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.task_intents
                WHERE tenant_id=%s AND project_id=%s AND request_key=%s""",
                (*scope, "n8n:"+payload["event_id"])).fetchone()[0], 1)
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_claims
                WHERE tenant_id=%s AND project_id=%s AND task_id=%s""",
                (*scope, task["task_id"])).fetchone()[0], 0)
            test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.connector_credential_uses
                WHERE tenant_id=%s AND project_id=%s AND binding_id='n8n-fixture'""", scope).fetchone()[0], 2)

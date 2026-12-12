"""Fixture round-trip of the acceptance harness, not an n8n engine test."""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import time
import unittest

import httpx

from platform_core.n8n_acceptance import prepare, inbound_app, probe


class N8nAcceptanceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = prepare(Path(tmp.name) / "run")
        self.cfg = json.loads((self.root / "private.json").read_text())
        self.graph = json.loads((self.root / "workflow.json").read_text())

    def test_private_config_and_credential_free_workflow(self):
        self.assertEqual(self.root.stat().st_mode & 0o777, 0o700)
        for file in ("private.json", "workflow.json", "acceptance.sqlite"):
            self.assertEqual((self.root / file).stat().st_mode & 0o777, 0o600)
        serialized = json.dumps(self.graph)
        self.assertNotIn(self.cfg["header_token"], serialized)
        self.assertNotIn(self.cfg["hmac_secret"], serialized)
        self.assertFalse(self.graph["active"])
        self.assertEqual([n["type"].split(".")[-1] for n in self.graph["nodes"]],
                         ["webhook", "code", "crypto", "httpRequest", "respondToWebhook"])
        self.assertEqual(self.graph["nodes"][0]["parameters"]["authentication"], "headerAuth")
        self.assertEqual(self.graph["nodes"][2]["typeVersion"], 2)
        self.assertEqual(self.graph["nodes"][3]["parameters"]["url"], "http://127.0.0.1:8766/n8n/events")
        self.assertTrue(all(not node["retryOnFail"] for node in self.graph["nodes"]))
        with self.assertRaises(FileExistsError):
            prepare(self.root)
        with self.assertRaises(ValueError):
            prepare(self.root.parent / "bad", hub_port=5678, n8n_port=5678)

    async def test_roundtrip_replay_negative_and_revocation(self):
        calls, statuses = [], []
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=inbound_app(self.root)),
                                     base_url="http://127.0.0.1:8766") as hub:
            async def fixture(request):
                calls.append(request)
                if request.headers["authorization"] != "Bearer " + self.cfg["header_token"]:
                    statuses.append(401)
                    return httpx.Response(401)
                payload = json.loads(request.content)
                raw = json.dumps({"event_id": payload["event_id"], "objective": payload["data"]["objective"]},
                                 separators=(",", ":")).encode()
                timestamp = str(int(time.time()))
                sig = hmac.new(self.cfg["hmac_secret"].encode(), timestamp.encode()+b"."+raw,
                               hashlib.sha256).hexdigest()
                response = await hub.post("/n8n/events", content=raw, headers={
                    "X-UAIP-Timestamp": timestamp, "X-UAIP-Signature": sig})
                statuses.append(response.status_code)
                if response.status_code != 202:
                    return httpx.Response(response.status_code)
                return httpx.Response(200, json={"accepted": response.json()["status"] == "approval",
                                                 "event_id": payload["event_id"]})
            result = await probe(self.root, transport=httpx.MockTransport(fixture))
            self.assertEqual(statuses, [202, 202, 409, 401, 403])
            self.assertTrue(result["roundtrip_evidence_passed"])
            self.assertFalse(result["real_n8n_product_verified"])
            self.assertEqual(result["durable_tasks"], 1)
            self.assertEqual(len(calls), 5)
            self.assertTrue(all(str(r.url) == "http://127.0.0.1:5678/webhook/uaip-acceptance-" + self.cfg["run_id"] for r in calls))
            with self.assertRaises(ValueError):
                await probe(self.root, transport=httpx.MockTransport(fixture))
            self.assertEqual(len(calls), 5)
        raw = (self.root / "acceptance.sqlite").read_bytes()
        self.assertNotIn(self.cfg["header_token"].encode(), raw)
        self.assertNotIn(self.cfg["hmac_secret"].encode(), raw)

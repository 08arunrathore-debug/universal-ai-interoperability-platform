import asyncio
import json
from pathlib import Path
import tempfile
import unittest

import httpx

from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.credential_broker import CredentialBroker, CredentialMaterial, CredentialUnavailable
from platform_core.claude_proposal_worker import ACTION_KIND, API_VERSION, ENDPOINT, ProposalTarget, proposal_handler


class Provider:
    def __init__(self):
        self.calls = []
        self.secret = "fixture-provider-credential-123"
        self.callback = None

    async def read(self, reference):
        self.calls.append(reference)
        if self.callback:
            self.callback()
        return CredentialMaterial(self.secret, 1)


class ClaudeProposalTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = ContextStore(Path(temp.name) / "actions.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.provision_project("tenant", "other")
        self.user = Principal("tenant", "writer")
        for project in ("project", "other"):
            self.store.set_membership("tenant", project, "writer", "writer")
        self.provider = Provider()
        self.broker = CredentialBroker(self.store, {"private": self.provider})
        self.broker.provision("tenant", "project", "provider", ACTION_KIND, "private", "proposal-key")
        self.target = ProposalTarget("fixture-coding-model", 512)
        self.payload = {"model": self.target.model, "max_output_tokens": 256,
                        "objective": "Propose a patch", "context": "Synthetic source"}
        self.requests = []
        self.response = self.completed()
        self.transport = httpx.MockTransport(self.respond)
        self.handler = proposal_handler(self.broker, "provider", self.target, transport=self.transport)
        self.actions = ApprovedActions(self.store, {("tenant", "project", ACTION_KIND): self.handler})

    def completed(self):
        return {"id": "msg_fixture", "model": self.target.model, "type": "message",
                "role": "assistant", "stop_reason": "end_turn", "stop_sequence": None,
                "content": [{"type": "thinking", "thinking": "not persisted"},
                            {"type": "text", "text": "Proposed patch"}],
                "usage": {"input_tokens": 20, "output_tokens": 10,
                          "cache_creation_input_tokens": 3, "cache_read_input_tokens": 7}}

    def respond(self, request):
        self.requests.append(request)
        return httpx.Response(200, json=self.response)

    def submit(self, key="request", payload=None):
        return self.actions.submit(self.user, "project", ACTION_KIND,
                                   self.payload if payload is None else payload, key)

    async def execute(self, key="request"):
        action = self.submit(key)
        self.actions.decide(self.user, "project", action["action_id"], True, expected_revision=1)
        return await self.actions.run(self.user, "project", action["action_id"], expected_revision=2)

    async def test_approved_fixed_destination_and_durable_untrusted_result(self):
        submitted = self.submit()
        with self.assertRaises(Conflict):
            await self.actions.run(self.user, "project", submitted["action_id"], expected_revision=1)
        with self.assertRaises(AccessDenied):
            await self.handler.execute(self.payload)
        self.assertEqual(self.provider.calls, [])
        result = await self.execute()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["result"]["usage"]["total_tokens"], 40)
        self.assertEqual(result["result"]["trust_level"], "untrusted")
        self.assertEqual(result["result"]["text"], "Proposed patch")
        self.assertEqual(len(self.requests), 1)
        req = self.requests[0]
        body = json.loads(req.content)
        self.assertEqual(str(req.url), ENDPOINT)
        self.assertEqual(req.headers["authorization"], "Bearer " + self.provider.secret)
        self.assertEqual(req.headers["anthropic-version"], API_VERSION)
        self.assertEqual(set(body), {"model", "max_tokens", "system", "messages", "stream"})
        self.assertNotIn("tools", body)
        self.assertEqual(result["result"]["usage"]["prompt_tokens"], 30)
        self.assertEqual(result["result"]["usage"]["cache_read_input_tokens"], 7)
        self.assertEqual(json.loads(body["messages"][0]["content"])["context"], "Synthetic source")
        self.assertFalse(body["stream"])
        self.assertEqual(body["max_tokens"], 256)
        self.assertEqual(body["model"], self.payload["model"])
        self.assertNotIn(self.provider.secret, req.content.decode())
        with self.assertRaises(Conflict):
            await self.actions.run(self.user, "project", submitted["action_id"], expected_revision=2)
        self.assertEqual(len(self.requests), 1)
        raw = Path(self.store.path).read_bytes()
        self.assertNotIn(self.provider.secret.encode(), raw)
        self.assertNotIn(b"not persisted", raw)

    async def test_payload_limits_and_project_binding(self):
        for changes in ({"model": "different"}, {"max_output_tokens": 513},
                        {"max_output_tokens": True}, {"context": "x" * 16385},
                        {"endpoint": "https://other.example"}, {"tools": []}):
            with self.assertRaises(ValueError):
                self.submit(payload={**self.payload, **changes})
        with self.assertRaises(ValueError):
            self.actions.submit(self.user, "other", ACTION_KIND, self.payload, "other")
        self.assertEqual(self.provider.calls, [])
        self.assertEqual(self.requests, [])

    async def test_rejects_unsafe_or_incomplete_response_without_retry(self):
        variants = [
            {"stop_reason": "max_tokens"}, {"stop_reason": "refusal"}, {"stop_reason": "pause_turn"},
            {"model": "other-model"}, {"role": "user"},
            {"content": [{"type": "tool_use", "name": "shell"}]},
            {"content": [{"type": "thinking", "thinking": "no answer"}]},
            {"usage": {"input_tokens": 1, "output_tokens": 257}},
            {"usage": {"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": True}},
            {"usage": {"input_tokens": 1, "output_tokens": 1, "server_tool_use": {"web_search_requests": 1}}},
            {"content": [{"type": "text", "text": self.provider.secret}]},
        ]
        for index, changes in enumerate(variants):
            self.response = {**self.completed(), **changes}
            with self.assertRaises(CredentialUnavailable) as error:
                await self.execute("invalid-" + str(index))
            self.assertNotIn(self.provider.secret, str(error.exception))
            self.assertEqual(self.submit("invalid-" + str(index))["status"], "unknown")
        self.assertEqual(len(self.requests), len(variants))

    async def test_rotation_before_request_blocks_provider_call(self):
        self.provider.callback = lambda: self.broker.rotate("tenant", "project", "provider",
            reference="new-key", enabled=False, expected_revision=1)
        with self.assertRaises(AccessDenied):
            await self.execute()
        self.assertEqual(self.requests, [])
        self.assertEqual(self.submit()["status"], "unknown")

    async def test_cancellation_marks_unknown(self):
        started = asyncio.Event()
        async def wait(request):
            self.requests.append(request)
            started.set()
            await asyncio.Event().wait()
        handler = proposal_handler(self.broker, "provider", self.target,
                                   transport=httpx.MockTransport(wait))
        self.actions = ApprovedActions(self.store, {("tenant", "project", ACTION_KIND): handler})
        task = asyncio.create_task(self.execute())
        await asyncio.wait_for(started.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.submit()["status"], "unknown")
        self.assertEqual(len(self.requests), 1)

    async def test_http_errors_redirects_and_duplicate_json_fail_closed(self):
        responses = [
            httpx.Response(302, headers={"Location": "https://other.example/"}),
            httpx.Response(429, json={"error": "rate limited"}),
            httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"bad"),
            httpx.Response(200, headers={"Content-Type": "application/json"},
                           content=b'{"type":"message","type":"message"}'),
            httpx.Response(200, headers={"Content-Type": "application/json"}, content=b"x" * 1048577),
        ]
        for index, response in enumerate(responses):
            def respond(request):
                self.requests.append(request)
                return response
            handler = proposal_handler(self.broker, "provider", self.target,
                                       transport=httpx.MockTransport(respond))
            self.actions = ApprovedActions(self.store, {("tenant", "project", ACTION_KIND): handler})
            key = "http-" + str(index)
            with self.assertRaises(CredentialUnavailable):
                await self.execute(key)
            self.assertEqual(self.submit(key)["status"], "unknown")
        self.assertEqual(len(self.requests), len(responses))
        self.assertTrue(all(str(request.url) == ENDPOINT for request in self.requests))

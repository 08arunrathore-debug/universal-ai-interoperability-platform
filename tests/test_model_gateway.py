import asyncio
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

from platform_core.content_policy import ContentRejected
from platform_core.dlp_policy import ProjectDLP
from platform_core.context_store import AccessDenied, ContextStore, NotFound, Principal
from platform_core.model_gateway import GatewayUnavailable, LiteLLMLocalClient, LocalModelTarget, ModelGateway, ModelRegistry


class FakeClient:
    def __init__(self):
        self.calls = []
        self.callback = None
        self.result = {"text":"A bounded local response", "usage":{"prompt_tokens":12, "completion_tokens":5}}
    async def complete(self, target, messages, max_tokens):
        self.calls.append((target, messages, max_tokens))
        if self.callback: self.callback()
        return self.result


class ModelGatewayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "models.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.store.set_membership("tenant", "project", "reader", "viewer")
        self.writer, self.reader = Principal("tenant", "writer"), Principal("tenant", "reader")
        self.registry = ModelRegistry(self.store)
        self.target = LocalModelTarget("llama3.2:latest", "a" * 64, 512)
        self.registry.provision("tenant", "project", "local-model", self.target)
        self.client = FakeClient()
        self.gateway = ModelGateway(self.registry, client=self.client)
        self.messages = [{"role":"user", "content":"Explain a project decision"}]

    async def test_completion_metadata_and_inventory_are_project_scoped(self):
        result = await self.gateway.complete(self.writer, "project", "local-model", self.messages, max_tokens=16)
        self.assertEqual(result["text"], self.client.result["text"])
        self.assertEqual(result["usage"], self.client.result["usage"])
        self.assertEqual(result["billing_status"], "not_accounted")
        self.assertEqual(result["trust_level"], "untrusted")
        events = self.store.audit_list(self.writer, "project")["items"]
        self.assertEqual(events[0]["resource_id"], result["completion_id"])
        self.assertNotIn("content", str(events))
        self.assertEqual(self.registry.list(self.reader, "project")["items"][0]["model_id"], "local-model")
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "writer", "writer")
        other = Principal("other", "writer")
        self.assertEqual(self.registry.list(other, "project")["items"], [])
        with self.assertRaises(NotFound): await self.gateway.complete(other, "project", "local-model", self.messages)

    async def test_viewers_revocation_and_disabled_deployments_deny_generation(self):
        with self.assertRaises(AccessDenied):
            await self.gateway.complete(self.reader, "project", "local-model", self.messages)
        self.assertEqual(self.client.calls, [])
        self.client.callback = lambda: self.store.set_membership("tenant", "project", "writer", None)
        with self.assertRaises(AccessDenied):
            await self.gateway.complete(self.writer, "project", "local-model", self.messages)
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.assertEqual(self.store.audit_list(self.writer, "project")["items"], [])
        self.client.callback = lambda: self.registry.set_enabled("tenant", "project", "local-model", False)
        with self.assertRaises(NotFound):
            await self.gateway.complete(self.writer, "project", "local-model", self.messages)
        with self.assertRaises(NotFound):
            await self.gateway.complete(self.writer, "project", "local-model", self.messages)

    async def test_input_and_deployment_bounds_reject_unapproved_parameters(self):
        for messages in ([], [{"role":"system","content":"bad"}],
                         [{"role":"user","content":"ok","api_base":"https://evil.example"}],
                         [{"role":"user","content":"x" * 32769}]):
            with self.assertRaises(ValueError):
                await self.gateway.complete(self.writer, "project", "local-model", messages)
        for tokens in (True, 0, 513):
            with self.assertRaises(ValueError):
                await self.gateway.complete(self.writer, "project", "local-model", self.messages, max_tokens=tokens)
        with self.assertRaises(ContentRejected):
            await self.gateway.complete(self.writer, "project", "local-model", [{"role":"user", "content":"ghp_" + "A" * 36}])
        self.assertEqual(self.client.calls, [])

    async def test_invalid_or_secret_responses_do_not_emit_success_events(self):
        for result in ({"text":""}, {"text":"ghp_" + "A" * 36}, {"text":"\x00" * 100000},
                       {"text":"ok", "usage":{"prompt_tokens":True, "completion_tokens":1}}):
            self.client.result = result
            with self.assertRaises(GatewayUnavailable):
                await self.gateway.complete(self.writer, "project", "local-model", self.messages)
        self.assertEqual(self.store.audit_list(self.writer, "project")["items"], [])

    async def test_identifier_collision_exhaustion_fails_closed(self):
        collision=UUID("abcdefab-0014-4123-8123-1abcdefabcde")
        with patch("platform_core.model_gateway.uuid4",return_value=collision) as identifiers:
            with self.assertRaisesRegex(GatewayUnavailable,"identifier generation"):
                await self.gateway.complete(self.writer,"project","local-model",self.messages)
        self.assertEqual(identifiers.call_count,16)
        self.assertEqual(len(self.client.calls),1)
        self.assertEqual(self.store.audit_list(self.writer,"project")["items"],[])

    async def test_strict_dlp_still_rejects_model_personal_data(self):
        ProjectDLP(self.store).configure("tenant","project",personal_data=True,expected_revision=0)
        self.client.result={"text":"123-45-6789","usage":None}
        with self.assertRaises(ContentRejected):
            await self.gateway.complete(self.writer,"project","local-model",self.messages)
        self.assertFalse(any(event["operation"]=="model.complete" for event in
            self.store.audit_list(self.writer,"project")["items"]))

    async def test_cancellation_does_not_report_success(self):
        started = asyncio.Event()
        class WaitingClient:
            async def complete(self, *args):
                started.set()
                await asyncio.Event().wait()
        gateway = ModelGateway(self.registry, client=WaitingClient())
        task = asyncio.create_task(gateway.complete(self.writer, "project", "local-model", self.messages))
        await started.wait()
        with self.assertRaises(GatewayUnavailable):
            await gateway.complete(self.writer, "project", "local-model", self.messages)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(self.store.audit_list(self.writer, "project")["items"], [])

    def test_deployments_require_explicit_local_model_and_digest(self):
        for model, digest, tokens in (("llama3.2", "a" * 64, 512), ("https://evil/model:latest", "a" * 64, 512),
                                      ("llama3.2:latest", "unverified", 512), ("llama3.2:latest", "a" * 64, True)):
            with self.assertRaises(ValueError): LocalModelTarget(model, digest, tokens)

    async def test_worker_does_not_inherit_provider_keys_and_caps_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            worker = directory / "local_completion_worker.py"
            worker.write_text('import os,sys,json\nassert "OPENAI_API_KEY" not in os.environ\njson.load(sys.stdin)\nprint(json.dumps({"text":"ok", "usage":None}))\n')
            with patch("platform_core.model_gateway.__file__", str(directory / "gateway.py")), patch.dict(os.environ, {"OPENAI_API_KEY":"synthetic-test-sentinel"}):
                result = await LiteLLMLocalClient().complete(self.target, self.messages, 16)
                self.assertEqual(result["text"], "ok")
                worker.write_text('import sys\nsys.stdout.write("x" * 600000)\nsys.stdout.flush()\n')
                with self.assertRaises(GatewayUnavailable):
                    await LiteLLMLocalClient().complete(self.target, self.messages, 16)

    async def test_cancelled_worker_is_reaped(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            pid_file = directory / "pid"
            (directory / "local_completion_worker.py").write_text(
                f'import os,time\nfrom pathlib import Path\nPath({str(pid_file)!r}).write_text(str(os.getpid()))\ntime.sleep(60)\n')
            with patch("platform_core.model_gateway.__file__", str(directory / "gateway.py")):
                task = asyncio.create_task(LiteLLMLocalClient().complete(self.target, self.messages, 16))
                try:
                    async with asyncio.timeout(5):
                        while not pid_file.exists(): await asyncio.sleep(.02)
                    pid = int(pid_file.read_text())
                finally:
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError): await task
                with self.assertRaises(ProcessLookupError): os.kill(pid, 0)

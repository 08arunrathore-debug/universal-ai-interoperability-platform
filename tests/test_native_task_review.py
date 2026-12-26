"""Human task-review HTTP boundary on SQL-shaped native intent/attempt stores."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore
from platform_core.native_task_review import _JS, _HTML, _detail
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_task_api import create_postgres_task_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from test_postgres_execution_attempts import AttemptFixture


class TaskReviewTests(AttemptFixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def inline(fn, *args, **kwargs):
            return fn(*args, **kwargs)
        patcher = patch("asyncio.to_thread", side_effect=inline)
        patcher.start()
        self.addCleanup(patcher.stop)
        execute = self.f.execute

        def dialect(sql, args=()):
            if sql == "SELECT pg_catalog.to_regnamespace(%s)":
                return self.f.db.execute("SELECT NULL")
            return execute(sql, args)
        self.f.execute = dialect
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        audit = ContextStore(Path(tmp.name) / "audit.sqlite")
        issuer = "https://issuer.example"
        self.claims = {"active": True, "iss": issuer, "sub": "reviewer", "aud": "task",
                       "scope": "platform.access task.read task.approve", "token_type": "Bearer",
                       "exp": time.time()+3600}
        claims = self.claims

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()

        verifier = TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture", client_secret="fixture", issuer=issuer, audience="task",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda _: httpx.Response(200, stream=Stream())))
        roles = []
        for name in ("intent", "admission", "attempt", "dispatch"):
            db = PostgresDatabase(PostgresTarget("db", name), lambda: None)
            db.transaction = self.f.transaction
            roles.append(db)
        bindings = NativeHumanBindings({(issuer,"reviewer"): self.r, (issuer,"writer"): self.a})
        app = create_postgres_task_app(*roles, bindings, verifier, audit_store=audit, browser_port=8770)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                       base_url="https://127.0.0.1:8770")
        self.addAsyncCleanup(self.client.aclose)
        self.root = "/v1/task-review/projects/p/tasks"
        self.headers = {"Authorization": "Bearer fixture"}
        self.origin = self.headers | {"Origin": "https://127.0.0.1:8770"}
        self.pending = self.task("review-pending", approved=False)
        self.record = self.intents.get(self.a, "p", self.pending)
        self.body = {"approved": True, "consent": True, "expected_revision": 1,
                     "binding": self.record["binding"]}

    async def request(self, method, path, status, *, body=None, headers=None):
        response = await self.client.request(method, path, json=body,
            headers=self.headers if headers is None else headers)
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response

    async def test_assets_scope_and_origin(self):
        for asset in ("/task-review", "/task-review-assets/review.js", "/task-review-assets/review.css"):
            response = await self.request("GET", asset, 200, headers={})
            self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
        await self.request("GET", self.root, 401, headers={})
        await self.request("GET", self.root, 403, headers=self.headers | {"Host": "other.example"})
        await self.request("GET", self.root, 403, headers=self.headers | {"Sec-Fetch-Site": "cross-site"})
        await self.request("GET", self.root, 403, headers=self.headers | {"Origin": "https://other.example"})
        self.claims["scope"] = "platform.access task.approve"
        await self.request("GET", self.root, 403)

    async def test_paged_review_and_exact_consent(self):
        response = (await self.request("GET", self.root+"?limit=1", 200)).json()
        self.assertEqual(len(response["items"]), 1)
        self.assertNotIn("objective", response["items"][0])
        self.assertNotIn("binding", response["items"][0])
        later = (await self.request("GET", self.root+"?limit=1&after="+response["next_cursor"], 200)).json()
        self.assertNotEqual(later["items"][0]["task_id"], response["items"][0]["task_id"])
        item = self.root+"/"+self.pending
        self.assertEqual((await self.request("GET", item, 200)).json(), _detail(self.record))
        self.assertEqual((await self.request("GET", item+"/events", 200)).json()[0]["status"], "approval")
        await self.request("POST", item+"/decision", 403, body=self.body)
        for changes in ({"consent":False},{"consent":"true"},{"expected_revision":"1"},
                        {"approved":"true"},{"binding":"wrong"},{"unknown":"field"}):
            await self.request("POST", item+"/decision", 422, body=self.body|changes, headers=self.origin)
        await self.request("POST", item+"/decision", 409,
                           body=self.body|{"binding":"sha256:"+"a"*64}, headers=self.origin)
        self.claims["sub"]="writer"
        await self.request("POST", item+"/decision", 404, body=self.body, headers=self.origin)
        self.claims["sub"]="reviewer"
        self.claims["scope"]="platform.access task.read"
        await self.request("POST", item+"/decision", 403, body=self.body, headers=self.origin)
        self.claims["scope"]="platform.access task.read task.approve"
        self.assertEqual((await self.request("POST", item+"/decision", 200, body=self.body,
                                              headers=self.origin)).json(),
                         {"task_id":self.pending,"status":"approved","revision":2})
        await self.request("POST", item+"/decision", 409, body=self.body, headers=self.origin)
        await self.request("POST", item+"/admission/approve", 404, body={}, headers=self.origin)
        await self.request("POST", item+"/dispatch/run", 404, body={}, headers=self.origin)
        self.assertFalse(self.intents.get(self.a,"p",self.pending)["executable"])

    async def test_rejection_and_completed_result_projection(self):
        item = self.root+"/"+self.pending
        result = (await self.request("POST", item+"/decision", 200,
                    headers=self.origin, body=self.body|{"approved":False})).json()
        self.assertEqual(result["status"], "cancelled")
        await self.request("GET", item+"/execution", 404)
        self.finish(self.start(), result="<script>synthetic</script>")
        result = (await self.request("GET", self.root+"/"+self.ident+"/execution", 200)).json()
        self.assertEqual(result["result"], "<script>synthetic</script>")
        self.assertEqual(result["trust_level"], "untrusted")
        self.assertNotIn("binding", str(result))
        self.assertNotIn("actor_id", result)

    def test_assets_use_memory_and_literal_dom(self):
        self.assertIn('type="password"', _HTML)
        self.assertIn("consent:true", _JS)
        self.assertIn("textContent", _JS)
        self.assertIn('credentials:"omit"', _JS)
        for unsafe in ("innerHTML", "localStorage", "sessionStorage", "document.cookie", "eval("):
            self.assertNotIn(unsafe, _JS)

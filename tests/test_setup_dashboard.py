from pathlib import Path
import tempfile
import unittest

import httpx

from platform_core.demo_hub import create_demo


class SetupDashboardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.app, self.token = create_demo(Path(temporary.name) / "demo.sqlite")
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://127.0.0.1")
        self.addAsyncCleanup(self.client.aclose)

    async def test_public_assets_have_security_headers_and_no_demo_credential(self):
        for path, mime in (("/setup", "text/html"), ("/setup-assets/setup.js", "text/javascript"),
                           ("/setup-assets/setup.css", "text/css"), ("/setup-assets/executions.js", "text/javascript"), ("/setup-assets/actions.js", "text/javascript"), ("/setup-assets/knowledge.js", "text/javascript")):
            response = await self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn(mime, response.headers["content-type"])
            self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertNotIn(self.token, response.text)
        self.assertEqual((await self.client.get("/setup-assets/api.py")).status_code, 404)
        self.assertEqual((await self.client.get("/setup", headers={"Host": "attacker.invalid"})).status_code, 400)

    async def test_no_key_demo_requires_random_token_and_supports_inventory(self):
        self.assertEqual((await self.client.get("/v1/projects")).status_code, 401)
        self.assertEqual((await self.client.get("/v1/projects", headers={"Authorization": "Bearer wrong"})).status_code, 401)
        headers = {"Authorization": "Bearer " + self.token}
        projects = await self.client.get("/v1/projects", headers=headers)
        self.assertEqual(projects.json()["items"], [{"project_id": "my-project", "role": "writer"}])
        path = "/v1/projects/my-project/applications"
        created = await self.client.post(path, headers=headers,
            json={"name": "Demo client", "client_kind": "codex", "transport": "stdio"})
        self.assertEqual(created.status_code, 201)
        changed = await self.client.patch(path + "/" + created.json()["application_id"], headers=headers,
                                          json={"status": "disabled"})
        self.assertEqual(changed.json()["status"], "disabled")

    async def test_optional_execution_demo_approval_result_and_cost(self):
        from platform_core.model_gateway import LocalModelTarget, LiteLLMLocalClient
        from unittest.mock import patch, AsyncMock
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        app, token = create_demo(Path(temporary.name) / "execution.sqlite",
            model_target=LocalModelTarget("local:latest", "a" * 64))
        headers = {"Authorization": "Bearer " + token}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            agents = await client.get("/v1/projects/my-project/agents", headers=headers)
            self.assertEqual(agents.json()["items"][0]["agent_id"], "local-planner")
            created = await client.post("/v1/projects/my-project/tasks", headers=headers, json={
                "agent_id":"local-planner", "objective":"Reply READY", "idempotency_key":"demo-run",
                "capabilities":["plan"], "context_refs":[], "max_tokens":128})
            path = "/v1/projects/my-project/tasks/" + created.json()["envelope"]["task_id"]
            with patch.object(LiteLLMLocalClient, "complete", new_callable=AsyncMock,
                return_value={"text":"READY", "usage":{"prompt_tokens":4,"completion_tokens":1}}) as complete:
                self.assertEqual((await client.post(path+"/run", headers=headers, json={"expected_revision":1})).status_code,409)
                complete.assert_not_called()
                self.assertEqual((await client.post(path+"/decision", headers=headers,
                    json={"expected_revision":1,"approved":True})).status_code,200)
                result = await client.post(path+"/run", headers=headers, json={"expected_revision":2})
                self.assertEqual(result.json()["result"]["text"], "READY")
                self.assertEqual(complete.await_count,1)
            cost = (await client.get(path+"/cost", headers=headers)).json()
            self.assertEqual((cost["state"],cost["completion_tokens"]), ("settled",1))
            parent_id = created.json()["envelope"]["task_id"]
            child = await client.post(path+"/delegate",headers=headers,json={"agent_id":"local-reviewer",
                "objective":"Review READY", "idempotency_key":"demo-review", "capabilities":["review"], "context_refs":[]})
            self.assertEqual(child.status_code,201)
            self.assertEqual(child.json()["envelope"]["parent_task_id"],parent_id)
            self.assertEqual(child.json()["envelope"]["status"],"approval")

    async def test_approved_coding_api_does_not_execute_before_approval(self):
        from unittest.mock import AsyncMock, patch
        from platform_core.coding_runtime import IsolatedCodingRuntime
        headers = {"Authorization":"Bearer " + self.token}
        with patch.object(IsolatedCodingRuntime, "run", new_callable=AsyncMock,
                          return_value={"exit_code":0,"stdout":"READY","stderr":"","files":{},"trust_level":"untrusted"}) as run:
            created = await self.client.post("/v1/projects/my-project/actions", headers=headers, json={
                "kind":"coding.run", "idempotency_key":"coding-demo", "payload":{
                    "files":{"job.py":"print('READY')"}, "argv":["/usr/bin/python3","-I","-B","job.py"],
                    "stdin":"", "timeout_seconds":10}})
            self.assertEqual(created.status_code,201)
            path = "/v1/projects/my-project/actions/" + created.json()["action_id"]
            self.assertEqual((await self.client.post(path+"/run",headers=headers,json={"expected_revision":1})).status_code,409)
            run.assert_not_called()
            self.assertEqual((await self.client.post(path+"/decision",headers=headers,
                json={"expected_revision":1,"approved":True})).status_code,200)
            result = await self.client.post(path+"/run",headers=headers,json={"expected_revision":2})
            self.assertEqual(result.json()["status"],"completed"); run.assert_awaited_once()
            self.assertEqual((await self.client.get(path,headers=headers)).json()["result"]["stdout"],"READY")
            self.assertEqual(len((await self.client.get("/v1/projects/my-project/actions",headers=headers)).json()["items"]),1)

    async def test_knowledge_dashboard_assets_and_safe_rendering_contract(self):
        page=(await self.client.get("/setup")).text
        js=(await self.client.get("/setup-assets/knowledge.js")).text
        from html.parser import HTMLParser
        class IDs(HTMLParser):
            def __init__(self):super().__init__();self.ids=[]
            def handle_starttag(self,tag,attrs):
                self.ids.extend(v for k,v in attrs if k=="id")
        parser=IDs();parser.feed(page)
        import re
        self.assertEqual(len(parser.ids),len(set(parser.ids)))
        self.assertTrue(set(re.findall(r'el\("(kb-[^"]+)"\)',js)).issubset(parser.ids))
        self.assertIn('src="/setup-assets/knowledge.js"',page)
        self.assertIn("textContent",js)
        for forbidden in ("innerHTML","outerHTML","insertAdjacentHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(forbidden,js)
        self.assertIn("expected_revision:item.revision",js)
        self.assertIn("binding_hash:item.binding_hash",js)
        self.assertIn("pagehide",js)
        self.assertNotIn("/purge",js)

    async def test_knowledge_dashboard_javascript_syntax_when_node_available(self):
        import shutil
        import subprocess
        node=shutil.which("node")
        if node is None:
            self.skipTest("optional Node.js syntax validation")
        script=Path(__file__).resolve().parents[1]/"platform_core/static/knowledge.js"
        result=subprocess.run([node,"--check",str(script)],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

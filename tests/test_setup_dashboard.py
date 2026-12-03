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
                           ("/setup-assets/setup.css", "text/css")):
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

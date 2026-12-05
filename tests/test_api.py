import json
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from platform_core.api import create_app
from platform_core.artifact_store import ArtifactStore
from platform_core.context_store import ContextStore, Principal
from platform_core.handoff_store import HandoffStore
from platform_core.identity_map import IdentityMap
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


class ByteStream(httpx.AsyncByteStream):
    def __init__(self, content):
        self.content = content

    async def __aiter__(self):
        yield self.content


class APITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ContextStore(Path(self.tmp.name) / "test.sqlite")
        self.store.provision_project("tenant-a", "project")
        self.store.set_membership("tenant-a", "project", "alice", "writer")
        self.store.provision_project("tenant-b", "project")
        self.store.set_membership("tenant-b", "project", "bob", "writer")
        self.other = self.store.publish(Principal("tenant-b", "bob"), "project", "private", "other tenant")
        self.identities = IdentityMap(self.store)
        self.identities.provision("https://issuer.example", "alice-sub", "tenant-a", "alice")
        self.calls = 0
        self.introspection_status = 200
        self.claims = {"active": True, "iss": "https://issuer.example", "sub": "alice-sub",
                       "aud": "https://api.example", "scope": "platform.access context.read context.write", "token_type": "Bearer",
                       "exp": time.time() + 3600}

        def introspect(request):
            self.calls += 1
            return httpx.Response(self.introspection_status, stream=ByteStream(json.dumps(self.claims).encode()))

        config = IntrospectionConfig(endpoint="https://issuer.example/introspect", client_id="client",
                                     client_secret="secret", issuer="https://issuer.example",
                                     audience="https://api.example", required_scope="platform.access")
        self.verifier = TokenVerifier(config, transport=httpx.MockTransport(introspect))
        app = create_app(self.store, self.identities, self.verifier)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.example")
        self.addAsyncCleanup(self.client.aclose)
        self.headers = {"Authorization": "Bearer test-token"}

    async def test_authenticated_context_roundtrip_checks_every_request(self):
        created = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                         json={"summary": "Decision", "content": "private"})
        self.assertEqual(created.status_code, 201)
        context_id = created.json()["context_id"]
        result = await self.client.get(f"/v1/projects/project/contexts/{context_id}", headers=self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["content"], "private")
        self.assertEqual(self.calls, 2)
        self.store.set_membership("tenant-a", "project", "alice", None)
        self.assertEqual((await self.client.get(f"/v1/projects/project/contexts/{context_id}", headers=self.headers)).status_code, 404)
        self.assertEqual(self.calls, 3)

    async def test_http_security_events_only_attribute_verified_principals(self):
        path = '/v1/projects/project/contexts'
        self.assertEqual((await self.client.get(path, headers={'X-User': 'spoofed'})).status_code, 401)
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 200)
        with self.store._connect() as db:
            rows = [dict(row) for row in db.execute('SELECT * FROM security_events ORDER BY seq')]
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[1]['operation'], 'http.authentication_failed')
        self.assertIsNone(rows[1]['actor_id'])
        self.assertEqual(rows[3]['operation'], 'http.read')
        self.assertEqual((rows[3]['tenant_id'], rows[3]['actor_id']), ('tenant-a', 'alice'))
        for forbidden in ('test-token', 'spoofed', 'alice-sub', 'issuer.example', path):
            self.assertNotIn(forbidden, json.dumps(rows))

    async def test_corrupt_content_returns_sanitized_error_after_authorization(self):
        principal = Principal("tenant-a", "alice")
        context = self.store.publish(principal, "project", "summary", "original")
        artifact = ArtifactStore(self.store).publish(principal, "project", "title", b"original")
        self.claims["scope"] += " artifact.read"
        with self.store._connect() as db:
            db.execute("UPDATE context_revisions SET content=? WHERE context_id=?",
                       ("SECRET CORRUPTION", context["context_id"]))
            db.execute("UPDATE artifacts SET content=? WHERE artifact_id=?",
                       (b"SECRET CORRUPTION", artifact["artifact_id"]))
        for path in ("contexts/" + context["context_id"], "artifacts/" + artifact["artifact_id"]):
            response = await self.client.get("/v1/projects/project/" + path, headers=self.headers)
            self.assertEqual(response.status_code, 500)
            self.assertEqual(response.json(), {"detail": "Stored content failed integrity verification"})
        self.store.set_membership("tenant-a", "project", "alice", None)
        response = await self.client.get("/v1/projects/project/contexts/" + context["context_id"], headers=self.headers)
        self.assertEqual(response.status_code, 404)

    async def test_application_inventory_scopes_roles_and_revocation(self):
        path = "/v1/projects/project/applications"
        body = {"name": "My Codex", "client_kind": "codex", "transport": "stdio"}
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 403)
        self.claims["scope"] += " application.read application.write"
        created = await self.client.post(path, json=body, headers=self.headers)
        self.assertEqual(created.status_code, 201)
        entry = created.json()
        self.assertEqual(entry["registered_by"], "alice")
        self.assertEqual((await self.client.get(path, headers=self.headers)).json()["items"], [entry])
        changed = await self.client.patch(path + "/" + entry["application_id"],
                                          json={"status": "disabled"}, headers=self.headers)
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(changed.json()["status"], "disabled")
        self.assertEqual((await self.client.post(path, json={**body, "token": "forbidden"},
                                                headers=self.headers)).status_code, 422)
        self.store.set_membership("tenant-a", "project", "alice", "viewer")
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 200)
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 404)
        self.store.set_membership("tenant-a", "project", "alice", None)
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 404)

    async def test_secret_publication_is_rejected_without_echo_or_persistence(self):
        secret = "ghp_" + "A" * 36
        response = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                          json={"summary": "decision", "content": secret})
        self.assertEqual(response.status_code, 422)
        self.assertNotIn(secret, response.text)
        listing = await self.client.get("/v1/projects/project/contexts", headers=self.headers)
        self.assertEqual(listing.json()["items"], [])

    async def test_optional_semantic_memory_routes_and_revocation(self):
        from platform_core.semantic_memory import SemanticMemory
        class Embedder:
            fingerprint = "test-api-model"
            def embed(self, texts):
                return [[1, 0] for _ in texts]
        context = self.store.publish(Principal("tenant-a", "alice"), "project", "decision", "account recovery")
        path = "/v1/projects/project/semantic-index/" + context["context_id"]
        self.assertEqual((await self.client.post(path, headers=self.headers)).status_code, 503)
        memory = SemanticMemory(self.store, Embedder())
        app = create_app(self.store, self.identities, self.verifier, memory=memory)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.example") as client:
            indexed = await client.post(path, headers=self.headers)
            self.assertEqual(indexed.status_code, 200)
            result = await client.get("/v1/projects/project/semantic-search?q=recovery", headers=self.headers)
            self.assertEqual(result.json()["items"][0]["context_id"], context["context_id"])
            self.store.set_membership("tenant-a", "project", "alice", "viewer")
            self.assertEqual((await client.post(path, headers=self.headers)).status_code, 404)
            self.store.set_membership("tenant-a", "project", "alice", None)
            self.assertEqual((await client.get("/v1/projects/project/semantic-search?q=recovery", headers=self.headers)).status_code, 404)

    async def test_tenant_administration_requires_scope_and_operator_grant(self):
        from platform_core.project_admin import ProjectAdministration
        path = "/v1/projects"
        body = {"project_id": "new-project"}
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 403)
        self.claims["scope"] += " project.manage"
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 403)
        administration = ProjectAdministration(self.store)
        administration.provision_administrator("tenant-a", "alice")
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 201)
        self.assertEqual((await self.client.post(path, json=body, headers=self.headers)).status_code, 409)
        membership = "/v1/projects/new-project/memberships/new-user"
        granted = await self.client.put(membership, json={"role":"viewer", "expected_role":None}, headers=self.headers)
        self.assertEqual(granted.status_code, 200)
        self.assertEqual((await self.client.put(membership, json={"role":None, "expected_role":None}, headers=self.headers)).status_code, 409)
        self.assertEqual((await self.client.put(membership, json={"role":None, "expected_role":"viewer"}, headers=self.headers)).status_code, 200)
        administration.provision_administrator("tenant-a", "alice", enabled=False)
        self.assertEqual((await self.client.get("/v1/administration", headers=self.headers)).status_code, 403)

    async def test_optional_model_gateway_scopes_and_request_bounds(self):
        from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
        class Client:
            async def complete(self, target, messages, max_tokens): return {"text":"Local response", "usage":None}
        registry = ModelRegistry(self.store)
        registry.provision("tenant-a", "project", "local", LocalModelTarget("llama3.2:latest", "a" * 64))
        from platform_core.agent_registry import AgentRegistry
        AgentRegistry(registry).provision("tenant-a", "project", "planner", "local", ["plan"])
        app = create_app(self.store, self.identities, self.verifier, gateway=ModelGateway(registry, client=Client()))
        path = "/v1/projects/project/models/local/completions"
        body = {"messages":[{"role":"user","content":"hello"}], "max_tokens":16}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.example") as client:
            self.assertEqual((await client.post(path, json=body, headers=self.headers)).status_code, 403)
            self.claims["scope"] += " model.read model.generate"
            self.assertEqual((await client.get("/v1/projects/project/agents", headers=self.headers)).status_code, 403)
            self.claims["scope"] += " agent.read"
            self.assertEqual((await client.get("/v1/projects/project/agents", headers=self.headers)).json()["items"][0]["agent_id"], "planner")
            self.assertEqual((await client.get("/v1/projects/project/models", headers=self.headers)).json()["items"][0]["model_id"], "local")
            response = await client.post(path, json=body, headers=self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["text"], "Local response")
            self.assertEqual((await client.post(path, json={**body, "api_base":"https://evil.example"}, headers=self.headers)).status_code, 422)
            self.store.set_membership("tenant-a", "project", "alice", "viewer")
            self.assertEqual((await client.post(path, json=body, headers=self.headers)).status_code, 404)

    async def test_durable_task_api_requires_approval_and_does_not_reexecute_duplicates(self):
        from platform_core.agent_registry import AgentRegistry
        from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
        class Client:
            calls = 0
            async def complete(self, target, messages, max_tokens):
                self.calls += 1
                return {"text":"Approved local plan", "usage":None}
        models = ModelRegistry(self.store)
        models.provision("tenant-a","project","local",LocalModelTarget("llama3.2:latest","a" * 64))
        AgentRegistry(models).provision("tenant-a","project","planner","local",["plan"])
        provider = Client()
        gateway = ModelGateway(models,client=provider)
        app = create_app(self.store,self.identities,self.verifier,gateway=gateway)
        body = {"agent_id":"planner","objective":"Produce a plan","idempotency_key":"once",
                "capabilities":["plan"],"context_refs":[],"max_tokens":16}
        path = "/v1/projects/project/tasks"
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://api.example") as client:
            self.assertEqual((await client.post(path,json=body,headers=self.headers)).status_code,403)
            self.claims["scope"] += " task.submit task.read task.approve task.execute task.cancel task.manage"
            created = await client.post(path,json=body,headers=self.headers)
            self.assertEqual(created.status_code,201)
            task_id=created.json()["envelope"]["task_id"]; task_path=path+"/"+task_id
            self.assertEqual((await client.post(task_path+"/run",json={"expected_revision":1},headers=self.headers)).status_code,409)
            self.assertEqual(provider.calls,0)
            approved=await client.post(task_path+"/decision",json={"expected_revision":1,"approved":True},headers=self.headers)
            self.assertEqual(approved.status_code,200)
            self.assertEqual((await client.post(task_path+"/dispatch",json={"expected_revision":2},headers=self.headers)).status_code,503)
            from platform_core.task_store import TaskStore
            task_store = TaskStore(AgentRegistry(models))
            class Backend:
                _store = self.store
                async def start(backend, principal, project_id, task_id, *, expected_revision):
                    task_store.prepare(principal,project_id,task_id,expected_revision=expected_revision)
                    return {"workflow_id":"test-workflow", "task_id":task_id}
                async def status(backend, principal, project_id, task_id):
                    task_store.get(principal,project_id,task_id)
                    return {"workflow_status":"RUNNING"}
            configured = create_app(self.store,self.identities,self.verifier,gateway=gateway,orchestrator=Backend())
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=configured),base_url="https://api.example") as dispatched_client:
                dispatched = await dispatched_client.post(task_path+"/dispatch",json={"expected_revision":2},headers=self.headers)
                self.assertEqual(dispatched.status_code,202)
                self.assertEqual(dispatched.json()["workflow_id"],"test-workflow")
                self.assertEqual((await dispatched_client.get(task_path+"/workflow",headers=self.headers)).json()["workflow_status"],"RUNNING")
                self.assertEqual(provider.calls,0)
            completed=await client.post(task_path+"/run",json={"expected_revision":2},headers=self.headers)
            self.assertEqual(completed.status_code,200)
            self.assertEqual(completed.json()["envelope"]["status"],"completed")
            self.assertEqual(provider.calls,1)
            repeated=await client.post(path,json=body,headers=self.headers)
            self.assertEqual(repeated.json(),completed.json())
            self.assertEqual(provider.calls,1)
            self.assertEqual((await client.post(path,json={**body,"tenant_id":"other"},headers=self.headers)).status_code,422)
            self.assertEqual(len((await client.get("/v1/projects/project/task-events",headers=self.headers)).json()["items"]),4)
            cost = await client.get(task_path+"/cost", headers=self.headers)
            self.assertEqual(cost.status_code, 200)
            self.assertEqual((cost.json()["state"], cost.json()["actual_microusd"]), ("settled", 0))
            self.store.set_membership("tenant-a","project","alice","viewer")
            self.assertEqual((await client.get(task_path,headers=self.headers)).status_code,200)
            self.assertEqual((await client.post(path,json={**body,"idempotency_key":"two"},headers=self.headers)).status_code,404)

    async def test_invalid_auth_and_cross_tenant_access_denied(self):
        path = "/v1/projects/project/contexts/" + self.other["context_id"]
        self.assertEqual((await self.client.get(path)).status_code, 401)
        self.assertEqual(self.calls, 0)
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 404)
        for claim, value in [("active", False), ("aud", "https://other.example"),
                             ("scope", "other"), ("exp", time.time() - 10)]:
            with self.subTest(claim=claim):
                original = self.claims[claim]
                self.claims[claim] = value
                self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 403 if claim == "scope" else 401)
                self.claims[claim] = original
        self.identities.revoke("https://issuer.example", "alice-sub")
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 403)

    async def test_viewer_cannot_write_and_unknown_identity_is_not_trusted(self):
        self.store.set_membership("tenant-a", "project", "alice", "viewer")
        response = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                          json={"summary": "x", "content": "y"})
        self.assertEqual(response.status_code, 404)
        self.claims["sub"] = "unmapped"
        self.assertEqual((await self.client.get("/v1/projects/project/contexts/x", headers=self.headers)).status_code, 403)

    async def test_grant_scope_intersects_with_project_role(self):
        context = self.store.publish(Principal("tenant-a", "alice"), "project", "title", "content")
        path = "/v1/projects/project/contexts/" + context["context_id"]
        self.claims["scope"] = "platform.access context.read"
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 200)
        write = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                       json={"summary": "x", "content": "y"})
        self.assertEqual(write.status_code, 403)
        self.assertIn("insufficient_scope", write.headers["www-authenticate"])
        self.claims["scope"] = "platform.access context.write"
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 403)
        self.assertEqual((await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                                json={"summary": "x", "content": "y"})).status_code, 201)
        self.store.set_membership("tenant-a", "project", "alice", "viewer")
        self.assertEqual((await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                                json={"summary": "x", "content": "y"})).status_code, 404)

    async def test_malformed_bearer_never_reaches_introspection(self):
        for header in ("Basic abc", "Bearer two tokens", "Bearer ", "Bearer " + "a" * 5000):
            self.assertEqual((await self.client.get("/v1/projects/project/contexts/x", headers={"Authorization": header})).status_code, 401)
        self.assertEqual(self.calls, 0)
        duplicates = [("Authorization", "Bearer test-token"), ("Authorization", "Bearer another")]
        self.assertEqual((await self.client.get("/v1/projects/project/contexts/x", headers=duplicates)).status_code, 401)
        self.assertEqual(self.calls, 0)

    async def test_identity_provider_failure_fails_closed_without_exposing_token(self):
        self.introspection_status = 503
        response = await self.client.get("/v1/projects/project/contexts/x", headers=self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("test-token", response.text)
        self.assertNotIn("secret", response.text)

    async def test_oversized_body_rejected_before_authentication(self):
        response = await self.client.post("/v1/projects/project/contexts", content=b"x" * (2 * 1024 * 1024 + 1))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.calls, 0)

    async def test_shared_work_roundtrip_discovery_and_revocation(self):
        self.claims["scope"] = "platform.access context.read context.write artifact.read artifact.write handoff.read handoff.write"
        path = "/v1/projects/project"
        created = await self.client.post(path + "/contexts", headers=self.headers, json={"summary": "Architecture", "content": "Use SQLite"})
        self.assertEqual(created.status_code, 201)
        context_id = created.json()["context_id"]
        artifact = await self.client.post(path + "/artifacts", headers=self.headers, json={"title": "Output", "content_base64": "aGVsbG8="})
        self.assertEqual(artifact.status_code, 201)
        self.assertNotIn("content", artifact.json())
        handoff = await self.client.post(path + "/handoffs", headers=self.headers, json={"summary": "Resume", "instructions": "Read", "context_refs": [{"context_id": context_id, "version": 1}]})
        self.assertEqual(handoff.status_code, 201)
        self.store.set_membership("tenant-a", "project", "reader", "viewer")
        self.identities.provision("https://issuer.example", "reader-sub", "tenant-a", "reader")
        self.claims["sub"] = "reader-sub"
        found = await self.client.get(path + "/context-search", headers=self.headers, params={"q": "sqlite"})
        self.assertEqual(found.json()["items"][0]["context_id"], context_id)
        contexts = await self.client.get(path + "/contexts", headers=self.headers)
        self.assertEqual(contexts.json()["items"][0]["context_id"], context_id)
        listed_artifacts = await self.client.get(path + "/artifacts", headers=self.headers)
        artifact_id = listed_artifacts.json()["items"][0]["artifact_id"]
        fetched = await self.client.get(path + "/artifacts/" + artifact_id, headers=self.headers)
        self.assertEqual(fetched.json()["content_base64"], "aGVsbG8=")
        listed_handoffs = await self.client.get(path + "/handoffs", headers=self.headers)
        handoff_id = listed_handoffs.json()["items"][0]["handoff_id"]
        fetched = await self.client.get(path + "/handoffs/" + handoff_id, headers=self.headers)
        self.assertEqual(fetched.json()["context_refs"], [{"context_id": context_id, "version": 1}])
        self.assertEqual((await self.client.post(path + "/artifacts", headers=self.headers, json={"title": "denied", "content_base64": "YQ=="})).status_code, 404)
        self.store.set_membership("tenant-a", "project", "reader", None)
        for endpoint in ("/contexts", "/context-search?q=sqlite", "/artifacts", "/artifacts/" + artifact_id, "/handoffs", "/handoffs/" + handoff_id):
            self.assertEqual((await self.client.get(path + endpoint, headers=self.headers)).status_code, 404)

    async def test_artifact_and_handoff_validate_scope_and_input(self):
        path = "/v1/projects/project"
        self.assertEqual((await self.client.get(path + "/artifacts", headers=self.headers)).status_code, 403)
        self.claims["scope"] += " artifact.write handoff.write"
        invalid_artifact = await self.client.post(path + "/artifacts", headers=self.headers, json={"title": "bad", "content_base64": "?"})
        self.assertEqual(invalid_artifact.status_code, 422)
        invalid_handoff = await self.client.post(path + "/handoffs", headers=self.headers, json={"summary": "x", "instructions": "y", "context_refs": [{"context_id": "x", "version": True}]})
        self.assertEqual(invalid_handoff.status_code, 422)
        missing = await self.client.post(path + "/handoffs", headers=self.headers, json={"summary": "x", "instructions": "y", "context_refs": [{"context_id": "x", "version": 1}]})
        self.assertEqual(missing.status_code, 404)

    async def test_other_tenant_artifact_and_handoff_are_not_visible(self):
        other = Principal("tenant-b", "bob")
        artifact = ArtifactStore(self.store).publish(other, "project", "Other", b"secret")
        handoff = HandoffStore(self.store).create(other, "project", "Other", "secret", [])
        self.claims["scope"] += " artifact.read handoff.read"
        root = "/v1/projects/project"
        self.assertEqual((await self.client.get(root + "/artifacts/" + artifact["artifact_id"], headers=self.headers)).status_code, 404)
        self.assertEqual((await self.client.get(root + "/handoffs/" + handoff["handoff_id"], headers=self.headers)).status_code, 404)
        self.assertEqual((await self.client.get(root + "/artifacts", headers=self.headers)).json()["items"], [])
        self.assertEqual((await self.client.get(root + "/handoffs", headers=self.headers)).json()["items"], [])

    async def test_project_listing_requires_scope_and_respects_tenant_and_membership(self):
        self.assertEqual((await self.client.get("/v1/projects", headers=self.headers)).status_code, 403)
        self.claims["scope"] += " project.read"
        result = await self.client.get("/v1/projects", headers=self.headers)
        self.assertEqual(result.json()["items"], [{"project_id": "project", "role": "writer"}])
        self.store.set_membership("tenant-a", "project", "alice", None)
        result = await self.client.get("/v1/projects", headers=self.headers)
        self.assertEqual(result.json()["items"], [])

    async def test_action_scopes_intersect_current_role_and_revoke(self):
        from platform_core.approved_actions import ApprovedActions
        class Handler:
            def validate(self,payload):
                if set(payload)!={'text'}: raise ValueError('invalid payload')
            async def execute(self,payload): return payload
        actions = ApprovedActions(self.store,{('tenant-a','project','fixture'):Handler()})
        app = create_app(self.store,self.identities,self.verifier,actions=actions)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='https://api.example') as client:
            path='/v1/projects/project/actions'
            body={'kind':'fixture','payload':{'text':'READY'},'idempotency_key':'scopes'}
            self.assertEqual((await client.post(path,headers=self.headers,json=body)).status_code,403)
            self.claims['scope']+=' action.submit action.read action.approve action.execute'
            created=await client.post(path,headers=self.headers,json=body)
            self.assertEqual(created.status_code,201); path+='/'+created.json()['action_id']
            self.store.set_membership('tenant-a','project','alice','viewer')
            self.assertEqual((await client.get(path,headers=self.headers)).status_code,200)
            self.assertEqual((await client.post(path+'/decision',headers=self.headers,
                json={'expected_revision':1,'approved':True})).status_code,404)
            self.store.set_membership('tenant-a','project','alice',None)
            self.assertEqual((await client.get(path,headers=self.headers)).status_code,404)


if __name__ == "__main__":
    unittest.main()

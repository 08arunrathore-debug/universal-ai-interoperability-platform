"""Fast configuration and fail-closed native API checks without PostgreSQL."""
from pathlib import Path
import json
import tempfile
import time
import unittest

import httpx

from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


class BindingTests(unittest.TestCase):
    def test_bindings_are_exact_and_copied(self):
        identity=("https://issuer.example","subject")
        principal=Principal("tenant","user")
        source={identity:principal}
        bindings=NativeHumanBindings(source)
        source.clear()
        self.assertEqual(bindings.resolve(*identity),principal)
        for key in (("https://issuer.example","Subject"),("https://other.example","subject")):
            with self.assertRaises(AccessDenied):
                bindings.resolve(*key)
        for invalid in ({},{("issuer",):principal},{identity:{"tenant_id":"other"}},
                        {identity:Principal("tenant","invalid\nuser")}):
            with self.assertRaises(ValueError):
                NativeHumanBindings(invalid)


class NativeAPIConfigurationTests(unittest.IsolatedAsyncioTestCase):
    async def test_connection_failure_is_sanitized_and_no_sqlite_fallback(self):
        issuer="https://issuer.example"
        claims={"active":True,"iss":issuer,"sub":"subject","aud":"native",
                "scope":"platform.access context.read","token_type":"Bearer",
                "exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture",client_secret="fixture",issuer=issuer,audience="native",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        bindings=NativeHumanBindings({(issuer,"subject"):Principal("tenant","user")})
        connections=[]
        def unavailable():
            connections.append(True)
            raise RuntimeError("fixture sensitive database connection")
        context=PostgresDatabase(PostgresTarget("native","context_role"),unavailable)
        document=PostgresDatabase(PostgresTarget("native","document_role"),unavailable)
        other=PostgresDatabase(PostgresTarget("other","document_role"),unavailable)
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            for invalid in (context,other):
                with self.assertRaises(ValueError):
                    create_postgres_app(context,invalid,bindings,verifier,audit_store=audit)
            knowledge=PostgresDatabase(PostgresTarget("native","knowledge_role"),unavailable)
            promotion=PostgresDatabase(PostgresTarget("native","promotion_role"),unavailable)
            for options in ({"knowledge_database":knowledge},
                            {"promotion_database":promotion},
                            {"knowledge_database":context,"promotion_database":promotion},
                            {"knowledge_database":knowledge,"promotion_database":other}):
                with self.assertRaises(ValueError):
                    create_postgres_app(context,document,bindings,verifier,audit_store=audit,**options)
            organization=PostgresDatabase(PostgresTarget("native","organization_role"),unavailable)
            for invalid in (context,document,knowledge,promotion,other):
                with self.assertRaises(ValueError):
                    create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                        knowledge_database=knowledge,promotion_database=promotion,organization_database=invalid)
            with self.assertRaises(ValueError):
                create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                                    organization_database=organization)
            org_app=create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                knowledge_database=knowledge,promotion_database=promotion,organization_database=organization)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=org_app),
                                         base_url="https://native.example") as client:
                self.assertEqual((await client.get("/v1/projects/project/knowledge/organization")).status_code,401)
            self.assertEqual(connections,[])
            class Embedder:
                fingerprint="fixture-model"
                def embed(self,texts):
                    raise AssertionError("startup must not embed")
            semantic=PostgresDatabase(PostgresTarget("native","semantic_role"),unavailable)
            for options in ({"semantic_database":semantic},{"embedder":Embedder()},
                    {"semantic_database":knowledge,"embedder":Embedder()},
                    {"semantic_database":other,"embedder":Embedder()}):
                with self.assertRaises(ValueError):
                    create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                        knowledge_database=knowledge,promotion_database=promotion,**options)
            model=Embedder()
            enabled_semantic=create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                knowledge_database=knowledge,promotion_database=promotion,
                semantic_database=semantic,embedder=model)
            self.assertEqual(connections,[])
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=enabled_semantic),
                                         base_url="https://native.example") as client:
                route="/v1/projects/project/knowledge/shared/semantic-search"
                self.assertEqual((await client.post(route,json={"query":"fixture"})).status_code,401)
            self.assertEqual(connections,[])
            configured=create_postgres_app(context,document,bindings,verifier,audit_store=audit,
                                           knowledge_database=knowledge,promotion_database=promotion)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=configured),
                                         base_url="https://native.example") as enabled:
                self.assertEqual((await enabled.get("/v1/projects/project/knowledge")).status_code,401)
            self.assertEqual(connections,[])
            app=create_postgres_app(context,document,bindings,verifier,audit_store=audit)
            self.assertEqual(connections,[])
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="https://native.example") as client:
                path="/v1/projects/project/contexts"
                self.assertEqual((await client.get(path)).status_code,401)
                self.assertEqual(connections,[])
                response=await client.get(path,headers={"Authorization":"Bearer fixture"})
                self.assertEqual(response.status_code,503)
                self.assertEqual(response.json(),{"detail":"Persistence unavailable or outcome unknown"})
                self.assertNotIn("sensitive",response.text)
                self.assertEqual(connections,[True])
            with audit._connect() as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM context_revisions").fetchone()[0],0)

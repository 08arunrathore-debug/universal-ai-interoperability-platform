"""Fail-closed configuration and authentication without a PostgreSQL server."""
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import httpx

from platform_core.context_store import ContextStore, Principal
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
from platform_core.workload_identity import VerifiedPeer, WorkloadRegistry


class NativeWorkloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_dual_authentication_precedes_native_connection(self):
        issuer="https://issuer.example"
        principal=Principal("tenant","service")
        claims={"active":True,"iss":issuer,"sub":"service-sub","aud":"workload",
                "scope":"platform.access knowledge.read","token_type":"Bearer",
                "exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
            client_id="fixture",client_secret="fixture",issuer=issuer,audience="workload",
            required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        connections=[]
        def unavailable():
            connections.append(True)
            raise RuntimeError("private connection detail")
        knowledge=PostgresDatabase(PostgresTarget("native","knowledge_role"),unavailable)
        promotion=PostgresDatabase(PostgresTarget("native","promotion_role"),unavailable)
        mappings={(issuer,"service-sub"):principal,(issuer,"other-sub"):Principal("tenant","other")}
        bindings=NativeServiceBindings(mappings)
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            other=WorkloadRegistry(ContextStore(Path(tmp)/"other.sqlite"))
            registry.provision("a"*64,"spiffe://fixture.example/service","tenant","service")
            for db,identity,workloads in ((knowledge,bindings,registry),
                    (promotion,NativeHumanBindings(mappings),registry),
                    (promotion,bindings,other)):
                with self.assertRaises(ValueError):
                    create_postgres_workload_app(knowledge,db,identity,verifier,
                                                 audit_store=audit,workloads=workloads)
            app=create_postgres_workload_app(knowledge,promotion,bindings,verifier,
                                             audit_store=audit,workloads=registry)
            peer=[None]
            async def adapter(scope,receive,send):
                await app({**scope,"uaip.verified_peer":peer[0]},receive,send)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),
                                         base_url="https://workload.example") as client:
                path="/v1/projects/project/knowledge"
                headers={"Authorization":"Bearer fixture","X-Client-Cert":"a"*64}
                self.assertEqual((await client.get(path,headers=headers)).status_code,401)
                peer[0]=VerifiedPeer("a"*64,("spiffe://fixture.example/service",),
                                     time.time()-60,time.time()+60)
                self.assertEqual((await client.get(path)).status_code,401)
                claims["sub"]="other-sub"
                self.assertEqual((await client.get(path,headers=headers)).status_code,403)
                claims["sub"]="service-sub"
                with patch.object(registry,"resolve",side_effect=sqlite3.OperationalError("private detail")):
                    response=await client.get(path,headers=headers)
                    self.assertEqual(response.status_code,503)
                    self.assertNotIn("private detail",response.text)
                self.assertEqual(connections,[])
                response=await client.get(path,headers=headers)
                self.assertEqual(response.status_code,503)
                self.assertNotIn("private connection detail",response.text)
                self.assertEqual(connections,[True])
                registry.set_enabled("a"*64,False)
                self.assertEqual((await client.get(path,headers=headers)).status_code,401)
                self.assertEqual(connections,[True])

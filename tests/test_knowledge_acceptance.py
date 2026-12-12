"""Real SDK subprocess acceptance of synthetic knowledge, not AI-product validation."""
from contextlib import AsyncExitStack
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters,stdio_client

from platform_core.context_store import ContextStore,Principal
from platform_core.knowledge_store import KnowledgeStore
from platform_core.knowledge_acceptance import prepare,review,backup,decide,TENANT,PROJECT


class KnowledgeAcceptanceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=prepare(Path(tmp.name)/"run")
        self.plan=json.loads((self.root/"operator-plan.json").read_text())

    def test_private_fresh_workspace_and_incomplete_backup_denial(self):
        self.assertEqual(self.root.stat().st_mode&0o777,0o700)
        for p in self.root.iterdir():
            self.assertEqual(p.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError): prepare(self.root)
        self.assertFalse(review(self.root)["database_evidence_passed"])
        with self.assertRaises(ValueError): backup(self.root)
        self.assertFalse((self.root/"snapshot.sqlite").exists())

    async def test_three_host_exchange_negative_control_and_snapshot(self):
        store=ContextStore(self.root/"acceptance.sqlite");kb=KnowledgeStore(store)
        tag="kb-"+self.plan["run_id"]
        private=self.plan["private"];shared=self.plan["shared"][TENANT]
        async with AsyncExitStack() as stack:
            clients={}
            for user in "abcd":
                cfg=json.loads((self.root/("host-"+user+".json")).read_text())["mcpServers"]["knowledge"]
                read,write=await stack.enter_async_context(stdio_client(StdioServerParameters(**cfg)))
                client=await stack.enter_async_context(ClientSession(read,write))
                await client.initialize();clients[user]=client
            async def call(user,name,args):
                result=await clients[user].call_tool(name,args)
                self.assertFalse(result.isError,result)
                return result.structuredContent
            async def denied(user,name,args):
                self.assertTrue((await clients[user].call_tool(name,args)).isError)
            for user in "abcd":
                listing=await call(user,"knowledge_namespaces",{})
                self.assertEqual({n["namespace_id"] for n in listing["items"]},
                    {private[user],self.plan["shared"]["isolated" if user=="d" else TENANT]})
            first=await call("a","knowledge_publish",{"namespace_id":private["a"],"title":tag,
                "content":self.plan["original"],"request_key":"publish"})
            for user in "bcd":
                await denied(user,"knowledge_get",{"namespace_id":private["a"],"knowledge_id":first["knowledge_id"]})
            p=await call("a","knowledge_promote_request",{"source_namespace":private["a"],
                "knowledge_id":first["knowledge_id"],"source_version":1,"target_namespace":shared,"request_key":"promote"})
            self.assertEqual((await call("b","knowledge_search",{"namespace_id":shared,"query":tag}))["items"],[])
            preview=kb.review_promotion(Principal(TENANT,"reviewer"),PROJECT,shared,p["promotion_id"])
            self.assertEqual(preview["content"],self.plan["original"])
            decide(self.root,p["promotion_id"],preview["binding_hash"],preview["revision"])
            await call("a","knowledge_update",{"namespace_id":private["a"],"knowledge_id":first["knowledge_id"],
                "title":tag,"content":self.plan["revised"],"request_key":"update","expected_version":1})
            for user in "bc":
                found=await call(user,"knowledge_search",{"namespace_id":shared,"query":tag})
                self.assertEqual(len(found["items"]),1)
                item=await call(user,"knowledge_get",{"namespace_id":shared,"knowledge_id":found["items"][0]["knowledge_id"]})
                self.assertEqual(item["content"],self.plan["original"])
                self.assertEqual(item["source_version"],1)
                self.assertNotIn(private["a"],json.dumps(item))
                await call(user,"knowledge_publish",{"namespace_id":private[user],"title":tag+"-receipt",
                    "content":item["content_hash"]+"\n"+item["knowledge_id"],"request_key":"receipt"})
                await denied(user,"knowledge_publish",{"namespace_id":shared,"title":"Denied","content":"No","request_key":"no"})
            await denied("d","knowledge_get",{"namespace_id":shared,"knowledge_id":p["promotion_id"]})
            self.assertEqual((await call("d","knowledge_search",{"namespace_id":self.plan["shared"]["isolated"],"query":tag}))["items"],[])
            kb.set_grant(TENANT,PROJECT,shared,"c",None,expected_revision=1)
            await denied("c","knowledge_get",{"namespace_id":shared,"knowledge_id":p["promotion_id"]})
            self.assertEqual({n["namespace_id"] for n in (await call("c","knowledge_namespaces",{}))["items"]},{private["c"]})
            await call("a","knowledge_revoke",{"namespace_id":shared,"promotion_id":p["promotion_id"],"expected_revision":2})
            await denied("b","knowledge_get",{"namespace_id":shared,"knowledge_id":p["promotion_id"]})
            self.assertEqual((await call("b","knowledge_search",{"namespace_id":shared,"query":tag}))["items"],[])
        result=review(self.root)
        self.assertTrue(result["database_evidence_passed"],result)
        self.assertEqual(result["independent_host_acceptance"],"unverified")
        before=(self.root/"acceptance.sqlite").read_bytes()
        self.assertTrue(backup(self.root)["database_evidence_passed"])
        self.assertEqual((self.root/"acceptance.sqlite").read_bytes(),before)
        self.assertEqual((self.root/"snapshot.sqlite").stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError): backup(self.root)
        with sqlite3.connect(self.root/"snapshot.sqlite") as db:
            db.execute("UPDATE knowledge_revisions SET content='tampered' WHERE author='b'")
        self.assertFalse(review(self.root,snapshot=True)["database_evidence_passed"])
        self.assertTrue(review(self.root)["database_evidence_passed"])

import hashlib
import json
import unittest

import httpx

from platform_core.openai_cost_evidence import (
    ENDPOINT,OpenAICostScope,OpenAICostEvidence,CostEvidenceUnavailable,_DAY,
)


class OpenAICostEvidenceTests(unittest.IsolatedAsyncioTestCase):
    start=1735689600
    end=start+2*_DAY
    token="synthetic-admin-credential-123"
    scope=OpenAICostScope("tenant","project","org_fixture","proj_fixture")

    def result(self,amount=0.06,label="model, input_tokens",project="proj_fixture"):
        return {"object":"organization.costs.result","project_id":project,
            "line_item":label,"amount":{"currency":"usd","value":amount}}

    def bucket(self,day,results):
        return {"object":"bucket","start_time":self.start+day*_DAY,
            "end_time":self.start+(day+1)*_DAY,"results":results}

    def page(self,buckets,cursor=None):
        return {"object":"page","data":buckets,"has_more":cursor is not None,"next_page":cursor}

    def client(self,handler):
        return OpenAICostEvidence(self.scope,self.token,transport=httpx.MockTransport(handler))

    async def fetch(self,service):
        return await service.fetch(start_time=self.start,end_time=self.end,consent=True)

    async def test_paginated_exact_totals_and_aggregate_boundary(self):
        pages=[self.page([self.bucket(0,[self.result(0.1),self.result(-0.02,"credit")])],"cursor+1"),
            self.page([self.bucket(1,[self.result(0.2)])])]
        raw=[json.dumps(p,separators=(",",":")).encode() for p in pages]
        requests=[]
        def handler(request):
            self.assertEqual(request.method,"GET")
            self.assertEqual(str(request.url.copy_with(query=None)),ENDPOINT)
            self.assertEqual(request.headers["authorization"],"Bearer "+self.token)
            self.assertEqual(request.headers["openai-organization"],"org_fixture")
            self.assertEqual(request.url.params.get_list("project_ids"),["proj_fixture"])
            self.assertEqual(request.url.params.get_list("group_by"),["project_id","line_item"])
            self.assertEqual(request.url.params["start_time"],str(self.start))
            self.assertEqual(request.url.params["end_time"],str(self.end))
            self.assertEqual(request.url.params.get("page"),None if not requests else "cursor+1")
            requests.append(request)
            return httpx.Response(200,content=raw[len(requests)-1],headers={"content-type":"application/json"})
        report=await self.fetch(self.client(handler))
        self.assertEqual(len(requests),2)
        self.assertEqual(report["total_decimal"],"0.28")
        self.assertEqual(report["page_sha256"],[hashlib.sha256(p).hexdigest() for p in raw])
        self.assertEqual(report["coverage"],"all_requested_buckets_returned")
        self.assertFalse(report["invoice_eligible"])
        self.assertFalse(report["settlement_performed"])
        self.assertEqual(report["billing_status"],"not_accounted")
        self.assertNotIn(self.token,json.dumps(report))
        digest=report.pop("observation_sha256")
        self.assertEqual(digest,hashlib.sha256(json.dumps(report,sort_keys=True,
            ensure_ascii=True,separators=(",",":")).encode("ascii")).hexdigest())

    async def test_missing_buckets_not_fabricated_zero(self):
        report=await self.fetch(self.client(lambda req:httpx.Response(200,json=self.page(
            [self.bucket(0,[])]))))
        self.assertEqual(report["coverage"],"missing_buckets")
        self.assertEqual(report["missing_bucket_starts"],[self.start+_DAY])
        self.assertFalse(report["invoice_eligible"])

    async def test_malformed_cross_project_duplicate_and_secret_denial(self):
        for body in (
            self.page([self.bucket(0,[self.result(project="proj_other")])]),
            self.page([self.bucket(0,[self.result(project=None)])]),
            self.page([self.bucket(0,[self.result(),self.result()])]),
            self.page([self.bucket(0,[]),self.bucket(0,[])]),
            self.page([self.bucket(0,[self.result(label=self.token)])]),
            self.page([self.bucket(0,[self.result(amount="0.1")])]),
            self.page([self.bucket(2,[])]),
            self.page([self.bucket(0,[self.result()])],"https://evil.example/?x=1"),
        ):
            with self.subTest(body=body),self.assertRaises(CostEvidenceUnavailable):
                await self.fetch(self.client(lambda req:httpx.Response(200,json=body)))
        malformed=[
            b'{"object":"page","object":"page","data":[],"has_more":false,"next_page":null}',
            json.dumps(self.page([self.bucket(0,[self.result(0)])])).replace('"value": 0','"value": 0e999999999').encode(),
            b"x"*1048577,
        ]
        for raw in malformed:
            with self.assertRaises(CostEvidenceUnavailable):
                await self.fetch(self.client(lambda req:httpx.Response(200,content=raw,
                    headers={"content-type":"application/json"})))

    async def test_cursor_loop_and_error_never_redirect_or_leak(self):
        calls=[]
        def repeat(req):
            calls.append(req)
            return httpx.Response(200,json=self.page([],"repeat"))
        with self.assertRaises(CostEvidenceUnavailable):
            await self.fetch(self.client(repeat))
        self.assertEqual(len(calls),2)
        for status in (302,401,429,500):
            calls.clear()
            def fail(req):
                calls.append(req)
                return httpx.Response(status,text=self.token,headers={"Location":"https://evil.example"})
            with self.assertRaisesRegex(CostEvidenceUnavailable,"^OpenAI cost evidence unavailable or response rejected$"):
                await self.fetch(self.client(fail))
            self.assertEqual(len(calls),1)

    async def test_explicit_closed_window_and_consent_before_network(self):
        calls=[]
        service=self.client(lambda req:calls.append(req))
        for start,end,consent in ((self.start,self.end,False),
                (self.start+1,self.end,True),(self.start,self.start+32*_DAY,True),
                (self.end,self.start,True),(253402214400-_DAY,253402214400,True)):
            with self.assertRaises(ValueError):
                await service.fetch(start_time=start,end_time=end,consent=consent)
        self.assertEqual(calls,[])

"""Explicit operator-only OpenAI Costs API reader; no inference or invoice settlement."""
import asyncio
from dataclasses import dataclass
from datetime import datetime,timezone
from decimal import Decimal,localcontext
import hashlib
import json
import re

import httpx

from .connectors import _secret
from .context_store import _identifier
from .egress import EgressTransport
from .postgres_billing_reconciliation import _unique_pairs,_reject_constant

ENDPOINT="https://api.openai.com/v1/organization/costs"
_MAX_PAGE_BYTES=1048576
_MAX_PAGES=32
_MAX_ROWS=10000
_DAY=86400


class CostEvidenceUnavailable(Exception):
    pass


@dataclass(frozen=True)
class OpenAICostScope:
    tenant_id: str
    project_id: str
    organization_id: str
    provider_project_id: str

    def __post_init__(self):
        for name in ("tenant_id","project_id","organization_id","provider_project_id"):
            _identifier(getattr(self,name),name)
        for name in ("organization_id","provider_project_id"):
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",getattr(self,name)):
                raise ValueError("explicit provider identifier required")


def _window(start,end):
    if (type(start) is not int or type(end) is not int or start<0
            or end>253402214400 or start%_DAY or end%_DAY
            or not 0<end-start<=31*_DAY):
        raise ValueError("UTC day-aligned window of at most 31 days required")


def _text_field(value,limit=256):
    if value is None:
        return None
    if (not isinstance(value,str) or not 1<=len(value)<=limit
            or any(ord(c)<32 or ord(c)==127 for c in value)):
        raise ValueError("invalid cost line label")
    return value


def _amount(value):
    # Never use binary floating point or silently round provider amounts.
    if type(value) is int:
        value=Decimal(value)
    if (type(value) is not Decimal or not value.is_finite()
            or not -18<=value.as_tuple().exponent<=12
            or value.copy_abs()>Decimal("1000000000000")
            or len(value.as_tuple().digits)>31):
        raise ValueError("unsupported cost precision or magnitude")
    return value


def _decimal(value):
    return format(value,"f")


def _page(raw,scope,start,end,seen_days,rows):
    body=json.loads(raw.decode("utf-8"),parse_float=Decimal,object_pairs_hook=_unique_pairs,
        parse_constant=_reject_constant)
    if (type(body) is not dict or body.get("object")!="page"
            or type(body.get("data")) is not list or len(body["data"])>31
            or type(body.get("has_more")) is not bool or "next_page" not in body):
        raise ValueError("invalid cost page")
    cursor=body["next_page"]
    if body["has_more"]:
        if not isinstance(cursor,str) or not re.fullmatch(r"[A-Za-z0-9_+=./~-]{1,2048}",cursor):
            raise ValueError("invalid cost continuation cursor")
    elif cursor is not None:
        raise ValueError("unexpected terminal cursor")
    for bucket in body["data"]:
        if type(bucket) is not dict or bucket.get("object")!="bucket":
            raise ValueError("invalid cost bucket")
        a,b=bucket.get("start_time"),bucket.get("end_time")
        if (type(a) is not int or type(b) is not int or not start<=a<b<=end
                or a%_DAY or b-a!=_DAY or a in seen_days
                or type(bucket.get("results")) is not list):
            raise ValueError("invalid or duplicate daily cost bucket")
        seen_days.add(a)
        labels=set()
        for result in bucket["results"]:
            if len(rows)>=_MAX_ROWS:
                raise ValueError("cost row bound exceeded")
            if (type(result) is not dict or result.get("object")!="organization.costs.result"
                    or result.get("project_id")!=scope.provider_project_id
                    or "line_item" not in result):
                raise ValueError("unattributed or out-of-scope cost result")
            label=_text_field(result["line_item"])
            if label in labels:
                raise ValueError("duplicate daily cost group")
            labels.add(label)
            amount=result.get("amount")
            if type(amount) is not dict or set(amount)!={"currency","value"} or amount["currency"]!="usd":
                raise ValueError("explicit USD provider cost required")
            value=_amount(amount["value"])
            rows.append({"start_time":a,"end_time":b,"line_item":label,
                "amount_decimal":_decimal(value),"currency":"USD"})
    return cursor


class OpenAICostEvidence:
    """The admin credential is supplied only by trusted operator wiring.

    No user-selected endpoint, no environment credential discovery, no automatic
    retry, no invoice IDs or execution bindings invented from aggregate data.
    """
    def __init__(self,scope,admin_token,*,transport=None):
        if type(scope) is not OpenAICostScope:
            raise ValueError("explicit trusted provider scope required")
        self.scope=scope
        self._token=_secret(admin_token)
        self._transport=transport

    async def fetch(self,*,start_time,end_time,consent=False):
        _window(start_time,end_time)
        if consent is not True:
            raise ValueError("explicit read-only provider retrieval consent required")
        if end_time>int(datetime.now(timezone.utc).timestamp()):
            raise ValueError("closed UTC observation window required")
        scope=self.scope
        rows,hashes,seen_days,seen_cursors=[],[],set(),set()
        cursor=None
        try:
            async with asyncio.timeout(120):
                for _ in range(_MAX_PAGES):
                    params=[("start_time",str(start_time)),("end_time",str(end_time)),
                        ("bucket_width","1d"),("limit","31"),
                        ("project_ids",scope.provider_project_id),
                        ("group_by","project_id"),("group_by","line_item")]
                    if cursor is not None:
                        params.append(("page",cursor))
                    url=httpx.URL(ENDPOINT,params=params)
                    # Each request is pinned to the exact constructed URL,
                    # including query; redirects and inherited proxies disabled.
                    transport=self._transport if self._transport is not None else EgressTransport(str(url),exact_query=True)
                    async with httpx.AsyncClient(transport=transport,trust_env=False,
                            follow_redirects=False,timeout=15) as client:
                        async with client.stream("GET",url,headers={"Authorization":"Bearer "+self._token,
                                "OpenAI-Organization":scope.organization_id,
                                "Accept":"application/json","Accept-Encoding":"identity"}) as response:
                            if (response.status_code!=200 or response.headers.get("content-encoding","identity").lower()!="identity"
                                    or response.headers.get("content-type","").split(";",1)[0].strip().lower()!="application/json"):
                                raise ValueError("provider cost response rejected")
                            data=bytearray()
                            async for chunk in response.aiter_bytes():
                                if len(data)+len(chunk)>_MAX_PAGE_BYTES:
                                    raise ValueError("provider cost page exceeds bound")
                                data.extend(chunk)
                    raw=bytes(data)
                    if self._token.encode() in raw:
                        raise ValueError("credential in provider response")
                    hashes.append(hashlib.sha256(raw).hexdigest())
                    cursor=_page(raw,scope,start_time,end_time,seen_days,rows)
                    if cursor is None:
                        break
                    if self._token in cursor or cursor in seen_cursors:
                        raise ValueError("repeated provider cursor")
                    seen_cursors.add(cursor)
                else:
                    raise ValueError("provider pagination exceeds bound")
            rows.sort(key=lambda r:(r["start_time"],r["line_item"] is not None,r["line_item"] or ""))
            with localcontext() as context:
                context.prec=64
                total=sum((Decimal(r["amount_decimal"]) for r in rows),Decimal(0))
            expected=set(range(start_time,end_time,_DAY))
            report={"version":1,"provider":"openai","tenant_id":scope.tenant_id,
                "project_id":scope.project_id,"organization_id":scope.organization_id,
                "provider_project_id":scope.provider_project_id,"period_start":start_time,"period_end":end_time,
                "currency":"USD","total_decimal":_decimal(total),"rows":rows,
                "page_sha256":hashes,"missing_bucket_starts":sorted(expected-seen_days),
                "coverage":"all_requested_buckets_returned" if seen_days==expected else "missing_buckets",
                "evidence_kind":"provider_aggregate_cost_observation","invoice_eligible":False,
                "settlement_performed":False,"billing_status":"not_accounted",
                "source_authentication":"configured_credential_and_tls_not_signed_invoice"}
            serialized=json.dumps(report,sort_keys=True,ensure_ascii=True,separators=(",",":"))
            if self._token in serialized or self._token in json.dumps(report,ensure_ascii=False):
                raise ValueError("credential in normalized cost evidence")
            report["observation_sha256"]=hashlib.sha256(serialized.encode("ascii")).hexdigest()
            return report
        except Exception:
            # Never expose remote diagnostics, cursor, raw response or secret.
            raise CostEvidenceUnavailable("OpenAI cost evidence unavailable or response rejected") from None

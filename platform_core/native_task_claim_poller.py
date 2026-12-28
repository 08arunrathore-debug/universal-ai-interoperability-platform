"""Single-use, bounded polling of private native task claim routes."""
import asyncio
import json
import re
import ssl

import httpx

from .context_store import _identifier
from .native_task_claim_journal import NativeTaskClaimJournal
from .native_task_claim_reconciliation import (TaskPollReviewPin, poll_scope_digest,
    guarded_batch_interval_ms, guarded_run_cooldown_ms, supervised_poll_scope_digest, task_poll_url)
from .postgres_execution_admission import MAX_CLAIM_COHORT


class TaskClaimPollError(RuntimeError):
    """The operator must inspect durable task state before another run."""


def _pairs(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate response key")
        result[key]=value
    return result


def _verified_tls(tls):
    return (isinstance(tls,ssl.SSLContext) and tls.check_hostname
            and tls.verify_mode==ssl.CERT_REQUIRED
            and tls.minimum_version==ssl.TLSVersion.TLSv1_3)


def _validate_run(token,stop):
    if (type(token) is not str or not 1<=len(token)<=4096
            or not re.fullmatch(r"[A-Za-z0-9._~+/\-]+=*",token)
            or (stop is not None and not isinstance(stop,asyncio.Event))):
        raise ValueError("explicit bearer token and optional asyncio stop event required")


class NativeTaskClaimPoller:
    """Use only an independently configured local mTLS listener and cohort.

    The operator supplies a verified TLS context with an enrolled workload
    certificate. OAuth and task authorization are checked by the server on
    every request. A poller never approves, starts, dispatches or retries a
    possibly committed claim.
    """
    def __init__(self,*,port,tls,project,task_ids,max_rounds=10,interval_seconds=1.0,journal=None,review_pin=None,server_guarded_batch=False,
                 server_guarded_run=False,max_batches=None,batch_interval_seconds=None):
        if (type(port) is not int or not 1024<=port<=65535 or not _verified_tls(tls)
                or type(project) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}",project)
                or type(task_ids) is not list or not 1<=len(task_ids)<=MAX_CLAIM_COHORT
                or type(max_rounds) is not int or not 1<=max_rounds<=60
                or type(interval_seconds) not in (int,float) or not 0.1<=interval_seconds<=60
                or type(server_guarded_batch) is not bool or type(server_guarded_run) is not bool
                or (server_guarded_batch and server_guarded_run)
                or (not server_guarded_run and (max_batches is not None or batch_interval_seconds is not None))
                or ((server_guarded_batch or server_guarded_run) and (journal is None or review_pin is None))
                or (journal is not None and type(journal) is not NativeTaskClaimJournal)
                or (review_pin is not None and (type(review_pin) is not TaskPollReviewPin or journal is None))):
            raise ValueError("explicit private TLS target and bounded poll configuration required")
        ids=tuple(_identifier(value,"task_id") for value in task_ids)
        if len(set(ids))!=len(ids):
            raise ValueError("duplicate task identifier")
        self._url=task_poll_url(port,project,server_guarded_batch,server_guarded_run)
        self._server_guarded_batch=server_guarded_batch
        self._server_guarded_run=server_guarded_run
        self._interval_ms=guarded_batch_interval_ms(max_rounds,interval_seconds) if server_guarded_batch or server_guarded_run else None
        self._cooldown_ms=guarded_run_cooldown_ms(max_batches,batch_interval_seconds) if server_guarded_run else None
        self._max_batches=max_batches
        self._journal_limit=max_rounds*max_batches if server_guarded_run else max_rounds
        self._server_batches=0
        self._tls=tls
        self._ids=ids
        self._max_rounds=max_rounds
        self._interval=interval_seconds
        self._journal=journal
        self._scope_digest=(supervised_poll_scope_digest(self._url,self._ids,max_rounds,interval_seconds,
            max_batches,batch_interval_seconds) if server_guarded_run else
            poll_scope_digest(self._url,self._ids,max_rounds,interval_seconds))
        self._evidence_required=review_pin is not None
        if review_pin is not None:
            if review_pin.poll_digest!=self._scope_digest:
                raise ValueError("review scope does not match poll configuration")
            self._scope_digest=review_pin.digest
        self._state="ready"
        self._rounds=0

    def status(self):
        """Aggregate status; uncertain guarded-batch rounds are an upper bound."""
        return dict(state=self._state,rounds=self._rounds,dispatch_enabled=False)

    @property
    def supervised_batches_started(self):
        """Reported count after validation, otherwise conservative dispatched bound."""
        return self._server_batches

    def _finish(self,state,claim=None):
        self._state=state
        return dict(self.status(),claim=claim)

    def _validate(self,value):
        if (type(value) is not dict or set(value)!={"state","claim","dispatch_enabled"}
                or value["dispatch_enabled"] is not False):
            raise ValueError("invalid claim response")
        claim=value["claim"]
        if value["state"]=="idle" and claim is None:
            return None
        if (value["state"]!="claim_acquired" or type(claim) is not dict
                or set(claim)!={"task_id","claim_id","binding","reserved_tokens","dispatch_enabled"}
                or claim["dispatch_enabled"] is not False
                or type(claim["task_id"]) is not str or claim["task_id"] not in self._ids
                or type(claim["binding"]) is not str or not re.fullmatch(r"sha256:[a-f0-9]{64}",claim["binding"])
                or type(claim["reserved_tokens"]) is not int or not 1<=claim["reserved_tokens"]<=4096):
            raise ValueError("invalid claim response")
        _identifier(claim["claim_id"],"claim_id")
        return claim

    def _validate_batch(self,value):
        if (type(value) is not dict or set(value)!={"state","rounds","claim","dispatch_enabled"}
                or type(value["rounds"]) is not int or not 1<=value["rounds"]<=self._max_rounds):
            raise ValueError("invalid batch response")
        if value["state"]=="poll_limit" and value["rounds"]==self._max_rounds:
            state="idle"
        elif value["state"]=="claim_acquired":
            state="claim_acquired"
        else:
            raise ValueError("invalid batch response")
        claim=self._validate(dict(state=state,claim=value["claim"],dispatch_enabled=value["dispatch_enabled"]))
        return value["rounds"],claim

    def _validate_supervised(self,value):
        if (type(value) is not dict or set(value)!={"state","rounds","batches","claim","dispatch_enabled"}
                or type(value["batches"]) is not int or not 1<=value["batches"]<=self._max_batches
                or type(value["rounds"]) is not int
                or not (value["batches"]-1)*self._max_rounds<value["rounds"]<=value["batches"]*self._max_rounds):
            raise ValueError("invalid supervised response")
        if (value["state"]=="batch_limit" and value["batches"]==self._max_batches
                and value["rounds"]==self._journal_limit):
            state="idle"
        elif value["state"]=="claim_acquired":
            state="claim_acquired"
        else:
            raise ValueError("invalid supervised response")
        claim=self._validate(dict(state=state,claim=value["claim"],dispatch_enabled=value["dispatch_enabled"]))
        return value["rounds"],value["batches"],claim

    async def _request(self,client,token):
        # A bounded wall-clock deadline includes the response body. No retry,
        # redirect, compression or arbitrary URL supplied by the request.
        body={"task_ids":list(self._ids)}
        if self._server_guarded_batch or self._server_guarded_run:
            body.update(max_rounds=self._max_rounds,interval_ms=self._interval_ms)
        if self._server_guarded_run:
            body.update(max_batches=self._max_batches,cooldown_ms=self._cooldown_ms)
        async with asyncio.timeout(20):
            async with client.stream("POST",self._url,
                    headers={"Authorization":"Bearer "+token,"Accept":"application/json","Accept-Encoding":"identity"},
                    json=body,follow_redirects=False) as response:
                if (response.status_code!=200
                        or response.headers.get("content-encoding","identity").lower()!="identity"
                        or response.headers.get("content-type","").split(";",1)[0].strip().lower()!="application/json"):
                    raise ValueError("claim unavailable")
                raw=bytearray()
                async for chunk in response.aiter_bytes():
                    if len(raw)+len(chunk)>4096:
                        raise ValueError("oversized claim response")
                    raw.extend(chunk)
                value=json.loads(raw,object_pairs_hook=_pairs)
                if self._server_guarded_run:
                    return self._validate_supervised(value)
                return self._validate_batch(value) if self._server_guarded_batch else self._validate(value)

    async def run(self,token,*,stop=None,_session=None):
        """Continue only after a valid idle observation; stop at one claim.

        Cooperative stop does not interrupt an in-flight call (including a
        bounded server batch). Cancellation,
        errors and ambiguous responses permanently consume this instance.
        """
        _validate_run(token,stop)
        if _session is not None and self._journal is None:
            raise ValueError("journal supervision requires a journal")
        if self._state!="ready":
            raise RuntimeError("claim poller is single-use")
        self._state="running"
        stop=stop if stop is not None else asyncio.Event()
        run_id=None
        cancelled=False
        try:
            if self._journal is not None:
                run_id=self._journal.start(self._scope_digest,self._journal_limit,evidence_required=self._evidence_required,_session=_session)
            return await self._poll(token,stop)
        except asyncio.CancelledError:
            cancelled=True
            self._state="inspection_required"
            raise
        except Exception:
            self._state="inspection_required"
            raise TaskClaimPollError("claim polling stopped; inspect durable task state before another run") from None
        except BaseException:
            self._state="inspection_required"
            raise
        finally:
            if run_id is not None:
                try:
                    self._journal.finish(run_id,self.status())
                except Exception:
                    self._state="inspection_required"
                    if not cancelled:
                        raise TaskClaimPollError("poll journal completion uncertain; inspect durable task state before another run") from None

    async def _poll(self,token,stop):
        if not _verified_tls(self._tls):
            raise ValueError("TLS context changed")
        if stop.is_set():
            return self._finish("stopped")
        async with httpx.AsyncClient(verify=self._tls,trust_env=False,follow_redirects=False,timeout=15) as client:
            if self._server_guarded_run:
                if stop.is_set():
                    return self._finish("stopped")
                self._rounds=self._journal_limit
                self._server_batches=self._max_batches
                rounds,batches,claim=await self._request(client,token)
                self._rounds,self._server_batches=rounds,batches
                if claim is not None:
                    return self._finish("claim_acquired",claim)
                return self._finish("stopped" if stop.is_set() else "poll_limit")
            if self._server_guarded_batch:
                if stop.is_set():
                    return self._finish("stopped")
                # A lost response cannot reveal how many rounds ran. Until
                # the whole response validates, retain the requested upper
                # bound and require evidence review, never downgrade to idle.
                self._rounds=self._max_rounds
                rounds,claim=await self._request(client,token)
                self._rounds=rounds
                if claim is not None:
                    return self._finish("claim_acquired",claim)
                return self._finish("stopped" if stop.is_set() else "poll_limit")
            for index in range(self._max_rounds):
                if stop.is_set():
                    return self._finish("stopped")
                self._rounds+=1
                claim=await self._request(client,token)
                if claim is not None:
                    return self._finish("claim_acquired",claim)
                if stop.is_set():
                    return self._finish("stopped")
                if index+1<self._max_rounds:
                    try:
                        await asyncio.wait_for(stop.wait(),timeout=self._interval)
                    except TimeoutError:
                        continue
                    return self._finish("stopped")
            return self._finish("poll_limit")

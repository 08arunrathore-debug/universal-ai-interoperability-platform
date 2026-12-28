"""Bounded idle-only task polling under a single host-local journal lock."""
import asyncio

from .native_task_claim_journal import NativeTaskClaimJournal
from .native_task_claim_poller import NativeTaskClaimPoller, TaskClaimPollError, _validate_run
from .native_task_claim_reconciliation import TaskPollReviewPin


class NativeTaskPollSupervisor:
    """Run fixed, evidence-pinned batches; stop at one claim, error or limit."""
    def __init__(self,*,port,tls,project,task_ids,max_rounds,interval_seconds,
                 journal,review_pin,max_batches=1,batch_interval_seconds=5.0,server_guarded_batch=False,server_guarded_run=False):
        if (type(journal) is not NativeTaskClaimJournal or type(review_pin) is not TaskPollReviewPin
                or type(server_guarded_run) is not bool
                or type(max_batches) is not int or not 1<=max_batches<=10
                or type(batch_interval_seconds) not in (int,float)
                or not 0.1<=batch_interval_seconds<=60):
            raise ValueError("bounded evidence-journaled supervisor configuration required")
        # Validate once using the same exact pin and poll configuration as
        # every subsequent batch. Retain an independent copy of the cohort.
        run_options=dict(server_guarded_run=True,max_batches=max_batches,
            batch_interval_seconds=batch_interval_seconds) if server_guarded_run else {}
        NativeTaskClaimPoller(port=port,tls=tls,project=project,task_ids=task_ids,
            max_rounds=max_rounds,interval_seconds=interval_seconds,journal=journal,review_pin=review_pin,
            server_guarded_batch=server_guarded_batch,**run_options)
        self._config=dict(port=port,tls=tls,project=project,task_ids=tuple(task_ids),
            max_rounds=max_rounds,interval_seconds=interval_seconds,journal=journal,review_pin=review_pin,
            server_guarded_batch=server_guarded_batch,**run_options)
        self._journal=journal
        self._server_guarded_run=server_guarded_run
        self._max_batches=max_batches
        self._batch_interval=batch_interval_seconds
        self._state="ready"
        self._batches=0
        self._finished=0
        self._rounds=0

    def status(self):
        """In uncertain server-run results, rounds and batches_started are upper bounds."""
        return dict(state=self._state,batches_started=self._batches,batches_finished=self._finished,
                    rounds=self._rounds,dispatch_enabled=False)

    def _finish(self,state,claim=None):
        self._state=state
        return dict(self.status(),claim=claim)

    async def run(self,token,*,stop=None):
        _validate_run(token,stop)
        if self._state!="ready":
            raise RuntimeError("task poll supervisor is single-use")
        self._state="running"
        stop=stop if stop is not None else asyncio.Event()
        try:
            with self._journal.supervision() as session:
                if self._server_guarded_run:
                    if stop.is_set():
                        return self._finish("stopped")
                    poller=NativeTaskClaimPoller(**dict(self._config,task_ids=list(self._config["task_ids"])))
                    try:
                        result=await poller.run(token,stop=stop,_session=session)
                    finally:
                        self._rounds=poller.status()["rounds"]
                        self._batches=poller.supervised_batches_started
                    # Count finished batches only after the complete response
                    # and durable terminal journal write both succeeded.
                    self._finished=self._batches
                    if result["state"]=="claim_acquired":
                        return self._finish("claim_acquired",result["claim"])
                    if result["state"]=="stopped" or stop.is_set():
                        return self._finish("stopped")
                    if result["state"]!="poll_limit":
                        raise RuntimeError("unexpected supervised poll state")
                    return self._finish("batch_limit")
                for index in range(self._max_batches):
                    if stop.is_set():
                        return self._finish("stopped")
                    options=dict(self._config,task_ids=list(self._config["task_ids"]))
                    poller=NativeTaskClaimPoller(**options)
                    self._batches+=1
                    try:
                        result=await poller.run(token,stop=stop,_session=session)
                    finally:
                        self._rounds+=poller.status()["rounds"]
                    self._finished+=1
                    # Only a successful, durably recorded idle limit can
                    # launch another batch. Claim metadata never enters status.
                    if result["state"]=="claim_acquired":
                        return self._finish("claim_acquired",result["claim"])
                    if result["state"]=="stopped" or stop.is_set():
                        return self._finish("stopped")
                    if result["state"]!="poll_limit":
                        raise RuntimeError("unexpected task poll state")
                    if index+1<self._max_batches:
                        try:
                            await asyncio.wait_for(stop.wait(),timeout=self._batch_interval)
                        except TimeoutError:
                            continue
                        return self._finish("stopped")
                return self._finish("batch_limit")
        except asyncio.CancelledError:
            self._state="inspection_required"
            raise
        except Exception:
            self._state="inspection_required"
            raise TaskClaimPollError("task poll supervision stopped; inspect journal and native state") from None
        except BaseException:
            self._state="inspection_required"
            raise

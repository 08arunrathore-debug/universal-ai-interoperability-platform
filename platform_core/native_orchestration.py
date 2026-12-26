"""Optional Temporal and LangGraph bridge to the guarded native supervisor.

Only an operator-pinned, single-use run is accepted. The Temporal server is
trusted; neither workflow input nor graph state carries native credentials,
task payloads, claim identifiers or executable approval authority.
"""
import asyncio
from datetime import timedelta
import hmac
import re
from typing_extensions import TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from temporalio import activity
from temporalio.common import WorkflowIDReusePolicy
from temporalio.exceptions import ApplicationError

from .native_workflow_execution import NativeWorkflowExecution
from .native_temporal_workflow import NativeClaimWorkflow


def _nonce(value):
    if type(value) is not str or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("operator-generated native run nonce required")
    return value


class _State(TypedDict, total=False):
    summary: dict


class NativeClaimCoordinator:
    def __init__(self, execution):
        if type(execution) is not NativeWorkflowExecution:
            raise TypeError("guarded native execution required")
        self.execution = execution
        graph = StateGraph(_State)
        graph.add_node("supervise", self._supervise)
        graph.add_edge(START, "supervise")
        graph.add_edge("supervise", END)
        self._graph = graph.compile()

    async def _supervise(self, state):
        return {"summary": await self.execution.run()}

    async def run(self):
        with tracing_context(enabled=False):
            result = await self._graph.ainvoke({}, config={"callbacks": [], "recursion_limit": 3})
        return result["summary"]


class NativeClaimActivities:
    def __init__(self, coordinator, nonce):
        if type(coordinator) is not NativeClaimCoordinator:
            raise TypeError("native claim coordinator required")
        self.coordinator, self.nonce = coordinator, _nonce(nonce)
        self._accepted = False

    @activity.defn(name="run_native_claim_supervision")
    async def execute(self, nonce: str) -> dict:
        info = activity.info()
        if (type(nonce) is not str or not re.fullmatch(r"[a-f0-9]{64}", nonce)
                or not hmac.compare_digest(nonce, self.nonce)
                or info.workflow_id != "native-claim-" + self.nonce or info.attempt != 1):
            raise ApplicationError("Invalid native run authorization", non_retryable=True)
        if self._accepted:
            raise ApplicationError("Native run already accepted", non_retryable=True)
        self._accepted = True
        task = asyncio.create_task(self.coordinator.run())
        try:
            while not task.done():
                activity.heartbeat()
                await asyncio.wait({task}, timeout=2)
            return task.result()
        except asyncio.CancelledError:
            await self._drain(task)
            raise
        except Exception:
            await self._drain(task)
            raise ApplicationError("Native supervision requires operator inspection",
                                   non_retryable=True) from None

    async def _drain(self, task):
        # Keep the graph and guarded lifespan alive until the DB call drains.
        self.coordinator.execution.service._request_stop()
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
            except Exception:
                break
        if not task.cancelled():
            task.exception()



async def start_native_claim_workflow(client, nonce, *, task_queue="native-claim-supervision"):
    """Trusted operator SDK client only; no automatic retry or duplicate reuse."""
    nonce = _nonce(nonce)
    if not isinstance(task_queue, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", task_queue):
        raise ValueError("explicit bounded native task queue required")
    return await client.start_workflow(NativeClaimWorkflow.run, nonce,
        id="native-claim-" + nonce, task_queue=task_queue,
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
        execution_timeout=timedelta(minutes=12), rpc_timeout=timedelta(seconds=10))

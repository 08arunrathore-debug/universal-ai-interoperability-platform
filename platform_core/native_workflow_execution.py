"""Single-use guarded native supervision, with aggregate-only output.

The existing ASGI lifespan owns readiness, journaling and cooperative drain.
No network listener is opened by this adapter.
"""
import asyncio

from .native_workflow_service import NativeWorkflowService


class NativeWorkflowExecution:
    def __init__(self, service):
        if (type(service) is not NativeWorkflowService or service._journal is None
                or not service._require_operational_preflight
                or not service._require_project_claim_fence
                or service._supervisor.max_rounds != 1):
            raise ValueError("one-round journaled strict preflight and project claim fence required")
        self.service = service
        self._used = False

    async def _drive(self):
        app = self.service.create_app(monitor_interval=1)
        async with app.router.lifespan_context(app):
            while self.service.status()["state"] in ("ready", "running"):
                await asyncio.sleep(0.05)
        # Lifespan exit drains the supervisor, including the journal write.
        status = self.service.status()
        if (self.service.report() is None or status["journal_status"] != "recorded"
                or status["state"] not in ("completed", "claim_acquired", "inspection_required",
                                           "stopped", "poll_limit")
                or status["dispatch_enabled"] is not False):
            raise RuntimeError("native supervision requires operator inspection")
        return {key: status[key] for key in ("state", "workflow_count", "rounds",
            "steps_started", "steps_finished", "outcomes", "errors", "dispatch_enabled")}

    async def run(self):
        if self._used:
            raise RuntimeError("native supervision is single-use")
        self._used = True
        # A timed-out/cancelled Activity may have committed a native claim.
        # Do not cancel the in-flight guarded lifespan or abandon its thread.
        execution = asyncio.create_task(self._drive())
        cancelled = False
        while not execution.done():
            try:
                await asyncio.shield(execution)
            except asyncio.CancelledError:
                cancelled = True
                self.service._request_stop()
            except Exception:
                if not cancelled:
                    raise
        if cancelled:
            # Retrieve any exception without disclosing it to workflow history.
            if not execution.cancelled():
                execution.exception()
            raise asyncio.CancelledError
        return execution.result()

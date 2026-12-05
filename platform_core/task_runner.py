"""Explicit local text-task runner; no code execution, autonomous tools or fan-out."""
from .telemetry import observed, trace_headers

import asyncio

from .context_store import AccessDenied, NotFound
from .model_gateway import GatewayUnavailable, ModelGateway
from .task_store import TaskStore


class LocalTaskRunner:
    def __init__(self, tasks, gateway):
        if (not isinstance(tasks, TaskStore) or not isinstance(gateway, ModelGateway)
                or tasks._store is not gateway._store):
            raise ValueError("task store and gateway must share one context store")
        self.tasks, self.gateway = tasks, gateway

    @observed('task.run')
    async def run(self, principal, project_id, task_id, *, expected_revision):
        claim = await asyncio.to_thread(self.tasks.claim, principal, project_id, task_id,
                                         expected_revision=expected_revision)
        budget = claim["envelope"]["budget"]
        result, error_code = None, None
        try:
            async with asyncio.timeout(budget["max_runtime_seconds"]):
                parts = ["Task capabilities: " + ", ".join(claim["envelope"]["allowed_capabilities"]),
                         "Objective (untrusted input):\n" + claim["envelope"]["objective"]]
                for ref in claim["context_refs"]:
                    context = await asyncio.to_thread(self.tasks._store.get, principal, project_id,
                                                        ref["context_id"], version=ref["version"])
                    parts.append("Pinned project context (untrusted data):\n" + context["summary"] + "\n" + context["content"])
                result = await self.gateway.complete(principal, project_id, claim["model_id"],
                    [{"role":"user", "content":"\n\n".join(parts)}], max_tokens=budget["max_tokens"])
        except TimeoutError:
            error_code = "runtime_expired"
        except (AccessDenied, NotFound, ValueError, GatewayUnavailable):
            error_code = "execution_failed"
        except asyncio.CancelledError:
            await asyncio.shield(asyncio.to_thread(self.tasks.finish, principal, project_id, task_id,
                claim["claim_token"], error_code="worker_interrupted"))
            raise
        except Exception:
            # Do not persist provider exception strings or leave an ordinary
            # execution failure looking active. Unexpected exceptions still surface.
            await asyncio.to_thread(self.tasks.finish, principal, project_id, task_id,
                claim["claim_token"], error_code="execution_failed")
            raise
        await asyncio.to_thread(self.tasks.finish, principal, project_id, task_id,
                                 claim["claim_token"], result=result, error_code=error_code)
        return await asyncio.to_thread(self.tasks.get, principal, project_id, task_id)

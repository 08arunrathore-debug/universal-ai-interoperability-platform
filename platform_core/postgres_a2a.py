"""Native, workload-authenticated A2A 0.3 text-task subset; no dispatch."""
import json

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from .a2a_adapter import _endpoint, _RPCError, _unique
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound, _identifier
from .postgres_api import _native_http_base
from .postgres_execution_attempts import _attempt, _claim, _clock, _deadline, _outcome
from .postgres_persistence import PostgresDatabase
from .postgres_task_intents import PostgresTaskIntentStore, _budget
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry


class _Observation(PostgresTaskIntentStore):
    """Read a single native snapshot, validating both intent and outcome."""
    def observe(self, principal, project, ident, agent):
        _identifier(ident, "task_id")
        with self._tx(read_only=True) as conn:
            item, _ = self._load(conn, principal, project, ident)
            if item["target_agent"] != agent:
                raise NotFound("task unavailable")
            key = (principal.tenant_id, project)
            try:
                claim = _claim(conn, key, ident)
            except NotFound:
                return _project(item)
            now = _clock(conn)
            deadline = _deadline(claim, item, now)
            attempt = _attempt(conn, key, ident, claim, item, deadline)
            outcome = _outcome(conn, key, ident, claim, attempt, deadline)
            return _project(item, claim, attempt, outcome, now >= deadline)


def _project(item, claim=None, attempt=None, outcome=None, expired=False):
    state = {"approval": "input-required", "approved": "submitted",
             "cancelled": "canceled"}[item["status"]]
    timestamp = item["updated_at"]
    if claim:
        # Cancellation of an intent cannot prove an already claimed side effect
        # stopped. Expiry is likewise not proof of failure or non-execution.
        state = ("unknown" if expired or item["status"] == "cancelled"
                 else "working" if attempt else "submitted")
        timestamp = attempt["started_at"] if attempt else claim["claimed_at"]
    if outcome:
        state = "completed" if outcome["status"] == "completed" else "unknown"
        timestamp = outcome["recorded_at"]
    ident = item["task_id"]
    result = {"kind": "task", "id": ident, "contextId": ident,
              "status": {"state": state, "timestamp": timestamp},
              "metadata": {"revision": item["revision"],
                           "approvalRequired": state == "input-required"}}
    if state == "completed":
        result["artifacts"] = [{"artifactId": ident + "-result",
                                "parts": [{"kind": "text", "text": outcome["result"]}]}]
    return result


def _parse(value):
    if (not isinstance(value, dict) or set(value) != {"jsonrpc", "id", "method", "params"}
            or value["jsonrpc"] != "2.0" or type(value["id"]) not in (str, int)
            or isinstance(value["id"], str) and len(value["id"]) > 128):
        raise _RPCError(-32600, "Invalid JSON-RPC request")
    return value["id"], value["method"], value["params"]


def _message(params):
    if set(params) != {"message"}:
        raise _RPCError(-32004, "Only new non-streaming text tasks are supported")
    message = params["message"]
    if (not isinstance(message, dict) or set(message) != {"kind", "role", "messageId", "parts"}
            or message["kind"] != "message" or message["role"] != "user"
            or not isinstance(message["parts"], list) or not 1 <= len(message["parts"]) <= 32):
        raise _RPCError(-32602, "Invalid text message")
    if any(not isinstance(part, dict) or set(part) != {"kind", "text"} or part["kind"] != "text"
           or not isinstance(part["text"], str) for part in message["parts"]):
        raise _RPCError(-32005, "Only text parts are supported")
    return message["messageId"], "\n\n".join(part["text"] for part in message["parts"])


def create_postgres_a2a_app(intent_database, attempt_database, bindings, verifier, *,
                            audit_store, workloads, project_id, agent_id, capabilities,
                            public_url, max_tokens=256, max_runtime_seconds=60):
    """Separate opt-in listener with fixed operator route and budget limits.

    Serve only via verified TLS peer adapter and native deployment guard.
    Certificate registry is security metadata; task records remain native.
    """
    capabilities = _endpoint(project_id, agent_id, capabilities, public_url)
    _budget(max_tokens, max_runtime_seconds)
    if (not isinstance(intent_database, PostgresDatabase)
            or not isinstance(attempt_database, PostgresDatabase)
            or intent_database.target.database != attempt_database.target.database
            or intent_database.target.role == attempt_database.target.role
            or type(bindings) is not NativeServiceBindings
            or not isinstance(verifier, TokenVerifier)
            or not isinstance(audit_store, ContextStore)
            or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store):
        raise ValueError("distinct native intent and attempt roles and workload identity required")
    app, principal_for, invoke = _native_http_base(bindings, verifier, audit_store,
                                                   database_type=_ServiceDatabase, workloads=workloads,
                                                   max_body_bytes=65536)
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}

    @app.get("/.well-known/agent-card.json")
    async def card():
        return JSONResponse({"protocolVersion": "0.3.0", "name": agent_id,
            "description": "Private workload text tasks with independent human approval.",
            "url": public_url, "preferredTransport": "JSONRPC", "version": "1.0.0",
            "capabilities": {"streaming": False, "pushNotifications": False, "stateTransitionHistory": False},
            "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
            "securitySchemes": {"workloadTLS": {"type": "mutualTLS"},
                                "workloadBearer": {"type": "http", "scheme": "bearer"}},
            "security": [{"workloadTLS": [], "workloadBearer": []}],
            "skills": [{"id": cap, "name": cap, "description": "Approval-gated text task: " + cap,
                        "tags": ["local", "approval-required"]} for cap in capabilities]}, headers=headers)

    @app.post("/a2a")
    async def rpc(request: Request):
        identifier = None
        method = None

        def error(code, message, status=200, extra=None):
            return JSONResponse({"jsonrpc": "2.0", "id": identifier,
                                 "error": {"code": code, "message": message}},
                                status_code=status, headers={**headers, **(extra or {})})
        try:
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                return error(-32600, "JSON content type required", 415)
            try:
                value = json.loads(await request.body(), object_pairs_hook=_unique,
                                   parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError, RecursionError):
                return error(-32700, "Invalid JSON payload")
            identifier, method, params = _parse(value)
            if not isinstance(params, dict):
                raise _RPCError(-32602, "Invalid method parameters")
            scope = {"message/send": ("task.submit", "task.read"),
                     "tasks/get": "task.read", "tasks/cancel": ("task.cancel", "task.read")}
            if not isinstance(method, str) or method not in scope:
                if isinstance(method, str) and method.startswith("tasks/pushNotificationConfig/"):
                    raise _RPCError(-32003, "Push notifications are not supported")
                raise _RPCError(-32601, "Method not found")
            actor = await principal_for(request.headers.getlist("authorization"), scope[method])

            async def observe(ident):
                return await invoke(_Observation, attempt_database, "observe", actor, project_id, ident, agent_id)

            if method == "message/send":
                key, objective = _message(params)
                item = await invoke(PostgresTaskIntentStore, intent_database, "submit", actor,
                    project_id, agent_id, objective, key, capabilities, [],
                    max_tokens=max_tokens, max_runtime_seconds=max_runtime_seconds)
                result = await observe(item["task_id"])
            else:
                if set(params) != {"id"}:
                    raise _RPCError(-32602, "Task ID required")
                _identifier(params["id"], "task_id")
                result = await observe(params["id"])
                if method == "tasks/cancel":
                    # Only pending approval is cancellable here. Native CAS
                    # rejects a concurrent approval. Never claim to stop work.
                    if result["status"]["state"] != "input-required":
                        raise _RPCError(-32002, "Task cannot be canceled")
                    item = await invoke(PostgresTaskIntentStore, intent_database, "cancel", actor,
                        project_id, params["id"], expected_revision=result["metadata"]["revision"])
                    result = _project(item)
            return JSONResponse({"jsonrpc": "2.0", "id": identifier, "result": result}, headers=headers)
        except HTTPException as exc:
            return error(-32000 if exc.status_code in (401, 403) else -32603,
                         "Authentication or scope rejected" if exc.status_code in (401, 403)
                         else "Authentication service unavailable", exc.status_code, exc.headers)
        except _RPCError as exc:
            return error(exc.code, exc.message)
        except (AccessDenied, NotFound, ContentRejected):
            return error(-32001, "Task or agent not found")
        except Conflict:
            return error(-32002 if method == "tasks/cancel" else -32602, "Task state changed")
        except (ValueError, TypeError):
            return error(-32602, "Invalid method parameters")
        except Exception:
            return error(-32603, "Task service unavailable")
    return app

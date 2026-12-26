"""Signed n8n ingress to native task intents; never approves or executes tasks."""
import hashlib
import hmac
import json
import re
import time

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse

from .agent_registry import _capabilities
from .content_policy import ContentRejected
from .context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal, _identifier
from .postgres_api import _native_http_base
from .postgres_context_store import _pg_text
from .postgres_persistence import PostgresDatabase
from .postgres_task_intents import PostgresTaskIntentStore, _budget
from .postgres_workload_api import NativeServiceBindings, _ServiceDatabase
from .token_verifier import TokenVerifier
from .workload_identity import WorkloadRegistry


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def _verify(raw, stamps, signatures, key):
    if (len(stamps) != 1 or len(signatures) != 1
            or not re.fullmatch(r"[0-9]{10}", stamps[0])
            or not re.fullmatch(r"[0-9a-f]{64}", signatures[0])
            or abs(time.time() - int(stamps[0])) > 300):
        raise HTTPException(401, "Invalid event signature")
    expected = hmac.new(key, stamps[0].encode("ascii") + b"." + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signatures[0], expected):
        raise HTTPException(401, "Invalid event signature")


def _event(raw):
    try:
        event = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if type(event) is not dict or set(event) != {"event_id", "objective"}:
            raise ValueError("invalid event")
        ident = event["event_id"]
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,120}", ident):
            raise ValueError("bounded ASCII event ID required")
        _pg_text(event["objective"], "objective", 16384)
        return ident, event["objective"]
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise HTTPException(422, "Invalid event payload") from None


def _signing_key(value):
    if type(value) is not bytes or not 32 <= len(value) <= 128:
        raise ValueError("distinct 32–128 byte signing key required")
    return value


def create_postgres_n8n_app(intent_database, bindings, verifier, *, audit_store, workloads,
                           service_principal, project_id, agent_id, capabilities, signing_key,
                           max_tokens=256, max_runtime_seconds=60):
    """Private ingress, fixed to one operator-enrolled workload and project.

    The native intent store is the durable idempotency and authorization
    boundary. It has no approval, dispatch, outbound or provider routes.
    """
    _identifier(project_id, "project_id")
    _identifier(agent_id, "agent_id")
    capabilities = _capabilities(capabilities)
    _budget(max_tokens, max_runtime_seconds)
    signing_key = _signing_key(signing_key)
    if (not isinstance(intent_database, PostgresDatabase)
            or type(bindings) is not NativeServiceBindings
            or type(service_principal) is not Principal
            or set(bindings._bindings.values()) != {service_principal}
            or not isinstance(verifier, TokenVerifier)
            or not isinstance(audit_store, ContextStore)
            or type(workloads) is not WorkloadRegistry or workloads._store is not audit_store):
        raise ValueError("fixed native intent role and single mapped workload required")
    app, principal_for, invoke = _native_http_base(bindings, verifier, audit_store,
        database_type=_ServiceDatabase, workloads=workloads, max_body_bytes=65536)

    @app.post("/n8n/events", status_code=202)
    async def receive(request: Request):
        actor = await principal_for(request.headers.getlist("authorization"), ("task.submit", "task.read"))
        if actor != service_principal:
            raise HTTPException(403, "Workload unavailable")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "JSON content type required")
        if request.headers.get("content-encoding", "identity").lower() != "identity":
            raise HTTPException(415, "Encoded event rejected")
        raw = await request.body()
        _verify(raw, request.headers.getlist("x-uaip-timestamp"),
                request.headers.getlist("x-uaip-signature"), signing_key)
        ident, objective = _event(raw)
        try:
            # Prefix separates connector requests from ordinary task keys. The
            # exact ID remains in the native DLP-checked request key.
            item = await invoke(PostgresTaskIntentStore, intent_database, "submit", actor,
                project_id, agent_id, objective, "n8n:" + ident, capabilities, [],
                max_tokens=max_tokens, max_runtime_seconds=max_runtime_seconds)
        except (AccessDenied, NotFound, ContentRejected):
            raise HTTPException(404, "Task unavailable") from None
        except Conflict:
            raise HTTPException(409, "Event conflicts with an existing task; inspect current state") from None
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid event payload") from None
        # Acceptance is not completion or execution authority. No raw payload,
        # credential, binding, budget or provider result is returned.
        return JSONResponse({"accepted": True, "event_id": ident, "task_id": item["task_id"],
                             "intent_status": item["status"], "execution_enabled": False},
                            status_code=202, headers={"Cache-Control": "no-store",
                                                     "X-Content-Type-Options": "nosniff"})
    return app

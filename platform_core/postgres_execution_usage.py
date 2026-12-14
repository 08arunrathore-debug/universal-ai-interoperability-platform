"""Project-scoped cumulative output allowance reporting, not provider billing."""
from .context_store import AccessDenied, IntegrityError
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_execution_admission import _budget
from .postgres_knowledge_authorization import _subject
from .model_gateway import LocalModelTarget

_STATES = ("admitted", "claimed", "started", "completed", "unknown")


def _summarize(limit, reserved, rows):
    """Validate bounded aggregate results before exposing counters."""
    states = {state: {"count": 0, "reserved_output_tokens": 0} for state in _STATES}
    seen = set()
    reported = 0
    for state, count, tokens, usage in rows:
        if (state not in states or state in seen
                or any(type(value) is not int for value in (count, tokens, usage))
                or not 1 <= count <= tokens <= 4096 * count
                or not 0 <= usage <= tokens or (state != "completed" and usage != 0)):
            raise IntegrityError("invalid execution usage aggregates")
        seen.add(state)
        states[state] = {"count": count, "reserved_output_tokens": tokens}
        reported += usage
    if (type(limit) is not int or type(reserved) is not int
            or not 0 <= reserved <= limit <= 10**9 or limit == 0
            or sum(s["reserved_output_tokens"] for s in states.values()) != reserved):
        raise IntegrityError("execution allowance totals disagree")
    return {
        "accounting_basis": "cumulative_output_allowance",
        "billing_status": "not_accounted",
        "token_limit": limit,
        "reserved_output_tokens": reserved,
        "remaining_output_tokens": limit - reserved,
        "reported_completed_output_tokens": reported,
        "unknown_reserved_output_tokens": states["unknown"]["reserved_output_tokens"],
        "states": states,
    }


_MAX_MODELS = 100


def _model_summary(base, rows):
    """Keep unknown history distinct from measured zero; reject inconsistent groups."""
    models = []
    seen = set()
    measured = prompt = completion = 0
    if len(rows) > _MAX_MODELS:
        raise IntegrityError("model usage inventory exceeds report limit")
    for model, digest, count, inputs, outputs, reserved, invalid in rows:
        try:
            LocalModelTarget(model,digest,4096)
        except (ValueError,TypeError):
            raise IntegrityError("invalid reported model identity") from None
        if ((model,digest) in seen
                or any(type(n) is not int for n in (count,inputs,outputs,reserved,invalid))
                or invalid != 0 or not 1 <= count <= reserved <= 4096*count
                or not 0 <= inputs <= 10**9*count or not 0 <= outputs <= reserved):
            raise IntegrityError("invalid provider usage aggregates")
        seen.add((model,digest))
        measured += count
        prompt += inputs
        completion += outputs
        models.append({"model":model,"model_digest":digest,"completed_executions":count,
            "prompt_tokens":str(inputs),"completion_tokens":outputs,
            "reserved_output_tokens":reserved})
    completed = base["states"]["completed"]["count"]
    reported = base["reported_completed_output_tokens"]
    if (measured > completed or completion > reported
            or sum(m["reserved_output_tokens"] for m in models) >
                base["states"]["completed"]["reserved_output_tokens"]
            or reported-completion > 4096*(completed-measured)):
        raise IntegrityError("provider usage disagrees with completed outcomes")
    return {
        "source":"local_provider_report",
        "coverage_basis":"completed_execution_records",
        "completed_executions":completed,
        "measured_completed_executions":measured,
        "unmeasured_completed_executions":completed-measured,
        "measured_prompt_tokens":str(prompt),
        "measured_completion_tokens":completion,
        "unmeasured_reported_completion_tokens":reported-completion,
        "models":models,
    }


class PostgresExecutionUsage:
    """Read aggregate metadata only under live human audit/task authorization."""

    def __init__(self, database, *, accounting_version=18):
        if type(accounting_version) is not int or accounting_version not in (18,19):
            raise ValueError("reviewed accounting version required")
        self._accounting_version=accounting_version
        self._tx = PostgresContextStore(database)._transaction

    def summary(self, actor, project):
        with self._tx(read_only=True) as conn:
            authorize_project(conn, actor, project, operation="task.read")
            authorize_project(conn, actor, project, operation="audit.read")
            key = (actor.tenant_id, project)
            if _subject(conn, *key, actor.user_id)[1] != "human":
                raise AccessDenied("human usage reader required")
            limit, reserved = _budget(conn, key)
            # All joins include the tenant and project key; immutable admission
            # is the accounting unit. Do not select task text or result payload.
            rows = conn.execute("""SELECT state, COUNT(*), SUM(tokens),
                    SUM(CASE WHEN state='completed' THEN reported_tokens ELSE 0 END)
                FROM (
                    SELECT a.tokens, o.reported_tokens,
                        CASE
                            WHEN o.status='completed' AND x.attempt_id IS NOT NULL
                                AND o.attempt_id=x.attempt_id
                                AND o.reported_tokens BETWEEN 0 AND a.tokens
                                THEN 'completed'
                            WHEN o.status='unknown' AND o.reported_tokens IS NULL
                                AND o.attempt_id IS NOT DISTINCT FROM x.attempt_id
                                THEN 'unknown'
                            WHEN o.task_id IS NOT NULL THEN 'invalid'
                            WHEN x.task_id IS NOT NULL THEN 'started'
                            WHEN c.task_id IS NOT NULL THEN 'claimed'
                            ELSE 'admitted'
                        END AS state
                    FROM uai_persistence.execution_admissions a
                    LEFT JOIN uai_persistence.execution_claims c
                        USING (tenant_id,project_id,task_id)
                    LEFT JOIN uai_persistence.execution_attempts x
                        USING (tenant_id,project_id,task_id)
                    LEFT JOIN uai_persistence.execution_outcomes o
                        USING (tenant_id,project_id,task_id)
                    WHERE a.tenant_id=%s AND a.project_id=%s
                ) AS usage GROUP BY state""", key).fetchall()
            result = _summarize(limit, reserved, rows)
            if self._accounting_version==19:
                # Scope every join and report only immutable usage metadata.
                # Exact binding and completion constraints also exist in v19 DDL.
                groups = conn.execute("""SELECT u.model, u.model_digest, COUNT(*),
                    SUM(u.prompt_tokens), SUM(u.completion_tokens),
                    COALESCE(SUM(a.tokens),0),
                    SUM(CASE WHEN a.task_id IS NULL OR o.task_id IS NULL OR x.task_id IS NULL
                        OR c.task_id IS NULL OR u.source<>'local_provider_report'
                        OR u.status<>'completed' OR o.status<>'completed'
                        OR u.completion_tokens<>o.reported_tokens
                        OR u.outcome_binding<>o.outcome_binding
                        OR u.claim_id<>o.claim_id OR u.attempt_id<>o.attempt_id
                        OR u.attempt_id<>x.attempt_id OR u.claim_id<>x.claim_id
                        OR u.claim_id<>c.claim_id OR u.dispatch_binding<>c.dispatch_binding
                        OR u.completion_tokens>a.tokens
                        THEN 1 ELSE 0 END)
                    FROM uai_persistence.execution_token_usage u
                    LEFT JOIN uai_persistence.execution_admissions a
                        USING(tenant_id,project_id,task_id)
                    LEFT JOIN uai_persistence.execution_outcomes o
                        USING(tenant_id,project_id,task_id)
                    LEFT JOIN uai_persistence.execution_attempts x
                        USING(tenant_id,project_id,task_id)
                    LEFT JOIN uai_persistence.local_dispatch_consents c
                        USING(tenant_id,project_id,task_id)
                    WHERE u.tenant_id=%s AND u.project_id=%s
                    GROUP BY u.model,u.model_digest
                    ORDER BY u.model COLLATE "C",u.model_digest COLLATE "C"
                    LIMIT 101""", key).fetchall()
                result["provider_usage"] = _model_summary(result, groups)
            return result

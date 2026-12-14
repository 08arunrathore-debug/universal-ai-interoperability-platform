"""Project-scoped cumulative output allowance reporting, not provider billing."""
from .context_store import AccessDenied, IntegrityError
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_execution_admission import _budget
from .postgres_knowledge_authorization import _subject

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


class PostgresExecutionUsage:
    """Read aggregate metadata only under live human audit/task authorization."""

    def __init__(self, database):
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
            return _summarize(limit, reserved, rows)

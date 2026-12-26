"""Bounded, operator-reviewed recovery across independently assigned workers.

Reuse native attempt-role authorization and terminal outcomes. The inventory
is a current observation, never a lease, execution grant or retry instruction.
"""
import hmac
import re

from .context_store import AccessDenied, Conflict, IntegrityError, _identifier
from .postgres_authorization import authorize_project
from .postgres_execution_attempts import (
    PostgresExecutionAttempts, _claim, _deadline, _attempt, _outcome, _hash)
from .postgres_knowledge_authorization import _subject
from . import postgres_execution_attempts as native_attempts

MAX_WORKERS = 32
MAX_CLAIMS = 64


def _workers(values):
    if type(values) not in (list, tuple) or not 1 <= len(values) <= MAX_WORKERS:
        raise ValueError("explicit bounded worker inventory required")
    for worker in values:
        _identifier(worker, "worker")
    if len(set(values)) != len(values):
        raise ValueError("unique workers required")
    return tuple(sorted(values))


class PostgresWorkerRecovery:
    """Trusted operator composition using the existing restricted attempt role.

    A single serializable transaction reobserves the entire bounded inventory
    and writes only unknown terminal outcomes for expired claims. Exceptions
    propagate without retry, including an uncertain commit.
    """
    def __init__(self, database):
        self._attempts = PostgresExecutionAttempts(database)
        self._tx = self._attempts._tx

    def _observe(self, conn, reviewer, project, workers):
        authorize_project(conn, reviewer, project, operation="task.execution.recover")
        authorize_project(conn, reviewer, project, operation="task.read")
        key = (reviewer.tenant_id, project)
        if _subject(conn, *key, reviewer.user_id)[1] != "human":
            raise AccessDenied("human recovery operator required")
        now = native_attempts._clock(conn)
        pending = []
        evidence = []
        for worker in workers:
            # No cross-tenant/project inventory, arbitrary query, or scan of
            # terminal results. Fetch one extra row to fail closed on overflow.
            rows = conn.execute("""SELECT c.task_id FROM uai_persistence.execution_claims c
                WHERE c.tenant_id=%s AND c.project_id=%s AND c.worker=%s
                AND NOT EXISTS (SELECT 1 FROM uai_persistence.execution_outcomes o
                    WHERE o.tenant_id=c.tenant_id AND o.project_id=c.project_id
                    AND o.task_id=c.task_id AND o.claim_id=c.claim_id
                    AND o.status IN ('completed','unknown'))
                ORDER BY c.task_id LIMIT %s""", (*key, worker, MAX_CLAIMS + 1 - len(pending))).fetchall()
            for (task,) in rows:
                # Per-task visibility and all existing claim/attempt binding
                # checks precede disclosure, even for active claims.
                _identifier(task, "task")
                item, _ = self._attempts._admission._intents._load(conn, reviewer, project, task)
                if len(pending) == MAX_CLAIMS:
                    raise Conflict("pending recovery inventory exceeds limit; inspect smaller scope")
                claim = _claim(conn, key, task)
                if claim["worker"] != worker:
                    raise IntegrityError("recovery worker binding mismatch")
                deadline = _deadline(claim, item, now)
                attempt = _attempt(conn, key, task, claim, item, deadline)
                if _outcome(conn, key, task, claim, attempt, deadline) is not None:
                    raise IntegrityError("recovery inventory changed")
                state = "expired" if now >= deadline else ("started" if attempt else "claimed")
                public = dict(task_id=task, claim_id=claim["claim_id"], worker=worker,
                              deadline=deadline.isoformat(), state=state, attempt_started=attempt is not None)
                pending.append((public, claim, attempt))
                evidence.append([public, item["binding"], item["revision"], claim["binding"],
                                 claim["deployment_binding"], claim["tokens"],
                                 attempt["action_binding"] if attempt else None])
        digest = _hash(["native-worker-recovery-v1", *key, reviewer.user_id, workers, evidence])
        return now, pending, digest

    def preview(self, reviewer, project, workers):
        workers = _workers(workers)
        with self._tx(read_only=True) as conn:
            now, pending, digest = self._observe(conn, reviewer, project, workers)
        return dict(workers=list(workers), observed_at=now.isoformat(),
                    claims=[public for public, _, _ in pending],
                    expired_count=sum(public["state"] == "expired" for public, _, _ in pending),
                    review_digest=digest, dispatch_enabled=False)

    def quarantine(self, reviewer, project, workers, *, expected_review_digest, consent):
        workers = _workers(workers)
        if (consent is not True or type(expected_review_digest) is not str
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", expected_review_digest)):
            raise ValueError("explicit reviewed recovery inventory required")
        with self._tx(read_only=False) as conn:
            now, pending, digest = self._observe(conn, reviewer, project, workers)
            if not hmac.compare_digest(digest, expected_review_digest):
                raise Conflict("recovery inventory changed; preview again")
            expired = [(public, claim, attempt) for public, claim, attempt in pending
                       if public["state"] == "expired"]
            if not expired:
                raise Conflict("no expired claims require quarantine")
            key = (reviewer.tenant_id, project)
            for public, claim, attempt in expired:
                self._attempts._terminal(conn, key, public["task_id"], claim, attempt,
                                         reviewer.user_id, "unknown", now)
        return dict(status="quarantined", quarantined_count=len(expired),
                    remaining_count=len(pending) - len(expired),
                    review_digest=digest, dispatch_enabled=False)

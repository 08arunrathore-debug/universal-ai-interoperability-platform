"""Staged v19 usage ledger: rehearsal only; not in the active migration chain.

No runtime API imports this module. Activation requires a reviewed migration,
role inventory, recovery/backup contract and local dispatch integration.
"""
import hashlib
import json
import re

from .context_store import Conflict, IntegrityError, _identifier
from .model_gateway import LocalModelTarget
from .postgres_migrations import Migration

CANDIDATE = Migration(19, (
    """ALTER TABLE uai_persistence.execution_outcomes ADD CONSTRAINT execution_usage_outcome_ref
        UNIQUE(tenant_id,project_id,task_id,claim_id,attempt_id,status,reported_tokens,outcome_binding)""",
    """ALTER TABLE uai_persistence.local_dispatch_consents ADD CONSTRAINT execution_usage_consent_ref
        UNIQUE(tenant_id,project_id,task_id,claim_id,dispatch_binding)""",
    """CREATE TABLE uai_persistence.execution_token_usage (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        task_id TEXT COLLATE "C" NOT NULL, claim_id TEXT COLLATE "C" NOT NULL,
        attempt_id TEXT COLLATE "C" NOT NULL, outcome_binding TEXT COLLATE "C" NOT NULL CHECK(outcome_binding ~ '^sha256:[a-f0-9]{64}
        status TEXT COLLATE "C" NOT NULL DEFAULT 'completed' CHECK(status='completed'),
        model TEXT NOT NULL CHECK(octet_length(model) BETWEEN 3 AND 129),
        model_digest TEXT NOT NULL CHECK(model_digest ~ '^[a-f0-9]{64}$'),
        prompt_tokens INTEGER NOT NULL CHECK(prompt_tokens BETWEEN 0 AND 1000000000),
        completion_tokens INTEGER NOT NULL CHECK(completion_tokens BETWEEN 0 AND 4096),
        source TEXT NOT NULL DEFAULT 'local_provider_report' CHECK(source='local_provider_report'),
        usage_binding TEXT NOT NULL CHECK(usage_binding ~ '^[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,task_id),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,attempt_id,status,completion_tokens,outcome_binding)
            REFERENCES uai_persistence.execution_outcomes
            (tenant_id,project_id,task_id,claim_id,attempt_id,status,reported_tokens,outcome_binding),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,dispatch_binding)
            REFERENCES uai_persistence.local_dispatch_consents
            (tenant_id,project_id,task_id,claim_id,dispatch_binding)
    )""",
))

_FIELDS = ("tenant_id", "project_id", "task_id", "claim_id", "attempt_id",
           "outcome_binding", "dispatch_binding", "model", "model_digest",
           "prompt_tokens", "completion_tokens")


def usage_record(*, tenant_id, project_id, task_id, claim_id, attempt_id,
                 outcome_binding, dispatch_binding, target, prompt_tokens,
                 completion_tokens, reserved_tokens):
    """Build metadata from a revalidated trusted dispatch, not request data."""
    if type(target) is not LocalModelTarget:
        raise ValueError("pinned local model target required")
    for name, value in (("tenant_id",tenant_id),("project_id",project_id),
                        ("task_id",task_id),("claim_id",claim_id),("attempt_id",attempt_id)):
        _identifier(value, name)
    for value in (outcome_binding, dispatch_binding):
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
            raise ValueError("exact execution binding required")
    if (type(reserved_tokens) is not int or not 1 <= reserved_tokens <= target.max_tokens
            or type(prompt_tokens) is not int or not 0 <= prompt_tokens <= 10**9
            or type(completion_tokens) is not int or not 0 <= completion_tokens <= reserved_tokens):
        raise ValueError("invalid reported token usage")
    values = (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,
              dispatch_binding,target.model,target.digest,prompt_tokens,completion_tokens)
    binding = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    return dict(zip(_FIELDS, values, strict=True), usage_binding=binding)


def insert_usage(conn, record):
    """Append in the caller's existing terminal-result transaction.

    The candidate is not installed by the runtime. Future callers must derive
    the record from the freshly revalidated local dispatch and actual response.
    No independent commit, update, retry, historical backfill or refund.
    """
    if type(record) is not dict or set(record) != set(_FIELDS) | {"usage_binding"}:
        raise IntegrityError("invalid usage record")
    values = tuple(record[k] for k in _FIELDS)
    expected = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    if record["usage_binding"] != expected:
        raise IntegrityError("usage binding mismatch")
    # Explicitly compare the immutable reservation in addition to the foreign
    # keys binding this record to the completed result and dispatch consent.
    row = conn.execute("""INSERT INTO uai_persistence.execution_token_usage
        (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,dispatch_binding,
         model,model_digest,prompt_tokens,completion_tokens,usage_binding)
        SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
        FROM uai_persistence.execution_admissions a
        WHERE a.tenant_id=%s AND a.project_id=%s AND a.task_id=%s AND a.tokens>=%s
        RETURNING usage_binding""", (*values,record["usage_binding"],*values[:3],record["completion_tokens"])).fetchone()
    if row != (expected,):
        raise Conflict("usage reservation unavailable")
    return dict(record, source="local_provider_report", billing_status="not_accounted")
),
        dispatch_binding TEXT COLLATE "C" NOT NULL CHECK(dispatch_binding ~ '^sha256:[a-f0-9]{64}
        status TEXT COLLATE "C" NOT NULL DEFAULT 'completed' CHECK(status='completed'),
        model TEXT NOT NULL CHECK(octet_length(model) BETWEEN 3 AND 129),
        model_digest TEXT NOT NULL CHECK(model_digest ~ '^[a-f0-9]{64}$'),
        prompt_tokens INTEGER NOT NULL CHECK(prompt_tokens BETWEEN 0 AND 1000000000),
        completion_tokens INTEGER NOT NULL CHECK(completion_tokens BETWEEN 0 AND 4096),
        source TEXT NOT NULL DEFAULT 'local_provider_report' CHECK(source='local_provider_report'),
        usage_binding TEXT NOT NULL CHECK(usage_binding ~ '^[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,task_id),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,attempt_id,status,completion_tokens,outcome_binding)
            REFERENCES uai_persistence.execution_outcomes
            (tenant_id,project_id,task_id,claim_id,attempt_id,status,reported_tokens,outcome_binding),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,dispatch_binding)
            REFERENCES uai_persistence.local_dispatch_consents
            (tenant_id,project_id,task_id,claim_id,dispatch_binding)
    )""",
))

_FIELDS = ("tenant_id", "project_id", "task_id", "claim_id", "attempt_id",
           "outcome_binding", "dispatch_binding", "model", "model_digest",
           "prompt_tokens", "completion_tokens")


def usage_record(*, tenant_id, project_id, task_id, claim_id, attempt_id,
                 outcome_binding, dispatch_binding, target, prompt_tokens,
                 completion_tokens, reserved_tokens):
    """Build metadata from a revalidated trusted dispatch, not request data."""
    if type(target) is not LocalModelTarget:
        raise ValueError("pinned local model target required")
    for name, value in (("tenant_id",tenant_id),("project_id",project_id),
                        ("task_id",task_id),("claim_id",claim_id),("attempt_id",attempt_id)):
        _identifier(value, name)
    for value in (outcome_binding, dispatch_binding):
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
            raise ValueError("exact execution binding required")
    if (type(reserved_tokens) is not int or not 1 <= reserved_tokens <= target.max_tokens
            or type(prompt_tokens) is not int or not 0 <= prompt_tokens <= 10**9
            or type(completion_tokens) is not int or not 0 <= completion_tokens <= reserved_tokens):
        raise ValueError("invalid reported token usage")
    values = (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,
              dispatch_binding,target.model,target.digest,prompt_tokens,completion_tokens)
    binding = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    return dict(zip(_FIELDS, values, strict=True), usage_binding=binding)


def insert_usage(conn, record):
    """Append in the caller's existing terminal-result transaction.

    The candidate is not installed by the runtime. Future callers must derive
    the record from the freshly revalidated local dispatch and actual response.
    No independent commit, update, retry, historical backfill or refund.
    """
    if type(record) is not dict or set(record) != set(_FIELDS) | {"usage_binding"}:
        raise IntegrityError("invalid usage record")
    values = tuple(record[k] for k in _FIELDS)
    expected = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    if record["usage_binding"] != expected:
        raise IntegrityError("usage binding mismatch")
    # Explicitly compare the immutable reservation in addition to the foreign
    # keys binding this record to the completed result and dispatch consent.
    row = conn.execute("""INSERT INTO uai_persistence.execution_token_usage
        (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,dispatch_binding,
         model,model_digest,prompt_tokens,completion_tokens,usage_binding)
        SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
        FROM uai_persistence.execution_admissions a
        WHERE a.tenant_id=%s AND a.project_id=%s AND a.task_id=%s AND a.tokens>=%s
        RETURNING usage_binding""", (*values,record["usage_binding"],*values[:3],record["completion_tokens"])).fetchone()
    if row != (expected,):
        raise Conflict("usage reservation unavailable")
    return dict(record, source="local_provider_report", billing_status="not_accounted")
),
        status TEXT COLLATE "C" NOT NULL DEFAULT 'completed' CHECK(status='completed'),
        model TEXT NOT NULL CHECK(octet_length(model) BETWEEN 3 AND 129),
        model_digest TEXT NOT NULL CHECK(model_digest ~ '^[a-f0-9]{64}$'),
        prompt_tokens INTEGER NOT NULL CHECK(prompt_tokens BETWEEN 0 AND 1000000000),
        completion_tokens INTEGER NOT NULL CHECK(completion_tokens BETWEEN 0 AND 4096),
        source TEXT NOT NULL DEFAULT 'local_provider_report' CHECK(source='local_provider_report'),
        usage_binding TEXT NOT NULL CHECK(usage_binding ~ '^[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,task_id),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,attempt_id,status,completion_tokens,outcome_binding)
            REFERENCES uai_persistence.execution_outcomes
            (tenant_id,project_id,task_id,claim_id,attempt_id,status,reported_tokens,outcome_binding),
        FOREIGN KEY(tenant_id,project_id,task_id,claim_id,dispatch_binding)
            REFERENCES uai_persistence.local_dispatch_consents
            (tenant_id,project_id,task_id,claim_id,dispatch_binding)
    )""",
))

_FIELDS = ("tenant_id", "project_id", "task_id", "claim_id", "attempt_id",
           "outcome_binding", "dispatch_binding", "model", "model_digest",
           "prompt_tokens", "completion_tokens")


def usage_record(*, tenant_id, project_id, task_id, claim_id, attempt_id,
                 outcome_binding, dispatch_binding, target, prompt_tokens,
                 completion_tokens, reserved_tokens):
    """Build metadata from a revalidated trusted dispatch, not request data."""
    if type(target) is not LocalModelTarget:
        raise ValueError("pinned local model target required")
    for name, value in (("tenant_id",tenant_id),("project_id",project_id),
                        ("task_id",task_id),("claim_id",claim_id),("attempt_id",attempt_id)):
        _identifier(value, name)
    for value in (outcome_binding, dispatch_binding):
        if not isinstance(value, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
            raise ValueError("exact execution binding required")
    if (type(reserved_tokens) is not int or not 1 <= reserved_tokens <= target.max_tokens
            or type(prompt_tokens) is not int or not 0 <= prompt_tokens <= 10**9
            or type(completion_tokens) is not int or not 0 <= completion_tokens <= reserved_tokens):
        raise ValueError("invalid reported token usage")
    values = (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,
              dispatch_binding,target.model,target.digest,prompt_tokens,completion_tokens)
    binding = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    return dict(zip(_FIELDS, values, strict=True), usage_binding=binding)


def insert_usage(conn, record):
    """Append in the caller's existing terminal-result transaction.

    The candidate is not installed by the runtime. Future callers must derive
    the record from the freshly revalidated local dispatch and actual response.
    No independent commit, update, retry, historical backfill or refund.
    """
    if type(record) is not dict or set(record) != set(_FIELDS) | {"usage_binding"}:
        raise IntegrityError("invalid usage record")
    values = tuple(record[k] for k in _FIELDS)
    expected = hashlib.sha256(json.dumps(
        ["local-token-usage-v1", *values], ensure_ascii=False,
        separators=(",",":")).encode("utf-8")).hexdigest()
    if record["usage_binding"] != expected:
        raise IntegrityError("usage binding mismatch")
    # Explicitly compare the immutable reservation in addition to the foreign
    # keys binding this record to the completed result and dispatch consent.
    row = conn.execute("""INSERT INTO uai_persistence.execution_token_usage
        (tenant_id,project_id,task_id,claim_id,attempt_id,outcome_binding,dispatch_binding,
         model,model_digest,prompt_tokens,completion_tokens,usage_binding)
        SELECT %s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
        FROM uai_persistence.execution_admissions a
        WHERE a.tenant_id=%s AND a.project_id=%s AND a.task_id=%s AND a.tokens>=%s
        RETURNING usage_binding""", (*values,record["usage_binding"],*values[:3],record["completion_tokens"])).fetchone()
    if row != (expected,):
        raise Conflict("usage reservation unavailable")
    return dict(record, source="local_provider_report", billing_status="not_accounted")

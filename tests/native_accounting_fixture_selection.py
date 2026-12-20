"""Stable selection of the original native task HTTP accounting fixture.

The workflow result rehearsal may produce other completed tasks with identical
provider-reported token totals. Scope to the original requester and immutable
request key; callers still assert exactly one complete, consent-bound row.
"""


def select_original_dispatch(conn):
    return conn.execute("""SELECT o.tenant_id,o.project_id,o.task_id,o.claim_id,o.attempt_id,
            o.outcome_binding,c.dispatch_binding,a.tokens
        FROM uai_persistence.execution_outcomes o
        JOIN uai_persistence.local_dispatch_consents c USING(tenant_id,project_id,task_id,claim_id)
        JOIN uai_persistence.execution_admissions a USING(tenant_id,project_id,task_id)
        JOIN uai_persistence.task_intents i USING(tenant_id,project_id,task_id)
        WHERE o.tenant_id='t' AND o.project_id='native-task-api'
            AND i.requester='writer' AND i.request_key='native-task-api'
            AND o.status='completed' AND o.reported_tokens=4""").fetchall()

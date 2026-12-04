"""Deterministic workflow definition; imports no stores, models or credentials."""
from datetime import timedelta
from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ApplicationError

@workflow.defn
class ApprovedLocalTaskWorkflow:

    @workflow.run
    async def run(self, ticket: dict) -> dict:
        claims = ticket.get('claims') if isinstance(ticket, dict) else None
        runtime = claims.get('runtime_seconds') if isinstance(claims, dict) else None
        if type(runtime) is not int or not 1 <= runtime <= 90:
            raise ApplicationError('Invalid workflow request', non_retryable=True)
        return await workflow.execute_activity('run_approved_local_task', ticket, result_type=dict, start_to_close_timeout=timedelta(seconds=runtime + 30), heartbeat_timeout=timedelta(seconds=15), retry_policy=RetryPolicy(maximum_attempts=1), cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED)

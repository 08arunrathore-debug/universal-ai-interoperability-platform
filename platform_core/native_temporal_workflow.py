"""Deterministic Temporal workflow: one bounded native supervision Activity."""
from datetime import timedelta
import re

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ApplicationError


@workflow.defn
class NativeClaimWorkflow:
    @workflow.run
    async def run(self, nonce: str) -> dict:
        if (type(nonce) is not str or not re.fullmatch(r"[a-f0-9]{64}", nonce)
                or workflow.info().workflow_id != "native-claim-" + nonce):
            raise ApplicationError("Invalid native run identity", non_retryable=True)
        return await workflow.execute_activity("run_native_claim_supervision", nonce,
            result_type=dict, start_to_close_timeout=timedelta(minutes=10),
            heartbeat_timeout=timedelta(seconds=15),
            retry_policy=RetryPolicy(maximum_attempts=1),
            cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED)

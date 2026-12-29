import unittest
from unittest.mock import patch

from platform_core.context_store import Conflict, Principal
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE, SupervisorLeaseFence
from platform_core.postgres_supervisor_lease_host import IsolatedSupervisorLeaseHost


class LeaseHostTests(unittest.TestCase):
    def setUp(self):
        self.db=PostgresDatabase(PostgresTarget("isolated","runtime"),lambda: self.fail("unexpected database"))
        self.worker=Principal("tenant","worker")
        self.first=SupervisorLeaseFence(3,"a"*32)
        self.second=SupervisorLeaseFence(4,"b"*32)
        self.verify=patch("platform_core.postgres_supervisor_lease_host.verify_lease_role").start()
        self.lifecycle=patch("platform_core.postgres_supervisor_lease_host.PostgresSupervisorLeaseCandidate").start()
        self.task=patch("platform_core.postgres_supervisor_lease_host.PostgresExecutionAdmission").start()
        self.addCleanup(patch.stopall)
        self.lifecycle.return_value.acquire.return_value=self.first
        self.host=IsolatedSupervisorLeaseHost(self.db,self.worker,"project",isolated=True,expected_digest=CANDIDATE.digest)

    def test_explicit_acquire_and_rotated_nested_receipt(self):
        with self.assertRaises(Conflict):
            self.host.claim_next(["task"])
        self.assertEqual(self.host.acquire()["generation"],3)
        self.verify.assert_called_once_with(self.db)
        self.task.return_value.claim_next.return_value=dict(state="claim_acquired",
            claim=dict(claim_id="claim",private_lease_fence=self.second),dispatch_enabled=False)
        result=self.host.claim_next(["task"])
        self.assertEqual(result["claim"],{"claim_id":"claim"})
        self.task.assert_called_once_with(self.db,require_project_claim_fence=True,isolated_lease_fence=self.first)
        self.lifecycle.return_value.release.return_value=dict(state="released",generation=5,dispatch_enabled=False)
        self.host.release()
        self.lifecycle.return_value.release.assert_called_once_with(self.worker,"project",self.second)
        with self.assertRaises(Conflict):
            self.host.acquire()

    def test_uncertain_commit_never_retries_or_releases(self):
        self.host.acquire()
        self.task.return_value.claim.side_effect=RuntimeError("uncertain")
        with self.assertRaises(RuntimeError):
            self.host.claim("task",binding="binding")
        for action in (self.host.renew,self.host.release,self.host.acquire):
            with self.assertRaises(Conflict):
                action()
        self.lifecycle.return_value.release.assert_not_called()

    def test_explicit_pin_and_stale_successor(self):
        with self.assertRaises(ValueError):
            IsolatedSupervisorLeaseHost(self.db,self.worker,"project",isolated=True)
        self.host.acquire()
        self.lifecycle.return_value.renew.return_value=self.first
        with self.assertRaises(Exception):
            self.host.renew()
        with self.assertRaises(Conflict):
            self.host.renew()

    def test_idle_renewal_adopts_only_committed_successor(self):
        self.host.acquire()
        self.lifecycle.return_value.renew_idle.return_value=self.second
        result=self.host.renew_idle()
        self.assertEqual(result,dict(state="active",generation=4,dispatch_enabled=False))
        self.lifecycle.return_value.renew_idle.assert_called_once_with(self.worker,"project",self.first)
        self.lifecycle.return_value.renew.assert_not_called()
        self.host.release()
        self.lifecycle.return_value.release.assert_called_once_with(self.worker,"project",self.second)

    def test_uncertain_idle_renewal_consumes_host(self):
        self.host.acquire()
        self.lifecycle.return_value.renew_idle.side_effect=RuntimeError("uncertain")
        with self.assertRaises(RuntimeError):
            self.host.renew_idle()
        for action in (self.host.renew_idle,self.host.release,self.host.renew):
            with self.assertRaises(Conflict):
                action()
        self.lifecycle.return_value.release.assert_not_called()
        self.lifecycle.return_value.renew_idle.assert_called_once()

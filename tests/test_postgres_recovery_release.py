"""Controlled recovery release fail-closed regression tests."""
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_verification import RecoveryManifest, _tables
from platform_core.postgres_recovery_release import (
    ReleaseEvidence, arm_release, _verify_release_gate, _SCOPED,
)
from platform_core.recovery import RecoveryError


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.restore=PostgresDatabase(PostgresTarget("restored","owner"),Mock())
        self.reference=PostgresDatabase(PostgresTarget("reference","owner"),Mock())
        self.manifest=RecoveryManifest(18,16,"a"*64)
        self.evidence=ReleaseEvidence("operator","reviewer","a"*64,"b"*64,"c"*64)
        self.key=b"k"*32

    def test_distinct_reviewers_and_bounded_evidence(self):
        for values in (("same","SAME","a"*64,"b"*64,"c"*64),
                       ("a","b","bad","b"*64,"c"*64),
                       ("a","b","a"*64,"B"*64,"c"*64),
                       ("a","b","a"*64,"b"*64,""),
                       ("bad name","b","a"*64,"b"*64,"c"*64)):
            with self.assertRaises(ValueError):
                ReleaseEvidence(*values)

    def test_explicit_consent_and_distinct_reference_required(self):
        for reference,isolated,consent in (
                (self.reference,True,False),(self.reference,False,True),
                (self.restore,True,True)):
            with self.assertRaises(ValueError):
                arm_release(self.restore,reference,self.manifest,self.key,self.evidence,
                            isolated=isolated,consent=consent)

    @patch("platform_core.postgres_recovery_release.reconcile",return_value={"reconciled":False})
    @patch("platform_core.postgres_recovery_release.verify_manifest")
    def test_catalog_drift_refuses_before_manifest_or_writes(self,verify,reconcile):
        with self.assertRaisesRegex(RecoveryError,"outstanding drift"):
            arm_release(self.restore,self.reference,self.manifest,self.key,self.evidence,
                        isolated=True,consent=True)
        verify.assert_not_called()

    @patch("platform_core.postgres_recovery_release.reconcile",return_value={"reconciled":True})
    @patch("platform_core.postgres_recovery_release.verify_manifest",side_effect=RuntimeError("secret"))
    def test_manifest_failure_redacts_and_never_connects_for_write(self,verify,reconcile):
        with self.assertRaises(RecoveryError) as caught:
            arm_release(self.restore,self.reference,self.manifest,self.key,self.evidence,
                        isolated=True,consent=True)
        self.assertNotIn("secret",str(caught.exception))

    def test_missing_sidecar_refuses_release(self):
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=(None,)
        with self.assertRaisesRegex(RecoveryError,"quarantined"):
            _verify_release_gate(conn)
        conn.execute.assert_called_once()

    def test_every_project_scoped_table_guarded(self):
        excluded={"uai_persistence.schema_migrations","uai_persistence.principal_attributes",
                  "uai_persistence.principal_suspensions"}
        self.assertEqual(set(_SCOPED),set(_tables(18))-excluded)
        self.assertEqual(len(_SCOPED),len(set(_SCOPED)))
        for name in ("execution_claims","execution_attempts","outbox_leases",
                     "outbox_receipts","external_action_requests","connector_credential_uses",
                     "memberships","project_access_policies","audit_events"):
            self.assertIn("uai_persistence."+name,_SCOPED)

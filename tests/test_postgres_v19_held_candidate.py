"""Unit coverage of staged v19 held release evidence."""
import unittest
from unittest.mock import Mock

from platform_core.postgres_fence_backup import FenceManifest
from platform_core.postgres_recovery_release import ReleaseEvidence
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.postgres_v19_held_candidate import (
    _candidate_receipt, _release_candidate_transaction,
)
from platform_core.recovery import RecoveryError


class V19HeldCandidateTests(unittest.TestCase):
    def setUp(self):
        self.conn = Mock()
        self.conn.execute.return_value.fetchone.return_value = (
            "a"*64, "old-operator", "old-reviewer", "b"*64, "c"*64, "d"*64, 19)
        self.evidence = ReleaseEvidence("new-operator", "new-reviewer", "e"*64,"f"*64,"0"*64)
        self.manifest = FenceManifest(RecoveryManifest(19,16,"1"*64),"2"*64)
        self.key = b"k"*32

    def test_receipt_binds_source_target_and_fresh_evidence(self):
        def digest(source="source",target="target",key=self.key):
            return _candidate_receipt(self.conn,self.evidence,self.manifest,source,target,key)
        baseline = digest()
        self.assertEqual(len(baseline),64)
        self.assertEqual(baseline,digest())
        self.assertNotEqual(baseline,digest(target="other"))
        self.assertNotEqual(baseline,digest(source="other"))
        self.assertNotEqual(baseline,digest(key=b"x"*32))

    def test_receipt_rejects_old_version_and_reused_evidence(self):
        with self.assertRaisesRegex(RecoveryError,"fresh target-specific"):
            _candidate_receipt(self.conn,
                ReleaseEvidence("new-operator","new-reviewer","b"*64,"f"*64,"0"*64),
                self.manifest,"source","target",self.key)
        prior = self.conn.execute.return_value.fetchone.return_value
        self.conn.execute.return_value.fetchone.return_value = (*prior[:-1],18)
        with self.assertRaisesRegex(RecoveryError,"previous v19"):
            _candidate_receipt(self.conn,self.evidence,self.manifest,"source","target",self.key)

    def test_invalid_inputs_do_not_execute_sql(self):
        args = dict(manifest=self.manifest,platform_key=self.key,fence_key=self.key,
                    evidence=self.evidence,expected={"reference_database":"reference"},
                    source="source",target="target")
        for overrides in ({"target":"source"},{"target":"reference"},
                          {"expected":{}},{"max_rows":0},{"fence_key":b"x"},
                          {"manifest":FenceManifest(RecoveryManifest(18,16,"1"*64),"2"*64)}):
            with self.assertRaises(ValueError):
                _release_candidate_transaction(self.conn,**(args|overrides))
        self.conn.execute.assert_not_called()

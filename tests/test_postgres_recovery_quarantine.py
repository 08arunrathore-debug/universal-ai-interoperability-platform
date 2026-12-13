"""Operator quarantine orchestration and fail-closed transaction regressions."""
from contextlib import contextmanager
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.postgres_recovery_quarantine import quarantine, _verify_fence
from platform_core.recovery import RecoveryError


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.db = PostgresDatabase(PostgresTarget("restored","owner"),Mock())
        self.conn = Mock()
        self.flags = []
        self.rollbacks = 0
        self.commits = 0
        @contextmanager
        def transaction(**flags):
            self.flags.append(flags)
            try:
                yield self.conn
            except BaseException:
                self.rollbacks += 1
                raise
            else:
                self.commits += 1
        self.db.transaction = transaction
        self.key = b"k"*32
        self.manifest = RecoveryManifest(18,16,"a"*64)
        for name,value in (
                ("_check_isolated_connection",None),("verify_manifest",self.manifest),
                ("SchemaMigrator._ledger",18),("_quarantine",{"projects":1}),
                ("_verify_fence",None)):
            mock = patch("platform_core.postgres_recovery_quarantine."+name,return_value=value)
            setattr(self,name.replace(".","_"),mock.start())
            self.addCleanup(mock.stop)

    def apply(self):
        return quarantine(self.db,self.manifest,self.key,source_database="original",isolated=True)

    def test_atomic_write_and_independent_postcheck(self):
        report = self.apply()
        self.assertTrue(report["quarantined"])
        self.assertFalse(report["activation_allowed"])
        self.assertTrue(report["reconciliation_required"])
        self.assertEqual(self.flags,[{"read_only":True},{},{"read_only":True}])
        self.assertEqual(self._check_isolated_connection.call_count,3)
        self.assertEqual(self._verify_fence.call_count,2)
        self._quarantine.assert_called_once_with(self.conn,self.manifest)

    def test_bad_manifest_or_open_target_never_writes(self):
        self.verify_manifest.side_effect=RuntimeError("sensitive content")
        with self.assertRaises(RecoveryError) as caught:
            self.apply()
        self.assertNotIn("sensitive",str(caught.exception))
        self._quarantine.assert_not_called()
        self.verify_manifest.side_effect=None
        self._check_isolated_connection.side_effect=RecoveryError("open target")
        with self.assertRaises(RecoveryError):
            self.apply()
        self._quarantine.assert_not_called()

    def test_failed_fence_rolls_back_and_never_retries(self):
        self._verify_fence.side_effect=RuntimeError("private database failure")
        with self.assertRaises(RecoveryError):
            self.apply()
        self.assertEqual(self.rollbacks,1)
        self.assertEqual(self.commits,1)
        self._quarantine.assert_called_once()

    def test_failed_committed_postcheck_does_not_retry(self):
        self._verify_fence.side_effect=[None,RecoveryError("postcheck failed")]
        with self.assertRaises(RecoveryError):
            self.apply()
        self.assertEqual(self.commits,2)
        self._quarantine.assert_called_once()

    def test_explicit_isolation_distinct_name_version(self):
        for kwargs in ({"source_database":"original"},
                       {"source_database":"restored","isolated":True}):
            with self.assertRaises(ValueError):
                quarantine(self.db,self.manifest,self.key,**kwargs)
        with self.assertRaises(ValueError):
            quarantine(self.db,RecoveryManifest(17,16,"a"*64),self.key,
                       source_database="original",isolated=True)
        self.assertEqual(self.flags,[])

    def test_schema_drift_rejected_before_mutation(self):
        self.SchemaMigrator__ledger.return_value=17
        with self.assertRaises(RecoveryError):
            self.apply()
        self._quarantine.assert_not_called()


class FenceVerificationTests(unittest.TestCase):
    def test_all_fence_checks_fail_closed(self):
        for index in range(6):
            conn=Mock()
            values=[None]*6
            values[index]=(1,)
            conn.execute.return_value.fetchone.side_effect=values
            with self.assertRaises(RecoveryError):
                _verify_fence(conn)
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=None
        _verify_fence(conn)
        self.assertEqual(conn.execute.call_count,6)

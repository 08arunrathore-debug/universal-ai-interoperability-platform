"""Unit proofs for independently reviewed archive release orchestration."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_release import ReleaseEvidence, _SCOPED
from platform_core.postgres_supervisor_lease_archive import LeaseArchiveCheckpoint
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE, _TABLE
from platform_core.postgres_supervisor_lease_profile import LeaseRehearsalManifest
from platform_core.postgres_supervisor_lease_release import _LEASE_SCOPED, _receipt, release_lease_rehearsal
from platform_core.recovery import RecoveryError

MODULE="platform_core.postgres_supervisor_lease_release"


class LeaseReleaseTests(unittest.TestCase):
    def setUp(self):
        self.root=tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.archive=Path(self.root.name)/"archive"
        self.archive.touch(mode=0o600)
        self.restore=PostgresDatabase(PostgresTarget("target","owner"),lambda:None)
        self.reference=PostgresDatabase(PostgresTarget("reference","owner"),lambda:None)
        self.expected=LeaseArchiveCheckpoint(LeaseRehearsalManifest(CANDIDATE.digest,16,"a"*64),"b"*64,3)
        self.evidence=ReleaseEvidence("operator","reviewer","a"*64,"b"*64,"c"*64)
        self.key=b"k"*32

    def release(self,**kwargs):
        return release_lease_rehearsal(self.restore,self.reference,self.archive,self.key,self.evidence,
                                        isolated=True,consent=True,**kwargs)

    def test_distinct_scope_inventory_and_target_specific_receipt(self):
        self.assertEqual(set(_LEASE_SCOPED),set(_SCOPED)|{_TABLE})
        first=_receipt(self.key,"source","target","reference",self.expected,self.evidence)
        self.assertNotEqual(first,_receipt(self.key,"source","other","reference",self.expected,self.evidence))
        other=ReleaseEvidence("operator","other","a"*64,"b"*64,"c"*64)
        self.assertNotEqual(first,_receipt(self.key,"source","target","reference",self.expected,other))
        with self.assertRaises(ValueError):
            ReleaseEvidence("Operator","operator","a"*64,"b"*64,"c"*64)

    def test_no_consent_or_same_reference_rejected_before_decode(self):
        with patch(MODULE+"._decode") as decode:
            with self.assertRaises(ValueError):
                release_lease_rehearsal(self.restore,self.reference,self.archive,self.key,self.evidence,isolated=True)
            with self.assertRaises(ValueError):
                release_lease_rehearsal(self.restore,self.restore,self.archive,self.key,self.evidence,
                                        isolated=True,consent=True)
            decode.assert_not_called()

    def test_wrong_source_and_reference_fail_before_mutation(self):
        with patch(MODULE+"._decode",return_value=("target",self.expected)), \
                patch(MODULE+"._reference") as ref, patch.object(self.restore,"transaction") as transaction:
            with self.assertRaisesRegex(RecoveryError,"distinct source"):
                self.release()
            ref.assert_not_called()
            transaction.assert_not_called()
        with patch(MODULE+"._decode",return_value=("source",self.expected)), \
                patch(MODULE+"._reference",side_effect=RecoveryError("reference mismatch")), \
                patch.object(self.restore,"transaction") as transaction:
            with self.assertRaisesRegex(RecoveryError,"reference mismatch"):
                self.release()
            transaction.assert_not_called()

    def test_release_order_and_atomic_hold_removal(self):
        conn=Mock()
        events=[]
        @contextmanager
        def tx(*,read_only=False):
            events.append("postcommit" if read_only else "begin")
            yield conn
            events.append("closed" if read_only else "commit")
        def execute(sql,*args):
            if sql.startswith("DROP SCHEMA"):
                events.append("drop")
        conn.execute.side_effect=execute
        with patch.object(self.restore,"transaction",side_effect=tx), \
                patch(MODULE+"._decode",return_value=("source",self.expected)), \
                patch(MODULE+"._reference"), patch(MODULE+"._snapshot_connection",return_value=self.expected), \
                patch(MODULE+"._lease_rows",return_value="c"*64), \
                patch(MODULE+"._quarantine",side_effect=lambda *a: events.append("quarantine") or {}), \
                patch(MODULE+"._verify_fence"), patch(MODULE+"._create_release_sidecar"), \
                patch(MODULE+"._install_guards",side_effect=lambda *a: events.append("guards")) as guards, \
                patch(MODULE+"._postcheck",side_effect=lambda *a,**k: events.append("held" if k["held"] else "checked") or (len(_LEASE_SCOPED),"d","e",4)):
            result=self.release()
        self.assertEqual(events,["begin","quarantine","guards","held","drop","checked","commit",
                                 "postcommit","checked","closed"])
        guards.assert_called_once_with(conn,_LEASE_SCOPED)
        self.assertTrue(result["hold_removed"])
        for field in ("runtime_grants_allowed","connect_granted","activation_allowed","historical_projects_released"):
            self.assertFalse(result[field])

    def test_failed_guard_verification_keeps_hold_and_rolls_back(self):
        conn=Mock()
        events=[]
        @contextmanager
        def tx(*,read_only=False):
            events.append("begin")
            try:
                yield conn
            except Exception:
                events.append("rollback")
                raise
            else:
                events.append("commit")
        with patch.object(self.restore,"transaction",side_effect=tx), \
                patch(MODULE+"._decode",return_value=("source",self.expected)), \
                patch(MODULE+"._reference"), patch(MODULE+"._snapshot_connection",return_value=self.expected), \
                patch(MODULE+"._lease_rows",return_value="c"*64), patch(MODULE+"._quarantine",return_value={}), \
                patch(MODULE+"._verify_fence"), patch(MODULE+"._create_release_sidecar"), \
                patch(MODULE+"._install_guards"), patch(MODULE+"._postcheck",side_effect=RecoveryError("guard mismatch")):
            with self.assertRaisesRegex(RecoveryError,"guard mismatch"):
                self.release()
        self.assertEqual(events,["begin","rollback"])
        self.assertFalse(any(call.args[0].startswith("DROP SCHEMA") for call in conn.execute.call_args_list))

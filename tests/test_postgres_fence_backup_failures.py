"""Failure injection for v2 encrypted archives and offline restore orchestration."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_fence_backup import FenceManifest, backup_fenced, restore_fenced
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.recovery import RecoveryError


class FenceArchiveFailureTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.sealed=self.root/"fenced.enc"
        self.key=b"k"*32
        self.manifest=FenceManifest(RecoveryManifest(18,16,"a"*64),"b"*64)
        self.source=PostgresDatabase(PostgresTarget("source","owner"),Mock())
        self.target=PostgresDatabase(PostgresTarget("restored","owner"),Mock())
        self.tools=Mock()
        self.payload=b"PGDMP"+b"private fixture data"*1000
        self.tools.dump_fenced.side_effect=lambda target,path:path.write_bytes(self.payload)
        self.tools.restore.side_effect=lambda target,path:self.assertEqual(path.read_bytes(),self.payload)
        for name,value in (("_capture",self.manifest),("_verify",None),
                           ("_install_hold",None),("_restore_private_acl",None)):
            mock=patch("platform_core.postgres_fence_backup."+name,return_value=value)
            setattr(self,name,mock.start())
            self.addCleanup(mock.stop)

    def backup(self):
        return backup_fenced(self.source,self.sealed,self.key,tools=self.tools,writers_fenced=True)

    def restore(self,key=None):
        return restore_fenced(self.target,self.sealed,self.key if key is None else key,
                              tools=self.tools,isolated=True)

    def assert_only_encrypted_archive(self):
        self.assertEqual(list(self.root.iterdir()),[self.sealed])
        self.assertNotIn(b"private fixture data",self.sealed.read_bytes())

    def test_tamper_truncate_wrong_key_never_install_hold_or_restore(self):
        self.backup()
        original=self.sealed.read_bytes()
        with self.assertRaises(RecoveryError):
            self.restore(b"x"*32)
        for data in (original[:-1],original[:40]+bytes([original[40]^1])+original[41:],
                     b"bad archive"):
            self.sealed.write_bytes(data)
            with self.assertRaises(RecoveryError):
                self.restore()
            self.assert_only_encrypted_archive()
        self._install_hold.assert_not_called()
        self.tools.restore.assert_not_called()
        self._restore_private_acl.assert_not_called()

    def test_hold_is_installed_before_tool_and_failure_never_retries(self):
        self.backup()
        order=Mock()
        order.attach_mock(self._install_hold,"hold")
        order.attach_mock(self.tools.restore,"restore")
        order.attach_mock(self._restore_private_acl,"acl")
        self.tools.restore.side_effect=RuntimeError("private interrupted restore")
        with self.assertRaises(RecoveryError) as error:
            self.restore()
        self.assertNotIn("private interrupted",str(error.exception))
        self.assertEqual([call[0] for call in order.mock_calls],["hold","restore"])
        self.assert_only_encrypted_archive()

    def test_hold_install_failure_never_calls_archive_client(self):
        self.backup()
        self._install_hold.side_effect=RecoveryError("target already held")
        with self.assertRaises(RecoveryError):
            self.restore()
        self.tools.restore.assert_not_called()
        self._restore_private_acl.assert_not_called()
        self.assert_only_encrypted_archive()

    def test_acl_and_post_restore_verification_fail_without_success_result(self):
        self.backup()
        self._verify.reset_mock()
        self._restore_private_acl.side_effect=RuntimeError("private ACL failure")
        with self.assertRaises(RecoveryError) as error:
            self.restore()
        self.assertNotIn("private ACL",str(error.exception))
        self.tools.restore.assert_called_once()
        self._verify.assert_not_called()
        self._restore_private_acl.side_effect=None
        self.tools.restore.reset_mock()
        self._verify.side_effect=RecoveryError("fence manifest mismatch")
        with self.assertRaisesRegex(RecoveryError,"fence manifest mismatch"):
            self.restore()
        self.tools.restore.assert_called_once()
        self.assertTrue(self._verify.call_args.kwargs["held"])
        self.assert_only_encrypted_archive()

    def test_changed_source_or_failed_dump_never_publishes_archive(self):
        self.tools.dump_fenced.side_effect=RuntimeError("private failed dump")
        with self.assertRaises(RecoveryError) as error:
            self.backup()
        self.assertNotIn("private failed",str(error.exception))
        self.assertEqual(list(self.root.iterdir()),[])
        self.tools.dump_fenced.side_effect=lambda target,path:path.write_bytes(self.payload)
        self._verify.side_effect=RecoveryError("source drift")
        with self.assertRaisesRegex(RecoveryError,"source drift"):
            self.backup()
        self.assertEqual(list(self.root.iterdir()),[])

    def test_successful_restore_stays_held_and_private(self):
        self.backup()
        report=self.restore()
        self.assertEqual(report["manifest"],self.manifest)
        self.assertTrue(report["verified"])
        self.assertTrue(report["held"])
        self.assertFalse(report["activation_allowed"])
        self.assertFalse(report["runtime_grants_allowed"])
        self._install_hold.assert_called_once_with(self.target,"source",16)
        self.assertEqual(self.sealed.stat().st_mode&0o777,0o600)
        self.assert_only_encrypted_archive()

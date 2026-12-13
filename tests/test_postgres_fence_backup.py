"""Fence-aware archive orchestration and authentication regressions."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.postgres_fence_backup import (
    FenceManifest, backup_fenced, restore_fenced, _v2_keys,
)
from platform_core.postgres_backup import _keys, restore, PostgresArchiveTools
from platform_core.recovery import RecoveryError


class FenceArchiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/"fence.enc"
        self.key=b"k"*32
        self.source=PostgresDatabase(PostgresTarget("source","owner"),Mock())
        self.target=PostgresDatabase(PostgresTarget("target","owner"),Mock())
        self.manifest=FenceManifest(RecoveryManifest(18,16,"a"*64),"b"*64)
        self.tools=Mock()
        self.tools.dump_fenced.side_effect=lambda target,path:path.write_bytes(b"PGDMPtest-fence")
        self.tools.restore.side_effect=lambda target,path:self.assertEqual(path.read_bytes(),b"PGDMPtest-fence")
        for name,result in (("_capture",self.manifest),("_verify",None),
                            ("_install_hold",None),("_restore_private_acl",None)):
            p=patch("platform_core.postgres_fence_backup."+name,return_value=result)
            setattr(self,name,p.start())
            self.addCleanup(p.stop)

    def seal(self):
        return backup_fenced(self.source,self.path,self.key,tools=self.tools,writers_fenced=True)

    def open(self,key=None):
        return restore_fenced(self.target,self.path,self.key if key is None else key,
                              tools=self.tools,isolated=True)

    def test_roundtrip_and_legacy_reader_refusal(self):
        self.assertEqual(self.seal(),self.manifest)
        self.assertEqual(self.path.read_bytes()[:8],b"UAIPPG02")
        with self.assertRaises(RecoveryError):
            restore(self.target,self.path,self.key,tools=self.tools,isolated=True)
        self.tools.restore.assert_not_called()
        result=self.open()
        self.assertEqual(result["manifest"],self.manifest)
        self.assertTrue(result["held"])
        self.assertFalse(result["runtime_grants_allowed"])
        self._install_hold.assert_called_once_with(self.target,"source",16)
        self._restore_private_acl.assert_called_once_with(self.target,16)
        self.assertTrue(self._verify.call_args.kwargs["held"])

    def test_wrong_key_and_tampering_do_not_install_hold(self):
        self.seal()
        with self.assertRaises(RecoveryError):
            self.open(b"x"*32)
        raw=self.path.read_bytes()
        self.path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(RecoveryError):
            self.open()
        self._install_hold.assert_not_called()
        self.tools.restore.assert_not_called()

    def test_hold_failure_prevents_restore(self):
        self.seal()
        self._install_hold.side_effect=RecoveryError("hold failed")
        with self.assertRaises(RecoveryError):
            self.open()
        self.tools.restore.assert_not_called()

    def test_archive_failure_never_retries_or_removes_hold(self):
        self.seal()
        self.tools.restore.side_effect=RuntimeError("private driver detail")
        with self.assertRaises(RecoveryError) as caught:
            self.open()
        self.assertNotIn("private driver detail",str(caught.exception))
        self._install_hold.assert_called_once()
        self.tools.restore.assert_called_once()
        self._restore_private_acl.assert_not_called()

    def test_post_restore_verification_failure_is_not_success(self):
        self.seal()
        self._verify.side_effect=RecoveryError("mismatch")
        with self.assertRaises(RecoveryError):
            self.open()
        self._install_hold.assert_called_once()
        self.tools.restore.assert_called_once()

    def test_source_drift_never_publishes_archive(self):
        self._verify.side_effect=RecoveryError("changed fence")
        with self.assertRaises(RecoveryError):
            self.seal()
        self.assertFalse(self.path.exists())

    def test_explicit_fencing_and_distinct_key_domains(self):
        with self.assertRaises(ValueError):
            backup_fenced(self.source,self.path,self.key,tools=self.tools)
        with self.assertRaises(ValueError):
            restore_fenced(self.target,self.path,self.key,tools=self.tools)
        self._capture.assert_not_called()
        self.assertEqual(len(set(_keys(self.key)+_v2_keys(self.key))),5)

    def test_fixed_fence_dump_includes_both_schemas(self):
        tools=object.__new__(PostgresArchiveTools)
        tools._dump="/trusted/pg_dump"
        tools._run=Mock()
        tools.dump_fenced(self.source.target,self.path)
        args=tools._run.call_args.args[1]
        for flag in ("--schema=uai_persistence","--schema=uai_recovery_fence",
                     "--extension=vector","--no-privileges","--no-owner"):
            self.assertIn(flag,args)
        self.assertNotIn("--schema=uai_recovery_hold",args)

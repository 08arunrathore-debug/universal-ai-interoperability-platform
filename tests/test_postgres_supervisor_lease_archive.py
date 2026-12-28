"""Encrypted lease archive orchestration, authentication and fail-closed review."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_supervisor_lease_archive import (
    LeaseArchiveCheckpoint, backup_lease_archive, restore_lease_archive, verify_held_lease_archive,
)
from platform_core.postgres_supervisor_lease_candidate import CANDIDATE
from platform_core.postgres_supervisor_lease_profile import LeaseRehearsalManifest
from platform_core.postgres_backup import _MAGIC, _MAGIC_LEASE, _keys, _open_archive, _private_file, _seal
from platform_core.recovery import RecoveryError

MODULE="platform_core.postgres_supervisor_lease_archive"


class LeaseArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"lease.enc"
        self.key=b"k"*32
        self.source=PostgresDatabase(PostgresTarget("original","owner"),lambda: self.fail("unexpected db"))
        self.target=PostgresDatabase(PostgresTarget("restored","owner"),lambda: self.fail("unexpected db"))
        self.checkpoint=LeaseArchiveCheckpoint(LeaseRehearsalManifest(CANDIDATE.digest,16,"a"*64),"b"*64,7)
        self.tools=Mock()
        self.tools.dump.side_effect=lambda target,archive,version: archive.write_bytes(b"PGDMP synthetic archive")
        self.snapshot=patch(MODULE+"._snapshot",return_value=self.checkpoint).start()
        self.addCleanup(patch.stopall)

    def backup(self):
        return backup_lease_archive(self.source,self.path,self.key,tools=self.tools,writers_fenced=True)

    def test_roundtrip_authentication_and_hold_order(self):
        self.assertEqual(self.backup(),self.checkpoint)
        self.assertEqual(self.path.read_bytes()[:8],_MAGIC_LEASE)
        self.assertNotIn(b"PGDMP",self.path.read_bytes())
        events=[]
        self.tools.restore.side_effect=lambda target,archive: events.append(("restore",archive.read_bytes()))
        with patch(MODULE+"._install_hold",side_effect=lambda *args: events.append(("hold",args[1]))), \
                patch(MODULE+"._sanitize_restored_acl",side_effect=lambda *args: events.append(("acl",args[1]))):
            report=restore_lease_archive(self.target,self.path,self.key,tools=self.tools,isolated=True)
        self.assertEqual(events,[("hold","original"),("restore",b"PGDMP synthetic archive"),("acl",16)])
        self.assertEqual(report,{"checkpoint":self.checkpoint,"held":True,
                                 "runtime_grants_allowed":False,"activation_allowed":False})
        self.assertEqual(verify_held_lease_archive(self.target,self.path,self.key,isolated=True),report)
        self.assertTrue(self.snapshot.call_args.kwargs["held"])
        with self.assertRaises(RecoveryError):
            verify_held_lease_archive(self.source,self.path,self.key,isolated=True)

    def test_modified_source_not_published(self):
        self.snapshot.side_effect=[self.checkpoint,replace(self.checkpoint,sequence_next=8)]
        with self.assertRaisesRegex(RecoveryError,"checkpoint mismatch"):
            self.backup()
        self.assertFalse(self.path.exists())

    def test_tamper_wrong_key_legacy_format_rejected_before_hold(self):
        self.backup()
        with patch(MODULE+"._install_hold") as hold:
            with self.assertRaises(RecoveryError):
                restore_lease_archive(self.target,self.path,b"x"*32,tools=self.tools,isolated=True)
            data=bytearray(self.path.read_bytes())
            data[-1]^=1
            self.path.write_bytes(data)
            with self.assertRaises(RecoveryError):
                restore_lease_archive(self.target,self.path,self.key,tools=self.tools,isolated=True)
            hold.assert_not_called()
            self.tools.restore.assert_not_called()
        plain=_private_file(self.root/"plain")
        archive=_private_file(self.root/"decoded")
        with self.assertRaises(RecoveryError):
            _open_archive(self.path,plain,archive,_keys(self.key)[0],magic=_MAGIC)

    def test_interrupted_restore_has_no_retry_or_release(self):
        self.backup()
        self.tools.restore.side_effect=RuntimeError("synthetic private failure")
        with patch(MODULE+"._install_hold") as hold, patch(MODULE+"._sanitize_restored_acl") as acl:
            with self.assertRaisesRegex(RecoveryError,"keep target isolated"):
                restore_lease_archive(self.target,self.path,self.key,tools=self.tools,isolated=True)
            hold.assert_called_once()
            self.tools.restore.assert_called_once()
            acl.assert_not_called()

    def test_held_checkpoint_mismatch(self):
        self.backup()
        for altered in (replace(self.checkpoint,schema_digest="c"*64),
                        replace(self.checkpoint,sequence_next=8),
                        replace(self.checkpoint,logical=replace(self.checkpoint.logical,digest="c"*64))):
            self.snapshot.return_value=altered
            with self.assertRaisesRegex(RecoveryError,"checkpoint mismatch"):
                verify_held_lease_archive(self.target,self.path,self.key,isolated=True)

    def test_distinct_metadata_pin_and_explicit_flags(self):
        with self.assertRaises(ValueError):
            backup_lease_archive(self.source,self.path,self.key,tools=self.tools)
        with self.assertRaises(ValueError):
            restore_lease_archive(self.target,self.path,self.key,tools=self.tools)
        with self.assertRaises(ValueError):
            verify_held_lease_archive(self.target,self.path,self.key,isolated=True,max_rows=True)
        from platform_core.postgres_supervisor_lease_archive import _archive_keys
        archive=_private_file(self.root/"raw")
        archive.write_bytes(b"PGDMP synthetic")
        sealed=_private_file(self.path)
        _seal(archive,sealed,{"source":"original","version":18,"major":16,"digest":"a"*64,
            "candidate_digest":"sha256:"+"0"*64,"schema_digest":"b"*64,"sequence_next":7},
            _archive_keys(self.key)[0],magic=_MAGIC_LEASE)
        with patch(MODULE+"._install_hold") as hold:
            with self.assertRaisesRegex(RecoveryError,"DDL pin mismatch"):
                restore_lease_archive(self.target,self.path,self.key,tools=self.tools,isolated=True)
            hold.assert_not_called()

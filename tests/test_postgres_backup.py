"""Encrypted PostgreSQL archive and offline-restore orchestration regressions."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_backup import backup, restore, PostgresArchiveTools, _check_isolated_connection
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_recovery_verification import RecoveryManifest
from platform_core.recovery import RecoveryError


class BackupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.sealed = self.root / "backup.enc"
        self.key = b"k" * 32
        self.manifest = RecoveryManifest(18, 16, "a" * 64)
        self.source = PostgresDatabase(PostgresTarget("source", "owner"), Mock())
        self.target = PostgresDatabase(PostgresTarget("restored", "owner"), Mock())
        self.tools = Mock()
        self.payload = b"PGDMP" + b"sensitive test data" * 10000
        self.tools.dump.side_effect = lambda target, path, version: path.write_bytes(self.payload)
        self.tools.restore.side_effect = lambda target, path: self.assertEqual(path.read_bytes(), self.payload)
        for name, result in (("capture_manifest", self.manifest), ("verify_manifest", self.manifest),
                             ("_isolated_target", None), ("_reject_release_sidecar", None)):
            mock = patch("platform_core.postgres_backup." + name, return_value=result)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def seal(self):
        return backup(self.source, self.sealed, self.key, expected_version=18,
                      tools=self.tools, writers_fenced=True)

    def restore(self, key=None, **kwargs):
        return restore(self.target, self.sealed, self.key if key is None else key,
                       tools=self.tools, isolated=True, **kwargs)

    def test_release_sidecar_rejected_before_dump(self):
        self._reject_release_sidecar.side_effect = RecoveryError("release fence")
        with self.assertRaises(RecoveryError):
            self.seal()
        self.tools.dump.assert_not_called()
        self.assertFalse(self.sealed.exists())

    def test_roundtrip_and_no_plaintext_publication(self):
        self.assertEqual(self.seal(), self.manifest)
        self.assertEqual(self.sealed.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"sensitive test data", self.sealed.read_bytes())
        self.assertEqual(self.restore(), self.manifest)
        self.assertEqual(list(self.root.iterdir()), [self.sealed])
        self._isolated_target.assert_called_once_with(self.target, "source", 16)
        self.assertEqual(self.verify_manifest.call_count, 2)
        self.assertNotEqual(self.capture_manifest.call_args.kwargs["key"], self.key)
        self.assertEqual(self.capture_manifest.call_args.kwargs["key"],
                         self.verify_manifest.call_args.kwargs["key"])

    def test_wrong_key_tamper_and_truncation_never_restore(self):
        self.seal()
        raw = self.sealed.read_bytes()
        with self.assertRaises(RecoveryError):
            self.restore(b"x"*32)
        for bad in (raw[:-1], raw[:40]+bytes([raw[40]^1])+raw[41:], b"bad"):
            self.sealed.write_bytes(bad)
            with self.assertRaises(RecoveryError):
                self.restore()
        self.tools.restore.assert_not_called()
        self._isolated_target.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.sealed])

    def test_explicit_fencing_no_overwrite_and_manifest_drift(self):
        with self.assertRaises(ValueError):
            backup(self.source, self.sealed, self.key, expected_version=18, tools=self.tools)
        self.tools.dump.assert_not_called()
        self.verify_manifest.side_effect = RuntimeError("sensitive error")
        with self.assertRaises(RecoveryError) as caught:
            self.seal()
        self.assertNotIn("sensitive", str(caught.exception))
        self.assertFalse(self.sealed.exists())
        self.verify_manifest.side_effect = None
        self.seal()
        raw = self.sealed.read_bytes()
        with self.assertRaises(RecoveryError):
            self.seal()
        self.assertEqual(self.sealed.read_bytes(), raw)
        with self.assertRaises(ValueError):
            restore(self.target, self.sealed, self.key, tools=self.tools)
        self.tools.restore.assert_not_called()

    def test_isolation_failure_and_restore_failure_no_retry(self):
        self.seal()
        self._isolated_target.side_effect = RecoveryError("target not isolated")
        with self.assertRaises(RecoveryError):
            self.restore()
        self.tools.restore.assert_not_called()
        self._isolated_target.side_effect = None
        self.tools.restore.side_effect = RuntimeError("private data")
        with self.assertRaises(RecoveryError) as caught:
            self.restore()
        self.assertNotIn("private data", str(caught.exception))
        self.tools.restore.assert_called_once()
        self.assertEqual(list(self.root.iterdir()), [self.sealed])

    def test_wrong_format_or_nonprivate_archive_rejected(self):
        for payload in (b"sqlite data", b""):
            self.tools.dump.side_effect = lambda target, path, version: path.write_bytes(payload)
            with self.assertRaises(RecoveryError):
                self.seal()
            self.assertFalse(self.sealed.exists())

    def test_fresh_nonce_and_post_restore_manifest_failure(self):
        self.seal()
        first = self.sealed.read_bytes()
        self.sealed.unlink()
        self.seal()
        self.assertNotEqual(first, self.sealed.read_bytes())
        self.verify_manifest.side_effect = RuntimeError("mismatch")
        with self.assertRaises(RecoveryError):
            self.restore()
        self.tools.restore.assert_called_once()


class ArchiveCommandTests(unittest.TestCase):
    def test_fixed_arguments_private_config_and_sanitized_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, password = root / "service", root / "pass"
            config.touch(mode=0o600)
            password.touch(mode=0o600)
            tools = PostgresArchiveTools(pg_dump="/bin/true", pg_restore="/bin/true",
                                         service="trusted", service_file=config,
                                         password_file=password)
            target = PostgresTarget("test", "owner")
            with patch("platform_core.postgres_backup.subprocess.run") as run:
                tools.dump(target, root/"dump", 18)
                args = run.call_args.args[0]
                self.assertIn("--extension=vector", args)
                self.assertIn("--schema=uai_persistence", args)
                self.assertIn("--dbname=test", args)
                self.assertIn("--no-password", args)
                self.assertNotIn("PGPASSWORD", run.call_args.kwargs["env"])
                tools.restore(target, root/"dump")
                args = run.call_args.args[0]
                self.assertIn("--single-transaction", args)
                self.assertIn("--exit-on-error", args)
                self.assertIn("--no-privileges", args)
                self.assertNotIn("--clean", args)
                self.assertNotIn("--create", args)
                run.side_effect = subprocess.TimeoutExpired(["secret"], 5)
                with self.assertRaises(RecoveryError) as caught:
                    tools.restore(target, root/"dump")
                self.assertNotIn("secret", str(caught.exception))


class IsolationSessionTests(unittest.TestCase):
    def connection(self, counts, *, owner=True):
        conn = Mock()
        conn.info.server_version = 160000
        responses = iter(counts)
        def query(statement, params=None):
            result = Mock()
            if "pg_catalog.pg_database d" in statement:
                result.fetchone.return_value = (owner,)
            elif "pg_catalog.pg_stat_activity" in statement:
                result.fetchone.return_value = (next(responses),)
            elif "pg_catalog.pg_stat_clear_snapshot()" not in statement:
                raise AssertionError("unexpected isolation query")
            return result
        conn.execute.side_effect = query
        return conn

    def test_session_snapshot_refresh_and_bounded_drain(self):
        conn = self.connection([1, 0])
        with patch("platform_core.postgres_backup.monotonic", side_effect=[0, 0.1]), patch("platform_core.postgres_backup.sleep") as wait:
            _check_isolated_connection(conn, 16, require_empty=False)
        wait.assert_called_once_with(0.05)
        queries = [call.args[0] for call in conn.execute.call_args_list]
        self.assertEqual(queries.count("SELECT pg_catalog.pg_stat_clear_snapshot()"), 2)
        self.assertEqual(sum("pg_catalog.pg_stat_activity" in sql for sql in queries), 2)

    def test_persistent_other_session_denied(self):
        conn = self.connection([1, 1])
        with patch("platform_core.postgres_backup.monotonic", side_effect=[0, 0.1, 2.1]), patch("platform_core.postgres_backup.sleep"):
            with self.assertRaisesRegex(RecoveryError, "restore target has other database sessions"):
                _check_isolated_connection(conn, 16, require_empty=False)
        self.assertEqual(sum("pg_catalog.pg_stat_activity" in call.args[0]
            for call in conn.execute.call_args_list), 2)

    def test_owner_only_gate_remains_immediate(self):
        conn = self.connection([], owner=False)
        with patch("platform_core.postgres_backup.sleep") as wait:
            with self.assertRaisesRegex(RecoveryError, "owner-only"):
                _check_isolated_connection(conn, 16, require_empty=False)
        wait.assert_not_called()
        self.assertEqual(conn.execute.call_count, 1)

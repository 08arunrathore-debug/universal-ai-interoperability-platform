import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from platform_core.context_store import AccessDenied, ContextStore, Principal


class SetupCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.db = self.directory / "contexts.sqlite"

    def run_init(self, db=None, tenant="tenant-a", project="project-a", user="alice"):
        return subprocess.run(
            [sys.executable, "-m", "platform_core.setup_cli", "init", "--db", str(db or self.db),
             "--tenant", tenant, "--project", project, "--user", user],
            capture_output=True, text=True, check=False,
        )

    def test_init_provisions_writer_and_is_idempotent(self):
        result = self.run_init()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stat.S_IMODE(self.db.stat().st_mode), 0o600)
        store = ContextStore(self.db)
        principal = Principal("tenant-a", "alice")
        item = store.publish(principal, "project-a", "hello", "world")
        self.assertEqual(store.get(principal, "project-a", item["context_id"]), item)
        self.assertEqual(self.run_init().returncode, 0)
        with self.assertRaises(AccessDenied):
            store.list_latest(Principal("tenant-a", "bob"), "project-a")

    def test_does_not_change_existing_viewer_or_other_grants(self):
        self.assertEqual(self.run_init().returncode, 0)
        store = ContextStore(self.db)
        store.set_membership("tenant-a", "project-a", "bob", "viewer")
        result = self.run_init(user="bob")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("non-writer grant", result.stderr)
        with self.assertRaises(AccessDenied):
            store.publish(Principal("tenant-a", "bob"), "project-a", "title", "body")
        store.publish(Principal("tenant-a", "alice"), "project-a", "title", "body")
        self.assertEqual(self.run_init(user="carol").returncode, 0)
        store.publish(Principal("tenant-a", "carol"), "project-a", "title", "body")
        with self.assertRaises(AccessDenied):
            store.publish(Principal("tenant-a", "bob"), "project-a", "title", "body")

    def test_requires_private_existing_parent(self):
        self.directory.chmod(0o755)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("private", result.stderr)
        self.assertFalse(self.db.exists())
        self.directory.chmod(0o700)
        result = self.run_init(db=self.directory / "missing" / "database")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("parent directory must already exist", result.stderr)

    def test_rejects_insecure_database_and_symlinks(self):
        self.db.touch(mode=0o644)
        self.db.chmod(0o644)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mode 0600", result.stderr)
        self.db.unlink()
        target = self.directory / "target"
        target.touch(mode=0o600)
        self.db.symlink_to(target)
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlinks", result.stderr)
        self.assertEqual(target.stat().st_size, 0)

    def test_rejects_parent_symlink_and_hard_link(self):
        alias = self.directory / "alias"
        actual = self.directory / "actual"
        actual.mkdir(mode=0o700)
        alias.symlink_to(actual, target_is_directory=True)
        result = self.run_init(db=alias / "database")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlinks", result.stderr)
        self.db.touch(mode=0o600)
        os.link(self.db, self.directory / "hardlink")
        result = self.run_init()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("one link", result.stderr)

    def test_invalid_identifier_fails_before_creating_file(self):
        result = self.run_init(user=" ")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("user must be", result.stderr)
        self.assertFalse(self.db.exists())


if __name__ == "__main__":
    unittest.main()

import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.identity_map import IdentityMap, IdentityNotMapped
from platform_core.setup_cli import init


class IdentityCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.db = self.directory / "local.sqlite"
        init(self.db, "tenant", "project", "admin")
        self.issuer = "https://issuer.example"

    def command(self, command, *options, db=None):
        return subprocess.run([sys.executable, "-m", "platform_core.identity_cli", command,
                               "--db", str(db or self.db), *options],
                              capture_output=True, text=True, check=False)

    def identity(self):
        return ("--issuer", self.issuer, "--subject", "subject")

    def principal(self):
        return ("--tenant", "tenant", "--user", "alice")

    def test_explicit_initialization_mapping_and_revoke_restore(self):
        provision = (*self.identity(), *self.principal())
        result = self.command("provision", *provision)
        self.assertNotEqual(result.returncode, 0)
        with sqlite3.connect(self.db) as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='identity_bindings'").fetchone())
        self.assertEqual(self.command("init-bindings").returncode, 0)
        self.assertEqual(self.command("init-bindings").returncode, 0)
        self.assertEqual(self.command("provision", *provision).returncode, 0)
        store = ContextStore(self.db)
        identities = IdentityMap(store)
        self.assertEqual(identities.resolve(self.issuer, "subject"), Principal("tenant", "alice"))
        with self.assertRaises(AccessDenied):
            store.list_latest(Principal("tenant", "alice"), "project")
        self.assertNotEqual(self.command("provision", *self.identity(), "--tenant", "other", "--user", "eve").returncode, 0)
        self.assertEqual(self.command("revoke", *self.identity()).returncode, 0)
        with self.assertRaises(IdentityNotMapped):
            identities.resolve(self.issuer, "subject")
        self.assertNotEqual(self.command("provision", *provision).returncode, 0)
        self.assertNotEqual(self.command("restore", *self.identity(), "--tenant", "tenant", "--user", "eve").returncode, 0)
        self.assertEqual(self.command("restore", *provision).returncode, 0)
        self.assertEqual(identities.resolve(self.issuer, "subject"), Principal("tenant", "alice"))

    def test_grant_and_explicit_role_change_and_revocation(self):
        args = (*self.principal(), "--project", "project")
        self.assertEqual(self.command("grant", *args, "--role", "viewer").returncode, 0)
        store = ContextStore(self.db)
        principal = Principal("tenant", "alice")
        self.assertEqual(store.list_latest(principal, "project"), [])
        self.assertNotEqual(self.command("grant", *args, "--role", "writer").returncode, 0)
        with self.assertRaises(AccessDenied):
            store.publish(principal, "project", "title", "content")
        self.assertNotEqual(self.command("set-role", *args, "--from-role", "writer", "--role", "viewer").returncode, 0)
        self.assertEqual(self.command("set-role", *args, "--from-role", "viewer", "--role", "writer").returncode, 0)
        store.publish(principal, "project", "title", "content")
        self.assertEqual(self.command("revoke-membership", *args).returncode, 0)
        with self.assertRaises(AccessDenied):
            store.list_latest(principal, "project")
        self.assertNotEqual(self.command("grant", *self.principal(), "--project", "missing", "--role", "writer").returncode, 0)

    def test_explicit_tenant_admin_grant_and_revoke(self):
        from platform_core.project_admin import ProjectAdministration
        store = ContextStore(self.db)
        administration = ProjectAdministration(store)
        principal = Principal("tenant", "alice")
        with self.assertRaises(AccessDenied): administration.create_project(principal, "new")
        self.assertEqual(self.command("grant-tenant-admin", *self.principal()).returncode, 0)
        self.assertEqual(administration.create_project(principal, "new")["role"], "writer")
        self.assertEqual(self.command("revoke-tenant-admin", *self.principal()).returncode, 0)
        with self.assertRaises(AccessDenied): administration.create_project(principal, "another")

    def test_never_creates_database_or_accepts_unsafe_paths(self):
        missing = self.directory / "missing.sqlite"
        self.assertNotEqual(self.command("init-bindings", db=missing).returncode, 0)
        self.assertFalse(missing.exists())
        self.db.chmod(0o644)
        self.assertNotEqual(self.command("init-bindings").returncode, 0)
        self.db.chmod(0o600)
        symlink = self.directory / "link"
        symlink.symlink_to(self.db)
        self.assertNotEqual(self.command("init-bindings", db=symlink).returncode, 0)
        hardlink = self.directory / "hardlink"
        os.link(self.db, hardlink)
        self.assertNotEqual(self.command("init-bindings").returncode, 0)
        hardlink.unlink()
        self.directory.chmod(0o755)
        self.assertNotEqual(self.command("init-bindings").returncode, 0)
        self.directory.chmod(0o700)

    def test_invalid_schema_is_not_upgraded_and_errors_are_sanitized(self):
        invalid = self.directory / "invalid.sqlite"
        with sqlite3.connect(invalid) as db:
            db.execute("CREATE TABLE unrelated (secret TEXT)")
        invalid.chmod(0o600)
        result = self.command("init-bindings", db=invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(str(invalid), result.stderr)
        with sqlite3.connect(invalid) as db:
            names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertEqual(names, {"unrelated"})
        self.assertNotEqual(self.command("grant", "--tenant", "tenant", "--project", "project",
                                         "--user", " ", "--role", "writer").returncode, 0)


if __name__ == "__main__":
    unittest.main()

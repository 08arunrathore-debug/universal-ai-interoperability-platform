from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest

from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.identity_map import IdentityConflict, IdentityMap, IdentityNotMapped


class IdentityMapTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ContextStore(Path(self.tmp.name) / "data.sqlite")
        self.mapping = IdentityMap(self.store)
        self.issuer = "https://id.example/issuer"
        self.mapping.provision(self.issuer, "alice-sub", "tenant-a", "alice")

    def test_mapping_is_exact_and_does_not_grant_project_access(self):
        principal = self.mapping.resolve(self.issuer, "alice-sub")
        self.assertEqual(principal, Principal("tenant-a", "alice"))
        self.store.provision_project("tenant-a", "project")
        with self.assertRaises(AccessDenied):
            self.store.list_latest(principal, "project")
        self.store.set_membership("tenant-a", "project", "alice", "writer")
        self.assertEqual(self.store.list_latest(principal, "project"), [])
        for issuer, subject in [(self.issuer.upper(), "alice-sub"), (self.issuer, "ALICE-SUB"),
                                (self.issuer + "/", "alice-sub")]:
            with self.subTest(issuer=issuer, subject=subject), self.assertRaises(IdentityNotMapped):
                self.mapping.resolve(issuer, subject)
        self.mapping.provision("https://other.example", "alice-sub", "tenant-b", "other")
        self.assertEqual(self.mapping.resolve("https://other.example", "alice-sub"), Principal("tenant-b", "other"))

    def test_binding_collision_revoke_and_explicit_restore(self):
        self.mapping.provision(self.issuer, "alice-sub", "tenant-a", "alice")
        for tenant, user in [("tenant-b", "alice"), ("tenant-a", "mallory")]:
            with self.assertRaises(IdentityConflict):
                self.mapping.provision(self.issuer, "alice-sub", tenant, user)
        self.assertTrue(self.mapping.revoke(self.issuer, "alice-sub"))
        self.assertFalse(self.mapping.revoke(self.issuer, "alice-sub"))
        with self.assertRaises(IdentityNotMapped):
            self.mapping.resolve(self.issuer, "alice-sub")
        with self.assertRaises(IdentityConflict):
            self.mapping.provision(self.issuer, "alice-sub", "tenant-a", "alice")
        with self.assertRaises(IdentityNotMapped):
            self.mapping.restore(self.issuer, "alice-sub", "tenant-b", "mallory")
        self.mapping.restore(self.issuer, "alice-sub", "tenant-a", "alice")
        self.assertEqual(self.mapping.resolve(self.issuer, "alice-sub"), Principal("tenant-a", "alice"))

    def test_invalid_values_are_rejected(self):
        for value in ("", " ", " leading", "trailing ", "bad\nvalue", "x" * 129, None, 123):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                self.mapping.provision(self.issuer, "subject", "tenant", value)
            with self.assertRaises(ValueError):
                self.mapping.resolve(value, "subject")
        with self.assertRaises(TypeError):
            IdentityMap("not a ContextStore")

    def test_competing_provisioning_has_one_winner(self):
        barrier = threading.Barrier(2)
        def attempt(tenant):
            mapping = IdentityMap(self.store)
            barrier.wait()
            try:
                mapping.provision(self.issuer, "shared-sub", tenant, "user")
                return "created"
            except IdentityConflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ("tenant-a", "tenant-b")))
        self.assertCountEqual(results, ["created", "conflict"])
        self.assertIn(self.mapping.resolve(self.issuer, "shared-sub").tenant_id, ("tenant-a", "tenant-b"))

    def test_no_raw_credentials_are_persisted(self):
        with self.store._connect() as db:
            fields = {row["name"] for row in db.execute("PRAGMA table_info(identity_bindings)")}
        self.assertEqual(fields, {"issuer", "subject", "tenant_id", "user_id", "active"})


if __name__ == "__main__":
    unittest.main()

from pathlib import Path
import sqlite3
import tempfile
import unittest

from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.project_admin import ProjectAdministration


class ProjectAdministrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "data.sqlite")
        self.admin = ProjectAdministration(self.store)
        self.admin.provision_administrator("tenant", "admin")
        self.principal = Principal("tenant", "admin")

    def test_project_and_membership_lifecycle_with_compare_and_set(self):
        self.assertEqual(self.admin.create_project(self.principal, "project"), {"project_id":"project", "role":"writer"})
        with self.assertRaises(Conflict): self.admin.create_project(self.principal, "project")
        self.admin.set_membership(self.principal, "project", "reader", "viewer", expected_role=None)
        self.admin.set_membership(self.principal, "project", "reader", "writer", expected_role="viewer")
        with self.assertRaises(Conflict):
            self.admin.set_membership(self.principal, "project", "reader", None, expected_role="viewer")
        self.admin.set_membership(self.principal, "project", "reader", None, expected_role="writer")
        self.assertEqual(self.admin.list_memberships(self.principal, "project")["items"], [{"user_id":"admin", "role":"writer"}])
        self.assertEqual([event["operation"] for event in self.store.audit_list(self.principal, "project")["items"]],
                         ["project.create", "membership.viewer", "membership.writer", "membership.revoke"])

    def test_writer_cannot_self_promote_and_admin_revocation_is_current(self):
        self.admin.create_project(self.principal, "project")
        self.admin.set_membership(self.principal, "project", "writer", "writer", expected_role=None)
        writer = Principal("tenant", "writer")
        with self.assertRaises(AccessDenied): self.admin.create_project(writer, "new")
        with self.assertRaises(AccessDenied): self.admin.set_membership(writer, "project", "writer", "writer", expected_role="writer")
        self.admin.provision_administrator("tenant", "admin", enabled=False)
        with self.assertRaises(AccessDenied): self.admin.list_memberships(self.principal, "project")
        # Admin authority and project membership are intentionally independent.
        self.store.publish(self.principal, "project", "summary", "content")

    def test_tenant_isolation_pagination_and_atomic_audit_failure(self):
        self.admin.create_project(self.principal, "project")
        self.admin.provision_administrator("other", "admin")
        other = Principal("other", "admin")
        with self.assertRaises(NotFound): self.admin.list_memberships(other, "project")
        self.admin.create_project(other, "project")
        for user in ("a", "b", "c"):
            self.admin.set_membership(self.principal, "project", user, "viewer", expected_role=None)
        first = self.admin.list_memberships(self.principal, "project", limit=2)
        second = self.admin.list_memberships(self.principal, "project", limit=2, after=first["next_cursor"])
        self.assertEqual(len(first["items"] + second["items"]), 4)
        self.assertEqual(self.admin.list_memberships(other, "project")["items"], [{"user_id":"admin", "role":"writer"}])
        with self.store._connect() as db:
            db.execute("CREATE TRIGGER reject_admin_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END")
        with self.assertRaises(sqlite3.IntegrityError): self.admin.create_project(self.principal, "rolled-back")
        with self.assertRaises(NotFound): self.admin.list_memberships(self.principal, "rolled-back")

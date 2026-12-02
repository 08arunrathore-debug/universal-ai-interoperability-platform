from pathlib import Path
import tempfile
import unittest

from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, ContextStore, NotFound, Principal


class ApplicationRegistryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "data.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.store.set_membership("tenant", "project", "viewer", "viewer")
        self.writer = Principal("tenant", "writer")
        self.viewer = Principal("tenant", "viewer")
        self.registry = ApplicationRegistry(self.store)

    def test_inventory_pagination_persistence_and_audit(self):
        entries = [self.registry.register(self.writer, "project", f"Client {i}", "codex", "stdio")
                   for i in range(5)]
        found, cursor = [], None
        while True:
            page = self.registry.list(self.viewer, "project", limit=2, after=cursor)
            found.extend(page["items"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual({x["application_id"] for x in found}, {x["application_id"] for x in entries})
        changed = self.registry.set_status(self.writer, "project", entries[0]["application_id"], "disabled")
        self.assertEqual(changed["status"], "disabled")
        self.registry.set_status(self.writer, "project", entries[0]["application_id"], "disabled")
        persisted = ApplicationRegistry(ContextStore(self.store.path)).list(self.viewer, "project")
        self.assertIn(changed, persisted["items"])
        events = self.store.audit_list(self.writer, "project")["items"]
        self.assertEqual(len(events), 6)
        self.assertEqual(events[-1]["operation"], "application.disabled")
        # Inventory status does not revoke the registering user's project rights.
        self.store.publish(self.writer, "project", "summary", "content")

    def test_current_roles_revocation_and_tenant_isolation(self):
        entry = self.registry.register(self.writer, "project", "Client", "other", "streamable-http")
        for action in (lambda: self.registry.register(self.viewer, "project", "No", "other", "stdio"),
                       lambda: self.registry.set_status(self.viewer, "project", entry["application_id"], "disabled")):
            with self.assertRaises(AccessDenied): action()
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "writer", "writer")
        other = Principal("other", "writer")
        self.assertEqual(self.registry.list(other, "project")["items"], [])
        with self.assertRaises(NotFound):
            self.registry.set_status(other, "project", entry["application_id"], "disabled")
        self.store.set_membership("tenant", "project", "viewer", None)
        with self.assertRaises(AccessDenied): self.registry.list(self.viewer, "project")

    def test_validation_and_audit_rollback(self):
        for name, kind, transport in (("", "codex", "stdio"), ("x" * 257, "codex", "stdio"),
                                      ("x", "unknown", "stdio"), ("x", "codex", "shell")):
            with self.assertRaises(ValueError): self.registry.register(self.writer, "project", name, kind, transport)
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events
                BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END""")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            self.registry.register(self.writer, "project", "Client", "codex", "stdio")
        self.assertEqual(self.registry.list(self.viewer, "project")["items"], [])

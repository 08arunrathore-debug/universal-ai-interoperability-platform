from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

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

    def test_observed_activity_freshness_owner_binding_and_reset(self):
        entry = self.registry.register(self.writer, "project", "Host", "codex", "stdio")
        app = entry["application_id"]
        self.assertEqual(entry["connection_state"], "unverified")
        self.assertIsNone(entry["last_seen_at"])
        for principal, transport in ((self.viewer, "stdio"), (self.writer, "streamable-http")):
            with self.assertRaises(NotFound):
                self.registry.check_in(principal, "project", app, transport=transport)
        self.store.provision_project("other", "project")
        self.store.set_membership("other", "project", "writer", "writer")
        with self.assertRaises(NotFound):
            self.registry.check_in(Principal("other", "writer"), "project", app, transport="stdio")
        with patch("platform_core.application_registry.time.time", return_value=1000):
            observed = self.registry.check_in(self.writer, "project", app, transport="stdio")
            self.assertEqual(observed["connection_state"], "recent_activity")
            self.assertEqual(observed["evidence_type"], "trusted_local_principal")
            self.assertEqual(self.registry.list(self.viewer, "project")["items"], [observed])
        with patch("platform_core.application_registry.time.time", return_value=1301):
            self.assertEqual(self.registry.list(self.viewer, "project")["items"][0]["connection_state"], "stale")
        with patch("platform_core.application_registry.time.time", return_value=999):
            self.assertEqual(self.registry.list(self.viewer, "project")["items"][0]["connection_state"], "stale")
        self.store.set_membership("tenant", "project", "writer", None)
        self.assertEqual(self.registry.list(self.viewer, "project")["items"][0]["connection_state"], "local_access_denied")
        with self.assertRaises(AccessDenied):
            self.registry.check_in(self.writer, "project", app, transport="stdio")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.assertEqual(self.registry.set_status(self.writer, "project", app, "disabled")["connection_state"], "disabled")
        with self.assertRaises(NotFound):
            self.registry.check_in(self.writer, "project", app, transport="stdio")
        restored = self.registry.set_status(self.writer, "project", app, "enabled")
        self.assertEqual(restored["connection_state"], "unverified")
        self.assertIsNone(restored["last_seen_at"])
        self.assertEqual(sum(x["operation"] == "application.check_in" for x in self.store.audit_list(self.writer, "project")["items"]), 1)

    def test_check_in_rolls_back_when_audit_fails(self):
        import sqlite3
        app = self.registry.register(self.writer, "project", "Host", "other", "streamable-http")["application_id"]
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_check_in BEFORE INSERT ON audit_events
                WHEN NEW.operation = 'application.check_in'
                BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.registry.check_in(self.writer, "project", app, transport="streamable-http")
        self.assertEqual(self.registry.list(self.viewer, "project")["items"][0]["connection_state"], "unverified")

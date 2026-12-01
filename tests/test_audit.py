import sqlite3
import tempfile
from pathlib import Path
import unittest

from platform_core.artifact_store import ArtifactStore
from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.handoff_store import HandoffStore


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "data.sqlite"
        self.store = ContextStore(self.path)
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "writer", "writer")
        self.store.set_membership("tenant", "project", "viewer", "viewer")
        self.writer = Principal("tenant", "writer")
        self.viewer = Principal("tenant", "viewer")
        self.artifacts = ArtifactStore(self.store)
        self.handoffs = HandoffStore(self.store)

    def test_successful_mutations_record_only_metadata(self):
        context = self.store.publish(self.writer, "project", "secret-summary", "secret-content")
        self.store.publish(self.writer, "project", "secret-summary-v2", "secret-content-v2",
                           context_id=context["context_id"], expected_version=1)
        artifact = self.artifacts.publish(self.writer, "project", "secret-title", b"secret-artifact")
        handoff = self.handoffs.create(self.writer, "project", "secret-handoff", "secret-instructions",
                                       [{"context_id": context["context_id"], "version": 1}])
        self.store.get(self.viewer, "project", context["context_id"])
        self.artifacts.get(self.viewer, "project", artifact["artifact_id"])
        self.handoffs.get(self.viewer, "project", handoff["handoff_id"])
        events = self.store.audit_list(self.writer, "project")["items"]
        self.assertCountEqual([(e["operation"], e["resource_id"]) for e in events],
                              [("context.publish", context["context_id"]),
                               ("context.publish", context["context_id"]),
                               ("artifact.publish", artifact["artifact_id"]),
                               ("handoff.create", handoff["handoff_id"])])
        for event in events:
            self.assertEqual(set(event), {"event_id", "tenant_id", "project_id", "actor_id", "operation",
                                          "resource_id", "resource_version", "outcome", "created_at"})
            self.assertEqual((event["actor_id"], event["outcome"]), ("writer", "success"))
            self.assertNotIn("secret", repr(event))
        self.assertEqual(len(self.store.audit_list(self.writer, "project")["items"]), 4)
        self.assertEqual([e["resource_version"] for e in events if e["operation"] == "context.publish"], [1, 2])

    def test_isolation_revocation_and_audit_permissions(self):
        self.store.publish(self.writer, "project", "x", "y")
        with self.assertRaises(AccessDenied):
            self.store.audit_list(self.viewer, "project")
        self.store.provision_project("tenant", "other")
        self.store.set_membership("tenant", "other", "writer", "writer")
        self.assertEqual(self.store.audit_list(self.writer, "other")["items"], [])
        self.store.provision_project("other-tenant", "project")
        self.store.set_membership("other-tenant", "project", "writer", "writer")
        self.assertEqual(self.store.audit_list(Principal("other-tenant", "writer"), "project")["items"], [])
        with self.assertRaises(AccessDenied):
            self.store.audit_list(Principal("tenant", "stranger"), "project")
        self.store.set_membership("tenant", "project", "writer", None)
        with self.assertRaises(AccessDenied):
            self.store.audit_list(self.writer, "project")

    def test_pagination_and_failed_mutations_are_not_audited(self):
        context = self.store.publish(self.writer, "project", "x", "y")
        self.artifacts.publish(self.writer, "project", "a", b"b")
        self.handoffs.create(self.writer, "project", "x", "y", [])
        first = self.store.audit_list(self.writer, "project", limit=2)
        second = self.store.audit_list(self.writer, "project", limit=2, after=first["next_cursor"])
        self.assertEqual(len(first["items"]), 2)
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_cursor"])
        with self.assertRaises(ValueError):
            self.store.audit_list(self.writer, "project", after="foreign-id")
        with self.assertRaises(Conflict):
            self.store.publish(self.writer, "project", "stale", "data", context_id=context["context_id"], expected_version=0)
        with self.assertRaises(AccessDenied):
            self.store.publish(self.viewer, "project", "denied", "data")
        self.assertEqual(len(self.store.audit_list(self.writer, "project")["items"]), 3)

    def test_tail_cursor_uses_commit_order_even_when_timestamps_go_backwards(self):
        self.store.publish(self.writer, "project", "first", "data")
        tail = self.store.audit_list(self.writer, "project")["items"][-1]["event_id"]
        self.store.publish(self.writer, "project", "second", "data")
        with self.store._connect() as db:
            db.execute("UPDATE audit_events SET created_at='1900-01-01T00:00:00Z' WHERE event_id != ?", (tail,))
        page = self.store.audit_list(self.writer, "project", after=tail)
        self.assertEqual(len(page["items"]), 1)
        self.assertNotEqual(page["items"][0]["event_id"], tail)

    def test_audit_failure_rolls_back_each_mutation(self):
        original = self.store.publish(self.writer, "project", "initial", "data")
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events
                          BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END""")
        operations = [
            lambda: self.store.publish(self.writer, "project", "new", "data"),
            lambda: self.store.publish(self.writer, "project", "update", "data",
                                       context_id=original["context_id"], expected_version=1),
            lambda: self.artifacts.publish(self.writer, "project", "title", b"data"),
            lambda: self.handoffs.create(self.writer, "project", "title", "data", []),
        ]
        for operation in operations:
            with self.assertRaises(sqlite3.IntegrityError):
                operation()
        self.assertEqual(self.store.get(self.writer, "project", original["context_id"])["version"], 1)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM contexts").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM context_revisions").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM handoffs").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 1)

    def test_existing_database_gains_audit_table_without_losing_records(self):
        context = self.store.publish(self.writer, "project", "before", "data")
        with self.store._connect() as db:
            db.execute("DROP TABLE audit_events")
        upgraded = ContextStore(self.path)
        self.assertEqual(upgraded.get(self.writer, "project", context["context_id"])["content"], "data")
        self.assertEqual(upgraded.audit_list(self.writer, "project")["items"], [])
        upgraded.publish(self.writer, "project", "after", "data")
        self.assertEqual(len(upgraded.audit_list(self.writer, "project")["items"]), 1)


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from platform_core.context_store import AccessDenied, ContextStore, NotFound, Principal
from platform_core.handoff_store import HandoffStore


class HandoffStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.contexts = ContextStore(Path(self.tmp.name) / "data.sqlite")
        self.contexts.provision_project("a", "project")
        self.contexts.set_membership("a", "project", "writer", "writer")
        self.contexts.set_membership("a", "project", "viewer", "viewer")
        self.writer = Principal("a", "writer")
        self.viewer = Principal("a", "viewer")
        self.store = HandoffStore(self.contexts)
        self.context = self.contexts.publish(self.writer, "project", "decision", "v1")
        self.refs = [{"context_id": self.context["context_id"], "version": 1}]

    def test_round_trip_and_pinned_revision(self):
        handoff = self.store.create(self.writer, "project", "Decision", "Continue implementation", self.refs)
        self.contexts.publish(self.writer, "project", "decision", "v2",
                              context_id=self.context["context_id"], expected_version=1)
        self.assertEqual(self.store.get(self.viewer, "project", handoff["handoff_id"]), handoff)
        self.assertEqual(handoff["author"], "writer")
        self.assertEqual(handoff["context_refs"], self.refs)
        self.assertEqual(self.contexts.get(self.viewer, "project", handoff["context_refs"][0]["context_id"],
                                           version=handoff["context_refs"][0]["version"])["content"], "v1")

    def test_project_and_tenant_isolation_for_handoffs_and_references(self):
        handoff = self.store.create(self.writer, "project", "Decision", "Continue", self.refs)
        self.contexts.provision_project("a", "other")
        self.contexts.set_membership("a", "other", "writer", "writer")
        self.contexts.provision_project("b", "project")
        self.contexts.set_membership("b", "project", "writer", "writer")
        for principal, project in [(self.writer, "other"), (Principal("b", "writer"), "project")]:
            with self.subTest(principal=principal, project=project):
                with self.assertRaises(NotFound):
                    self.store.get(principal, project, handoff["handoff_id"])
                with self.assertRaises(NotFound):
                    self.store.create(principal, project, "Title", "Continue", self.refs)
        with self.assertRaises(NotFound):
            self.store.create(self.writer, "project", "Title", "Continue", [
                {"context_id": self.context["context_id"], "version": 2}])

    def test_authorization_and_revocation(self):
        handoff = self.store.create(self.writer, "project", "Title", "Continue", self.refs)
        with self.assertRaises(AccessDenied):
            self.store.create(self.viewer, "project", "Title", "Continue", self.refs)
        self.contexts.set_membership("a", "project", "viewer", None)
        with self.assertRaises(AccessDenied):
            self.store.get(self.viewer, "project", handoff["handoff_id"])
        self.contexts.set_membership("a", "project", "writer", None)
        with self.assertRaises(AccessDenied):
            self.store.create(self.writer, "project", "Title", "Continue", self.refs)
        with self.assertRaises(AccessDenied):
            self.store.get(self.writer, "project", handoff["handoff_id"])

    def test_validation(self):
        for refs in (self.refs * 2, [{"context_id": "x", "version": True}],
                     [{"context_id": "x", "version": 2**63}],
                     [{"context_id": "x", "version": 1, "extra": "x"}],
                     [{}] * 101, "not a list"):
            with self.subTest(refs=str(refs)[:100]), self.assertRaises(ValueError):
                self.store.create(self.writer, "project", "Title", "Continue", refs)
        for summary, instructions in [("", "Continue"), ("Title", "x" * 65537)]:
            with self.assertRaises(ValueError):
                self.store.create(self.writer, "project", summary, instructions, [])
        handoff = self.store.create(self.writer, "project", "Title", "Continue", [])
        self.assertEqual(self.store.get(self.viewer, "project", handoff["handoff_id"])["context_refs"], [])

    def test_paginated_metadata_listing_is_scoped_and_revocable(self):
        self.assertEqual(self.store.list(self.viewer, "project"), {"items": [], "next_cursor": None})
        created = [self.store.create(self.writer, "project", f"title {n}", "private instructions", self.refs)
                   for n in range(5)]
        with self.contexts._connect() as db:
            db.execute("UPDATE handoffs SET created_at=?", ("2026-01-01T00:00:00+00:00",))
        found, cursor = [], None
        while True:
            page = self.store.list(self.viewer, "project", limit=2, cursor=cursor)
            for item in page["items"]:
                self.assertNotIn("instructions", item)
                self.assertNotIn("context_refs", item)
                found.append(item["handoff_id"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(found, sorted((h["handoff_id"] for h in created), reverse=True))
        self.contexts.provision_project("a", "other")
        self.contexts.set_membership("a", "other", "writer", "writer")
        other = self.store.create(self.writer, "other", "other", "private", [])
        self.assertEqual(self.store.list(self.writer, "other")["items"][0]["handoff_id"], other["handoff_id"])
        with self.assertRaises(ValueError):
            self.store.list(self.writer, "other", cursor=created[0]["handoff_id"])
        self.contexts.provision_project("b", "project")
        self.contexts.set_membership("b", "project", "writer", "writer")
        self.assertEqual(self.store.list(Principal("b", "writer"), "project")["items"], [])
        self.contexts.set_membership("a", "project", "viewer", None)
        with self.assertRaises(AccessDenied):
            self.store.list(self.viewer, "project", cursor=other["handoff_id"])
        for limit in (0, 101, True, "1"):
            with self.assertRaises(ValueError):
                self.store.list(self.writer, "project", limit=limit)


if __name__ == "__main__":
    unittest.main()

"""Corruption must fail closed after the current membership check."""
from pathlib import Path
import tempfile
import unittest

from platform_core.artifact_store import ArtifactStore
from platform_core.context_store import AccessDenied, ContextStore, IntegrityError, Principal


class ContentIntegrityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "data.sqlite")
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "user", "writer")
        self.principal = Principal("tenant", "user")

    def test_context_content_and_digest_corruption_in_latest_and_pinned_reads(self):
        for column, replacement in (("content", "corrupted"), ("content_hash", "bad digest")):
            with self.subTest(column=column):
                item = self.store.publish(self.principal, "project", "summary", "original 🐍")
                self.store.publish(self.principal, "project", "new", "valid",
                                   context_id=item["context_id"], expected_version=1)
                with self.store._connect() as db:
                    db.execute(f"UPDATE context_revisions SET {column}=? WHERE context_id=? AND version=1",
                               (replacement, item["context_id"]))
                self.assertEqual(self.store.get(self.principal, "project", item["context_id"])["content"], "valid")
                with self.assertRaises(IntegrityError):
                    self.store.get(self.principal, "project", item["context_id"], version=1)
                with self.store._connect() as db:
                    db.execute(f"UPDATE context_revisions SET {column}=? WHERE context_id=? AND version=2",
                               (replacement, item["context_id"]))
                with self.assertRaises(IntegrityError):
                    self.store.get(self.principal, "project", item["context_id"])
                self.store.set_membership("tenant", "project", "user", None)
                with self.assertRaises(AccessDenied):
                    self.store.get(self.principal, "project", item["context_id"])
                self.store.set_membership("tenant", "project", "user", "writer")

    def test_artifact_content_digest_and_storage_type_corruption(self):
        artifacts = ArtifactStore(self.store)
        for column, replacement in (("content", b"corrupted"), ("content_hash", "bad"),
                                    ("content", 42), ("content", "original")):
            with self.subTest(column=column, replacement=replacement):
                item = artifacts.publish(self.principal, "project", "title", b"\x00\xfforiginal")
                with self.store._connect() as db:
                    db.execute(f"UPDATE artifacts SET {column}=? WHERE artifact_id=?",
                               (replacement, item["artifact_id"]))
                with self.assertRaises(IntegrityError):
                    artifacts.get(self.principal, "project", item["artifact_id"])
                self.store.set_membership("tenant", "project", "user", None)
                with self.assertRaises(AccessDenied):
                    artifacts.get(self.principal, "project", item["artifact_id"])
                self.store.set_membership("tenant", "project", "user", "writer")

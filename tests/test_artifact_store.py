import hashlib
from pathlib import Path
import tempfile
import unittest

from platform_core.artifact_store import ArtifactStore, MAX_ARTIFACT_BYTES
from platform_core.context_store import AccessDenied, ContextStore, NotFound, Principal


class ArtifactStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.contexts = ContextStore(Path(self.tmp.name) / "data.sqlite")
        self.contexts.provision_project("tenant-a", "project")
        self.contexts.set_membership("tenant-a", "project", "alice", "writer")
        self.contexts.set_membership("tenant-a", "project", "bob", "viewer")
        self.writer = Principal("tenant-a", "alice")
        self.viewer = Principal("tenant-a", "bob")
        self.store = ArtifactStore(self.contexts)

    def test_publish_and_get_preserve_bytes_and_derive_metadata(self):
        content = b"\x00\xffartifact\n"
        artifact = self.store.publish(self.writer, "project", "../display-only", content)
        self.assertEqual(artifact["content_hash"], "sha256:" + hashlib.sha256(content).hexdigest())
        self.assertEqual(artifact["author"], "alice")
        self.assertEqual(self.store.get(self.viewer, "project", artifact["artifact_id"]), artifact)
        self.assertNotEqual(self.store.publish(self.writer, "project", "same", content)["artifact_id"],
                            artifact["artifact_id"])

    def test_roles_revocation_and_project_tenant_isolation(self):
        artifact = self.store.publish(self.writer, "project", "private", b"secret")
        with self.assertRaises(AccessDenied):
            self.store.publish(self.viewer, "project", "no", b"write")
        self.contexts.provision_project("tenant-b", "project")
        self.contexts.set_membership("tenant-b", "project", "alice", "writer")
        with self.assertRaises(NotFound):
            self.store.get(Principal("tenant-b", "alice"), "project", artifact["artifact_id"])
        self.contexts.provision_project("tenant-a", "other")
        self.contexts.set_membership("tenant-a", "other", "alice", "writer")
        with self.assertRaises(NotFound):
            self.store.get(self.writer, "other", artifact["artifact_id"])
        self.contexts.set_membership("tenant-a", "project", "bob", None)
        with self.assertRaises(AccessDenied):
            self.store.get(self.viewer, "project", artifact["artifact_id"])
        self.contexts.set_membership("tenant-a", "project", "alice", "viewer")
        with self.assertRaises(AccessDenied):
            self.store.publish(self.writer, "project", "no", b"write")
        self.assertEqual(self.store.get(self.writer, "project", artifact["artifact_id"]), artifact)
        self.contexts.set_membership("tenant-a", "project", "alice", None)
        with self.assertRaises(AccessDenied):
            self.store.get(self.writer, "project", artifact["artifact_id"])

    def test_bounded_input_and_absent_membership(self):
        for content in (b"", b"x" * (MAX_ARTIFACT_BYTES + 1), "text", bytearray(b"x")):
            with self.subTest(content_type=type(content)):
                with self.assertRaises(ValueError):
                    self.store.publish(self.writer, "project", "title", content)
        with self.assertRaises(ValueError):
            self.store.publish(self.writer, "project", "x" * 4097, b"x")
        self.assertEqual(len(self.store.publish(self.writer, "project", "max", b"x" * MAX_ARTIFACT_BYTES)["content"]),
                         MAX_ARTIFACT_BYTES)
        with self.assertRaises(AccessDenied):
            self.store.publish(Principal("tenant-a", "stranger"), "project", "title", b"x")
        with self.assertRaises(AccessDenied):
            self.store.get(None, "project", "any-id")

    def test_paginated_metadata_listing_is_scoped_and_revocable(self):
        self.assertEqual(self.store.list(self.viewer, "project"), {"items": [], "next_cursor": None})
        created = [self.store.publish(self.writer, "project", f"title {n}", b"private") for n in range(5)]
        # Identical timestamps exercise the stable ID tie-breaker.
        with self.contexts._connect() as db:
            db.execute("UPDATE artifacts SET created_at=?", ("2026-01-01T00:00:00+00:00",))
        found, cursor = [], None
        while True:
            page = self.store.list(self.viewer, "project", limit=2, cursor=cursor)
            for item in page["items"]:
                self.assertNotIn("content", item)
                found.append(item["artifact_id"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(found, sorted((a["artifact_id"] for a in created), reverse=True))
        self.contexts.provision_project("tenant-a", "other")
        self.contexts.set_membership("tenant-a", "other", "alice", "writer")
        other = self.store.publish(self.writer, "other", "other", b"private")
        self.assertEqual(self.store.list(self.writer, "other")["items"][0]["artifact_id"], other["artifact_id"])
        with self.assertRaises(ValueError):
            self.store.list(self.writer, "other", cursor=created[0]["artifact_id"])
        self.contexts.provision_project("tenant-b", "project")
        self.contexts.set_membership("tenant-b", "project", "alice", "writer")
        self.assertEqual(self.store.list(Principal("tenant-b", "alice"), "project")["items"], [])
        self.contexts.set_membership("tenant-a", "project", "bob", None)
        with self.assertRaises(AccessDenied):
            self.store.list(self.viewer, "project", cursor=other["artifact_id"])
        for limit in (0, 101, True, "1"):
            with self.assertRaises(ValueError):
                self.store.list(self.writer, "project", limit=limit)


if __name__ == "__main__":
    unittest.main()

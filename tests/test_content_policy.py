import tempfile
import unittest
from pathlib import Path

from platform_core.application_registry import ApplicationRegistry
from platform_core.artifact_store import ArtifactStore
from platform_core.content_policy import ContentRejected, check_content
from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.handoff_store import HandoffStore


class ContentPolicyTests(unittest.TestCase):
    def test_recognizable_patterns_are_rejected_without_disclosure(self):
        samples = [b"-----BEGIN " + kind + b"PRIVATE KEY-----" for kind in
                   (b"", b"RSA ", b"EC ", b"OPENSSH ", b"ENCRYPTED ")]
        samples += [b"ghp_" + b"A" * 36, b"github_pat_" + b"a" * 82,
                    b"AKIA" + b"A" * 16, b"ASIA" + b"B" * 16,
                    b"https://user:password@example.invalid", b"postgresql://user:password@db"]
        for sample in samples:
            with self.subTest(sample_type=sample[:4]):
                for value in (sample.decode(), b"\x00\xff" + sample + b"\x00"):
                    with self.assertRaises(ContentRejected) as result:
                        check_content(value)
                    self.assertNotIn(sample.decode(), str(result.exception))

    def test_ordinary_content_binary_and_bounds(self):
        for value in ("A project decision", "https://example.invalid", "Use a PRIVATE KEY placeholder",
                      "ghp_example", "AKIAEXAMPLE", b"\x00\xffbinary", b"x" * (1024 * 1024)):
            check_content(value)
        with self.assertRaises(ValueError): check_content(b"x" * (1024 * 1024 + 1))
        with self.assertRaises(TypeError): check_content(None)

    def test_every_publication_field_is_checked_and_rejections_are_atomic(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = ContextStore(Path(temporary) / "data.sqlite")
            store.provision_project("tenant", "project")
            store.set_membership("tenant", "project", "writer", "writer")
            writer = Principal("tenant", "writer")
            viewer = Principal("tenant", "viewer")
            store.set_membership("tenant", "project", "viewer", "viewer")
            artifacts, handoffs, registry = ArtifactStore(store), HandoffStore(store), ApplicationRegistry(store)
            secret = "ghp_" + "A" * 36
            actions = [lambda p: store.publish(p, "project", secret, "ordinary"),
                       lambda p: store.publish(p, "project", "summary", secret),
                       lambda p: artifacts.publish(p, "project", secret, b"binary"),
                       lambda p: artifacts.publish(p, "project", "title", secret.encode()),
                       lambda p: handoffs.create(p, "project", secret, "instructions", []),
                       lambda p: handoffs.create(p, "project", "summary", secret, []),
                       lambda p: registry.register(p, "project", secret, "other", "stdio")]
            for action in actions:
                with self.assertRaises(ContentRejected): action(writer)
                with self.assertRaises(AccessDenied): action(viewer)
            with store._connect() as db:
                for table in ("contexts", "context_revisions", "artifacts", "handoffs", "applications", "audit_events"):
                    self.assertEqual(db.execute("SELECT count(*) FROM " + table).fetchone()[0], 0)
            first = store.publish(writer, "project", "summary", "clean")
            with self.assertRaises(ContentRejected):
                store.publish(writer, "project", "summary", secret,
                              context_id=first["context_id"], expected_version=1)
            self.assertEqual(store.get(writer, "project", first["context_id"])["version"], 1)

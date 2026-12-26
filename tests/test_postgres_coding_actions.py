"""Native coding approval lifecycle with SQL-shaped database and mock Docker."""
import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from platform_core.context_store import AccessDenied, Conflict
from platform_core.content_policy import ContentRejected
from platform_core.postgres_approved_actions import ExternalActionUnavailable
from platform_core.postgres_coding_actions import PostgresCodingActions, KIND
from platform_core.container_runtime import ContainerCodingRuntime
import test_postgres_approved_actions as external

IMAGE = "python@sha256:" + "a" * 64
PAYLOAD = {"files": {"main.py": "print('READY')"}, "argv": ["python3", "main.py"],
           "stdin": "", "timeout_seconds": 10}
RESULT = {"files": {"answer.txt": "READY"}, "stdout": "READY", "stderr": "",
          "exit_code": 0, "trust_level": "untrusted", "network": "disabled"}


class NativeCodingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = external.ExternalActionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.db = self.fixture.db
        self.a, self.r, self.w = self.fixture.a, self.fixture.r, self.fixture.w
        self.images = {("t", "p"): IMAGE}
        self.review = PostgresCodingActions(self.db, self.images)
        self.worker = PostgresCodingActions(self.db, self.images, execution_enabled=True)
        mocked = patch.object(ContainerCodingRuntime, "run", new_callable=AsyncMock, return_value=RESULT)
        self.runtime = mocked.start()
        self.addCleanup(mocked.stop)

    def submit(self, payload=None, request_key="coding-one"):
        return self.review.submit(self.a, "p", KIND, PAYLOAD if payload is None else payload, request_key)

    def approve(self, ident):
        preview = self.review.preview(self.r, "p", ident, "worker")
        binding = preview["approval_binding"]
        self.review.decide(self.r, "p", ident, "worker", approval_binding=binding, approved=True)
        return preview, binding

    def run_action(self, ident, binding, service=None, worker=None):
        return asyncio.run((service or self.worker).run(worker or self.w, "p", ident, approval_binding=binding))

    def test_reviewed_payload_and_single_native_claim(self):
        ident = self.submit()["action_id"]
        preview = self.review.preview(self.r, "p", ident, "worker")
        with self.assertRaises(AccessDenied):
            self.run_action(ident, preview["approval_binding"])
        self.runtime.assert_not_awaited()
        preview, binding = self.approve(ident)
        self.assertEqual(preview["action"]["payload"], PAYLOAD)
        self.assertEqual(preview["action"]["destination"], "local offline Docker: " + IMAGE)
        self.assertEqual(len(preview["action"]["config_digest"]), 64)
        with self.assertRaises(AccessDenied):
            self.run_action(ident, binding, service=self.review)
        self.runtime.assert_not_awaited()
        result = self.run_action(ident, binding)
        self.assertEqual(result["result"], RESULT)
        self.assertEqual(result["trust_level"], "untrusted")
        self.runtime.assert_awaited_once_with(PAYLOAD["files"], PAYLOAD["argv"],
                                              stdin="", timeout_seconds=10)
        self.assertEqual(self.review.get(self.a, "p", ident)["status"], "completed")
        self.assertEqual(self.submit()["action_id"], ident)
        with self.assertRaises(Conflict):
            self.run_action(ident, binding)
        self.runtime.assert_awaited_once()

    def test_request_cannot_select_runtime_or_expand_limits(self):
        for change in ({"image": IMAGE}, {"network": True}, {"mounts": ["/"]},
                       {"timeout_seconds": 16}, {"timeout_seconds": True},
                       {"files": {"../escape": "bad"}}, {"argv": []},
                       {"stdin": "a" * 65536}):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                self.submit(PAYLOAD | change)
        self.runtime.assert_not_awaited()

    def test_dlp_before_claim(self):
        with self.assertRaises(ContentRejected):
            self.submit(PAYLOAD | {"stdin": "ghp_" + "A" * 36})
        self.runtime.assert_not_awaited()

    def test_independent_reviewer_worker_and_binding(self):
        ident = self.submit()["action_id"]
        with self.assertRaises(AccessDenied):
            self.review.preview(self.a, "p", ident, "worker")
        with self.assertRaises(AccessDenied):
            self.review.preview(self.r, "p", ident, "alice")
        _, binding = self.approve(ident)
        with self.assertRaises(AccessDenied):
            self.run_action(ident, binding, worker=self.fixture.w2)
        with self.assertRaises(Conflict):
            self.run_action(ident, "a" * 64)
        self.runtime.assert_not_awaited()

    def test_image_and_source_drift_fence_execution(self):
        ident = self.submit()["action_id"]
        _, binding = self.approve(ident)
        changed = PostgresCodingActions(self.db, {("t", "p"): "sha256:" + "b" * 64},
                                        execution_enabled=True)
        with self.assertRaises(Conflict):
            self.run_action(ident, binding, service=changed)
        with patch("platform_core.postgres_coding_actions._source_hashes", return_value={"changed": "c"}):
            with self.assertRaises(Conflict):
                self.run_action(ident, binding)
        self.runtime.assert_not_awaited()

    def test_runtime_error_never_replays_and_can_be_quarantined(self):
        ident = self.submit()["action_id"]
        _, binding = self.approve(ident)
        self.runtime.side_effect = RuntimeError("private runtime failure")
        with self.assertRaises(ExternalActionUnavailable):
            self.run_action(ident, binding)
        with self.assertRaises(Conflict):
            self.run_action(ident, binding)
        self.fixture.now += 60
        self.assertEqual(self.review.recover_expired(self.r, "p", ident, consent=True), "unknown")
        self.runtime.assert_awaited_once()

    def test_late_reviewer_revocation_discards_result(self):
        ident = self.submit()["action_id"]
        _, binding = self.approve(ident)
        async def revoke(*args, **kwargs):
            self.fixture.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','reviewer')")
            return RESULT
        self.runtime.side_effect = revoke
        with self.assertRaises(AccessDenied):
            self.run_action(ident, binding)
        self.assertEqual(self.fixture.f.db.execute(
            "SELECT count(*) FROM uai_persistence.external_action_outcomes").fetchone()[0], 0)

    def test_oversized_output_is_not_persisted(self):
        ident = self.submit()["action_id"]
        _, binding = self.approve(ident)
        self.runtime.return_value = RESULT | {"stdout": "x" * 65536}
        with self.assertRaises(ExternalActionUnavailable):
            self.run_action(ident, binding)
        self.assertEqual(self.review.get(self.a, "p", ident)["status"], "running")
        with self.assertRaises(Conflict):
            self.run_action(ident, binding)
        self.runtime.assert_awaited_once()

    def test_only_configured_coding_and_no_connector_scope(self):
        with self.assertRaises(AccessDenied):
            self.review.get(self.a, "p", self.fixture.ident)
        with self.assertRaises(Conflict):
            self.review.submit(self.a, "p", "fixture", {"message": "test"}, "other")
        for images in ({}, {("t", "p"): "python:latest"}, {("t",): IMAGE}):
            with self.assertRaises(ValueError):
                PostgresCodingActions(self.db, images)
        other = PostgresCodingActions(self.db, {("t", "other"): IMAGE})
        with self.assertRaises(Conflict):
            other.submit(self.a, "p", KIND, PAYLOAD, "other")
        self.runtime.assert_not_awaited()

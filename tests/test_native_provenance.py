"""Native signed release binding; real Ed25519 and durable SQL-shaped fixtures."""
import base64
import copy
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from platform_core.context_store import AccessDenied, Conflict, ContextStore
from platform_core.postgres_coding_actions import PostgresCodingActions, KIND, coding_descriptor
from platform_core.postgres_deployment_registry import PostgresDeploymentRegistry, native_agent_descriptor
from platform_core.postgres_execution_admission import PostgresExecutionAdmission
from platform_core.postgres_local_dispatch import PostgresLocalDispatch
from platform_core.provenance import NativeProvenancePolicy, ProvenanceRegistry, canonical, descriptor_hash
import test_postgres_coding_actions as coding
import test_postgres_local_dispatch as dispatch


class SigningFixture:
    def signing_setup(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.trust = ContextStore(Path(directory.name) / "trust.sqlite")
        self.trust.provision_project("t", "p")
        self.trust.provision_project("other", "p")
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.registry = ProvenanceRegistry(self.trust, {"release": public})
        self.policy = NativeProvenancePolicy(self.registry)
        self.now = int(time.time())

    def signed(self, descriptor, kind, subject, **overrides):
        statement = {"schema": "uaip.provenance.v1", "tenant_id": "t", "project_id": "p",
                     "kind": kind, "subject_id": subject, "descriptor_hash": descriptor_hash(descriptor),
                     "artifact_digest": "a" * 64, "source": "https://release.example/v1",
                     "key_id": "release", "issued_at": self.now - 10, "expires_at": self.now + 300}
        statement.update(overrides)
        return {"statement": statement,
                "signature": base64.b64encode(self.private.sign(canonical(statement))).decode()}


class SignedCodingTests(SigningFixture, unittest.TestCase):
    def setUp(self):
        self.f = coding.NativeCodingTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.signing_setup()
        self.descriptor = coding_descriptor(coding.IMAGE)

    def enable(self):
        self.registry.admit(self.signed(self.descriptor, "tool", KIND))
        self.f.review = PostgresCodingActions(self.f.db, self.f.images, provenance=self.policy)
        self.f.worker = PostgresCodingActions(self.f.db, self.f.images, execution_enabled=True,
                                              provenance=self.policy)

    def test_missing_wrong_scope_wrong_kind_and_tampering(self):
        with self.assertRaises(AccessDenied):
            PostgresCodingActions(self.f.db, self.f.images, provenance=self.policy)
        self.registry.admit(self.signed(self.descriptor, "tool", KIND, tenant_id="other"))
        self.registry.admit(self.signed(self.descriptor, "agent", KIND))
        with self.assertRaises(AccessDenied):
            PostgresCodingActions(self.f.db, self.f.images, provenance=self.policy)
        envelope = self.signed(self.descriptor, "tool", KIND)
        tampered = copy.deepcopy(envelope)
        tampered["statement"]["artifact_digest"] = "b" * 64
        with self.assertRaises(AccessDenied):
            self.registry.admit(tampered)
        self.registry.admit(self.signed({"wrong": True}, "tool", KIND))
        with self.assertRaises(AccessDenied):
            PostgresCodingActions(self.f.db, self.f.images, provenance=self.policy)
        self.f.runtime.assert_not_awaited()

    def test_signed_approval_cannot_be_executed_by_unsigned_worker(self):
        self.enable()
        ident = self.f.submit()["action_id"]
        _, binding = self.f.approve(ident)
        unsigned = PostgresCodingActions(self.f.db, self.f.images, execution_enabled=True)
        with self.assertRaises(Conflict):
            self.f.run_action(ident, binding, service=unsigned)
        self.f.runtime.assert_not_awaited()
        result = self.f.run_action(ident, binding)
        self.assertEqual(result["status"], "completed")
        self.f.runtime.assert_awaited_once()

    def test_expiry_before_claim_and_renewal_fence(self):
        self.enable()
        ident = self.f.submit()["action_id"]
        _, binding = self.f.approve(ident)
        with patch("platform_core.provenance.time.time", return_value=self.now + 300):
            with self.assertRaises(AccessDenied):
                self.f.run_action(ident, binding)
        self.registry.admit(self.signed(self.descriptor, "tool", KIND, issued_at=self.now - 1))
        with self.assertRaises(Conflict):
            self.f.run_action(ident, binding)
        restarted = PostgresCodingActions(self.f.db, self.f.images, execution_enabled=True,
                                         provenance=self.policy)
        with self.assertRaises(Conflict):
            self.f.run_action(ident, binding, service=restarted)
        self.f.runtime.assert_not_awaited()

    def test_revocation_during_coding_fences_result_and_replay(self):
        self.enable()
        ident = self.f.submit()["action_id"]
        _, binding = self.f.approve(ident)
        async def revoke(*args, **kwargs):
            self.registry.revoke_key("release")
            return coding.RESULT
        self.f.runtime.side_effect = revoke
        with self.assertRaises(AccessDenied):
            self.f.run_action(ident, binding)
        with self.assertRaises(AccessDenied):
            self.f.run_action(ident, binding)
        self.f.runtime.assert_awaited_once()
        self.f.fixture.now += 60
        self.assertEqual(self.f.review.recover_expired(self.f.r, "p", ident, consent=True), "unknown")

    def test_trust_store_failure_denies_before_effect(self):
        self.enable()
        ident = self.f.submit()["action_id"]
        _, binding = self.f.approve(ident)
        with self.trust._connect() as db:
            db.execute("DROP TABLE provenance_statements")
        with self.assertRaises(AccessDenied):
            self.f.run_action(ident, binding)
        self.f.runtime.assert_not_awaited()


class SignedAgentTests(SigningFixture, unittest.TestCase):
    def setUp(self):
        self.f = dispatch.DispatchTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.signing_setup()
        self.unsigned = self.f.service
        self.admission = PostgresExecutionAdmission(self.f.database, provenance=self.policy)
        self.resolver = PostgresDeploymentRegistry(self.f.database, provenance=self.policy)
        resolved = PostgresDeploymentRegistry(self.f.database).resolve(self.f.a, "p", "agent", ["text.generate"])
        self.descriptor = native_agent_descriptor(resolved["agent"], resolved["model"])
        self.ident = self.f.task("signed")

    def admit_release(self):
        self.registry.admit(self.signed(self.descriptor, "agent", "agent"))

    def claim(self):
        preview = self.admission.preview(self.f.r, "p", self.ident, "worker")
        admitted = self.admission.approve(self.f.r, "p", self.ident, "worker",
                                          binding=preview["binding"], consent=True)
        with self.assertRaises(Conflict):
            self.unsigned.claim(self.f.w, "p", self.ident, binding=admitted["binding"])
        claim = self.admission.claim(self.f.w, "p", self.ident, binding=admitted["binding"])
        self.f.ident, self.f.claim = self.ident, claim
        self.f.dispatch = PostgresLocalDispatch(self.f.database, client=self.f.client, provenance=self.policy)
        return preview

    def test_signed_admission_and_local_inference_no_downgrade(self):
        with self.assertRaises(AccessDenied):
            self.admission.preview(self.f.r, "p", self.ident, "worker")
        self.admit_release()
        preview = self.claim()
        self.assertEqual(len(preview["deployment"]["provenance_receipt"]), 64)
        self.f.consent()
        unsigned_dispatch = PostgresLocalDispatch(self.f.database, client=self.f.client)
        with self.assertRaises(Conflict):
            unsigned_dispatch.preview(self.f.r, "p", self.ident, self.f.claim["claim_id"])
        self.assertEqual(self.f.client.calls, [])
        self.assertEqual(self.f.execute()["status"], "completed")
        self.assertEqual(len(self.f.client.calls), 1)

    def test_revocation_during_inference_prevents_result_commit(self):
        self.admit_release()
        self.claim()
        self.f.consent()
        self.f.client.callback = lambda: self.registry.revoke_key("release")
        with self.assertRaises(AccessDenied):
            self.f.execute()
        self.assertEqual(len(self.f.client.calls), 1)
        self.assertEqual(self.f.f.db.execute("SELECT count(*) FROM uai_persistence.execution_outcomes").fetchone()[0], 0)
        with self.assertRaises(AccessDenied):
            self.f.execute()
        self.assertEqual(len(self.f.client.calls), 1)

    def test_renewal_invalidates_preview_and_model_revision(self):
        self.admit_release()
        preview = self.admission.preview(self.f.r, "p", self.ident, "worker")
        self.registry.admit(self.signed(self.descriptor, "agent", "agent", issued_at=self.now - 1))
        with self.assertRaises(Conflict):
            self.admission.approve(self.f.r, "p", self.ident, "worker",
                                   binding=preview["binding"], consent=True)
        self.f.admin.set_model_enabled("t", "p", "m", False, expected_revision=1)
        self.f.admin.set_model_enabled("t", "p", "m", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            self.resolver.resolve(self.f.a, "p", "agent", ["text.generate"])
        self.assertEqual(self.f.client.calls, [])

    def test_unsigned_admission_cannot_be_claimed_under_signed_policy(self):
        self.admit_release()
        unsigned = self.f.admit(self.ident)
        with self.assertRaises(Conflict):
            self.admission.claim(self.f.w, "p", self.ident, binding=unsigned["binding"])
        self.assertEqual(self.f.client.calls, [])

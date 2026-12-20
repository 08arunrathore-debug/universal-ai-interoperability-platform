"""Key-free auth boundary regression, using real SQLite and a fixture PG reader."""
from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from native_v20_authenticated_metadata_rehearsal import verify_authenticated_metadata
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_v20_scoped_metadata_service import (
    ScopedMetadataPolicy, metadata_service_payload, seal_metadata_service_receipt,
)
import hashlib


class AuthenticatedMetadataTests(TestCase):
    def test_fixed_identity_coordinator_and_receipt(self):
        now = datetime.now(timezone.utc)
        target = PostgresTarget("offline", "owner")

        def policy(operator, reviewer):
            return BillingUpgradePolicy(target=target, endpoint=NativeEndpoint("localhost", 5432),
                operator="operator", reviewer="reviewer",
                operator_key=operator.public_key().public_bytes_raw(),
                reviewer_key=reviewer.public_key().public_bytes_raw(),
                valid_from=(now-timedelta(minutes=1)).isoformat(),
                valid_until=(now+timedelta(minutes=20)).isoformat())

        upgrade = policy(Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        operator, reviewer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        scope = ScopedMetadataPolicy(policy(operator, reviewer), "tenant", "project", "service", "reader")
        plan = dict(operation="authorize_offline_v20_scoped_metadata",
                    scope_policy_sha256=scope.fingerprint())
        receipt = seal_metadata_service_receipt(scope, plan,
            operator_signature=operator.sign(metadata_service_payload(scope, plan, "operator")),
            reviewer_signature=reviewer.sign(metadata_service_payload(scope, plan, "reviewer")))
        digest = hashlib.sha256(receipt).hexdigest()

        def forbidden():
            raise AssertionError("unit test cannot open PostgreSQL")

        source = PostgresDatabase(target, forbidden)
        expected = {"verified": True, "metadata": [{"import_id": "fixture"}]}
        with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata",
                   return_value=expected) as backend:
            verify_authenticated_metadata(self, source, scope=scope, upgrade_policy=upgrade,
                manifest_key=b"m"*32, receipt=receipt, receipt_sha256=digest,
                operator=operator, reviewer=reviewer, expected=expected)
            backend.assert_called_once()
            args = backend.call_args.kwargs
            self.assertEqual(args["scope"], scope)
            self.assertEqual(args["receipt_sha256"], digest)
            self.assertEqual(args["service"].user_id, "service")

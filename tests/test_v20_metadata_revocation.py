import unittest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from platform_core.context_store import AccessDenied, IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_v20_scoped_metadata_service import ScopedMetadataPolicy
from platform_core.postgres_authenticated_invoice import _canonical, _sha
from platform_core.postgres_v20_metadata_revocation import (
    revocation_payload, verify_revocation, next_revocation, read_revocable_metadata,
)


class MetadataRevocationTests(unittest.TestCase):
    def test_revocation(self):
        op, rev = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        now = datetime.now(timezone.utc)
        approval = BillingUpgradePolicy(
            target=PostgresTarget("offline", "owner"), endpoint=NativeEndpoint("localhost", 5432),
            operator="operator", reviewer="reviewer",
            operator_key=op.public_key().public_bytes_raw(),
            reviewer_key=rev.public_key().public_bytes_raw(),
            valid_from=now.isoformat(), valid_until=(now+timedelta(minutes=20)).isoformat())
        scope = ScopedMetadataPolicy(approval, "tenant", "project", "service", "reader")
        initial = dict(version=1, scope=scope.fingerprint(), generation=0, revoked=[])

        def pins(head):
            return dict(expected_digest=_sha(_canonical(head)),
                operator_signature=op.sign(revocation_payload(scope, head, "operator")),
                reviewer_signature=rev.sign(revocation_payload(scope, head, "reviewer")))

        receipt = "a"*64
        head = next_revocation(scope, initial, receipt_sha256=receipt, **pins(initial))
        self.assertEqual(verify_revocation(scope, head, **pins(head)), {receipt})
        with self.assertRaises(AccessDenied):
            next_revocation(scope, head, receipt_sha256=receipt, **pins(head))
        with self.assertRaises(IntegrityError):
            verify_revocation(scope, initial, **dict(pins(initial), expected_digest=pins(head)["expected_digest"]))
        with self.assertRaises(IntegrityError):
            verify_revocation(scope, head, **dict(pins(head), reviewer_signature=pins(head)["operator_signature"]))
        with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata") as reader:
            with self.assertRaises(AccessDenied):
                read_revocable_metadata(Mock(), checkpoint=head, scope=scope,
                    receipt_sha256=receipt, **pins(head))
            reader.assert_not_called()
            read_revocable_metadata(Mock(), checkpoint=head, scope=scope,
                receipt_sha256="b"*64, **pins(head))
            reader.assert_called_once()

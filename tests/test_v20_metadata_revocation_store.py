import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from platform_core.context_store import AccessDenied, IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_v20_scoped_metadata_service import ScopedMetadataPolicy
from platform_core.postgres_v20_metadata_revocation import revocation_payload
from platform_core.postgres_v20_metadata_revocation_store import MetadataRevocationStore


class DurableRevocationTests(unittest.TestCase):
    def test_persist_and_reject_stale(self):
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
        head = dict(initial, generation=1, revoked=["a"*64])

        def publish(store, checkpoint, previous):
            return store.publish(scope, checkpoint, previous_digest=previous,
                operator_signature=op.sign(revocation_payload(scope, checkpoint, "operator")),
                reviewer_signature=rev.sign(revocation_payload(scope, checkpoint, "reviewer")))

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"heads.db"
            store = MetadataRevocationStore(path)
            with self.assertRaises(AccessDenied):
                store.read(Mock(), expected_digest="0"*64, scope=scope)
            first = publish(store, initial, None)
            second = publish(store, head, first)
            store = MetadataRevocationStore(path)
            with self.assertRaises(IntegrityError):
                publish(store, initial, second)
            with self.assertRaises(IntegrityError):
                publish(store, head, first)
            with self.assertRaises(IntegrityError):
                store.read(Mock(), expected_digest=first, scope=scope)
            with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata") as reader:
                with self.assertRaises(AccessDenied):
                    store.read(Mock(), expected_digest=second, scope=scope, receipt_sha256="a"*64)
                reader.assert_not_called()
                store.read(Mock(), expected_digest=second, scope=scope, receipt_sha256="b"*64)
                reader.assert_called_once()

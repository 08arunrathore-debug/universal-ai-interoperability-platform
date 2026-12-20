import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from platform_core.context_store import AccessDenied, IntegrityError
from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_persistence import PostgresTarget
from platform_core.postgres_billing_upgrade_approval import BillingUpgradePolicy
from platform_core.postgres_v20_scoped_metadata_service import ScopedMetadataPolicy
from platform_core.postgres_v20_metadata_revocation import revocation_payload
from platform_core.postgres_v20_metadata_revocation_store import prepare_revocation_publication
from platform_core.postgres_v20_metadata_revocation_coordinator import MetadataRevocationCoordinator


class CoordinatorTests(TestCase):
    def setUp(self):
        self.operator, self.reviewer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        now = datetime.now(timezone.utc)
        policy = BillingUpgradePolicy(
            target=PostgresTarget("offline", "owner"), endpoint=NativeEndpoint("localhost", 5432),
            operator="operator", reviewer="reviewer",
            operator_key=self.operator.public_key().public_bytes_raw(),
            reviewer_key=self.reviewer.public_key().public_bytes_raw(),
            valid_from=now.isoformat(), valid_until=(now+timedelta(minutes=20)).isoformat())
        self.scope = ScopedMetadataPolicy(policy, "tenant", "project", "service", "reader")
        self.initial = dict(version=1, scope=self.scope.fingerprint(), generation=0, revoked=[])
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        anchor, enforcement = root/"anchor", root/"enforcement"
        anchor.mkdir(mode=0o700)
        enforcement.mkdir(mode=0o700)
        self.anchor, self.enforcement = anchor/"pins.db", enforcement/"heads.db"

    def coordinator(self):
        return MetadataRevocationCoordinator(self.anchor, self.enforcement)

    def prepare(self, revoked, previous):
        head = dict(self.initial, generation=len(revoked), revoked=sorted(revoked))
        return prepare_revocation_publication(self.scope, head, previous_digest=previous,
            operator_signature=self.operator.sign(revocation_payload(self.scope, head, "operator")),
            reviewer_signature=self.reviewer.sign(revocation_payload(self.scope, head, "reviewer")))

    def stage(self, record):
        return self.coordinator().stage(self.scope, record["publication"],
            expected_publication_sha256=record["publication_sha256"])

    def read(self, receipt, **kwargs):
        return self.coordinator().read(Mock(), scope=self.scope, receipt_sha256=receipt, **kwargs)

    def genesis(self):
        record = self.prepare([], None)
        first = self.stage(record)
        self.assertEqual(self.coordinator().reconcile(self.scope), first)
        return first

    def test_pending_crash_recovery_and_local_rollback(self):
        receipt = "a"*64
        with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata") as reader:
            with self.assertRaises(AccessDenied):
                self.read(receipt)
            with self.assertRaises(ValueError):
                MetadataRevocationCoordinator(self.anchor, self.anchor.with_name("alias.db"))
            first = self.genesis()
            self.read(receipt)
            reader.assert_called_once()
            old_enforcement = self.enforcement.read_bytes()
            next_record = self.prepare([receipt], first)
            current = self.stage(next_record)
            self.assertEqual(self.stage(next_record), current)
            with self.assertRaisesRegex(AccessDenied, "pending revocation publication"):
                self.read(receipt)
            competing = self.prepare(["b"*64], first)
            with self.assertRaisesRegex(AccessDenied, "pending revocation must be reconciled"):
                self.stage(competing)

            # Simulate a crash after the enforcement commits but before
            # anchor confirmation commits. Independently retained intent survives.
            interrupted = self.coordinator()
            original = interrupted._transaction
            @contextmanager
            def abort_confirmation():
                with original() as conn:
                    yield conn
                    raise OSError("simulated lost confirmation")
            with patch.object(interrupted, "_transaction", abort_confirmation):
                with self.assertRaises(OSError):
                    interrupted.reconcile(self.scope)
            with self.assertRaises(AccessDenied):
                self.read(receipt)
            self.assertEqual(self.coordinator().reconcile(self.scope), current)
            with self.assertRaisesRegex(AccessDenied, "metadata receipt revoked"):
                self.read(receipt)
            with self.assertRaises(IntegrityError):
                self.stage(competing)
            with self.assertRaises(ValueError):
                self.read(receipt, expected_digest=first)

            # Restore only the enforcement database to its old signed head,
            # leaving the independent anchor untouched. No stale read succeeds.
            self.enforcement.write_bytes(old_enforcement)
            with self.assertRaisesRegex(IntegrityError, "stored revocation head"):
                self.read(receipt)
            later = self.prepare([receipt, "b"*64], current)
            with self.assertRaises(IntegrityError):
                self.stage(later)
            self.assertEqual(self.coordinator().reconcile(self.scope), current)
            with self.assertRaises(AccessDenied):
                self.read(receipt)
            reader.assert_called_once()
            latest = self.stage(later)
            self.assertEqual(self.coordinator().reconcile(self.scope), latest)
            with self.assertRaises(IntegrityError):
                self.stage(next_record)
            self.assertEqual(self.coordinator().reconcile(self.scope), latest)

    def test_anchor_rejects_missing_tampered_and_shared_state(self):
        with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata") as reader:
            with self.assertRaises(AccessDenied):
                self.coordinator().reconcile(self.scope)
            with self.assertRaises(IntegrityError):
                self.stage(self.prepare(["a"*64], "0"*64))
            record = self.prepare([], None)
            with self.assertRaises(IntegrityError):
                self.coordinator().stage(self.scope, record["publication"],
                    expected_publication_sha256="0"*64)
            self.genesis()
            self.anchor.chmod(0o644)
            try:
                with self.assertRaises(AccessDenied):
                    self.read("a"*64)
            finally:
                self.anchor.chmod(0o600)
            with sqlite3.connect(self.anchor) as conn:
                conn.execute("UPDATE publications SET digest=?", ("0"*64,))
            with self.assertRaises(IntegrityError):
                self.read("a"*64)
            with self.assertRaises(IntegrityError):
                self.coordinator().reconcile(self.scope)
            reader.assert_not_called()

    def test_anchor_serializes_reads_with_staging(self):
        first = self.genesis()
        record = self.prepare(["a"*64], first)
        entered, release, publishing = Event(), Event(), Event()
        def underlying(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("read wait expired")
            return {"verified": True}
        def writer():
            publishing.set()
            return self.stage(record)
        with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata",
                   side_effect=underlying) as reader:
            with ThreadPoolExecutor(max_workers=2) as pool:
                read = pool.submit(self.read, "a"*64)
                try:
                    self.assertTrue(entered.wait(5))
                    write = pool.submit(writer)
                    self.assertTrue(publishing.wait(5))
                    with sqlite3.connect(self.anchor, timeout=0, isolation_level=None) as probe:
                        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                            probe.execute("BEGIN IMMEDIATE")
                    self.assertFalse(write.done())
                finally:
                    release.set()
                self.assertEqual(read.result(timeout=5), {"verified": True})
                self.assertEqual(write.result(timeout=5), record["head_sha256"])
            with self.assertRaises(AccessDenied):
                self.read("a"*64)
            self.coordinator().reconcile(self.scope)
            with self.assertRaises(AccessDenied):
                self.read("a"*64)
            reader.assert_called_once()

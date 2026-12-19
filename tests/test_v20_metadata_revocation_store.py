import tempfile
from contextlib import contextmanager
import os
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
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
from platform_core.postgres_v20_metadata_revocation_store import (
    MetadataRevocationStore, prepare_revocation_publication,
)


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

    def test_pinned_publication_recovery(self):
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
        receipt = "a"*64

        def prepare(head, previous):
            return prepare_revocation_publication(scope, head, previous_digest=previous,
                operator_signature=op.sign(revocation_payload(scope, head, "operator")),
                reviewer_signature=rev.sign(revocation_payload(scope, head, "reviewer")))

        def resume(store, plan):
            return store.resume_publication(scope, plan["publication"],
                expected_publication_sha256=plan["publication_sha256"])

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"heads.db"
            genesis = prepare(initial, None)
            first = resume(MetadataRevocationStore(path), genesis)
            self.assertEqual(first, genesis["head_sha256"])
            self.assertEqual(resume(MetadataRevocationStore(path), genesis), first)

            head = dict(initial, generation=1, revoked=[receipt])
            pending = prepare(head, first)
            current = pending["head_sha256"]
            competing = prepare(dict(initial, generation=1, revoked=["b"*64]), first)
            # The independently retained pending pin deliberately denies reads
            # before SQLite is updated. Do not continue using the prior pin.
            with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata") as reader:
                with self.assertRaises(IntegrityError):
                    MetadataRevocationStore(path).read(Mock(),
                        expected_digest=current, scope=scope, receipt_sha256=receipt)
                reader.assert_not_called()

                # Simulate a failure before commit; reopening and resuming
                # the exact pinned intent must still complete the transition.
                interrupted = MetadataRevocationStore(path)
                original = interrupted._transaction
                @contextmanager
                def abort_before_commit():
                    with original() as conn:
                        yield conn
                        raise OSError("simulated interruption before commit")
                with patch.object(interrupted, "_transaction", abort_before_commit):
                    with self.assertRaises(OSError):
                        resume(interrupted, pending)
                with self.assertRaises(IntegrityError):
                    MetadataRevocationStore(path).read(Mock(),
                        expected_digest=current, scope=scope, receipt_sha256=receipt)
                self.assertEqual(resume(MetadataRevocationStore(path), pending), current)

                # Simulate lost acknowledgement after commit: another process
                # can confirm the exact head without publishing a second time.
                self.assertEqual(resume(MetadataRevocationStore(path), pending), current)
                with self.assertRaises(IntegrityError):
                    resume(MetadataRevocationStore(path), competing)
                with self.assertRaises(IntegrityError):
                    MetadataRevocationStore(path).read(Mock(),
                        expected_digest=first, scope=scope, receipt_sha256=receipt)
                with self.assertRaises(AccessDenied):
                    MetadataRevocationStore(path).read(Mock(),
                        expected_digest=current, scope=scope, receipt_sha256=receipt)
                reader.assert_not_called()

            # Corrupt, mis-pinned and unsigned artifacts cannot confirm or write.
            store = MetadataRevocationStore(path)
            with self.assertRaises(IntegrityError):
                store.resume_publication(scope, pending["publication"],
                    expected_publication_sha256=genesis["publication_sha256"])
            changed = json.loads(pending["publication"])
            changed["reviewer_signature"] = changed["operator_signature"]
            raw = json.dumps(changed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            with self.assertRaises(IntegrityError):
                store.resume_publication(scope, raw, expected_publication_sha256=hashlib.sha256(raw).hexdigest())
            changed = json.loads(pending["publication"])
            changed["head_digest"] = "0"*64
            raw = json.dumps(changed, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
            with self.assertRaises(IntegrityError):
                store.resume_publication(scope, raw, expected_publication_sha256=hashlib.sha256(raw).hexdigest())
            with self.assertRaises(ValueError):
                prepare(head, None)

            later = prepare(dict(initial, generation=2, revoked=[receipt, "b"*64]), current)
            latest = resume(store, later)
            self.assertEqual(latest, later["head_sha256"])
            with self.assertRaises(IntegrityError):
                resume(store, pending)
            with self.assertRaises(IntegrityError):
                resume(store, genesis)
            with self.assertRaises(IntegrityError):
                resume(MetadataRevocationStore(Path(tmp)/"missing.db"), later)
            # Newer head is unchanged after all rejected recovery attempts.
            self.assertEqual(resume(MetadataRevocationStore(path), later), latest)

    def test_private_storage(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"heads.db"
            store = MetadataRevocationStore(path)
            with store._transaction():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            path.chmod(0o644)
            with self.assertRaises(AccessDenied):
                with store._transaction():
                    self.fail("shared database accepted")
            path.chmod(0o600)
            alias = Path(tmp)/"alias.db"
            alias.symlink_to(path)
            with self.assertRaises(AccessDenied):
                with MetadataRevocationStore(alias)._transaction():
                    self.fail("symlink accepted")
            alias.unlink()
            os.link(path, alias)
            with self.assertRaises(AccessDenied):
                with store._transaction():
                    self.fail("hard link accepted")

    def test_concurrent_publication(self):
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
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"heads.db"
            def publish(head, previous):
                return MetadataRevocationStore(path).publish(scope, head, previous_digest=previous,
                    operator_signature=op.sign(revocation_payload(scope, head, "operator")),
                    reviewer_signature=rev.sign(revocation_payload(scope, head, "reviewer")))
            first = publish(initial, None)
            barrier = Barrier(2)
            def compete(letter):
                head = dict(initial, generation=1, revoked=[letter*64])
                barrier.wait(timeout=5)
                try:
                    return publish(head, first)
                except IntegrityError:
                    return None
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(compete, ["a", "b"]))
            self.assertEqual(sum(x is not None for x in outcomes), 1)
            with MetadataRevocationStore(path)._transaction() as conn:
                head, pins = MetadataRevocationStore(path)._load(conn, scope)
                self.assertEqual(head["generation"], 1)
                self.assertIn(pins["expected_digest"], outcomes)

    def test_read_serializes_revocation(self):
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
        receipt = "a"*64
        head = dict(initial, generation=1, revoked=[receipt])
        entered, release, publishing = Event(), Event(), Event()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"heads.db"
            def publish(checkpoint, previous):
                return MetadataRevocationStore(path).publish(scope, checkpoint, previous_digest=previous,
                    operator_signature=op.sign(revocation_payload(scope, checkpoint, "operator")),
                    reviewer_signature=rev.sign(revocation_payload(scope, checkpoint, "reviewer")))
            first = publish(initial, None)
            def reader(*args, **kwargs):
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("test read release timed out")
                return {"verified": True}
            def writer():
                publishing.set()
                return publish(head, first)
            with patch("platform_core.postgres_v20_metadata_revocation.read_authorized_metadata",
                       side_effect=reader) as underlying:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    read = pool.submit(MetadataRevocationStore(path).read, Mock(),
                        expected_digest=first, scope=scope, receipt_sha256=receipt)
                    try:
                        self.assertTrue(entered.wait(5))
                        write = pool.submit(writer)
                        self.assertTrue(publishing.wait(5))
                        # A separate connection must be unable to acquire the
                        # write lock while the authorized read is in flight.
                        import sqlite3
                        with sqlite3.connect(path, timeout=0, isolation_level=None) as probe:
                            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                                probe.execute("BEGIN IMMEDIATE")
                        self.assertFalse(write.done())
                    finally:
                        release.set()
                    self.assertEqual(read.result(timeout=5), {"verified": True})
                    second = write.result(timeout=5)
                with self.assertRaises(IntegrityError):
                    MetadataRevocationStore(path).read(Mock(), expected_digest=first,
                        scope=scope, receipt_sha256=receipt)
                with self.assertRaises(AccessDenied):
                    MetadataRevocationStore(path).read(Mock(), expected_digest=second,
                        scope=scope, receipt_sha256=receipt)
                underlying.assert_called_once()

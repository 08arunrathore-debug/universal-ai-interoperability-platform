"""Native recovery with a real local Linux worker fence; no live provider writes."""
import asyncio
import os
import shutil
import sys
import unittest

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_review import NativeMekoReview
from platform_core.meko_sync import MekoSync
import test_meko_review as review_fixtures
import test_meko_sync as fixtures


@unittest.skipUnless(sys.platform == "linux", "managed recovery is Linux-only")
class RecoveryTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    approve = review_fixtures.NativeReviewTests.approve
    retention = review_fixtures.NativeReviewTests.retention

    def compose(self, *, managed=True, path=None):
        review = NativeMekoReview(self.kb, self.scope)
        sync = MekoSync(path or self.path, self.scope, self.kb,
                        approve_export=review.authorize_export,
                        approve_delete=review.authorize_delete,
                        approve_recovery=review.authorize_recovery,
                        gateway=self.gateway, worker_fencing=managed)
        return review, sync

    def authorize(self, review, sync, operation, **overrides):
        row = sync.status(operation)
        args = dict(expected_revision=row["revision"], expected_state=row["state"], consent=True)
        args.update(overrides)
        return review.review_recovery(self.h, sync, operation, **args)

    async def interrupt_export(self, sync):
        review = NativeMekoReview(self.kb, self.scope)
        _, row = self.approve(review, sync)
        self.gateway.on_upload = lambda: (_ for _ in ()).throw(asyncio.CancelledError())
        with self.assertRaises(asyncio.CancelledError):
            await sync.export(row["operation"])
        return row["operation"]

    async def test_cancellation_recovery_requires_review_and_never_reuploads(self):
        review, sync = self.compose()
        operation = await self.interrupt_export(sync)
        review, sync = self.compose()
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(operation, reviewer="human", review_id="forged")
        with self.assertRaises(MekoUnavailable):
            await sync.reconcile_export(operation)
        review_id = self.authorize(review, sync, operation)
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=review_id)["state"], "uncertain")
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(operation, reviewer="human", review_id=review_id)
        self.assertEqual((await sync.reconcile_export(operation))["state"], "active")
        self.assertEqual(len(self.gateway.uploads), 1)
        with self.kb.store._connect() as db:
            events = db.execute("SELECT operation,resource_id FROM knowledge_audit WHERE operation='meko.review.recovery'").fetchall()
        self.assertEqual([tuple(event) for event in events], [("meko.review.recovery", review_id)])

    async def test_live_coroutine_blocks_review_recovery_and_other_dispatch(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        operation = row["operation"]
        ready = asyncio.Event()
        wait = asyncio.Event()
        original = self.gateway.upload

        async def waiting(*args):
            await original(*args)
            ready.set()
            await wait.wait()

        self.gateway.upload = waiting
        task = asyncio.create_task(sync.export(operation))
        try:
            await asyncio.wait_for(ready.wait(), 5)
            second_review, second = self.compose()
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                self.authorize(second_review, second, operation)
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                second.recover_interrupted(operation, reviewer="human", review_id="forged")
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                await second.reconcile_export(operation)
            self.assertEqual(second.status(operation)["state"], "exporting")
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        review_id = self.authorize(review, sync, operation)
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=review_id)["state"], "uncertain")
        self.assertEqual((await sync.reconcile_export(operation))["state"], "active")

    async def test_cross_process_lock_and_exit(self):
        review, sync = self.compose()
        operation = await self.interrupt_export(sync)
        review_id = self.authorize(review, sync, operation)
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-c",
            "import fcntl,sys; f=open(sys.argv[1],'rb'); fcntl.flock(f,fcntl.LOCK_EX); "
            "print('ready',flush=True); sys.stdin.read()",
            str(self.path), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        try:
            self.assertEqual(await asyncio.wait_for(child.stdout.readline(), 5), b"ready\n")
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                sync.recover_interrupted(operation, reviewer="human", review_id=review_id)
            with self.assertRaisesRegex(MekoUnavailable, "still active"):
                self.authorize(review, sync, operation)
        finally:
            child.terminate()
            await asyncio.wait_for(child.wait(), 5)
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=review_id)["state"], "uncertain")

    async def test_stale_preview_wrong_scope_nonhuman_and_revocation(self):
        review, sync = self.compose()
        operation = await self.interrupt_export(sync)
        row = sync.status(operation)
        with self.assertRaises(Conflict):
            self.authorize(review, sync, operation, expected_revision=row["revision"]+1)
        with self.assertRaises(Conflict):
            self.authorize(review, sync, operation, expected_state="deleting")
        with self.assertRaises(AccessDenied):
            self.authorize(review, sync, operation, consent=False)
        for principal in (self.a, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                review.review_recovery(principal, sync, operation, expected_revision=row["revision"],
                                       expected_state=row["state"], consent=True)
        ident = self.authorize(review, sync, operation)
        review.revoke_recovery(self.h, ident, expected_revision=1)
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(operation, reviewer="human", review_id=ident)
        ident = self.authorize(review, sync, operation)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        self.kb.set_approver("tenant", "project", self.shared, "human", True, expected_revision=2)
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(operation, reviewer="human", review_id=ident)
        self.assertEqual(sync.status(operation)["state"], "exporting")

    async def test_legacy_cannot_upgrade_or_receive_native_recovery_review(self):
        review, legacy = self.compose(managed=False)
        operation = await self.interrupt_export(legacy)
        with self.assertRaises(AccessDenied):
            self.compose(managed=True)
        with self.assertRaises(AccessDenied):
            self.authorize(review, legacy, operation)

    async def test_managed_cannot_downgrade_copy_or_alias(self):
        _, sync = self.compose()
        with self.assertRaises(AccessDenied):
            self.compose(managed=False)
        clone = self.path.with_name("clone.sqlite")
        shutil.copyfile(self.path, clone)
        os.chmod(clone, 0o600)
        with self.assertRaises(AccessDenied):
            self.compose(path=clone)
        alias = self.path.with_name("alias.sqlite")
        os.link(self.path, alias)
        try:
            with self.assertRaises(ValueError):
                self.compose(path=alias)
            with self.assertRaises(AccessDenied):
                with sync._worker_fence():
                    self.fail("aliased journal admitted")
        finally:
            alias.unlink()

    async def test_same_scope_other_fresh_journal_cannot_reuse_review(self):
        review, sync = self.compose()
        operation = await self.interrupt_export(sync)
        ident = self.authorize(review, sync, operation)
        _, second = self.compose(path=self.path.with_name("other.sqlite"))
        self.assertEqual(await self.interrupt_export(second), operation)
        with self.assertRaises(AccessDenied):
            second.recover_interrupted(operation, reviewer="human", review_id=ident)
        self.assertEqual(second.status(operation)["state"], "exporting")
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=ident)["state"], "uncertain")

    async def test_replaced_journal_denies_existing_worker(self):
        _, sync = self.compose()
        operation = await self.interrupt_export(sync)
        backup = self.path.with_name("original.sqlite")
        self.path.rename(backup)
        shutil.copyfile(backup, self.path)
        os.chmod(self.path, 0o600)
        with self.assertRaises(AccessDenied):
            sync.status(operation)
        with self.assertRaises(AccessDenied):
            with sync._worker_fence():
                self.fail("replacement journal admitted")

    async def test_interrupted_delete_recovers_only_to_reconciliation(self):
        review, sync = self.compose()
        _, row = self.approve(review, sync)
        operation = row["operation"]
        await sync.export(operation)
        row = sync.quarantine(operation)
        self.retention()
        delete_id = review.review_delete(self.h, sync, operation, expected_revision=row["revision"],
                                         expected_document_id=row["document_id"], consent=True)
        original = self.gateway.delete

        async def cancelled(*args):
            await original(*args)
            raise asyncio.CancelledError()

        self.gateway.delete = cancelled
        with self.assertRaises(asyncio.CancelledError):
            await sync.delete(operation, reviewer="human", review_id=delete_id)
        self.assertEqual(sync.status(operation)["state"], "deleting")
        ident = self.authorize(review, sync, operation)
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=ident)["state"], "uncertain")
        with self.assertRaises(MekoUnavailable):
            await sync.delete(operation, reviewer="human", review_id=delete_id)
        self.assertEqual((await sync.reconcile_delete(operation))["state"], "deleted")
        self.assertEqual(self.gateway.deletes, ["document-1"])

    async def test_stale_recovery_review_cannot_resolve_later_interruption(self):
        review, sync = self.compose()
        operation = await self.interrupt_export(sync)
        ident = self.authorize(review, sync, operation)
        sync.recover_interrupted(operation, reviewer="human", review_id=ident)

        async def cancelled(*args):
            raise asyncio.CancelledError()

        self.gateway.reconcile = cancelled
        with self.assertRaises(asyncio.CancelledError):
            await sync.reconcile_export(operation)
        self.assertEqual(sync.status(operation)["state"], "reconciling")
        with self.assertRaises(AccessDenied):
            sync.recover_interrupted(operation, reviewer="human", review_id=ident)
        ident = self.authorize(review, sync, operation)
        self.assertEqual(sync.recover_interrupted(operation, reviewer="human", review_id=ident)["state"], "uncertain")
        self.assertEqual(len(self.gateway.uploads), 1)

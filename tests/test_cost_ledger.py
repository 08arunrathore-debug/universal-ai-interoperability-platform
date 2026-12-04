import asyncio
from concurrent.futures import ThreadPoolExecutor
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.agent_registry import AgentRegistry
from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
from platform_core.task_store import TaskStore
from platform_core.task_runner import LocalTaskRunner


class Client:
    async def complete(self, *args):
        return {'text': 'done', 'usage': {'prompt_tokens': 5, 'completion_tokens': 2}}


class CostTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / 'ledger.sqlite')
        self.store.provision_project('tenant', 'project')
        self.store.set_membership('tenant', 'project', 'writer', 'writer')
        self.store.set_membership('tenant', 'project', 'viewer', 'viewer')
        self.writer = Principal('tenant', 'writer')
        models = ModelRegistry(self.store)
        models.provision('tenant', 'project', 'model', LocalModelTarget('local:latest', 'a' * 64, 256))
        agents = AgentRegistry(models); agents.provision('tenant', 'project', 'agent', 'model', ['plan'])
        self.tasks = TaskStore(agents); self.costs = self.tasks.costs
        self.runner = LocalTaskRunner(self.tasks, ModelGateway(models, client=Client()))

    def submit(self, key='key'):
        task = self.tasks.submit(self.writer, 'project', 'agent', 'plan', key, ['plan'], [])
        return task['envelope']['task_id']

    def test_local_settlement_release_and_revocation(self):
        task = self.submit()
        self.assertEqual(self.costs.get(self.writer, 'project', task)['state'], 'reserved')
        self.tasks.decide(self.writer, 'project', task, True, expected_revision=1)
        asyncio.run(self.runner.run(self.writer, 'project', task, expected_revision=2))
        cost = self.costs.get(self.writer, 'project', task)
        self.assertEqual((cost['state'], cost['actual_microusd'], cost['completion_tokens']), ('settled', 0, 2))
        cancelled = self.submit('cancel')
        self.tasks.cancel(self.writer, 'project', cancelled, expected_revision=1)
        self.assertEqual(self.costs.get(self.writer, 'project', cancelled)['state'], 'released')
        self.store.set_membership('tenant', 'project', 'writer', None)
        with self.assertRaises(AccessDenied): self.costs.get(self.writer, 'project', task)

    def test_running_cancellation_retains_hold_and_reconciles_once(self):
        task = self.submit(); self.tasks.decide(self.writer, 'project', task, True, expected_revision=1)
        claim = self.tasks.claim(self.writer, 'project', task, expected_revision=2)
        self.tasks.cancel(self.writer, 'project', task, expected_revision=3)
        self.assertFalse(self.tasks.finish(self.writer, 'project', task, claim['claim_token'], result={'text':'late'}))
        self.assertEqual(self.costs.get(self.writer, 'project', task)['state'], 'unknown')
        with self.assertRaises(AccessDenied):
            self.costs.reconcile_unknown(Principal('tenant', 'viewer'), 'project', task, actual_microusd=0)
        with self.assertRaises(Conflict): self.costs.reconcile_unknown(self.writer, 'project', task, actual_microusd=1)
        self.assertEqual(self.costs.get(self.writer, 'project', task)['state'], 'unknown')
        self.costs.reconcile_unknown(self.writer, 'project', task, actual_microusd=0)
        self.costs.reconcile_unknown(self.writer, 'project', task, actual_microusd=0)

    def test_account_race_cannot_overspend(self):
        tasks = [self.submit(str(index)) for index in range(2)]
        self.costs.provision('tenant', 'project', 10)
        # Exercise the trusted transaction API against competing reservations.
        with self.store._connect() as db:
            db.execute('DELETE FROM task_costs')
        def reserve(task):
            try:
                with self.store._connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    self.costs.reserve(db, self.writer, 'project', task, 7, 256)
                return True
            except Conflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as executor:
            self.assertEqual(sum(executor.map(reserve, tasks)), 1)
        with self.assertRaises(Conflict): self.costs.provision('tenant', 'project', 6)
        for invalid in (True, -1, 1.0, 10**13):
            with self.assertRaises(ValueError): self.costs.provision('tenant', 'project', invalid)

    def test_accounting_and_task_events_rollback_together(self):
        task = self.submit()
        with patch.object(self.tasks, '_event', side_effect=RuntimeError('write failure')):
            with self.assertRaises(RuntimeError):
                self.tasks.cancel(self.writer, 'project', task, expected_revision=1)
        self.assertEqual(self.tasks.get(self.writer, 'project', task)['envelope']['status'], 'approval')
        self.assertEqual(self.costs.get(self.writer, 'project', task)['state'], 'reserved')

from pathlib import Path
import tempfile
import unittest

from platform_core.access_policy import AccessPolicy
from platform_core.document_policy import DocumentPolicy
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.artifact_store import ArtifactStore
from platform_core.handoff_store import HandoffStore
from platform_core.semantic_memory import SemanticMemory
from platform_core.model_gateway import LocalModelTarget, ModelRegistry
from platform_core.agent_registry import AgentRegistry
from platform_core.task_store import TaskStore


class Embedder:
    fingerprint = 'document-policy-fixture'
    callback = None
    def embed(self, texts):
        if self.callback:
            callback, self.callback = self.callback, None
            callback()
        return [[1, 0] for _ in texts]


class DocumentPolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / 'documents.sqlite')
        self.store.provision_project('tenant', 'project')
        for user, role in [('high', 'writer'), ('low', 'writer'), ('reader', 'viewer')]:
            self.store.set_membership('tenant', 'project', user, role)
        self.high, self.low, self.reader = [Principal('tenant', user) for user in ('high', 'low', 'reader')]
        self.policy = DocumentPolicy(self.store)
        AccessPolicy(self.store).set_subject('tenant', 'high', clearance='restricted', subject_type='human')
        AccessPolicy(self.store).set_subject('tenant', 'low', clearance='internal', subject_type='human')
        self.context = self.store.publish(self.high, 'project', 'classified summary', 'classified text')
        self.identifier = self.context['context_id']

    def label(self, kind='context', identifier=None, revision=0):
        return self.policy.set_label('tenant', 'project', kind, identifier or self.identifier,
                                     classification='restricted', expected_revision=revision)

    def tasks(self):
        models = ModelRegistry(self.store)
        models.provision('tenant', 'project', 'local', LocalModelTarget('local:latest', 'a' * 64))
        agents = AgentRegistry(models); agents.provision('tenant', 'project', 'planner', 'local', ['plan'])
        return TaskStore(agents)

    def submit(self, tasks, key='task', refs=None):
        return tasks.submit(self.high, 'project', 'planner', 'Proposal', key, ['plan'],
                            refs if refs is not None else [{'context_id': self.identifier, 'version': 1}])['envelope']['task_id']

    def test_context_reads_revisions_search_and_pagination_withhold_restricted_metadata(self):
        self.store.publish(self.high, 'project', 'classified revision', 'classified new text',
                           context_id=self.identifier, expected_version=1)
        self.label()
        public = self.store.publish(self.low, 'project', 'classified public', 'safe text')
        for principal in (self.low, self.reader):
            for version in (None, 1, 2):
                with self.assertRaises(AccessDenied): self.store.get(principal, 'project', self.identifier, version=version)
            for results in (self.store.list_latest(principal, 'project', limit=1),
                            self.store.search(principal, 'project', 'classified', limit=1),
                            self.store.list_latest_page(principal, 'project', limit=1)['items'],
                            self.store.search_page(principal, 'project', 'classified', limit=1)['items']):
                self.assertEqual([row['context_id'] for row in results], [public['context_id']])
        with self.assertRaises(AccessDenied):
            self.store.publish(self.low, 'project', 'replacement', 'blocked', context_id=self.identifier, expected_version=2)
        self.assertEqual(self.store.get(self.high, 'project', self.identifier)['version'], 2)

    def test_semantic_retrieval_and_mid_embedding_reclassification(self):
        embedder = Embedder(); memory = SemanticMemory(self.store, embedder)
        memory.index(self.high, 'project', self.identifier)
        embedder.callback = self.label
        self.assertEqual(memory.search(self.low, 'project', 'query')['items'], [])
        self.assertEqual(len(memory.search(self.high, 'project', 'query')['items']), 1)
        with self.assertRaises(AccessDenied): memory.index(self.low, 'project', self.identifier)
        other = self.store.publish(self.low, 'project', 'other', 'pending index')['context_id']
        embedder.callback = lambda: self.label(identifier=other)
        with self.assertRaises(AccessDenied): memory.index(self.low, 'project', other)
        with self.store._connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM semantic_chunks WHERE context_id=?', (other,)).fetchone()[0], 0)

    def test_artifact_labels_handoff_labels_and_inherited_reference_revocation(self):
        artifacts = ArtifactStore(self.store); handoffs = HandoffStore(self.store)
        artifact = artifacts.publish(self.high, 'project', 'classified artifact', b'bytes')['artifact_id']
        handoff = handoffs.create(self.high, 'project', 'classified handoff', 'instructions',
                                  [{'context_id': self.identifier, 'version': 1}])['handoff_id']
        self.label('artifact', artifact); self.label()
        with self.assertRaises(AccessDenied): artifacts.get(self.low, 'project', artifact)
        self.assertEqual(artifacts.list(self.low, 'project')['items'], [])
        self.assertEqual(handoffs.list(self.low, 'project')['items'], [])
        with self.assertRaises(AccessDenied): handoffs.get(self.low, 'project', handoff)
        with self.assertRaises(AccessDenied):
            handoffs.create(self.low, 'project', 'new', 'blocked', [{'context_id': self.identifier, 'version': 1}])
        standalone = handoffs.create(self.high, 'project', 'standalone', 'classified', [])['handoff_id']
        self.label('handoff', standalone)
        with self.assertRaises(AccessDenied): handoffs.get(self.low, 'project', standalone)
        self.assertEqual(len(handoffs.list(self.high, 'project')['items']), 2)

    def test_tasks_inherit_sources_and_ancestors_and_fence_running_result(self):
        tasks = self.tasks(); parent = self.submit(tasks)
        tasks.decide(self.high, 'project', parent, True, expected_revision=1)
        claim = tasks.claim(self.high, 'project', parent, expected_revision=2)
        tasks.finish(self.high, 'project', parent, claim['claim_token'], result={'text': 'classified result'})
        child = tasks.delegate(self.high, 'project', parent, 'planner', 'Review copied result', 'child', ['plan'], [])['envelope']['task_id']
        self.label()
        for identifier in (parent, child):
            with self.assertRaises(AccessDenied): tasks.get(self.low, 'project', identifier)
            with self.assertRaises(AccessDenied): tasks.decide(self.low, 'project', identifier, True, expected_revision=1)
        self.assertEqual(tasks.list(self.low, 'project')['items'], [])
        self.assertEqual(tasks.events(self.low, 'project')['items'], [])
        with self.assertRaises(AccessDenied):
            tasks.submit(self.low, 'project', 'planner', 'Blocked', 'blocked', ['plan'], [{'context_id': self.identifier, 'version': 1}])
        tasks.decide(self.high, 'project', child, True, expected_revision=1)
        claim = tasks.claim(self.high, 'project', child, expected_revision=2)
        AccessPolicy(self.store).set_subject('tenant', 'high', clearance='internal', subject_type='human')
        self.assertTrue(tasks.finish(self.high, 'project', child, claim['claim_token'], result={'text': 'late secret'}))
        AccessPolicy(self.store).set_subject('tenant', 'high', clearance='restricted', subject_type='human')
        self.assertEqual(tasks.get(self.high, 'project', child)['result'], {'error_code': 'authorization_revoked'})

    def test_cas_tenant_isolation_role_non_elevation_and_transactional_audit(self):
        self.assertEqual(self.label(), 1)
        with self.assertRaises(Conflict): self.label()
        self.store.provision_project('other', 'project')
        with self.assertRaises(NotFound):
            self.policy.set_label('other', 'project', 'context', self.identifier, classification='public')
        AccessPolicy(self.store).set_subject('tenant', 'reader', clearance='restricted', subject_type='human')
        self.store.get(self.reader, 'project', self.identifier)
        with self.assertRaises(AccessDenied):
            self.store.publish(self.reader, 'project', 'blocked', 'blocked', context_id=self.identifier, expected_version=1)
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER deny_label BEFORE INSERT ON audit_events
                WHEN NEW.operation='policy.document_set' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END""")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            self.policy.set_label('tenant', 'project', 'context', self.identifier, classification='public', expected_revision=1)
        with self.assertRaises(AccessDenied): self.store.get(self.low, 'project', self.identifier)
        # A new ContextStore preserves labels and enforces them after restart.
        with self.assertRaises(AccessDenied): ContextStore(self.store.path).get(self.low, 'project', self.identifier)

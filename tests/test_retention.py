from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from platform_core.artifact_store import ArtifactStore
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.handoff_store import HandoffStore
from platform_core.retention import ProjectRetention


class RetentionTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite'); self.writer=Principal('tenant','writer')
        for tenant in ('tenant','other'):
            self.store.provision_project(tenant,'project'); self.store.set_membership(tenant,'project','writer','writer')
        context=self.store.publish(self.writer,'project','Summary','Personal fixture content')
        ArtifactStore(self.store).publish(self.writer,'project','Artifact',b'Private content')
        HandoffStore(self.store).create(self.writer,'project','Handoff','Private instructions',[{'context_id':context['context_id'],'version':1}])
        self.other=self.store.publish(Principal('other','writer'),'project','Keep','Other tenant')
        self.manager=ProjectRetention(self.store)
        self.manager.configure('tenant','project',retention_days=1,hold=False,expected_revision=0)

    def test_archive_age_hold_dry_run_and_tenant_isolated_atomic_purge(self):
        self.manager.archive('tenant','project',expected_revision=1)
        self.store.set_membership('tenant','project','writer','writer')
        with self.assertRaises(AccessDenied): self.store.publish(self.writer,'project','Blocked','Archived')
        with self.assertRaises(Conflict): self.manager.purge('tenant','project',expected_revision=2,execute=True)
        with patch('platform_core.retention.time.time',return_value=time.time()+172800):
            plan=self.manager.purge('tenant','project',expected_revision=2)
            self.assertFalse(plan['executed']); self.assertEqual(plan['counts']['context_revisions'],1)
            with patch.object(self.store,'_audit',side_effect=RuntimeError('audit failed')):
                with self.assertRaises(RuntimeError): self.manager.purge('tenant','project',expected_revision=2,execute=True)
            self.assertEqual(self.manager.purge('tenant','project',expected_revision=2)['counts']['context_revisions'],1)
            self.manager.configure('tenant','project',retention_days=1,hold=True,expected_revision=2)
            with self.assertRaises(Conflict): self.manager.purge('tenant','project',expected_revision=3,execute=True)
            self.manager.configure('tenant','project',retention_days=1,hold=False,expected_revision=3)
            self.manager.purge('tenant','project',expected_revision=4,execute=True)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM context_revisions WHERE tenant_id='tenant'").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit_events WHERE operation='retention.purged'").fetchone()[0],1)
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
        self.assertEqual(self.store.get(Principal('other','writer'),'project',self.other['context_id'])['content'],'Other tenant')

    def test_unresolved_approved_work_prevents_archive(self):
        from platform_core.approved_actions import ApprovedActions
        class Handler:
            def validate(self,payload): pass
            async def execute(self,payload): return {}
        actions=ApprovedActions(self.store,{('tenant','project','effect'):Handler()})
        action=actions.submit(self.writer,'project','effect',{'message':'Send'},'effect')
        with self.assertRaises(Conflict): self.manager.archive('tenant','project',expected_revision=1)
        actions.decide(self.writer,'project',action['action_id'],False,expected_revision=1)
        self.manager.archive('tenant','project',expected_revision=1)

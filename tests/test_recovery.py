from pathlib import Path
import sqlite3
import tempfile
import unittest

from platform_core.context_store import AccessDenied,ContextStore,Principal
from platform_core.identity_map import IdentityMap,IdentityNotMapped
from platform_core.approved_actions import ApprovedActions
from platform_core.recovery import backup,restore,RecoveryError


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temporary=tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.root=Path(self.temporary.name); self.database=self.root/'hub.sqlite'; self.database.touch(mode=0o600)
        self.store=ContextStore(self.database); self.store.provision_project('tenant','project')
        self.store.set_membership('tenant','project','writer','writer'); self.writer=Principal('tenant','writer')
        self.context=self.store.publish(self.writer,'project','Sensitive title','Sensitive fixture payload')
        identities=IdentityMap(self.store); identities.provision('https://issuer.example','subject','tenant','writer')
        class Handler:
            def validate(self,payload): pass
            async def execute(self,payload): return {}
        self.actions=ApprovedActions(self.store,{('tenant','project','effect'):Handler()})
        action=self.actions.submit(self.writer,'project','effect',{'message':'Send'},'effect')
        self.actions.decide(self.writer,'project',action['action_id'],True,expected_revision=1)
        from platform_core.model_gateway import ModelRegistry,LocalModelTarget
        from platform_core.agent_registry import AgentRegistry
        from platform_core.task_store import TaskStore
        models=ModelRegistry(self.store); models.provision('tenant','project','model',LocalModelTarget('local:latest','a'*64))
        agents=AgentRegistry(models); agents.provision('tenant','project','agent','model',['plan'])
        tasks=TaskStore(agents); task=tasks.submit(self.writer,'project','agent','Plan','task',['plan'],[])
        identifier=task['envelope']['task_id']; tasks.decide(self.writer,'project',identifier,True,expected_revision=1)
        tasks.claim(self.writer,'project',identifier,expected_revision=2)
        self.key=b'k'*32

    def test_encrypted_consistent_snapshot_and_quarantined_recovery(self):
        with sqlite3.connect(self.database) as db: db.execute('PRAGMA journal_mode=WAL')
        sealed=self.root/'backup.enc'; recovered=self.root/'recovered.sqlite'
        backup(self.database,sealed,self.key)
        self.assertNotIn(b'Sensitive fixture payload',sealed.read_bytes())
        restore(sealed,recovered,self.key)
        restored=ContextStore(recovered)
        with self.assertRaises(AccessDenied): restored.get(self.writer,'project',self.context['context_id'])
        with self.assertRaises(IdentityNotMapped): IdentityMap(restored).resolve('https://issuer.example','subject')
        with restored._connect() as db:
            self.assertEqual(db.execute('SELECT status FROM approved_actions').fetchone()[0],'unknown')
            self.assertEqual(tuple(db.execute('SELECT status,claim_token FROM tasks').fetchone()),('cancelled',None))
            self.assertEqual(db.execute('SELECT state FROM task_costs').fetchone()[0],'unknown')
            self.assertEqual(db.execute('SELECT enabled FROM agents').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT content FROM context_revisions').fetchone()[0],'Sensitive fixture payload')
            self.assertEqual(db.execute("SELECT count(*) FROM audit_events WHERE operation='recovery.quarantined'").fetchone()[0],1)
        self.assertEqual(recovered.stat().st_mode&0o777,0o600)
        self.assertEqual(self.store.get(self.writer,'project',self.context['context_id'])['content'],'Sensitive fixture payload')

    def test_wrong_key_tamper_and_existing_destination_leave_no_restore(self):
        sealed=self.root/'backup.enc'; backup(self.database,sealed,self.key)
        output=self.root/'restored.sqlite'
        with self.assertRaises(RecoveryError): restore(sealed,output,b'x'*32)
        self.assertFalse(output.exists())
        raw=bytearray(sealed.read_bytes()); raw[40]^=1; sealed.write_bytes(raw)
        with self.assertRaises(RecoveryError): restore(sealed,output,self.key)
        self.assertFalse(output.exists())
        with self.assertRaises(RecoveryError): backup(self.database,self.database,self.key)
        with self.assertRaises(RecoveryError): backup(self.database,sealed,self.key)
        self.assertEqual(self.store.get(self.writer,'project',self.context['context_id'])['version'],1)

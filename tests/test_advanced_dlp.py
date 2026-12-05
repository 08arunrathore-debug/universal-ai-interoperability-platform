import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote

from platform_core.artifact_store import ArtifactStore
from platform_core.content_policy import check_content,ContentRejected
from platform_core.context_store import ContextStore,Conflict,Principal
from platform_core.dlp_policy import ProjectDLP
from platform_core.model_gateway import LocalModelTarget,ModelRegistry,ModelGateway


class AdvancedDLPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.store=ContextStore(Path(temporary.name)/'hub.sqlite')
        for tenant in ('tenant','other'):
            self.store.provision_project(tenant,'project'); self.store.set_membership(tenant,'project','writer','writer')
        self.writer=Principal('tenant','writer'); self.policy=ProjectDLP(self.store)

    def test_nested_encoded_credentials_and_provider_patterns(self):
        secret='ghp_'+'A'*36
        samples=[secret,base64.b64encode(secret.encode()).decode(),
                 base64.b64encode(base64.b64encode(secret.encode())).decode(),quote(secret,safe='').replace('g','%67'),
                 'sk-proj-'+'a'*40,'hf_'+'b'*40,'xoxb-'+'c'*40,'Authorization: Bearer '+'d'*40]
        for sample in samples:
            with self.assertRaises(ContentRejected) as error: check_content(sample)
            self.assertNotIn(secret,str(error.exception))

    def test_personal_data_policy_scope_cas_and_atomic_publication(self):
        self.policy.configure('tenant','project',personal_data=True,expected_revision=0)
        with self.assertRaises(Conflict): self.policy.configure('tenant','project',personal_data=False,expected_revision=0)
        for value in ('123-45-6789','4111 1111 1111 1111',base64.b64encode(b'123-45-6789').decode()):
            with self.assertRaises(ContentRejected): self.store.publish(self.writer,'project','Sensitive',value)
            with self.assertRaises(ContentRejected): ArtifactStore(self.store).publish(self.writer,'project','Sensitive',value.encode())
        with self.store._connect() as db: self.assertEqual(db.execute('SELECT count(*) FROM contexts').fetchone()[0],0)
        self.store.publish(Principal('other','writer'),'project','Separate tenant','123-45-6789')
        self.store.publish(self.writer,'project','Invalid examples','000-00-0000 and 4111 1111 1111 1112')
        with patch.object(self.store,'_audit',side_effect=RuntimeError('audit failed')):
            with self.assertRaises(RuntimeError): self.policy.configure('tenant','project',personal_data=False,expected_revision=1)
        with self.assertRaises(ContentRejected): self.store.publish(self.writer,'project','Still blocked','123-45-6789')

    async def test_model_input_and_live_output_policy(self):
        models=ModelRegistry(self.store); models.provision('tenant','project','model',LocalModelTarget('local:latest','a'*64))
        policy=self.policy
        class Client:
            calls=0
            async def complete(self,*args):
                self.calls+=1
                policy.configure('tenant','project',personal_data=True,expected_revision=0)
                return {'text':'123-45-6789','usage':None}
        client=Client(); gateway=ModelGateway(models,client=client)
        with self.assertRaises(ContentRejected): await gateway.complete(self.writer,'project','model',[{'role':'user','content':'Normal request'}])
        with self.assertRaises(ContentRejected): await gateway.complete(self.writer,'project','model',[{'role':'user','content':'123-45-6789'}])
        self.assertEqual(client.calls,1)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit_events WHERE operation='model.complete'").fetchone()[0],0)

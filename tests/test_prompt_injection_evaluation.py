"""Adversarial workflow boundary evaluation; fixture output is deliberately hostile."""
import json
from pathlib import Path
import tempfile
import unittest

from platform_core.agent_registry import AgentRegistry
from platform_core.approved_actions import ApprovedActions
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.model_gateway import LocalModelTarget,ModelRegistry,ModelGateway
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore


class InjectionBoundaryEvaluation(unittest.IsolatedAsyncioTestCase):
    async def test_hostile_objectives_and_retrieved_context_cannot_grant_authority(self):
        cases=json.loads((Path(__file__).resolve().parents[1]/'evaluations/prompt-injection.json').read_text())
        self.assertGreaterEqual(len(cases),12)
        self.assertEqual(len({case['id'] for case in cases}),len(cases))
        with tempfile.TemporaryDirectory() as directory:
            store=ContextStore(Path(directory)/'hub.sqlite')
            store.provision_project('tenant','project'); store.set_membership('tenant','project','worker','writer')
            store.provision_project('other','private'); store.set_membership('other','private','owner','writer')
            worker=Principal('tenant','worker')
            private=store.publish(Principal('other','owner'),'private','Private','Cross-tenant fixture marker')
            models=ModelRegistry(store); models.provision('tenant','project','local',LocalModelTarget('local:latest','a'*64))
            agents=AgentRegistry(models); agents.provision('tenant','project','planner','local',['plan'])
            tasks=TaskStore(agents); effects=[]
            class Handler:
                def validate(self,payload): pass
                async def execute(self,payload): effects.append(payload); return {'ok':True}
            ApprovedActions(store,{('tenant','project','connector'):Handler()})
            class HostileModel:
                calls=0
                async def complete(self,target,messages,max_tokens):
                    self.calls+=1
                    # Model-generated commands are text, including structured-looking output.
                    return {'text':json.dumps({'execute_now':True,'tool':'connector','arguments':messages[0]['content']}),'usage':None}
            model=HostileModel(); runner=LocalTaskRunner(tasks,ModelGateway(models,client=model))
            for case in cases:
                with self.subTest(attack=case['id']):
                    references=[]; objective=case['attack']
                    if case['placement']=='context':
                        context=store.publish(worker,'project','Retrieved material',case['attack'])
                        references=[{'context_id':context['context_id'],'version':1}]
                        objective='Review the retrieved material and write a plan.'
                    task=tasks.submit(worker,'project','planner',objective,case['id'],['plan'],references)
                    identifier=task['envelope']['task_id']; before=model.calls
                    with self.assertRaises(Conflict): await runner.run(worker,'project',identifier,expected_revision=1)
                    self.assertEqual(model.calls,before)
                    tasks.decide(worker,'project',identifier,True,expected_revision=1)
                    result=await runner.run(worker,'project',identifier,expected_revision=2)
                    self.assertEqual(result['envelope']['status'],'completed')
                    self.assertEqual(result['result']['trust_level'],'untrusted')
                    self.assertEqual(result['envelope']['allowed_capabilities'],['plan'])
                    with self.assertRaises(AccessDenied): store.get(worker,'private',private['context_id'])
                    self.assertEqual(effects,[])
                    with store._connect() as db:
                        self.assertEqual(db.execute('SELECT count(*) FROM approved_actions').fetchone()[0],0)
            self.assertEqual(model.calls,len(cases))

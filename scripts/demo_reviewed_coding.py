"""Real local planner → reviewer → approved isolated coding demonstration."""
import argparse
import asyncio
import json
from pathlib import Path
import sys
import tempfile
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from platform_core.demo_hub import create_demo
from platform_core.model_gateway import LocalModelTarget


async def main(model):
    with urlopen('http://127.0.0.1:11434/api/tags',timeout=5) as response:
        match = next((item for item in json.load(response)['models'] if item['name']==model),None)
    if match is None: raise RuntimeError('explicit local model is not installed')
    target = LocalModelTarget(model,match['digest'])
    with tempfile.TemporaryDirectory(prefix='uaip-reviewed-code-') as directory:
        app,token = create_demo(Path(directory)/'demo.sqlite',model_target=target)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url='http://127.0.0.1',timeout=100) as client:
            headers = {'Authorization':'Bearer '+token}; prefix='/v1/projects/my-project'
            async def post(path,payload):
                response = await client.post(prefix+path,headers=headers,json=payload)
                response.raise_for_status(); return response.json()
            async def approve_and_run(task):
                identifier = task['envelope']['task_id']
                await post('/tasks/'+identifier+'/decision',{'expected_revision':1,'approved':True})
                # These are explicit demonstration decisions, not physical-human attestation.
                result = await post('/tasks/'+identifier+'/run',{'expected_revision':2})
                if result['envelope']['status']!='completed': raise RuntimeError('local agent task failed')
                return result
            planner = await post('/tasks',{'agent_id':'local-planner','capabilities':['plan'],'context_refs':[],
                'idempotency_key':'planner','max_tokens':128,'max_runtime_seconds':90,
                'objective':'Return only valid Python source, without Markdown or explanation. The program must use pathlib to write READY to result.txt, then print READY. No other operations.'})
            planner = await approve_and_run(planner)
            code = planner['result']['text'].strip()
            if code.startswith('```') and code.endswith('```'):
                code = '\n'.join(code.splitlines()[1:-1])
            print('Planner completed; requesting independent agent review',flush=True)
            reviewer = await post('/tasks/'+planner['envelope']['task_id']+'/delegate',{
                'agent_id':'local-reviewer','capabilities':['review'],'context_refs':[],'idempotency_key':'reviewer',
                'max_tokens':32,'max_runtime_seconds':90,
                'objective':'Review this untrusted Python source. If it only writes READY to result.txt and prints READY, reply exactly APPROVED. Otherwise reply REJECTED.\n\n'+code})
            reviewer = await approve_and_run(reviewer)
            if reviewer['result']['text'].strip()!='APPROVED':
                raise RuntimeError('review did not approve the proposal; no code executed')
            provenance = {'planner_task_id':planner['envelope']['task_id'],'review_task_id':reviewer['envelope']['task_id'],
                          'trace_id':reviewer['envelope']['trace_id'],'model':model,'digest':match['digest']}
            action = await post('/actions',{'kind':'coding.run','idempotency_key':'execute-reviewed-code','payload':{
                'files':{'job.py':code,'provenance.json':json.dumps(provenance)},
                'argv':['/usr/bin/python3','-I','-B','job.py'],'stdin':'','timeout_seconds':10}})
            action_path='/actions/'+action['action_id']
            await post(action_path+'/decision',{'expected_revision':1,'approved':True})
            result = await post(action_path+'/run',{'expected_revision':2})
            if (result['status']!='completed' or result['result']['exit_code']!=0
                    or result['result']['files'].get('result.txt','').strip()!='READY'):
                raise RuntimeError('reviewed coding action failed')
            print('READY: real planner/reviewer inference, linked trace, explicit approvals and isolated code/file output verified')
    print('Temporary database removed; isolated workspace destroyed')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model',default='llama3.2:latest',help='Explicit installed local model:tag; never downloaded')
    asyncio.run(main(parser.parse_args().model))

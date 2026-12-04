"""Real key-free API approval → isolated coding demo; no external side effects."""
import asyncio
from pathlib import Path
import tempfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from platform_core.demo_hub import create_demo


async def main():
    with tempfile.TemporaryDirectory(prefix='uaip-approved-code-') as directory:
        app, token = create_demo(Path(directory) / 'demo.sqlite')
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as client:
            headers = {'Authorization':'Bearer ' + token}
            response = await client.post('/v1/projects/my-project/actions',headers=headers,json={
                'kind':'coding.run','idempotency_key':'demo','payload':{
                    'files':{'job.py':"from pathlib import Path\nPath('result.txt').write_text('READY')\nprint('READY')\n"},
                    'argv':['/usr/bin/python3','-I','-B','job.py'],'stdin':'','timeout_seconds':10}})
            response.raise_for_status(); action = response.json(); path = '/v1/projects/my-project/actions/'+action['action_id']
            blocked = await client.post(path+'/run',headers=headers,json={'expected_revision':1})
            if blocked.status_code != 409: raise RuntimeError('approval gate failed')
            # Explicit demonstration decision, not a claim of physical human presence.
            response = await client.post(path+'/decision',headers=headers,json={'expected_revision':1,'approved':True})
            response.raise_for_status()
            response = await client.post(path+'/run',headers=headers,json={'expected_revision':2})
            response.raise_for_status(); result = response.json()
            if result['status'] != 'completed' or result['result']['files']['result.txt'] != 'READY':
                raise RuntimeError('coding execution failed')
            repeated = await client.post(path+'/run',headers=headers,json={'expected_revision':4})
            if repeated.status_code != 409: raise RuntimeError('duplicate execution accepted')
            print('READY: approval enforced, isolated code/file output verified, duplicate execution blocked')
    print('Temporary database removed; sandbox workspace destroyed')


if __name__ == '__main__':
    asyncio.run(main())

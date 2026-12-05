"""Bounded local SQLite concurrency benchmark; always uses a fresh temporary DB."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import AccessDenied,Conflict,ContextStore,Principal
from platform_core.model_gateway import LocalModelTarget,ModelRegistry
from platform_core.task_store import TaskStore


def run(operations=200,workers=8):
    if type(operations) is not int or not 10<=operations<=20000 or type(workers) is not int or not 1<=workers<=32:
        raise ValueError('operations 10..20000 and workers 1..32 required')
    with tempfile.TemporaryDirectory(prefix='uaip-benchmark-') as directory:
        store=ContextStore(Path(directory)/'benchmark.sqlite')
        store.provision_project('benchmark','project'); store.set_membership('benchmark','project','worker','writer')
        worker=Principal('benchmark','worker')
        def operation(index):
            started=time.perf_counter()
            item=store.publish(worker,'project','Benchmark',str(index))
            if store.get(worker,'project',item['context_id'])['content']!=str(index):
                raise AssertionError('published content changed')
            try: store.get(Principal('outsider','worker'),'project',item['context_id'])
            except AccessDenied: pass
            else: raise AssertionError('tenant boundary failed')
            return (time.perf_counter()-started)*1000
        operation(-1)
        started=time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool: samples=list(pool.map(operation,range(operations)))
        elapsed=time.perf_counter()-started
        models=ModelRegistry(store); models.provision('benchmark','project','model',LocalModelTarget('local:latest','a'*64))
        agents=AgentRegistry(models); agents.provision('benchmark','project','agent','model',['plan']); tasks=TaskStore(agents)
        task=tasks.submit(worker,'project','agent','Claim once','claim',['plan'],[])
        identifier=task['envelope']['task_id']; tasks.decide(worker,'project',identifier,True,expected_revision=1)
        def claim(_):
            try: tasks.claim(worker,'project',identifier,expected_revision=2); return 1
            except Conflict: return 0
        with ThreadPoolExecutor(max_workers=workers) as pool: winners=sum(pool.map(claim,range(max(2,workers))))
        if winners!=1: raise AssertionError('task claim was not unique')
        with store._connect() as db:
            count=db.execute('SELECT count(*) FROM context_revisions').fetchone()[0]
            if count!=operations+1: raise AssertionError('lost writes')
        ordered=sorted(samples)
        def percentile(fraction): return round(ordered[min(len(ordered)-1,int((len(ordered)-1)*fraction))],3)
        return {'schema':'uaip.benchmark.v1','python':platform.python_version(),'operations':operations,'workers':workers,
                'elapsed_seconds':round(elapsed,3),'operations_per_second':round(operations/elapsed,2),
                'latency_ms':{'p50':percentile(.5),'p95':percentile(.95),'p99':percentile(.99),'mean':round(statistics.mean(samples),3)},
                'checks':{'lost_writes':0,'unauthorized_reads':0,'claim_winners':winners}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--operations',type=int,default=200); parser.add_argument('--workers',type=int,default=8)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args(); result=run(args.operations,args.workers)
    raw=json.dumps(result,sort_keys=True,indent=2)+'\n'
    if args.output:
        with args.output.open('x') as file: file.write(raw)
    else: print(raw,end='')

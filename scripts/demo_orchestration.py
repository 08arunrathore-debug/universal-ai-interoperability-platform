"""Real local Temporal + LangGraph + LiteLLM demonstration with no provider API key.

Install requirements-orchestration.txt and requirements-gateway.txt. Requires an
installed Ollama model. The SDK may download its public test-server binary on first
run; all workflow data and inference remain local. The temporary server is stopped
on exit. This is not a production Temporal deployment.
"""
import argparse
import asyncio
from pathlib import Path
import secrets
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import httpx
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker
from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import ContextStore, Principal
from platform_core.execution_grant import ExecutionGrants
from platform_core.model_gateway import LocalModelTarget, ModelGateway, ModelRegistry
from platform_core.orchestration import LangGraphTaskCoordinator, TemporalTaskActivities, TemporalTaskDispatcher
from platform_core.task_runner import LocalTaskRunner
from platform_core.task_store import TaskStore
from platform_core.temporal_workflow import ApprovedLocalTaskWorkflow

async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', default='llama3.2:latest')
    args = parser.parse_args()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
        response = await client.get('http://127.0.0.1:11434/api/tags')
        response.raise_for_status()
        matches = [model for model in response.json()['models'] if model['name'] == args.model]
    if len(matches) != 1:
        raise SystemExit('Install the local Ollama model first; no models are downloaded here.')
    with tempfile.TemporaryDirectory(prefix='orchestration-demo-') as directory:
        store = ContextStore(Path(directory) / 'demo.sqlite')
        store.provision_project('demo', 'project')
        store.set_membership('demo', 'project', 'user', 'writer')
        principal = Principal('demo', 'user')
        models = ModelRegistry(store)
        models.provision('demo', 'project', 'local', LocalModelTarget(args.model, matches[0]['digest'], 32))
        agents = AgentRegistry(models)
        agents.provision('demo', 'project', 'planner', 'local', ['plan'])
        tasks = TaskStore(agents)
        created = tasks.submit(principal, 'project', 'planner', 'Reply with the single word READY.', 'demo-once', ['plan'], [], max_tokens=16, max_runtime_seconds=60)
        task_id = created['envelope']['task_id']
        tasks.decide(principal, 'project', task_id, True, expected_revision=1)
        grants = ExecutionGrants(secrets.token_bytes(32))
        coordinator = LangGraphTaskCoordinator(LocalTaskRunner(tasks, ModelGateway(models)))
        handler = TemporalTaskActivities(coordinator, grants)
        environment = await WorkflowEnvironment.start_time_skipping()
        async with environment:
            async with Worker(environment.client, task_queue='real-local-demo', workflows=[ApprovedLocalTaskWorkflow], activities=[handler.execute]):
                dispatcher = TemporalTaskDispatcher(tasks, environment.client, grants, task_queue='real-local-demo')
                dispatched = await dispatcher.start(principal, 'project', task_id, expected_revision=2)
                summary = await environment.client.get_workflow_handle(dispatched['workflow_id']).result()
                if summary['status'] != 'completed':
                    raise SystemExit('Framework task did not complete')
                record = tasks.get(principal, 'project', task_id)
                print('Temporal + LangGraph + real local LiteLLM passed: ' + record['result']['text'].strip())
                print('Workflow result contains status metadata; generated text stays in the authorized task store.')
        print('Temporary Temporal server stopped.')
    print('Temporary orchestration data deleted.')
if __name__ == '__main__':
    asyncio.run(main())

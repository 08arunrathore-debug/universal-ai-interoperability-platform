"""Trusted local Temporal worker and private dispatch-key setup.

Generate a private signing key, configure the same key in the API dispatcher, and
run a worker against an operator-managed loopback Temporal service. No AI provider
API key is required for installed local Ollama models.
"""
import argparse
import asyncio
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
from urllib.parse import quote
from .execution_grant import ExecutionGrants
from .identity_cli import AdminError, _existing_private_path, _require_schema

def generate_key(value):
    path = Path(os.path.abspath(value))
    current = Path(path.anchor)
    for part in path.parent.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError('key directory must not contain symlinks')
    parent = path.parent.stat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 63:
        raise ValueError('key directory must be private and owned by the current user')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_NOFOLLOW', 0), 384)
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), 384)
        stream.write(secrets.token_bytes(32))
        stream.flush()
        os.fsync(stream.fileno())
    return path

def load_key(value):
    path = _existing_private_path(value)
    with path.open('rb') as stream:
        key = stream.read(129)
    return ExecutionGrants(key)

async def run(args):
    from datetime import timedelta
    from .agent_registry import AgentRegistry
    from .context_store import ContextStore, _identifier
    from .model_gateway import ModelGateway, ModelRegistry
    from .orchestration import LangGraphTaskCoordinator, TemporalTaskActivities, connect_local_temporal
    from .task_runner import LocalTaskRunner
    from .task_store import TaskStore
    from .temporal_workflow import ApprovedLocalTaskWorkflow
    from temporalio.worker import Worker
    path = _existing_private_path(args.db)
    with closing(sqlite3.connect('file:' + quote(str(path), safe='/') + '?mode=rw', uri=True)) as db:
        _require_schema(db)
    grants = load_key(args.signing_key)
    _identifier(args.task_queue, 'task_queue')
    store = ContextStore(path)
    models = ModelRegistry(store)
    tasks = TaskStore(AgentRegistry(models))
    coordinator = LangGraphTaskCoordinator(LocalTaskRunner(tasks, ModelGateway(models)))
    handler = TemporalTaskActivities(coordinator, grants)
    client = await connect_local_temporal(args.server, namespace=args.namespace)
    print('Local task worker ready. Only signed approved-task dispatches are accepted.', flush=True)
    async with Worker(client, task_queue=args.task_queue, workflows=[ApprovedLocalTaskWorkflow], activities=[handler.execute],
                      max_concurrent_activities=1, graceful_shutdown_timeout=timedelta(seconds=5)):
        await asyncio.Event().wait()

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    key = commands.add_parser('generate-key')
    key.add_argument('path')
    worker = commands.add_parser('run')
    worker.add_argument('--db', required=True)
    worker.add_argument('--signing-key', required=True)
    worker.add_argument('--server', default='127.0.0.1:7233')
    worker.add_argument('--namespace', default='default')
    worker.add_argument('--task-queue', default='approved-local-text')
    args = parser.parse_args(argv)
    try:
        if args.command == 'generate-key':
            generate_key(args.path)
            print('Private execution signing key created; existing keys are never overwritten.')
        else:
            asyncio.run(run(args))
    except KeyboardInterrupt:
        print('Local task worker stopped.')
    except ImportError:
        print('Install requirements-orchestration.txt and requirements-gateway.txt first.', file=sys.stderr)
        return 1
    except (AdminError, ValueError, OSError, sqlite3.Error, TimeoutError, RuntimeError) as exc:
        print('Worker configuration or local service unavailable: ' + str(exc), file=sys.stderr)
        return 1
    return 0
if __name__ == '__main__':
    raise SystemExit(main())

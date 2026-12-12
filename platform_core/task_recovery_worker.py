"""Operator-run project task recovery; no provider calls or automatic replay."""
import argparse
from contextlib import closing
import json
import sqlite3
import time
from urllib.parse import quote

from .agent_registry import AgentRegistry
from .context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal, _identifier
from .identity_cli import AdminError, _existing_private_path, _require_schema
from .model_gateway import ModelRegistry
from .task_store import TaskStore


def open_tasks(database):
    path = _existing_private_path(database)
    with closing(sqlite3.connect("file:" + quote(str(path), safe="/") + "?mode=ro", uri=True)) as db:
        _require_schema(db)
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tasks'").fetchone():
            raise AdminError("initialize the task schema first")
    return TaskStore(AgentRegistry(ModelRegistry(ContextStore(path))))


def run_sweep(tasks, principal, project, *, limit=50):
    return tasks.recover_due(principal, project, limit=limit)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--user", required=True, help="Trusted local service principal with task.manage writer access")
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--interval", type=int, help="Optional foreground sweep interval in seconds (5–300)")
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= 100 or (args.interval is not None and not 5 <= args.interval <= 300):
        parser.error("invalid sweep limit or interval")
    try:
        for value in (args.tenant, args.project, args.user):
            _identifier(value, "identifier")
        tasks = open_tasks(args.db)
        principal = Principal(args.tenant, args.user)
        while True:
            result = run_sweep(tasks, principal, args.project, limit=args.limit)
            print(json.dumps(result, sort_keys=True), flush=True)
            if args.interval is None:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except (AdminError, AccessDenied, Conflict, NotFound, ValueError, OSError, sqlite3.Error):
        parser.exit(1, "Recovery sweep stopped; check private configuration, current authorization and database integrity.\n")


if __name__ == "__main__":
    raise SystemExit(main())

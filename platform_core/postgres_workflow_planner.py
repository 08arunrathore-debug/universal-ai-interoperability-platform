"""Bounded project-native dependency graph planning, never execution consent.

Graphs are immutable, untrusted planning documents persisted as ordinary
versioned contexts. No new schema or grants. A trusted caller pins the
manifest digest; dependency evaluation is one serializable read transaction.
"""
import json
import re

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _verify_content
from .postgres_authorization import authorize_context, authorize_project
from .postgres_context_store import PostgresContextStore, _version
from .postgres_document_store import _digest, _dlp
from .postgres_execution_attempts import _attempt, _claim, _clock, _deadline, _instant, _outcome
from .postgres_execution_admission import _TASK
from .postgres_task_intents import PostgresTaskIntentStore


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _order(dependencies):
    """Normalize and topologically order a bounded DAG; no task discovery."""
    if type(dependencies) is not dict or not 1 <= len(dependencies) <= 32:
        raise ValueError("workflow requires 1–32 explicit tasks")
    graph = {}
    for task, parents in dependencies.items():
        _identifier(task, "task_id")
        if type(parents) is not list or len(parents) > 8:
            raise ValueError("bounded explicit dependencies required")
        for parent in parents:
            _identifier(parent, "dependency")
        if len(set(parents)) != len(parents) or task in parents or any(p not in dependencies for p in parents):
            raise ValueError("duplicate, self or unknown dependency")
        graph[task] = sorted(parents)
    if sum(map(len, graph.values())) > 64:
        raise ValueError("workflow edge limit exceeded")
    pending, done, depth, ordered = set(graph), set(), {}, []
    while pending:
        ready = sorted(t for t in pending if set(graph[t]) <= done)
        if not ready:
            raise ValueError("workflow dependency cycle")
        for task in ready:
            depth[task] = max((depth[p]+1 for p in graph[task]), default=0)
            if depth[task] > 8:
                raise ValueError("workflow dependency depth exceeded")
        ordered.extend(ready)
        done.update(ready)
        pending.difference_update(ready)
    return graph, ordered


class PostgresWorkflowPlanner:
    """Metadata-only planning using the existing native attempt read access."""

    def __init__(self, database):
        self._tx = PostgresContextStore(database)._transaction

    @staticmethod
    def _build(conn, principal, project, dependencies):
        graph, ordered = _order(dependencies)
        authorize_project(conn, principal, project, operation="task.read")
        authorize_project(conn, principal, project, operation="task.submit")
        items, nodes = {}, []
        for task in ordered:
            item, _ = PostgresTaskIntentStore._load(conn, principal, project, task)
            if item["requester"] != principal.user_id:
                raise AccessDenied("workflow requester must own every task intent")
            items[task] = item
            nodes.append(dict(task_id=task, depends_on=graph[task],
                binding=item["binding"], agent_id=item["target_agent"], max_tokens=item["max_tokens"]))
        tokens = sum(node["max_tokens"] for node in nodes)
        if tokens > 4096:
            raise Conflict("workflow aggregate output allowance exceeded")
        manifest = dict(version=1, tenant_id=principal.tenant_id, project_id=project,
            requester=principal.user_id, nodes=nodes, max_tokens=tokens)
        return manifest, items, ordered

    def prepare(self, principal, project, dependencies):
        """Return canonical planning content for explicit context publication."""
        with self._tx(read_only=True) as conn:
            manifest, _, _ = self._build(conn, principal, project, dependencies)
            body = _canonical(manifest)
            if len(body.encode("utf-8")) > 32768:
                raise ValueError("workflow manifest byte limit exceeded")
        return dict(content=body, content_hash=_digest(body.encode("utf-8")),
                    task_count=len(manifest["nodes"]), dispatch_enabled=False)

    @staticmethod
    def _state(conn, key, item, now):
        task = item["task_id"]
        if item["status"] == "cancelled":
            return "cancelled", None, None
        admission = conn.execute("SELECT created_at FROM uai_persistence.execution_admissions WHERE "+_TASK,
                                 (*key, task)).fetchone()
        if admission is None:
            return item["status"], None, None
        if item["status"] != "approved":
            raise IntegrityError("execution without approved intent")
        admitted_at = _instant(admission[0])
        try:
            claim = _claim(conn, key, task)
        except NotFound:
            return "admitted", admitted_at, None
        deadline = _deadline(claim, item, now)
        attempt = _attempt(conn, key, task, claim, item, deadline)
        outcome = _outcome(conn, key, task, claim, attempt, deadline)
        if outcome is not None:
            return outcome["status"], admitted_at, _instant(outcome["recorded_at"])
        return ("expired" if now >= deadline else "started" if attempt else "claimed"), admitted_at, None

    def evaluate(self, principal, project, context_id, *, version, expected_digest):
        """Reopen exact native context revision and evaluate current prerequisites.

        The context is data, not an authorization token. Even a candidate
        reported ready still requires fresh native approval/admission/claim
        and dispatch consent. No result text or provider call is made here.
        """
        _identifier(context_id, "context_id")
        _version(version)
        if type(expected_digest) is not str or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected_digest):
            raise ValueError("independently pinned graph digest required")
        key = (principal.tenant_id, project)
        with self._tx(read_only=True) as conn:
            authorize_context(conn, principal, project, context_id)
            row = conn.execute("""SELECT author,summary,content,content_hash FROM uai_persistence.context_revisions
                WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=%s""",
                (*key, context_id, version)).fetchone()
            if row is None:
                raise NotFound("workflow context unavailable")
            author, summary, body, digest = row
            if author != principal.user_id:
                raise AccessDenied("workflow requester must own graph revision")
            _verify_content(body, digest, expected_type=str)
            if digest != expected_digest or len(body.encode("utf-8")) > 32768:
                raise IntegrityError("workflow graph commitment mismatch")
            _dlp(conn, key, summary, body)
            try:
                graph = json.loads(body)
                nodes = graph["nodes"]
                if type(nodes) is not list or not 1 <= len(nodes) <= 32:
                    raise ValueError()
                dependencies = {n["task_id"]: n["depends_on"] for n in nodes}
                if len(dependencies) != len(nodes):
                    raise ValueError()
                manifest, items, ordered = self._build(conn, principal, project, dependencies)
            except (ValueError, TypeError, KeyError, RecursionError):
                raise IntegrityError("invalid workflow manifest") from None
            if _canonical(manifest) != body:
                raise IntegrityError("workflow intent binding changed")
            now = _clock(conn)
            states, completed_at, results = {}, {}, []
            for node in manifest["nodes"]:
                task, parents = node["task_id"], node["depends_on"]
                state, admitted_at, finished_at = self._state(conn, key, items[task], now)
                blockers = [p for p in parents if states[p] != "completed"]
                early = admitted_at is not None and any(
                    p in completed_at and admitted_at < completed_at[p] for p in parents)
                if blockers or early:
                    status = ("dependency_violation" if admitted_at is not None else
                              "cancelled" if state == "cancelled" else "blocked")
                else:
                    status = {"approval": "awaiting_approval", "approved": "ready_for_admission"}.get(state, state)
                states[task] = status
                if status == "completed":
                    completed_at[task] = finished_at
                results.append(dict(task_id=task, agent_id=node["agent_id"],
                    depends_on=parents, blocked_by=blockers, status=status))
            return dict(context_id=context_id, version=version, content_hash=digest,
                max_tokens=manifest["max_tokens"], tasks=results,
                ready=[task for task in ordered if states[task] == "ready_for_admission"],
                dispatch_enabled=False)

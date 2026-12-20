"""Human-authored immutable native workflow registration, without dispatch.

A workflow identity is the UUID of a version-one context with a reserved
workflow marker. Its digest is pinned by the caller. It does not grant any
execution authority. Context authoring and attempt reads use separate roles.
"""
import json
from uuid import NAMESPACE_URL, uuid5

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, _identifier, _verify_content
from .postgres_authorization import authorize_context, authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_document_store import _dlp
from .postgres_persistence import PostgresDatabase
from .postgres_workflow_planner import DEPENDENCY_SUMMARY, PostgresWorkflowPlanner, _canonical, _order

WORKFLOW_SUMMARY = "uai.workflow.identity.v1"
CLOSED_SUMMARY = "uai.workflow.closed.v1"


def _stable_id(actor, project, marker, key):
    _identifier(key,"request_key")
    return str(uuid5(NAMESPACE_URL,_canonical(["uai.native.workflow.v1",actor.tenant_id,project,
        actor.user_id,marker,key])))


def _closure_body(owner,project,workflow_id,digest):
    return _canonical(dict(version=1,tenant_id=owner.tenant_id,project_id=project,
        requester=owner.user_id,workflow_id=workflow_id,workflow_digest=digest,state="closed"))


def workflow_closed(conn,owner,project,workflow_id,digest):
    """Read immutable close receipt within the caller's graph/scheduling transaction."""
    ident = _stable_id(owner,project,CLOSED_SUMMARY,workflow_id)
    row = conn.execute("""SELECT author,summary,content,content_hash
        FROM uai_persistence.context_revisions WHERE tenant_id=%s AND project_id=%s
        AND context_id=%s AND version=%s""",(owner.tenant_id,project,ident,1)).fetchone()
    if row is None:
        return False
    authorize_context(conn,owner,project,ident)
    author,summary,body,content_hash = row
    _verify_content(body,content_hash,expected_type=str)
    _dlp(conn,(owner.tenant_id,project),summary,body)
    if author != owner.user_id or summary != CLOSED_SUMMARY or body != _closure_body(owner,project,workflow_id,digest):
        raise IntegrityError("workflow close receipt mismatch")
    return True


class PostgresWorkflowRegistry:
    """Explicit workflow IDs, pinned predecessor publication and metadata reads."""

    def __init__(self, context_database, attempt_database):
        if (not isinstance(context_database, PostgresDatabase)
                or not isinstance(attempt_database, PostgresDatabase)
                or context_database.target.database != attempt_database.target.database
                or context_database.target.role == attempt_database.target.role):
            raise ValueError("distinct workflow context and attempt roles required")
        self._contexts = PostgresContextStore(context_database)
        self._tx = PostgresContextStore(attempt_database)._transaction

    @staticmethod
    def _membership(conn, actor, project, manifest, items):
        """Require the declared graph to match immutable task dependency refs.

        Every pinned predecessor must be an explicit graph node. The pinned
        subgraph must be closed and canonical, not just a set of matching IDs.
        This checks configuration regardless of current execution readiness.
        """
        key = (actor.tenant_id, project)
        nodes = {node["task_id"]: node for node in manifest["nodes"]}
        for task, node in nodes.items():
            pinned = None
            for ref in items[task]["context_refs"]:
                row = conn.execute("""SELECT author,summary,content,content_hash
                    FROM uai_persistence.context_revisions WHERE tenant_id=%s AND project_id=%s
                    AND context_id=%s AND version=%s""",
                    (*key, ref["context_id"], ref["version"])).fetchone()
                if row is None:
                    raise NotFound("workflow input unavailable")
                if row[1] != DEPENDENCY_SUMMARY:
                    continue
                if pinned is not None:
                    raise Conflict("multiple pinned predecessor graphs")
                author, summary, body, digest = row
                if author != actor.user_id:
                    raise AccessDenied("workflow predecessor graph owner mismatch")
                _verify_content(body, digest, expected_type=str)
                _dlp(conn, key, summary, body)
                pinned = body
            parents = node["depends_on"]
            if not parents:
                if pinned is not None:
                    raise Conflict("workflow omits pinned predecessors")
                continue
            if pinned is None:
                raise Conflict("workflow edges require pinned predecessor input")
            try:
                _, ordered = _order({parent: nodes[parent]["depends_on"] for parent in parents})
            except (ValueError, KeyError):
                raise Conflict("workflow predecessor graph must include its full ancestry") from None
            subset = [nodes[parent] for parent in ordered]
            expected = dict(manifest, nodes=subset,
                            max_tokens=sum(n["max_tokens"] for n in subset))
            if _canonical(expected) != pinned:
                raise Conflict("workflow edges differ from immutable predecessor input")

    def _create(self, actor, project, dependencies, summary, *, request_key=None):
        # Task bindings and referenced revisions are immutable. Recheck current
        # authorization at both transactions; the new record has no authority
        # to execute anything. A concurrent revocation is rechecked on every read.
        context_id = None if request_key is None else _stable_id(actor,project,summary,request_key)
        with self._tx(read_only=True) as conn:
            authorize_project(conn, actor, project, operation="context.write")
            manifest, items, _ = PostgresWorkflowPlanner._build(conn, actor, project, dependencies)
            self._membership(conn, actor, project, manifest, items)
            body = _canonical(manifest)
            if len(body.encode("utf-8")) > 32768:
                raise ValueError("workflow manifest byte limit exceeded")
        record = (self._contexts.publish(actor, project, summary, body) if context_id is None else
                  self._contexts._publish_once(actor,project,context_id,summary,body))
        result = dict(context_id=record["context_id"], version=1,
                      content_hash=record["content_hash"], task_count=len(items),
                      dispatch_enabled=False)
        if summary == WORKFLOW_SUMMARY:
            result["workflow_id"] = record["context_id"]
        return result

    def publish_predecessors(self, actor, project, dependencies, *, request_key=None):
        """Return a context pin suitable for a later dependent task submission."""
        return self._create(actor, project, dependencies, DEPENDENCY_SUMMARY,request_key=request_key)

    def create(self, actor, project, dependencies, *, request_key=None):
        """Register a new immutable workflow identity; not an executable queue."""
        return self._create(actor, project, dependencies, WORKFLOW_SUMMARY,request_key=request_key)

    def get(self, actor, project, workflow_id, *, expected_digest):
        _identifier(workflow_id, "workflow_id")
        key = (actor.tenant_id, project)
        with self._tx(read_only=True) as conn:
            authorize_context(conn, actor, project, workflow_id)
            row = conn.execute("""SELECT summary,content,content_hash FROM uai_persistence.context_revisions
                WHERE tenant_id=%s AND project_id=%s AND context_id=%s AND version=%s""",
                (*key, workflow_id, 1)).fetchone()
            if row is None or row[0] != WORKFLOW_SUMMARY:
                raise NotFound("workflow identity unavailable")
            result, items = PostgresWorkflowPlanner._evaluate(conn, actor, project, workflow_id,
                version=1, expected_digest=expected_digest)
            # _evaluate verified the exact immutable manifest and its task bindings.
            # This body is from the same serializable snapshot, not caller data.
            self._membership(conn, actor, project, json.loads(row[1]), items)
            statuses = {node["status"] for node in result["tasks"]}
            state = ("completed" if statuses == {"completed"} else
                     "blocked" if statuses & {"cancelled", "unknown", "expired", "dependency_violation"} else
                     "in_progress" if statuses & {"completed", "started", "claimed", "admitted"} else "pending")
            closed = workflow_closed(conn,actor,project,workflow_id,expected_digest)
            if closed:
                result["ready"] = []
            return dict(result, workflow_id=workflow_id, state="closed" if closed else state,
                        scheduling_closed=closed)

    def close(self,actor,project,workflow_id,*,expected_digest,consent):
        """Publish one immutable scheduling-close receipt; never cancel shared tasks."""
        if consent is not True:
            raise ValueError("explicit workflow close consent required")
        self.get(actor,project,workflow_id,expected_digest=expected_digest)
        ident = _stable_id(actor,project,CLOSED_SUMMARY,workflow_id)
        record = self._contexts._publish_once(actor,project,ident,CLOSED_SUMMARY,
            _closure_body(actor,project,workflow_id,expected_digest),guard_context=workflow_id)
        return dict(workflow_id=workflow_id,content_hash=expected_digest,state="closed",
                    close_receipt=record["context_id"],receipt_hash=record["content_hash"],
                    scheduling_closed=True,dispatch_enabled=False)


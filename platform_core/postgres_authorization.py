"""Transaction-local PostgreSQL authorization for the version-2 context schema.

Trusted callers must authenticate Principal independently, use the pinned runtime
connection from PostgresDatabase.transaction(), and perform the authorized SQL
in that same transaction. No authentication, RLS, policy mutation or backend switch.
"""
import json

from .content_policy import check_content
from .context_store import AccessDenied, Principal, _identifier, _text
from .postgres_persistence import PersistenceError

_OPERATIONS = {
    "project.read": False, "application.read": False, "application.write": True, "context.read": False,
    "context.write": True, "audit.read": True,
    "knowledge.read": False, "knowledge.write": True,
    "knowledge.share": True, "knowledge.approve": True, "knowledge.ingest": True,
    "knowledge.organization.read": False, "knowledge.organization.export": True,
    "artifact.read": False, "artifact.write": True,
    "handoff.read": False, "handoff.write": True,
    "task.read": False, "task.submit": True, "task.approve": True, "task.cancel": True,
    "model.read": False, "model.execute": True, "agent.read": False, "agent.execute": True,
    "task.execution.approve": True, "task.execution.claim": True,
    "task.execution.record": True, "task.execution.recover": True,
    "task.outbox.deliver": True,
    "task.local_dispatch.approve": True, "task.local_dispatch.run": True,
    "action.read": False, "action.submit": True, "action.approve": True,
    "action.execute": True, "action.manage": True,
    "action.credential.use": True,
}
_ROLES = ("viewer", "writer")
_TYPES = ("human", "service")


def _deny():
    raise AccessDenied("access denied")


def _single(conn, sql, params):
    return conn.execute(sql, params).fetchone()


def _scope(conn, principal, project):
    if not isinstance(principal, Principal):
        _deny()
    _identifier(principal.tenant_id, "tenant_id")
    _identifier(principal.user_id, "user_id")
    _identifier(project, "project_id")
    # Psycopg TransactionStatus.INTRANS is 2; idle/autocommit is not sufficient.
    if getattr(getattr(conn, "info", None), "transaction_status", None) != 2:
        raise PersistenceError("active PostgreSQL transaction required")
    if _single(conn, "SHOW transaction_isolation", ()) != ("serializable",):
        raise PersistenceError("serializable PostgreSQL transaction required")
    return principal.tenant_id, project, principal.user_id


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate policy key")
        result[key] = value
    return result


def _allowed_list(value, allowed, *, nonempty=False):
    return (isinstance(value, list) and (not nonempty or bool(value))
            and len(value) <= len(allowed)
            and all(isinstance(item, str) and item in allowed for item in value)
            and len(set(value)) == len(value))


def _policy_allows(policy, subject, operation, role):
    try:
        classification, encoded_rules, encoded_types = policy
        if type(classification) is not int or not 0 <= classification <= 3:
            return False
        if subject is None:
            return False
        clearance, subject_type = subject
        if type(clearance) is not int or not classification <= clearance <= 3:
            return False
        if (not isinstance(encoded_rules, str) or len(encoded_rules) > 65536
                or not isinstance(encoded_types, str) or len(encoded_types) > 1024):
            return False
        rules = json.loads(encoded_rules, object_pairs_hook=_pairs)
        types = json.loads(encoded_types, object_pairs_hook=_pairs)
        if not isinstance(rules, dict) or not 1 <= len(rules) <= 64:
            return False
        if not _allowed_list(types, _TYPES, nonempty=True) or subject_type not in types:
            return False
        for name, roles in rules.items():
            _identifier(name, "operation")
            if not _allowed_list(roles, _ROLES):
                return False
        return role in rules.get(operation, rules.get("*", []))
    except (ValueError, TypeError, RecursionError):
        return False


def authorize_project(conn, principal, project, *, operation):
    """Require live membership and policy in the caller's serializable snapshot.

    Only the explicitly supported operations are accepted. Discovery additionally
    requires a document check for every returned context, and individual
    context reads/writes must use authorize_context/authorize_publication.
    Knowledge operations additionally require namespace authorization.
    Returned role is informational, not a reusable grant.
    """
    if not isinstance(operation, str) or operation not in _OPERATIONS:
        raise ValueError("unsupported PostgreSQL authorization operation")
    tenant, project, user = _scope(conn, principal, project)
    if _single(conn, """SELECT 1 FROM uai_persistence.principal_suspensions
                        WHERE tenant_id=%s AND user_id=%s""", (tenant, user)):
        _deny()
    row = _single(conn, """SELECT m.role FROM uai_persistence.memberships m
                         JOIN uai_persistence.projects p
                         ON p.tenant_id=m.tenant_id AND p.project_id=m.project_id
                         WHERE m.tenant_id=%s AND m.project_id=%s AND m.user_id=%s""",
                  (tenant, project, user))
    if not row or row[0] not in _ROLES or (_OPERATIONS[operation] and row[0] != "writer"):
        _deny()
    role = row[0]
    if _single(conn, """SELECT 1 FROM uai_persistence.project_retention
                        WHERE tenant_id=%s AND project_id=%s AND archived_at IS NOT NULL""",
               (tenant, project)):
        _deny()
    policy = _single(conn, """SELECT classification, permissions, subject_types
                            FROM uai_persistence.project_access_policies
                            WHERE tenant_id=%s AND project_id=%s""", (tenant, project))
    if policy is not None:
        subject = _single(conn, """SELECT clearance, subject_type
                                  FROM uai_persistence.principal_attributes
                                  WHERE tenant_id=%s AND user_id=%s""", (tenant, user))
        if not _policy_allows(policy, subject, operation, role):
            _deny()
    return role


def _context_label(conn, principal, project, context_id):
    label = _single(conn, """SELECT classification FROM uai_persistence.document_labels
                            WHERE tenant_id=%s AND project_id=%s
                              AND kind='context' AND resource_id=%s""",
                    (principal.tenant_id, project, context_id))
    if label is None:
        return
    subject = _single(conn, """SELECT clearance FROM uai_persistence.principal_attributes
                              WHERE tenant_id=%s AND user_id=%s""",
                      (principal.tenant_id, principal.user_id))
    if (type(label[0]) is not int or not 0 <= label[0] <= 3 or not subject
            or type(subject[0]) is not int or not label[0] <= subject[0] <= 3):
        _deny()


def authorize_context(conn, principal, project, context_id):
    """Authorize a context read, including current labels for every revision.

    Does not reveal existence; the store must scope its actual query by the
    identical tenant, project and context ID in the same transaction.
    """
    _identifier(context_id, "context_id")
    role = authorize_project(conn, principal, project, operation="context.read")
    _context_label(conn, principal, project, context_id)
    return role


def authorize_publication(conn, principal, project, summary, content, *, context_id=None):
    """Authorize creation/append and scan bounded text under current DLP policy."""
    if context_id is not None:
        _identifier(context_id, "context_id")
    role = authorize_project(conn, principal, project, operation="context.write")
    if context_id is not None:
        _context_label(conn, principal, project, context_id)
    _text(summary, "summary", 4096)
    _text(content, "content", 1024 * 1024)
    row = _single(conn, """SELECT personal_data FROM uai_persistence.project_dlp_policies
                          WHERE tenant_id=%s AND project_id=%s""",
                  (principal.tenant_id, project))
    if row is not None and (type(row[0]) is not int or row[0] not in (0, 1)):
        _deny()
    check_content(summary, content, personal_data=bool(row and row[0]))
    return role


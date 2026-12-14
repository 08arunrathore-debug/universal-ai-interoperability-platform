"""Version-3 PostgreSQL knowledge namespace authorization and trusted administration.

The runtime uses an independently authenticated Principal and a serializable
transaction from the restricted KnowledgeRuntimeRole connection. Administration
requires a separate trusted operator connection with mutation rights. Neither
surface is exposed through HTTP, MCP or an application backend switch.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
from uuid import uuid4

from .access_policy import _LEVELS
from .context_store import AccessDenied, Conflict, NotFound, _identifier
from .postgres_authorization import authorize_project, _single
from .postgres_persistence import PostgresDatabase, PersistenceError, SchemaMigrator

_ROLES = ("viewer", "writer")
_KINDS = ("human", "service")


def _deny():
    raise AccessDenied("knowledge access unavailable")


def _revision(value):
    if type(value) is not int or not 0 <= value < 2**63 - 1:
        raise ValueError("invalid expected revision")


def _subject(conn, tenant, project, user):
    if _single(conn, """SELECT 1 FROM uai_persistence.principal_suspensions
                        WHERE tenant_id=%s AND user_id=%s""", (tenant, user)):
        _deny()
    row = _single(conn, """SELECT a.clearance,a.subject_type,m.role
        FROM uai_persistence.memberships m
        JOIN uai_persistence.principal_attributes a
          ON a.tenant_id=m.tenant_id AND a.user_id=m.user_id
        WHERE m.tenant_id=%s AND m.project_id=%s AND m.user_id=%s""",
                  (tenant, project, user))
    if (not row or type(row[0]) is not int or not 0 <= row[0] <= 3
            or row[1] not in _KINDS or row[2] not in _ROLES):
        _deny()
    return row


def _application(conn, tenant, project, application_id):
    return _single(conn, """SELECT registered_by FROM uai_persistence.applications
        WHERE tenant_id=%s AND project_id=%s AND application_id=%s AND status='enabled'""",
                   (tenant, project, application_id))


def authorize_namespace(conn, principal, project, namespace, *, write=False):
    """Check current project and namespace authority in the caller's snapshot.

    Returns scoped IDs and classification, not a portable or cached grant.
    All subsequent reads/writes must use these IDs in this same transaction.
    Missing, disabled or unauthorized namespaces share a denial.
    """
    _identifier(namespace, "namespace")
    if type(write) is not bool:
        raise ValueError("explicit write flag required")
    authorize_project(conn, principal, project,
                      operation="knowledge.write" if write else "knowledge.read")
    key = (principal.tenant_id, project, namespace)
    row = _single(conn, """SELECT kind,application_id,owner_principal,classification
        FROM uai_persistence.knowledge_namespaces
        WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND enabled=1""", key)
    if not row or type(row[3]) is not int or not 0 <= row[3] <= 3:
        _deny()
    kind, app, owner, classification = row
    clearance, subject_type, role = _subject(conn, *key[:2], principal.user_id)
    if clearance < classification or (write and role != "writer"):
        _deny()
    if kind == "private":
        if owner != principal.user_id or subject_type != "service" or not app:
            _deny()
        registration = _application(conn, *key[:2], app)
        if not registration or registration[0] == owner:
            _deny()
    elif kind == "shared":
        if app is not None or owner is not None:
            _deny()
        grant = _single(conn, """SELECT role FROM uai_persistence.knowledge_grants
            WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND principal_id=%s""",
                        (*key, principal.user_id))
        if not grant or grant[0] not in _ROLES or (write and grant[0] != "writer"):
            _deny()
    else:
        _deny()
    return key, {"namespace_id": namespace, "kind": kind, "classification": classification}


def _audit(conn, key, operation, resource, revision):
    conn.execute("""INSERT INTO uai_persistence.knowledge_audit
        (tenant_id,project_id,namespace_id,event_id,actor_id,operation,
         resource_id,resource_version,created_at)
        VALUES (%s,%s,%s,%s,'knowledge-operator',%s,%s,%s,%s)""",
                 (*key, str(uuid4()), operation, resource, revision,
                  datetime.now(timezone.utc).isoformat()))


class KnowledgeNamespaceAdmin:
    """Trusted operator API. Never pass caller-selected credentials or expose as a tool.

    A dedicated schema owner or separately assessed operator role is required.
    The runtime role intentionally cannot execute these mutations.
    Application registrations and identities must already exist.
    """

    _schema_versions = (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18)

    def __init__(self, database, *, schema_version=None):
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("explicit reviewed v19 admin schema required")
        self._schema_version=schema_version
        if not isinstance(database, PostgresDatabase):
            raise TypeError("PostgresDatabase required")
        self.database = database

    @contextmanager
    def _transaction(self, tenant, project):
        _identifier(tenant, "tenant")
        _identifier(project, "project")
        try:
            with self.database.transaction() as conn:
                if self._schema_version==19:
                    from .postgres_v19_recovery_candidate import _verify_candidate_schema
                    _verify_candidate_schema(conn)
                    conn.execute("SET LOCAL row_security = off")
                    for sidecar in ("uai_recovery_hold","uai_recovery_fence"):
                        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone()!=(None,):
                            raise PersistenceError("v19 recovery activation not authorized")
                    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                            ("recovery.quarantined",)).fetchone():
                        raise PersistenceError("v19 recovery activation not authorized")
                elif SchemaMigrator._ledger(conn) not in self._schema_versions:
                    raise PersistenceError("unsupported knowledge administration schema version")
                if not _single(conn, """SELECT 1 FROM uai_persistence.projects
                    WHERE tenant_id=%s AND project_id=%s""", (tenant, project)):
                    raise NotFound("project unavailable")
                if _single(conn, """SELECT 1 FROM uai_persistence.project_retention
                    WHERE tenant_id=%s AND project_id=%s AND archived_at IS NOT NULL""",
                           (tenant, project)):
                    raise AccessDenied("project unavailable")
                yield conn
        except (AccessDenied, Conflict, NotFound, PersistenceError, ValueError):
            raise
        except Exception as exc:
            if getattr(exc, "sqlstate", None) in ("40001", "40P01", "23505"):
                raise Conflict("knowledge administration conflicted; inspect current state") from None
            raise PersistenceError("knowledge administration failed or outcome unknown") from None

    def provision(self, tenant, project, *, classification, application_id=None,
                  service_principal=None):
        if not isinstance(classification, str) or classification not in _LEVELS:
            raise ValueError("explicit classification required")
        if (application_id is None) != (service_principal is None):
            raise ValueError("private namespace requires application and dedicated principal")
        private = application_id is not None
        level = _LEVELS[classification]
        if private:
            _identifier(application_id, "application_id")
            _identifier(service_principal, "service_principal")
        with self._transaction(tenant, project) as conn:
            if private:
                app = _application(conn, tenant, project, application_id)
                clearance, subject_type, _ = _subject(conn, tenant, project, service_principal)
                if not app or app[0] == service_principal or subject_type != "service" or clearance < level:
                    _deny()
                duplicate = _single(conn, """SELECT 1 FROM uai_persistence.knowledge_namespaces
                    WHERE tenant_id=%s AND project_id=%s AND (application_id=%s OR owner_principal=%s)""",
                                    (tenant, project, application_id, service_principal))
            else:
                duplicate = _single(conn, """SELECT 1 FROM uai_persistence.knowledge_namespaces
                    WHERE tenant_id=%s AND project_id=%s AND kind='shared'""", (tenant, project))
            if duplicate:
                raise Conflict("namespace binding already reserved")
            namespace = str(uuid4())
            key = (tenant, project, namespace)
            conn.execute("""INSERT INTO uai_persistence.knowledge_namespaces
                (tenant_id,project_id,namespace_id,kind,application_id,owner_principal,
                 classification,enabled,revision) VALUES (%s,%s,%s,%s,%s,%s,%s,1,1)""",
                         (*key, "private" if private else "shared",
                          application_id, service_principal, level))
            _audit(conn, key, "namespace.provision", namespace, 1)
        return namespace

    def set_grant(self, tenant, project, namespace, user, role, *, expected_revision):
        _identifier(namespace, "namespace")
        _identifier(user, "principal")
        _revision(expected_revision)
        if role not in (None, *_ROLES):
            raise ValueError("invalid namespace role")
        key = (tenant, project, namespace)
        with self._transaction(tenant, project) as conn:
            row = _single(conn, """SELECT classification FROM uai_persistence.knowledge_namespaces
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s
                  AND kind='shared' AND enabled=1""", key)
            if row is None:
                raise NotFound("shared namespace unavailable")
            if type(row[0]) is not int or not 0 <= row[0] <= 3:
                _deny()
            if role is not None:
                clearance, _, membership = _subject(conn, tenant, project, user)
                if clearance < row[0] or (role == "writer" and membership != "writer"):
                    _deny()
            current = _single(conn, """SELECT revision FROM uai_persistence.knowledge_grants
                WHERE tenant_id=%s AND project_id=%s AND namespace_id=%s AND principal_id=%s""",
                              (*key, user))
            if (current[0] if current else 0) != expected_revision:
                raise Conflict("grant revision changed")
            revision = expected_revision + 1
            if current is None:
                conn.execute("""INSERT INTO uai_persistence.knowledge_grants
                    (tenant_id,project_id,namespace_id,principal_id,role,revision)
                    VALUES (%s,%s,%s,%s,%s,%s)""", (*key, user, role, revision))
            else:
                updated = conn.execute("""UPDATE uai_persistence.knowledge_grants
                    SET role=%s,revision=%s WHERE tenant_id=%s AND project_id=%s
                    AND namespace_id=%s AND principal_id=%s AND revision=%s""",
                                       (role, revision, *key, user, expected_revision))
                if updated.rowcount != 1:
                    raise Conflict("grant revision changed")
            _audit(conn, key, "grant.change", user, revision)
        return revision

    def revoke_namespace(self, tenant, project, namespace, *, expected_revision):
        _identifier(namespace, "namespace")
        _revision(expected_revision)
        key = (tenant, project, namespace)
        with self._transaction(tenant, project) as conn:
            updated = conn.execute("""UPDATE uai_persistence.knowledge_namespaces
                SET enabled=0,revision=revision+1 WHERE tenant_id=%s AND project_id=%s
                AND namespace_id=%s AND enabled=1 AND revision=%s""", (*key, expected_revision))
            if updated.rowcount != 1:
                raise Conflict("namespace revision changed or unavailable")
            revision = expected_revision + 1
            _audit(conn, key, "namespace.revoke", namespace, revision)
        return revision

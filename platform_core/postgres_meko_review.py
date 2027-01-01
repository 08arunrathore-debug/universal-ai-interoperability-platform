"""Isolated PostgreSQL native egress-review candidate; no dispatch or activation.

Explicitly provision the fixed candidate tables only in a disposable database
with a reviewed isolated role. Never auto-migrate or grant privileges here.
"""
import re
from uuid import uuid4

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .meko_sync import _HASH, _hash, _json
from .postgres_knowledge_promotion import _audit_actor
from .postgres_meko import PostgresMekoAuthority

# Deliberately unnumbered and absent from the supported migration chains:
# deployment must first coordinate a separately reviewed schema and role plan.
REVIEW_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_export_reviews (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL,
        scope_binding TEXT COLLATE "C" NOT NULL CHECK(scope_binding ~ '^sha256:[a-f0-9]{64}$'),
        review_id TEXT COLLATE "C" NOT NULL,
        reviewer TEXT COLLATE "C" NOT NULL,
        request_hash TEXT COLLATE "C" NOT NULL CHECK(request_hash ~ '^sha256:[a-f0-9]{64}$'),
        operation TEXT COLLATE "C" NOT NULL CHECK(operation ~ '^sha256:[a-f0-9]{64}$'),
        knowledge_id TEXT COLLATE "C" NOT NULL,
        content_hash TEXT COLLATE "C" NOT NULL CHECK(content_hash ~ '^sha256:[a-f0-9]{64}$'),
        promotion_binding TEXT COLLATE "C" NOT NULL CHECK(promotion_binding ~ '^sha256:[a-f0-9]{64}$'),
        payload_hash TEXT COLLATE "C" NOT NULL CHECK(payload_hash ~ '^sha256:[a-f0-9]{64}$'),
        approver_revision BIGINT NOT NULL CHECK(approver_revision>0),
        reviewer_grant_revision BIGINT NOT NULL CHECK(reviewer_grant_revision>0),
        worker_grant_revision BIGINT NOT NULL CHECK(worker_grant_revision>0),
        namespace_revision BIGINT NOT NULL CHECK(namespace_revision>0),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,reviewer,request_hash),
        FOREIGN KEY(tenant_id,project_id,namespace_id)
            REFERENCES uai_persistence.knowledge_namespaces(tenant_id,project_id,namespace_id)
    )""",
    """CREATE TABLE uai_persistence.meko_export_revocations (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        review_id TEXT COLLATE "C" NOT NULL, actor TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,review_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_export_reviews
                (tenant_id,project_id,namespace_id,scope_binding,review_id)
    )""",
)
_SCOPE = "tenant_id=%s AND project_id=%s AND namespace_id=%s AND scope_binding=%s"
_FIELDS = ("operation", "knowledge_id", "content_hash", "promotion_binding", "payload_hash")
_PINS = ("approver_revision", "reviewer_grant_revision", "worker_grant_revision", "namespace_revision")
_COLUMNS = ("review_id", "reviewer", *_FIELDS, *_PINS)


class PostgresMekoExportReviews:
    """Append-only independent human decisions with live native reauthorization."""

    def __init__(self, authority):
        if not isinstance(authority, PostgresMekoAuthority):
            raise TypeError("trusted PostgreSQL Meko authority required")
        self.authority = authority
        self.scope = authority.scope
        s = self.scope
        self.key = (s.tenant, s.project, s.namespace)
        self._binding = (*self.key, s.binding)

    def _reviewer(self, conn, principal):
        s = self.scope
        self.authority._public_target(conn, principal)
        self.authority._promotion._reviewer(conn, principal, s.project, s.namespace, s.worker)

    def _pins(self, conn, principal):
        s = self.scope
        self._reviewer(conn, principal)
        self.authority._worker(conn)
        queries = (
            ("""SELECT revision FROM uai_persistence.knowledge_approvers
                WHERE tenant_id=%s AND project_id=%s AND target_namespace=%s
                AND principal_id=%s AND enabled=1""", (*self.key, principal.user_id)),
            ("""SELECT revision FROM uai_persistence.knowledge_grants WHERE tenant_id=%s
                AND project_id=%s AND namespace_id=%s AND principal_id=%s AND role='writer'""",
             (*self.key, principal.user_id)),
            ("""SELECT revision FROM uai_persistence.knowledge_grants WHERE tenant_id=%s
                AND project_id=%s AND namespace_id=%s AND principal_id=%s AND role IN ('viewer','writer')""",
             (*self.key, s.worker)),
            ("""SELECT revision FROM uai_persistence.knowledge_namespaces WHERE tenant_id=%s
                AND project_id=%s AND namespace_id=%s AND enabled=1 AND classification=0""", self.key),
        )
        pins = []
        for sql, params in queries:
            row = conn.execute(sql, params).fetchone()
            if not row or type(row[0]) is not int or row[0] < 1:
                raise AccessDenied("Meko review authority unavailable")
            pins.append(row[0])
        return tuple(pins)

    def _load(self, conn, where, params):
        row = conn.execute("SELECT " + ",".join(_COLUMNS) +
                           " FROM uai_persistence.meko_export_reviews WHERE " + _SCOPE + where,
                           (*self._binding, *params)).fetchone()
        return dict(zip(_COLUMNS, row)) if row else None

    def _revoked(self, conn, review_id):
        return conn.execute("SELECT 1 FROM uai_persistence.meko_export_revocations WHERE " +
                            _SCOPE + " AND review_id=%s", (*self._binding, review_id)).fetchone() is not None

    def review_export(self, principal, knowledge_id, *, expected_payload_hash, request_key, consent):
        """Issue or safely replay one exact review; never starts provider work."""
        if consent is not True:
            raise AccessDenied("explicit export consent required")
        _identifier(knowledge_id, "promotion")
        _identifier(request_key, "request key")
        if not isinstance(expected_payload_hash, str) or not re.fullmatch(_HASH, expected_payload_hash):
            raise ValueError("exact payload digest required")
        request_hash = _hash(_json([request_key]))
        with self.authority._promotion._transaction(read_only=False) as conn:
            preview = self.authority._preview_in(conn, principal, knowledge_id)
            pins = self._pins(conn, principal)
            if preview["payload_hash"] != expected_payload_hash:
                raise Conflict("export preview changed")
            prior = self._load(conn, " AND reviewer=%s AND request_hash=%s",
                               (principal.user_id, request_hash))
            if prior:
                if (any(prior[name] != preview[name] for name in _FIELDS)
                        or tuple(prior[name] for name in _PINS) != pins
                        or self._revoked(conn, prior["review_id"])):
                    raise Conflict("export review request changed or revoked")
                return prior["review_id"]
            review_id = str(uuid4())
            conn.execute("""INSERT INTO uai_persistence.meko_export_reviews
                (tenant_id,project_id,namespace_id,scope_binding,review_id,reviewer,request_hash,
                 operation,knowledge_id,content_hash,promotion_binding,payload_hash,
                 approver_revision,reviewer_grant_revision,worker_grant_revision,namespace_revision)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                         (*self._binding, review_id, principal.user_id, request_hash,
                          *(preview[name] for name in _FIELDS), *pins))
            _audit_actor(conn, self.key, principal.user_id, "meko.review.export", review_id, 1)
            return review_id

    def revoke(self, principal, review_id, *, expected_revision):
        """Append-only terminal revocation by a current independent human."""
        _identifier(review_id, "review ID")
        if type(expected_revision) is not int or expected_revision != 1:
            raise Conflict("export review revision changed")
        with self.authority._promotion._transaction(read_only=False) as conn:
            self._reviewer(conn, principal)
            if not self._load(conn, " AND review_id=%s", (review_id,)) or self._revoked(conn, review_id):
                raise Conflict("export review unavailable or revoked")
            conn.execute("""INSERT INTO uai_persistence.meko_export_revocations
                (tenant_id,project_id,namespace_id,scope_binding,review_id,actor)
                VALUES (%s,%s,%s,%s,%s,%s)""", (*self._binding, review_id, principal.user_id))
            _audit_actor(conn, self.key, principal.user_id, "meko.review.revoked", review_id, 2)

    def authorize_export(self, scope, row):
        """Trusted callback candidate: false on stale, missing or failed authority.

        Not wired to a worker or journal. Never accepts an HTTP principal or
        provider-controlled payload; consumers must still bind exact bytes.
        """
        if scope != self.scope:
            return False
        try:
            with self.authority._promotion._transaction(read_only=True) as conn:
                review = self._load(conn, " AND review_id=%s", (row["review_id"],))
                if (not review or review["reviewer"] != row["reviewer"]
                        or self._revoked(conn, review["review_id"])
                        or any(review[name] != row[name] for name in _FIELDS)):
                    return False
                principal = Principal(scope.tenant, review["reviewer"])
                current = self.authority._preview_in(conn, principal, review["knowledge_id"])
                pins = self._pins(conn, principal)
                return (all(current[name] == review[name] for name in _FIELDS)
                        and pins == tuple(review[name] for name in _PINS))
        except Exception:
            return False

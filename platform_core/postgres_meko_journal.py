"""Isolated append-only PostgreSQL export journal candidate.

Trusted internal service only: no gateway, network I/O, automatic DDL,
or production role grants. The raw claim is never stored.
"""
import re
import secrets

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .meko_provider import MekoConfig, MekoDocument
from .meko_sync import IndexedReceipt, _HASH, _MAX_EXPORTS, _hash, _json
from .postgres_knowledge_promotion import _audit_actor
from .postgres_meko_review import PostgresMekoExportReviews, _FIELDS, _SCOPE

# Provision explicitly only after REVIEW_SCHEMA in an isolated rehearsal.
JOURNAL_SCHEMA = (
    """CREATE TABLE uai_persistence.meko_sync_scopes (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        datapack_binding TEXT COLLATE "C" NOT NULL CHECK(datapack_binding ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding),
        UNIQUE(datapack_binding),
        FOREIGN KEY(tenant_id,project_id,namespace_id)
            REFERENCES uai_persistence.knowledge_namespaces(tenant_id,project_id,namespace_id)
    )""",
    """CREATE TABLE uai_persistence.meko_sync_operations (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL CHECK(operation ~ '^sha256:[a-f0-9]{64}$'),
        knowledge_id TEXT COLLATE "C" NOT NULL,
        content_hash TEXT COLLATE "C" NOT NULL CHECK(content_hash ~ '^sha256:[a-f0-9]{64}$'),
        promotion_binding TEXT COLLATE "C" NOT NULL CHECK(promotion_binding ~ '^sha256:[a-f0-9]{64}$'),
        payload_hash TEXT COLLATE "C" NOT NULL CHECK(payload_hash ~ '^sha256:[a-f0-9]{64}$'),
        reviewer TEXT COLLATE "C" NOT NULL, review_id TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,knowledge_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding)
            REFERENCES uai_persistence.meko_sync_scopes(tenant_id,project_id,namespace_id,scope_binding),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,review_id)
            REFERENCES uai_persistence.meko_export_reviews(tenant_id,project_id,namespace_id,scope_binding,review_id)
    )""",
    """CREATE TABLE uai_persistence.meko_sync_events (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL, revision BIGINT NOT NULL CHECK(revision BETWEEN 1 AND 8),
        state TEXT COLLATE "C" NOT NULL CHECK(state IN ('queued','exporting','active','uncertain','quarantined','collision','deleting','deleted','delete_uncertain','collision_retired')),
        claim_hash TEXT COLLATE "C" CHECK(claim_hash ~ '^sha256:[a-f0-9]{64}$'),
        CHECK((state IN ('exporting','deleting') AND claim_hash IS NOT NULL) OR
              (state NOT IN ('exporting','deleting') AND claim_hash IS NULL)),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation,revision),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation)
            REFERENCES uai_persistence.meko_sync_operations(tenant_id,project_id,namespace_id,scope_binding,operation)
    )""",
    """CREATE TABLE uai_persistence.meko_sync_receipts (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL, document_id TEXT COLLATE "C" NOT NULL,
        payload_hash TEXT COLLATE "C" NOT NULL CHECK(payload_hash ~ '^sha256:[a-f0-9]{64}$'),
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation),
        UNIQUE(tenant_id,project_id,namespace_id,scope_binding,document_id),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation)
            REFERENCES uai_persistence.meko_sync_operations(tenant_id,project_id,namespace_id,scope_binding,operation)
    )""",
    """CREATE TABLE uai_persistence.meko_sync_collisions (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        namespace_id TEXT COLLATE "C" NOT NULL, scope_binding TEXT COLLATE "C" NOT NULL,
        operation TEXT COLLATE "C" NOT NULL, owner_operation TEXT COLLATE "C" NOT NULL,
        document_id TEXT COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id,namespace_id,scope_binding,operation),
        CHECK(operation<>owner_operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,operation)
            REFERENCES uai_persistence.meko_sync_operations(tenant_id,project_id,namespace_id,scope_binding,operation),
        FOREIGN KEY(tenant_id,project_id,namespace_id,scope_binding,owner_operation)
            REFERENCES uai_persistence.meko_sync_receipts(tenant_id,project_id,namespace_id,scope_binding,operation)
    )""",
)
_COLUMNS = (*_FIELDS, "reviewer", "review_id")
_EDGES = {None: ("queued",), "queued": ("exporting", "quarantined"),
          "exporting": ("active", "quarantined", "uncertain", "collision"),
          "uncertain": ("active", "quarantined", "collision"),
          "active": ("collision", "quarantined"), "quarantined": ("collision", "deleting"),
          "deleting": ("deleted", "delete_uncertain"),
          "delete_uncertain": ("deleted",), "collision": ("collision_retired",)}
_BLOCKED = ("exporting", "uncertain", "collision", "deleting", "delete_uncertain", "collision_retired")


class PostgresMekoJournal:
    """Serializable native journal; one outstanding claim per reserved datapack.

    A claim is not permission to send bytes. Future dispatch must recheck live
    authorization at egress and prove the trusted gateway receipt contract.
    """
    def __init__(self, reviews):
        if not isinstance(reviews, PostgresMekoExportReviews):
            raise TypeError("trusted native review service required")
        self.reviews = reviews
        self.scope = reviews.scope
        self.key = reviews.key
        self._binding = reviews._binding
        self._transaction = reviews.authority._promotion._transaction
        self._datapack = _hash(_json([self.scope.endpoint, self.scope.datapack]))

    def _worker(self, conn, principal):
        if principal != Principal(self.scope.tenant, self.scope.worker):
            raise AccessDenied("assigned worker required")
        self.reviews.authority._worker(conn)

    def _reserve(self, conn):
        owner = conn.execute("SELECT tenant_id,project_id,namespace_id,scope_binding FROM "
                             "uai_persistence.meko_sync_scopes WHERE datapack_binding=%s",
                             (self._datapack,)).fetchone()
        if owner is None:
            conn.execute("INSERT INTO uai_persistence.meko_sync_scopes VALUES (%s,%s,%s,%s,%s)",
                         (*self._binding, self._datapack))
        elif tuple(owner) != self._binding:
            raise AccessDenied("datapack unavailable")

    def _read(self, conn, operation):
        row = conn.execute("SELECT " + ",".join(_COLUMNS) +
                           " FROM uai_persistence.meko_sync_operations WHERE " + _SCOPE +
                           " AND operation=%s", (*self._binding, operation)).fetchone()
        if row is None:
            raise AccessDenied("export unavailable")
        result = dict(zip(_COLUMNS, row, strict=True))
        events = conn.execute("SELECT revision,state,claim_hash FROM uai_persistence.meko_sync_events WHERE "
                              + _SCOPE + " AND operation=%s ORDER BY revision",
                              (*self._binding, operation)).fetchall()
        state = None
        for revision, next_state, fence in events:
            if (revision != result.get("revision", 0)+1 or next_state not in _EDGES.get(state, ())
                    or (next_state in ("exporting", "deleting")) != bool(fence)
                    or (fence is not None and not re.fullmatch(_HASH, fence))):
                raise AccessDenied("invalid journal history")
            result.update(revision=revision, state=next_state, claim_hash=fence)
            state = next_state
        if not events:
            raise AccessDenied("invalid journal history")
        receipt = conn.execute("SELECT document_id,payload_hash FROM uai_persistence.meko_sync_receipts WHERE "
                               + _SCOPE + " AND operation=%s", (*self._binding, operation)).fetchone()
        if (((state in ("active", "deleting", "deleted", "delete_uncertain")
              or (state == "quarantined" and any(event[1] == "exporting" for event in events))) and not receipt)
                or (state == "quarantined" and not any(event[1] == "exporting" for event in events) and receipt)
                or (state in ("queued", "exporting", "uncertain") and receipt)
                or (receipt and receipt[1] != result["payload_hash"])):
            raise AccessDenied("invalid journal receipt")
        if state == "deleted":
            proof = conn.execute("SELECT result_revision,evidence_hash FROM uai_persistence.meko_delete_receipts WHERE "
                                 + _SCOPE + " AND operation=%s", (*self._binding, operation)).fetchone()
            if not proof or proof[0] != result["revision"] or not re.fullmatch(_HASH, proof[1]):
                raise AccessDenied("invalid deletion receipt")
        result["document_id"] = receipt[0] if receipt else None
        return result

    def _append(self, conn, operation, state, revision, *, claim_hash=None, actor=None):
        conn.execute("INSERT INTO uai_persistence.meko_sync_events VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                     (*self._binding, operation, revision, state, claim_hash))
        _audit_actor(conn, self.key, actor or self.scope.worker, "meko.sync."+state, operation, revision)

    def _operations(self, conn):
        rows = conn.execute("SELECT operation FROM uai_persistence.meko_sync_operations WHERE " +
                            _SCOPE + " ORDER BY operation LIMIT %s",
                            (*self._binding, _MAX_EXPORTS+1)).fetchall()
        if len(rows) > _MAX_EXPORTS:
            raise AccessDenied("invalid journal capacity")
        return [self._read(conn, row[0]) for row in rows]

    @staticmethod
    def _public(row):
        return {k: v for k, v in row.items() if k != "claim_hash"}

    def stage(self, principal, review_id):
        _identifier(review_id, "review ID")
        with self._transaction(read_only=False) as conn:
            self._worker(conn, principal)
            review = self.reviews._load(conn, " AND review_id=%s", (review_id,))
            if not review or not self.reviews._authorize_in(conn, review):
                raise AccessDenied("export review unavailable")
            self._reserve(conn)
            rows = self._operations(conn)
            if any(row["state"] == "collision_retired" for row in rows):
                raise AccessDenied("datapack retired")
            for row in rows:
                if row["knowledge_id"] == review["knowledge_id"]:
                    if any(row[key] != review[key] for key in _COLUMNS):
                        raise Conflict("conflicting export binding")
                    return self._public(row)
            if len(rows) >= _MAX_EXPORTS:
                raise Conflict("export journal capacity reached")
            conn.execute("INSERT INTO uai_persistence.meko_sync_operations VALUES (" +
                         ",".join(["%s"]*11) + ")", (*self._binding, *(review[k] for k in _COLUMNS)))
            self._append(conn, review["operation"], "queued", 1)
            return self._public(self._read(conn, review["operation"]))

    def status(self, principal, operation):
        with self._transaction(read_only=True) as conn:
            self._worker(conn, principal)
            return self._public(self._read(conn, operation))

    def claim(self, principal, operation):
        """One durable claim; no upload, no bytes, no automatic reclaim."""
        if not self.scope.dispatch_enabled:
            raise AccessDenied("explicit claim opt-in required")
        with self._transaction(read_only=False) as conn:
            self._worker(conn, principal)
            row = self._read(conn, operation)
            if (row["state"] != "queued" or any(r["state"] in _BLOCKED for r in self._operations(conn))):
                raise Conflict("export claim unavailable")
            if not self.reviews._authorize_in(conn, row):
                raise AccessDenied("export review unavailable")
            token = secrets.token_hex(32)
            self._append(conn, operation, "exporting", 2, claim_hash=_hash(token.encode()))
        return token

    def _claimed(self, conn, principal, operation, claim):
        self._worker(conn, principal)
        row = self._read(conn, operation)
        if (not isinstance(claim, str) or not re.fullmatch(r"[a-f0-9]{64}", claim)
                or row["state"] != "exporting"
                or not secrets.compare_digest(row["claim_hash"], _hash(claim.encode()))):
            raise Conflict("export claim unavailable")
        return row

    def mark_uncertain(self, principal, operation, claim):
        with self._transaction(read_only=False) as conn:
            self._claimed(conn, principal, operation, claim)
            self._append(conn, operation, "uncertain", 3)

    def accept_indexed(self, principal, operation, claim, receipt):
        """Trusted positive receipt ingestion; caller is responsible for provenance."""
        with self._transaction(read_only=False) as conn:
            row = self._claimed(conn, principal, operation, claim)
            return self._accept_in(conn, row, receipt)

    def _validate_receipt(self, row, receipt):
        if (not isinstance(receipt, IndexedReceipt) or receipt.indexed is not True
                or (receipt.operation, receipt.datapack, receipt.payload_hash) !=
                (row["operation"], self.scope.datapack, row["payload_hash"])):
            raise AccessDenied("unverified indexed receipt")
        _identifier(receipt.document_id, "provider document")

    def _accept_in(self, conn, row, receipt):
        """Shared trusted receipt transition in the caller's transaction."""
        self._validate_receipt(row, receipt)
        operation = row["operation"]
        other = conn.execute("SELECT operation FROM uai_persistence.meko_sync_receipts WHERE " +
                             _SCOPE + " AND document_id=%s",
                             (*self._binding, receipt.document_id)).fetchone()
        if other:
            prior = self._read(conn, other[0])
            if prior["state"] in ("active", "quarantined"):
                self._append(conn, other[0], "collision", prior["revision"]+1)
            elif prior["state"] != "deleted":
                raise Conflict("provider collision requires review")
            conn.execute("INSERT INTO uai_persistence.meko_sync_collisions VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, operation, other[0], receipt.document_id))
            state = "collision"
        else:
            state = "active" if self.reviews._authorize_in(conn, row) else "quarantined"
            conn.execute("INSERT INTO uai_persistence.meko_sync_receipts VALUES (%s,%s,%s,%s,%s,%s,%s)",
                         (*self._binding, operation, receipt.document_id, receipt.payload_hash))
        self._append(conn, operation, state, row["revision"]+1)
        return self._public(self._read(conn, operation))

    def mapping_guard(self, config, principal):
        """Fail closed for stale reviews, unresolved claims, collisions or DB errors."""
        s = self.scope
        if (not isinstance(config, MekoConfig) or not config.enabled
                or not isinstance(principal, Principal) or principal.user_id not in config.principals
                or (config.tenant, config.project, config.namespace, config.datapack, config.endpoint)
                != (s.tenant, s.project, s.namespace, s.datapack, s.endpoint)):
            return False
        try:
            with self._transaction(read_only=True) as conn:
                key = self.reviews.authority._public_target(conn, principal)
                rows = self._operations(conn)
                if any(r["state"] in _BLOCKED for r in rows):
                    return False
                documents = set()
                for row in rows:
                    if row["state"] == "active" and self.reviews._authorize_in(conn, row):
                        self.reviews.authority._record(conn, principal, key, row["knowledge_id"])
                        documents.add(MekoDocument(row["document_id"], row["knowledge_id"], 1,
                                                   row["content_hash"], row["promotion_binding"]))
                return set(config.documents) <= documents
        except Exception:
            return False

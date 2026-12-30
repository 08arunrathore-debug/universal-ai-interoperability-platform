"""Durable, opt-in Meko export journal and trusted gateway orchestration.

No default network implementation or external entry point. A gateway must prove upload
indexing/deletion and be independently configured for the isolated datapack.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

from .content_policy import check_content
from .context_store import AccessDenied, Principal, _identifier
from .meko_provider import MekoConfig, MekoDocument, MekoUnavailable

_MAX_PAYLOAD = 64 * 1024
_MAX_EXPORTS = 100
_HASH = r"sha256:[a-f0-9]{64}"
_INTERRUPTED = ("exporting", "deleting", "reconciling")


def _hash(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _export_envelope(scope, knowledge_id, title, content, content_hash, binding):
    """Canonical immutable public export bytes shared by preview and dispatch."""
    operation = _hash(_json([scope.binding, knowledge_id, 1, title, content_hash, binding]))
    payload = _json({"operation": operation, "title": title, "content": content})
    if len(payload) > _MAX_PAYLOAD:
        raise AccessDenied("export payload exceeds budget")
    return operation, payload, content_hash, binding


@dataclass(frozen=True)
class ExportScope:
    tenant: str
    project: str
    namespace: str
    datapack: str
    endpoint: str
    worker: str
    enabled: bool = False
    isolated_datapack_approved: bool = False
    dispatch_enabled: bool = False

    def __post_init__(self):
        for value in (self.tenant, self.project, self.namespace, self.datapack, self.worker):
            _identifier(value, "trusted export scope")
        if not isinstance(self.endpoint, str):
            raise ValueError("invalid export endpoint")
        match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/mcp", self.endpoint)
        if not match or int(match[1]) > 65535:
            raise ValueError("literal loopback MCP endpoint required")
        if any(type(flag) is not bool for flag in (
            self.enabled, self.isolated_datapack_approved, self.dispatch_enabled
        )):
            raise ValueError("explicit boolean flags required")
        if (self.enabled and not self.isolated_datapack_approved) or (
            self.dispatch_enabled and not self.enabled
        ):
            raise ValueError("approved isolated datapack and explicit opt-in required")

    @property
    def binding(self):
        return _hash(_json([self.tenant, self.project, self.namespace,
                            self.datapack, self.endpoint, self.worker]))


@dataclass(frozen=True)
class IndexedReceipt:
    operation: str
    datapack: str
    document_id: str
    payload_hash: str
    indexed: bool


@dataclass(frozen=True)
class DeletedReceipt:
    operation: str
    datapack: str
    document_id: str
    deleted: bool


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meko_scope (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meko_fence_mode (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    binding TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meko_exports (
    operation TEXT PRIMARY KEY, knowledge_id TEXT NOT NULL UNIQUE,
    content_hash TEXT NOT NULL, promotion_binding TEXT NOT NULL,
    payload_hash TEXT NOT NULL, reviewer TEXT NOT NULL, review_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'queued','exporting','active','uncertain','quarantined','deleting','deleted',
        'reconciling','collision')),
    document_id TEXT UNIQUE, delete_reviewer TEXT, delete_review_id TEXT,
    revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1));
CREATE TABLE IF NOT EXISTS meko_events (
    seq INTEGER PRIMARY KEY, operation TEXT NOT NULL, state TEXT NOT NULL,
    reason TEXT NOT NULL, FOREIGN KEY(operation) REFERENCES meko_exports(operation));
CREATE TABLE IF NOT EXISTS meko_event_evidence (
    seq INTEGER PRIMARY KEY REFERENCES meko_events(seq),
    revision INTEGER NOT NULL CHECK(revision>=1),
    review_ref TEXT, previous_hash TEXT, event_hash TEXT NOT NULL);
"""


def _event_digest(binding, seq, operation, state, reason, revision, review_ref, previous_hash):
    return _hash(_json([binding, seq, operation, state, reason, revision, review_ref, previous_hash]))


def _fenced_dispatch(method):
    @wraps(method)
    async def invoke(self, *args, **kwargs):
        with self._worker_fence():
            return await method(self, *args, **kwargs)
    return invoke


class MekoSync:
    """One durable scope, no stored content or token; gateway is trusted composition.

    approve_export(scope, row) and approve_delete(scope, row) must independently
    validate the exact current egress/deletion review, including retention/holds.
    Missing/failed authority denies. Neither callback may be model-controlled.
    Gateway async upload(scope, operation, payload), reconcile(scope, operation)
    and delete(scope, operation, document_id) must return verified receipts.
    """

    def __init__(self, path, scope, store, *, approve_export, approve_delete, approve_recovery=None, gateway=None, gateway_factory=None, worker_fencing=False):
        if not isinstance(scope, ExportScope):
            raise TypeError("trusted export scope required")
        if gateway is not None and gateway_factory is not None:
            raise ValueError("choose one trusted gateway")
        if type(worker_fencing) is not bool:
            raise ValueError("explicit worker fencing boolean required")
        if worker_fencing and sys.platform != "linux":
            raise ValueError("managed worker fencing requires local Linux")
        self.scope, self._store, self._gateway = scope, store, gateway
        self._approve_export, self._approve_delete = approve_export, approve_delete
        self._approve_recovery = approve_recovery
        self._path = Path(path).absolute()
        self._fence_binding = None
        self._fence_identity = None
        # Trusted operator directory; reject symlinks and world/group-readable
        # journals. No provider data, raw content or secrets are persisted.
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        created = False
        try:
            fd = os.open(self._path, flags, 0o600)
        except FileExistsError:
            pass
        else:
            created = True
            os.close(fd)
        info = self._path.lstat()
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("journal must be an owner-only regular file")
        if worker_fencing:
            if info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise ValueError("managed journal must be owned and unaliased")
            self._fence_identity = (info.st_dev, info.st_ino)
            self._fence_binding = _hash(_json([scope.binding, *self._fence_identity]))
        with self._db() as db:
            db.executescript(_SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO meko_scope VALUES (1,?)", (scope.binding,))
            if db.execute("SELECT binding FROM meko_scope").fetchone()[0] != scope.binding:
                raise AccessDenied("journal scope mismatch")
            mode = db.execute("SELECT binding FROM meko_fence_mode WHERE singleton=1").fetchone()
            if mode is None:
                # Existing journals cannot be upgraded: their in-flight operations
                # may have been started by an unfenced worker.
                if worker_fencing and not created:
                    raise AccessDenied("managed recovery requires a fresh journal")
                db.execute("INSERT INTO meko_fence_mode VALUES (1,?)", (self._fence_binding or "legacy",))
            elif mode["binding"] != (self._fence_binding or "legacy"):
                raise AccessDenied("journal worker fence mode or identity mismatch")
        if gateway_factory is not None:
            self._gateway = gateway_factory(self)

    def _check_fence_file(self, info):
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_uid != os.geteuid() or info.st_nlink != 1
                or (info.st_dev, info.st_ino) != self._fence_identity):
            raise AccessDenied("managed journal identity changed")

    @contextmanager
    def _worker_fence(self, *, require=False):
        """Nonblocking Linux flock on the pinned journal inode, not a remote fence.

        Every managed dispatch holds the lock from before its claim until its
        coroutine exits, including cancellation. Never infer provider completion.
        """
        if self._fence_binding is None:
            if require:
                raise AccessDenied("managed worker fencing required")
            yield None
            return
        import fcntl
        fd = None
        try:
            try:
                fd = os.open(self._path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
                self._check_fence_file(os.fstat(fd))
                self._check_fence_file(self._path.lstat())
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self._check_fence_file(self._path.lstat())
            except BlockingIOError:
                raise MekoUnavailable("managed worker is still active") from None
            except OSError:
                raise MekoUnavailable("managed worker fence unavailable") from None
            yield self._fence_binding
        finally:
            # Closing the descriptor releases the lock, including on exception.
            if fd is not None:
                os.close(fd)

    @contextmanager
    def _db(self):
        if self._fence_identity is not None:
            try:
                self._check_fence_file(self._path.lstat())
            except OSError:
                raise MekoUnavailable("managed journal unavailable") from None
        db = sqlite3.connect(self._path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _gate(self, *, dispatch=False):
        if not self.scope.enabled or (dispatch and (
            not self.scope.dispatch_enabled or self._gateway is None
        )):
            raise MekoUnavailable("Meko synchronization disabled")

    @staticmethod
    def _event(db, operation, state, reason, *, review_ref=None):
        # Evidence lands in the same transaction as the journal transition.
        row = db.execute("SELECT revision,review_id,delete_review_id FROM meko_exports WHERE operation=?",
                         (operation,)).fetchone()
        if reason == "reviewed_export":
            review_ref = row["review_id"]
        elif reason == "reviewed_deletion":
            review_ref = row["delete_review_id"]
        cursor = db.execute("INSERT INTO meko_events(operation,state,reason) VALUES (?,?,?)",
                            (operation, state, reason))
        seq = cursor.lastrowid
        previous = db.execute("SELECT event_hash FROM meko_event_evidence WHERE seq=?", (seq-1,)).fetchone()
        previous_hash = previous["event_hash"] if previous else None
        binding = db.execute("SELECT binding FROM meko_fence_mode").fetchone()["binding"]
        digest = _event_digest(binding, seq, operation, state, reason, row["revision"], review_ref, previous_hash)
        db.execute("INSERT INTO meko_event_evidence VALUES (?,?,?,?,?)",
                   (seq, row["revision"], review_ref, previous_hash, digest))

    @staticmethod
    def _read(db, operation):
        row = db.execute("SELECT * FROM meko_exports WHERE operation=?", (operation,)).fetchone()
        if row is None:
            raise AccessDenied("export unavailable")
        return dict(row)

    def status(self, operation):
        with self._db() as db:
            return self._read(db, operation)

    def _transition(self, operation, expected, state, reason, *, document_id=None, revision=None, review_ref=None):
        with self._db() as db:
            row = self._read(db, operation)
            if row["state"] not in expected or (revision is not None and row["revision"] != revision):
                raise MekoUnavailable("export state changed")
            if document_id is not None:
                other = db.execute("SELECT operation FROM meko_exports WHERE document_id=? AND operation<>?",
                                   (document_id, operation)).fetchone()
                if other:
                    # Do not delete or disclose an ambiguously owned document.
                    db.execute("UPDATE meko_exports SET state='collision',revision=revision+1 WHERE operation=?", (other[0],))
                    self._event(db, other[0], "collision", "provider_id_collision")
                    state, reason, document_id = "collision", "provider_id_collision", None
            db.execute("UPDATE meko_exports SET state=?,document_id=COALESCE(?,document_id),revision=revision+1 WHERE operation=?",
                       (state, document_id, operation))
            self._event(db, operation, state, reason, review_ref=review_ref)
            return self._read(db, operation)

    def _native(self, knowledge_id):
        try:
            _identifier(knowledge_id, "promotion")
            s = self.scope
            record = self._store.get(Principal(s.tenant, s.worker), s.project, s.namespace, knowledge_id)
            if (record.get("namespace_id") != s.namespace
                or record.get("knowledge_id") != knowledge_id
                or record.get("classification") != "public"
                or record.get("author") != "approved-promotion"
                or type(record.get("version")) is not int or record["version"] != 1):
                raise AccessDenied("not an approved public promotion")
            title, content = record["title"], record["content"]
            if not isinstance(title, str) or not isinstance(content, str):
                raise AccessDenied("invalid native content")
            check_content(title, content, personal_data=True)
            content_hash, binding = record["content_hash"], record["promotion_binding"]
            if content_hash != _hash(content.encode()) or not re.fullmatch(_HASH, binding):
                raise AccessDenied("invalid promotion binding")
            return title, content, content_hash, binding
        except Exception:
            raise AccessDenied("approved export unavailable") from None

    def _envelope(self, knowledge_id):
        title, content, content_hash, binding = self._native(knowledge_id)
        # Opaque operation and public approved content only.
        return _export_envelope(self.scope, knowledge_id, title, content, content_hash, binding)

    def _approved(self, callback, row):
        try:
            if callback(self.scope, dict(row)) is True:
                return
        except Exception:
            pass
        raise AccessDenied("export review unavailable")

    def stage(self, knowledge_id, *, reviewer, review_id):
        self._gate()
        for value in (reviewer, review_id):
            _identifier(value, "egress review")
        if reviewer == self.scope.worker:
            raise AccessDenied("independent export review required")
        operation, payload, digest, binding = self._envelope(knowledge_id)
        row = {
            "operation": operation, "knowledge_id": knowledge_id, "content_hash": digest,
            "promotion_binding": binding, "payload_hash": _hash(payload),
            "reviewer": reviewer, "review_id": review_id,
        }
        self._approved(self._approve_export, row)
        with self._db() as db:
            existing = db.execute("SELECT * FROM meko_exports WHERE knowledge_id=?", (knowledge_id,)).fetchone()
            if existing:
                if any(existing[key] != value for key, value in row.items()):
                    raise AccessDenied("conflicting export binding")
                return dict(existing)
            if db.execute("SELECT COUNT(*) FROM meko_exports").fetchone()[0] >= _MAX_EXPORTS:
                raise MekoUnavailable("export journal capacity reached")
            db.execute("""INSERT INTO meko_exports(operation,knowledge_id,content_hash,promotion_binding,
                        payload_hash,reviewer,review_id,state) VALUES (?,?,?,?,?,?,?,'queued')""",
                       tuple(row[key] for key in ("operation","knowledge_id","content_hash","promotion_binding",
                                                  "payload_hash","reviewer","review_id")))
            self._event(db, operation, "queued", "reviewed_export")
            return self._read(db, operation)

    def _recheck(self, row):
        operation, payload, digest, binding = self._envelope(row["knowledge_id"])
        if (operation, _hash(payload), digest, binding) != (
            row["operation"], row["payload_hash"], row["content_hash"], row["promotion_binding"]
        ):
            raise AccessDenied("approved export changed")
        self._approved(self._approve_export, row)
        return payload

    def _accept_indexed(self, row, receipt, expected):
        if not isinstance(receipt, IndexedReceipt) or (
            receipt.operation, receipt.datapack, receipt.payload_hash, receipt.indexed
        ) != (row["operation"], self.scope.datapack, row["payload_hash"], True) or receipt.indexed is not True:
            raise MekoUnavailable("unverified indexed receipt")
        _identifier(receipt.document_id, "provider document")
        try:
            self._recheck(row)
        except AccessDenied:
            state, reason = "quarantined", "authorization_changed"
        else:
            state, reason = "active", "verified_indexed"
        return self._transition(row["operation"], expected, state, reason,
                                document_id=receipt.document_id, revision=row["revision"])

    @_fenced_dispatch
    async def export(self, operation):
        """Exactly one local claim; remote uncertainty never triggers blind retry."""
        self._gate(dispatch=True)
        row = self._transition(operation, ("queued",), "exporting", "claimed")
        try:
            payload = self._recheck(row)
        except AccessDenied:
            return self._transition(operation, ("exporting",), "quarantined", "authorization_changed", revision=row["revision"])
        try:
            receipt = await self._gateway.upload(self.scope, operation, payload)
            return self._accept_indexed(row, receipt, ("exporting",))
        except Exception:
            self._transition(operation, ("exporting",), "uncertain", "upload_unverified", revision=row["revision"])
            raise MekoUnavailable("Meko upload requires reconciliation") from None
        # Cancellation/crash leaves the durable exporting state (not readable or retryable).

    def recover_interrupted(self, operation, *, reviewer, review_id):
        """Trusted recovery approval must establish that the former worker stopped."""
        self._gate()
        for value in (reviewer, review_id):
            _identifier(value, "recovery review")
        if reviewer == self.scope.worker:
            raise AccessDenied("independent recovery review required")
        with self._worker_fence() as binding:
            row = self.status(operation)
            row.update(recovery_reviewer=reviewer, recovery_review_id=review_id)
            if binding is not None:
                row["worker_fence_binding"] = binding
            self._approved(self._approve_recovery, row)
            return self._transition(operation, _INTERRUPTED, "uncertain",
                                    "interrupted_worker_reviewed", revision=row["revision"], review_ref=review_id)

    @_fenced_dispatch
    async def reconcile_export(self, operation):
        """Only verified positive indexing evidence can resolve an uncertain upload."""
        self._gate(dispatch=True)
        row = self.status(operation)
        if row["document_id"] is not None or row["delete_review_id"] is not None:
            raise MekoUnavailable("manual reconciliation required")
        row = self._transition(operation, ("uncertain",), "reconciling", "reconcile_requested", revision=row["revision"])
        try:
            receipt = await self._gateway.reconcile(self.scope, operation)
            return self._accept_indexed(row, receipt, ("reconciling",))
        except Exception:
            self._transition(operation, ("reconciling",), "uncertain", "reconcile_unverified", revision=row["revision"])
            raise MekoUnavailable("Meko reconciliation unverified") from None

    @_fenced_dispatch
    async def reconcile_delete(self, operation):
        """Check deletion evidence without retrying a provider deletion."""
        self._gate(dispatch=True)
        row = self.status(operation)
        if not row["document_id"] or not row["delete_review_id"]:
            raise MekoUnavailable("reviewed deletion required")
        row = self._transition(operation, ("uncertain",), "reconciling", "delete_reconcile_requested", revision=row["revision"])
        try:
            receipt = await self._gateway.reconcile_delete(self.scope, operation, row["document_id"])
            if not isinstance(receipt, DeletedReceipt) or (
                receipt.operation, receipt.datapack, receipt.document_id
            ) != (operation, self.scope.datapack, row["document_id"]) or receipt.deleted is not True:
                raise MekoUnavailable("unverified deletion")
            return self._transition(operation, ("reconciling",), "deleted", "verified_deleted", revision=row["revision"])
        except Exception:
            self._transition(operation, ("reconciling",), "uncertain", "delete_reconcile_unverified", revision=row["revision"])
            raise MekoUnavailable("Meko deletion reconciliation unverified") from None

    def active_documents(self):
        self._gate()
        with self._db() as db:
            rows = [dict(row) for row in db.execute("SELECT * FROM meko_exports WHERE state='active'")]
        documents = []
        for row in rows:
            try:
                self._recheck(row)
            except AccessDenied:
                self._transition(row["operation"], ("active",), "quarantined", "authorization_changed", revision=row["revision"])
                continue
            # Recheck current journal state after native review.
            current = self.status(row["operation"])
            if current["state"] == "active" and current["revision"] == row["revision"]:
                documents.append(MekoDocument(row["document_id"], row["knowledge_id"], 1,
                                              row["content_hash"], row["promotion_binding"]))
        return tuple(documents)

    def mapping_guard(self, config, principal):
        """Inject into the read adapter to reject stale mapping snapshots."""
        s = self.scope
        if not isinstance(config, MekoConfig) or (
            config.tenant, config.project, config.namespace, config.datapack, config.endpoint
        ) != (s.tenant, s.project, s.namespace, s.datapack, s.endpoint):
            return False
        return set(config.documents) <= set(self.active_documents())

    def quarantine(self, operation):
        self._gate()
        return self._transition(operation, ("active", "queued"), "quarantined", "operator_quarantine")

    @_fenced_dispatch
    async def delete(self, operation, *, reviewer, review_id):
        """Only confirmed isolated document, fresh independent delete/hold authority."""
        self._gate(dispatch=True)
        for value in (reviewer, review_id):
            _identifier(value, "deletion review")
        if reviewer == self.scope.worker:
            raise AccessDenied("independent deletion review required")
        with self._db() as db:
            row = self._read(db, operation)
            if row["state"] != "quarantined" or not row["document_id"]:
                raise MekoUnavailable("verified quarantined document required")
            row.update(delete_reviewer=reviewer, delete_review_id=review_id)
            self._approved(self._approve_delete, row)
            db.execute("""UPDATE meko_exports SET state='deleting',delete_reviewer=?,delete_review_id=?,revision=revision+1
                          WHERE operation=?""", (reviewer, review_id, operation))
            self._event(db, operation, "deleting", "reviewed_deletion")
            row = self._read(db, operation)
        try:
            self._approved(self._approve_delete, row)
            receipt = await self._gateway.delete(self.scope, operation, row["document_id"])
            if not isinstance(receipt, DeletedReceipt) or (
                receipt.operation, receipt.datapack, receipt.document_id
            ) != (operation, self.scope.datapack, row["document_id"]) or receipt.deleted is not True:
                raise MekoUnavailable("unverified deletion")
            return self._transition(operation, ("deleting",), "deleted", "verified_deleted", revision=row["revision"])
        except Exception:
            self._transition(operation, ("deleting",), "uncertain", "deletion_unverified", revision=row["revision"])
            raise MekoUnavailable("Meko deletion requires reconciliation") from None

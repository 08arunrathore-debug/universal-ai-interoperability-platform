"""Local SQLite artifact prototype using the context store's trusted identity boundary.

A caller must authenticate a Principal before invoking this module. Project
provisioning and SQLite access are trusted administrative operations. Artifacts
are kept as bounded SQLite BLOBs, never written to paths supplied by callers.
This prototype does not provide encryption, malware scanning, or production DLP.
"""

from datetime import datetime, timezone
import hashlib
from uuid import uuid4

from .context_store import ContextStore, NotFound, _identifier, _text, _verify_content
from .content_policy import check_content


MAX_ARTIFACT_BYTES = 1024 * 1024


class ArtifactStore:
    """Store immutable artifacts with per-operation project membership checks.

    Accepts a trusted ContextStore backed by the same SQLite database that owns
    project memberships. Revocations affect the next transaction; a transaction
    already in progress can finish using its existing SQLite snapshot.
    """

    def __init__(self, context_store):
        if not isinstance(context_store, ContextStore):
            raise TypeError("context_store must be a ContextStore")
        self._contexts = context_store
        with self._contexts._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS artifacts (
                tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, artifact_id TEXT NOT NULL,
                author TEXT NOT NULL, title TEXT NOT NULL, content BLOB NOT NULL,
                content_hash TEXT NOT NULL, created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, project_id, artifact_id),
                FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
            )""")

    def publish(self, principal, project_id, title, content):
        """Publish nonempty bytes up to one MiB; only project writers may publish.

        ID, author, hash and timestamp are derived by the store. Title is display
        metadata only and is never interpreted as a path.
        """
        _text(title, "title", 4096)
        if not isinstance(content, bytes) or not 1 <= len(content) <= MAX_ARTIFACT_BYTES:
            raise ValueError("content must be nonempty bytes of at most 1048576 bytes")
        with self._contexts._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self._contexts._authorize(db, principal, project_id, write=True,operation='artifact.write')
            self._contexts._check_content(db,principal,project_id,title,content)
            artifact = {
                "tenant_id": principal.tenant_id,
                "project_id": project_id,
                "artifact_id": str(uuid4()),
                "author": principal.user_id,
                "title": title,
                "content": content,
                "content_hash": "sha256:" + hashlib.sha256(content).hexdigest(),
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            db.execute("""INSERT INTO artifacts
                (tenant_id, project_id, artifact_id, author, title, content, content_hash, created_at)
                VALUES (:tenant_id, :project_id, :artifact_id, :author, :title, :content, :content_hash, :created_at)""",
                artifact)
            self._contexts._audit(db, principal, project_id, "artifact.publish", artifact["artifact_id"])
            return artifact

    def get(self, principal, project_id, artifact_id):
        """Get an artifact if the caller still has membership in its project."""
        _identifier(artifact_id, "artifact_id")
        with self._contexts._connect() as db:
            db.execute("BEGIN")
            self._contexts._authorize(db, principal, project_id,operation='artifact.read')
            from .document_policy import enforce
            enforce(db, principal, project_id, 'artifact', artifact_id)
            row = db.execute("""SELECT * FROM artifacts
                WHERE tenant_id=? AND project_id=? AND artifact_id=?""",
                (principal.tenant_id, project_id, artifact_id)).fetchone()
            if row is None:
                raise NotFound("artifact not found")
            result = dict(row)
            _verify_content(result["content"], result["content_hash"], expected_type=bytes)
            return result

    def list(self, principal, project_id, *, limit=50, cursor=None):
        """List project artifact metadata in pages, newest first.

        The opaque cursor is the last artifact ID of the preceding page; it is
        scoped to the authorized project. Contents are never returned here.
        Pages are not a snapshot: newly published artifacts may be missed until
        pagination restarts.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if cursor is not None:
            _identifier(cursor, "cursor")
        with self._contexts._connect() as db:
            db.execute("BEGIN")
            self._contexts._authorize(db, principal, project_id,operation='artifact.read')
            args = [principal.tenant_id, project_id]
            predicate = ""
            if cursor is not None:
                anchor = db.execute("""SELECT created_at FROM artifacts
                    WHERE tenant_id=? AND project_id=? AND artifact_id=? AND document_visible('artifact',tenant_id,project_id,artifact_id)""",
                    (*args, cursor)).fetchone()
                if anchor is None:
                    raise ValueError("invalid cursor")
                predicate = " AND (created_at < ? OR (created_at = ? AND artifact_id < ?))"
                args.extend((anchor["created_at"], anchor["created_at"], cursor))
            args.append(limit + 1)
            rows = db.execute("""SELECT tenant_id, project_id, artifact_id, author, title,
                    content_hash, created_at FROM artifacts WHERE tenant_id=? AND project_id=? AND document_visible('artifact',tenant_id,project_id,artifact_id)"""
                + predicate + " ORDER BY created_at DESC, artifact_id DESC LIMIT ?", args).fetchall()
            items = [dict(row) for row in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["artifact_id"] if len(rows) > limit else None}

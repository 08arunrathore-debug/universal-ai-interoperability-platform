"""Immutable project handoffs for the local trusted-caller SQLite prototype.

This is not an authentication service. Principals must come from a trusted caller;
provisioning and SQLite file access are administrative. Shared project membership
is the only access policy here. This does not provide external transport, encryption,
production identity, or safeguards against untrusted instructions in handoff content.
"""

from datetime import datetime, timezone
from uuid import uuid4
from .content_policy import check_content

from .context_store import ContextStore, NotFound, _identifier, _text


class HandoffStore:
    """Persist bounded structured handoffs and exact context revision references."""

    def __init__(self, context_store):
        if not isinstance(context_store, ContextStore):
            raise TypeError("context_store must be a ContextStore")
        self.context_store = context_store
        with context_store._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS handoffs (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, handoff_id TEXT NOT NULL,
                    author TEXT NOT NULL, summary TEXT NOT NULL, instructions TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, handoff_id),
                    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
                );
                CREATE TABLE IF NOT EXISTS handoff_context_refs (
                    tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, handoff_id TEXT NOT NULL,
                    position INTEGER NOT NULL, context_id TEXT NOT NULL, version INTEGER NOT NULL,
                    PRIMARY KEY (tenant_id, project_id, handoff_id, position),
                    UNIQUE (tenant_id, project_id, handoff_id, context_id, version),
                    FOREIGN KEY (tenant_id, project_id, handoff_id)
                        REFERENCES handoffs(tenant_id, project_id, handoff_id),
                    FOREIGN KEY (tenant_id, project_id, context_id, version)
                        REFERENCES context_revisions(tenant_id, project_id, context_id, version)
                );
            """)

    def create(self, principal, project_id, summary, instructions, context_refs):
        """Create a handoff as a writer, referencing existing immutable revisions.

        context_refs is a list of {context_id, version} dictionaries, at most 100.
        The author, project scope, identifier and timestamp are server-derived.
        """
        _text(summary, "summary", 4096)
        _text(instructions, "instructions", 65536)
        if not isinstance(context_refs, list) or len(context_refs) > 100:
            raise ValueError("context_refs must be a list of at most 100 references")
        refs = []
        for ref in context_refs:
            if not isinstance(ref, dict) or set(ref) != {"context_id", "version"}:
                raise ValueError("each reference must contain only context_id and version")
            _identifier(ref["context_id"], "context_id")
            version = ref["version"]
            if isinstance(version, bool) or not isinstance(version, int) or not 1 <= version < 2**63:
                raise ValueError("version must be between 1 and 2**63 - 1")
            refs.append((ref["context_id"], version))
        if len(refs) != len(set(refs)):
            raise ValueError("duplicate context references")
        with self.context_store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.context_store._authorize(db, principal, project_id, write=True,operation='handoff.write')
            self.context_store._check_content(db,principal,project_id,summary,instructions)
            tenant = principal.tenant_id
            from .document_policy import enforce
            for context_id, version in refs:
                enforce(db, principal, project_id, 'context', context_id)
                exists = db.execute("""SELECT 1 FROM context_revisions
                    WHERE tenant_id=? AND project_id=? AND context_id=? AND version=?""",
                    (tenant, project_id, context_id, version)).fetchone()
                if not exists:
                    raise NotFound("context revision not found")
            handoff_id = str(uuid4())
            created_at = datetime.now(timezone.utc).isoformat()
            db.execute("INSERT INTO handoffs VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (tenant, project_id, handoff_id, principal.user_id, summary, instructions, created_at))
            db.executemany("INSERT INTO handoff_context_refs VALUES (?, ?, ?, ?, ?, ?)",
                           [(tenant, project_id, handoff_id, i, context_id, version)
                            for i, (context_id, version) in enumerate(refs)])
            self.context_store._audit(db, principal, project_id, "handoff.create", handoff_id)
            return {"tenant_id": tenant, "project_id": project_id, "handoff_id": handoff_id,
                    "author": principal.user_id, "summary": summary, "instructions": instructions,
                    "created_at": created_at,
                    "context_refs": [{"context_id": context_id, "version": version}
                                     for context_id, version in refs]}

    def get(self, principal, project_id, handoff_id):
        """Retrieve a handoff after checking current project membership."""
        _identifier(handoff_id, "handoff_id")
        with self.context_store._connect() as db:
            db.execute("BEGIN")
            self.context_store._authorize(db, principal, project_id,operation='handoff.read')
            from .document_policy import enforce
            enforce(db, principal, project_id, 'handoff', handoff_id)
            row = db.execute("""SELECT * FROM handoffs
                WHERE tenant_id=? AND project_id=? AND handoff_id=?""",
                (principal.tenant_id, project_id, handoff_id)).fetchone()
            if row is None:
                raise NotFound("handoff not found")
            refs = db.execute("""SELECT context_id, version FROM handoff_context_refs
                WHERE tenant_id=? AND project_id=? AND handoff_id=? ORDER BY position""",
                (principal.tenant_id, project_id, handoff_id)).fetchall()
            result = dict(row)
            result["context_refs"] = [dict(ref) for ref in refs]
            return result

    def list(self, principal, project_id, *, limit=50, cursor=None):
        """List project handoff metadata in pages, newest first.

        The opaque cursor is the last handoff ID of the preceding page; it is
        scoped to the authorized project. Instructions and references are omitted.
        Pages are not a snapshot: newly created handoffs may be missed until
        pagination restarts.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        if cursor is not None:
            _identifier(cursor, "cursor")
        with self.context_store._connect() as db:
            db.execute("BEGIN")
            self.context_store._authorize(db, principal, project_id,operation='handoff.read')
            args = [principal.tenant_id, project_id]
            predicate = ""
            if cursor is not None:
                anchor = db.execute("""SELECT created_at FROM handoffs
                    WHERE tenant_id=? AND project_id=? AND handoff_id=? AND document_visible('handoff',tenant_id,project_id,handoff_id)""",
                    (*args, cursor)).fetchone()
                if anchor is None:
                    raise ValueError("invalid cursor")
                predicate = " AND (created_at < ? OR (created_at = ? AND handoff_id < ?))"
                args.extend((anchor["created_at"], anchor["created_at"], cursor))
            args.append(limit + 1)
            rows = db.execute("""SELECT tenant_id, project_id, handoff_id, author, summary,
                    created_at FROM handoffs WHERE tenant_id=? AND project_id=? AND document_visible('handoff',tenant_id,project_id,handoff_id)"""
                + predicate + " ORDER BY created_at DESC, handoff_id DESC LIMIT ?", args).fetchall()
            items = [dict(row) for row in rows[:limit]]
            return {"items": items, "next_cursor": items[-1]["handoff_id"] if len(rows) > limit else None}

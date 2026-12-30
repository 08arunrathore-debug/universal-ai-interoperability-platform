"""Trusted local, metadata-only import of managed Meko journal lifecycle events.

The journal and native database are independent SQLite transactions: journal
evidence is durable first, native mirror plus audit writes are atomic second.
No provider calls, public interface, automatic review, or distributed claims.
"""
import re

from .context_store import AccessDenied, Conflict
from .meko_review import NativeMekoReview
from .meko_sync import MekoSync, _event_digest, _hash, _json, _HASH


_SCHEMA = """
CREATE TABLE IF NOT EXISTS meko_lifecycle_audit_mirror (
    scope_binding TEXT NOT NULL,
    journal_binding TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK(seq>=1),
    operation TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>=1),
    state TEXT NOT NULL,
    reason TEXT NOT NULL,
    review_hash TEXT,
    event_hash TEXT NOT NULL,
    PRIMARY KEY(scope_binding,journal_binding,seq),
    UNIQUE(scope_binding,journal_binding,operation,revision)
)
"""

# Every event is restricted to a fixed state/reason vocabulary. Collision can
# quarantine an existing owner in any state (including an existing collision).
_RULES = {
    "reviewed_export": ("queued", (None,)),
    "claimed": ("exporting", ("queued",)),
    "reviewed_deletion": ("deleting", ("quarantined",)),
    "verified_indexed": ("active", ("exporting", "reconciling")),
    "authorization_changed": ("quarantined", ("queued", "exporting", "reconciling", "active")),
    "upload_unverified": ("uncertain", ("exporting",)),
    "interrupted_worker_reviewed": ("uncertain", ("exporting", "deleting", "reconciling")),
    "reconcile_requested": ("reconciling", ("uncertain",)),
    "reconcile_unverified": ("uncertain", ("reconciling",)),
    "delete_reconcile_requested": ("reconciling", ("uncertain",)),
    "verified_deleted": ("deleted", ("deleting", "reconciling")),
    "delete_reconcile_unverified": ("uncertain", ("reconciling",)),
    "operator_quarantine": ("quarantined", ("active", "queued")),
    "deletion_unverified": ("uncertain", ("deleting",)),
    "provider_id_collision": ("collision", ("queued", "exporting", "active", "uncertain",
                                             "quarantined", "deleting", "deleted", "reconciling", "collision")),
}
_REVIEWS = {"reviewed_export": "export", "reviewed_deletion": "delete",
            "interrupted_worker_reviewed": "recovery"}


class MekoLifecycleAudit:
    """Operator-controlled, bounded catch-up; imports only managed journal events."""

    def __init__(self, review, sync):
        if (not isinstance(review, NativeMekoReview) or not isinstance(sync, MekoSync)
                or review.scope != sync.scope or review.kb is not sync._store
                or sync._fence_binding is None):
            raise AccessDenied("trusted managed journal and matching native review required")
        self.review, self.sync = review, sync
        self.kb = review.kb
        self.scope = sync.scope
        self.key = (self.scope.binding, sync._fence_binding)
        with self.kb.store._connect() as db:
            db.execute(_SCHEMA)

    def _cursor(self, db):
        last = db.execute("""SELECT seq,event_hash FROM meko_lifecycle_audit_mirror
            WHERE scope_binding=? AND journal_binding=? ORDER BY seq DESC LIMIT 1""", self.key).fetchone()
        return (last["seq"], last["event_hash"]) if last else (0, None)

    def _snapshot(self, last, digest, limit):
        with self.sync._db() as db:
            if last:
                anchor = db.execute("""SELECT e.*,v.revision,v.review_ref,v.previous_hash,v.event_hash
                    FROM meko_events e LEFT JOIN meko_event_evidence v USING(seq) WHERE e.seq=?""",
                    (last,)).fetchone()
                if (not anchor or anchor["event_hash"] != digest
                        or self._digest(anchor) != digest):
                    raise Conflict("journal audit anchor changed")
            return [dict(r) for r in db.execute("""SELECT e.*,v.revision,v.review_ref,v.previous_hash,v.event_hash
                FROM meko_events e LEFT JOIN meko_event_evidence v USING(seq)
                WHERE e.seq>? ORDER BY e.seq LIMIT ?""", (last, limit+1))]

    def _digest(self, event):
        return _event_digest(self.key[1], event["seq"], event["operation"], event["state"],
                             event["reason"], event["revision"], event["review_ref"], event["previous_hash"])

    def _verify_review(self, db, event):
        kind = _REVIEWS.get(event["reason"])
        ref = event["review_ref"]
        if kind is None:
            if ref is not None:
                raise Conflict("unexpected review evidence")
            return
        if not isinstance(ref, str) or not ref:
            raise Conflict("missing native review evidence")
        if kind == "recovery":
            row = db.execute("""SELECT 1 FROM meko_native_recovery_reviews
                WHERE review_id=? AND scope_binding=?""", (ref, self.key[0])).fetchone()
        else:
            row = db.execute("""SELECT 1 FROM meko_native_reviews
                WHERE review_id=? AND scope_binding=? AND kind=?""", (ref, self.key[0], kind)).fetchone()
        # Historical approvals can be revoked now: that does not erase history.
        if row is None:
            raise Conflict("native review evidence unavailable")

    def _import(self, db, principal, event, seq, digest):
        if (event["seq"] != seq+1 or event["previous_hash"] != digest
                or type(event["revision"]) is not int or event["revision"] < 1
                or not isinstance(event["operation"], str) or not re.fullmatch(_HASH, event["operation"])
                or not isinstance(event["event_hash"], str) or event["event_hash"] != self._digest(event)):
            raise Conflict("journal lifecycle evidence missing or changed")
        prior = db.execute("""SELECT state,revision FROM meko_lifecycle_audit_mirror
            WHERE scope_binding=? AND journal_binding=? AND operation=? ORDER BY revision DESC LIMIT 1""",
            (*self.key, event["operation"])).fetchone()
        state, revision = (prior["state"], prior["revision"]) if prior else (None, 0)
        rule = _RULES.get(event["reason"])
        if (not rule or event["state"] != rule[0] or state not in rule[1]
                or event["revision"] != revision+1):
            raise Conflict("journal lifecycle sequence invalid")
        self._verify_review(db, event)
        review_hash = _hash(_json([event["review_ref"]])) if event["review_ref"] else None
        db.execute("INSERT INTO meko_lifecycle_audit_mirror VALUES (?,?,?,?,?,?,?,?,?)",
                   (*self.key, event["seq"], event["operation"], event["revision"],
                    event["state"], event["reason"], review_hash, event["event_hash"]))
        # The native actor is the authenticated importer, not an inferred remote worker.
        self.kb._audit(db, self.review.key, principal.user_id, "meko.lifecycle.import."+event["reason"],
                       event["operation"], event["revision"])
        return event["seq"], event["event_hash"]

    def import_batch(self, principal, *, limit=50):
        """Re-authorize a native human; retry-safe native audit catch-up, no egress."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("audit batch limit must be 1..100")
        # Reject unauthorized callers before exposing journal availability.
        with self.kb.store._connect() as db:
            db.execute("BEGIN")
            self.review._reviewer(db, principal)
        # Never acquire the journal fence/transaction while holding a native write transaction.
        with self.sync._worker_fence(require=True):
            with self.kb.store._connect() as db:
                db.execute("BEGIN")
                self.review._reviewer(db, principal)
                cursor = self._cursor(db)
            events = self._snapshot(*cursor, limit)
            with self.kb.store._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                self.review._reviewer(db, principal)
                if self._cursor(db) != cursor:
                    raise Conflict("native audit checkpoint changed")
                seq, digest = cursor
                for event in events[:limit]:
                    seq, digest = self._import(db, principal, event, seq, digest)
                return {"imported": min(len(events), limit), "last_seq": seq, "remaining": len(events)>limit}

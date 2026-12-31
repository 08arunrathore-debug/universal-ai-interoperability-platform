"""Opt-in, locally delegated scheduled Meko quarantine; never dispatch or approve."""
import math
import sqlite3
import time
from threading import Event
from collections import Counter
from uuid import uuid4

from .context_store import AccessDenied, Conflict, Principal, _identifier
from .meko_provider import MekoUnavailable
from .meko_retention import MekoRetentionSweep


_GRANTS = """
CREATE TABLE IF NOT EXISTS meko_maintenance_grants (
    scope_binding TEXT NOT NULL, journal_binding TEXT NOT NULL,
    grant_id TEXT NOT NULL, service_id TEXT NOT NULL, reviewer TEXT NOT NULL,
    approver_revision INTEGER NOT NULL, service_grant_revision INTEGER NOT NULL,
    reviewer_grant_revision INTEGER NOT NULL, namespace_revision INTEGER NOT NULL,
    expires_at REAL NOT NULL, interval_seconds INTEGER NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)), revision INTEGER NOT NULL CHECK(revision>=1),
    PRIMARY KEY(scope_binding,journal_binding)
)
"""
_CHECKPOINT = """
CREATE TABLE IF NOT EXISTS meko_maintenance_checkpoint (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    grant_id TEXT NOT NULL, grant_revision INTEGER NOT NULL,
    completed_at REAL NOT NULL, checked INTEGER NOT NULL, quarantined INTEGER NOT NULL
)
"""


class MekoMaintenance:
    """Trusted local composition. An independent human grants only quarantine maintenance.

    The service principal is established by the operator, never by untrusted
    request data. There are deliberately no HTTP or MCP routes in this module.
    """

    def __init__(self, review, sync):
        self.sweep = MekoRetentionSweep(review, sync)
        self.review, self.sync = review, sync
        self.key = (sync.scope.binding, sync._fence_binding)
        with review.kb.store._connect() as db:
            db.execute(_GRANTS)

    def _service(self, db, principal):
        scope = self.sync.scope
        if (not isinstance(principal, Principal) or principal.tenant_id != scope.tenant
                or principal.user_id == scope.worker):
            raise AccessDenied("dedicated maintenance service required")
        kb = self.review.kb
        key, ns = kb._authorize(db, principal, scope.project, scope.namespace)
        kb.store._authorize(db, principal, scope.project, operation="meko.maintenance")
        if (ns["kind"] != "shared" or ns["classification"] != 0
                or kb._subject(db, scope.tenant, scope.project, principal.user_id)["subject_type"] != "service"):
            raise AccessDenied("dedicated maintenance service required")
        return self._grant_revision(db, principal.user_id), ns["revision"]

    def _grant_revision(self, db, user):
        row = db.execute("""SELECT revision FROM knowledge_grants WHERE tenant_id=? AND project_id=?
            AND namespace_id=? AND principal_id=? AND role IS NOT NULL""",
                         (*self.review.key, user)).fetchone()
        if row is None:
            raise AccessDenied("maintenance namespace grant unavailable")
        return row["revision"]

    def _record(self, db):
        return db.execute("""SELECT * FROM meko_maintenance_grants
            WHERE scope_binding=? AND journal_binding=?""", self.key).fetchone()

    @staticmethod
    def _now():
        value = time.time()
        if not math.isfinite(value) or value <= 0:
            raise MekoUnavailable("maintenance clock unavailable")
        return value

    def delegate(self, principal, service_id, *, interval_seconds, ttl_seconds, expected_revision, consent):
        """Explicit, time-limited local human delegation; no grants are provisioned."""
        _identifier(service_id, "maintenance service")
        if (type(interval_seconds) is not int or not 60 <= interval_seconds <= 3600
                or type(ttl_seconds) is not int or not interval_seconds <= ttl_seconds <= 86400
                or type(expected_revision) is not int or expected_revision < 0):
            raise ValueError("invalid maintenance interval, TTL or revision")
        if consent is not True:
            raise AccessDenied("explicit maintenance consent required")
        with self.review.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            approver = self.review._reviewer(db, principal)
            service_rev, ns_rev = self._service(db, Principal(self.sync.scope.tenant, service_id))
            reviewer_rev = self._grant_revision(db, principal.user_id)
            current = self._record(db)
            if (current["revision"] if current else 0) != expected_revision:
                raise Conflict("maintenance delegation changed")
            grant_id = current["grant_id"] if current else str(uuid4())
            expiry = self._now() + ttl_seconds
            revision = expected_revision+1
            db.execute("""INSERT INTO meko_maintenance_grants VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)
                ON CONFLICT(scope_binding,journal_binding) DO UPDATE SET
                service_id=excluded.service_id,reviewer=excluded.reviewer,
                approver_revision=excluded.approver_revision,service_grant_revision=excluded.service_grant_revision,
                reviewer_grant_revision=excluded.reviewer_grant_revision,namespace_revision=excluded.namespace_revision,
                expires_at=excluded.expires_at,interval_seconds=excluded.interval_seconds,active=1,
                revision=excluded.revision""",
                       (*self.key, grant_id, service_id, principal.user_id, approver, service_rev,
                        reviewer_rev, ns_rev, expiry, interval_seconds, revision))
            self.review.kb._audit(db, self.review.key, principal.user_id,
                                  "meko.maintenance.delegated", grant_id, revision)
            return {"grant_id": grant_id, "revision": revision, "expires_at": expiry,
                    "interval_seconds": interval_seconds}

    def revoke(self, principal, *, expected_revision):
        if type(expected_revision) is not int or expected_revision < 1:
            raise ValueError("positive delegation revision required")
        with self.review.kb.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.review._reviewer(db, principal)
            current = self._record(db)
            if not current or not current["active"] or current["revision"] != expected_revision:
                raise Conflict("maintenance delegation changed")
            db.execute("""UPDATE meko_maintenance_grants SET active=0,revision=revision+1
                WHERE scope_binding=? AND journal_binding=?""", self.key)
            self.review.kb._audit(db, self.review.key, principal.user_id,
                                  "meko.maintenance.revoked", current["grant_id"], expected_revision+1)

    def _authorize(self, db, principal):
        scope = self.sync.scope
        service_rev, ns_rev = self._service(db, principal)
        grant = self._record(db)
        if (not grant or not grant["active"] or grant["service_id"] != principal.user_id
                or self._now() >= grant["expires_at"] or grant["service_grant_revision"] != service_rev
                or grant["namespace_revision"] != ns_rev):
            raise AccessDenied("maintenance delegation unavailable")
        reviewer = Principal(scope.tenant, grant["reviewer"])
        if (self.review._reviewer(db, reviewer) != grant["approver_revision"]
                or self._grant_revision(db, reviewer.user_id) != grant["reviewer_grant_revision"]):
            raise AccessDenied("maintenance delegation unavailable")
        return grant

    def run_due(self, principal):
        """Run at most one due cycle; atomic journal checkpoint survives restart.

        Intended for a trusted local timer. Always recheck native delegation,
        even on a not-due result. A failure never advances the checkpoint.
        """
        try:
            with self.review.kb.store._connect() as native:
                native.execute("BEGIN")
                self._authorize(native, principal)
            with self.sync._worker_fence(require=True), self.sync._db() as journal:
                with self.review.kb.store._connect() as native:
                    native.execute("BEGIN IMMEDIATE")
                    grant = self._authorize(native, principal)
                    now = self._now()
                    journal.execute(_CHECKPOINT)
                    checkpoint = journal.execute("SELECT * FROM meko_maintenance_checkpoint").fetchone()
                    if checkpoint and (checkpoint["grant_id"], checkpoint["grant_revision"]) == (
                            grant["grant_id"], grant["revision"]):
                        due = checkpoint["completed_at"] + grant["interval_seconds"]
                        if now < due:
                            return {"status": "not_due", "next_due": due}
                    result = self.sweep._scan(native, journal, execute=True)
                    # Expiry can occur during an expensive native assessment.
                    self._authorize(native, principal)
                    completed = self._now()
                    if completed < now or completed >= grant["expires_at"]:
                        raise AccessDenied("maintenance delegation or clock changed")
                    journal.execute("""INSERT INTO meko_maintenance_checkpoint VALUES (1,?,?,?,?,?)
                        ON CONFLICT(singleton) DO UPDATE SET grant_id=excluded.grant_id,
                        grant_revision=excluded.grant_revision,completed_at=excluded.completed_at,
                        checked=excluded.checked,quarantined=excluded.quarantined""",
                                    (grant["grant_id"], grant["revision"], completed,
                                     result["checked"], result["quarantined"]))
                    # Aggregate metadata only, never operation or provider identifiers.
                    return {"status": "completed", "checked": result["checked"],
                            "quarantined": result["quarantined"],
                            "dispositions": dict(Counter(item["disposition"] for item in result["items"])),
                            "next_due": completed + grant["interval_seconds"]}
        except sqlite3.Error:
            raise MekoUnavailable("scheduled maintenance unavailable") from None


    def run_foreground(self, principal, stop, report, *, poll_seconds=30):
        """Explicit blocking operator loop; no automatic startup or daemon.

        Fixed polling prevents busy retries. Authorization denial and unexpected
        errors stop the loop; only sanitized temporary unavailability is retried.
        """
        if (not isinstance(stop, Event) or not callable(report)
                or type(poll_seconds) is not int or not 5 <= poll_seconds <= 60):
            raise ValueError("trusted stop event, reporter and bounded poll required")
        while not stop.is_set():
            try:
                outcome = self.run_due(principal)
            except MekoUnavailable:
                outcome = {"status": "unavailable"}
            report(outcome)
            stop.wait(poll_seconds)

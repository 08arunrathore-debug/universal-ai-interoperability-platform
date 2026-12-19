"""Local trusted SQLite revocation authority for the offline metadata reader.

Provision a private directory on a trusted local filesystem. All callers must
use this store, not the underlying reader. External rollback of the entire
database is outside this trust boundary; no distributed or live DB grants.
"""
from contextlib import contextmanager
import json
import sqlite3
from pathlib import Path

from .context_store import AccessDenied, IntegrityError
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_v20_metadata_revocation import verify_revocation, read_revocable_metadata


class MetadataRevocationStore:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("absolute trusted revocation path required")

    @contextmanager
    def _transaction(self):
        # SQLite writer lock serializes publication and the complete offline
        # read across processes sharing this trusted local database.
        conn = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""CREATE TABLE IF NOT EXISTS heads (
                scope TEXT PRIMARY KEY, digest TEXT NOT NULL, checkpoint BLOB NOT NULL,
                operator BLOB NOT NULL, reviewer BLOB NOT NULL)""")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _load(self, conn, scope):
        row = conn.execute("SELECT digest, checkpoint, operator, reviewer FROM heads WHERE scope=?",
                           (scope.fingerprint(),)).fetchone()
        if row is None:
            raise AccessDenied("revocation authority not provisioned")
        digest, raw, operator, reviewer = row
        head = json.loads(raw)
        if _canonical(head) != raw:
            raise IntegrityError("noncanonical stored checkpoint")
        pins = dict(expected_digest=digest, operator_signature=operator,
                    reviewer_signature=reviewer)
        verify_revocation(scope, head, **pins)
        return head, pins

    def publish(self, scope, checkpoint, *, previous_digest, operator_signature, reviewer_signature):
        raw = _canonical(checkpoint)
        digest = _sha(raw)
        verify_revocation(scope, checkpoint, expected_digest=digest,
            operator_signature=operator_signature, reviewer_signature=reviewer_signature)
        with self._transaction() as conn:
            exists = conn.execute("SELECT 1 FROM heads WHERE scope=?",
                                  (scope.fingerprint(),)).fetchone()
            if exists:
                old, pins = self._load(conn, scope)
                if (previous_digest != pins["expected_digest"]
                        or checkpoint["generation"] != old["generation"]+1
                        or not set(old["revoked"]) < set(checkpoint["revoked"])):
                    raise IntegrityError("stale or nonmonotonic revocation publication")
            elif previous_digest is not None or checkpoint["generation"] != 0:
                raise IntegrityError("signed genesis required")
            conn.execute("""INSERT INTO heads VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scope) DO UPDATE SET digest=excluded.digest,
                checkpoint=excluded.checkpoint, operator=excluded.operator,
                reviewer=excluded.reviewer""",
                (scope.fingerprint(), digest, raw, operator_signature, reviewer_signature))
        return digest

    def read(self, database, *, expected_digest, **read_args):
        with self._transaction() as conn:
            head, pins = self._load(conn, read_args["scope"])
            if pins["expected_digest"] != expected_digest:
                raise IntegrityError("stored revocation head differs from trusted pin")
            return read_revocable_metadata(database, checkpoint=head, **pins, **read_args)

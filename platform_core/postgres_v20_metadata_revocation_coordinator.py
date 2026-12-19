"""Separate trusted local publication authority for offline metadata reads.

The anchor must be retained independently of the enforcement database.
All authorized reads and publications must use this coordinator. Direct
access to the underlying offline reader or store bypasses this boundary.
"""
from contextlib import contextmanager
from pathlib import Path

from .context_store import AccessDenied, IntegrityError
from .postgres_v20_metadata_revocation_store import (
    MetadataRevocationStore, _PrivateRevocationDatabase, _open_publication,
)


class MetadataRevocationCoordinator:
    """Persist the next pin before synchronizing the enforcement store.

    Both paths are trusted provisioning inputs in distinct private directories.
    This is a local, single-authority protocol, not distributed consensus or
    independent authentication. Rolling back the anchor itself is out of scope.
    """
    def __init__(self, anchor_path, enforcement_path):
        self._anchor = _PrivateRevocationDatabase(anchor_path)
        self._enforcement = MetadataRevocationStore(enforcement_path)
        if Path(anchor_path).parent.resolve() == Path(enforcement_path).parent.resolve():
            raise ValueError("distinct private anchor and enforcement directories required")

    @contextmanager
    def _transaction(self):
        # Always acquire the anchor lock first, then the enforcement lock.
        # Never release the anchor lock during a coordinated authorized read.
        with self._anchor._transaction() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS publications (
                scope TEXT PRIMARY KEY, digest TEXT NOT NULL, publication BLOB NOT NULL,
                confirmed INTEGER NOT NULL CHECK (confirmed IN (0,1)))""")
            yield conn

    def _load(self, conn, scope):
        row = conn.execute("SELECT digest,publication,confirmed FROM publications WHERE scope=?",
                           (scope.fingerprint(),)).fetchone()
        if row is None:
            raise AccessDenied("trusted revocation anchor not provisioned")
        digest, raw, confirmed = row
        if type(confirmed) is not int or confirmed not in (0, 1):
            raise IntegrityError("invalid publication state")
        value, _ = _open_publication(scope, raw, digest)
        return value, raw, digest, bool(confirmed)

    def stage(self, scope, publication, *, expected_publication_sha256):
        """Retain the signed intent and block reads before modifying enforcement.

        Only a trusted publisher may call this method. The supplied commitment
        must be independently retained; it is not an arbitrary client pin.
        """
        value, _ = _open_publication(scope, publication, expected_publication_sha256)
        head = value["checkpoint"]
        with self._transaction() as conn:
            exists = conn.execute("SELECT 1 FROM publications WHERE scope=?",
                                  (scope.fingerprint(),)).fetchone()
            if exists:
                old, _, digest, confirmed = self._load(conn, scope)
                if digest == expected_publication_sha256:
                    return value["head_digest"]
                if not confirmed:
                    raise AccessDenied("pending revocation must be reconciled")
                previous = old["checkpoint"]
                if (value["previous_digest"] != old["head_digest"]
                        or head["generation"] != previous["generation"]+1
                        or not set(previous["revoked"]) < set(head["revoked"])):
                    raise IntegrityError("stale or nonmonotonic anchored publication")
                # Do not skip a missing/rolled-back local predecessor. The
                # currently retained intent must be reconciled first.
                self._enforcement.verify_head(scope, expected_digest=old["head_digest"])
            elif value["previous_digest"] is not None or head["generation"] != 0:
                raise IntegrityError("signed anchor genesis required")
            conn.execute("""INSERT INTO publications VALUES (?, ?, ?, 0)
                ON CONFLICT(scope) DO UPDATE SET digest=excluded.digest,
                publication=excluded.publication, confirmed=0""",
                (scope.fingerprint(), expected_publication_sha256, publication))
        return value["head_digest"]

    def reconcile(self, scope):
        """Apply/confirm only the latest anchored publication; no caller pin.

        A crash after enforcement commits but before confirmation leaves a
        pending durable anchor. Retrying the exact retained intent is safe.
        """
        with self._transaction() as conn:
            value, raw, digest, _ = self._load(conn, scope)
            result = self._enforcement.resume_publication(scope, raw,
                expected_publication_sha256=digest)
            if result != value["head_digest"]:
                raise IntegrityError("enforcement head does not match anchor")
            conn.execute("UPDATE publications SET confirmed=1 WHERE scope=?",
                         (scope.fingerprint(),))
        return result

    def read(self, database, *, scope, **read_args):
        """Use the trusted retained pin, never a request-supplied head digest."""
        if "expected_digest" in read_args:
            raise ValueError("request-supplied head pin forbidden")
        with self._transaction() as conn:
            value, _, _, confirmed = self._load(conn, scope)
            if not confirmed:
                raise AccessDenied("pending revocation publication")
            return self._enforcement.read(database, scope=scope,
                expected_digest=value["head_digest"], **read_args)

"""Local trusted SQLite revocation authority for the offline metadata reader.

Provision a private directory on a trusted local filesystem. All callers must
use this store, not the underlying reader. External rollback of the entire
database is outside this trust boundary; no distributed or live DB grants.
"""
from contextlib import contextmanager
import json
import os
import re
import stat
import sqlite3
from pathlib import Path

from .context_store import AccessDenied, IntegrityError
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_v20_metadata_revocation import verify_revocation, read_revocable_metadata


_MAX_PUBLICATION_BYTES = 100000


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def prepare_revocation_publication(scope, checkpoint, *, previous_digest,
                                   operator_signature, reviewer_signature):
    """Prepare an independently retained intent before changing the store.

    The caller must persist the entire record and its commitment outside
    SQLite, and require the proposed head on reads before attempting publish.
    This function does not inspect or mutate the current store.
    """
    head_digest = _sha(_canonical(checkpoint))
    verify_revocation(scope, checkpoint, expected_digest=head_digest,
        operator_signature=operator_signature, reviewer_signature=reviewer_signature)
    if (checkpoint["generation"] == 0 and previous_digest is not None
            or checkpoint["generation"] > 0 and not _digest(previous_digest)
            or previous_digest == head_digest):
        raise ValueError("explicit predecessor commitment required")
    raw = _canonical(dict(version=1, previous_digest=previous_digest,
        head_digest=head_digest, checkpoint=checkpoint,
        operator_signature=operator_signature.hex(), reviewer_signature=reviewer_signature.hex()))
    if len(raw) > _MAX_PUBLICATION_BYTES:
        raise ValueError("revocation publication exceeds bound")
    return dict(publication=raw, publication_sha256=_sha(raw), head_sha256=head_digest)


def _open_publication(scope, raw, expected_publication_sha256):
    if (type(raw) is not bytes or not 1 <= len(raw) <= _MAX_PUBLICATION_BYTES
            or not _digest(expected_publication_sha256)):
        raise ValueError("bounded publication and independently retained commitment required")
    if _sha(raw) != expected_publication_sha256:
        raise IntegrityError("revocation publication commitment mismatch")
    try:
        value = json.loads(raw)
        if (type(value) is not dict or set(value) != {
                "version", "previous_digest", "head_digest", "checkpoint",
                "operator_signature", "reviewer_signature"}
                or type(value["version"]) is not int or value["version"] != 1
                or _canonical(value) != raw
                or not _digest(value["head_digest"])
                or any(type(value[k]) is not str or not re.fullmatch(r"[0-9a-f]{128}", value[k])
                    for k in ("operator_signature", "reviewer_signature"))):
            raise ValueError("malformed publication")
        signatures = dict(operator_signature=bytes.fromhex(value["operator_signature"]),
                          reviewer_signature=bytes.fromhex(value["reviewer_signature"]))
        prepared = prepare_revocation_publication(scope, value["checkpoint"],
            previous_digest=value["previous_digest"], **signatures)
        if prepared["publication"] != raw:
            raise IntegrityError("revocation publication head mismatch")
        return value, signatures
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise IntegrityError("malformed revocation publication") from None


class _PrivateRevocationDatabase:
    def __init__(self, path):
        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("absolute trusted revocation path required")

    def _private_path(self):
        # The immediate directory is a trusted owner-only provisioning boundary.
        # Reject symlinks, shared directories and hard-linked database files.
        parent = self.path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
                or parent.st_mode & 0o077 or self.path.parent.resolve() != self.path.parent):
            raise AccessDenied("private revocation directory required")
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise AccessDenied("private revocation database required")

    @contextmanager
    def _transaction(self):
        # SQLite writer lock serializes publication and the complete offline
        # read across processes sharing this trusted local database.
        self._private_path()
        conn = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

class MetadataRevocationStore(_PrivateRevocationDatabase):
    @contextmanager
    def _transaction(self):
        with super()._transaction() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS heads (
                scope TEXT PRIMARY KEY, digest TEXT NOT NULL, checkpoint BLOB NOT NULL,
                operator BLOB NOT NULL, reviewer BLOB NOT NULL)""")
            yield conn

    def verify_head(self, scope, *, expected_digest):
        """Verify the independently pinned head without opening PostgreSQL."""
        with self._transaction() as conn:
            _, pins = self._load(conn, scope)
            if pins["expected_digest"] != expected_digest:
                raise IntegrityError("stored revocation head differs from trusted pin")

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
        return self._publish(scope, checkpoint, previous_digest=previous_digest,
            operator_signature=operator_signature, reviewer_signature=reviewer_signature,
            allow_current=False)

    def resume_publication(self, scope, publication, *, expected_publication_sha256):
        """Commit a retained intent or confirm the same already committed head.

        Never discover a new trusted pin from SQLite or accept an unrelated
        successor. A later head or competing transition fails closed.
        """
        value, signatures = _open_publication(scope, publication, expected_publication_sha256)
        return self._publish(scope, value["checkpoint"], previous_digest=value["previous_digest"],
            **signatures, allow_current=True)

    def _publish(self, scope, checkpoint, *, previous_digest, operator_signature,
                 reviewer_signature, allow_current):
        raw = _canonical(checkpoint)
        digest = _sha(raw)
        verify_revocation(scope, checkpoint, expected_digest=digest,
            operator_signature=operator_signature, reviewer_signature=reviewer_signature)
        # Compare and persist the exact verified canonical content.
        checkpoint = json.loads(raw)
        with self._transaction() as conn:
            exists = conn.execute("SELECT 1 FROM heads WHERE scope=?",
                                  (scope.fingerprint(),)).fetchone()
            if exists:
                old, pins = self._load(conn, scope)
                if allow_current and pins["expected_digest"] == digest:
                    return digest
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

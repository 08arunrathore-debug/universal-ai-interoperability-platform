"""Private operator-side acceptance ledger, separate from recovered databases.

One authoritative ledger must be maintained outside the recovery target.
Transactions serialize issuance, consumption and revocation. This is not
an activation gate or protection against a malicious ledger owner/rollback.
"""
from contextlib import closing, contextmanager
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile

from .identity_cli import _existing_private_path
from .postgres_recovery_acceptance import AcceptancePolicy, Approval, verify_acceptance, _canonical
from .postgres_recovery_readiness import _digest, _utc
from .recovery import RecoveryError, _destination, _connect, _publish


_SCHEMA=(
    """CREATE TABLE issued (
        challenge TEXT PRIMARY KEY NOT NULL, policy_digest TEXT NOT NULL,
        operator_key_digest TEXT NOT NULL, reviewer_key_digest TEXT NOT NULL,
        issued_at TEXT NOT NULL)""",
    """CREATE TABLE consumed (
        challenge TEXT PRIMARY KEY NOT NULL REFERENCES issued(challenge),
        record_digest TEXT NOT NULL, receipt_digest TEXT NOT NULL,
        consumed_at TEXT NOT NULL)""",
    """CREATE TABLE revoked (
        challenge TEXT PRIMARY KEY NOT NULL REFERENCES issued(challenge),
        revoked_at TEXT NOT NULL)""",
    """CREATE TABLE revoked_keys (
        key_digest TEXT PRIMARY KEY NOT NULL, revoked_at TEXT NOT NULL)""",
)
_NAMES=("issued","consumed","revoked","revoked_keys")


def _key_digest(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("raw Ed25519 public key required")
    return hashlib.sha256(key).hexdigest()


def _check_schema(conn):
    expected=dict(zip(_NAMES,_SCHEMA))
    actual=conn.execute("""SELECT name,sql FROM sqlite_master
        WHERE name NOT LIKE 'sqlite_%' ORDER BY name""").fetchall()
    if dict(actual)!=expected or len(actual)!=len(expected):
        raise RecoveryError("acceptance ledger schema missing or changed")
    if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise RecoveryError("acceptance ledger reference integrity failed")


def initialize_ledger(path):
    """Explicitly create a new private ledger; never replace an existing one."""
    try:
        destination=_destination(path)
        with tempfile.TemporaryDirectory(prefix="uai-acceptance-",dir=destination.parent) as tmp:
            local=Path(tmp)/"ledger.sqlite"
            local.touch(mode=0o600)
            with closing(_connect(local)) as conn, conn:
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("BEGIN IMMEDIATE")
                for sql in _SCHEMA:
                    conn.execute(sql)
                _check_schema(conn)
            _publish(local,destination)
        return AcceptanceLedger(destination)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("acceptance ledger initialization failed or outcome unknown") from None


class AcceptanceLedger:
    """Trusted local administrative API; no network or recovered DB access."""

    def __init__(self,path):
        self.path=Path(os.path.abspath(path))

    @contextmanager
    def _transaction(self,*,write=False):
        try:
            path=_existing_private_path(self.path)
            with closing(_connect(path,readonly=not write)) as conn, conn:
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute("PRAGMA trusted_schema=OFF")
                if write:
                    conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                _check_schema(conn)
                yield conn
        except (RecoveryError,ValueError,TypeError):
            raise
        except Exception:
            raise RecoveryError("acceptance ledger operation failed or outcome unknown") from None

    @staticmethod
    def _time(conn,now):
        stamp=_utc(now).isoformat(timespec="microseconds")
        # Refuse a backwards administrative clock. UTC fixed precision is
        # lexically ordered. No untrusted evidence timestamp is used here.
        latest=conn.execute("""SELECT max(at) FROM (
            SELECT issued_at AS at FROM issued UNION ALL
            SELECT consumed_at FROM consumed UNION ALL
            SELECT revoked_at FROM revoked UNION ALL
            SELECT revoked_at FROM revoked_keys)""").fetchone()[0]
        if latest is not None and stamp<latest:
            raise RecoveryError("acceptance ledger clock moved backwards")
        return stamp

    @staticmethod
    def _keys_active(conn,*digests):
        for digest in digests:
            if conn.execute("SELECT 1 FROM revoked_keys WHERE key_digest=?",(digest,)).fetchone():
                raise RecoveryError("recovery signing key revoked")

    @staticmethod
    def _issued(conn,challenge):
        row=conn.execute("""SELECT policy_digest,operator_key_digest,reviewer_key_digest,issued_at
            FROM issued WHERE challenge=?""",(challenge,)).fetchone()
        if row is None:
            raise RecoveryError("recovery challenge not issued")
        return row

    def issue(self,policy,*,now,consent=False):
        """Replace a template's challenge with a cryptographically random one.

        The trusted administrator supplies the complete reviewed policy, and
        distributes the returned policy to both signers independently.
        """
        if not isinstance(policy,AcceptancePolicy) or consent is not True:
            raise ValueError("trusted policy and explicit issuance consent required")
        now=_utc(now)
        if not policy.valid_from<=now<policy.valid_until:
            raise RecoveryError("recovery acceptance policy expired or not yet valid")
        issued=replace(policy,challenge=secrets.token_hex(32))
        keys=(_key_digest(issued.operator_key),_key_digest(issued.reviewer_key))
        with self._transaction(write=True) as conn:
            stamp=self._time(conn,now)
            self._keys_active(conn,*keys)
            if conn.execute("SELECT 1 FROM issued WHERE challenge=?",(issued.challenge,)).fetchone():
                raise RecoveryError("recovery challenge collision; inspect ledger")
            conn.execute("INSERT INTO issued VALUES (?,?,?,?,?)",
                         (issued.challenge,issued.fingerprint(),*keys,stamp))
        return issued

    def consume(self,policy,observation,records,approvals,*,now,consent=False):
        """Verify and consume one issued challenge in a single write transaction."""
        if not isinstance(policy,AcceptancePolicy) or consent is not True:
            raise ValueError("trusted policy and explicit acceptance consent required")
        now=_utc(now)
        with self._transaction(write=True) as conn:
            stamp=self._time(conn,now)
            row=self._issued(conn,policy.challenge)
            keys=(_key_digest(policy.operator_key),_key_digest(policy.reviewer_key))
            if row[:3]!=(policy.fingerprint(),*keys):
                raise RecoveryError("issued recovery policy mismatch")
            self._keys_active(conn,*keys)
            if conn.execute("SELECT 1 FROM revoked WHERE challenge=?",(policy.challenge,)).fetchone():
                raise RecoveryError("recovery challenge revoked")
            if conn.execute("SELECT 1 FROM consumed WHERE challenge=?",(policy.challenge,)).fetchone():
                raise RecoveryError("recovery challenge already consumed")
            if type(approvals) is not tuple or len(approvals)!=2 or any(
                    not isinstance(item,Approval) for item in approvals):
                raise RecoveryError("two independent recovery approvals required")
            if any(item.signed_at.isoformat(timespec="microseconds")<row[3] for item in approvals):
                raise RecoveryError("recovery approval predates challenge issuance")
            verified=verify_acceptance(policy,observation,records,approvals,now=now)
            receipt={key:value for key,value in verified.items() if key!="receipt_digest"}
            receipt.update({"single_use_enforced":True,
                            "ledger_consumed_at":stamp,
                            "verification_receipt_digest":verified["receipt_digest"]})
            receipt["receipt_digest"]=hashlib.sha256(_canonical(receipt)).hexdigest()
            conn.execute("INSERT INTO consumed VALUES (?,?,?,?)",
                         (policy.challenge,receipt["record_digest"],receipt["receipt_digest"],stamp))
        # Return only after the transaction commits. Unknown commit outcomes
        # must be inspected via status(), never retried as a new challenge.
        return receipt

    def revoke(self,challenge,*,now,consent=False):
        """Permanently revoke an issued challenge, retaining past consumption."""
        _digest(challenge)
        if consent is not True:
            raise ValueError("explicit revocation consent required")
        with self._transaction(write=True) as conn:
            stamp=self._time(conn,now)
            self._issued(conn,challenge)
            if conn.execute("SELECT 1 FROM revoked WHERE challenge=?",(challenge,)).fetchone():
                raise RecoveryError("recovery challenge already revoked")
            conn.execute("INSERT INTO revoked VALUES (?,?)",(challenge,stamp))

    def revoke_key(self,key,*,now,consent=False):
        """Permanently deny an Ed25519 public key, including future policies."""
        digest=_key_digest(key)
        if consent is not True:
            raise ValueError("explicit key revocation consent required")
        with self._transaction(write=True) as conn:
            stamp=self._time(conn,now)
            if conn.execute("SELECT 1 FROM revoked_keys WHERE key_digest=?",(digest,)).fetchone():
                raise RecoveryError("recovery signing key already revoked")
            conn.execute("INSERT INTO revoked_keys VALUES (?,?)",(digest,stamp))

    def status(self,challenge):
        """Inspect durable facts; never return authorization or raw evidence."""
        _digest(challenge)
        with self._transaction() as conn:
            policy,operator,reviewer,issued_at=self._issued(conn,challenge)
            consumed=conn.execute("""SELECT record_digest,receipt_digest,consumed_at
                FROM consumed WHERE challenge=?""",(challenge,)).fetchone()
            revoked=conn.execute("SELECT revoked_at FROM revoked WHERE challenge=?",(challenge,)).fetchone()
            keys=conn.execute("""SELECT key_digest,revoked_at FROM revoked_keys
                WHERE key_digest IN (?,?) ORDER BY key_digest""",(operator,reviewer)).fetchall()
            return {"challenge":challenge,"policy_digest":policy,"issued_at":issued_at,
                    "consumed":consumed is not None,
                    "record_digest":consumed[0] if consumed else None,
                    "receipt_digest":consumed[1] if consumed else None,
                    "consumed_at":consumed[2] if consumed else None,
                    "revoked_at":revoked[0] if revoked else None,
                    "revoked_key_digests":[row[0] for row in keys],
                    "revoked":bool(revoked or keys),"activation_allowed":False}

"""Independent-store checkpoint witness with transactional compare-and-swap.

Deploy on authoritative, separately administered storage. The SQLite backend
is a trusted operator-side store, not a network service, distributed consensus,
or proof that the witness itself cannot be rolled back. Never restore it with
the platform or acceptance ledger.
"""
from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .recovery import RecoveryError, _connect, _destination, _publish
from .postgres_recovery_readiness import _digest
from .recovery_acceptance_ledger import AcceptanceLedger
from .recovery_ledger_checkpoints import (
    SignedCheckpoint, CheckpointedAcceptanceLedger, _anchor, checkpoint_bytes,
    parse_checkpoint, verify_checkpoint,
)

_SCHEMA={
    "identity":"""CREATE TABLE identity (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        ledger_id TEXT NOT NULL, key_digest TEXT NOT NULL, baseline_digest TEXT NOT NULL)""",
    "history":"""CREATE TABLE history (
        sequence INTEGER PRIMARY KEY CHECK(sequence>=0),
        digest TEXT NOT NULL UNIQUE, envelope BLOB NOT NULL)""",
}
_MAX_CHECKPOINTS=4096
_MAX_STORAGE=128*1024*1024


def _trust(ledger_id,public_key,baseline_digest):
    _digest(ledger_id)
    _digest(baseline_digest)
    if type(public_key) is not bytes or len(public_key)!=32:
        raise ValueError("independently trusted raw Ed25519 public key required")
    return ledger_id,hashlib.sha256(public_key).hexdigest(),baseline_digest


def _schema(conn):
    actual=conn.execute("""SELECT name,sql FROM sqlite_master
        WHERE name NOT LIKE 'sqlite_%' ORDER BY name""").fetchall()
    if dict(actual)!=_SCHEMA or len(actual)!=len(_SCHEMA):
        raise RecoveryError("checkpoint witness schema missing or changed")


def _insert(conn,anchor):
    data=checkpoint_bytes(anchor)
    used=conn.execute("SELECT coalesce(sum(length(envelope)),0) FROM history").fetchone()[0]
    if used+len(data)>_MAX_STORAGE or anchor.checkpoint.sequence>=_MAX_CHECKPOINTS:
        raise RecoveryError("checkpoint witness retention bound reached; inspect offline")
    conn.execute("INSERT INTO history VALUES (?,?,?)",
        (anchor.checkpoint.sequence,anchor.fingerprint(),data))


def initialize_witness(path,baseline,*,ledger_id,public_key,expected_baseline_digest,consent=False):
    """Explicitly initialize a witness with the independently reviewed baseline."""
    if consent is not True:
        raise ValueError("explicit witness initialization consent required")
    trust=_trust(ledger_id,public_key,expected_baseline_digest)
    checkpoint=_anchor(baseline,ledger_id=ledger_id,public_key=public_key,
                       expected_digest=expected_baseline_digest)
    if checkpoint.sequence!=0:
        raise RecoveryError("witness initialization requires signed baseline")
    try:
        destination=_destination(path)
        with tempfile.TemporaryDirectory(prefix="uai-witness-",dir=destination.parent) as tmp:
            local=Path(tmp)/"witness.sqlite"
            local.touch(mode=0o600)
            with closing(_connect(local)) as conn, conn:
                conn.execute("PRAGMA journal_mode=DELETE")
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE")
                for sql in _SCHEMA.values():
                    conn.execute(sql)
                conn.execute("INSERT INTO identity VALUES (1,?,?,?)",trust)
                _insert(conn,baseline)
                _schema(conn)
            _publish(local,destination)
        return CheckpointWitness(destination,ledger_id=ledger_id,public_key=public_key,
                                 expected_baseline_digest=expected_baseline_digest)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("checkpoint witness initialization failed or outcome unknown") from None


class CheckpointWitness:
    """Separate trusted witness backend; immutable signed history through this API."""

    def __init__(self,path,*,ledger_id,public_key,expected_baseline_digest):
        self.path=Path(os.path.abspath(path))
        self.trust=_trust(ledger_id,public_key,expected_baseline_digest)
        self.public_key=public_key

    @contextmanager
    def _transaction(self,*,write=False):
        try:
            path=_existing_private_path(self.path)
            with closing(_connect(path,readonly=not write)) as conn, conn:
                conn.execute("PRAGMA trusted_schema=OFF")
                if write:
                    conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                _schema(conn)
                if conn.execute("SELECT ledger_id,key_digest,baseline_digest FROM identity").fetchall()!=[self.trust]:
                    raise RecoveryError("checkpoint witness identity mismatch")
                yield conn
        except (RecoveryError,ValueError,TypeError):
            raise
        except Exception:
            raise RecoveryError("checkpoint witness operation failed or outcome unknown") from None

    def _signed(self,sequence,digest,envelope):
        anchor=parse_checkpoint(envelope)
        checkpoint=_anchor(anchor,ledger_id=self.trust[0],public_key=self.public_key,
                           expected_digest=digest)
        if checkpoint.sequence!=sequence:
            raise RecoveryError("checkpoint witness sequence mismatch")
        return anchor

    def _head(self,conn,minimum_digest=None):
        # Verify the full retained chain, including independently pinned genesis.
        # Streaming iteration plus strict row/storage bounds avoids materializing
        # the whole history in memory. A trusted minimum pin detects rollback
        # before that pin; the witness cannot prove its own freshness.
        if minimum_digest is not None:
            _digest(minimum_digest)
        count,total=conn.execute("SELECT count(*),coalesce(sum(length(envelope)),0) FROM history").fetchone()
        if not 1<=count<=_MAX_CHECKPOINTS or not 1<=total<=_MAX_STORAGE:
            raise RecoveryError("checkpoint witness history exceeds bounds or is missing")
        prior=None
        found=minimum_digest is None
        for sequence,digest,envelope in conn.execute(
                "SELECT sequence,digest,envelope FROM history ORDER BY sequence"):
            current=self._signed(sequence,digest,envelope)
            if prior is None:
                if sequence!=0 or digest!=self.trust[2]:
                    raise RecoveryError("checkpoint witness baseline mismatch")
            else:
                _transition(prior,current)
            if digest==minimum_digest:
                found=True
            prior=current
        if not found:
            raise RecoveryError("checkpoint witness rolled back or diverged from trusted minimum")
        return prior

    def latest(self,*,minimum_digest=None):
        """Read and verify the current authoritative head, optionally pinning a minimum."""
        with self._transaction() as conn:
            return self._head(conn,minimum_digest)

    def publish(self,successor,*,expected_previous_digest,consent=False,minimum_digest=None):
        """Atomically advance one signed checkpoint; reject stale or competing proposals.

        Repeating the exact current publication is idempotent. No other
        stale proposal can be accepted. Inspect status after unknown commits.
        """
        if consent is not True:
            raise ValueError("explicit checkpoint publication consent required")
        _digest(expected_previous_digest)
        _validate_proposal(self,successor,expected_previous_digest)
        with self._transaction(write=True) as conn:
            head=self._head(conn,minimum_digest)
            if successor.fingerprint()==head.fingerprint():
                return head
            if head.fingerprint()!=expected_previous_digest:
                raise RecoveryError("checkpoint witness compare-and-swap conflict")
            _transition(head,successor)
            _insert(conn,successor)
        return successor

    def publication_status(self,successor,*,expected_previous_digest,minimum_digest=None):
        """Inspect the exact proposal after a failed or uncertain publication.

        Does not automatically retry, change the ledger, or authorize reliance.
        A historical publication is not a claim that current state is unchanged.
        """
        _digest(expected_previous_digest)
        _validate_proposal(self,successor,expected_previous_digest)
        with self._transaction() as conn:
            head=self._head(conn,minimum_digest)
            digest=successor.fingerprint()
            if digest==head.fingerprint():
                state="published_current"
            elif conn.execute("SELECT 1 FROM history WHERE digest=?",(digest,)).fetchone():
                state="published_historical"
            elif head.fingerprint()==expected_previous_digest:
                _transition(head,successor)
                state="not_published"
            else:
                state="conflict"
            return {"state":state,"proposal_digest":digest,
                    "latest_digest":head.fingerprint(),"latest_sequence":head.checkpoint.sequence,
                    "activation_allowed":False}

    def open_guarded(self,ledger,*,minimum_digest=None):
        """Get a fresh guarded writer after matching the authoritative witness.

        The returned writer is single-operation only. Freeze competing writers
        through publication and use publish_verified before relying on results.
        """
        _separate(self,ledger)
        head=self.latest(minimum_digest=minimum_digest)
        verify_checkpoint(ledger,head,ledger_id=self.trust[0],public_key=self.public_key,
                          expected_digest=head.fingerprint())
        return CheckpointedAcceptanceLedger(ledger.path,anchor=head,ledger_id=self.trust[0],
                    public_key=self.public_key,expected_digest=head.fingerprint())


def _validate_proposal(witness,successor,previous):
    if not isinstance(successor,SignedCheckpoint):
        raise ValueError("signed successor required")
    checkpoint=_anchor(successor,ledger_id=witness.trust[0],public_key=witness.public_key,
                       expected_digest=successor.fingerprint())
    if checkpoint.sequence==0 or checkpoint.previous_digest!=previous:
        raise RecoveryError("checkpoint proposal predecessor mismatch")


def _transition(prior,current):
    old,new=prior.checkpoint,current.checkpoint
    if (new.ledger_id!=old.ledger_id or new.sequence!=old.sequence+1
            or new.previous_digest!=prior.fingerprint() or new.observed_at<old.observed_at
            or len(new.entries)!=len(old.entries)+1 or not set(old.entries).issubset(new.entries)):
        raise RecoveryError("checkpoint witness transition invalid")


def _separate(witness,ledger):
    if not isinstance(ledger,AcceptanceLedger):
        raise TypeError("trusted acceptance ledger required")
    try:
        same=os.path.samefile(witness.path,ledger.path)
    except OSError:
        raise RecoveryError("witness or acceptance ledger unavailable") from None
    if same:
        raise RecoveryError("witness must be separate from acceptance ledger")


def publish_verified(witness,ledger,successor,*,expected_previous_digest,consent=False):
    """Publish a signed local state and recheck authoritative head plus ledger.

    No cross-database atomicity: external isolation must prevent writers from
    changing the ledger throughout. Unknown outcomes require status inspection.
    """
    if not isinstance(witness,CheckpointWitness) or consent is not True:
        raise ValueError("trusted witness and explicit publication consent required")
    _separate(witness,ledger)
    _digest(expected_previous_digest)
    _validate_proposal(witness,successor,expected_previous_digest)
    digest=successor.fingerprint()
    verify_checkpoint(ledger,successor,ledger_id=witness.trust[0],public_key=witness.public_key,
                      expected_digest=digest)
    witness.publish(successor,expected_previous_digest=expected_previous_digest,consent=True)
    head=witness.latest(minimum_digest=digest)
    if head.fingerprint()!=digest:
        raise RecoveryError("checkpoint witness advanced; inspect current ledger and history")
    result=verify_checkpoint(ledger,head,ledger_id=witness.trust[0],public_key=witness.public_key,
                            expected_digest=digest)
    return {**result,"witness_published":True,"cross_store_atomic":False}

"""Independently signed checkpoints for the operator acceptance ledger.

The independently retained latest checkpoint digest and signing key are
trusted inputs, never recovered from the ledger being checked. Checkpoints
detect changes to anchored history; they do not implement a distributed
witness or atomic publication across independent storage systems.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .postgres_recovery_acceptance import _canonical
from .postgres_recovery_readiness import _digest, _utc
from .recovery_acceptance_ledger import AcceptanceLedger
from .recovery import RecoveryError

_MAX_ROWS=100000
_MAX_BLOB=7*1024*1024
_TABLES=(
    ("issued","SELECT challenge,policy_digest,operator_key_digest,reviewer_key_digest,issued_at FROM issued"),
    ("consumed","SELECT challenge,record_digest,receipt_digest,consumed_at FROM consumed"),
    ("revoked","SELECT challenge,revoked_at FROM revoked"),
    ("revoked_keys","SELECT key_digest,revoked_at FROM revoked_keys"),
)


def _hash(domain,value):
    return hashlib.sha256(domain+_canonical(value)).hexdigest()


@dataclass(frozen=True)
class LedgerCheckpoint:
    ledger_id: str
    sequence: int
    previous_digest: str | None
    observed_at: datetime
    entries: tuple

    def __post_init__(self):
        _digest(self.ledger_id)
        if type(self.sequence) is not int or not 0<=self.sequence<=2**63-1:
            raise ValueError("bounded checkpoint sequence required")
        if self.sequence==0:
            if self.previous_digest is not None:
                raise ValueError("baseline checkpoint has no predecessor")
        else:
            _digest(self.previous_digest)
        object.__setattr__(self,"observed_at",_utc(self.observed_at))
        if type(self.entries) is not tuple or len(self.entries)>_MAX_ROWS:
            raise ValueError("bounded checkpoint row inventory required")
        for digest in self.entries:
            _digest(digest)
        if tuple(sorted(set(self.entries)))!=self.entries:
            raise ValueError("checkpoint inventory must be sorted and unique")

    def _body(self):
        return {
            "version":1,"ledger_id":self.ledger_id,"sequence":self.sequence,
            "previous_digest":self.previous_digest,"observed_at":self.observed_at.isoformat(),
            "entries":self.entries,
        }

    def payload(self):
        return b"uai-recovery-ledger-checkpoint-v1\0"+_canonical(self._body())


@dataclass(frozen=True)
class SignedCheckpoint:
    checkpoint: LedgerCheckpoint
    signature: bytes

    def __post_init__(self):
        if not isinstance(self.checkpoint,LedgerCheckpoint):
            raise ValueError("validated ledger checkpoint required")
        if type(self.signature) is not bytes or len(self.signature)!=64:
            raise ValueError("raw Ed25519 checkpoint signature required")

    def fingerprint(self):
        return hashlib.sha256(b"uai-signed-ledger-checkpoint-v1\0"+
            self.checkpoint.payload()+self.signature).hexdigest()


def checkpoint_bytes(anchor):
    """Canonical portable bytes for independent protected checkpoint storage."""
    if not isinstance(anchor,SignedCheckpoint):
        raise ValueError("signed checkpoint required")
    return _canonical({"checkpoint":anchor.checkpoint._body(),"signature":anchor.signature.hex()})


def parse_checkpoint(data):
    """Parse a bounded canonical envelope; signature and external pin still required."""
    if type(data) is not bytes or not 1<=len(data)<=_MAX_BLOB:
        raise RecoveryError("checkpoint envelope exceeds bound or is empty")
    try:
        obj=json.loads(data.decode("ascii"))
        if type(obj) is not dict or set(obj)!={"checkpoint","signature"}:
            raise ValueError("invalid checkpoint envelope")
        body=obj["checkpoint"]
        if type(body) is not dict or set(body)!={"version","ledger_id","sequence",
                "previous_digest","observed_at","entries"}:
            raise ValueError("invalid checkpoint fields")
        if type(body["version"]) is not int or body["version"]!=1 or type(body["entries"]) is not list:
            raise ValueError("unsupported checkpoint version or inventory")
        checkpoint=LedgerCheckpoint(body["ledger_id"],body["sequence"],body["previous_digest"],
            datetime.fromisoformat(body["observed_at"]),tuple(body["entries"]))
        anchor=SignedCheckpoint(checkpoint,bytes.fromhex(obj["signature"]))
        if checkpoint_bytes(anchor)!=data:
            raise ValueError("noncanonical checkpoint envelope")
        return anchor
    except (ValueError,TypeError,AttributeError,OverflowError,RecursionError):
        raise RecoveryError("invalid checkpoint envelope") from None


def _snapshot(conn):
    """Read the entire bounded append-only inventory in one transaction."""
    entries=[]
    latest=None
    for table,query in _TABLES:
        remaining=_MAX_ROWS-len(entries)
        rows=conn.execute(query+" LIMIT ?",(remaining+1,)).fetchall()
        if len(rows)>remaining:
            raise RecoveryError("acceptance ledger checkpoint inventory exceeds bound")
        for row in rows:
            try:
                for value in row[:-1]:
                    _digest(value)
                stamp=_utc(datetime.fromisoformat(row[-1]))
                if stamp.isoformat(timespec="microseconds")!=row[-1]:
                    raise ValueError("noncanonical event time")
            except (ValueError,TypeError,OverflowError):
                raise RecoveryError("invalid acceptance ledger record") from None
            if latest is None or stamp>latest:
                latest=stamp
            entries.append(_hash(b"uai-recovery-ledger-row-v1\0",[table,*row]))
    if len(set(entries))!=len(entries):
        raise RecoveryError("duplicate acceptance ledger row fingerprint")
    return tuple(sorted(entries)),latest


def _anchor(anchor,*,ledger_id,public_key,expected_digest):
    _digest(ledger_id)
    _digest(expected_digest)
    if not isinstance(anchor,SignedCheckpoint):
        raise ValueError("signed checkpoint required")
    if type(public_key) is not bytes or len(public_key)!=32:
        raise ValueError("trusted raw Ed25519 checkpoint public key required")
    if (anchor.checkpoint.ledger_id!=ledger_id
            or not hmac.compare_digest(anchor.fingerprint(),expected_digest)):
        raise RecoveryError("checkpoint does not match independently pinned latest anchor")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            anchor.signature,anchor.checkpoint.payload())
    except (InvalidSignature,ValueError):
        raise RecoveryError("ledger checkpoint signature invalid") from None
    return anchor.checkpoint


def capture_baseline(ledger,*,ledger_id,now,consent=False):
    """Capture an explicitly approved starting inventory; no past proof implied."""
    if not isinstance(ledger,AcceptanceLedger) or consent is not True:
        raise ValueError("trusted ledger and explicit baseline consent required")
    now=_utc(now)
    with ledger._transaction() as conn:
        entries,latest=_snapshot(conn)
    if latest is not None and latest>now:
        raise RecoveryError("ledger event follows checkpoint observation time")
    return LedgerCheckpoint(ledger_id,0,None,now,entries)


def capture_successor(ledger,previous,*,ledger_id,public_key,expected_previous_digest,now):
    """Propose a new checkpoint preserving all externally anchored rows.

    The independent signer must review additions and publish/pin the signed
    successor before any further protected mutation or operational reliance.
    """
    if not isinstance(ledger,AcceptanceLedger):
        raise TypeError("trusted ledger required")
    prior=_anchor(previous,ledger_id=ledger_id,public_key=public_key,
                  expected_digest=expected_previous_digest)
    now=_utc(now)
    with ledger._transaction() as conn:
        entries,latest=_snapshot(conn)
    if now<prior.observed_at or (latest is not None and latest>now):
        raise RecoveryError("ledger checkpoint observation time moved backwards or precedes event")
    if not set(prior.entries).issubset(entries):
        raise RecoveryError("anchored ledger history missing or modified")
    if entries==prior.entries:
        raise RecoveryError("no new ledger records to checkpoint")
    if len(entries)!=len(prior.entries)+1:
        raise RecoveryError("multiple unanchored ledger events; inspect offline")
    return LedgerCheckpoint(ledger_id,prior.sequence+1,expected_previous_digest,now,entries)


def _exact(conn,checkpoint):
    entries,latest=_snapshot(conn)
    if entries!=checkpoint.entries or (latest is not None and latest>checkpoint.observed_at):
        raise RecoveryError("ledger differs from independently anchored checkpoint")
    return entries


def verify_checkpoint(ledger,anchor,*,ledger_id,public_key,expected_digest):
    """Verify exact state against the independently pinned latest checkpoint."""
    if not isinstance(ledger,AcceptanceLedger):
        raise TypeError("trusted ledger required")
    checkpoint=_anchor(anchor,ledger_id=ledger_id,public_key=public_key,expected_digest=expected_digest)
    with ledger._transaction() as conn:
        _exact(conn,checkpoint)
    return {"checkpoint_digest":expected_digest,"sequence":checkpoint.sequence,
            "record_count":len(checkpoint.entries),"checkpoint_verified":True,
            "activation_allowed":False}


class CheckpointedAcceptanceLedger(AcceptanceLedger):
    """Require the pinned checkpoint inside every protected write transaction.

    A successful mutation makes the prior anchor stale. Further protected
    writes are refused until a signed successor is independently published
    and pinned. Callers must not act on results before that publication.
    Direct use of the base API is an operator bypass, not protected mode.
    """

    def __init__(self,path,*,anchor,ledger_id,public_key,expected_digest):
        super().__init__(path)
        self.checkpoint=_anchor(anchor,ledger_id=ledger_id,public_key=public_key,
                                expected_digest=expected_digest)

    @contextmanager
    def _transaction(self,*,write=False):
        with super()._transaction(write=write) as conn:
            if not write:
                yield conn
                return
            before=_exact(conn,self.checkpoint)
            yield conn
            after,latest=_snapshot(conn)
            if (len(after)!=len(before)+1 or not set(before).issubset(after)
                    or latest is None or latest<self.checkpoint.observed_at):
                raise RecoveryError("protected ledger mutation is not one append-only event")

    @staticmethod
    def _checked_time(now,checkpoint):
        now=_utc(now)
        if now<checkpoint.observed_at:
            raise RecoveryError("ledger operation predates anchored checkpoint")
        return now

    def _time(self,conn,now):
        return super()._time(conn,self._checked_time(now,self.checkpoint))

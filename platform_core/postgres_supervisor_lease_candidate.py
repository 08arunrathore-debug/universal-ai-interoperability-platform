"""Isolated v20 supervisor lease candidate; not active in native listeners.

Trusted callers only. A lease is a coordination fence, never claim, dispatch,
or replay authority. Expiry requires independent human recovery, not takeover.
"""
from dataclasses import dataclass, field
import hashlib
import json
import math
import re
from uuid import uuid4

from .context_store import AccessDenied, Conflict, IntegrityError, Principal, _identifier
from .postgres_authorization import authorize_project
from .postgres_context_store import PostgresContextStore
from .postgres_execution_admission import _acquire_project_supervision_lock, project_claim_pending
from .postgres_execution_attempts import _clock
from .postgres_knowledge_authorization import _subject
from .postgres_migrations import Migration

LEASE_SECONDS = 30
_MAX_GENERATION = 2**63-1
_TABLE = "uai_persistence.supervisor_lease_events"
_SCOPE = "tenant_id=%s AND project_id=%s AND worker=%s"
_ACTIVE = ("acquired", "renewed")
_TERMINAL = ("released", "recovered")

# A claim-specific renewal must refer to the unique native claim at commit.
# This makes a precommitted renewal unusable for a future claim. The trigger
# runs before the existing outbox trigger and is mandatory for every writer.
_CLAIM_GUARD_BODY = """
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM uai_persistence.supervisor_lease_events e
        JOIN uai_persistence.supervisor_lease_events prior
          ON (prior.tenant_id,prior.project_id,prior.worker,prior.generation)
           = (e.tenant_id,e.project_id,e.worker,e.generation-1)
        WHERE (e.tenant_id,e.project_id,e.worker,e.claim_id)
            = (NEW.tenant_id,NEW.project_id,NEW.worker,NEW.claim_id)
          AND e.state='renewed' AND prior.state IN ('acquired','renewed')
          AND e.token<>prior.token AND e.recorded_at>=prior.recorded_at
          AND e.recorded_at<prior.expires_at
          AND extract(epoch FROM pg_catalog.clock_timestamp()) >= e.recorded_at
          AND extract(epoch FROM pg_catalog.clock_timestamp()) < e.expires_at
          AND NOT EXISTS (
              SELECT 1 FROM uai_persistence.supervisor_lease_events later
              WHERE (later.tenant_id,later.project_id,later.worker)
                  = (e.tenant_id,e.project_id,e.worker)
                AND later.generation>e.generation)
    ) THEN
        RAISE EXCEPTION 'native claim requires a current claim-bound supervisor lease'
            USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
"""
_CLAIM_GUARD_FUNCTION = "uai_persistence.require_supervisor_claim_lease"
_CLAIM_GUARD_TRIGGER = "require_supervisor_claim_lease"

# Deliberately not in either supported migration chain.
CANDIDATE = Migration(20, (
    """CREATE TABLE uai_persistence.supervisor_lease_events (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        worker TEXT COLLATE "C" NOT NULL, generation BIGINT NOT NULL CHECK(generation>0),
        token TEXT COLLATE "C" NOT NULL CHECK(token ~ '^[a-f0-9]{32}$'),
        state TEXT COLLATE "C" NOT NULL CHECK(state IN ('acquired','renewed','released','recovered')),
        actor TEXT COLLATE "C" NOT NULL,
        recorded_at DOUBLE PRECISION NOT NULL CHECK(recorded_at>0 AND recorded_at<'Infinity'::float8),
        expires_at DOUBLE PRECISION NOT NULL CHECK(expires_at>0 AND expires_at<'Infinity'::float8),
        claim_id TEXT COLLATE "C" UNIQUE,
        CHECK(claim_id IS NULL OR state='renewed'),
        FOREIGN KEY(claim_id) REFERENCES uai_persistence.execution_claims(claim_id)
            DEFERRABLE INITIALLY DEFERRED,
        CHECK((state IN ('acquired','renewed') AND actor=worker AND expires_at=recorded_at+30)
            OR (state='released' AND actor=worker AND recorded_at<expires_at)
            OR (state='recovered' AND actor<>worker AND recorded_at>=expires_at)),
        PRIMARY KEY(tenant_id,project_id,worker,generation),
        FOREIGN KEY(tenant_id,project_id) REFERENCES uai_persistence.projects(tenant_id,project_id)
    )""",
    "CREATE FUNCTION "+_CLAIM_GUARD_FUNCTION+"() RETURNS trigger LANGUAGE plpgsql "
        "SET search_path=pg_catalog AS $guard$"+_CLAIM_GUARD_BODY+"$guard$",
    "REVOKE ALL ON FUNCTION "+_CLAIM_GUARD_FUNCTION+"() FROM PUBLIC",
    "CREATE TRIGGER "+_CLAIM_GUARD_TRIGGER+" BEFORE INSERT ON uai_persistence.execution_claims "
        "FOR EACH ROW EXECUTE FUNCTION "+_CLAIM_GUARD_FUNCTION+"()",
    "ALTER TABLE uai_persistence.execution_claims ENABLE ALWAYS TRIGGER "+_CLAIM_GUARD_TRIGGER,
))


def _generation(value):
    if type(value) is not int or not 1<=value<=_MAX_GENERATION:
        raise ValueError("exact lease generation required")
    return value


def _token(value):
    if type(value) is not str or not re.fullmatch(r"[a-f0-9]{32}",value):
        raise ValueError("exact private lease token required")
    return value


@dataclass(frozen=True)
class SupervisorLeaseFence:
    generation: int
    token: str = field(repr=False)

    def __post_init__(self):
        _generation(self.generation)
        _token(self.token)


def _stamp(value):
    if type(value) not in (float,int) or not math.isfinite(value) or value<=0:
        raise IntegrityError("invalid supervisor lease timestamp")
    return value


def _latest(conn,key):
    row=conn.execute("SELECT generation, token, state, actor, recorded_at, expires_at FROM "+_TABLE+
        " WHERE "+_SCOPE+" ORDER BY generation DESC LIMIT 1",key).fetchone()
    if row is None:
        return None
    generation,token,state,actor,recorded,expires=row
    try:
        _generation(generation)
        _token(token)
        _identifier(actor,"lease actor")
    except ValueError:
        raise IntegrityError("invalid supervisor lease record") from None
    recorded,expires=_stamp(recorded),_stamp(expires)
    if not ((state in _ACTIVE and actor==key[2] and expires==recorded+LEASE_SECONDS)
            or (state=="released" and actor==key[2] and recorded<expires)
            or (state=="recovered" and actor!=key[2] and recorded>=expires)):
        raise IntegrityError("invalid supervisor lease transition")
    return row


def _now(conn,row):
    now=_stamp(_clock(conn).timestamp())
    if row and now<row[4]:
        raise IntegrityError("supervisor lease clock moved backwards")
    return now


def _append(conn,key,row,state,actor,now,expires,token,*,claim_id=None):
    generation=1 if row is None else row[0]+1
    if generation>_MAX_GENERATION:
        raise Conflict("supervisor lease generation exhausted")
    conn.execute("INSERT INTO "+_TABLE+
        " (tenant_id,project_id,worker,generation,token,state,actor,recorded_at,expires_at,claim_id)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(*key,generation,token,state,actor,now,expires,claim_id))
    return generation


def require_claim_lease(conn,principal,project,fence,*,claim_id=None):
    """Trusted claim transaction only; caller holds the shared supervision key.

    The append at the next generation is essential: a serializable snapshot
    may predate a completed renewal even after obtaining the advisory lock.
    The shared primary key forces a stale writer to conflict, rolling back
    the lease event, claim, outbox and audit together.
    """
    key=PostgresSupervisorLeaseCandidate._worker(conn,principal,project)
    row=_latest(conn,key)
    now=_now(conn,row)
    PostgresSupervisorLeaseCandidate._match(row,fence,now)
    if claim_id is not None:
        token=uuid4().hex
        generation=_append(conn,key,row,"renewed",principal.user_id,now,now+LEASE_SECONDS,token,claim_id=claim_id)
        return SupervisorLeaseFence(generation,token)



class PostgresSupervisorLeaseCandidate:
    """Append-only lifecycle using fresh serializable transactions and the common lock."""

    def __init__(self,database,*,isolated_candidate=False):
        if isolated_candidate is not True:
            raise ValueError("explicit isolated supervisor lease candidate required")
        self._tx=PostgresContextStore(database)._transaction
        self._target=database.target

    @staticmethod
    def _worker(conn,principal,project):
        authorize_project(conn,principal,project,operation="task.execution.claim")
        authorize_project(conn,principal,project,operation="task.read")
        key=(principal.tenant_id,project,principal.user_id)
        if _subject(conn,*key)[1]!="service":
            raise AccessDenied("service worker required")
        return key

    @staticmethod
    def _reviewer(conn,reviewer,project,worker):
        authorize_project(conn,reviewer,project,operation="task.execution.recover")
        authorize_project(conn,reviewer,project,operation="task.read")
        key=(reviewer.tenant_id,project,worker)
        if (reviewer.user_id==worker or _subject(conn,*key[:2],reviewer.user_id)[1]!="human"
                or _subject(conn,*key)[1]!="service"):
            raise AccessDenied("independent human review required")
        return key,Principal(reviewer.tenant_id,worker)

    @staticmethod
    def _clear(conn,principal,project):
        if project_claim_pending(conn,principal,project):
            raise Conflict("unresolved project worker claim; inspect native state")

    @staticmethod
    def _match(row,fence,now):
        if (type(fence) is not SupervisorLeaseFence or row is None or row[2] not in _ACTIVE
                or (row[0],row[1])!=(fence.generation,fence.token) or now>=row[5]):
            raise Conflict("supervisor lease unavailable; inspect current state")

    def acquire(self,principal,project):
        with self._tx(read_only=False) as conn:
            key=self._worker(conn,principal,project)
            _acquire_project_supervision_lock(conn,principal,project)
            row=_latest(conn,key)
            now=_now(conn,row)
            if row and row[2] not in _TERMINAL:
                raise Conflict("supervisor lease requires current holder or operator recovery")
            self._clear(conn,principal,project)
            token=uuid4().hex
            generation=_append(conn,key,row,"acquired",principal.user_id,now,now+LEASE_SECONDS,token)
            result=SupervisorLeaseFence(generation,token)
        return result

    def renew(self,principal,project,fence):
        return self._renew(principal,project,fence,idle_only=False)

    def renew_idle(self,principal,project,fence):
        """Rotate only while the current fence is live and no native claim is pending."""
        return self._renew(principal,project,fence,idle_only=True)

    def _renew(self,principal,project,fence,*,idle_only):
        with self._tx(read_only=False) as conn:
            key=self._worker(conn,principal,project)
            _acquire_project_supervision_lock(conn,principal,project)
            row=_latest(conn,key)
            now=_now(conn,row)
            self._match(row,fence,now)
            if idle_only:
                self._clear(conn,principal,project)
            token=uuid4().hex
            generation=_append(conn,key,row,"renewed",principal.user_id,now,now+LEASE_SECONDS,token)
            result=SupervisorLeaseFence(generation,token)
        return result

    def release(self,principal,project,fence):
        with self._tx(read_only=False) as conn:
            key=self._worker(conn,principal,project)
            _acquire_project_supervision_lock(conn,principal,project)
            row=_latest(conn,key)
            now=_now(conn,row)
            self._match(row,fence,now)
            self._clear(conn,principal,project)
            generation=_append(conn,key,row,"released",principal.user_id,now,row[5],row[1])
        return dict(state="released",generation=generation,dispatch_enabled=False)

    def inspect(self,reviewer,project,worker):
        _identifier(worker,"worker")
        with self._tx(read_only=True) as conn:
            key,principal=self._reviewer(conn,reviewer,project,worker)
            row=_latest(conn,key)
            now=_now(conn,row)
            pending=project_claim_pending(conn,principal,project)
            state="absent" if row is None else ("expired" if row[2] in _ACTIVE and now>=row[5] else row[2])
            return dict(state=state,generation=row[0] if row else None,
                expires_at=row[5] if row else None,project_claim_pending=pending,dispatch_enabled=False)

    def _review(self,conn,reviewer,key,principal,row,now):
        pending=project_claim_pending(conn,principal,key[1])
        state="absent" if row is None else ("expired" if row[2] in _ACTIVE and now>=row[5] else row[2])
        eligible=state=="expired" and not pending
        digest=None
        if eligible:
            # Bind the exact row, including the private random fence, without
            # exposing it. Current clock time is deliberately not in the digest:
            # expiry and pending claims are rechecked under the write lock.
            evidence=["uaip-isolated-lease-recovery-v1",CANDIDATE.digest,
                self._target.database,self._target.role,reviewer.user_id,list(key),list(row),pending]
            digest="sha256:"+hashlib.sha256(json.dumps(evidence,separators=(",",":"),
                ensure_ascii=True,allow_nan=False).encode("utf-8")).hexdigest()
        return dict(state=state,generation=row[0] if row else None,
            expires_at=row[5] if row else None,project_claim_pending=pending,
            recovery_eligible=eligible,review_digest=digest,dispatch_enabled=False)

    def preview_recovery(self,reviewer,project,worker):
        """Read-only independent human review; no fence or task metadata returned."""
        _identifier(worker,"worker")
        with self._tx(read_only=True) as conn:
            key,principal=self._reviewer(conn,reviewer,project,worker)
            row=_latest(conn,key)
            return self._review(conn,reviewer,key,principal,row,_now(conn,row))

    def recover_reviewed(self,reviewer,project,worker,*,expected_generation,expected_review_digest,consent=False):
        """Record only the explicitly reviewed expired lease transition."""
        _identifier(worker,"worker")
        _generation(expected_generation)
        if (consent is not True or type(expected_review_digest) is not str
                or not re.fullmatch(r"sha256:[a-f0-9]{64}",expected_review_digest)):
            raise ValueError("explicit exact lease recovery review required")
        with self._tx(read_only=False) as conn:
            key,principal=self._reviewer(conn,reviewer,project,worker)
            _acquire_project_supervision_lock(conn,principal,project)
            row=_latest(conn,key)
            now=_now(conn,row)
            review=self._review(conn,reviewer,key,principal,row,now)
            if (not review["recovery_eligible"] or review["generation"]!=expected_generation
                    or review["review_digest"]!=expected_review_digest):
                raise Conflict("expired supervisor lease review changed or unavailable")
            generation=_append(conn,key,row,"recovered",reviewer.user_id,now,row[5],row[1])
        return dict(state="recovered",generation=generation,review_digest=expected_review_digest,
                    dispatch_enabled=False)

    def recover_expired(self,reviewer,project,worker,*,expected_generation,consent=False):
        _identifier(worker,"worker")
        _generation(expected_generation)
        if consent is not True:
            raise ValueError("explicit independent lease recovery consent required")
        with self._tx(read_only=False) as conn:
            key,principal=self._reviewer(conn,reviewer,project,worker)
            _acquire_project_supervision_lock(conn,principal,project)
            row=_latest(conn,key)
            now=_now(conn,row)
            if (row is None or row[0]!=expected_generation or row[2] not in _ACTIVE or now<row[5]):
                raise Conflict("expired supervisor lease changed or unavailable")
            self._clear(conn,principal,project)
            generation=_append(conn,key,row,"recovered",reviewer.user_id,now,row[5],row[1])
        return dict(state="recovered",generation=generation,dispatch_enabled=False)

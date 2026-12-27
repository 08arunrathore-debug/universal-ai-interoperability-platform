"""Private host-local supervision history; never authority to execute or retry."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from .identity_cli import _existing_private_path
from .postgres_workflow_supervisor import _FAILURE_BLOCKERS, _STEPS

_TERMINAL=("completed","claim_acquired","inspection_required","stopped","poll_limit","failed")
_REVIEWABLE=("started","claim_acquired","inspection_required","failed")
_COUNTER_NUMERIC=("workflow_count","rounds","steps_started","steps_finished","errors")
_COUNTER_FIELDS=frozenset((*_COUNTER_NUMERIC,"outcomes"))
_PENDING="acknowledged_at IS NULL AND (state IN ('started','claim_acquired','inspection_required','failed'))"
_COLUMNS="run_id,scope_digest,started_at,finished_at,state,counters,acknowledged_at"
_RECEIPT_COLUMNS="run_id,scope_digest,review_digest,execution_as_of,acknowledged_at"
_RECEIPT_SQL="""CREATE TABLE workflow_review_receipts (
    run_id TEXT PRIMARY KEY REFERENCES workflow_runs(run_id),
    scope_digest TEXT NOT NULL, review_digest TEXT NOT NULL,
    execution_as_of TEXT NOT NULL, acknowledged_at TEXT NOT NULL
)"""

_STARTUP_COLUMNS="run_id,scope_digest,preflight_digest,expected_preflight_digest,execution_as_of"
_STARTUP_SQL="""CREATE TABLE workflow_startup_receipts (
    run_id TEXT PRIMARY KEY REFERENCES workflow_runs(run_id),
    scope_digest TEXT NOT NULL, preflight_digest TEXT NOT NULL,
    expected_preflight_digest TEXT, execution_as_of TEXT NOT NULL,
    CHECK(expected_preflight_digest IS NULL OR expected_preflight_digest=preflight_digest)
)"""


_POLICY_COLUMNS="run_id,scope_digest,project_claim_fence_required"
_POLICY_SQL="""CREATE TABLE workflow_run_policies (
    run_id TEXT PRIMARY KEY REFERENCES workflow_runs(run_id),
    scope_digest TEXT NOT NULL,
    project_claim_fence_required INTEGER NOT NULL CHECK(project_claim_fence_required=1)
)"""


def _now():
    return datetime.now(timezone.utc).isoformat()


def scope_digest(deployment,pins):
    """Only a correlation fingerprint; contains no secret or reusable grant."""
    value=[deployment.endpoint.host,deployment.endpoint.port,deployment.schema_version,
           deployment.recovery_activation,
           sorted((name,db.target.database,db.target.role) for name,db in deployment.databases.items()),
           [(p.principal.tenant_id,p.principal.user_id,p.project,p.workflow_id,p.expected_digest) for p in pins]]
    return hashlib.sha256(json.dumps(value,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()


class NativeWorkflowJournal:
    """Explicit, existing private SQLite file on a single trusted POSIX host.

    An advisory file lock prevents overlapping journal runs and acknowledgement
    while a cooperating process is active. PostgreSQL remains authoritative.
    """
    def __init__(self,path):
        self.path=_existing_private_path(str(path))
        if not Path(path).is_absolute():
            raise ValueError("absolute journal path required")
        self._fd=None
        self._run_id=None
        with self._connection(read_only=True) as conn:
            self._verify(conn)

    @classmethod
    def initialize(cls,path):
        """Explicit operator action on an existing empty mode-0600 file."""
        if not Path(path).is_absolute():
            raise ValueError("absolute journal path required")
        path=_existing_private_path(str(path))
        fd=cls._lock(path)
        try:
            if path.stat().st_size!=0:
                raise ValueError("empty private journal file required")
            conn=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=1)
            try:
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("PRAGMA foreign_keys=ON")
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("""CREATE TABLE workflow_runs (
                        run_id TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, started_at TEXT NOT NULL,
                        finished_at TEXT, state TEXT NOT NULL CHECK(state IN
                        ('started','completed','claim_acquired','inspection_required','stopped','poll_limit','failed')),
                        counters TEXT, acknowledged_at TEXT,
                        CHECK((state='started' AND finished_at IS NULL AND counters IS NULL)
                        OR (state!='started' AND finished_at IS NOT NULL AND counters IS NOT NULL))
                    )""")
                    conn.execute(_RECEIPT_SQL)
                    conn.execute("PRAGMA user_version=2")
            finally:
                conn.close()
        finally:
            os.close(fd)
        return cls(path)

    @staticmethod
    def _lock(path):
        import fcntl
        _existing_private_path(str(path))
        fd=os.open(path,os.O_RDONLY | getattr(os,"O_NOFOLLOW",0))
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    @contextmanager
    def _connection(self,*,read_only=False):
        _existing_private_path(str(self.path))
        conn=sqlite3.connect(self.path.as_uri()+("?mode=ro" if read_only else "?mode=rw"),
                             uri=True,timeout=1)
        try:
            # SQLite foreign-key enforcement is per connection, not persistent.
            conn.execute("PRAGMA foreign_keys=ON")
            if not read_only:
                conn.execute("PRAGMA synchronous=FULL")
            with conn:
                yield conn
        finally:
            conn.close()

    @classmethod
    def _verify(cls,conn):
        version=conn.execute("PRAGMA user_version").fetchone()
        if version not in ((1,),(2,),(3,),(4,)):
            raise RuntimeError("workflow journal inventory unavailable")
        expected={("workflow_runs","table")}
        if version[0]>=2:
            expected.add(("workflow_review_receipts","table"))
        if version[0]>=3:
            expected.add(("workflow_startup_receipts","table"))
        if version[0]>=4:
            expected.add(("workflow_run_policies","table"))
        if (conn.execute("PRAGMA journal_mode").fetchone()!=("delete",)
                or set(conn.execute("SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall())!=expected
                or tuple(row[1] for row in conn.execute("PRAGMA table_info(workflow_runs)"))!=tuple(_COLUMNS.split(","))
                or (version[0]>=2 and tuple(row[1] for row in conn.execute(
                    "PRAGMA table_info(workflow_review_receipts)"))!=tuple(_RECEIPT_COLUMNS.split(",")))
                or (version[0]>=3 and tuple(row[1] for row in conn.execute(
                    "PRAGMA table_info(workflow_startup_receipts)"))!=tuple(_STARTUP_COLUMNS.split(",")))
                or (version[0]>=4 and tuple(row[1] for row in conn.execute(
                    "PRAGMA table_info(workflow_run_policies)"))!=tuple(_POLICY_COLUMNS.split(",")))):
            raise RuntimeError("workflow journal inventory unavailable")
        # Check the entire policy inventory, not just a selected/paged run.
        # Foreign keys alone cannot validate a duplicated scope fingerprint or
        # detect orphan rows inserted by older/offline SQLite connections.
        if version[0]>=4 and conn.execute("""SELECT 1 FROM workflow_run_policies p
                LEFT JOIN workflow_runs r ON r.run_id=p.run_id
                WHERE r.run_id IS NULL OR p.scope_digest IS NOT r.scope_digest
                    OR typeof(p.project_claim_fence_required)!='integer'
                    OR p.project_claim_fence_required IS NOT 1
                    OR typeof(p.run_id)!='text' OR length(p.run_id)!=32
                    OR p.run_id GLOB '*[^0-9a-f]*'
                    OR typeof(p.scope_digest)!='text' OR length(p.scope_digest)!=64
                    OR p.scope_digest GLOB '*[^0-9a-f]*' LIMIT 1""").fetchone():
            raise RuntimeError("invalid journal project claim fence policy")
        cls._verify_runs(conn)
        cls._verify_receipts(conn,version[0])
        return version[0]

    @staticmethod
    def _valid_timestamp(value):
        if type(value) is not str or len(value)>64:
            return False
        try:
            stamp=datetime.fromisoformat(value)
            return stamp.utcoffset() is not None and stamp.isoformat()==value
        except (ValueError,OverflowError):
            return False

    @staticmethod
    def _valid_fingerprint(value,length=64):
        return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(length)+"}",value) is not None

    @classmethod
    def _verify_runs(cls,conn):
        # Validate the base observations as well as their dependent records:
        # corrupt terminal state/counters must not become a clear restart gate.
        for run,scope,started,finished,state,counters,ack in conn.execute(
                "SELECT "+_COLUMNS+" FROM workflow_runs"):
            if (not cls._valid_fingerprint(run,32) or not cls._valid_fingerprint(scope)
                    or not cls._valid_timestamp(started)
                    or (ack is not None and (state not in _REVIEWABLE or not cls._valid_timestamp(ack)))):
                raise RuntimeError("invalid journal run record")
            if state=="started":
                if finished is not None or counters is not None:
                    raise RuntimeError("invalid journal run record")
            elif state in _TERMINAL:
                if not cls._valid_timestamp(finished) or counters is None:
                    raise RuntimeError("invalid journal run record")
                cls._read_counters(state,counters)
            else:
                raise RuntimeError("invalid journal run record")

    @classmethod
    def _verify_receipts(cls,conn,version):
        # Validate all stored receipts, not just the current history page.
        # A review receipt is meaningful only alongside its matching
        # acknowledgement on a run that actually required operator review.
        if version>=2:
            for run,scope,digest,observed,ack,linked_scope,linked_ack,state in conn.execute("""
                    SELECT e.run_id,e.scope_digest,e.review_digest,e.execution_as_of,e.acknowledged_at,
                           r.scope_digest,r.acknowledged_at,r.state
                    FROM workflow_review_receipts e LEFT JOIN workflow_runs r ON r.run_id=e.run_id"""):
                if (not cls._valid_fingerprint(run,32) or not cls._valid_fingerprint(scope)
                        or not cls._valid_fingerprint(digest) or scope!=linked_scope or ack!=linked_ack
                        or state not in _REVIEWABLE
                        or not cls._valid_timestamp(observed) or not cls._valid_timestamp(ack)):
                    raise RuntimeError("invalid journal review receipt")
        if version>=3:
            for run,scope,digest,expected,observed,linked_scope in conn.execute("""
                    SELECT e.run_id,e.scope_digest,e.preflight_digest,e.expected_preflight_digest,
                           e.execution_as_of,r.scope_digest
                    FROM workflow_startup_receipts e LEFT JOIN workflow_runs r ON r.run_id=e.run_id"""):
                if (not cls._valid_fingerprint(run,32) or not cls._valid_fingerprint(scope)
                        or scope!=linked_scope):
                    raise RuntimeError("invalid journal startup receipt")
                try:
                    cls._startup_fields(dict(preflight_digest=digest,expected_preflight_digest=expected,
                                             execution_as_of=observed))
                except ValueError:
                    raise RuntimeError("invalid journal startup receipt") from None
        # v4 guarded runs have never permitted manual acknowledgement. Missing
        # receipts on acknowledged guarded runs are inconsistent, unlike
        # older/unmarked records which may have legitimate manual attestations.
        if version>=4 and conn.execute("""SELECT 1 FROM workflow_run_policies p
                JOIN workflow_runs r ON r.run_id=p.run_id
                LEFT JOIN workflow_review_receipts e ON e.run_id=r.run_id
                WHERE r.acknowledged_at IS NOT NULL AND e.run_id IS NULL LIMIT 1""").fetchone():
            raise RuntimeError("guarded journal acknowledgement missing review receipt")

    @staticmethod
    def _require_policy_version(version,require_project_claim_fence):
        if require_project_claim_fence and version<4:
            raise RuntimeError("upgrade journal to version 4 before guarded startup")

    def check_launch_policy(self,*,require_project_claim_fence=False):
        """Read-only compatibility check; does not reserve or authorize a run."""
        if type(require_project_claim_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        with self._connection(read_only=True) as conn:
            conn.execute("BEGIN")
            self._require_policy_version(self._verify(conn),require_project_claim_fence)

    def upgrade(self,*,target_version=2):
        """Explicit locked one-version upgrade; preserve all old observations."""
        if type(target_version) is not int or target_version not in (2,3,4):
            raise ValueError("explicit supported journal upgrade target required")
        fd=self._lock(self.path)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if self._verify(conn)!=target_version-1:
                    raise RuntimeError("previous journal version required")
                if target_version==2:
                    conn.execute(_RECEIPT_SQL)
                    conn.execute("PRAGMA user_version=2")
                elif target_version==3:
                    conn.execute(_STARTUP_SQL)
                    conn.execute("PRAGMA user_version=3")
                else:
                    conn.execute(_POLICY_SQL)
                    conn.execute("PRAGMA user_version=4")
        finally:
            os.close(fd)

    @staticmethod
    def _startup_fields(evidence):
        """Allow only a bounded observed digest, optional expected digest and clock."""
        if type(evidence) is not dict or set(evidence)!={"preflight_digest","expected_preflight_digest","execution_as_of"}:
            raise ValueError("valid startup observation required")
        observed=evidence["preflight_digest"]
        expected=evidence["expected_preflight_digest"]
        as_of=evidence["execution_as_of"]
        if (type(observed) is not str or not re.fullmatch(r"[a-f0-9]{64}",observed)
                or (expected is not None and (type(expected) is not str or expected!=observed))
                or type(as_of) is not str or len(as_of)>64):
            raise ValueError("valid startup observation required")
        if not NativeWorkflowJournal._valid_timestamp(as_of):
            raise ValueError("valid startup observation timestamp required")
        return observed,expected,as_of

    @staticmethod
    def _insert_startup_receipt(conn,run_id,digest,fields):
        conn.execute("INSERT INTO workflow_startup_receipts VALUES (?,?,?,?,?)",
                     (run_id,digest,*fields))

    @classmethod
    def _read_startup_receipt(cls,conn,run_id,digest):
        row=conn.execute("SELECT "+_STARTUP_COLUMNS+
            " FROM workflow_startup_receipts WHERE run_id=?",(run_id,)).fetchone()
        if row is None:
            return None
        receipt=dict(zip(_STARTUP_COLUMNS.split(","),row))
        if receipt["scope_digest"]!=digest:
            raise RuntimeError("startup receipt scope mismatch")
        cls._startup_fields({k:receipt[k] for k in
                            ("preflight_digest","expected_preflight_digest","execution_as_of")})
        return receipt

    @staticmethod
    def _read_policy(conn,version,run_id,digest):
        if version<4:
            return False
        row=conn.execute("SELECT scope_digest,project_claim_fence_required FROM workflow_run_policies WHERE run_id=?",
                         (run_id,)).fetchone()
        if row is None:
            return False
        if row[0]!=digest or type(row[1]) is not int or row[1]!=1:
            raise RuntimeError("invalid journal project claim fence policy")
        return True

    def start(self,digest,*,before_start=None,require_project_claim_fence=False):
        """Optionally inspect startup gates under the same cooperative run lock."""
        if type(require_project_claim_fence) is not bool:
            raise ValueError("explicit project claim fence flag required")
        if before_start is not None and not callable(before_start):
            raise ValueError("callable startup inspection required")
        if self._fd is not None or type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",digest):
            raise ValueError("valid unused journal and scope fingerprint required")
        fd=self._lock(self.path)
        try:
            fields=None
            inspected_version=None
            if before_start is not None:
                # Do not hold a SQLite write transaction during native inspection.
                with self._connection(read_only=True) as conn:
                    inspected_version=self._verify(conn)
                    self._require_policy_version(inspected_version,require_project_claim_fence)
                    if conn.execute("SELECT 1 FROM workflow_runs WHERE "+_PENDING+" LIMIT 1").fetchone():
                        raise RuntimeError("prior run requires operator inspection")
                observed=before_start()
                if inspected_version>=3:
                    fields=self._startup_fields(observed)
            run_id=uuid4().hex
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                version=self._verify(conn)
                self._require_policy_version(version,require_project_claim_fence)
                if inspected_version is not None and version!=inspected_version:
                    raise RuntimeError("journal inventory changed during startup")
                if conn.execute("SELECT 1 FROM workflow_runs WHERE "+_PENDING+" LIMIT 1").fetchone():
                    raise RuntimeError("prior run requires operator inspection")
                conn.execute("""INSERT INTO workflow_runs(run_id,scope_digest,started_at,state)
                    VALUES (?,?,?,'started')""",(run_id,digest,_now()))
                # Commit policy with the run, before polling; terminal writes
                # cannot remove the policy and legacy executables reject v4.
                if require_project_claim_fence:
                    conn.execute("INSERT INTO workflow_run_policies VALUES (?,?,1)",(run_id,digest))
                if fields is not None:
                    self._insert_startup_receipt(conn,run_id,digest,fields)
            self._fd,self._run_id=fd,run_id
            return run_id
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _valid_counter_values(counters):
        outcomes=counters.get("outcomes")
        return (type(outcomes) is dict and set(outcomes)==set(_STEPS)
                and all(type(counters.get(k)) is int and 0<=counters[k]<=1920 for k in _COUNTER_NUMERIC)
                and all(type(v) is int and 0<=v<=1920 for v in outcomes.values())
                and counters["steps_finished"]==sum(outcomes.values())
                and counters["steps_started"]>=counters["steps_finished"])

    @staticmethod
    def _blocker_counts(blocker,counters):
        started,finished=counters.get("steps_started"),counters.get("steps_finished")
        if type(started) is not int or type(finished) is not int:
            return False
        if blocker=="project_supervisor_contended":
            return started==finished==0
        if blocker=="project_supervisor_guard_lost":
            return started in (finished,finished+1)
        return started==finished+1

    @classmethod
    def _counters(cls,status):
        # Persist only explicit aggregate keys, never attention, identifiers,
        # exception text or caller-provided extra fields.
        if (status["state"] not in _TERMINAL or status["dispatch_enabled"] is not False
                or status["in_flight"] is not False or not cls._valid_counter_values(status)):
            raise ValueError("invalid terminal supervisor counters")
        counters=dict({k:status[k] for k in _COUNTER_NUMERIC},outcomes=dict(status["outcomes"]))
        if "failure_blocker" in status:
            blocker=status["failure_blocker"]
            if (type(blocker) is not str or blocker not in _FAILURE_BLOCKERS.values()
                    or status["state"]!="failed" or status["errors"]!=1
                    or not cls._blocker_counts(blocker,status)):
                raise ValueError("invalid terminal supervisor blocker")
            counters["failure_blocker"]=blocker
        return counters

    def finish(self,run_id,status):
        if self._fd is None or run_id!=self._run_id:
            raise RuntimeError("active journal run required")
        try:
            counters=self._counters(status)
            with self._connection() as conn:
                self._verify(conn)
                result=conn.execute("""UPDATE workflow_runs SET state=?,finished_at=?,counters=?
                    WHERE run_id=? AND state='started' AND acknowledged_at IS NULL""",
                    (status["state"],_now(),json.dumps(counters,separators=(",",":")),run_id))
                if result.rowcount!=1:
                    raise RuntimeError("journal run no longer active")
        finally:
            os.close(self._fd)
            self._fd,self._run_id=None,None

    def snapshot(self,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("bounded journal history required")
        records=[]
        with self._connection(read_only=True) as conn:
            conn.execute("BEGIN")
            version=self._verify(conn)
            rows=conn.execute("SELECT "+_COLUMNS+" FROM workflow_runs ORDER BY rowid DESC LIMIT ?",(limit,)).fetchall()
            pending=conn.execute("SELECT count(*) FROM workflow_runs WHERE "+_PENDING).fetchone()[0]
            for row in rows:
                record=dict(zip(_COLUMNS.split(","),row))
                record["counters"]=self._read_counters(record["state"],record["counters"])
                if version>=2:
                    receipt=conn.execute("SELECT "+_RECEIPT_COLUMNS+
                        " FROM workflow_review_receipts WHERE run_id=?",(record["run_id"],)).fetchone()
                    record["review_receipt"]=dict(zip(_RECEIPT_COLUMNS.split(","),receipt)) if receipt else None
                if version>=3:
                    record["startup_receipt"]=self._read_startup_receipt(conn,record["run_id"],record["scope_digest"])
                if self._read_policy(conn,version,record["run_id"],record["scope_digest"]):
                    record["project_claim_fence_required"]=True
                records.append(record)
        return dict(runs=records,pending_review=pending,authority="host_local_observation")

    @contextmanager
    def preflight(self):
        """Read pending review gate while excluding cooperating local writers."""
        fd=self._lock(self.path)
        try:
            with self._connection(read_only=True) as conn:
                conn.execute("BEGIN")
                version=self._verify(conn)
                pending=conn.execute("SELECT count(*) FROM workflow_runs WHERE "+_PENDING).fetchone()[0]
            yield dict(version=version,pending_review=pending)
        finally:
            os.close(fd)

    @staticmethod
    def _unique_json_fields(pairs):
        fields={}
        for name,value in pairs:
            if name in fields:
                raise ValueError("duplicate journal counter field")
            fields[name]=value
        return fields

    @classmethod
    def _read_counters(cls,state,raw_counters):
        if raw_counters is None:
            return None
        if type(raw_counters) is not str or len(raw_counters)>4096:
            raise RuntimeError("invalid journal counters")
        try:
            counters=json.loads(raw_counters,object_pairs_hook=cls._unique_json_fields)
        except (ValueError,RecursionError):
            raise RuntimeError("invalid journal counters") from None
        if type(counters) is not dict:
            raise RuntimeError("invalid journal counters")
        if "failure_blocker" in counters:
            blocker=counters["failure_blocker"]
            if (type(blocker) is not str or blocker not in _FAILURE_BLOCKERS.values()
                    or state!="failed" or type(counters.get("errors")) is not int
                    or counters["errors"]!=1
                    or not cls._blocker_counts(blocker,counters)):
                raise RuntimeError("invalid journal failure blocker")
        if (set(counters)-{"failure_blocker"}!=_COUNTER_FIELDS
                or not cls._valid_counter_values(counters)):
            raise RuntimeError("invalid journal counters")
        return counters

    @contextmanager
    def review(self,run_id,digest):
        """Read one exact matching run under the cooperative local lock."""
        if (type(run_id) is not str or not re.fullmatch(r"[a-f0-9]{32}",run_id)
                or type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",digest)):
            raise ValueError("explicit run and scope fingerprint required")
        fd=self._lock(self.path)
        try:
            with self._connection(read_only=True) as conn:
                conn.execute("BEGIN")
                version=self._verify(conn)
                row=conn.execute("""SELECT state,acknowledged_at,counters FROM workflow_runs
                    WHERE run_id=? AND scope_digest=?""",(run_id,digest)).fetchone()
                if row is None:
                    raise RuntimeError("matching journal observation unavailable")
                recorded=dict(state=row[0],acknowledged=row[1] is not None,version=version)
                blocker=(self._read_counters(row[0],row[2]) or {}).get("failure_blocker")
                if blocker is not None:
                    recorded["failure_blocker"]=blocker
                if self._read_policy(conn,version,run_id,digest):
                    recorded["project_claim_fence_required"]=True
                if version>=3:
                    recorded["startup_receipt"]=self._read_startup_receipt(conn,run_id,digest)
            yield recorded
        finally:
            os.close(fd)

    @staticmethod
    def _insert_review_receipt(conn,run_id,digest,review_digest,execution_as_of,stamp):
        conn.execute("INSERT INTO workflow_review_receipts VALUES (?,?,?,?,?)",
                     (run_id,digest,review_digest,execution_as_of,stamp))

    def _commit_review(self,run_id,digest,state,review_digest,execution_as_of):
        """Called only inside the matching review lock after fresh inspection."""
        if (not self._valid_fingerprint(review_digest) or not self._valid_timestamp(execution_as_of)):
            raise ValueError("valid review evidence required")
        stamp=_now()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if self._verify(conn)<2:
                raise RuntimeError("upgrade journal before recording review receipts")
            result=conn.execute("UPDATE workflow_runs SET acknowledged_at=? WHERE run_id=? AND scope_digest=? AND state=? AND "+_PENDING,
                                (stamp,run_id,digest,state))
            if result.rowcount!=1:
                raise RuntimeError("matching unreviewed run not found")
            self._insert_review_receipt(conn,run_id,digest,review_digest,execution_as_of,stamp)
        return dict(run_id=run_id,scope_digest=digest,review_digest=review_digest,
                    execution_as_of=execution_as_of,acknowledged_at=stamp)

    def acknowledge(self,run_id,*,confirmed=False):
        """Attest legacy external inspection; recorded claim conflicts require evidence."""
        if confirmed is not True or type(run_id) is not str or not re.fullmatch(r"[a-f0-9]{32}",run_id):
            raise ValueError("explicit inspected run acknowledgement required")
        fd=self._lock(self.path)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                version=self._verify(conn)
                row=conn.execute("SELECT state,counters,scope_digest FROM workflow_runs WHERE run_id=? AND "+_PENDING,
                                 (run_id,)).fetchone()
                if row is None:
                    raise RuntimeError("unreviewed run not found")
                if self._read_policy(conn,version,run_id,row[2]):
                    raise RuntimeError("recorded project claim fence policy requires evidence-bound review")
                if "failure_blocker" in (self._read_counters(row[0],row[1]) or {}):
                    raise RuntimeError("recorded claim conflict requires evidence-bound review")
                result=conn.execute("UPDATE workflow_runs SET acknowledged_at=? WHERE run_id=? AND "+_PENDING,
                                    (_now(),run_id))
                if result.rowcount!=1:
                    raise RuntimeError("unreviewed run not found")
        finally:
            os.close(fd)

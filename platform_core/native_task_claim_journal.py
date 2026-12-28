"""Private host-local task poll history, not authorization or claim evidence."""
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import sqlite3
from uuid import uuid4

from .identity_cli import _existing_private_path

_COLUMNS=("run_id","scope_digest","max_rounds","started_at","finished_at","state","rounds","acknowledged_at")
_PENDING="acknowledged_at IS NULL AND state IN ('started','claim_acquired','inspection_required')"
_REVIEWABLE=("started","claim_acquired","inspection_required")
_TERMINAL=("poll_limit","stopped","claim_acquired","inspection_required")
_COLUMNS_V2=(*_COLUMNS,"evidence_required")
_RECEIPT_COLUMNS=("run_id","scope_digest","review_digest","execution_as_of","acknowledged_at")
_RECEIPT_SQL="""CREATE TABLE task_poll_review_receipts (
    run_id TEXT PRIMARY KEY REFERENCES task_poll_runs(run_id),
    scope_digest TEXT NOT NULL, review_digest TEXT NOT NULL,
    execution_as_of TEXT NOT NULL, acknowledged_at TEXT NOT NULL
)"""


def _hex(value,length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(length)+"}",value) is not None


def _now():
    return datetime.now(timezone.utc).isoformat()


def _time(value):
    try:
        stamp=datetime.fromisoformat(value)
        return stamp.utcoffset() is not None and stamp.utcoffset().total_seconds()==0 and stamp.isoformat()==value
    except (ValueError,TypeError,OverflowError):
        return False


def _valid_rounds(state,rounds,limit):
    return (type(limit) is int and 1<=limit<=60 and type(rounds) is int and 0<=rounds<=limit
            and (state!="claim_acquired" or rounds>=1)
            and (state!="poll_limit" or rounds==limit))


class NativeTaskClaimJournal:
    """A dedicated, pre-initialized mode-0600 SQLite journal on a trusted POSIX host.

    A cooperative exclusive lock spans each polling run; an unfinished or
    attention-required run blocks every subsequent use until explicitly reviewed.
    Scope fingerprints bind the poll route. In guarded-batch or guarded-run mode an
    inspection-required round count is a conservative upper bound when no
    validated response was observed; it is never native execution evidence.
    For a supervised request the record limit is the full rounds-times-batches
    bound, with one start and one terminal observation per HTTP request.
    """
    def __init__(self,path):
        if not Path(path).is_absolute():
            raise ValueError("absolute private journal path required")
        self.path=_existing_private_path(str(path))
        self._fd=None
        self._run_id=None
        self._session_fd=None
        self._session_token=None
        with self._connection(read_only=True) as conn:
            conn.execute("BEGIN")
            self._verify(conn)

    @staticmethod
    def _lock(path):
        import fcntl
        _existing_private_path(str(path))
        fd=os.open(path,os.O_RDONLY | getattr(os,"O_NOFOLLOW",0))
        try:
            fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    @classmethod
    def initialize(cls,path):
        if not Path(path).is_absolute():
            raise ValueError("absolute private journal path required")
        path=_existing_private_path(str(path))
        fd=cls._lock(path)
        try:
            if path.stat().st_size!=0:
                raise ValueError("existing empty private journal file required")
            conn=sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=1)
            try:
                conn.execute("PRAGMA synchronous=FULL")
                with conn:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute("""CREATE TABLE task_poll_runs (
                        run_id TEXT PRIMARY KEY, scope_digest TEXT NOT NULL, max_rounds INTEGER NOT NULL,
                        started_at TEXT NOT NULL, finished_at TEXT, state TEXT NOT NULL, rounds INTEGER,
                        acknowledged_at TEXT,
                        CHECK(state IN ('started','poll_limit','stopped','claim_acquired','inspection_required')),
                        CHECK((state='started' AND finished_at IS NULL AND rounds IS NULL)
                            OR (state!='started' AND finished_at IS NOT NULL AND rounds IS NOT NULL))
                    )""")
                    conn.execute("PRAGMA user_version=1")
            finally:
                conn.close()
        finally:
            os.close(fd)
        return cls(path)

    @contextmanager
    def _connection(self,*,read_only=False):
        _existing_private_path(str(self.path))
        conn=sqlite3.connect(self.path.as_uri()+("?mode=ro" if read_only else "?mode=rw"),uri=True,timeout=1)
        try:
            if not read_only:
                conn.execute("PRAGMA synchronous=FULL")
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _verify(conn):
        version=conn.execute("PRAGMA user_version").fetchone()
        if version not in ((1,),(2,)):
            raise RuntimeError("task poll journal inventory unavailable")
        modern=version==(2,)
        expected={("task_poll_runs","table")}
        if modern:
            expected.add(("task_poll_review_receipts","table"))
        columns=_COLUMNS_V2 if modern else _COLUMNS
        if (conn.execute("PRAGMA journal_mode").fetchone()!=("delete",)
                or set(conn.execute("SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))!=expected
                or tuple(row[1] for row in conn.execute("PRAGMA table_info(task_poll_runs)"))!=columns
                or (modern and tuple(row[1] for row in conn.execute(
                    "PRAGMA table_info(task_poll_review_receipts)"))!=_RECEIPT_COLUMNS)):
            raise RuntimeError("task poll journal inventory unavailable")
        for row in conn.execute("SELECT "+",".join(columns)+" FROM task_poll_runs"):
            run,digest,limit,start,finish,state,rounds,ack=row[:8]
            required=row[8] if modern else 0
            if (not _hex(run,32) or not _hex(digest,64) or type(limit) is not int or not 1<=limit<=60
                    or not _time(start) or type(required) is not int or required not in (0,1)
                    or (ack is not None and (state not in _REVIEWABLE or not _time(ack)))
                    or (state=="started" and (finish is not None or rounds is not None))
                    or (state!="started" and (state not in _TERMINAL or not _time(finish)
                                              or not _valid_rounds(state,rounds,limit)))):
                raise RuntimeError("invalid task poll journal record")
        if modern:
            for row in conn.execute("""SELECT r.run_id,r.scope_digest,r.review_digest,r.execution_as_of,
                    r.acknowledged_at,p.scope_digest,p.acknowledged_at,p.evidence_required
                    FROM task_poll_review_receipts r LEFT JOIN task_poll_runs p ON p.run_id=r.run_id"""):
                run,digest,review,observed,ack,actual,actual_ack,required=row
                if (not _hex(run,32) or not _hex(digest,64) or not _hex(review,64)
                        or not _time(observed) or not _time(ack) or digest!=actual
                        or ack!=actual_ack or required!=1):
                    raise RuntimeError("invalid task poll review receipt")
            if conn.execute("""SELECT 1 FROM task_poll_runs p WHERE p.evidence_required=1
                    AND p.acknowledged_at IS NOT NULL AND NOT EXISTS
                    (SELECT 1 FROM task_poll_review_receipts r WHERE r.run_id=p.run_id) LIMIT 1""").fetchone():
                raise RuntimeError("missing task poll review receipt")
        return version[0]

    def upgrade(self):
        """Explicit transactional v1 -> v2 upgrade; existing observations are legacy."""
        fd=self._lock(self.path)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if self._verify(conn)!=1:
                    raise RuntimeError("version-one task poll journal required")
                conn.execute("ALTER TABLE task_poll_runs ADD COLUMN evidence_required INTEGER NOT NULL DEFAULT 0 CHECK(evidence_required IN (0,1))")
                conn.execute(_RECEIPT_SQL)
                conn.execute("PRAGMA user_version=2")
        finally:
            os.close(fd)

    @contextmanager
    def supervision(self):
        """Exclusive v2 startup gate retained across bounded polling batches."""
        if self._fd is not None or self._session_fd is not None:
            raise RuntimeError("task poll journal already active")
        fd=self._lock(self.path)
        try:
            with self._connection(read_only=True) as conn:
                conn.execute("BEGIN")
                if self._verify(conn)!=2:
                    raise RuntimeError("evidence-bound journal required")
                if conn.execute("SELECT 1 FROM task_poll_runs WHERE "+_PENDING+" LIMIT 1").fetchone():
                    raise RuntimeError("unreviewed task poll run; inspect durable task state")
            self._session_fd,self._session_token=fd,object()
            yield self._session_token
        finally:
            # An abandoned started batch remains durable and pending. Never
            # mark it clean or implicitly acknowledge it on supervisor exit.
            if self._fd==fd:
                self._fd,self._run_id=None,None
            self._session_fd,self._session_token=None,None
            os.close(fd)

    def start(self,digest,max_rounds,*,evidence_required=False,_session=None):
        if (not _hex(digest,64) or type(max_rounds) is not int or not 1<=max_rounds<=60
                or type(evidence_required) is not bool):
            raise ValueError("explicit scope fingerprint and poll limit required")
        if self._fd is not None:
            raise RuntimeError("task poll journal already active")
        if (self._session_fd is not None and _session is not self._session_token
                or self._session_fd is None and _session is not None):
            raise RuntimeError("matching journal supervision session required")
        shared=self._session_fd is not None
        fd=self._session_fd if shared else self._lock(self.path)
        try:
            run_id=uuid4().hex
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                version=self._verify(conn)
                if (version==2)!=evidence_required:
                    raise RuntimeError("journal version requires matching evidence policy")
                if conn.execute("SELECT 1 FROM task_poll_runs WHERE "+_PENDING+" LIMIT 1").fetchone():
                    raise RuntimeError("unreviewed task poll run; inspect durable task state")
                conn.execute("""INSERT INTO task_poll_runs
                    (run_id,scope_digest,max_rounds,started_at,state) VALUES (?,?,?,?,'started')""",
                    (run_id,digest,max_rounds,_now()))
                if evidence_required:
                    conn.execute("UPDATE task_poll_runs SET evidence_required=1 WHERE run_id=?",(run_id,))
            self._fd,self._run_id=fd,run_id
            return run_id
        except BaseException:
            if not shared:
                os.close(fd)
            raise

    def finish(self,run_id,status):
        if self._fd is None or run_id!=self._run_id:
            raise RuntimeError("active task poll journal run required")
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._verify(conn)
                row=conn.execute("SELECT max_rounds FROM task_poll_runs WHERE run_id=? AND state='started' AND acknowledged_at IS NULL",
                                 (run_id,)).fetchone()
                if (row is None or type(status) is not dict
                        or set(status)!={"state","rounds","dispatch_enabled"}
                        or status["dispatch_enabled"] is not False or status["state"] not in _TERMINAL
                        or not _valid_rounds(status["state"],status["rounds"],row[0])):
                    raise ValueError("invalid terminal task poll observation")
                changed=conn.execute("""UPDATE task_poll_runs SET finished_at=?,state=?,rounds=?
                    WHERE run_id=? AND state='started' AND acknowledged_at IS NULL""",
                    (_now(),status["state"],status["rounds"],run_id))
                if changed.rowcount!=1:
                    raise RuntimeError("task poll journal run changed")
        finally:
            if self._fd!=self._session_fd:
                os.close(self._fd)
            self._fd,self._run_id=None,None

    def snapshot(self,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("bounded task poll history required")
        with self._connection(read_only=True) as conn:
            conn.execute("BEGIN")
            version=self._verify(conn)
            columns=_COLUMNS_V2 if version==2 else _COLUMNS
            rows=conn.execute("SELECT "+",".join(columns)+" FROM task_poll_runs ORDER BY rowid DESC LIMIT ?",(limit,)).fetchall()
            pending=conn.execute("SELECT count(*) FROM task_poll_runs WHERE "+_PENDING).fetchone()[0]
            records=[dict(zip(columns,row)) for row in rows]
            if version==2:
                for record in records:
                    receipt=conn.execute("SELECT "+",".join(_RECEIPT_COLUMNS)+" FROM task_poll_review_receipts WHERE run_id=?",
                        (record["run_id"],)).fetchone()
                    record["review_receipt"]=dict(zip(_RECEIPT_COLUMNS,receipt)) if receipt else None
        return dict(runs=records,pending_review=pending,
                    authority="host_local_observation",dispatch_enabled=False)

    def acknowledge(self,run_id,scope_digest,*,confirmed=False):
        """Manual attestation only, after independent native state inspection."""
        if not _hex(run_id,32) or not _hex(scope_digest,64) or confirmed is not True:
            raise ValueError("exact run, scope fingerprint and explicit review confirmation required")
        fd=self._lock(self.path)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                version=self._verify(conn)
                policy=" AND evidence_required=0" if version==2 else ""
                changed=conn.execute("UPDATE task_poll_runs SET acknowledged_at=? WHERE run_id=? AND scope_digest=? AND "+_PENDING+policy,
                                     (_now(),run_id,scope_digest))
                if changed.rowcount!=1:
                    raise RuntimeError("matching unreviewed task poll run unavailable")
        finally:
            os.close(fd)


    @contextmanager
    def review(self,run_id,digest):
        """Hold the cooperative lock for exact v2 native observation and receipt."""
        if not _hex(run_id,32) or not _hex(digest,64):
            raise ValueError("exact run and scope fingerprint required")
        fd=self._lock(self.path)
        try:
            with self._connection(read_only=True) as conn:
                conn.execute("BEGIN")
                if self._verify(conn)!=2:
                    raise RuntimeError("evidence-bound journal required")
                row=conn.execute("SELECT "+",".join(_COLUMNS_V2)+" FROM task_poll_runs WHERE run_id=? AND scope_digest=? AND evidence_required=1",
                                 (run_id,digest)).fetchone()
                if row is None:
                    raise RuntimeError("matching evidence-bound poll run unavailable")
            yield dict(zip(_COLUMNS_V2,row))
        finally:
            os.close(fd)

    def _commit_review(self,record,review_digest,execution_as_of):
        """Called only within review() after native re-observation."""
        if not _hex(review_digest,64) or not _time(execution_as_of):
            raise ValueError("exact current native observation required")
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if self._verify(conn)!=2:
                raise RuntimeError("evidence-bound journal required")
            row=conn.execute("SELECT "+",".join(_COLUMNS_V2)+" FROM task_poll_runs WHERE run_id=?",
                             (record["run_id"],)).fetchone()
            if row is None or dict(zip(_COLUMNS_V2,row))!=record or record["acknowledged_at"] is not None or record["state"] not in _REVIEWABLE:
                raise RuntimeError("matching unreviewed poll run unavailable")
            stamp=_now()
            receipt=(record["run_id"],record["scope_digest"],review_digest,execution_as_of,stamp)
            conn.execute("INSERT INTO task_poll_review_receipts VALUES (?,?,?,?,?)",receipt)
            conn.execute("UPDATE task_poll_runs SET acknowledged_at=? WHERE run_id=?",(stamp,record["run_id"]))
        return dict(zip(_RECEIPT_COLUMNS,receipt))

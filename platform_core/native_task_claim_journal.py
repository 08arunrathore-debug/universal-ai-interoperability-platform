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
    """
    def __init__(self,path):
        if not Path(path).is_absolute():
            raise ValueError("absolute private journal path required")
        self.path=_existing_private_path(str(path))
        self._fd=None
        self._run_id=None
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
        if (conn.execute("PRAGMA user_version").fetchone()!=(1,)
                or conn.execute("PRAGMA journal_mode").fetchone()!=("delete",)
                or set(conn.execute("SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))!={("task_poll_runs","table")}
                or tuple(row[1] for row in conn.execute("PRAGMA table_info(task_poll_runs)"))!=_COLUMNS):
            raise RuntimeError("task poll journal inventory unavailable")
        for run,digest,limit,start,finish,state,rounds,ack in conn.execute(
                "SELECT "+",".join(_COLUMNS)+" FROM task_poll_runs"):
            if (not _hex(run,32) or not _hex(digest,64) or type(limit) is not int or not 1<=limit<=60
                    or not _time(start)
                    or (ack is not None and (state not in _REVIEWABLE or not _time(ack)))
                    or (state=="started" and (finish is not None or rounds is not None))
                    or (state!="started" and (state not in _TERMINAL or not _time(finish)
                                              or not _valid_rounds(state,rounds,limit)))):
                raise RuntimeError("invalid task poll journal record")

    def start(self,digest,max_rounds):
        if not _hex(digest,64) or type(max_rounds) is not int or not 1<=max_rounds<=60:
            raise ValueError("explicit scope fingerprint and poll limit required")
        if self._fd is not None:
            raise RuntimeError("task poll journal already active")
        fd=self._lock(self.path)
        try:
            run_id=uuid4().hex
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._verify(conn)
                if conn.execute("SELECT 1 FROM task_poll_runs WHERE "+_PENDING+" LIMIT 1").fetchone():
                    raise RuntimeError("unreviewed task poll run; inspect durable task state")
                conn.execute("""INSERT INTO task_poll_runs
                    (run_id,scope_digest,max_rounds,started_at,state) VALUES (?,?,?,?,'started')""",
                    (run_id,digest,max_rounds,_now()))
            self._fd,self._run_id=fd,run_id
            return run_id
        except BaseException:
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
            os.close(self._fd)
            self._fd,self._run_id=None,None

    def snapshot(self,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("bounded task poll history required")
        with self._connection(read_only=True) as conn:
            conn.execute("BEGIN")
            self._verify(conn)
            rows=conn.execute("SELECT "+",".join(_COLUMNS)+" FROM task_poll_runs ORDER BY rowid DESC LIMIT ?",(limit,)).fetchall()
            pending=conn.execute("SELECT count(*) FROM task_poll_runs WHERE "+_PENDING).fetchone()[0]
        return dict(runs=[dict(zip(_COLUMNS,row)) for row in rows],pending_review=pending,
                    authority="host_local_observation",dispatch_enabled=False)

    def acknowledge(self,run_id,scope_digest,*,confirmed=False):
        """Manual attestation only, after independent native state inspection."""
        if not _hex(run_id,32) or not _hex(scope_digest,64) or confirmed is not True:
            raise ValueError("exact run, scope fingerprint and explicit review confirmation required")
        fd=self._lock(self.path)
        try:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._verify(conn)
                changed=conn.execute("UPDATE task_poll_runs SET acknowledged_at=? WHERE run_id=? AND scope_digest=? AND "+_PENDING,
                                     (_now(),run_id,scope_digest))
                if changed.rowcount!=1:
                    raise RuntimeError("matching unreviewed task poll run unavailable")
        finally:
            os.close(fd)

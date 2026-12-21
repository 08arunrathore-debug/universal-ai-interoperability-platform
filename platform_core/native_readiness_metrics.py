"""Opt-in host-local aggregate readiness probe counters, durable across restarts."""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import stat
from threading import Lock

_OUTCOMES=("passed","failed","timed_out")


class NativeReadinessMetrics:
    """Trusted host config only; never accepts a request-supplied path or label."""

    def __init__(self,path):
        self.path=Path(path)
        self._access=Lock()
        if not self.path.is_absolute() or not self.path.parent.is_dir():
            raise ValueError("absolute metrics path in a trusted existing directory required")
        try:
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        self._check_file()
        with self._connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS readiness_counts (
                outcome TEXT PRIMARY KEY CHECK(outcome IN ('passed','failed','timed_out')),
                count INTEGER NOT NULL CHECK(count>=0 AND typeof(count)='integer'))""")
            conn.executemany("INSERT OR IGNORE INTO readiness_counts VALUES (?,0)",
                             ((outcome,) for outcome in _OUTCOMES))

    def _check_file(self):
        metadata=self.path.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode&0o077
                or metadata.st_uid!=os.getuid()):
            raise ValueError("private owner-controlled metrics file required")

    def _connection(self):
        self._check_file()
        # No implicit recreation if the operator removes the file.
        return sqlite3.connect(self.path.as_uri()+"?mode=rw",uri=True,timeout=1.0,
                               factory=_ClosingConnection)

    @contextmanager
    def _serialized_connection(self):
        # Competing threads using the same store should not compete for
        # SQLite's writer lock. Bound the wait and retain SQLite's busy
        # timeout for independently opened stores/processes. Never retry
        # a transaction whose commit status may be uncertain.
        if not self._access.acquire(timeout=1.0):
            raise TimeoutError("metrics store access timed out")
        try:
            with self._connection() as conn:
                yield conn
        finally:
            self._access.release()

    def record(self,outcome):
        if outcome not in _OUTCOMES:
            raise ValueError("fixed probe outcome required")
        with self._serialized_connection() as conn:
            result=conn.execute("UPDATE readiness_counts SET count=count+1 WHERE outcome=?",(outcome,))
            if result.rowcount!=1:
                raise RuntimeError("metrics inventory unavailable")

    def snapshot(self):
        with self._serialized_connection() as conn:
            rows=conn.execute("SELECT outcome,count FROM readiness_counts").fetchall()
        counts=dict(rows)
        if set(counts)!=set(_OUTCOMES) or any(type(n) is not int or n<0 for n in counts.values()):
            raise RuntimeError("metrics inventory invalid")
        return {"probe_outcomes":counts,"probes_total":sum(counts.values())}


class _ClosingConnection(sqlite3.Connection):
    def __exit__(self,*args):
        try:
            return super().__exit__(*args)
        finally:
            self.close()

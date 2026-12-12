"""Trusted connection boundaries; no automatic storage backend selection."""
from contextlib import contextmanager
import sqlite3


@contextmanager
def sqlite_connection(path):
    """Preserve the existing file-backed SQLite transaction and row semantics."""
    db=sqlite3.connect(path,timeout=10)
    try:
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            yield db
    finally:
        db.close()

"""Trusted local administrator bootstrap for the SQLite context store.

This command is not an authentication system. The operator must protect the
database directory and independently authenticate users of the application.
"""

import argparse
import os
from pathlib import Path
import sqlite3
import stat
import sys

from .context_store import ContextStore, _identifier


def _check_path(path):
    """Check a private, already existing directory and a safe database file."""
    path = Path(os.path.abspath(path))
    # Reject symlink components, including the final file. This is a local
    # administration tool, not a defense against a hostile same-user process.
    component = Path(path.anchor)
    for part in path.parts[1:]:
        component = component / part
        try:
            if stat.S_ISLNK(component.lstat().st_mode):
                raise ValueError("database path must not contain symlinks")
        except FileNotFoundError:
            if component != path:
                raise ValueError("database parent directory must already exist") from None

    parent = path.parent.stat()
    if not stat.S_ISDIR(parent.st_mode):
        raise ValueError("database parent must be a directory")
    if parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) & 0o077:
        raise ValueError("database parent must be owned by the current user and private (mode 0700 or stricter)")

    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        created = False
    else:
        created = True
    try:
        if created:
            os.fchmod(fd, 0o600)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise ValueError("database must be a current-user-owned regular file with mode 0600 and one link")
    finally:
        os.close(fd)
    return path


def init(db_path, tenant, project, user):
    """Create a project and grant the explicitly named user writer access."""
    for value, name in ((tenant, "tenant"), (project, "project"), (user, "user")):
        _identifier(value, name)
    path = _check_path(db_path)
    store = ContextStore(path)
    with store._connect() as db:
        db.execute("BEGIN IMMEDIATE")
        membership = db.execute(
            "SELECT role FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?",
            (tenant, project, user),
        ).fetchone()
        if membership is not None and membership["role"] != "writer":
            raise ValueError("named user already has a non-writer grant; change it explicitly through trusted administration")
        db.execute("INSERT OR IGNORE INTO projects VALUES (?, ?)", (tenant, project))
        db.execute("INSERT OR IGNORE INTO memberships VALUES (?, ?, ?, 'writer')", (tenant, project, user))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Bootstrap a private local context database as a trusted administrator.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("init", help="create a project and grant one user writer access")
    command.add_argument("--db", required=True, help="SQLite database file in an existing private directory")
    command.add_argument("--tenant", required=True)
    command.add_argument("--project", required=True)
    command.add_argument("--user", required=True)
    args = parser.parse_args(argv)
    try:
        init(args.db, args.tenant, args.project, args.user)
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"setup failed: {exc}", file=sys.stderr)
        return 1
    print("Local project and writer membership initialized.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

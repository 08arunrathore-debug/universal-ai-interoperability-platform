"""Trusted local administrator commands for identity and project membership.

This is not an authentication service. Database access is administrative. Do not
run on a shared or publicly exposed machine; protect the directory and SQLite files.
These commands take identifiers only, never access tokens or credentials. Binding
revocation and project membership revocation are separate operations. Requests
already in progress may finish after revocation.
"""

import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import sys
from urllib.parse import quote

from .context_store import _identifier


class AdminError(Exception):
    """A safe administrative action could not be performed."""


def _existing_private_path(value):
    """Validate an existing private DB; never create a file or follow symlinks.

    This protects against accidental misconfiguration, not a hostile process with
    the same operating-system user, which can race path validation and SQLite open.
    """
    path = Path(os.path.abspath(value))
    current = Path(path.anchor)
    try:
        for part in path.parts[1:]:
            current = current / part
            if stat.S_ISLNK(current.lstat().st_mode):
                raise AdminError("database path must not contain symlinks")
        parent = path.parent.stat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) & 0o077):
            raise AdminError("database directory must be owned by the current user and private")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise AdminError("database must be an existing private mode-0600 regular file with one link")
        finally:
            os.close(fd)
    except OSError:
        raise AdminError("database must be an existing private file") from None
    return path


def _table_columns(db, name):
    # Names here are fixed constants, never command inputs.
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone():
        return set()
    return {row[1] for row in db.execute(f"PRAGMA table_info({name})")}


def _require_schema(db, identity=False):
    required = {"projects": {"tenant_id", "project_id"},
                "memberships": {"tenant_id", "project_id", "user_id", "role"}}
    if identity:
        required["identity_bindings"] = {"issuer", "subject", "tenant_id", "user_id", "active"}
    if any(_table_columns(db, table) != columns for table, columns in required.items()):
        raise AdminError("required schema missing or incompatible; initialize it explicitly")


def _id(value, name):
    try:
        _identifier(value, name)
    except ValueError:
        raise AdminError(f"invalid {name}") from None


def run(args):
    path = _existing_private_path(args.db)
    uri = "file:" + quote(str(path), safe="/") + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        needs_identity = args.command in {"provision", "revoke", "restore"}
        _require_schema(db, identity=needs_identity)
        if args.command == "init-bindings":
            if _table_columns(db, "identity_bindings"):
                _require_schema(db, identity=True)
                return
            db.execute("""CREATE TABLE identity_bindings (
                issuer TEXT NOT NULL, subject TEXT NOT NULL,
                tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
                active INTEGER NOT NULL CHECK(active IN (0, 1)),
                PRIMARY KEY (issuer, subject))""")
            return
        for name in ("issuer", "subject", "tenant", "project", "user"):
            value = getattr(args, name, None)
            if value is not None:
                _id(value, name)
        if args.command in {"provision","restore","grant","set-role","grant-tenant-admin"}:
            if _table_columns(db,"principal_suspensions") and db.execute(
                "SELECT 1 FROM principal_suspensions WHERE tenant_id=? AND user_id=?",(args.tenant,args.user)).fetchone():
                raise AdminError("principal suspended; explicit lifecycle restoration is required first")
        if args.command in {"grant-tenant-admin", "revoke-tenant-admin"}:
            db.execute("""CREATE TABLE IF NOT EXISTS tenant_administrators (
                tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, PRIMARY KEY(tenant_id, user_id))""")
            if args.command == "grant-tenant-admin":
                db.execute("INSERT OR IGNORE INTO tenant_administrators VALUES (?, ?)", (args.tenant, args.user))
            else:
                db.execute("DELETE FROM tenant_administrators WHERE tenant_id=? AND user_id=?", (args.tenant, args.user))
            return
        if args.command == "provision":
            row = db.execute("SELECT tenant_id, user_id, active FROM identity_bindings WHERE issuer=? AND subject=?",
                             (args.issuer, args.subject)).fetchone()
            if row is None:
                db.execute("INSERT INTO identity_bindings VALUES (?, ?, ?, ?, 1)",
                           (args.issuer, args.subject, args.tenant, args.user))
            elif tuple(row) != (args.tenant, args.user, 1):
                raise AdminError("identity already bound or revoked; restore the original binding explicitly")
        elif args.command == "revoke":
            db.execute("UPDATE identity_bindings SET active=0 WHERE issuer=? AND subject=?", (args.issuer, args.subject))
        elif args.command == "restore":
            result = db.execute("""UPDATE identity_bindings SET active=1
                WHERE issuer=? AND subject=? AND tenant_id=? AND user_id=?""",
                (args.issuer, args.subject, args.tenant, args.user))
            if result.rowcount != 1:
                raise AdminError("original identity binding not found")
        elif args.command in {"grant", "set-role", "revoke-membership"}:
            key = (args.tenant, args.project, args.user)
            row = db.execute("SELECT role FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?", key).fetchone()
            if args.command == "grant":
                if not db.execute("SELECT 1 FROM projects WHERE tenant_id=? AND project_id=?", key[:2]).fetchone():
                    raise AdminError("project not found")
                if row and row[0] != args.role:
                    raise AdminError("membership has a different role; use explicit set-role")
                if not row:
                    db.execute("INSERT INTO memberships VALUES (?, ?, ?, ?)", (*key, args.role))
            elif args.command == "set-role":
                if not row or row[0] != args.from_role:
                    raise AdminError("membership missing or existing role differs from --from-role")
                db.execute("UPDATE memberships SET role=? WHERE tenant_id=? AND project_id=? AND user_id=?",
                           (args.role, *key))
            else:
                db.execute("DELETE FROM memberships WHERE tenant_id=? AND project_id=? AND user_id=?", key)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Trusted local administrator only; database access bypasses authorization.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init-bindings", "provision", "revoke", "restore", "grant", "set-role", "revoke-membership",
                 "grant-tenant-admin", "revoke-tenant-admin"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--db", required=True)
        if name in {"provision", "revoke", "restore"}:
            cmd.add_argument("--issuer", required=True)
            cmd.add_argument("--subject", required=True)
        if name in {"provision", "restore", "grant", "set-role", "revoke-membership", "grant-tenant-admin", "revoke-tenant-admin"}:
            cmd.add_argument("--tenant", required=True)
            cmd.add_argument("--user", required=True)
        if name in {"grant", "set-role", "revoke-membership"}:
            cmd.add_argument("--project", required=True)
        if name in {"grant", "set-role"}:
            cmd.add_argument("--role", required=True, choices=("viewer", "writer"))
        if name == "set-role":
            cmd.add_argument("--from-role", required=True, choices=("viewer", "writer"))
    args = parser.parse_args(argv)
    try:
        run(args)
    except AdminError as exc:
        print(f"administration failed: {exc}", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error):
        print("administration failed: unable to access or modify the database", file=sys.stderr)
        return 1
    print("Administrative operation completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

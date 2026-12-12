"""Disposable operator-run three-host MCP acceptance harness.

Only synthetic data; no provider credentials, downloads, or host execution.
Database evidence cannot attest the AI products, read calls or denied requests.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from uuid import uuid4

from .application_registry import ApplicationRegistry
from .artifact_store import ArtifactStore
from .context_store import ContextStore, Principal
from .handoff_store import HandoffStore
from .identity_cli import AdminError, _existing_private_path
from .setup_cli import init

PROJECT = "acceptance"
TENANT = "shared"
OTHER = "isolated"
HOSTS = {"a": "codex", "b": "claude-code", "c": "cursor", "d": "other"}
REPO = Path(__file__).resolve().parents[1]


def _digest(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return "sha256:" + hashlib.sha256(value).hexdigest()


def _private_write(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def prepare(directory):
    """Create a fresh, private workspace; never reuse an existing database."""
    root = Path(directory).absolute()
    # Resolve only to reject symlink ancestors, not to select another target.
    if root.parent.resolve(strict=True) != root.parent:
        raise ValueError("use an existing, canonical private parent directory")
    parent = root.parent.stat()
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError("acceptance parent must be private and owned by the operator")
    root.mkdir(mode=0o700, exist_ok=False)
    database = root / "acceptance.sqlite"
    init(database, TENANT, PROJECT, "a")
    store = ContextStore(database)
    store.provision_project(OTHER, PROJECT)
    for user in ("b", "c"):
        store.set_membership(TENANT, PROJECT, user, "writer")
    store.set_membership(OTHER, PROJECT, "d", "writer")
    ArtifactStore(store)
    HandoffStore(store)
    registry = ApplicationRegistry(store)
    registrations = {}
    for user, kind in HOSTS.items():
        tenant = OTHER if user == "d" else TENANT
        entry = registry.register(Principal(tenant, user), PROJECT, "Acceptance host " + user, kind, "stdio")
        registrations[user] = entry["application_id"]
        config = {"command": sys.executable, "args": [
            "-m", "platform_core.mcp_server", "--db", str(database),
            "--tenant", tenant, "--project", PROJECT, "--user", user,
        ], "cwd": str(REPO)}
        _private_write(root / ("host-" + user + ".json"), {
            "mcpServers": {"acceptance": config}, "application_id": registrations[user],
        })
    plan = {
        "run_id": uuid4().hex, "original": "Synthetic decision " + uuid4().hex,
        "revised": "Synthetic revision " + uuid4().hex,
        "applications": registrations,
    }
    _private_write(root / "operator-plan.json", plan)
    return root


def _load_plan(root):
    source = _existing_private_path(root / "operator-plan.json")
    with source.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("oversized plan")
    plan = json.loads(raw)
    if (not isinstance(plan, dict) or set(plan) != {"run_id", "original", "revised", "applications"}
            or not isinstance(plan["run_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", plan["run_id"])
            or not isinstance(plan["original"], str) or not re.fullmatch(r"Synthetic decision [0-9a-f]{32}", plan["original"])
            or not isinstance(plan["revised"], str) or not re.fullmatch(r"Synthetic revision [0-9a-f]{32}", plan["revised"])
            or not isinstance(plan["applications"], dict) or set(plan["applications"]) != set(HOSTS)
            or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f-]{36}", value)
                   for value in plan["applications"].values())
            or len(set(plan["applications"].values())) != len(HOSTS)):
        raise ValueError("invalid acceptance plan")
    return plan


def review(directory):
    """Read-only review of persisted mutations; no inferred host or denial verdicts."""
    root = Path(directory).absolute()
    plan = _load_plan(root)
    database = _existing_private_path(root / "acceptance.sqlite")
    tag = "acceptance-" + plan["run_id"]
    original_hash = _digest(plan["original"])
    revised_hash = _digest(plan["revised"])
    receipt = original_hash + "\n" + revised_hash + "\n" + original_hash
    checks = {}
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")

        def rows(sql, *args):
            # A disposable acceptance run is intentionally small. Oversized
            # data is a failed review, not an unbounded export.
            result = db.execute(sql, args).fetchmany(65)
            if len(result) > 64:
                raise ValueError("too many acceptance records")
            return [dict(row) for row in result]

        key = (TENANT, PROJECT)
        revisions = rows("""SELECT context_id,version,author,summary,content,content_hash
            FROM context_revisions WHERE tenant_id=? AND project_id=? ORDER BY version""", *key)
        a_rows = [row for row in revisions if row["author"] == "a"]
        c_rows = [row for row in revisions if row["author"] == "c"]
        checks["publisher_revisions"] = (
            len(a_rows) == 2 and a_rows[0]["context_id"] == a_rows[1]["context_id"]
            and [row["version"] for row in a_rows] == [1, 2]
            and [row["summary"] for row in a_rows] == [tag, tag]
            and [row["content"] for row in a_rows] == [plan["original"], plan["revised"]]
            and [row["content_hash"] for row in a_rows] == [original_hash, revised_hash])
        context_id = a_rows[0]["context_id"] if checks["publisher_revisions"] else None
        handoffs = rows("""SELECT handoff_id,author,summary FROM handoffs
            WHERE tenant_id=? AND project_id=?""", *key)
        refs = rows("""SELECT handoff_id,context_id,version FROM handoff_context_refs
            WHERE tenant_id=? AND project_id=?""", *key)
        checks["pinned_handoff"] = (
            context_id is not None and len(handoffs) == 1 and len(refs) == 1
            and handoffs[0]["author"] == "b" and handoffs[0]["summary"] == tag
            and refs[0] == {"handoff_id": handoffs[0]["handoff_id"], "context_id": context_id, "version": 1})
        artifacts = rows("""SELECT artifact_id,author,title,content,content_hash FROM artifacts
            WHERE tenant_id=? AND project_id=?""", *key)
        checks["derived_artifact"] = (
            len(artifacts) == 1 and artifacts[0]["author"] == "b" and artifacts[0]["title"] == tag
            and artifacts[0]["content"] == plan["original"].encode("utf-8")
            and artifacts[0]["content_hash"] == original_hash)
        checks["reader_receipt"] = (
            len(c_rows) == 1 and c_rows[0]["version"] == 1 and c_rows[0]["summary"] == tag + "-receipt"
            and c_rows[0]["content"] == receipt and c_rows[0]["content_hash"] == _digest(receipt))
        checks["no_unexpected_context_writes"] = len(revisions) == 3
        checks["isolated_tenant_empty"] = all(not rows(
            "SELECT 1 FROM " + table + " WHERE tenant_id=? AND project_id=?", OTHER, PROJECT)
            for table in ("context_revisions", "artifacts", "handoffs"))
        roles = rows("SELECT user_id,role FROM memberships WHERE tenant_id=? AND project_id=?", *key)
        checks["final_local_grants"] = (
            {row["user_id"]: row["role"] for row in roles} == {"a": "writer", "b": "writer"}
            and rows("SELECT user_id,role FROM memberships WHERE tenant_id=? AND project_id=?",
                     OTHER, PROJECT) == [{"user_id": "d", "role": "writer"}])
        # Verify server-recorded activity for all four pre-provisioned identities.
        checks["principal_check_ins"] = True
        expected_audits = set()
        for user in HOSTS:
            tenant = OTHER if user == "d" else TENANT
            app = plan["applications"][user]
            evidence = rows("""SELECT a.registered_by,a.transport,a.status,c.last_seen
                FROM applications a JOIN application_connections c USING(tenant_id,project_id,application_id)
                WHERE a.tenant_id=? AND a.project_id=? AND a.application_id=?""", tenant, PROJECT, app)
            if (len(evidence) != 1 or evidence[0]["registered_by"] != user
                    or evidence[0]["transport"] != "stdio" or evidence[0]["status"] != "enabled"
                    or not isinstance(evidence[0]["last_seen"], (int, float))):
                checks["principal_check_ins"] = False
            expected_audits.add((tenant, user, "application.check_in", app, None))
        if checks["publisher_revisions"]:
            expected_audits.update((TENANT, "a", "context.publish", context_id, version) for version in (1, 2))
        if checks["pinned_handoff"]:
            expected_audits.add((TENANT, "b", "handoff.create", handoffs[0]["handoff_id"], None))
        if checks["derived_artifact"]:
            expected_audits.add((TENANT, "b", "artifact.publish", artifacts[0]["artifact_id"], None))
        if checks["reader_receipt"]:
            expected_audits.add((TENANT, "c", "context.publish", c_rows[0]["context_id"], 1))
        audit = rows("""SELECT tenant_id,actor_id,operation,resource_id,resource_version
            FROM audit_events WHERE project_id=? AND outcome='success' AND operation IN
            ('application.check_in','context.publish','handoff.create','artifact.publish')""", PROJECT)
        actual = {(row["tenant_id"],row["actor_id"],row["operation"],row["resource_id"],row["resource_version"])
                  for row in audit}
        checks["mutation_audit_matches"] = actual == expected_audits
    return {
        "database_evidence_passed": all(checks.values()), "checks": checks,
        "independent_host_acceptance": "unverified",
        "operator_required": ["distinct real host products and versions", "independent discovery and reads",
                              "viewer write denial", "post-revocation read denial", "cross-tenant read denial"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "review"))
    parser.add_argument("--directory", required=True)
    args = parser.parse_args(argv)
    try:
        if args.operation == "prepare":
            root = prepare(args.directory)
            print("Private synthetic acceptance workspace created:", root)
            print("Follow docs/phase1-host-acceptance.md; do not share the operator plan with recipient hosts.")
            return 0
        result = review(args.directory)
    except (AdminError, ValueError, TypeError, KeyError, OSError, sqlite3.Error):
        parser.exit(2, "Acceptance workspace unavailable or invalid; use a fresh private workspace.\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["database_evidence_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Inactive v19 recovery fence primitives for isolated rehearsals.

No production release entry point, hold removal, CONNECT or role grants.
The caller owns the isolated transaction and independent schema reconciliation.
"""
import hmac

from .postgres_backup import _check_isolated_connection
from .postgres_recovery_quarantine import _verify_fence
from .postgres_recovery_release import (
    ReleaseEvidence, _SCOPED, _NAMESPACE, _create_release_sidecar,
    _install_guards, _verify_release_inventory,
)
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_recovery_candidate import (
    _TABLES, _verify_candidate_schema, _capture_candidate_connection,
)
from .recovery import RecoveryError

_TOKEN_TABLE = "uai_persistence.execution_token_usage"
_SCOPED_V19 = tuple(sorted((*_SCOPED, _TOKEN_TABLE)))
_EXCLUDED = frozenset(("uai_persistence.schema_migrations",
                       "uai_persistence.principal_attributes",
                       "uai_persistence.principal_suspensions"))


def _verify_candidate_gate(conn, *, role=None):
    """Check exact candidate schema, versioned receipt and every historical guard."""
    _verify_candidate_schema(conn)
    if set(_SCOPED_V19) != set(_TABLES) - _EXCLUDED:
        raise RecoveryError("candidate historical scope inventory changed")
    present = conn.execute("SELECT pg_catalog.to_regnamespace(%s)", (_NAMESPACE,)).fetchone()
    if not present or present[0] is None:
        raise RecoveryError("candidate recovery fence missing")
    # A v18 receipt has no schema_version. Do not treat it as v19 evidence.
    rows = conn.execute("""SELECT pg_catalog.to_jsonb(r)->'schema_version'
        FROM uai_recovery_fence.release_receipt r WHERE singleton=1""").fetchall()
    if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != 19:
        raise RecoveryError("candidate version-19 recovery receipt required")
    return _verify_release_inventory(conn, _SCOPED_V19, role=role)


def _arm_candidate_fence(conn, manifest, key, evidence, *, max_rows=100000):
    """Arm barriers inside an isolated post-quarantine candidate transaction.

    This staged primitive must not be exposed as a complete release API.
    It never removes an offline hold, grants privileges or commits.
    """
    if (type(manifest) is not RecoveryManifest or type(manifest.version) is not int
            or manifest.version != 19 or type(manifest.server_major) is not int
            or type(evidence) is not ReleaseEvidence):
        raise ValueError("candidate v19 manifest and independent evidence required")
    _check_isolated_connection(conn, manifest.server_major, require_empty=False)
    observed = _capture_candidate_connection(conn, key, max_rows)
    if (observed.server_major != manifest.server_major
            or not isinstance(manifest.digest, str)
            or not hmac.compare_digest(observed.digest, manifest.digest)):
        raise RecoveryError("candidate post-quarantine manifest mismatch")
    _verify_fence(conn)
    present = conn.execute("SELECT pg_catalog.to_regnamespace(%s)", (_NAMESPACE,)).fetchone()
    if present != (None,):
        raise RecoveryError("candidate recovery fence already exists; inspect offline")
    _create_release_sidecar(conn, manifest, evidence)
    conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt ADD COLUMN
        schema_version integer NOT NULL DEFAULT 19 CHECK(schema_version=19)""")
    _install_guards(conn, _SCOPED_V19)
    return _verify_candidate_gate(conn)

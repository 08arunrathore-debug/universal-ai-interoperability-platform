"""Offline rehearsal of the isolated supervisor lease schema and recovery inventory.

Not a supported migration version, listener profile, archive or restore release.
The operator must fence all other writers and independently isolate the target.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
import re

from .context_store import IntegrityError, _identifier
from .postgres_persistence import LOCK_KEY, PostgresDatabase, SchemaMigrator
from .postgres_runtime_role import ExecutionAdmissionRuntimeRole, OutboxRuntimeRole, RuntimeRoleError
from .postgres_recovery_verification import RecoveryVerificationError, _capture_rows, _tables
from .postgres_supervisor_lease_candidate import (
    CANDIDATE, LEASE_SECONDS, _TABLE, _ACTIVE, _TERMINAL, _generation, _stamp, _token,
    _CLAIM_GUARD_BODY, _CLAIM_GUARD_FUNCTION, _CLAIM_GUARD_TRIGGER,
)

_RELATION = _TABLE.split(".")[1]
_TABLES = tuple(sorted((*_tables(18), _TABLE)))
_SIDECARS = ("uai_recovery_hold", "uai_recovery_fence", "uai_recovery_promotion",
             "uai_recovery_activation", "uai_recovery_v20_release", "uai_billing_v20_write")


class _LeaseRole(ExecutionAdmissionRuntimeRole):
    """Private inspection inventory; never a configurable/startup profile."""
    def _profile(self, version):
        if version != 18:
            raise RuntimeRoleError("isolated v18 lease base required")
        tables, sequence = super()._profile(version)
        tables[_RELATION] = ("SELECT", "INSERT")
        return tables, sequence

    def configure(self, **kwargs):
        raise RuntimeRoleError("lease candidate has no general grant API")

    def verify_runtime(self, **kwargs):
        raise RuntimeRoleError("lease candidate is not a listener profile")


class _LeaseOutboxRole(OutboxRuntimeRole):
    """Existing v18 outbox inventory; no authority on candidate lease rows."""
    def _profile(self,version):
        if version!=18:
            raise RuntimeRoleError("isolated v18 outbox required")
        tables,sequence=super()._profile(version)
        tables[_RELATION]=()
        return tables,sequence

    def configure(self,**kwargs):
        raise RuntimeRoleError("isolated outbox is inspection-only")

    def verify_runtime(self,**kwargs):
        raise RuntimeRoleError("use isolated deployment inspection")


def _offline(conn, *, held=False):
    if SchemaMigrator._ledger(conn) != 18:
        raise RecoveryVerificationError("isolated lease requires exact v18 base")
    identity = conn.execute("SELECT session_user,current_user").fetchone()
    if not identity or identity[0] != identity[1]:
        raise RecoveryVerificationError("direct owner identity required")
    owner = conn.execute("""SELECT d.datdba=(SELECT oid FROM pg_catalog.pg_roles
        WHERE rolname=current_user) FROM pg_catalog.pg_database d
        WHERE d.datname=pg_catalog.current_database()""").fetchone()
    if owner != (True,):
        raise RecoveryVerificationError("database owner required")
    for schema in _SIDECARS:
        if held and schema == "uai_recovery_hold":
            from .postgres_fence_backup import _verify_hold
            _verify_hold(conn)
        elif conn.execute("SELECT pg_catalog.to_regnamespace(%s)", (schema,)).fetchone() != (None,):
            raise RecoveryVerificationError("lease candidate refuses recovery or billing sidecars")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                    ("recovery.quarantined",)).fetchone():
        raise RecoveryVerificationError("quarantined database cannot rehearse lease profile")


def _inventory(conn, installed):
    relations = conn.execute("""SELECT c.relname,c.relkind FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""").fetchall()
    tables = _TABLES if installed else _tables(18)
    expected = {(name.split(".")[1], "r") for name in tables} | {("audit_events_seq_seq", "S")}
    if set(map(tuple, relations)) != expected:
        raise RecoveryVerificationError("lease candidate relation inventory mismatch")



def _check_candidate_acl(conn, role):
    # A table-level default grant to a third role or any column grant must
    # not survive installation. Catalog checks complement effective rights.
    unexpected = conn.execute("""SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c,
        LATERAL pg_catalog.aclexplode(coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
        WHERE c.oid=%s::regclass AND a.grantee<>c.relowner
        AND (a.grantee<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=%s)
             OR a.privilege_type NOT IN ('SELECT','INSERT') OR a.is_grantable)
        UNION ALL
        SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid=%s::regclass AND a.attacl IS NOT NULL
        AND cardinality(a.attacl)>0)""", (_TABLE,role,_TABLE)).fetchone()
    if unexpected != (False,):
        raise RuntimeRoleError("unexpected lease relation grants")


def _check_claim_guard(conn):
    # Exact function body and ALWAYS BEFORE INSERT row trigger, owned by the
    # native claim table owner, not security-definer or caller replaceable.
    guard = conn.execute("""SELECT t.tgenabled,t.tgtype,t.tgnargs,t.tgqual IS NULL,
        p.prosrc,p.prosecdef,p.proconfig,p.proowner=c.relowner,
        p.prolang=(SELECT oid FROM pg_catalog.pg_language WHERE lanname='plpgsql')
        FROM pg_catalog.pg_trigger t
        JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
        WHERE t.tgrelid='uai_persistence.execution_claims'::regclass
        AND t.tgname=%s AND NOT t.tgisinternal
        AND p.oid=pg_catalog.to_regprocedure(%s)""",
        (_CLAIM_GUARD_TRIGGER,_CLAIM_GUARD_FUNCTION+"()")).fetchone()
    if guard != ("A",7,0,True,_CLAIM_GUARD_BODY,False,["search_path=pg_catalog"],True,True):
        raise RuntimeRoleError("mandatory supervisor claim trigger missing or changed")
    # The deferred FK and unique binding prevent a standalone committed
    # renewal from authorizing a later native claim.
    constraints = conn.execute("""SELECT
        count(*) FILTER (WHERE c.contype='f' AND c.condeferrable AND c.condeferred
            AND c.confrelid='uai_persistence.execution_claims'::regclass
            AND c.confkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
                WHERE attrelid=c.confrelid AND attname='claim_id')]),
        count(*) FILTER (WHERE c.contype='u' AND NOT c.condeferrable)
        FROM pg_catalog.pg_constraint c WHERE c.conrelid=%s::regclass
        AND c.convalidated AND c.conkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
            WHERE attrelid=c.conrelid AND attname='claim_id')]""",(_TABLE,)).fetchone()
    if constraints != (1,1):
        raise RuntimeRoleError("mandatory supervisor claim binding constraints missing or changed")


def install_lease_rehearsal(database, role, *, expected_digest, isolated=False, writers_fenced=False):
    """One-shot additive DDL and only SELECT/INSERT grant, in a single owner transaction.

    Does not advance the supported migration ledger. The trusted operator must
    provide a disposable v18 database and its already-configured execution role.
    """
    if not isinstance(database, PostgresDatabase):
        raise TypeError("PostgresDatabase required")
    if isolated is not True or writers_fenced is not True or expected_digest != CANDIDATE.digest:
        raise ValueError("explicit isolated rehearsal, writer fencing and exact DDL pin required")
    base = ExecutionAdmissionRuntimeRole(database, role)
    candidate = _LeaseRole(database, role)
    with database.transaction(migration=True) as conn:
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (LOCK_KEY,))
        _offline(conn)
        _inventory(conn, False)
        if base._inspect(conn, version=18):
            raise RuntimeRoleError("base execution privileges incomplete")
        for sql in CANDIDATE.statements:
            conn.execute(sql)
        conn.execute("REVOKE ALL ON TABLE "+_TABLE+" FROM PUBLIC")
        conn.execute(f'GRANT SELECT, INSERT ON TABLE {_TABLE} TO "{role}"')
        _inventory(conn, True)
        _check_claim_guard(conn)
        _check_candidate_acl(conn, role)
        if candidate._inspect(conn, version=18):
            raise RuntimeRoleError("candidate privileges incomplete")
    return {"installed": True, "base_version": 18, "candidate_digest": CANDIDATE.digest,
            "activation_enabled": False}


def _check_lease_runtime_connection(conn,role,*,execution_role=None):
    """Catalog and recovery checks in the actual application transaction."""
    if conn.execute("SELECT session_user,current_user").fetchone() != (role, role):
        raise RuntimeRoleError("runtime session identity mismatch")
    for schema in _SIDECARS:
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)", (schema,)).fetchone() != (None,):
            raise RuntimeRoleError("lease rehearsal refuses recovery or billing sidecars")
    _check_claim_guard(conn)
    _check_candidate_acl(conn, execution_role if execution_role is not None else role)
    # The existing outbox role cannot read audit_events; owner and every
    # execution transaction check quarantine. Outbox access is read-only.
    if execution_role is None and conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                    ("recovery.quarantined",)).fetchone():
        raise RuntimeRoleError("quarantined database cannot run lease rehearsal")


def verify_lease_owner_connection(conn,owner,role,*,outbox_role=None):
    """Separate read-only owner preflight; no grants or activation receipt."""
    _offline(conn)
    _inventory(conn, True)
    _check_claim_guard(conn)
    _check_candidate_acl(conn, role)
    if _LeaseRole(owner,role)._inspect(conn,version=18):
        raise RuntimeRoleError("candidate privileges incomplete")
    if outbox_role is not None and _LeaseOutboxRole(owner,outbox_role)._inspect(conn,version=18):
        raise RuntimeRoleError("isolated outbox privileges incomplete")


def verify_lease_role(database):
    """Read-only restricted-role self-inspection, no ledger access or grants."""
    if not isinstance(database, PostgresDatabase):
        raise TypeError("PostgresDatabase required")
    role = database.target.role
    with database.transaction(read_only=True) as conn:
        _check_lease_runtime_connection(conn,role)
        if _LeaseRole(database, role, runtime_only=True)._inspect(conn, version=18):
            raise RuntimeRoleError("candidate privileges incomplete")
    return {"verified": True, "activation_enabled": False}


def verify_lease_outbox_role(database,*,execution_role):
    """Read-only role inspection; no candidate token or audit-row access."""
    if not isinstance(database,PostgresDatabase) or database.target.role==execution_role:
        raise ValueError("separate outbox role required")
    role=database.target.role
    with database.transaction(read_only=True) as conn:
        _check_lease_runtime_connection(conn,role,execution_role=execution_role)
        if _LeaseOutboxRole(database,role,runtime_only=True)._inspect(conn,version=18):
            raise RuntimeRoleError("isolated outbox privileges incomplete")
    return {"verified":True,"activation_enabled":False}


@dataclass(frozen=True)
class LeaseRehearsalManifest:
    candidate_digest: str
    server_major: int
    digest: str


def _validate_history(rows):
    previous = {}
    for tenant, project, worker, generation, token, state, actor, recorded, expires in rows:
        key = (tenant, project, worker)
        try:
            for value in (*key, actor):
                _identifier(value, "lease identity")
            _generation(generation)
            _token(token)
            _stamp(recorded)
            _stamp(expires)
        except (ValueError, IntegrityError):
            raise RecoveryVerificationError("malformed lease history") from None
        prior = previous.get(key)
        if generation != (prior[0]+1 if prior else 1) or (prior and recorded < prior[4]):
            raise RecoveryVerificationError("noncontiguous lease history")
        if state == "acquired":
            valid = (prior is None or prior[2] in _TERMINAL) and actor == worker and expires == recorded+LEASE_SECONDS
        elif state == "renewed":
            valid = (prior and prior[2] in _ACTIVE and recorded < prior[5]
                     and token != prior[1] and actor == worker and expires == recorded+LEASE_SECONDS)
        elif state in _TERMINAL:
            valid = (prior and prior[2] in _ACTIVE and token == prior[1] and expires == prior[5]
                     and ((state == "released" and actor == worker and recorded < expires)
                          or (state == "recovered" and actor != worker and recorded >= expires)))
        else:
            valid = False
        if not valid:
            raise RecoveryVerificationError("invalid lease history transition")
        if state == "acquired" and prior and token == prior[1]:
            raise RecoveryVerificationError("reused lease fence")
        previous[key] = (generation, token, state, actor, recorded, expires)
    if any(row[2] not in _TERMINAL for row in previous.values()):
        raise RecoveryVerificationError("unresolved leases cannot enter recovery rehearsal")


def capture_lease_manifest(database, *, key, writers_fenced=False, max_rows=100000):
    """Owner-only full logical checkpoint; only terminal lease scopes are accepted."""
    if not isinstance(database, PostgresDatabase) or writers_fenced is not True:
        raise ValueError("trusted offline database and explicit writer fencing required")
    if type(key) is not bytes or len(key) != 32 or type(max_rows) is not int or not 1 <= max_rows <= 1000000:
        raise ValueError("private key and bounded row limit required")
    with database.transaction(read_only=True) as conn:
        return _capture_lease_connection(conn, key, max_rows)


def _capture_lease_connection(conn, key, max_rows, *, held=False):
    """Private snapshot primitive for independently verified held restores."""
    _offline(conn, held=held)
    _inventory(conn, True)
    _check_claim_guard(conn)
    conn.execute("SET LOCAL row_security = off")
    rows = conn.execute("SELECT tenant_id,project_id,worker,generation,token,state,actor,recorded_at,expires_at FROM "
        +_TABLE+" ORDER BY tenant_id,project_id,worker,generation LIMIT %s", (max_rows+1,)).fetchall()
    if len(rows) > max_rows:
        raise RecoveryVerificationError("lease history row limit exceeded")
    _validate_history(rows)
    # Bind the physical candidate shape as well as every logical row.
    columns = conn.execute("""SELECT a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),
        a.attnotnull, a.attgenerated, a.attidentity
        FROM pg_catalog.pg_attribute a WHERE a.attrelid=%s::regclass
        AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum""", (_TABLE,)).fetchall()
    constraints = conn.execute("""SELECT conname,pg_catalog.pg_get_constraintdef(oid),
        convalidated FROM pg_catalog.pg_constraint WHERE conrelid=%s::regclass
        ORDER BY conname""", (_TABLE,)).fetchall()
    logical = _capture_rows(conn, 18, key, max_rows, _TABLES)
    digest = hmac.new(key, b"uai-supervisor-lease-rehearsal-v1\0", hashlib.sha256)
    digest.update(json.dumps([CANDIDATE.digest, logical.digest, columns, constraints],
                             separators=(",", ":"), ensure_ascii=True).encode("ascii"))
    return LeaseRehearsalManifest(CANDIDATE.digest, logical.server_major, digest.hexdigest())


def verify_lease_manifest(database, manifest, *, key, writers_fenced=False, max_rows=100000):
    """Compare a restored offline rehearsal snapshot; never grant or release."""
    if (type(manifest) is not LeaseRehearsalManifest or manifest.candidate_digest != CANDIDATE.digest
            or type(manifest.server_major) is not int or type(manifest.digest) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", manifest.digest)):
        raise ValueError("exact lease rehearsal manifest required")
    actual = capture_lease_manifest(database, key=key, writers_fenced=writers_fenced, max_rows=max_rows)
    if actual.server_major != manifest.server_major or not hmac.compare_digest(actual.digest, manifest.digest):
        raise RecoveryVerificationError("lease rehearsal manifest mismatch")
    return actual

"""Disposable hosted PostgreSQL TLS fixture; CONNECT stays owner-only."""
from dataclasses import replace
from datetime import datetime, timezone
from unittest.mock import patch

from psycopg.conninfo import conninfo_to_dict
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_runtime_role import ContextRuntimeRole, LocalDispatchRuntimeRole
from platform_core.postgres_v19_fence_candidate import _verify_candidate_gate
from platform_core.postgres_v19_promotion import prepare_runtime_grants
from platform_core.postgres_v19_fenced_archive import _backup_candidate
from platform_core.recovery import RecoveryError
from test_postgres_v19_promotion import signed_policy


def verify_promotion(test,database,dsn,report,key,tools,root,role_dsns,prepared_restore,reference,prior):
    test.assertEqual(database.target.database,"uai_ci_v19_fenced")
    params=conninfo_to_dict(dsn)
    test.assertEqual(params["sslmode"],"verify-full")
    endpoint=NativeEndpoint(params["host"],int(params["port"]))
    now=datetime.now(timezone.utc)
    keys=(Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate())
    policy,approvals=signed_policy(database.target,endpoint,report["manifest"],
        report["receipt"],tuple((name,"uai_ci_"+name) for name in ("application-admin","attempt","broker","context","dispatch",
            "document","document-governance","execution","identity-admin","ingest","intent","knowledge",
            "management-dashboard","membership-admin","organization","policy-admin","policy-expansion","project-admin","promotion")),now,keys=keys)

    def prepare(policy=policy,approvals=approvals,key=key):
        return prepare_runtime_grants(database,policy,approvals,key,now=now,
            isolated=True,consent=True)

    def assert_unprepared():
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace(%s)",
                ("uai_recovery_promotion",)).fetchone(),(None,))
            for role in ("uai_ci_context","uai_ci_dispatch"):
                test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                    %s,current_database(),'CONNECT')""",(role,)).fetchone()[0])
                test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
                    %s,'uai_persistence.context_revisions','SELECT')""",(role,)).fetchone()[0])

    assert_unprepared()
    with test.assertRaises(RecoveryError):
        prepare(policy=replace(policy,release_receipt="e"*64))
    with test.assertRaises(RecoveryError):
        prepare(key=b"x"*32)
    assert_unprepared()
    with patch("platform_core.postgres_v19_promotion._check_receipt",
            side_effect=RecoveryError("fixture after grants")):
        with test.assertRaisesRegex(RecoveryError,"fixture after grants"):
            prepare()
    assert_unprepared()

    result=prepare()
    test.assertTrue(result["prepared"])
    test.assertTrue(result["postcommit_verified"])
    test.assertTrue(result["challenge_consumed_on_target"])
    test.assertFalse(result["connect_granted"])
    test.assertFalse(result["activation_allowed"])
    with database.transaction(read_only=True) as conn:
        for profile,role in ((ContextRuntimeRole,"uai_ci_context"),
                             (LocalDispatchRuntimeRole,"uai_ci_dispatch")):
            test.assertEqual(profile(database,role)._inspect(conn,version=19),[])
            test.assertEqual(_verify_candidate_gate(conn,role=role),report["guarded_tables"])
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                %s,current_database(),'CONNECT')""",(role,)).fetchone()[0])
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
                %s,'uai_recovery_promotion.prepared','SELECT')""",(role,)).fetchone()[0])
        test.assertEqual(conn.execute("SELECT count(*) FROM uai_recovery_promotion.prepared").fetchone(),(1,))
    with test.assertRaisesRegex(RecoveryError,"promotion already prepared"):
        prepare()
    with test.assertRaisesRegex(RecoveryError,"prepared promotion cannot be archived"):
        _backup_candidate(database,root/"prepared-v19.enc",key,tools=tools,writers_fenced=True)
    from native_v19_prepared_archive_rehearsal import verify_prepared_archive
    verify_prepared_archive(test,database,prepared_restore,reference,policy,result,approvals,
        key,tools,root,prior,now)
    from native_v19_connect_rehearsal import verify_connect
    digest=verify_connect(test,database,role_dsns,policy,approvals,result,keys,key,now,dsn)
    print("Native v19 signed promotion: atomic grant preparation, rollback, one-use receipt, historical fences and owner-only CONNECT verified")
    return endpoint,digest

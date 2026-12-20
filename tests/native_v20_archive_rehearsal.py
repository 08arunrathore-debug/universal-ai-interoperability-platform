"""Disposable PostgreSQL physical v20 archive acceptance; no release."""
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from platform_core.native_deployment import NativeEndpoint
from platform_core.postgres_backup import restore
from platform_core.postgres_billing_schema_candidate import CANDIDATE,capture_candidate_connection
from platform_core.postgres_persistence import PostgresTarget,SchemaMigrator
from platform_core.postgres_v20_recovery_reconciliation import reconcile_offline_v20
from platform_core.postgres_v20_offline_archive import backup_committed_v20,restore_committed_v20
from platform_core.recovery import RecoveryError


def verify_v20_archive(test,source,target,policy,manifest_key,tools,*,clean_reference,failed_fence,held,failed_restore):
    test.assertEqual(source.target,PostgresTarget("uai_ci_v19_reference","uai_ci_owner"))
    test.assertEqual(target.target,PostgresTarget("uai_ci_v20_restore","uai_ci_owner"))
    test.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
    from platform_core.native_deployment import _PROFILES
    from platform_core.postgres_v20_deployment_preflight import preflight_v20
    from psycopg import sql
    names=sorted(set(_PROFILES)|{"external"})
    runtime_roles={name:f"uai_ci_v20_pf_{i}" for i,name in enumerate(names)}
    billing_roles={"billing-metadata":"uai_ci_v20_pf_meta","billing-evidence":"uai_ci_v20_pf_evidence"}
    roles=list(runtime_roles.values())+list(billing_roles.values())
    with source.transaction() as conn:
        for role in roles:
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(role)))
    try:
        args=dict(policy=policy,manifest_key=manifest_key,runtime_roles=runtime_roles,
            billing_roles=billing_roles,schema_version=20,consent=True)
        report=preflight_v20(source,**args)
        test.assertTrue(report["offline_verified"])
        test.assertEqual(report["runtime_profiles_checked"],23)
        test.assertFalse(report["deployment_authorized"])
        test.assertFalse(report["billing_profiles"]["billing-metadata"]["verified"])
        with test.assertRaises(ValueError):
            preflight_v20(source,**dict(args,schema_version=19))
        with test.assertRaises(ValueError):
            preflight_v20(source,**dict(args,consent=False))
        with test.assertRaises(ValueError):
            preflight_v20(source,**dict(args,runtime_roles={}))
        with source.transaction() as conn:
            conn.execute("CREATE SCHEMA uai_recovery_hold")
        try:
            with test.assertRaises(RecoveryError):
                preflight_v20(source,**args)
        finally:
            with source.transaction() as conn:
                conn.execute("DROP SCHEMA uai_recovery_hold")
        with source.transaction() as conn:
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                sql.Identifier(source.target.database),sql.Identifier(roles[0])))
        try:
            with test.assertRaises(RecoveryError):
                preflight_v20(source,**args)
        finally:
            with source.transaction() as conn:
                conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(
                    sql.Identifier(source.target.database),sql.Identifier(roles[0])))
        test.assertEqual(preflight_v20(source,**args),report)
        # Candidate metadata reader must never receive a table-wide grant.
        # The committed ordinary source contains invoices in several scopes.
        from platform_core.context_store import AccessDenied, Principal
        from platform_core.postgres_v20_scoped_metadata_rehearsal import rehearse_scoped_billing_metadata
        scoped_args=dict(policy=policy,manifest_key=manifest_key,
            role=billing_roles["billing-metadata"],actor=Principal("t","writer"),
            reviewer=Principal("t","reviewer"),project="v19-atomic-dispatch",
            consent=True,disposable=True)
        def scoped(**changes):
            return rehearse_scoped_billing_metadata(source,**dict(scoped_args,**changes))
        with source.transaction(read_only=True) as conn:
            count=conn.execute("""SELECT count(*) FROM uai_persistence.billing_invoice_imports
                WHERE tenant_id='t' AND project_id='v19-atomic-dispatch'""").fetchone()[0]
            test.assertGreater(count,0)
            test.assertTrue(conn.execute("""SELECT EXISTS (SELECT 1 FROM uai_persistence.billing_invoice_imports
                WHERE (tenant_id,project_id)<>('t','v19-atomic-dispatch'))""").fetchone()[0])
        with test.assertRaises(AccessDenied):
            scoped(disposable=False)
        with test.assertRaises(AccessDenied):
            scoped(reviewer=Principal("t","writer"))
        with test.assertRaises(AccessDenied):
            scoped(actor=Principal("not-the-tenant","writer"),reviewer=Principal("not-the-tenant","reviewer"))
        projection=scoped()
        test.assertEqual(projection["metadata_rows"],count)
        for field in ("rolled_back","cross_scope_probe_performed","direct_base_reads_denied",
                      "view_read_only_verified","mutation_denied"):
            test.assertTrue(projection[field])
        for field in ("grants_persisted","connect_granted","runtime_activated","deployment_authorized","payment_performed"):
            test.assertFalse(projection[field])
        with source.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_billing_scope_probe')").fetchone(),(None,))
        # Independently retain dual review of the exact scope, service role
        # identity and bounded projection. Read only through a fresh owner txn.
        from datetime import datetime,timedelta,timezone
        import hashlib
        import json
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from platform_core.context_store import IntegrityError
        from platform_core.postgres_v20_scoped_metadata_service import (
            ScopedMetadataPolicy, preview_metadata_service_authority, metadata_service_payload,
            seal_metadata_service_receipt, read_authorized_metadata, _service_allowed,
        )
        op,rev=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        now=datetime.now(timezone.utc)
        fresh=replace(policy,operator="writer",reviewer="reviewer",
            operator_key=op.public_key().public_bytes_raw(),reviewer_key=rev.public_key().public_bytes_raw(),
            valid_from=(now-timedelta(minutes=1)).isoformat(),valid_until=(now+timedelta(minutes=30)).isoformat())
        scope=ScopedMetadataPolicy(fresh,"t","v19-atomic-dispatch","worker",billing_roles["billing-metadata"])
        authority=dict(upgrade_policy=policy,scope=scope,manifest_key=manifest_key,consent=True)
        def preview(**changes):
            return preview_metadata_service_authority(source,**dict(authority,**changes))
        with test.assertRaises(AccessDenied):
            preview(consent=False)
        with test.assertRaises(AccessDenied):
            preview(scope=replace(scope,approval=replace(fresh,operator_key=policy.operator_key)))
        with test.assertRaises(AccessDenied):
            preview(scope=replace(scope,approval=replace(fresh,
                valid_from=(now-timedelta(minutes=20)).isoformat(),valid_until=(now-timedelta(minutes=10)).isoformat())))
        approved=preview()
        test.assertEqual(approved["metadata_rows"],count)
        approval_signatures=dict(operator_signature=op.sign(metadata_service_payload(scope,approved,"operator")),
            reviewer_signature=rev.sign(metadata_service_payload(scope,approved,"reviewer")))
        with test.assertRaises(IntegrityError):
            seal_metadata_service_receipt(scope,approved,operator_signature=approval_signatures["operator_signature"],
                reviewer_signature=approval_signatures["operator_signature"])
        retained=seal_metadata_service_receipt(scope,approved,**approval_signatures)
        retained_digest=hashlib.sha256(retained).hexdigest()
        read_args=dict(authority,service=Principal("t","worker"),receipt=retained,receipt_sha256=retained_digest)
        def read(**changes):
            return read_authorized_metadata(source,**dict(read_args,**changes))
        result=read()
        test.assertTrue(result["verified"])
        test.assertEqual(result["metadata_rows"],count)
        for field in ("connect_granted","runtime_activated","grants_persisted","payment_performed"):
            test.assertFalse(result[field])
        with source.transaction(read_only=True) as conn:
            expected_ids={r[0] for r in conn.execute("""SELECT import_id FROM uai_persistence.billing_invoice_imports
                WHERE tenant_id='t' AND project_id='v19-atomic-dispatch'""").fetchall()}
        test.assertEqual({r["import_id"] for r in result["metadata"]},expected_ids)
        for row in result["metadata"]:
            test.assertEqual(set(row),set(approved["projection_columns"]))
            test.assertNotIn("account",row)
            test.assertNotIn("ciphertext",row)
        with test.assertRaises(AccessDenied):
            read(service=Principal("other-tenant","worker"))
        with test.assertRaises(AccessDenied):
            read(service=Principal("t","writer"))
        with test.assertRaises(IntegrityError):
            read(receipt_sha256="0"*64)
        modified=json.loads(retained)
        modified["plan"]["metadata_rows"]+=1
        raw=json.dumps(modified,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
        with test.assertRaises(IntegrityError):
            read(receipt=raw,receipt_sha256=hashlib.sha256(raw).hexdigest())
        # Exercise the real owner-mediated PostgreSQL read through a durable
        # revocation authority. Only rejected requests use a transaction spy;
        # the successful path executes the actual isolated v20 reader.
        from platform_core.postgres_v20_metadata_revocation import (
            next_revocation, revocation_payload,
        )
        from platform_core.postgres_v20_metadata_revocation_store import MetadataRevocationStore

        with tempfile.TemporaryDirectory(prefix="uai-v20-revocations-") as directory:
            store_path=Path(directory).resolve()/"metadata.db"
            store=MetadataRevocationStore(store_path)
            genesis=dict(version=1,scope=scope.fingerprint(),generation=0,revoked=[])

            def checkpoint_signatures(checkpoint):
                return dict(operator_signature=op.sign(revocation_payload(scope,checkpoint,"operator")),
                    reviewer_signature=rev.sign(revocation_payload(scope,checkpoint,"reviewer")))

            with patch.object(source,"transaction",side_effect=AssertionError("unprovisioned read reached PostgreSQL")) as spy:
                with test.assertRaisesRegex(AccessDenied,"revocation authority not provisioned"):
                    store.read(source,expected_digest="0"*64,**read_args)
                spy.assert_not_called()

            initial=store.publish(scope,genesis,previous_digest=None,**checkpoint_signatures(genesis))
            # Reopen the authority rather than relying on any in-memory state.
            store=MetadataRevocationStore(store_path)
            authorized=store.read(source,expected_digest=initial,**read_args)
            test.assertEqual(authorized,result)
            with patch.object(source,"transaction",side_effect=AssertionError("invalid request reached PostgreSQL")) as spy:
                with test.assertRaisesRegex(AccessDenied,"authenticated scoped billing service required"):
                    store.read(source,expected_digest=initial,**dict(read_args,service=Principal("other-tenant","worker")))
                with test.assertRaisesRegex(IntegrityError,"metadata receipt commitment mismatch"):
                    store.read(source,expected_digest=initial,**dict(read_args,receipt_sha256="0"*64))
                # A different scope cannot borrow the original scope's head.
                with test.assertRaisesRegex(AccessDenied,"revocation authority not provisioned"):
                    store.read(source,expected_digest=initial,**dict(read_args,scope=replace(scope,max_results=1)))
                spy.assert_not_called()

            checkpoint=next_revocation(scope,genesis,receipt_sha256=retained_digest,
                expected_digest=initial,**checkpoint_signatures(genesis))
            signatures=checkpoint_signatures(checkpoint)
            with test.assertRaisesRegex(IntegrityError,"invalid revocation signature"):
                store.publish(scope,checkpoint,previous_digest=initial,
                    **dict(signatures,reviewer_signature=signatures["operator_signature"]))
            current=store.publish(scope,checkpoint,previous_digest=initial,**signatures)
            test.assertNotEqual(current,initial)
            reopened=MetadataRevocationStore(store_path)
            # All denials must occur even with a valid original receipt,
            # before the owner connection can disclose any invoice metadata.
            with patch.object(source,"transaction",side_effect=AssertionError("revoked read reached PostgreSQL")) as spy:
                with test.assertRaisesRegex(IntegrityError,"stored revocation head differs from trusted pin"):
                    reopened.read(source,expected_digest=initial,**read_args)
                with test.assertRaisesRegex(AccessDenied,"metadata receipt revoked"):
                    reopened.read(source,expected_digest=current,**read_args)
                with test.assertRaisesRegex(IntegrityError,"stale or nonmonotonic revocation publication"):
                    reopened.publish(scope,genesis,previous_digest=current,**checkpoint_signatures(genesis))
                with test.assertRaisesRegex(AccessDenied,"metadata receipt revoked"):
                    reopened.read(source,expected_digest=current,**read_args)
                spy.assert_not_called()
        from native_v20_authenticated_metadata_rehearsal import verify_authenticated_metadata
        verify_authenticated_metadata(test, source, scope=scope, upgrade_policy=policy,
            manifest_key=manifest_key, receipt=retained, receipt_sha256=retained_digest,
            operator=op, reviewer=rev, expected=result)
        # Standalone authority test: the service's current classification
        # must not silently inherit the human reviewers' permission.
        with test.assertRaises(AccessDenied):
            with source.transaction() as conn:
                conn.execute("""UPDATE uai_persistence.principal_attributes SET subject_type='human'
                    WHERE tenant_id='t' AND user_id='worker'""")
                _service_allowed(conn,scope)
        with source.transaction() as conn:
            # A replacement role with the same name is not the same signed identity.
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(scope.candidate_role)))
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(scope.candidate_role)))
        with test.assertRaisesRegex(IntegrityError,"signed scoped metadata snapshot changed"):
            read()
        with source.transaction() as conn:
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA uai_persistence TO {}").format(
                sql.Identifier(billing_roles["billing-metadata"])))
        try:
            with test.assertRaisesRegex(AccessDenied,"no existing platform access"):
                scoped()
        finally:
            with source.transaction() as conn:
                conn.execute(sql.SQL("REVOKE USAGE ON SCHEMA uai_persistence FROM {}").format(
                    sql.Identifier(billing_roles["billing-metadata"])))
        test.assertEqual(preflight_v20(source,**args),report)
    finally:
        with source.transaction() as conn:
            for role in roles:
                conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
    key=os.urandom(32)
    with target.transaction(read_only=True) as conn:
        endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
    with tempfile.TemporaryDirectory() as directory:
        path=Path(directory)/"committed-v20.enc"
        args=dict(policy=policy,manifest_key=manifest_key,tools=tools,writers_fenced=True)
        with test.assertRaises(ValueError):
            backup_committed_v20(source,path,key,**dict(args,writers_fenced=False))
        with test.assertRaises(RecoveryError):
            backup_committed_v20(source,path,key,**dict(args,manifest_key=b"x"*32))
        meta=backup_committed_v20(source,path,key,**args)
        test.assertEqual(meta["version"],20)
        test.assertTrue(path.read_bytes().startswith(b"UAIPPG06"))
        with test.assertRaises(RecoveryError):
            backup_committed_v20(source,path,key,**args)
        restore_args=dict(endpoint=endpoint,policy=policy,manifest_key=manifest_key,tools=tools,isolated=True)
        corrupt=Path(directory)/"corrupt.enc"
        data=bytearray(path.read_bytes())
        data[-1]^=1
        corrupt.touch(mode=0o600)
        corrupt.write_bytes(data)
        with patch.object(tools,"restore",side_effect=AssertionError("unauthenticated restore")) as spy:
            with test.assertRaises(RecoveryError):
                restore_committed_v20(target,path,b"x"*32,**restore_args)
            with test.assertRaises(RecoveryError):
                restore_committed_v20(target,corrupt,key,**restore_args)
            with test.assertRaises(RecoveryError):
                restore(target,path,key,tools=tools,isolated=True)
            spy.assert_not_called()
        with test.assertRaises(ValueError):
            restore_committed_v20(source,path,key,**restore_args)
        result=restore_committed_v20(target,path,key,**restore_args)
        test.assertTrue(result["restored"])
        test.assertFalse(result["runtime_activated"])
        test.assertEqual({k:result[k] for k in meta},meta)
        with target.transaction(read_only=True) as conn:
            test.assertEqual(capture_candidate_connection(conn,manifest_key).digest,meta["digest"])
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_upgrade_receipts").fetchone(),(1,))
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_invoice_imports").fetchone(),(4,))
            test.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.billing_evidence_bundles").fetchone(),(4,))
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                'uai_ci_dispatch',current_database(),'CONNECT')""").fetchone()[0])
            test.assertFalse(conn.execute("""SELECT pg_catalog.has_table_privilege(
                'uai_ci_dispatch','uai_persistence.billing_upgrade_receipts','SELECT')""").fetchone()[0])
        with test.assertRaises(RecoveryError):
            restore_committed_v20(target,path,key,**restore_args)
        test.assertEqual(clean_reference.target,PostgresTarget("uai_ci_v20_reference","uai_ci_owner"))
        # Build independently from bundled DDL, never copy source or archive.
        SchemaMigrator(clean_reference,target_version=19).migrate(expected_version=0,execute=True)
        with clean_reference.transaction() as conn:
            reference_endpoint=NativeEndpoint(conn.info.host,int(conn.info.port))
            for statement in CANDIDATE.statements:
                conn.execute(statement)
            conn.execute("INSERT INTO uai_persistence.schema_migrations(version,digest) VALUES (%s,%s)",
                (CANDIDATE.version,CANDIDATE.digest))
        reconcile_args=dict(endpoint=endpoint,reference_endpoint=reference_endpoint,
            policy=policy,manifest_key=manifest_key,isolated=True)
        report=reconcile_offline_v20(target,clean_reference,path,key,**reconcile_args)
        test.assertTrue(report["reconciled"])
        test.assertFalse(report["release_authorized"])
        test.assertFalse(report["runtime_activated"])
        test.assertEqual(report["archive_manifest_sha256"],meta["digest"])
        with test.assertRaises(ValueError):
            reconcile_offline_v20(target,target,path,key,**reconcile_args)
        with test.assertRaises(RecoveryError):
            reconcile_offline_v20(target,clean_reference,corrupt,key,**reconcile_args)
        with target.transaction() as conn:
            conn.execute("GRANT SELECT ON uai_persistence.billing_invoice_imports TO PUBLIC")
        try:
            with test.assertRaises(RecoveryError):
                reconcile_offline_v20(target,clean_reference,path,key,**reconcile_args)
        finally:
            with target.transaction() as conn:
                conn.execute("REVOKE SELECT ON uai_persistence.billing_invoice_imports FROM PUBLIC")
        with clean_reference.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports ADD CONSTRAINT unexpected CHECK (true)")
        try:
            with test.assertRaises(RecoveryError):
                reconcile_offline_v20(target,clean_reference,path,key,**reconcile_args)
        finally:
            with clean_reference.transaction() as conn:
                conn.execute("ALTER TABLE uai_persistence.billing_invoice_imports DROP CONSTRAINT unexpected")
        from native_v20_recovery_fence_rehearsal import verify_v20_fence
        restore_committed_v20(failed_fence,path,key,**restore_args)
        recovery_policy=verify_v20_fence(test,target,clean_reference,path,key,failed=failed_fence,upgrade_policy=policy,
            manifest_key=manifest_key,endpoint=endpoint,reference_endpoint=reference_endpoint)
        from native_v20_fenced_archive_rehearsal import verify_fenced_v20_archive
        verify_fenced_v20_archive(test,target,held,failed_restore,tools,Path(directory),
            policy=recovery_policy,upgrade_policy=policy,manifest_key=manifest_key,endpoint=endpoint,
            reference=clean_reference,reference_endpoint=reference_endpoint)
    print("Native v20 encrypted physical archive: independent catalog and ACL reconciliation, tamper denial and offline recovery verified")

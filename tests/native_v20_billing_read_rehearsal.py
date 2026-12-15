"""Real PostgreSQL acceptance of the inactive v20 verified read store."""
from dataclasses import replace

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_v20_billing_read import PostgresV20BillingReadStore,verify_dedicated_invoice


class _Rollback(Exception):
    pass


def verify_v20_billing_reads(test,database,pins,writer,reviewer,*,policy,manifest_key):
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
    counts=dict(approved=0,disputed=0,unsettled=0)
    usage=0
    for (tenant,project,ident),(issuer,key,settlement) in sorted(pins.items()):
        def store(**changes):
            return PostgresV20BillingReadStore(database,**dict(dict(upgrade_policy=policy,
                manifest_key=manifest_key,issuer=issuer,evidence_key=key),**changes))
        args=dict(reviewer=reviewer,import_receipt_id=ident,settlement_policy=settlement,consent=True)
        result=store().get(writer,project,**args)
        test.assertTrue(result["verified"])
        test.assertTrue(result["evidence_retained"])
        test.assertFalse(result["payment_performed"])
        test.assertEqual((result["tenant_id"],result["project_id"],result["import_receipt_id"]),
            (tenant,project,ident))
        test.assertNotIn("ciphertext",result)
        test.assertNotIn("signature",result)
        counts[result["disposition"]]+=1
        usage+=result["settled_usage_count"]
        test.assertEqual(store().get(writer,project,**args),result)
        with test.assertRaises(AccessDenied):
            store().get(writer,project,**dict(args,consent=False))
        with test.assertRaises(AccessDenied):
            store().get(writer,project,**dict(args,reviewer=writer))
        with test.assertRaises(AccessDenied):
            store().get(writer,"other-project",**args)
        with test.assertRaises(IntegrityError):
            store(evidence_key=replace(key,key=b"x"*32)).get(writer,project,**args)
        with test.assertRaises(IntegrityError):
            store(manifest_key=b"x"*32).get(writer,project,**args)
        if settlement is not None:
            with test.assertRaises(IntegrityError):
                store().get(writer,project,**dict(args,settlement_policy=None))
    test.assertEqual(counts,dict(approved=1,disputed=1,unsettled=2))
    test.assertEqual(usage,1)
    # Test dedicated-versus-legacy drift in one isolated transaction,
    # independently of the outer committed-source manifest check.
    (tenant,project,ident),(issuer,key,settlement)=next(iter(sorted(pins.items())))
    with test.assertRaises(_Rollback):
        with database.transaction() as conn:
            capture_candidate_connection(conn,manifest_key)
            conn.execute("""UPDATE uai_persistence.billing_invoice_imports
                SET comparison_sha256=%s WHERE tenant_id=%s AND project_id=%s AND import_id=%s""",
                ("0"*64,tenant,project,ident))
            with test.assertRaisesRegex(IntegrityError,"dedicated v20 invoice"):
                verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,
                    settlement_policy=settlement)
            raise _Rollback()
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
    print("Native v20 dedicated billing reads: signed evidence, scoped authorization, all dispositions, usage integrity and drift denial verified")

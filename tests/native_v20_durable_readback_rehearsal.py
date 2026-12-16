"""Fresh-connection verification of independently pinned durable billing states."""
from dataclasses import replace

from platform_core.context_store import AccessDenied,IntegrityError
from platform_core.postgres_billing_schema_candidate import capture_candidate_connection
from platform_core.postgres_v20_durable_readback import read_durable_billing_chain


def verify_durable_readback(test,database,*,prior,upgrade_policy,manifest_key,issuer,key,
        actor,reviewer,import_result,settlement_policy=None,settlement_result=None):
    args=dict(prior=prior,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        issuer=issuer,evidence_key=key,actor=actor,reviewer=reviewer,
        prior_approval=import_result["approval_sha256"],prior_manifest=import_result["post_manifest_sha256"],
        isolated=True,consent=True)
    if settlement_policy is not None:
        args.update(settlement_policy=settlement_policy,
            settlement_approval=settlement_result["approval_sha256"],
            settlement_manifest=settlement_result["post_manifest_sha256"])
    def read(**changes):
        return read_durable_billing_chain(database,**dict(args,**changes))
    with database.transaction(read_only=True) as conn:
        before=capture_candidate_connection(conn,manifest_key)
    result=read()
    test.assertEqual(read(),result)
    expected=settlement_result if settlement_policy else import_result
    for field in ("import_receipt_id","import_receipt_sha256","disposition","approved_micro",
            "held_micro","settled_usage_count","post_manifest_sha256","approval_sha256",
            "evidence_ciphertext_sha256","payment_performed","runtime_activated"):
        test.assertEqual(result[field],expected[field])
    test.assertEqual(result["chain_length"],2 if settlement_policy else 1)
    test.assertNotIn("operator_signature",result)
    test.assertNotIn("ciphertext",result)
    for changes in (dict(consent=False),dict(isolated=False),dict(reviewer=actor)):
        with test.assertRaises(AccessDenied):
            read(**changes)
    for changes in (dict(prior_approval="0"*64),dict(prior_manifest="0"*64),
                    dict(evidence_key=replace(key,key=b"x"*32)),dict(manifest_key=b"x"*32)):
        with test.assertRaises(IntegrityError):
            read(**changes)
    if settlement_policy:
        for changes in (dict(settlement_approval="0"*64),dict(settlement_manifest="0"*64),
                dict(settlement_policy=None,settlement_approval=None,settlement_manifest=None)):
            with test.assertRaises(IntegrityError):
                read(**changes)
    # Deliberate corruption is confined to the disposable owner-only fixture.
    table="settlement_receipt" if settlement_policy else "receipt"
    with database.transaction() as conn:
        original=conn.execute("SELECT result_json FROM uai_billing_v20_write."+table).fetchone()[0]
        conn.execute("UPDATE uai_billing_v20_write."+table+" SET result_json=%s",('{"tampered":true}',))
    try:
        with test.assertRaises(IntegrityError):
            read()
    finally:
        with database.transaction() as conn:
            conn.execute("UPDATE uai_billing_v20_write."+table+" SET result_json=%s",(original,))
    with database.transaction() as conn:
        conn.execute("CREATE TABLE uai_billing_v20_write.unexpected(id integer)")
    try:
        with test.assertRaises(IntegrityError):
            read()
    finally:
        with database.transaction() as conn:
            conn.execute("DROP TABLE uai_billing_v20_write.unexpected")
    test.assertEqual(read(),result)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(capture_candidate_connection(conn,manifest_key),before)
    print("Native v20 durable chain readback: verified fresh connections, pinned checkpoints, scoped consent and receipt tampering denial")

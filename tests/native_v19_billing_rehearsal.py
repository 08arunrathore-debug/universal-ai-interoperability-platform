"""CI-only billing comparison, using the already measured and record-only fixtures."""
from datetime import datetime, timedelta, timezone
import hashlib
import json

from platform_core.context_store import AccessDenied, IntegrityError
from platform_core.postgres_billing_reconciliation import PostgresBillingReconciliation


def verify_billing_comparison(test,database,reader,writer,reviewer,worker):
    test.assertEqual(database.target.database,"uai_ci_v19_reference")
    test.assertEqual(reader.target.role,"uai_ci_attempt")
    project="v19-atomic-dispatch"
    with database.transaction(read_only=True) as conn:
        rows=conn.execute("""SELECT usage_binding FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchall()
        test.assertEqual(len(rows),1)
        binding=rows[0][0]
        before=conn.execute("""SELECT count(*) FROM uai_persistence.execution_outcomes
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchone()
        test.assertEqual(before,(2,))
    now=datetime.now(timezone.utc)
    header=dict(version=1,tenant_id="t",project_id=project,provider="synthetic-fixture",
        account="fixture-account",currency="USD",
        period_start=(now-timedelta(days=1)).isoformat(),
        period_end=(now+timedelta(days=1)).isoformat())
    tariff=dict(header,source_id="fixture-tariff",rates=[dict(model="fixture:tag",
        model_digest="a"*64,prompt_micro_per_million=2000000,
        completion_micro_per_million=5000000)])
    invoice=dict(header,source_id="fixture-invoice",lines=[dict(line_id="fixture-line",
        usage_binding=binding,prompt_tokens=20,completion_tokens=4,amount_micro=60)])

    def evidence(obj):
        raw=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
        return raw,hashlib.sha256(raw).hexdigest()

    tb,td=evidence(tariff)
    ib,idd=evidence(invoice)
    kwargs=dict(reviewer=reviewer,tariff_bytes=tb,invoice_bytes=ib,
        tariff_digest=td,invoice_digest=idd,consent=True)
    service=PostgresBillingReconciliation(reader)
    report=service.compare(writer,project,**kwargs)
    test.assertEqual(report["comparison_status"],"incomplete_or_disputed")
    test.assertEqual(report["measured_completed"],1)
    test.assertEqual(report["unmeasured_completed"],1)
    test.assertEqual(report["matched_records"],1)
    test.assertEqual(report["matched_micro"],"60")
    test.assertEqual(report["billing_status"],"not_accounted")
    test.assertFalse(report["settlement_performed"])
    test.assertEqual(report,service.compare(writer,project,**kwargs))
    with test.assertRaises(IntegrityError):
        service.compare(writer,project,**dict(kwargs,invoice_bytes=ib+b" "))
    with test.assertRaises(AccessDenied):
        service.compare(writer,project,**dict(kwargs,reviewer=worker))
    with test.assertRaises(ValueError):
        service.compare(writer,"native-task-api",**kwargs)
    invoice["lines"][0]["amount_micro"]=61
    ib,idd=evidence(invoice)
    mismatch=service.compare(writer,project,**dict(kwargs,invoice_bytes=ib,invoice_digest=idd))
    test.assertEqual(mismatch["records"][0]["status"],"amount_mismatch")
    test.assertEqual(mismatch["matched_micro"],"0")
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.execution_outcomes
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchone(),before)
        test.assertEqual(conn.execute("""SELECT usage_binding FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id=%s""",(project,)).fetchall(),rows)
    from native_v19_authenticated_invoice_rehearsal import verify_authenticated_import
    pins=verify_authenticated_import(test,database,reader,writer,reviewer,worker,tariff,invoice,now)
    print("Native v19 billing: synthetic evidence match, incomplete coverage, amount mismatch and restricted read-only access verified")
    return pins

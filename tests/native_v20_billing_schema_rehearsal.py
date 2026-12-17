"""Real PostgreSQL rollback-only rehearsal of candidate v20 billing storage."""
import base64
import hashlib
import json
from dataclasses import replace

import psycopg
from psycopg import sql

from platform_core.postgres_billing_schema_candidate import CANDIDATE,_NEW_TABLES,capture_candidate_connection
from platform_core.context_store import IntegrityError
from platform_core.postgres_billing_transition_candidate import verify_transition_evidence, verify_transition_inventory
from platform_core.postgres_billing_evidence import _event_id
from platform_core.postgres_billing_settlement import _usage_id
from platform_core.postgres_recovery_verification import RecoveryVerificationError
from platform_core.postgres_v19_recovery_candidate import _capture_candidate_connection,_verify_candidate_schema


class _Rollback(Exception):
    pass


def verify_billing_schema_candidate(test,database,report,recorded,binding,*,issuer,policy,evidence_key,unsettled_report=None):
    test.assertEqual((database.target.database,database.target.role),("uai_ci_v19_reference","uai_ci_owner"))
    tenant,project,ident=report["tenant_id"],report["project_id"],report["import_receipt_id"]
    receipt=report["import_receipt_sha256"]
    scope=(tenant,project,ident,receipt)
    key=b"v"*32
    decision=recorded["decision"]
    settlement=recorded["settlement_id"]
    disposition=decision["disposition"]
    with database.transaction(read_only=True) as conn:
        before=_capture_candidate_connection(conn,key)
    with test.assertRaises(_Rollback):
        with database.transaction() as conn:
            _verify_candidate_schema(conn)
            # Verify against separately pinned trust before any candidate DDL.
            args=dict(issuer=issuer,policy=policy,key=evidence_key,import_id=ident)
            with test.assertRaises(IntegrityError):
                verify_transition_evidence(conn,**dict(args,key=replace(evidence_key,key=bytes(
                    b ^ 1 for b in evidence_key.key))))
            with test.assertRaises(IntegrityError):
                verify_transition_evidence(conn,**dict(args,issuer=replace(issuer,issuer="wrong-issuer")))
            verified,evidence,retained,signed,settled,bindings=verify_transition_evidence(conn,**args)
            test.assertEqual(verified,report)
            test.assertEqual(bindings,(binding,) if disposition=="approved" else ())
            envelope=json.loads(evidence)
            test.assertEqual(json.loads(signed),{k:recorded[k] for k in ("decision","operator_signature","reviewer_signature")})
            if unsettled_report is not None:
                other=unsettled_report["import_receipt_id"]
                pins={(tenant,project,ident):(issuer,evidence_key,policy),
                    (tenant,project,other):(issuer,evidence_key,None)}
                inventory_args=dict(pins=pins,scope=(tenant,project))
                inventory=verify_transition_inventory(conn,**inventory_args)
                test.assertEqual(inventory["counts"],dict(imports=2,evidence=2,approved=1,
                    disputed=0,unsettled=1,settled_usage=1))
                test.assertEqual(verify_transition_inventory(conn,**inventory_args),inventory)
                with test.assertRaises(IntegrityError):
                    verify_transition_inventory(conn,pins={(tenant,project,ident):pins[(tenant,project,ident)]},
                        scope=(tenant,project))
                with test.assertRaises(IntegrityError):
                    verify_transition_inventory(conn,pins=dict(pins)|{
                        (tenant,project,ident):(issuer,evidence_key,None)},scope=(tenant,project))
                with test.assertRaises(IntegrityError):
                    verify_transition_inventory(conn,**inventory_args,max_events=2)
                # Other projects have prior imports; a scoped pass is not a global pass.
                with test.assertRaises(IntegrityError):
                    verify_transition_inventory(conn,pins=pins)
                with test.assertRaises(_Rollback):
                    with conn.transaction():
                        conn.execute("""UPDATE uai_persistence.audit_events SET resource_id='invalid'
                            WHERE event_id=%s""",(_event_id(other),))
                        with test.assertRaises(IntegrityError):
                            verify_transition_inventory(conn,**inventory_args)
                        raise _Rollback()
                with test.assertRaises(_Rollback):
                    with conn.transaction():
                        conn.execute("""INSERT INTO uai_persistence.audit_events
                            (seq,event_id,tenant_id,project_id,actor_id,operation,resource_id,
                             resource_version,outcome,created_at)
                            VALUES (-2,%s,%s,%s,%s,'billing.settled_usage',%s,1,'success',%s)""",
                            (_usage_id("0"*64),tenant,project,policy.operator,
                             "billing-settlement-"+"0"*64,settled))
                        with test.assertRaises(IntegrityError):
                            verify_transition_inventory(conn,**inventory_args)
                        raise _Rollback()
                test.assertEqual(verify_transition_inventory(conn,**inventory_args),inventory)
            for statement in CANDIDATE.statements:
                conn.execute(statement)
            conn.execute("INSERT INTO uai_persistence.schema_migrations(version,digest) VALUES (%s,%s)",
                (CANDIDATE.version,CANDIDATE.digest))
            with test.assertRaises(RecoveryVerificationError):
                _verify_candidate_schema(conn)
            empty=capture_candidate_connection(conn,key)
            insert_invoice="""INSERT INTO uai_persistence.billing_invoice_imports
                (tenant_id,project_id,import_id,receipt_sha256,provider,account,source_id,currency,
                issuer_policy_sha256,tariff_sha256,invoice_sha256,comparison_sha256,
                period_start,period_end,imported_at,invoice_micro)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""
            values=scope+(report["provider"],report["account"],report["invoice_source_id"],report["currency"],
                report["issuer_policy_sha256"],report["tariff_sha256"],report["invoice_sha256"],
                report["comparison_sha256"],report["period_start"],report["period_end"],
                report["imported_at"],int(report["invoice_evidence_micro"]))
            for invalid in (("other-tenant",)+values[1:],values[:2]+("billing-invoice-"+"0"*64,)+values[3:]):
                with test.assertRaises(psycopg.errors.ForeignKeyViolation):
                    with conn.transaction():
                        conn.execute(insert_invoice,invalid)
            conn.execute(insert_invoice,values)
            with test.assertRaises(psycopg.errors.UniqueViolation):
                with conn.transaction():
                    conn.execute(insert_invoice,values)
            insert_evidence="""INSERT INTO uai_persistence.billing_evidence_bundles
                (tenant_id,project_id,import_id,receipt_sha256,evidence_id,key_id,nonce,ciphertext,
                ciphertext_sha256,retained_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""
            cipher=base64.b64decode(envelope["ciphertext"],validate=True)
            evalues=scope+(_event_id(ident),envelope["key_id"],base64.b64decode(envelope["nonce"],validate=True),
                cipher,hashlib.sha256(cipher).hexdigest(),retained)
            with test.assertRaises(psycopg.errors.ForeignKeyViolation):
                with conn.transaction():
                    conn.execute(insert_evidence,evalues[:3]+("0"*64,)+evalues[4:])
            with test.assertRaises(psycopg.errors.CheckViolation):
                with conn.transaction():
                    conn.execute(insert_evidence,evalues[:6]+(b"x",)+evalues[7:])
            with test.assertRaises(psycopg.errors.CheckViolation):
                with conn.transaction():
                    conn.execute(insert_evidence,evalues[:8]+("0"*64,)+evalues[9:])
            conn.execute(insert_evidence,evalues)
            test.assertEqual(conn.execute("""SELECT ciphertext FROM uai_persistence.billing_evidence_bundles
                WHERE tenant_id=%s AND project_id=%s AND import_id=%s""",scope[:3]).fetchone(),(cipher,))
            insert_settlement="""INSERT INTO uai_persistence.billing_settlement_decisions
                (tenant_id,project_id,import_id,receipt_sha256,settlement_id,disposition,currency,
                invoice_micro,approved_micro,held_micro,policy_sha256,decision_json,
                operator_signature,reviewer_signature,recorded_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""
            svalues=scope+(settlement,disposition,decision["currency"],int(decision["invoice_micro"]),
                int(decision["approved_micro"]),int(decision["held_micro"]),decision["settlement_policy_sha256"],
                signed,bytes.fromhex(recorded["operator_signature"]),bytes.fromhex(recorded["reviewer_signature"]),settled)
            with test.assertRaises(psycopg.errors.CheckViolation):
                with conn.transaction():
                    conn.execute(insert_settlement,svalues[:8]+(999,999)+svalues[10:])
            with test.assertRaises(psycopg.errors.ForeignKeyViolation):
                with conn.transaction():
                    conn.execute(insert_settlement,svalues[:6]+("EUR",)+svalues[7:])
            conn.execute(insert_settlement,svalues)
            insert_usage="""INSERT INTO uai_persistence.billing_settled_usage
                (tenant_id,project_id,settlement_id,usage_binding,marker_id) VALUES (%s,%s,%s,%s,%s)"""
            marker=_usage_id(binding)
            uvalues=(tenant,project,settlement,binding,marker)
            if disposition=="approved":
                conn.execute(insert_usage,uvalues)
                with test.assertRaises(psycopg.errors.UniqueViolation):
                    with conn.transaction():
                        conn.execute(insert_usage,uvalues)
            else:
                # Supply a valid scoped audit marker but no approved parent.
                # The FK must deny a usage allocation to a disputed decision.
                conn.execute("""INSERT INTO uai_persistence.audit_events
                    (seq,event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                    VALUES (-1,%s,%s,%s,%s,'billing.settled_usage',%s,1,'success',%s)""",
                    (marker,tenant,project,decision["operator"],settlement,settled))
                with test.assertRaises(psycopg.errors.ForeignKeyViolation):
                    with conn.transaction():
                        conn.execute(insert_usage,uvalues)
            populated=capture_candidate_connection(conn,key)
            test.assertNotEqual(populated,empty)
            test.assertEqual(populated.version,20)
            test.assertEqual(capture_candidate_connection(conn,key),populated)
            # Changing only a candidate row must alter the candidate manifest.
            conn.execute("""UPDATE uai_persistence.billing_evidence_bundles SET retained_at=retained_at+interval '1 second'
                WHERE tenant_id=%s AND project_id=%s AND import_id=%s""",scope[:3])
            test.assertNotEqual(capture_candidate_connection(conn,key),populated)
            roles=conn.execute("SELECT rolname FROM pg_catalog.pg_roles WHERE rolname LIKE 'uai_ci_%' AND rolname<>current_user AND NOT rolsuper").fetchall()
            test.assertTrue(roles)
            for table in _NEW_TABLES:
                for (role,) in roles:
                    for privilege in ("SELECT","INSERT","UPDATE","DELETE","TRUNCATE","REFERENCES","TRIGGER"):
                        test.assertFalse(conn.execute("SELECT pg_catalog.has_table_privilege(%s,%s,%s)",
                            (role,table,privilege)).fetchone()[0])
            from platform_core.postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError
            from platform_core.postgres_v20_role_inventory import inspect_billing_denials
            login = conn.execute("""SELECT rolname FROM pg_catalog.pg_roles
                WHERE rolname LIKE 'uai_ci_%' AND rolname<>current_user AND rolcanlogin
                AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb
                AND NOT rolreplication AND NOT rolbypassrls
                AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members
                    WHERE member=pg_roles.oid OR roleid=pg_roles.oid)
                ORDER BY rolname LIMIT 1""").fetchone()
            test.assertIsNotNone(login)
            profile=ContextRuntimeRole(database,login[0])
            test.assertTrue(inspect_billing_denials(conn,profile)["billing_denials_verified"])
            for grant in ("SELECT", "SELECT (ciphertext)", "UPDATE (ciphertext)"):
                with test.assertRaises(_Rollback):
                    with conn.transaction():
                        conn.execute(sql.SQL("GRANT "+grant+" ON uai_persistence.billing_evidence_bundles TO {}").format(
                            sql.Identifier(login[0])))
                        with test.assertRaises(RuntimeRoleError):
                            inspect_billing_denials(conn,profile)
                        raise _Rollback()
            test.assertTrue(inspect_billing_denials(conn,profile)["billing_denials_verified"])
            from platform_core.postgres_v20_billing_service_profiles import inspect_billing_service
            # A disposable fresh role has no inherited application permissions.
            with test.assertRaises(_Rollback):
                with conn.transaction():
                    conn.execute("CREATE ROLE uai_ci_v20_billing_review LOGIN")
                    role="uai_ci_v20_billing_review"
                    args=dict(name="billing-metadata")
                    report=inspect_billing_service(conn,database,role,**args)
                    test.assertFalse(report["verified"])
                    for kind,resource,privilege in report["missing"]:
                        conn.execute(f"GRANT {privilege} ON {kind} {resource} TO {role}")
                    test.assertTrue(inspect_billing_service(conn,database,role,**args)["verified"])
                    for grant in ("SELECT ON uai_persistence.billing_evidence_bundles",
                                  "UPDATE ON uai_persistence.billing_invoice_imports",
                                  "SELECT ON uai_persistence.billing_upgrade_receipts"):
                        with test.assertRaises(_Rollback):
                            with conn.transaction():
                                conn.execute(f"GRANT {grant} TO {role}")
                                with test.assertRaises(RuntimeRoleError):
                                    inspect_billing_service(conn,database,role,**args)
                                raise _Rollback()
                    args=dict(name="billing-evidence")
                    report=inspect_billing_service(conn,database,role,**args)
                    test.assertFalse(report["verified"])
                    for kind,resource,privilege in report["missing"]:
                        conn.execute(f"GRANT {privilege} ON {kind} {resource} TO {role}")
                    test.assertTrue(inspect_billing_service(conn,database,role,**args)["verified"])
                    raise _Rollback()
            # No candidate schema, synthetic rows, ledger or ACL changes commit.
            raise _Rollback()
    with database.transaction(read_only=True) as conn:
        test.assertEqual(_capture_candidate_connection(conn,key),before)
        for table in _NEW_TABLES:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regclass(%s)",(table,)).fetchone(),(None,))
    print("Native v20 billing schema candidate: scoped receipt/evidence/decision constraints, usage uniqueness, manifest and rollback verified")

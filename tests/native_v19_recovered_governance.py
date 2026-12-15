"""Disposable recovered PostgreSQL TLS and Chromium governance acceptance."""
import hashlib
import importlib

from platform_core.context_store import AccessDenied, Conflict, NotFound, Principal
from platform_core.postgres_application_admin import PostgresApplicationAdministration
from platform_core.postgres_document_governance import PostgresDocumentGovernance
from platform_core.postgres_identity_admin import PostgresIdentityAdministration
from platform_core.postgres_management_dashboard import PostgresManagementDashboard
from platform_core.postgres_membership_admin import PostgresMembershipAdministration
from platform_core.postgres_policy_admin import PostgresPolicyAdministration
from platform_core.postgres_policy_expansion import PostgresPolicyExpansion
from platform_core.postgres_project_admin import PostgresProjectAdministration
from platform_core.postgres_v19_fence_candidate import _SCOPED_V19, _verify_candidate_gate

_PROFILES=("project-admin","membership-admin","application-admin","identity-admin",
    "policy-admin","policy-expansion","document-governance","management-dashboard")


def _historical_snapshot(database):
    """Compare every historical project-scoped row, not changing sequence state."""
    result={}
    remaining=100000
    with database.transaction(read_only=True) as conn:
        _verify_candidate_gate(conn)
        for table in _SCOPED_V19:
            # The identifiers come solely from the reviewed migration inventory.
            rows=conn.execute("SELECT pg_catalog.sha256(pg_catalog.convert_to("
                "pg_catalog.to_jsonb(t)::text,'UTF8')) AS row_digest FROM "+table+
                " t JOIN uai_recovery_fence.historical_projects h "
                "ON (t.tenant_id,t.project_id)=(h.tenant_id,h.project_id) "
                "ORDER BY row_digest LIMIT %s",(remaining+1,)).fetchall()
            if len(rows)>remaining:
                raise AssertionError("historical fixture inventory exceeds bound")
            remaining-=len(rows)
            digest=hashlib.sha256()
            for (row,) in rows:
                if len(row)!=32:
                    raise AssertionError("invalid historical row digest")
                digest.update(row)
            result[table]=(len(rows),digest.hexdigest())
        for table in ("historical_projects","release_receipt"):
            result[table]=conn.execute("SELECT pg_catalog.to_jsonb(t)::text FROM "
                "uai_recovery_fence."+table+" t ORDER BY 1 LIMIT %s",(remaining+1,)).fetchall()
            if len(result[table])>remaining:
                raise AssertionError("historical sidecar inventory exceeds bound")
            remaining-=len(result[table])
    return result


def _verify_historical_denial(test,roles):
    # Same-tenant, explicitly allowed operator of a fresh project, not a
    # cross-tenant test that could hide a historical authorization mistake.
    actor=Principal("t","v19-new-user")
    project="v19-after-release"
    allowed=frozenset((actor,))
    projects=PostgresProjectAdministration(roles["project-admin"],allowed)
    with test.assertRaises(Conflict):
        projects.create_project(actor,project,1)
    operations=(
        lambda:PostgresMembershipAdministration(roles["membership-admin"],allowed).get_membership(
            actor,project,actor.user_id),
        lambda:PostgresApplicationAdministration(roles["application-admin"],allowed).list(actor,project),
        lambda:PostgresIdentityAdministration(roles["identity-admin"],allowed).get(
            actor,project,"recovered-reviewer"),
        lambda:PostgresPolicyAdministration(roles["policy-admin"],allowed).get(actor,project),
        lambda:PostgresPolicyExpansion(roles["policy-expansion"],allowed).current(actor,project),
        lambda:PostgresDocumentGovernance(roles["document-governance"],allowed).get_dlp(actor,project),
        lambda:PostgresManagementDashboard(roles["management-dashboard"],allowed).policy(actor,project),
        lambda:PostgresMembershipAdministration(roles["membership-admin"],allowed).set_membership(
            actor,project,"recovered-reviewer","viewer",expected_role=None,expected_revision=0),
        lambda:PostgresApplicationAdministration(roles["application-admin"],allowed).register(
            actor,project,"Forbidden fixture","codex","stdio"),
        lambda:PostgresIdentityAdministration(roles["identity-admin"],allowed).suspend(
            actor,project,"recovered-reviewer",consent=True),
        lambda:PostgresDocumentGovernance(roles["document-governance"],allowed).enable_dlp(
            actor,project,True,expected_revision=0),
    )
    for index,operation in enumerate(operations):
        with test.subTest(historical_governance=index),test.assertRaises((AccessDenied,NotFound)):
            operation()


async def verify_recovered_governance(test,database,dsn,roles,role_dsns,deployment,digest):
    test.assertEqual(database.target.database,"uai_ci_v19_fenced")
    test.assertTrue(deployment.verify_owner(database)["verified"])
    before=_historical_snapshot(database)
    _verify_historical_denial(test,roles)
    for profile in _PROFILES:
        fixture=profile.replace("-","_")
        module=importlib.import_module("native_"+fixture+"_fixture")
        await getattr(module,"verify_"+fixture)(test,database,dsn,roles,role_dsns,
            schema_version=19,recovery_activation=digest)
        # Each fixture must restore temporary privilege fault injections.
        test.assertTrue(deployment.verify_owner(database)["verified"])
    _verify_historical_denial(test,roles)
    test.assertEqual(_historical_snapshot(database),before)
    test.assertTrue(deployment.verify_runtime()["verified"])
    print("Recovered v19 governance: all eight TLS/browser contracts and exact historical row immutability verified")

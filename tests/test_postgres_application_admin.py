"""Application registration and lifecycle request contracts and role profile."""
import unittest
from pydantic import ValidationError

from platform_core.postgres_application_admin import ApplicationRegistration, ApplicationStatusChange
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import ApplicationAdminRuntimeRole, RuntimeRoleError


class ApplicationAdminTests(unittest.TestCase):
    def test_restricted_profile(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        role=ApplicationAdminRuntimeRole(db,"admin")
        tables,sequence=role._profile(18)
        self.assertEqual({n for n,p in tables.items() if "INSERT" in p},{"applications","audit_events"})
        self.assertEqual({n for n,p in tables.items() if "UPDATE" in p},{"applications"})
        self.assertFalse(any("DELETE" in p or "TRUNCATE" in p for p in tables.values()))
        self.assertEqual(tables["knowledge_namespaces"],())
        self.assertEqual(tables["connector_credentials"],())
        self.assertEqual(tables["memberships"],("SELECT",))
        self.assertEqual(sequence,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            role._profile(17)

    def test_strict_requests(self):
        reg={"name":"Fixture","client_kind":"codex","transport":"stdio"}
        self.assertEqual(ApplicationRegistration(**reg).transport,"stdio")
        for change in ({"status":"enabled"},{"tenant_id":"other"},{"token":"secret"},
                       {"transport":"arbitrary"},{"client_kind":"arbitrary"}):
            with self.assertRaises(ValidationError):
                ApplicationRegistration(**(reg|change))
        status={"status":"enabled","expected_status":"disabled","expected_revision":1}
        self.assertEqual(ApplicationStatusChange(**status).status,"enabled")
        for change in ({"expected_revision":True},{"expected_revision":"1"},{"status":"deleted"}):
            with self.assertRaises(ValidationError):
                ApplicationStatusChange(**(status|change))

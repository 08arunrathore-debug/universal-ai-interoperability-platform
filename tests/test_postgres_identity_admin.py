"""Identity suspension cannot be reversed or turned into an identity grant."""
import unittest
from pydantic import ValidationError

from platform_core.postgres_identity_admin import SuspendPrincipal, PostgresIdentityAdministration
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import IdentityAdminRuntimeRole, RuntimeRoleError


class IdentityAdminTests(unittest.TestCase):
    def test_minimal_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        profile=IdentityAdminRuntimeRole(db,"identity_admin")
        tables,seq=profile._profile(18)
        self.assertEqual({n for n,p in tables.items() if "INSERT" in p},{"principal_suspensions","audit_events"})
        self.assertEqual({n for n,p in tables.items() if "DELETE" in p},{"memberships"})
        self.assertFalse(any("UPDATE" in p or "TRUNCATE" in p for p in tables.values()))
        self.assertEqual(tables["execution_claims"],())
        self.assertEqual(tables["connector_credentials"],())
        self.assertEqual(seq,("USAGE",))
        self.assertFalse(hasattr(PostgresIdentityAdministration,"restore"))
        with self.assertRaises(RuntimeRoleError):
            profile._profile(17)

    def test_exact_consent(self):
        self.assertTrue(SuspendPrincipal(consent=True).consent)
        for obj in ({},{"consent":"true"},{"consent":1},{"consent":True,"tenant_id":"other"},
                    {"consent":True,"active":True}):
            with self.assertRaises(ValidationError):
                SuspendPrincipal(**obj)

"""Read-only role, fixed assets and safe browser request contract."""
import unittest

from platform_core.postgres_management_dashboard import _HTML,_CSS,_JS,_CSP,_DashboardDatabase
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_runtime_role import ManagementDashboardRuntimeRole, RuntimeRoleError
from platform_core.context_store import Principal


class ManagementDashboardTests(unittest.TestCase):
    def test_read_only_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        tables,sequence=ManagementDashboardRuntimeRole(db,"dashboard")._profile(18)
        self.assertTrue(all(p in ((),("SELECT",)) for p in tables.values()))
        self.assertEqual(sequence,())
        for name in ("context_revisions","artifacts","handoffs","knowledge_revisions","connector_credentials"):
            self.assertEqual(tables[name],())
        with self.assertRaises(RuntimeRoleError):
            ManagementDashboardRuntimeRole(db,"dashboard")._profile(17)
        guard=_DashboardDatabase(db,Principal("tenant","user"))
        with self.assertRaises(PersistenceError):
            with guard.transaction():
                self.fail("unexpected write transaction")
        with self.assertRaises(PersistenceError):
            with guard.transaction(read_only=True,migration=True):
                self.fail("unexpected migration")

    def test_static_asset_contract(self):
        self.assertIn('type="password"',_HTML)
        self.assertIn('src="/dashboard-assets/dashboard.js"',_HTML)
        self.assertIn("textContent",_JS)
        for unsafe in ("innerHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(unsafe,_JS)
        self.assertIn('method:"GET"',_JS)
        self.assertIn('credentials:"omit"',_JS)
        self.assertIn("frame-ancestors 'none'",_CSP)
        self.assertIn("form-action 'none'",_CSP)
        self.assertIn("connect-src 'self'",_CSP)

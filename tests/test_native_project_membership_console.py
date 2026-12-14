"""Separate project/membership console contracts and exact revision precision."""
import unittest
from pydantic import ValidationError
from platform_core.native_project_membership_console import ProjectConfirmation, MembershipConfirmation, _html, _JS


class ProjectMembershipConsoleTests(unittest.TestCase):
    def test_project_confirmation(self):
        body={"project_id":"new-project","classification":2,"expected_tenant":"tenant","consent":True}
        ProjectConfirmation(**body).validate_change()
        for patch in ({"consent":False},{"classification":4},{"project_id":""}):
            with self.assertRaises(ValueError):
                ProjectConfirmation(**(body|patch)).validate_change()
        for patch in ({"classification":True},{"tenant_id":"other"},{"consent":"true"}):
            with self.assertRaises(ValidationError):
                ProjectConfirmation(**(body|patch))

    def test_membership_confirmation(self):
        body={"role":"viewer","expected_role":None,"expected_revision":str(2**63-1),
              "expected_tenant":"tenant","consent":True}
        self.assertEqual(MembershipConfirmation(**body).revision(),2**63-1)
        for patch in ({"consent":False},{"role":None},{"expected_revision":"01"},
                      {"expected_revision":str(2**63)}):
            with self.assertRaises(ValueError):
                MembershipConfirmation(**(body|patch)).revision()
        for patch in ({"expected_revision":1},{"role":"admin"},{"consent":"true"}):
            with self.assertRaises(ValidationError):
                MembershipConfirmation(**(body|patch))

    def test_fixed_assets(self):
        for kind in ("project","membership"):
            self.assertIn(f'/{kind}-console-assets/console.js',_html(kind))
            self.assertIn('type="password"',_html(kind))
        for unsafe in ("innerHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(unsafe,_JS)
        self.assertIn("consent:true",_JS)
        self.assertIn('credentials:"omit"',_JS)

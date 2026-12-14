"""Policy console strict revisions, transfer package and browser asset contracts."""
import unittest
from pydantic import ValidationError
from platform_core.native_policy_console import (
    PolicyDraft, ApprovalConfirmation, _wire, _transfer, _html, _JS,
)


class PolicyConsoleTests(unittest.TestCase):
    def test_revision_and_scope_fields(self):
        body={"classification":1,"permissions":{"*":["writer"]},"subject_types":["human"],
              "expected_revision":str(2**63-2),"expected_tenant":"tenant"}
        self.assertEqual(PolicyDraft(**body).arguments()["expected_revision"],2**63-2)
        for value in ("01","-1",str(2**63-1),"1.0"):
            with self.assertRaises(ValueError):
                PolicyDraft(**(body|{"expected_revision":value})).arguments()
        for patch in ({"expected_revision":1},{"classification":True},{"tenant_id":"other"}):
            with self.assertRaises(ValidationError):
                PolicyDraft(**(body|patch))
        approval=body|{"binding":"a"*64,"consent":True}
        self.assertEqual(ApprovalConfirmation(**approval).arguments()["binding"],"a"*64)
        with self.assertRaises(ValueError):
            ApprovalConfirmation(**(approval|{"binding":"bad"})).arguments()

    def test_wire_and_transfer(self):
        result={"proposal_id":"proposal","binding":"a"*64,"current":{"revision":2**63-2},
                "proposed":{"classification":1,"permissions":{"*":["writer"]},"subject_types":["human"]}}
        self.assertEqual(_wire(result)["current"]["revision"],str(2**63-2))
        package=_transfer("project","tenant",result)
        self.assertEqual(package["body"]["expected_revision"],str(2**63-2))
        self.assertEqual(package["body"]["expected_tenant"],"tenant")
        self.assertNotIn("consent",package["body"])
        self.assertNotIn("token",package["body"])

    def test_assets(self):
        for kind in ("policy","policy-expansion"):
            self.assertIn(f'/{kind}-console-assets/console.js',_html(kind))
        for unsafe in ("innerHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(unsafe,_JS)
        self.assertIn("consent:true",_JS)
        self.assertIn('credentials:"omit"',_JS)

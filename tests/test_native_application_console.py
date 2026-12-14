"""Browser status confirmation is strict and preserves bigint revision precision."""
import unittest

from pydantic import ValidationError
from platform_core.native_application_console import ConsoleStatusChange,_safe,_HTML,_JS,_CSP


class ApplicationConsoleTests(unittest.TestCase):
    def test_explicit_consent_and_revision(self):
        body={"status":"enabled","expected_status":"disabled","expected_revision":str(2**63-1),"consent":True}
        self.assertEqual(ConsoleStatusChange(**body).revision(),2**63-1)
        for patch in ({"consent":False},{"status":"disabled"},{"expected_revision":"01"},
                      {"expected_revision":str(2**63)},{"expected_revision":"-1"}):
            with self.assertRaises(ValueError):
                ConsoleStatusChange(**(body|patch)).revision()
        for patch in ({"expected_revision":1},{"consent":"true"},{"tenant_id":"other"}):
            with self.assertRaises(ValidationError):
                ConsoleStatusChange(**(body|patch))

    def test_safe_projection_and_assets(self):
        item={"application_id":"app","client_kind":"codex","transport":"stdio","status":"disabled",
              "connection_state":"disabled","revision":2**63-1,"name":"private descriptor"}
        self.assertEqual(_safe(item)["revision"],str(2**63-1))
        self.assertNotIn("name",_safe(item))
        self.assertIn('type="password"',_HTML)
        self.assertIn("textContent",_JS)
        self.assertIn("consent:true",_JS)
        self.assertIn('credentials:"omit"',_JS)
        for unsafe in ("innerHTML","localStorage","sessionStorage","document.cookie","eval("):
            self.assertNotIn(unsafe,_JS)
        self.assertIn("form-action 'none'",_CSP)
        self.assertIn("frame-ancestors 'none'",_CSP)

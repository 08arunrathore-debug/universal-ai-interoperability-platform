"""Strict request and static asset regression tests for private governance consoles."""
import unittest
from types import SimpleNamespace

from pydantic import ValidationError

from platform_core.context_store import AccessDenied
from platform_core.native_governance_console import (
    DLPConfirmation, IdentityConfirmation, LabelConfirmation, LabelDraft, _html, _wire, _JS,
)
from platform_core.postgres_identity_admin import PostgresIdentityAdministration
from platform_core.context_store import Principal


class NativeGovernanceConsoleTests(unittest.TestCase):
    def setUp(self):
        self.common = {"expected_tenant": "tenant", "expected_project": "project", "consent": True}
        self.actor = SimpleNamespace(tenant_id="tenant")

    def test_identity_binding_and_consent(self):
        body = self.common | {"binding": "a"*64}
        request = IdentityConfirmation(**body)
        request.check(self.actor)
        self.assertEqual(request.checked_binding(), "a"*64)
        with self.assertRaises(AccessDenied):
            request.check(SimpleNamespace(tenant_id="other"))
        with self.assertRaises(ValueError):
            IdentityConfirmation(**(body | {"consent": False})).check(self.actor)
        with self.assertRaises(ValueError):
            IdentityConfirmation(**(body | {"binding": "bad"})).checked_binding()
        with self.assertRaises(ValidationError):
            IdentityConfirmation(**(body | {"consent": 1}))
        actor = Principal("tenant", "actor")
        bind = PostgresIdentityAdministration._binding
        first = bind(actor, "project", "target", (1, "human"), [("p", "writer")])
        for project, target, subject, rows in (
            ("other", "target", (1, "human"), [("p", "writer")]),
            ("project", "other", (1, "human"), [("p", "writer")]),
            ("project", "target", (2, "human"), [("p", "writer")]),
            ("project", "target", (1, "human"), [("p", "viewer")]),
        ):
            self.assertNotEqual(first, bind(actor, project, target, subject, rows))

    def test_exact_revision_and_restrictive_inputs(self):
        body = self.common | {"classification": 2, "expected_revision": str(2**63-2),
                              "expected_kind": "context", "expected_resource": "item"}
        self.assertEqual(LabelConfirmation(**body).revision(), 2**63-2)
        self.assertEqual(_wire({"revision": 2**63-2})["revision"], str(2**63-2))
        for value in ("01", "-1", "1.0", str(2**63-1)):
            with self.assertRaises(ValueError):
                LabelConfirmation(**(body | {"expected_revision": value})).revision()
        for patch in ({"classification": True}, {"expected_revision": 1}, {"extra": True}):
            with self.assertRaises(ValidationError):
                LabelConfirmation(**(body | patch))
        with self.assertRaises(ValidationError):
            LabelDraft(classification=True)
        dlp = self.common | {"personal_data": True, "expected_revision": "0"}
        DLPConfirmation(**dlp).check(self.actor)
        with self.assertRaises(ValueError):
            DLPConfirmation(**(dlp | {"personal_data": False})).check(self.actor)
        with self.assertRaises(ValidationError):
            DLPConfirmation(**(dlp | {"personal_data": 1}))

    def test_fixed_assets_and_frozen_review(self):
        for mode in ("identity", "document", "dlp"):
            page = _html(mode)
            self.assertIn(f'/{mode}-console-assets/console.js', page)
            self.assertIn('id="consent" type="checkbox" disabled', page)
        for unsafe in ("innerHTML", "localStorage", "sessionStorage", "document.cookie", "eval("):
            self.assertNotIn(unsafe, _JS)
        self.assertIn('credentials:"omit"', _JS)
        self.assertIn("Object.freeze", _JS)
        self.assertIn("consent:true", _JS)

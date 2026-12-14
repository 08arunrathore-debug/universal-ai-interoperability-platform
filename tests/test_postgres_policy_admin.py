"""Policy restriction comparison and least privilege."""
import unittest
from pydantic import ValidationError

from platform_core.context_store import AccessDenied
from platform_core.postgres_policy_admin import PolicyRestriction, _restriction, _validate
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import PolicyAdminRuntimeRole, RuntimeRoleError


class PolicyAdminTests(unittest.TestCase):
    def test_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        profile=PolicyAdminRuntimeRole(db,"policy_admin")
        tables,seq=profile._profile(18)
        self.assertEqual({n for n,p in tables.items() if "INSERT" in p},{"project_access_policies","audit_events"})
        self.assertEqual({n for n,p in tables.items() if "UPDATE" in p},{"project_access_policies"})
        self.assertFalse(any("DELETE" in p or "TRUNCATE" in p for p in tables.values()))
        self.assertEqual(tables["principal_attributes"],("SELECT",))
        self.assertEqual(tables["document_labels"],())
        self.assertEqual(seq,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            profile._profile(17)

    def test_effective_permissions_and_wildcard(self):
        old=_validate(1,{"*":["viewer","writer"],"context.write":[]},["human","service"])
        narrow=_validate(2,{"project.read":["writer"],"context.read":["viewer"]},["human"])
        _restriction(old,narrow,2)
        for new in (
            _validate(0,old["permissions"],["human"]),
            _validate(3,old["permissions"],["human"]),
            _validate(1,{"*":["viewer","writer"]},["human"]),
            _validate(1,{"project.read":["viewer"]},["human"]),
            _validate(1,{"project.read":["writer"]},["service"])):
            with self.assertRaises(AccessDenied):
                _restriction(old,new,2)
        with self.assertRaises(AccessDenied):
            _restriction(narrow,_validate(2,narrow["permissions"],["human","service"]),2)
        with self.assertRaises(ValueError):
            _validate(1,{"unknown.operation":["writer"]},["human"])

    def test_strict_request(self):
        body={"classification":1,"permissions":{"*":["writer"]},"subject_types":["human"],"expected_revision":1}
        for change in ({"classification":True},{"expected_revision":"1"},{"tenant_id":"other"},
                       {"subject_types":["unknown"]},{"permissions":{"*":["admin"]}}):
            with self.assertRaises(ValidationError):
                PolicyRestriction(**(body|change))

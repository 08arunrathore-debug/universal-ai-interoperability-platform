"""Exact policy digest, expiry and minimal expansion role."""
import unittest
from datetime import datetime,timedelta,timezone
from pydantic import ValidationError

from platform_core.context_store import AccessDenied, Conflict
from platform_core.postgres_policy_expansion import _binding, _fresh, _expansion, ExpansionApproval
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import PolicyExpansionRuntimeRole, RuntimeRoleError


class PolicyExpansionTests(unittest.TestCase):
    def test_role(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        profile=PolicyExpansionRuntimeRole(db,"expansion")
        tables,seq=profile._profile(18)
        self.assertEqual({n for n,p in tables.items() if "INSERT" in p},{"audit_events"})
        self.assertEqual({n for n,p in tables.items() if "UPDATE" in p},{"project_access_policies"})
        self.assertEqual(tables["audit_events"],("SELECT","INSERT"))
        self.assertFalse(any("DELETE" in p for p in tables.values()))
        self.assertEqual(tables["principal_attributes"],("SELECT",))
        self.assertEqual(seq,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            profile._profile(17)

    def test_binding_and_expiration(self):
        now=datetime.now(timezone.utc)
        args=[("tenant","project"),"proposal","proposer","reviewer",
            {"revision":1},{"classification":1},now.isoformat()]
        binding=_binding(*args)
        for i,value in enumerate([("other","project"),"other","other","other",
                {"revision":2},{"classification":0},(now-timedelta(seconds=1)).isoformat()]):
            changed=args.copy()
            changed[i]=value
            self.assertNotEqual(binding,_binding(*changed))
        _fresh(now.isoformat(),now+timedelta(seconds=60))
        with self.assertRaises(Conflict):
            _fresh(now.isoformat(),now+timedelta(minutes=11))
        with self.assertRaises(Conflict):
            _fresh(now.isoformat(),now-timedelta(seconds=1))

    def test_real_expansion_and_strict_consent(self):
        old={"classification":2,"permissions":{"project.read":["writer"]},
            "subject_types":["human"],"configured":True}
        new={"classification":1,"permissions":{"project.read":["writer"],"context.read":["writer"]},
            "subject_types":["human","service"]}
        _expansion(old,new,2)
        with self.assertRaises(AccessDenied):
            _expansion(old,new,1)
        with self.assertRaises(ValueError):
            _expansion(old,old,2)
        body=new|{"expected_revision":1,"binding":"a"*64,"consent":True}
        self.assertTrue(ExpansionApproval(**body).consent)
        for change in ({"consent":"true"},{"expected_revision":True},{"tenant_id":"other"}):
            with self.assertRaises(ValidationError):
                ExpansionApproval(**(body|change))

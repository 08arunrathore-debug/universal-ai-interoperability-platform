"""Membership role privileges and strict CAS request contract."""
import unittest
from pydantic import ValidationError

from platform_core.postgres_membership_admin import MembershipChange
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import MembershipAdminRuntimeRole, RuntimeRoleError


class MembershipAdminTests(unittest.TestCase):
    def test_restricted_profile(self):
        db=PostgresDatabase(PostgresTarget("fixture","owner"),lambda:None)
        role=MembershipAdminRuntimeRole(db,"admin")
        tables,sequence=role._profile(18)
        self.assertEqual({name for name,perms in tables.items() if "INSERT" in perms},{"memberships","audit_events"})
        self.assertEqual({name for name,perms in tables.items() if "UPDATE" in perms or "DELETE" in perms},{"memberships"})
        self.assertEqual(tables["projects"],("SELECT",))
        self.assertEqual(tables["project_access_policies"],("SELECT",))
        self.assertEqual(tables["principal_attributes"],("SELECT",))
        self.assertEqual(tables["context_revisions"],())
        self.assertEqual(tables["connector_credentials"],())
        self.assertEqual(sequence,("USAGE",))
        with self.assertRaises(RuntimeRoleError):
            role._profile(17)

    def test_exact_revision_and_roles(self):
        body={"role":"viewer","expected_role":None,"expected_revision":0}
        self.assertEqual(MembershipChange(**body).role,"viewer")
        for change in ({"role":"admin"},{"expected_role":"owner"},{"expected_revision":True},
                       {"tenant_id":"other"},{"expected_revision":"1"}):
            with self.assertRaises(ValidationError):
                MembershipChange(**(body|change))
        with self.assertRaises(ValidationError):
            MembershipChange(role="viewer",expected_role=None)

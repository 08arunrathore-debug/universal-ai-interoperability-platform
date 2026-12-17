import unittest

from platform_core.native_deployment import _PROFILES
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import ExternalActionRuntimeRole, RuntimeRoleError
from platform_core.postgres_billing_schema_candidate import _NEW_TABLES
from platform_core.postgres_v20_role_inventory import candidate_profile


class BillingRoleInventoryTests(unittest.TestCase):
    def test_all_profiles_default_deny_and_remain_inactive(self):
        database = PostgresDatabase(PostgresTarget("db","owner"),lambda: None)
        profiles = dict(_PROFILES,external=ExternalActionRuntimeRole)
        self.assertEqual(len(profiles),23)
        self.assertEqual(len(_NEW_TABLES),5)
        for name, cls in profiles.items():
            with self.subTest(profile=name):
                profile = cls(database,"runtime")
                old, sequence = profile._profile(19)
                new, new_sequence = candidate_profile(profile)
                for table in _NEW_TABLES:
                    self.assertEqual(new.pop(table.split(".")[1]),())
                self.assertEqual(new,old)
                self.assertEqual(new_sequence,sequence)
                with self.assertRaises(RuntimeRoleError):
                    profile._profile(20)

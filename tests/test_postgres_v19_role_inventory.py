"""Candidate v19 role inventory is additive and default-deny."""
import unittest

from platform_core.native_deployment import _PROFILES
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import ExternalActionRuntimeRole, RuntimeRoleError
from platform_core.postgres_migrations import MIGRATIONS

TABLE = "execution_token_usage"


class CandidateRoleInventoryTests(unittest.TestCase):
    def test_workflow_predecessor_access_is_read_only_and_additive(self):
        database = PostgresDatabase(PostgresTarget("db", "owner"), lambda: None)
        for version in (17, 18, 19):
            for name, expected in (("execution", ("SELECT",) if version >= 18 else ()),
                                   ("attempt", ("SELECT", "INSERT")),
                                   ("dispatch", ("SELECT", "INSERT")),
                                   ("intent", ())):
                with self.subTest(version=version, profile=name):
                    profile = _PROFILES[name](database, "runtime")
                    tables, _ = profile._profile(version)
                    for table in ("execution_attempts", "execution_outcomes"):
                        self.assertEqual(tables[table], expected)

    def test_every_profile_preserves_v18_and_denies_unrelated_usage_access(self):
        database = PostgresDatabase(PostgresTarget("db", "owner"), lambda: None)
        profiles = dict(_PROFILES, external=ExternalActionRuntimeRole)
        self.assertEqual(len(profiles), 23)
        for name, profile_type in profiles.items():
            with self.subTest(profile=name):
                profile = profile_type(database, "runtime")
                old, old_sequence = profile._profile(18)
                new, new_sequence = profile._profile(19)
                self.assertNotIn(TABLE, old)
                expected = {"attempt": ("SELECT",),
                            "dispatch": ("SELECT", "INSERT")}.get(name, ())
                self.assertEqual(new.pop(TABLE), expected)
                self.assertEqual(new, old)
                self.assertEqual(new_sequence, old_sequence)
                with self.assertRaises(RuntimeRoleError):
                    profile._profile(20)
        self.assertEqual(MIGRATIONS[-1].version, 18)

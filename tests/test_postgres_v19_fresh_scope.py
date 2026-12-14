import unittest
from unittest.mock import Mock, patch

from platform_core.postgres_v19_fresh_scope import validate_recovery_activation, verify_v19_owner_scope
from platform_core.postgres_persistence import PersistenceError


class FreshScopeTests(unittest.TestCase):
    def test_explicit_version_and_digest(self):
        validate_recovery_activation(None,None)
        validate_recovery_activation(19,None)
        validate_recovery_activation(19,"a"*64)
        for version,digest in ((None,"a"*64),(18,"a"*64),(19,True),(19,"A"*64),(19,"bad")):
            with self.subTest(version=version,digest=digest),self.assertRaises(ValueError):
                validate_recovery_activation(version,digest)

    @patch("platform_core.postgres_v19_recovery_candidate._verify_candidate_schema")
    def test_default_rejects_recovered_and_hold(self,_schema):
        conn=Mock()
        conn.execute.return_value.fetchone.side_effect=[(None,),(123,)]
        with self.assertRaises(PersistenceError):
            verify_v19_owner_scope(conn,"t","p",None)
        conn.execute.return_value.fetchone.side_effect=[(123,)]
        with self.assertRaises(PersistenceError):
            verify_v19_owner_scope(conn,"t","p","a"*64)

    @patch("platform_core.postgres_v19_recovery_candidate._verify_candidate_schema")
    @patch("platform_core.postgres_v19_runtime_activation.verify_recovered_owner")
    def test_historical_scope_denial_after_verified_activation(self,verify,_schema):
        conn=Mock()
        conn.execute.return_value.fetchone.side_effect=[(None,),(123,),(True,True),(1,)]
        with self.assertRaisesRegex(PersistenceError,"historical project"):
            verify_v19_owner_scope(conn,"t","old","a"*64)
        verify.assert_called_once_with(conn,"a"*64,{})

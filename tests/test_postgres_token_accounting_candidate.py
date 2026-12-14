"""Unit tests for the staged (inactive) token accounting contract."""
import unittest
from unittest.mock import Mock

from platform_core.context_store import Conflict, IntegrityError
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_migrations import MIGRATIONS, MIGRATION_19, SUPPORTED_MIGRATIONS
from platform_core.postgres_token_accounting_candidate import CANDIDATE, insert_usage, usage_record


class TokenAccountingCandidateTests(unittest.TestCase):
    def setUp(self):
        self.fields = dict(tenant_id="t", project_id="p", task_id="task",
            claim_id="claim", attempt_id="attempt",
            outcome_binding="sha256:"+"a"*64, dispatch_binding="sha256:"+"b"*64,
            target=LocalModelTarget("fixture:tag","c"*64,64),
            prompt_tokens=20,completion_tokens=4,reserved_tokens=32)

    def test_registered_candidate_is_not_the_default(self):
        self.assertEqual(CANDIDATE.version,19)
        self.assertEqual(MIGRATIONS[-1].version,18)
        self.assertNotIn(CANDIDATE,MIGRATIONS)
        self.assertIs(CANDIDATE,MIGRATION_19)
        self.assertEqual(SUPPORTED_MIGRATIONS,(*MIGRATIONS,CANDIDATE))
        self.assertEqual(tuple(m.version for m in SUPPORTED_MIGRATIONS),tuple(range(1,20)))

    def test_exact_record_binding(self):
        first=usage_record(**self.fields)
        self.assertEqual(first,usage_record(**self.fields))
        for change in ({"prompt_tokens":21},{"completion_tokens":3},
                       {"tenant_id":"other"},{"attempt_id":"other"},
                       {"dispatch_binding":"sha256:"+"d"*64},
                       {"target":LocalModelTarget("fixture:tag","d"*64,64)}):
            self.assertNotEqual(first["usage_binding"],
                                usage_record(**(self.fields|change))["usage_binding"])

    def test_invalid_reports(self):
        for change in ({"prompt_tokens":True},{"prompt_tokens":-1},{"prompt_tokens":10**9+1},
                       {"completion_tokens":False},{"completion_tokens":33},
                       {"reserved_tokens":0},{"reserved_tokens":65},
                       {"dispatch_binding":"unbound"},{"outcome_binding":"a"*64},
                       {"target":None}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                usage_record(**(self.fields|change))

    def test_append_only_contract(self):
        record=usage_record(**self.fields)
        conn=Mock()
        conn.execute.return_value.fetchone.return_value=(record["usage_binding"],)
        result=insert_usage(conn,record)
        self.assertEqual(result["source"],"local_provider_report")
        self.assertEqual(result["billing_status"],"not_accounted")
        self.assertEqual(result["prompt_tokens"],20)
        self.assertIn("INSERT INTO uai_persistence.execution_token_usage",conn.execute.call_args.args[0])
        self.assertFalse(conn.commit.called)
        conn.reset_mock()
        with self.assertRaises(IntegrityError):
            insert_usage(conn,record|{"prompt_tokens":21})
        conn.execute.assert_not_called()
        conn.execute.return_value.fetchone.return_value=None
        with self.assertRaises(Conflict):
            insert_usage(conn,record)

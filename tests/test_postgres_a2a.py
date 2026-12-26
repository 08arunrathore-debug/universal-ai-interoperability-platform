"""Native A2A projection tests against the SQL-shaped execution fixture."""
import unittest
from datetime import timedelta
from unittest.mock import patch
from platform_core.context_store import NotFound, IntegrityError
from platform_core.postgres_a2a import _Observation, _message, _parse, _project
from platform_core.a2a_adapter import _RPCError
from test_postgres_execution_attempts import AttemptFixture


class A2AObservationTests(AttemptFixture, unittest.TestCase):
    def observe(self, ident=None, agent="agent"):
        with patch("platform_core.postgres_a2a._clock", return_value=self.clock):
            return _Observation(self.database).observe(self.a, "p", ident or self.ident, agent)

    def test_claim_and_completion(self):
        agent = self.attempts._admission._intents.get(self.a, "p", self.ident)["target_agent"]
        self.assertEqual(self.observe(agent=agent)["status"]["state"], "submitted")
        attempt = self.start()
        self.assertEqual(self.observe(agent=agent)["status"]["state"], "working")
        self.finish(attempt)
        observed = self.observe(agent=agent)
        self.assertEqual(observed["status"]["state"], "completed")
        self.assertEqual(observed["artifacts"][0]["parts"], [{"kind": "text", "text": "answer"}])
        self.assertNotIn("binding", str(observed))
        with self.assertRaises(NotFound):
            self.observe(agent="wrong-agent")
        self.f.db.execute("UPDATE uai_persistence.execution_outcomes SET result='tampered'")
        self.f.db.commit()
        with self.assertRaises(IntegrityError):
            self.observe(agent=agent)

    def test_expiry_and_recovery_do_not_claim_failure_or_completion(self):
        agent = self.attempts._admission._intents.get(self.a, "p", self.ident)["target_agent"]
        self.start()
        self.clock += timedelta(seconds=90)
        observed = self.observe(agent=agent)
        self.assertEqual(observed["status"]["state"], "unknown")
        self.assertNotIn("artifacts", observed)
        self.recover()
        self.assertEqual(self.observe(agent=agent)["status"]["state"], "unknown")

    def test_unclaimed_and_cancellation(self):
        ident = self.task("a2a-no-claim", approved=False)
        item = self.attempts._admission._intents.get(self.a, "p", ident)
        self.assertEqual(self.observe(ident, item["target_agent"])["status"]["state"], "input-required")
        self.attempts._admission._intents.cancel(self.a, "p", ident, expected_revision=1)
        self.assertEqual(self.observe(ident, item["target_agent"])["status"]["state"], "canceled")

    def test_cancelled_claim_is_not_proven_cancelled(self):
        item = self.attempts._admission._intents.get(self.a, "p", self.ident)
        item["status"] = "cancelled"
        projected = _project(item, {"claimed_at": item["updated_at"]})
        self.assertEqual(projected["status"]["state"], "unknown")


class A2AProtocolTests(unittest.TestCase):
    def test_only_strict_text_and_new_task_supported(self):
        params = {"message": {"kind": "message", "role": "user", "messageId": "request",
                              "parts": [{"kind": "text", "text": "one"},
                                        {"kind": "text", "text": "two"}]}}
        self.assertEqual(_message(params), ("request", "one\n\ntwo"))
        with self.assertRaises(_RPCError):
            _message({**params, "configuration": {}})
        params["message"]["parts"][0]["kind"] = "file"
        with self.assertRaises(_RPCError):
            _message(params)
        with self.assertRaises(_RPCError):
            _parse({"jsonrpc": "2.0", "method": "tasks/get", "params": {}})

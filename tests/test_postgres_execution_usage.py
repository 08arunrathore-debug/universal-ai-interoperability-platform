"""Native usage reports distinguish allowances from unverified output."""
import unittest

from platform_core.context_store import IntegrityError
from platform_core.postgres_execution_usage import _summarize


class ExecutionUsageTests(unittest.TestCase):
    def test_empty_budget(self):
        result = _summarize(128, 0, [])
        self.assertEqual(result["remaining_output_tokens"], 128)
        self.assertEqual(result["reported_completed_output_tokens"], 0)
        self.assertTrue(all(s["count"] == 0 for s in result["states"].values()))

    def test_mixed_states_preserve_all_reservations(self):
        rows = [("admitted", 1, 10, 0), ("claimed", 1, 20, 0),
                ("started", 1, 30, 0), ("completed", 2, 40, 5),
                ("unknown", 1, 20, 0)]
        result = _summarize(128, 120, rows)
        self.assertEqual(result["remaining_output_tokens"], 8)
        self.assertEqual(result["reported_completed_output_tokens"], 5)
        self.assertEqual(result["unknown_reserved_output_tokens"], 20)
        self.assertEqual(result["states"]["completed"]["count"], 2)
        self.assertEqual(result["billing_status"], "not_accounted")

    def test_invalid_aggregates_fail_closed(self):
        for rows in ([("invalid", 1, 10, 0)],
                     [("unknown", 1, 10, 1)],
                     [("completed", 1, 10, 11)],
                     [("completed", 1, 10, None)],
                     [("completed", True, 10, 0)],
                     [("admitted", 1, 5, 0), ("admitted", 1, 5, 0)],
                     [("claimed", 0, 10, 0)],
                     [("claimed", 1, 9, 0)]):
            with self.subTest(rows=rows), self.assertRaises(IntegrityError):
                _summarize(128, 10, rows)
        with self.assertRaises(IntegrityError):
            _summarize(9, 10, [("admitted", 1, 10, 0)])

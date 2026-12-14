"""Native usage reports distinguish allowances from unverified output."""
import unittest

from platform_core.context_store import IntegrityError
from platform_core.postgres_execution_usage import _summarize, _model_summary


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


class ModelUsageTests(unittest.TestCase):
    def test_measured_zero_and_unmeasured_history_are_distinct(self):
        base=_summarize(128,96,[("completed",3,96,9)])
        result=_model_summary(base,[("fixture:tag","a"*64,1,0,0,32,0),
                                    ("fixture:tag","b"*64,1,20,4,32,0)])
        self.assertEqual(result["completed_executions"],3)
        self.assertEqual(result["measured_completed_executions"],2)
        self.assertEqual(result["unmeasured_completed_executions"],1)
        self.assertEqual(result["measured_prompt_tokens"],"20")
        self.assertEqual(result["measured_completion_tokens"],4)
        self.assertEqual(result["unmeasured_reported_completion_tokens"],5)
        self.assertEqual([m["model_digest"] for m in result["models"]],["a"*64,"b"*64])
        self.assertEqual(result["models"][0]["prompt_tokens"],"0")
        empty=_model_summary(base,[])
        self.assertEqual(empty["unmeasured_completed_executions"],3)
        self.assertEqual(empty["measured_prompt_tokens"],"0")
        self.assertEqual(empty["unmeasured_reported_completion_tokens"],9)

    def test_prompt_counts_preserve_integer_precision(self):
        count=10**9
        base=_summarize(count,count,[("completed",count,count,0)])
        result=_model_summary(base,[("fixture:tag","a"*64,count,10**18,0,count,0)])
        self.assertEqual(result["measured_prompt_tokens"],str(10**18))

    def test_invalid_groups_fail_closed(self):
        base=_summarize(128,64,[("completed",2,64,4)])
        good=("fixture:tag","a"*64,1,20,4,32,0)
        cases=[
            [good,good],
            [("bad","a"*64,1,20,4,32,0)],
            [("fixture:tag","invalid",1,20,4,32,0)],
            [("fixture:tag","a"*64,True,20,4,32,0)],
            [("fixture:tag","a"*64,1,-1,4,32,0)],
            [("fixture:tag","a"*64,1,10**9+1,4,32,0)],
            [("fixture:tag","a"*64,1,20,5,32,0)],
            [("fixture:tag","a"*64,1,20,4,65,0)],
            [("fixture:tag","a"*64,1,20,4,32,1)],
            [("fixture:tag","a"*64,3,20,4,32,0)],
            [("fixture:tag","a"*64,2,20,0,64,0)],
            [good]*101,
        ]
        for rows in cases:
            with self.subTest(rows=rows[:2]), self.assertRaises(IntegrityError):
                _model_summary(base,rows)

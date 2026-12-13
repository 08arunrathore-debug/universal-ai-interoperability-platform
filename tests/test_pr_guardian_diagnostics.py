"""Regression tests for explicit review diagnostics and partial evidence."""
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import urllib.error

from scripts import pr_guardian as guardian
from scripts.pr_guardian_diagnostics import ReviewDiagnostic, request_diagnostic
from scripts.pr_guardian_quality import analyze_python


def complete(value):
    return {"done":True,"done_reason":"stop",
            "message":{"content":json.dumps(value)}}


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.gh=Mock()
        self.pr={"number":42,"title":"Small change","body":"",
                 "head":{"sha":"a"*40},"base":{"sha":"b"*40}}
        self.gh.pr.return_value=self.pr
        self.files=[{"filename":"docs/a.md","status":"added",
                     "patch":"@@ -0,0 +1 @@\n+new"},
                    {"filename":"docs/b.md","status":"added",
                     "patch":"@@ -0,0 +1 @@\n+other"}]
        self.tags={"models":[{"name":guardian.MODEL,"digest":guardian.MODEL_DIGEST}]}
        self.clean={"checks":dict.fromkeys(guardian.CATEGORIES,"pass"),"findings":[]}

    def test_model_identity_failure(self):
        with patch.object(guardian,"request",return_value={"models":[]}):
            with self.assertRaises(ReviewDiagnostic) as error:
                guardian.ai_review(self.gh,self.pr,self.files)
        self.assertEqual(error.exception.code,"MODEL_UNAVAILABLE")

    def test_transport_errors_are_classified_without_raw_payload(self):
        for exc,expected in [
            (TimeoutError("private detail"),"MODEL_TIMEOUT"),
            (urllib.error.URLError(TimeoutError("private detail")),"MODEL_TIMEOUT"),
            (urllib.error.URLError("private detail"),"MODEL_HTTP"),
            (ValueError("private detail"),"MODEL_RESPONSE"),
            (RuntimeError("private detail"),"INTERNAL_REVIEW")]:
            diagnostic=request_diagnostic(exc,"docs/a.md")
            self.assertEqual(diagnostic.code,expected)
            self.assertNotIn("private detail",diagnostic.message())

    def test_incomplete_and_invalid_model_responses(self):
        cases=[
            ({"done":True,"done_reason":"length"},"MODEL_TRUNCATED"),
            ({"done":False},"MODEL_INCOMPLETE"),
            ({"done":True,"done_reason":"stop"},"MODEL_RESPONSE"),
            ({"done":True,"done_reason":"stop","message":{"content":"bad json"}},"REVIEW_JSON"),
            (complete({"checks":{}}),"REVIEW_SCHEMA"),
            (complete({**self.clean,"findings":[{"severity":"high","evidence":"invented",
                "explanation":"problem","suggestion":"fix"}]}),"REVIEW_EVIDENCE"),
        ]
        for response,code in cases:
            with self.subTest(code=code),patch.object(guardian,"request",
                    side_effect=[self.tags,response]) as request:
                findings,uncertain,errors=guardian.ai_review(self.gh,self.pr,self.files[:1])
                self.assertEqual(findings,[])
                self.assertFalse(uncertain)
                self.assertIn("["+code+"]",errors[0])
                self.assertIn("docs/a.md",errors[0])
                self.assertEqual(request.call_args.kwargs["data"]["format"],guardian._evidence_schema(self.files[0]["patch"]))

    def test_partial_findings_survive_other_file_failure(self):
        reviewed={**self.clean,"findings":[{"severity":"low","evidence":"L1",
                    "explanation":"problem","suggestion":"fix"}]}
        with patch.object(guardian,"request",side_effect=[
                self.tags,complete(reviewed),TimeoutError("private detail")]):
            findings,uncertain,errors=guardian.ai_review(self.gh,self.pr,self.files)
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]["path"],"docs/a.md")
        self.assertFalse(uncertain)
        self.assertIn("MODEL_TIMEOUT",errors[0])
        self.assertIn("docs/b.md",errors[0])
        self.assertNotIn("private detail",errors[0])

    def test_diagnostics_block_merge_even_if_all_completed_categories_pass(self):
        with patch.object(guardian,"ci_state",return_value=[]), \
                patch.object(guardian,"files_for_review",return_value=self.files), \
                patch.object(guardian,"static_checks",return_value=[]), \
                patch.object(guardian,"ai_review",return_value=([],False,["[REVIEW_JSON] incomplete"])), \
                patch.object(guardian,"report") as report:
            guardian.review(self.gh,42)
        self.assertFalse(report.call_args.args[-1])
        self.assertIn("[REVIEW_JSON] incomplete",report.call_args.args[2])

    def test_recognized_secret_context_never_sent_to_model(self):
        self.files[0]["patch"]="+secret=ghp_"+"Z"*36
        with patch.object(guardian,"request",return_value=self.tags) as request:
            findings,uncertain,errors=guardian.ai_review(self.gh,self.pr,self.files[:1])
        self.assertEqual(request.call_count,1)
        self.assertEqual(findings,[])
        self.assertIn("CONTEXT_SECRET",errors[0])
        self.assertNotIn("ghp_"+"Z"*36,errors[0])


    def test_review_helpers_stay_below_guardian_complexity_threshold(self):
        source=Path(guardian.__file__).read_text(encoding="utf-8")
        targets={"ai_review","report","_verify_model","_base_context","_review_prompt",
                 "_review_response","_review_file","_review_state","_render_report",
                 "_publish_report"}
        excessive=[item.fingerprint for item in analyze_python(source)
                   if item.rule=="QUAL001" and item.fingerprint.split(":")[0] in targets]
        self.assertEqual(excessive,[])

    def test_review_lifecycle_distinguishes_waiting_running_and_manual(self):
        for passed,pending,phase,state,heading in (
            (False,True,None,"pending","Waiting for required CI"),
            (False,True,"reviewing","pending","AI and deterministic review running"),
            (True,False,"manual","success","independent manual merge required"),
            (False,False,None,"failure","Merge blocked"),
        ):
            with self.subTest(phase=phase,state=state):
                actual,title=guardian._review_state(passed,pending,phase)
                self.assertEqual(actual,state)
                self.assertIn(heading,title)

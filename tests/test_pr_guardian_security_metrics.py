"""Unit regressions for isolated security and complexity analysis."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import pr_guardian as guardian
from scripts import pr_guardian_security_metrics as metrics


def response(payload,code=0):
    return subprocess.CompletedProcess([],code,json.dumps(payload),"")


def bandit_item(row=1,confidence="HIGH"):
    return {"test_id":"B307","line_number":row,"issue_severity":"MEDIUM",
            "issue_confidence":confidence,"issue_text":"untrusted output"}


def radon_item(row=1,score=12):
    return {"type":"function","name":"sample","lineno":row,"complexity":score}


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.bandit=Path(self.temp.name,"bandit")
        self.radon=Path(self.temp.name,"radon")
        self.bandit.touch()
        self.radon.touch()

    def make_checker(self,run):
        run.side_effect=[
            subprocess.CompletedProcess([],0,"bandit "+metrics.BANDIT_VERSION+"\n",""),
            subprocess.CompletedProcess([],0,metrics.RADON_VERSION+"\n","")]
        checker=metrics.SecurityMetrics(str(self.bandit),str(self.radon))
        return checker

    @patch.object(metrics,"_run")
    def test_both_analyzers_match_shifted_baseline_and_find_new_duplicates(self,run):
        checker=self.make_checker(run)
        run.side_effect=[
            response({"results":[bandit_item()],"errors":[]},1),
            response({"review.py":[radon_item()]}),
            response({"results":[bandit_item(2),bandit_item(3)],"errors":[]},1),
            response({"review.py":[radon_item(2),radon_item(3)]})]
        findings=checker.new_findings("sample\n","\nsample\nsample\n")
        self.assertEqual([(item.origin,item.row) for item in findings],
                         [("bandit:B307",3),("radon:CC",3)])
        self.assertEqual(findings[0].severity,"medium")
        self.assertEqual(findings[1].severity,"low")

    def test_low_confidence_and_raw_output_not_exposed(self):
        item=metrics._bandit_item(bandit_item(confidence="LOW"),["private source"])
        self.assertEqual(item.severity,"low")
        self.assertNotIn("private source",repr(item))
        self.assertNotIn("untrusted output",repr(item.report("sample.py")))
        self.assertEqual(len(item.fingerprint),64)

    def test_incomplete_or_malformed_bandit_scan_rejected(self):
        for payload,code in [
                ({"results":[],"errors":["private"]},0),
                ({"results":[],"errors":[]},1),
                ({"results":[bandit_item()],"errors":[]},0),
                ({"results":[bandit_item(5)],"errors":[]},1),
                ({"results":[],"errors":[]},2)]:
            with self.subTest(payload=payload,code=code),self.assertRaises(metrics.AnalyzerError):
                metrics._bandit_results(response(payload,code),["x"])

    def test_radon_empty_inventory_only_for_block_free_source(self):
        for payload in ({},{"review.py":[]}):
            for source in ("x=1", "# comment", "", "if True:\n    x=1"):
                with self.subTest(source=source,payload=payload):
                    self.assertEqual(metrics._radon_results(response(payload),source.split("\n")),[])
            for source in ("def f():\n    pass", "async def f():\n    pass",
                           "class C:\n    pass", "def broken("):
                with self.subTest(source=source,payload=payload),self.assertRaises(metrics.AnalyzerError):
                    metrics._radon_results(response(payload),source.split("\n"))

    def test_invalid_radon_inventory_rejected(self):
        for payload in ({"review.py":{"error":"private"}},{"wrong.py":[]},
                        {"review.py":[radon_item(2)]},{"review.py":[radon_item(score=-1)]}):
            with self.subTest(payload=payload),self.assertRaises(metrics.AnalyzerError):
                metrics._radon_results(response(payload),["x"])

    @patch.object(metrics,"subprocess")
    def test_tool_process_does_not_inherit_credentials(self,process):
        process.SubprocessError=subprocess.SubprocessError
        process.run.return_value=subprocess.CompletedProcess([],0,"{}","")
        with patch.dict("os.environ",{"GH_TOKEN":"private","PYTHONPATH":"untrusted"}):
            metrics._run(self.bandit,["--version"],self.temp.name)
        args=process.run.call_args
        self.assertEqual(args.args[0],[str(self.bandit),"--version"])
        self.assertNotIn("GH_TOKEN",args.kwargs["env"])
        self.assertNotIn("PYTHONPATH",args.kwargs["env"])
        self.assertEqual(args.kwargs["timeout"],20)

    @patch.object(metrics,"_run")
    def test_version_mismatch_rejected(self,run):
        run.return_value=subprocess.CompletedProcess([],0,"bandit 0.0.1","")
        with self.assertRaises(metrics.AnalyzerError):
            metrics.SecurityMetrics(str(self.bandit),str(self.radon))

    @patch.object(guardian,"source_text",return_value="x=1\n")
    @patch.object(guardian,"Ruff")
    @patch.object(guardian,"SecurityMetrics",side_effect=metrics.AnalyzerError("private"))
    def test_unavailable_metrics_block_review(self,analyzers,ruff,read):
        ruff.return_value.new_findings.return_value=[]
        pr={"head":{"sha":"a"*40},"base":{"sha":"b"*40}}
        files=[{"filename":"sample.py","status":"added","patch":"@@ -0,0 +1 @@\n+x=1"}]
        with self.assertRaises(guardian.ReviewDiagnostic) as error:
            guardian.static_checks(Mock(),pr,files)
        self.assertEqual(error.exception.code,"METRICS_UNAVAILABLE")
        self.assertNotIn("private",error.exception.message())

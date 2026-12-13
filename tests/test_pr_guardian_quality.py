"""Deterministic Guardian rules and integration with the review gate."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from scripts import pr_guardian as guardian
from scripts.pr_guardian_quality import analyze_python, new_python_issues, patch_secrets


class QualityRules(unittest.TestCase):
    def test_security_rules_and_import_aliases(self):
        source = """
import subprocess as sp
from requests import get as fetch
import pickle as p
eval('expression')
sp.run(['tool'], shell=True)
fetch('https://example.test', verify=False)
p.loads(b'fixture')
"""
        self.assertEqual({i.rule for i in analyze_python(source)},
                         {"SEC002","SEC003","SEC004","SEC005"})
        clean = "import subprocess\nsubprocess.run(['tool'], shell=False)\n"
        self.assertEqual(analyze_python(clean), [])

    def test_preexisting_findings_not_repeated_and_duplicates_detected(self):
        base = "eval('fixture')\n"
        self.assertEqual(new_python_issues(base,"\n\n"+base), [])
        issues=new_python_issues(base,"\n"+base+base)
        self.assertEqual(len(issues),1)
        self.assertEqual(issues[0].line,3)

    def test_new_skip_and_bare_exception(self):
        source = """
import unittest as ut
class Example(ut.TestCase):
    @ut.skip('fixture')
    def test_one(self):
        self.skipTest('fixture')
try:
    pass
except:
    pass
"""
        self.assertEqual([i.rule for i in analyze_python(source,test_file=True)],
                         ["TEST001","TEST001","REL001"])
        self.assertEqual([i.rule for i in analyze_python(source)],["REL001"])

    def test_complexity_is_advisory(self):
        source="def long_function():\n"+"    if True: pass\n"*16
        issues=analyze_python(source)
        self.assertEqual([(i.rule,i.severity) for i in issues],[("QUAL001","low")])

    def test_secret_redacted_and_removed_value_not_reported(self):
        token="ghp_"+"Z"*36
        diff="@@ -1,1 +1,2 @@\n-"+token+"\n+ordinary text\n+token="+token
        issues=patch_secrets(diff)
        self.assertEqual(len(issues),1)
        self.assertEqual(issues[0].line,2)
        self.assertEqual(issues[0].severity,"critical")
        self.assertNotIn(token,repr(issues[0]))
        self.assertNotIn(token,repr(issues[0].report("example.txt")))
        self.assertNotIn(token,guardian.safe("unexpected value: "+token))

    def test_malformed_or_oversized_source_rejected(self):
        with self.assertRaises(SyntaxError):
            analyze_python("def :")
        with self.assertRaises(ValueError):
            analyze_python("#"*65537)


class GuardianQualityIntegration(unittest.TestCase):
    def setUp(self):
        self.gh=Mock()
        self.pr={"number":7,"head":{"sha":"a"*40},"base":{"sha":"b"*40}}
        self.gh.pr.return_value=self.pr

    @patch("scripts.pr_guardian.SecurityMetrics")
    @patch("scripts.pr_guardian.Ruff")
    @patch("scripts.pr_guardian.source_text")
    def test_static_reads_exact_head_and_base(self,read,ruff,metrics):
        metrics.return_value.new_findings.return_value=[]
        ruff.return_value.new_findings.return_value=[]
        read.side_effect=["x=1\n","x=1\neval('fixture')\n"]
        files=[{"filename":"platform_core/sample.py","status":"modified",
                "patch":"@@ -1 +1,2 @@\n x=1\n+eval('fixture')"}]
        result=guardian.static_checks(self.gh,self.pr,files)
        self.assertEqual(result[0]["origin"],"deterministic:SEC002")
        self.assertEqual(result[0]["line"],"new:2")
        self.assertEqual([c.args[2] for c in read.call_args_list],["b"*40,"a"*40])
        ruff.return_value.new_findings.assert_called_once_with("x=1\n","x=1\neval('fixture')\n")
        metrics.return_value.new_findings.assert_called_once_with("x=1\n","x=1\neval('fixture')\n")

    @patch("scripts.pr_guardian.report")
    @patch("scripts.pr_guardian.ai_review")
    @patch("scripts.pr_guardian.files_for_review")
    @patch("scripts.pr_guardian.ci_state",return_value=[])
    def test_secret_blocks_model_and_merge(self,ci,files,ai,report):
        files.return_value=[{"filename":"docs/example.txt","status":"added",
                             "patch":"@@ -0,0 +1 @@\n+token=ghp_"+"Z"*36}]
        guardian.review(self.gh,7)
        ai.assert_not_called()
        args=report.call_args.args
        self.assertFalse(args[-1])
        self.assertEqual(args[3][0]["origin"],"deterministic:SEC001")
        self.assertNotIn("ghp_"+"Z"*36,repr(args[3]))

    @patch("scripts.pr_guardian.report")
    @patch("scripts.pr_guardian.ai_review",side_effect=RuntimeError("unavailable"))
    @patch("scripts.pr_guardian.static_checks")
    @patch("scripts.pr_guardian.files_for_review")
    @patch("scripts.pr_guardian.ci_state",return_value=[])
    def test_static_findings_survive_ai_failure(self,ci,files,static,ai,report):
        files.return_value=[{"filename":"docs/example.txt","status":"added","patch":"x"}]
        static.return_value=[{"severity":"high","origin":"deterministic:SEC002"}]
        guardian.review(self.gh,7)
        self.assertFalse(report.call_args.args[-1])
        self.assertEqual(report.call_args.args[3],static.return_value)


class StaticOrchestrationRegression(unittest.TestCase):
    def test_refactored_helpers_stay_below_guardian_complexity_threshold(self):
        names={"static_checks","_static_analyzers","_python_snapshots","_python_findings"}
        source=Path(guardian.__file__).read_text(encoding="utf-8")
        excessive=[item.fingerprint for item in analyze_python(source)
                   if item.rule=="QUAL001" and item.fingerprint.split(":")[0] in names]
        self.assertEqual(excessive,[])

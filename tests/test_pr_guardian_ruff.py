"""Unit tests for Ruff transport, safe reporting, and baseline handling."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import pr_guardian as guardian
from scripts import pr_guardian_ruff as lint


def response(payload,code=1):
    return subprocess.CompletedProcess([],code,json.dumps(payload),"")


def diagnostic(code="F821",row=1,message="Undefined name fixture"):
    return {"code":code,"location":{"row":row,"column":1},"message":message}


class RuffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.binary=Path(self.temp.name)/"ruff"
        self.binary.touch()

    def make_linter(self,run):
        run.return_value=subprocess.CompletedProcess([],0,"ruff "+lint.VERSION+"\n","")
        return lint.Ruff(str(self.binary))

    @patch.object(lint,"_process")
    def test_version_and_new_baseline_findings(self,run):
        checker=self.make_linter(run)
        run.side_effect=[response([diagnostic()]),
                         response([diagnostic(row=2),diagnostic(row=3)])]
        items=checker.new_findings("fixture\n","\nfixture\nfixture\n")
        self.assertEqual([(item.code,item.row) for item in items],[("F821",3)])
        self.assertEqual(items[0].report("a.py")["origin"],"ruff:F821")

    @patch.object(lint,"_process")
    def test_no_raw_message_in_report_or_fingerprint(self,run):
        checker=self.make_linter(run)
        run.return_value=response([diagnostic(message="private value")])
        item=checker.analyze("private value\n")[0]
        self.assertNotIn("private value",repr(item))
        self.assertNotIn("private value",repr(item.report("a.py")))
        self.assertEqual(len(item.fingerprint),64)

    @patch.object(lint,"_process")
    def test_invalid_output_is_blocking(self,run):
        checker=self.make_linter(run)
        for result in (response([],1),response([diagnostic()],0),
                       response([diagnostic("UNKNOWN")]),response([diagnostic(row=0)]),
                       response([diagnostic(row=4)]),
                       subprocess.CompletedProcess([],2,"","private"),
                       subprocess.CompletedProcess([],0,"broken","")):
            run.return_value=result
            with self.subTest(result=result.returncode),self.assertRaises(lint.RuffError):
                checker.analyze("fixture\n")

    @patch.object(lint,"_process")
    def test_version_mismatch_rejected(self,run):
        run.return_value=subprocess.CompletedProcess([],0,"ruff 0.0.1\n","")
        with self.assertRaises(lint.RuffError):
            lint.Ruff(str(self.binary))
        with self.assertRaises(lint.RuffError):
            lint.Ruff("ruff")

    @patch("scripts.pr_guardian_ruff.subprocess.run")
    def test_isolated_subprocess_no_token_or_pr_config(self,run):
        run.return_value=subprocess.CompletedProcess([],0,"[]","")
        with patch.dict("os.environ",{"GH_TOKEN":"private","RUFF_OUTPUT_FORMAT":"other"}):
            lint._process(self.binary,["check","-"],"x=1")
        call=run.call_args
        self.assertEqual(call.args[0][0],str(self.binary))
        self.assertEqual(call.kwargs["input"],"x=1")
        self.assertNotIn("GH_TOKEN",call.kwargs["env"])
        self.assertNotIn("RUFF_OUTPUT_FORMAT",call.kwargs["env"])
        self.assertEqual(call.kwargs["timeout"],15)

    @patch.object(lint,"_process")
    def test_noqa_and_config_cannot_hide_findings(self,run):
        checker=self.make_linter(run)
        run.return_value=response([diagnostic()])
        checker.analyze("fixture # noqa: F821\n")
        args=run.call_args.args[1]
        for flag in ("--ignore-noqa","--isolated","--no-fix","--no-cache","--select"):
            self.assertIn(flag,args)
        self.assertNotIn("--fix",args)

    @patch.object(guardian,"source_text",return_value="x=1\n")
    @patch.object(guardian,"Ruff",side_effect=lint.RuffError("private"))
    def test_missing_linter_blocks_python_review(self,ruff,read):
        pr={"head":{"sha":"a"*40},"base":{"sha":"b"*40}}
        files=[{"filename":"sample.py","status":"added","patch":"@@ -0,0 +1 @@\n+x=1"}]
        with self.assertRaises(guardian.ReviewDiagnostic) as caught:
            guardian.static_checks(Mock(),pr,files)
        self.assertEqual(caught.exception.code,"LINTER_UNAVAILABLE")
        self.assertNotIn("private",caught.exception.message())

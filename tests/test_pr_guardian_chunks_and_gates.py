"""Regression tests for bounded chunk coverage and independent merge gates."""
import base64
import json
import unittest
from unittest.mock import Mock, patch

from scripts import pr_guardian as guardian
from scripts.pr_guardian_chunks import CHUNK_BYTES, MAX_CHUNKS, PatchError, plan_reviews, split_patch
from scripts.pr_guardian_merge_gates import PROTECTED_OWNERS, auto_merge_enabled, credential_gates, inspect_gates, rules_gates


def large_patch():
    lines=["+line_"+str(i).zfill(4)+"_"+"a"*80 for i in range(250)]
    return "@@ -0,0 +1,250 @@\n"+"\n".join(lines),lines


def added_file(patch,lines):
    return {"filename":"docs/guide.md","status":"added","patch":patch,
            "additions":len(lines),"deletions":0}


class ChunkTests(unittest.TestCase):
    def test_large_patch_has_complete_coverage_and_exact_coordinates(self):
        diff,lines=large_patch()
        chunks=split_patch(diff)
        self.assertGreater(len(diff),14000)
        self.assertGreater(len(chunks),1)
        self.assertTrue(all(len(c.encode("utf-8"))<=CHUNK_BYTES for c in chunks))
        self.assertEqual([line for chunk in chunks for line in chunk.split("\n")
                          if line.startswith("+")],lines)
        self.assertEqual(guardian.evidence_line(chunks[-1],"line_0249"),"new:250")
        gh=Mock()
        gh.pages.return_value=[added_file(diff,lines)]
        self.assertEqual(len(guardian.files_for_review(gh,{"number":42,"changed_files":1})),1)

    def test_mixed_hunks_and_no_newline_markers_preserved(self):
        diff="@@ -10,2 +20,2 @@\n-old\n+new\n context\n@@ -30 +40 @@\n-previous\n\\ No newline at end of file\n+replacement\n\\ No newline at end of file"
        chunks=split_patch(diff,limit=256)
        expected=[x for x in diff.split("\n") if not x.startswith("@@")]
        self.assertEqual([x for c in chunks for x in c.split("\n") if not x.startswith("@@")],expected)
        combined="\n".join(chunks)
        self.assertEqual(guardian.evidence_line(combined,"previous"),"old:30")
        self.assertEqual(guardian.evidence_line(combined,"replacement"),"new:40")

    def test_malformed_oversized_and_total_chunk_limits_fail_closed(self):
        for diff in ("", "@@ -0,0 +1,2 @@\n+only",
                     "@@ -0,0 +1 @@\n+"+"a"*CHUNK_BYTES):
            with self.assertRaises(PatchError):
                split_patch(diff)
        diff,lines=large_patch()
        files=[{**added_file(diff,lines),"filename":f"docs/{i}.md"} for i in range(MAX_CHUNKS)]
        with self.assertRaises(PatchError):
            plan_reviews(files)

    def test_all_chunks_reviewed_and_one_failed_chunk_blocks_result(self):
        diff,lines=large_patch()
        file=added_file(diff,lines)
        count=len(split_patch(diff))
        pr={"title":"Large change","body":"","base":{"sha":"b"*40}}
        tags={"models":[{"name":guardian.MODEL,"digest":guardian.MODEL_DIGEST}]}
        clean={"checks":dict.fromkeys(guardian.CATEGORIES,"pass"),"findings":[]}
        good={"done":True,"done_reason":"stop","message":{"content":json.dumps(clean)}}
        responses=[tags,TimeoutError("private data")]+[good]*(count-1)
        with patch.object(guardian,"request",side_effect=responses) as request:
            _,uncertain,errors=guardian.ai_review(Mock(),pr,[file])
        self.assertFalse(uncertain)
        self.assertEqual(request.call_count,count+1)
        self.assertIn("MODEL_TIMEOUT",errors[0])
        self.assertIn(f"chunk 1/{count}",errors[0])
        self.assertNotIn("private data",errors[0])
        for i,call in enumerate(request.call_args_list[1:],1):
            prompt=json.loads(call.kwargs["data"]["messages"][1]["content"])
            self.assertEqual((prompt["chunk_index"],prompt["chunk_total"]),(i,count))


class MergeGateTests(unittest.TestCase):
    def test_automatic_merge_defaults_on_without_per_pr_opt_in(self):
        self.assertTrue(auto_merge_enabled(""))
        self.assertTrue(auto_merge_enabled("true"))
        self.assertFalse(auto_merge_enabled("false"))
        self.assertFalse(auto_merge_enabled("invalid"))

    def test_reports_multiple_unmet_conditions_without_short_circuit(self):
        gh=Mock()
        gh.pages.side_effect=lambda path,key=None: []
        gh.api.side_effect=RuntimeError("private details")
        pr={"number":42,"head":{"sha":"a"*40},"base":{"sha":"b"*40},
            "labels":[],"mergeable":False,"changed_files":2}
        with patch.dict("os.environ",{"GUARDIAN_RULES_VERIFIED":"false"}):
            result=inspect_gates(gh,pr,required={"test"},status_context=guardian.STATUS,
                    sensitive=guardian.sensitive,enabled=False,review_state="failure")
        blocked={g.name for g in result if not g.passed}
        self.assertTrue({"Repository automatic merge",
                         "Guardian review","GitHub mergeability","Sensitive changes",
                         "Current base","Additional checks","Strict required checks",
                         "Independent review rule","Protected merge environment",
                         "Protected merge credential","No-bypass settings attestation"}<=blocked)
        self.assertNotIn("private details",repr(result))

    def test_guardian_security_paths_never_eligible_for_unattended_merge(self):
        for path in (".github/workflows/arunlabs-pr-guardian.yml","scripts/pr_guardian_chunks.py",
                     "tests/test_pr_guardian_diagnostics.py","docs/arunlabs-pr-guardian.md"):
            self.assertTrue(guardian.sensitive(path))

    def test_codeowners_rule_requires_exact_independent_protected_assignments(self):
        gh=Mock()
        gh.pages.return_value=[{"type":"pull_request","parameters":{
            "require_code_owner_review":True,"dismiss_stale_reviews_on_push":True}}]
        raw="\n".join(pattern+" @independent-reviewer" for pattern in PROTECTED_OWNERS).encode()
        gh.api.return_value={"type":"file","encoding":"base64","size":len(raw),
                             "content":base64.b64encode(raw).decode()}
        pr={"base":{"sha":"b"*40}}
        with patch.dict("os.environ",{"GUARDIAN_REVIEWER":"independent-reviewer",
                                       "GUARDIAN_MERGE_ACTOR":"merge-bot"}):
            result=rules_gates(gh,pr,set())
        self.assertTrue(next(g for g in result if g.name=="Independent review rule").passed)
        with patch.dict("os.environ",{"GUARDIAN_REVIEWER":"merge-bot",
                                       "GUARDIAN_MERGE_ACTOR":"merge-bot"}):
            result=rules_gates(gh,pr,set())
        self.assertFalse(next(g for g in result if g.name=="Independent review rule").passed)

    def test_credential_identity_and_admin_permissions(self):
        gh=Mock()
        gh.api.return_value={"owner":{"login":"owner"},"permissions":{"push":True,"admin":False,
                             "maintain":False},"allow_merge_commit":True}
        identity=lambda:{"login":"merge-bot"}
        self.assertTrue(all(g.passed for g in credential_gates(gh,"merge-bot",identity)))
        gh.api.return_value["permissions"]["admin"]=True
        self.assertFalse(all(g.passed for g in credential_gates(gh,"merge-bot",identity)))
        self.assertFalse(all(g.passed for g in credential_gates(gh,"other-bot",identity)))

    def test_read_only_configuration_audit_never_merges(self):
        gh=Mock()
        reader=Mock()
        reader.pr.return_value={"number":42,"head":{"sha":"a"*40},"base":{"sha":"b"*40}}
        with patch.dict("os.environ",{"GH_READ_TOKEN":"fixture"}), \
                patch.object(guardian,"GitHub",return_value=reader), \
                patch.object(guardian,"_merge_inventory",return_value=[guardian.gate("test",True,"fixture")]), \
                patch.object(guardian,"_write_gate_summary"):
            self.assertTrue(guardian.audit_configuration(gh,42))
        gh.api.assert_not_called()
        reader.api.assert_not_called()

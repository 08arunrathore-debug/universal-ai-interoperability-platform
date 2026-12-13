"""Reject invented AI evidence while preserving trusted diff locations."""
import json
import unittest
from unittest.mock import Mock, patch

from scripts import pr_guardian as guardian
from scripts.pr_guardian_evidence import patch_inventory


class EvidenceTests(unittest.TestCase):
    DIFF="@@ -10,2 +20,2 @@\n-old\n+new\n same\n@@ -30 +40 @@\n-previous\n+replacement"

    def value(self,evidence):
        return {"checks":dict.fromkeys(guardian.CATEGORIES,"pass"),
                "findings":[{"severity":"high","evidence":evidence,
                             "explanation":"Example defect","suggestion":"Example fix"}]}

    def test_changed_line_ids_and_global_coordinates(self):
        rows,anchors=patch_inventory(self.DIFF)
        self.assertEqual(anchors,{"L1":"old:10","L2":"new:20",
                                  "L3":"old:30","L4":"new:40"})
        self.assertTrue(all("id" not in row for row in rows
                            if row["kind"] in ("context","hunk","marker")))
        findings,uncertain=guardian.validate_review(self.value("L4"),"sample.py",self.DIFF)
        self.assertFalse(uncertain)
        self.assertEqual(findings[0]["line"],"new:40")

    def test_fabricated_context_and_copied_code_rejected(self):
        for evidence in ("L99","same","new","@@ -10,2 +20,2 @@"," "):
            with self.subTest(evidence=evidence),self.assertRaises(guardian.ReviewDiagnostic) as error:
                guardian.validate_review(self.value(evidence),"sample.py",self.DIFF)
            self.assertEqual(error.exception.code,"REVIEW_EVIDENCE")

    def test_constrained_schema_is_local_and_does_not_mutate_template(self):
        schema=guardian._evidence_schema(self.DIFF)
        prop=schema["properties"]["findings"]["items"]["properties"]["evidence"]
        self.assertEqual(prop["enum"],["L1","L2","L3","L4"])
        blank=guardian._evidence_schema("@@ -0,0 +1 @@\n+ ")
        self.assertEqual(blank["properties"]["findings"]["maxItems"],0)
        self.assertNotIn("enum",guardian.REVIEW_SCHEMA["properties"]["findings"]["items"]["properties"]["evidence"])

    def test_prompt_and_response_share_exact_evidence_inventory(self):
        f={"filename":"sample.py","status":"modified","patch":self.DIFF,
           "chunk_index":1,"chunk_total":1}
        pr={"title":"Review fixture","body":""}
        response={"done":True,"done_reason":"stop",
                  "message":{"content":json.dumps(self.value("L2"))}}
        with patch.object(guardian,"request",return_value=response) as request:
            result,_=guardian._review_file(pr,f,"Trusted policy","")
        payload=request.call_args.kwargs["data"]
        rows=json.loads(payload["messages"][1]["content"])["patch_lines"]
        ids=[row.split(" ",1)[0] for row in rows.splitlines() if row.startswith("L")]
        self.assertEqual(ids,payload["format"]["properties"]["findings"]["items"]["properties"]["evidence"]["enum"])
        self.assertEqual(result[0]["line"],"new:20")

    def test_invalid_evidence_never_turns_into_clean_review(self):
        f={"filename":"sample.py","status":"added","patch":"@@ -0,0 +1 @@\n+new"}
        pr={"title":"Review fixture","body":""}
        tags={"models":[{"name":guardian.MODEL,"digest":guardian.MODEL_DIGEST}]}
        response={"done":True,"done_reason":"stop",
                  "message":{"content":json.dumps(self.value("L99"))}}
        with patch.object(guardian,"request",side_effect=[tags,response]):
            findings,uncertain,errors=guardian.ai_review(Mock(),pr,[f])
        self.assertEqual(findings,[])
        self.assertIn("REVIEW_EVIDENCE",errors[0])

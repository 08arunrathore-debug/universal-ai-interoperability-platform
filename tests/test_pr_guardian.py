"""PR Guardian rejects incomplete review, stale checks and unsafe merges."""
import unittest
from unittest.mock import Mock, patch
from scripts import pr_guardian as guardian

HEAD="a"*40
BASE="b"*40
PR={"number":42,"head":{"sha":HEAD},"base":{"sha":BASE},"changed_files":1,
    "mergeable":True,"mergeable_state":"clean","labels":[{"name":"guardian-automerge"}],
    "merge_commit_sha":"c"*40}
PATCH="@@ -1,1 +1,2 @@\n old\n+new"


class GuardianTests(unittest.TestCase):
    def fixture(self):
        gh=Mock()
        gh.pr.return_value=PR.copy()
        runs=[{"name":name,"id":i,"head_sha":HEAD,"status":"completed",
               "conclusion":"success","pull_requests":[{"number":42}]}
              for i,name in enumerate(guardian.REQUIRED,1)]
        def pages(path,key=None):
            if path.startswith("/actions/runs?"):
                return runs
            if path.startswith("/actions/runs/"):
                index=int(path.split("/")[3])-1
                return [{"name":name,"status":"completed","conclusion":"success"}
                        for name in guardian.REQUIRED[list(guardian.REQUIRED)[index]]]
            if path.startswith("/pulls/"):
                return [{"filename":"docs/guide.md","status":"modified","patch":PATCH,
                         "additions":1,"deletions":0}]
            if path.endswith("/statuses"):
                return [{"context":guardian.STATUS,"state":"success","description":"base:"+BASE,
                         "creator":{"login":"github-actions[bot]"}}]
            if path=="/rules/branches/main":
                return [{"type":"pull_request","parameters":{"required_approving_review_count":1,"dismiss_stale_reviews_on_push":True}},
                        {"type":"non_fast_forward"},{"type":"deletion"},{"type":"required_status_checks",
                         "parameters":{"strict_required_status_checks_policy":True,
                         "required_status_checks":[{"context":name} for name in
                             set().union(*guardian.REQUIRED.values(),{guardian.STATUS})]}}]
            if path=="/environments/guardian-merge/deployment-branch-policies":
                return [{"name":"main","type":"branch"}]
            if "/check-runs?" in path:
                return [{"name":"test (3.11)","status":"completed","conclusion":"success"}]
            raise AssertionError(path)
        gh.pages.side_effect=pages
        def api(path,*args):
            if path=="/branches/main":
                return {"commit":{"sha":BASE}}
            if path=="/environments/guardian-merge":
                return {"deployment_branch_policy":{"custom_branch_policies":True,"protected_branches":False}}
            return {"merged":True}
        gh.api.side_effect=api
        return gh,runs

    def test_all_expected_ci_jobs_and_latest_failure(self):
        gh,runs=self.fixture()
        self.assertEqual(guardian.ci_state(gh,PR),[])
        runs.append({**runs[0],"id":99,"conclusion":"failure"})
        self.assertTrue(guardian.ci_state(gh,PR))

    def test_running_ci_is_pending_and_failure_takes_precedence(self):
        gh,runs=self.fixture()
        runs[0].update(status="in_progress",conclusion=None)
        waiting=guardian.ci_state(gh,PR)
        self.assertTrue(waiting)
        self.assertTrue(waiting.pending)
        runs[1].update(status="completed",conclusion="failure")
        failed=guardian.ci_state(gh,PR)
        self.assertFalse(failed.pending)
        self.assertTrue(any("concluded failure" in item for item in failed))

    def test_pending_status_is_never_success(self):
        gh,runs=self.fixture()
        gh.repo="owner/repo"
        gh.pages.side_effect=None
        gh.pages.return_value=[]
        with patch.dict("os.environ",{"GITHUB_RUN_ID":"123"}):
            guardian.report(gh,PR,["Live integration checks is in_progress."],[],False,pending=True)
        payload=gh.api.call_args.args[2]
        self.assertEqual(payload["state"],"pending")
        comment=gh.api.call_args_list[-2].args[2]["body"]
        self.assertIn("Waiting for required CI",comment)
        self.assertNotIn("Review passed",comment)

    def test_review_waiting_does_not_call_model(self):
        gh,runs=self.fixture()
        runs[0].update(status="queued",conclusion=None)
        with patch.object(guardian,"report") as report, patch.object(guardian,"ai_review") as ai:
            guardian.review(gh,42)
        ai.assert_not_called()
        self.assertTrue(report.call_args.kwargs["pending"])
        self.assertFalse(report.call_args.args[-1])

    def test_missing_workflow_and_skipped_job(self):
        gh,runs=self.fixture()
        runs.pop()
        self.assertTrue(guardian.ci_state(gh,PR))
        gh,runs=self.fixture()
        normal=gh.pages.side_effect
        def pages(path,key=None):
            rows=normal(path,key)
            if path.startswith("/actions/runs/"):
                rows[0]["conclusion"]="skipped"
            return rows
        gh.pages.side_effect=pages
        self.assertTrue(guardian.ci_state(gh,PR))

    def test_review_must_be_complete_and_grounded(self):
        value={"checks":dict.fromkeys(guardian.CATEGORIES,"pass"),"findings":[]}
        self.assertEqual(guardian.validate_review(value,"docs/a.md",PATCH),([],False))
        value["checks"]["business_logic"]="uncertain"
        self.assertTrue(guardian.validate_review(value,"docs/a.md",PATCH)[1])
        value["findings"]=[{"severity":"high","evidence":"fabricated",
                             "explanation":"problem","suggestion":"fix"}]
        with self.assertRaises(guardian.Blocked):
            guardian.validate_review(value,"docs/a.md",PATCH)
        value["findings"][0]["evidence"]="new"
        self.assertEqual(guardian.validate_review(value,"docs/a.md",PATCH)[0][0]["line"],"new:2")

    def test_sensitive_policy_and_truncated_patch(self):
        for path in (".github/workflows/ci.yml","platform_core/postgres_recovery_release.py",
                     "scripts/pr_guardian.py","dependency-locks/dev.txt"):
            self.assertTrue(guardian.sensitive(path))
        gh,_=self.fixture()
        self.assertEqual(len(guardian.files_for_review(gh,PR)),1)
        with self.assertRaises(guardian.Blocked):
            guardian.files_for_review(gh,{**PR,"changed_files":2})

    @patch.dict("os.environ",{"GUARDIAN_AUTOMERGE":"true","GUARDIAN_RULES_VERIFIED":"true"})
    @patch.object(guardian,"_credential_inventory",return_value=[guardian.gate("Credential",True,"Verified fixture")])
    def test_merge_requires_every_gate(self,credential):
        gh,_=self.fixture()
        guardian.merge(gh,42,HEAD,BASE)
        gh.api.assert_called_with("/pulls/42/merge","PUT",{"sha":HEAD,"merge_method":"merge"})
        for variant in ({"labels":[]},{"mergeable":False},{"mergeable_state":"behind"},
                        {"base":{"sha":"d"*40}}):
            gh,_=self.fixture()
            gh.pr.return_value={**PR,**variant}
            with self.assertRaises(guardian.Blocked):
                guardian.merge(gh,42,HEAD,BASE)
            self.assertFalse(any(call.args[1:2]==("PUT",) for call in gh.api.call_args_list))

    @patch.dict("os.environ",{"GUARDIAN_AUTOMERGE":"true","GUARDIAN_RULES_VERIFIED":"true"})
    @patch.object(guardian,"_credential_inventory",return_value=[guardian.gate("Credential",True,"Verified fixture")])
    def test_merge_refuses_missing_protection_or_unsuccessful_extra_check(self,credential):
        for bad_path in ("/rules/branches/main","/check-runs?"):
            gh,_=self.fixture()
            normal=gh.pages.side_effect
            def pages(path,key=None):
                if bad_path in path:
                    return [] if bad_path.startswith("/rules") else [{"status":"completed","conclusion":"failure"}]
                return normal(path,key)
            gh.pages.side_effect=pages
            with self.assertRaises(guardian.Blocked):
                guardian.merge(gh,42,HEAD,BASE)
            self.assertFalse(any(call.args[1:2]==("PUT",) for call in gh.api.call_args_list))

    def test_review_finding_cannot_be_used_as_an_instruction(self):
        self.assertNotIn("@",guardian.safe("@owner"))
        self.assertNotIn("<script>",guardian.safe("<script>"))

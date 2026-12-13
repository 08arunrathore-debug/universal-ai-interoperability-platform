"""Read-only merge gate inventory. Unknown evidence never becomes approval."""
import base64
from dataclasses import dataclass
import os
import re


@dataclass(frozen=True)
class Gate:
    name: str
    state: str
    detail: str

    @property
    def passed(self):
        return self.state=="pass"

    def message(self):
        return self.name+": "+self.state.upper()+" — "+self.detail


def gate(name,ok,detail):
    return Gate(name,"pass" if ok else "blocked",detail)


def unknown(name,detail):
    return Gate(name,"unverified",detail)


PROTECTED_OWNERS=("/.github/","/scripts/","/tests/test_pr_guardian*","/docs/arunlabs-pr-guardian.md")


def _approval_gate(gh,pr,review_rules):
    # A global fresh human approval is sufficient; a path-scoped rule allows
    # ordinary PRs to merge without an extra human approval.
    fresh=[p for p in review_rules if p.get("dismiss_stale_reviews_on_push") is True]
    if any(p.get("required_approving_review_count",0)>=1 for p in fresh):
        return gate("Independent review rule",True,"Fresh independent approving review is required.")
    if not any(p.get("require_code_owner_review") is True for p in fresh):
        return gate("Independent review rule",False,
                    "Require approving reviews or CODEOWNERS review with stale approvals dismissed.")
    reviewer=os.environ.get("GUARDIAN_REVIEWER","")
    actor=os.environ.get("GUARDIAN_MERGE_ACTOR","")
    if not re.fullmatch(r"[A-Za-z0-9-]{1,39}",reviewer) or reviewer.casefold()==actor.casefold():
        return gate("Independent review rule",False,"Configure an independent GUARDIAN_REVIEWER account, distinct from the merge actor.")
    try:
        data=gh.api("/contents/.github/CODEOWNERS?ref="+pr["base"]["sha"])
        if data.get("type")!="file" or data.get("encoding")!="base64" or data["size"]>65536:
            raise ValueError("CODEOWNERS unavailable")
        raw=base64.b64decode(data["content"])
        if len(raw)!=data["size"]:
            raise ValueError("CODEOWNERS incomplete")
        lines=[line.split() for line in raw.decode("utf-8").splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
        expected=[[pattern,"@"+reviewer] for pattern in PROTECTED_OWNERS]
        # Require an explicit final block so a later rule cannot override it.
        ok=lines[-len(expected):]==expected
        return gate("Independent review rule",ok,
                    "CODEOWNERS must end with the documented protected paths assigned to the independent reviewer.")
    except Exception:
        return unknown("Independent review rule","Could not verify the protected CODEOWNERS assignments.")


def rules_gates(gh,pr,required):
    try:
        rules=gh.pages("/rules/branches/main")
        strict=set()
        for r in rules:
            if r["type"]=="required_status_checks" and r["parameters"].get(
                    "strict_required_status_checks_policy") is True:
                strict.update(c["context"] for c in r["parameters"]["required_status_checks"])
        missing=sorted(required-strict)
        types={r["type"] for r in rules}
        review_rules=[r.get("parameters",{}) for r in rules if r["type"]=="pull_request"]
        return [
            gate("Strict required checks",not missing,
                 "All required contexts present." if not missing else "Missing: "+", ".join(missing)),
            gate("Pull request protection","pull_request" in types,"Active main ruleset must require pull requests."),
            gate("Force push and deletion protection",{"non_fast_forward","deletion"}<=types,
                 "Active main ruleset must prohibit force pushes and deletion."),
            _approval_gate(gh,pr,review_rules),
        ]
    except Exception:
        return [unknown("Main ruleset","Active branch rules could not be read or validated.")]


def _environment_gate(gh):
    try:
        data=gh.api("/environments/guardian-merge")
        policy=data.get("deployment_branch_policy") or {}
        if policy.get("custom_branch_policies") is not True or policy.get("protected_branches") is not False:
            return gate("Protected merge environment",False,"guardian-merge must use a custom main-only deployment branch policy.")
        branches=gh.pages("/environments/guardian-merge/deployment-branch-policies","branch_policies")
        ok=len(branches)==1 and branches[0].get("name")=="main" and branches[0].get("type")=="branch"
        return gate("Protected merge environment",ok,"Only the exact main branch may access the merge environment.")
    except Exception:
        return unknown("Protected merge environment","Could not read guardian-merge environment and deployment branch policies.")


def _files_gate(gh,pr,sensitive):
    try:
        files=gh.pages("/pulls/"+str(pr["number"])+"/files")
        if not files or len(files)!=pr["changed_files"]:
            return unknown("Sensitive changes","Changed file inventory is incomplete.")
        paths=[]
        for f in files:
            path=f["filename"]
            if not isinstance(path,str):
                return unknown("Sensitive changes","Invalid file inventory.")
            if sensitive(path) or (f.get("previous_filename") and sensitive(f["previous_filename"])):
                paths.append(path)
        if paths:
            return gate("Sensitive changes",False,"Independent manual merge required for: "+", ".join(paths))
        return gate("Sensitive changes",True,"No protected paths detected.")
    except Exception:
        return unknown("Sensitive changes","Changed file inventory unavailable.")


def _base_gate(gh,pr):
    try:
        current=gh.api("/branches/main")["commit"]["sha"]
        return gate("Current base",current==pr["base"]["sha"],
                    "PR base must match current main.")
    except Exception:
        return unknown("Current base","Could not verify current main.")


def _checks_gate(gh,pr,status_context):
    try:
        head=pr["head"]["sha"]
        merge_head=pr.get("merge_commit_sha")
        if not isinstance(merge_head,str) or not re.fullmatch(r"[a-f0-9]{40}",merge_head):
            return unknown("Additional checks","GitHub merge test commit unavailable.")
        checks=gh.pages("/commits/"+head+"/check-runs?filter=latest","check_runs")
        if merge_head!=head:
            checks+=gh.pages("/commits/"+merge_head+"/check-runs?filter=latest","check_runs")
        if not checks:
            return unknown("Additional checks","No check-run inventory returned.")
        failures={c["name"] for c in checks if c["status"]!="completed" or c["conclusion"]!="success"}
        # Exclude Guardian's own status: the fresh review result is reported separately.
        latest={}
        for s in gh.pages("/commits/"+head+"/statuses"):
            latest.setdefault(s["context"],s["state"])
        failures.update(name for name,state in latest.items() if name!=status_context and state!="success")
        return gate("Additional checks",not failures,
                    "All reported extra checks successful." if not failures else "Not successful: "+", ".join(sorted(failures)))
    except Exception:
        return unknown("Additional checks","Could not verify all additional check runs and statuses.")


def auto_merge_enabled(value):
    """Automatic merge is the default; false or an invalid value stops it."""
    return value.lower() in ("", "true")


def inspect_gates(gh,pr,*,required,status_context,sensitive,enabled,review_state):
    """Evaluate independent gates without short-circuiting at the first blocker."""
    result=[
        gate("Repository automatic merge",enabled,"Enabled by default; GUARDIAN_AUTOMERGE=false pauses unattended merging."),
        gate("Guardian review",review_state=="success","Current review state: "+review_state+"."),
        gate("GitHub mergeability",pr.get("mergeable") is True and pr.get("mergeable_state")=="clean",
             "Observed merge state: "+str(pr.get("mergeable_state","unknown"))+". Rechecked before merge."),
        _files_gate(gh,pr,sensitive),
        _base_gate(gh,pr),
        _checks_gate(gh,pr,status_context),
    ]
    result.extend(rules_gates(gh,pr,required))
    result.append(_environment_gate(gh))
    result.append(gate("No-bypass settings attestation",os.environ.get("GUARDIAN_RULES_VERIFIED")=="true",
        "Administrator must confirm bot has no ruleset bypass and expected GitHub Actions check sources."))
    result.append(unknown("Protected merge credential",
        "Not exposed to review job. Run protected configuration audit; checked again immediately before merge."))
    return result


def credential_gates(gh,expected_actor,identity):
    """Read-only credential check; GitHub alone can prove the eventual merge write."""
    if not expected_actor:
        return [gate("Merge identity configuration",False,"GUARDIAN_MERGE_ACTOR must identify the dedicated bot account.")]
    try:
        actual=identity()["login"]
        repo=gh.api("")
        owner=repo["owner"]["login"]
        perms=repo.get("permissions",{})
        return [
            gate("Dedicated merge identity",actual.casefold()==expected_actor.casefold() and
                 actual.casefold()!=owner.casefold(),"Credential must belong to the configured non-owner bot."),
            gate("Repository permission evidence",perms.get("push") is True and
                 perms.get("admin") is False and perms.get("maintain") is False,
                 "Dedicated account needs write access, not admin or maintain privileges."),
            gate("Merge commit support",repo.get("allow_merge_commit") is True,
                 "Repository must permit merge commits."),
        ]
    except Exception:
        return [unknown("Merge identity","Credential identity or repository permissions could not be verified.")]

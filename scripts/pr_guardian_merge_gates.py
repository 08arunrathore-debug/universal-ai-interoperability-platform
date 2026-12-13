"""Read-only merge gate inventory. Unknown evidence never becomes approval."""
from dataclasses import dataclass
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


def rules_gates(gh,required):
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
        independent=any(p.get("require_code_owner_review") is True or
                        p.get("required_approving_review_count",0)>=1 for p in review_rules)
        return [
            gate("Strict required checks",not missing,
                 "All required contexts present." if not missing else "Missing: "+", ".join(missing)),
            gate("Pull request protection","pull_request" in types,"Active main ruleset must require pull requests."),
            gate("Force push and deletion protection",{"non_fast_forward","deletion"}<=types,
                 "Active main ruleset must prohibit force pushes and deletion."),
            gate("Independent review rule",independent,
                 "Require independent approving review or designated CODEOWNERS review; owner must verify assignments."),
        ]
    except Exception:
        return [unknown("Main ruleset","Active branch rules could not be read or validated.")]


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


def inspect_gates(gh,pr,*,required,status_context,sensitive,enabled,review_state):
    """Evaluate independent gates without short-circuiting at the first blocker."""
    result=[
        gate("Repository auto-merge opt-in",enabled,"GUARDIAN_AUTOMERGE must be true."),
        gate("PR auto-merge opt-in",any(x.get("name")=="guardian-automerge" for x in pr.get("labels",[])),
             "PR must carry guardian-automerge label."),
        gate("Guardian review",review_state=="success","Current review state: "+review_state+"."),
        gate("GitHub mergeability",pr.get("mergeable") is True and pr.get("mergeable_state")=="clean",
             "Observed merge state: "+str(pr.get("mergeable_state","unknown"))+". Rechecked before merge."),
        _files_gate(gh,pr,sensitive),
        _base_gate(gh,pr),
        _checks_gate(gh,pr,status_context),
    ]
    result.extend(rules_gates(gh,required))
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

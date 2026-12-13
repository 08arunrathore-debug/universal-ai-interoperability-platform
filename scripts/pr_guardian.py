"""ArunLabs PR Guardian: trusted-base review and fail-closed merge policy.

Only GitHub API data is read from PR heads; never import or execute PR code.
"""
import base64
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import sys
import urllib.request
import urllib.parse

if __package__:
    from .pr_guardian_merge_gates import gate, unknown, inspect_gates, credential_gates, auto_merge_enabled
    from .pr_guardian_chunks import MAX_PATCH, PatchError, plan_reviews
    from .pr_guardian_diagnostics import ReviewDiagnostic as DiagnosticBase, REVIEW_SCHEMA, request_diagnostic
    from .pr_guardian_evidence import patch_inventory, render_inventory
    from .pr_guardian_security_metrics import SecurityMetrics, AnalyzerError
    from .pr_guardian_ruff import Ruff, RuffError
    from .pr_guardian_quality import new_python_issues, patch_secrets, contains_secret, redact_secrets
else:
    from pr_guardian_merge_gates import gate, unknown, inspect_gates, credential_gates, auto_merge_enabled
    from pr_guardian_chunks import MAX_PATCH, PatchError, plan_reviews
    from pr_guardian_diagnostics import ReviewDiagnostic as DiagnosticBase, REVIEW_SCHEMA, request_diagnostic
    from pr_guardian_evidence import patch_inventory, render_inventory
    from pr_guardian_security_metrics import SecurityMetrics, AnalyzerError
    from pr_guardian_ruff import Ruff, RuffError
    from pr_guardian_quality import new_python_issues, patch_secrets, contains_secret, redact_secrets

REQUIRED = {
    "Python checks": {"test (3.11)", "test (3.12)", "test (3.13)", "test (3.14)",
                      "orchestration (3.11)", "orchestration (3.14)",
                      "postgres-integration", "docker-runtime-integration"},
    "Dependency audit": {"audit"},
    "Live integration checks": {"bubblewrap-integration", "temporal-server-integration",
                                "codex-host-integration", "vault-integration",
                                "ollama-injection-integration"},
}
STATUS = "ArunLabs PR Guardian / review"
MARKER = "<!-- arunlabs-pr-guardian:v1 -->"
SHA = re.compile(r"[a-f0-9]{40}")
MODEL = "llama3.2:latest"
MODEL_DIGEST = "a80c4f17acd55265feec403c7aef86be0c25983ab279d83f3bcd3abbcb5b8b72"
CATEGORIES = ("business_logic", "correctness", "security", "performance",
              "maintainability", "tests", "architecture")
MAX_FILES = 16
POLICY = Path(__file__).resolve().parents[1] / ".github/review/guardian-policy.md"


class Blocked(RuntimeError):
    pass


class ReviewDiagnostic(DiagnosticBase, Blocked):
    pass


def request(url, *, token=None, method="GET", data=None, timeout=45):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ArunLabs-PR-Guardian"}
    if token:
        headers.update(Authorization="Bearer "+token, **{"X-GitHub-Api-Version":"2022-11-28"})
    body = None if data is None else json.dumps(data).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    # Do not follow redirects with tokens or allow proxies to forward local AI inputs.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as response:
        raw = response.read(4_000_001)
        if len(raw)>4_000_000:
            raise Blocked("API response exceeds bound")
        return json.loads(raw)


class GitHub:
    def __init__(self, token):
        repo=os.environ["GITHUB_REPOSITORY"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo):
            raise Blocked("invalid repository")
        self.repo=repo
        self.token=token
        self.root="https://api.github.com/repos/"+repo

    def api(self,path,method="GET",data=None):
        return request(self.root+path,token=self.token,method=method,data=data)

    def pages(self,path,key=None):
        rows=[]
        for page in range(1,11):
            payload=self.api(path+("&" if "?" in path else "?")+"per_page=100&page="+str(page))
            items=payload[key] if key else payload
            if not isinstance(items,list):
                raise Blocked("incomplete API inventory")
            rows.extend(items)
            if len(items)<100:
                return rows
        raise Blocked("API pagination bound exceeded")

    def pr(self,number):
        p=self.api("/pulls/"+str(number))
        if (p["state"]!="open" or p["draft"] or p["base"]["ref"]!="main"
                or p["head"]["repo"] is None or p["head"]["repo"]["full_name"]!=self.repo
                or p["base"]["repo"]["full_name"]!=self.repo
                or not SHA.fullmatch(p["head"]["sha"]) or not SHA.fullmatch(p["base"]["sha"])):
            raise Blocked("only open ready same-repository PRs to main are eligible")
        return p


class CIProblems(list):
    """Block on incomplete CI, but distinguish waiting from actual failures."""
    def __init__(self, waiting, failed):
        super().__init__(failed + waiting)
        self.pending = bool(waiting) and not failed


def ci_state(gh, pr):
    sha=pr["head"]["sha"]
    runs=gh.pages("/actions/runs?event=pull_request&head_sha="+sha,"workflow_runs")
    chosen={}
    for run in runs:
        name=run["name"]
        if name not in REQUIRED:
            continue
        if run["head_sha"]!=sha or not any(p["number"]==pr["number"] for p in run["pull_requests"]):
            continue
        if name not in chosen or run["id"]>chosen[name]["id"]:
            chosen[name]=run
    waiting=[]; failed=[]
    for name in sorted(set(REQUIRED)-set(chosen)):
        waiting.append(name+" has not reported a matching workflow run.")
    for name,run in chosen.items():
        if run["status"]!="completed":
            waiting.append(name+" is "+str(run["status"])+".")
            continue
        if run["conclusion"]!="success":
            failed.append(name+" concluded "+str(run["conclusion"])+".")
            continue
        jobs=gh.pages("/actions/runs/"+str(run["id"])+"/jobs?filter=latest","jobs")
        if ({j["name"] for j in jobs}!=REQUIRED[name] or
                len(jobs)!=len(REQUIRED[name]) or
                any(j["status"]!="completed" or j["conclusion"]!="success" for j in jobs)):
            failed.append(name+" has missing, duplicate, skipped or unsuccessful jobs.")
    return CIProblems(waiting,failed)


def sensitive(path):
    return (path.startswith((".github/", "scripts/", "dependency-locks/", "contracts/"))
            or any(word in path.lower() for word in
                   ("guardian", "auth", "credential", "recovery", "migration", "persistence",
                    "approval", "execution", "dispatch", "outbox", "policy", "vault",
                    "identity", "security", "sandbox", "billing", "cost", "registry"))
            or path in ("pyproject.toml","requirements.txt","Dockerfile"))


def files_for_review(gh,pr):
    files=gh.pages("/pulls/"+str(pr["number"])+"/files")
    if len(files)!=pr["changed_files"] or not files or len(files)>MAX_FILES:
        raise ReviewDiagnostic("PATCH_SCOPE")
    for f in files:
        path=f["filename"]
        if (not isinstance(path,str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,250}",path)
                or ".." in path.split("/") or not f.get("patch")
                or not isinstance(f["patch"],str) or len(f["patch"].encode("utf-8"))>MAX_PATCH
                or f["status"]=="renamed"):
            raise ReviewDiagnostic("PATCH_SCOPE",path if isinstance(path,str) and re.fullmatch(r"[A-Za-z0-9_./-]{1,250}",path) else None)
        # GitHub can truncate a patch: require all added and removed lines.
        patch=f["patch"].split("\n")
        if sum(x.startswith("+") for x in patch)!=f["additions"] or sum(
                x.startswith("-") for x in patch)!=f["deletions"]:
            raise ReviewDiagnostic("PATCH_INCOMPLETE",path)
    try:
        plan_reviews(files)
    except PatchError:
        raise ReviewDiagnostic("PATCH_BUDGET") from None
    return files


def source_text(gh,path,sha):
    """Read source as bounded text at an exact commit, never execute it."""
    if not SHA.fullmatch(sha):
        raise Blocked("unverified source reference")
    data=gh.api("/contents/"+urllib.parse.quote(path,safe="/")+"?ref="+sha)
    if data.get("type")!="file" or data.get("encoding")!="base64" or data["size"]>65536:
        raise Blocked("source exceeds automated analysis bounds")
    raw=base64.b64decode(data["content"])
    if len(raw)!=data["size"]:
        raise Blocked("incomplete source content")
    return raw.decode("utf-8")


def _python_snapshots(gh,pr,f):
    path=f["filename"]
    try:
        before="" if f["status"]=="added" else source_text(gh,path,pr["base"]["sha"])
        after=source_text(gh,path,pr["head"]["sha"])
    except Exception:
        raise ReviewDiagnostic("SOURCE_UNAVAILABLE",path) from None
    return before,after


def _python_findings(gh,pr,f,linter,metrics):
    path=f["filename"]
    before,after=_python_snapshots(gh,pr,f)
    try:
        issues=new_python_issues(before,after,
            test_file=path.startswith("tests/") or path.split("/")[-1].startswith("test_"))
    except (SyntaxError,ValueError):
        raise ReviewDiagnostic("STATIC_ANALYSIS",path) from None
    try:
        issues.extend(linter.new_findings(before,after))
    except RuffError:
        raise ReviewDiagnostic("LINTER_UNAVAILABLE",path) from None
    try:
        issues.extend(metrics.new_findings(before,after))
    except AnalyzerError:
        raise ReviewDiagnostic("METRICS_UNAVAILABLE",path) from None
    return [item.report(path) for item in issues]


def _static_analyzers(path):
    try:
        linter=Ruff(os.environ.get("GUARDIAN_RUFF_BIN",""))
    except RuffError:
        raise ReviewDiagnostic("LINTER_UNAVAILABLE",path) from None
    try:
        metrics=SecurityMetrics(os.environ.get("GUARDIAN_BANDIT_BIN",""),
                                os.environ.get("GUARDIAN_RADON_BIN",""))
    except AnalyzerError:
        raise ReviewDiagnostic("METRICS_UNAVAILABLE",path) from None
    return linter,metrics


def static_checks(gh,pr,files):
    findings=[item.report(f["filename"]) for f in files for item in patch_secrets(f["patch"])]
    # Do not send suspected credentials into model context.
    if any(f["severity"]=="critical" for f in findings):
        return findings
    python_files=[f for f in files if f["filename"].endswith(".py") and f["status"]!="removed"]
    if python_files:
        linter,metrics=_static_analyzers(python_files[0]["filename"])
        for f in python_files:
            findings.extend(_python_findings(gh,pr,f,linter,metrics))
    if len(findings)>100:
        raise Blocked("deterministic finding inventory exceeds bound")
    return findings


def evidence_line(patch,evidence):
    old=new=None
    for line in patch.splitlines():
        if line.startswith("@@"):
            match=re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@",line)
            if match:
                old,new=map(int,match.groups())
            continue
        if old is None or not line:
            continue
        if evidence in line and line[0] in " +-":
            return ("old:" + str(old)) if line[0]=="-" else ("new:" + str(new))
        if line[0]!="+" and line[0] in " -":
            old+=1
        if line[0]!="-" and line[0] in " +":
            new+=1
    return "patch"


def validate_review(value, path, patch):
    if (not isinstance(value,dict) or set(value)!={"checks","findings"}
            or not isinstance(value["checks"],dict) or set(value["checks"])!=set(CATEGORIES)
            or any(v not in ("pass","concern","uncertain") for v in value["checks"].values())
            or not isinstance(value["findings"],list) or len(value["findings"])>12):
        raise ReviewDiagnostic("REVIEW_SCHEMA",path)
    try:
        _,anchors=patch_inventory(patch)
    except ValueError:
        raise ReviewDiagnostic("PATCH_INCOMPLETE",path) from None
    findings=[]
    for f in value["findings"]:
        if (not isinstance(f,dict) or set(f)!={"severity","evidence","explanation","suggestion"}
                or f["severity"] not in ("critical","high","medium","low")
                or not all(isinstance(f[k],str) and 0<len(f[k])<=600 for k in
                           ("evidence","explanation","suggestion"))
                or f["evidence"] not in anchors):
            raise ReviewDiagnostic("REVIEW_EVIDENCE",path)
        findings.append({"path":path,"line":anchors[f["evidence"]],"origin":"AI",**f})
    uncertain=any(v!="pass" for v in value["checks"].values())
    return findings,uncertain


def _verify_model():
    try:
        tags=request("http://127.0.0.1:11434/api/tags",timeout=10)
        if not any(m["name"]==MODEL and m["digest"]==MODEL_DIGEST for m in tags["models"]):
            raise ReviewDiagnostic("MODEL_UNAVAILABLE")
    except DiagnosticBase:
        raise
    except Exception:
        raise ReviewDiagnostic("MODEL_UNAVAILABLE") from None


def _base_context(gh,pr,f):
    if f["status"]=="added":
        return ""
    try:
        source=source_text(gh,f["filename"],pr["base"]["sha"])
        return source if len(source.encode("utf-8"))<=2000 else ""
    except Exception:
        return ""


def _review_prompt(pr,f,base_context):
    path=f["filename"]
    if contains_secret(f["patch"]) or contains_secret(base_context):
        raise ReviewDiagnostic("CONTEXT_SECRET",path)
    return json.dumps({"title":redact_secrets(pr["title"])[:300],
        "description":redact_secrets(pr["body"] or "")[:2000],
        "file":path,"patch_lines":render_inventory(patch_inventory(f["patch"])[0]),"base_context":base_context,
        "chunk_index":f["chunk_index"],"chunk_total":f["chunk_total"]},ensure_ascii=False)


def _review_response(response,path,patch):
    if not isinstance(response,dict):
        raise ReviewDiagnostic("MODEL_RESPONSE",path)
    if response.get("done_reason")=="length":
        raise ReviewDiagnostic("MODEL_TRUNCATED",path)
    if response.get("done") is not True or response.get("done_reason")!="stop":
        raise ReviewDiagnostic("MODEL_INCOMPLETE",path)
    message=response.get("message")
    if not isinstance(message,dict) or not isinstance(message.get("content"),str):
        raise ReviewDiagnostic("MODEL_RESPONSE",path)
    try:
        value=json.loads(message["content"])
    except (ValueError,TypeError):
        raise ReviewDiagnostic("REVIEW_JSON",path) from None
    return validate_review(value,path,patch)


def _evidence_schema(patch):
    _,anchors=patch_inventory(patch)
    schema=deepcopy(REVIEW_SCHEMA)
    findings=schema["properties"]["findings"]
    if anchors:
        findings["items"]["properties"]["evidence"]={"type":"string","enum":list(anchors)}
    else:
        findings["maxItems"]=0
    return schema


def _review_file(pr,f,policy,base_context):
    path=f["filename"]
    prompt=_review_prompt(pr,f,base_context)
    if len((policy+prompt).encode("utf-8"))>12000:
        raise ReviewDiagnostic("PATCH_BUDGET",path)
    try:
        response=request("http://127.0.0.1:11434/api/chat",method="POST",timeout=180,data={
            "model":MODEL,"stream":False,"format":_evidence_schema(f["patch"]),
            "options":{"temperature":0,"num_ctx":16384,"num_predict":1600},
            "messages":[{"role":"system","content":policy},{"role":"user","content":prompt}]})
    except Exception as exc:
        raise request_diagnostic(exc,path) from None
    return _review_response(response,path,f["patch"])


def _review_chunks(pr,chunks,policy,contexts):
    findings=[]; uncertain=False; diagnostics=[]
    for f in chunks:
        path=f["filename"]
        suffix=f" (chunk {f['chunk_index']}/{f['chunk_total']})"
        try:
            part,unsure=_review_file(pr,f,policy,contexts[path])
            findings.extend(part); uncertain|=unsure
        except DiagnosticBase as exc:
            diagnostics.append(exc.message()+suffix)
        except Exception:
            diagnostics.append(ReviewDiagnostic("INTERNAL_REVIEW",path).message()+suffix)
    return findings,uncertain,diagnostics


def ai_review(gh,pr,files):
    _verify_model()
    policy=POLICY.read_text()
    contexts={}; accepted=[]; diagnostics=[]
    for f in files:
        path=f["filename"]
        base_context=_base_context(gh,pr,f)
        if contains_secret(f["patch"]) or contains_secret(base_context):
            diagnostics.append(ReviewDiagnostic("CONTEXT_SECRET",path).message())
        else:
            contexts[path]=base_context
            accepted.append(f)
    try:
        chunks=plan_reviews(accepted)
    except PatchError:
        return [],False,diagnostics+[ReviewDiagnostic("PATCH_BUDGET").message()]
    findings,uncertain,errors=_review_chunks(pr,chunks,policy,contexts)
    return findings,uncertain,diagnostics+errors


def safe(value):
    # Prevent model or PR content from injecting mentions, HTML or links.
    return redact_secrets(str(value)).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("@","＠").replace("[","(").replace("]",")").replace("!","！").replace("`","'").replace("http","h‌ttp")


def _review_state(passed,pending,phase):
    state="pending" if pending and not passed else ("success" if passed else "failure")
    heading={"pending":"Waiting for required CI — merge blocked",
             "success":"Review passed","failure":"Merge blocked / manual review required"}[state]
    if phase=="reviewing" and state=="pending":
        heading="AI and deterministic review running — merge blocked"
    elif phase=="manual" and passed:
        heading="Review passed — independent manual merge required"
    return state,heading


def _render_report(sha,base,heading,problems,findings,gates=()):
    lines=[MARKER,"## ArunLabs PR Guardian","",
           "Head: "+sha+" · Base: "+base,"**"+heading+"**",""]
    lines+=["- "+safe(p) for p in problems]
    if gates:
        lines+=["","### Automatic merge conditions"]
        lines+=["- "+safe(item.message()) for item in gates]
    for f in findings:
        lines+=["", "**"+f["severity"].upper()+" — "+safe(f["path"])+"**",
                "Location: "+safe(f["line"])+" · Source: "+safe(f.get("origin","AI")),
                "Finding: "+safe(f["explanation"]),
                "Suggestion: "+safe(f["suggestion"])]
    lines+=["","AI review is advisory evidence, not proof of correctness. Existing CI and protected branch rules remain authoritative."]
    return "\n".join(lines)[:60000]


def _publish_report(gh,pr,body,state):
    sha=pr["head"]["sha"]; base=pr["base"]["sha"]
    comments=gh.pages("/issues/"+str(pr["number"])+"/comments")
    existing=next((c for c in comments if c["user"]["login"]=="github-actions[bot]"
                   and c["body"].startswith(MARKER)),None)
    if existing:
        gh.api("/issues/comments/"+str(existing["id"]),"PATCH",{"body":body})
    else:
        gh.api("/issues/"+str(pr["number"])+"/comments","POST",{"body":body})
    gh.api("/statuses/"+sha,"POST",{"state":state,
        "context":STATUS,"description":"base:"+base,
        "target_url":"https://github.com/"+gh.repo+"/actions/runs/"+os.environ["GITHUB_RUN_ID"]})


def report(gh,pr,problems,findings,passed,*,pending=False,phase=None):
    sha=pr["head"]["sha"]; base=pr["base"]["sha"]
    current=gh.pr(pr["number"])
    if current["head"]["sha"]!=sha or current["base"]["sha"]!=base:
        raise Blocked("head or base changed during review")
    state,heading=_review_state(passed,pending,phase)
    gates=inspect_gates(gh,pr,required=set().union(*REQUIRED.values(),{STATUS}),
        status_context=STATUS,sensitive=sensitive,
        enabled=auto_merge_enabled(os.environ.get("GUARDIAN_AUTOMERGE","")),review_state=state)
    try:
        ci=ci_state(gh,pr)
        gates.insert(0,gate("Required CI inventory",not ci,"; ".join(ci) if ci else "All required workflows and jobs passed."))
    except Exception:
        gates.insert(0,unknown("Required CI inventory","Could not verify workflow/job results."))
    body=_render_report(sha,base,heading,problems,findings,gates)
    summary=os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary,"a",encoding="utf-8") as out:
            out.write(body+"\n\n")
    print("Guardian review state:",state,"|",phase or "final",flush=True)
    _publish_report(gh,pr,body,state)


def review(gh,number):
    pr=gh.pr(number)
    problems=ci_state(gh,pr)
    if getattr(problems,"pending",False):
        report(gh,pr,problems,[],False,pending=True)
        return
    findings=[]; manual=[]
    if not problems:
        try:
            files=files_for_review(gh,pr)
            if any(sensitive(f["filename"]) for f in files):
                manual.append("Sensitive changes require independent human review; no automatic merge.")
            if any(f["filename"].endswith(".py") and not f["filename"].startswith("tests/") for f in files) and not any(
                    f["filename"].startswith("tests/") for f in files):
                problems.append("Python implementation changed without accompanying test changes; manual review required.")
            findings.extend(static_checks(gh,pr,files))
            if any(f["severity"] in ("critical","high","medium") for f in findings):
                problems.append("Blocking deterministic findings require review and correction.")
            if any(f["severity"]=="critical" for f in findings):
                problems.append("AI review withheld because a credential pattern was detected.")
            else:
                ai_findings,uncertain,diagnostics=ai_review(gh,pr,files)
                findings.extend(ai_findings)
                problems.extend(diagnostics)
                if uncertain:
                    problems.append("At least one review category is uncertain or has concerns.")
                if any(f["severity"] in ("critical","high","medium") for f in ai_findings):
                    problems.append("Blocking AI findings require review and correction.")
        except DiagnosticBase as exc:
            problems.append(exc.message())
        except Exception:
            problems.append(ReviewDiagnostic("INTERNAL_REVIEW").message())
    passed=not problems
    if manual and passed:
        report(gh,pr,problems+manual,findings,passed,phase="manual")
    else:
        report(gh,pr,problems+manual,findings,passed)
    if passed and not manual:
        with open(os.environ["GITHUB_OUTPUT"],"a") as out:
            out.write("eligible=true\nnumber="+str(number)+"\nhead="+pr["head"]["sha"]+
                      "\nbase="+pr["base"]["sha"]+"\n")


def _fresh_review_state(gh,pr):
    try:
        latest=next((s for s in gh.pages("/commits/"+pr["head"]["sha"]+"/statuses")
                     if s["context"]==STATUS),None)
        if (latest and latest["description"]=="base:"+pr["base"]["sha"] and
                latest["creator"]["login"]=="github-actions[bot]"):
            return latest["state"]
    except Exception:
        pass
    return "unverified"


def _credential_inventory(gh,pr):
    if not gh.token:
        return [gate("Protected merge credential",False,"GUARDIAN_MERGE_TOKEN is missing.")]
    result=credential_gates(gh,os.environ.get("GUARDIAN_MERGE_ACTOR",""),
                           lambda:request("https://api.github.com/user",token=gh.token))
    try:
        gh.pr(pr["number"])
        gh.api("/actions/runs?per_page=1")
        gh.api("/commits/"+pr["head"]["sha"]+"/check-runs?per_page=1")
        gh.api("/commits/"+pr["head"]["sha"]+"/statuses?per_page=1")
        gh.api("/rules/branches/main")
        gh.api("/branches/main")
        result.append(gate("Credential read access",True,"Required repository read endpoints responded."))
    except Exception:
        result.append(unknown("Credential read access","One or more required endpoints could not be read."))
    return result


def _merge_inventory(gh,pr,head,base,*,credential_client=None):
    required=set().union(*REQUIRED.values(),{STATUS})
    result=inspect_gates(gh,pr,required=required,status_context=STATUS,sensitive=sensitive,
        enabled=auto_merge_enabled(os.environ.get("GUARDIAN_AUTOMERGE","")),
        review_state=_fresh_review_state(gh,pr))
    # Replace the review-job placeholder with protected-job evidence.
    result=[item for item in result if item.name!="Protected merge credential"]
    result.append(gate("Exact reviewed commit",pr["head"]["sha"]==head and pr["base"]["sha"]==base,
                       "Head and base must match the reviewed revisions."))
    try:
        problems=ci_state(gh,pr)
        result.append(gate("Required CI inventory",not problems,
                           "; ".join(problems) if problems else "All required workflows and jobs passed."))
    except Exception:
        result.append(unknown("Required CI inventory","Could not verify required workflow/job results."))
    try:
        files_for_review(gh,pr)
        result.append(gate("Complete bounded diff",True,"All changed-file patches validated."))
    except Exception:
        result.append(gate("Complete bounded diff",False,"Diff inventory incomplete or outside review budget."))
    result.extend(_credential_inventory(credential_client or gh,pr))
    return result


def _write_gate_summary(gates):
    summary=os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary,"a",encoding="utf-8") as out:
            out.write("## Protected merge configuration and eligibility\n\n")
            for item in gates:
                out.write("- "+safe(item.message())+"\n")
    print("Guardian merge gates:",sum(item.passed for item in gates),"/",len(gates),"passed",flush=True)


def audit_configuration(gh,number):
    # Read-only: even a clean audit must never merge or modify branch settings.
    reader=GitHub(os.environ["GH_READ_TOKEN"])
    pr=reader.pr(number)
    gates=_merge_inventory(reader,pr,pr["head"]["sha"],pr["base"]["sha"],credential_client=gh)
    _write_gate_summary(gates)
    return all(item.passed for item in gates)


def merge(gh,number,head,base):
    pr=gh.pr(number)
    gates=_merge_inventory(gh,pr,head,base)
    _write_gate_summary(gates)
    if not all(item.passed for item in gates):
        raise Blocked("merge gate inventory contains blockers; see Actions summary")
    # Strict GitHub rules remain authoritative at the final compare-and-merge.
    if gh.api("/branches/main")["commit"]["sha"]!=base:
        raise Blocked("main advanced; fresh review required")
    result=gh.api("/pulls/"+str(number)+"/merge","PUT",{"sha":head,"merge_method":"merge"})
    if result.get("merged") is not True:
        raise Blocked("GitHub refused merge")
    print("ArunLabs PR Guardian merged PR",number)


def main():
    gh=GitHub(os.environ.get("GH_TOKEN",""))
    if sys.argv[1]=="audit-configuration":
        if not audit_configuration(gh,int(sys.argv[2])):
            raise Blocked("configuration audit reported blocked or unverified gates")
        return
    if sys.argv[1]=="merge":
        merge(gh,int(sys.argv[2]),sys.argv[3],sys.argv[4])
        return
    event=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    if os.environ["GITHUB_EVENT_NAME"]=="workflow_dispatch":
        numbers=[int(event["inputs"]["pr_number"])]
    else:
        run=event["workflow_run"]
        if run["event"]!="pull_request" or run["head_repository"]["full_name"]!=gh.repo:
            return
        numbers=[p["number"] for p in run["pull_requests"] if p["head"]["sha"]==run["head_sha"]]
    for number in numbers[:1]:
        pr=gh.pr(number)
        if os.environ["GITHUB_EVENT_NAME"]!="workflow_dispatch" and pr["head"]["sha"]!=run["head_sha"]:
            return
        if sys.argv[1] in ("setup-failed","linter-setup-failed","metrics-setup-failed"):
            code={"setup-failed":"MODEL_SETUP","linter-setup-failed":"LINTER_UNAVAILABLE",
                  "metrics-setup-failed":"METRICS_UNAVAILABLE"}[sys.argv[1]]
            report(gh,pr,[ReviewDiagnostic(code).message()],[],False)
        elif sys.argv[1]=="preflight":
            problems=ci_state(gh,pr)
            if problems:
                report(gh,pr,problems,[],False,pending=getattr(problems,"pending",False))
            else:
                report(gh,pr,[],[],False,pending=True,phase="reviewing")
                with open(os.environ["GITHUB_OUTPUT"],"a") as out:
                    out.write("ready=true\n")
        else:
            review(gh,number)


if __name__=="__main__":
    try:
        main()
    except Exception:
        # Never print API response bodies, secrets or model output.
        print("ArunLabs PR Guardian stopped safely; inspect PR and CI configuration.",file=sys.stderr)
        sys.exit(1)

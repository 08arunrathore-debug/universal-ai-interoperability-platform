"""Bounded, baseline-aware Bandit and Radon source analysis."""
import ast
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

BANDIT_VERSION="1.9.4"
RADON_VERSION="6.0.1"
MAX_SOURCE=65536
MAX_RESULTS=500
MAX_OUTPUT=4_000_000
BANDIT_RULES={
    "B102":"Dynamic exec can cross a trust boundary.",
    "B110":"An exception may be silently discarded.",
    "B112":"An exception may be silently discarded by continue.",
    "B301":"Potentially unsafe pickle deserialization.",
    "B307":"Dynamic eval can cross a trust boundary.",
    "B324":"Potentially weak hash algorithm; verify its purpose.",
    "B501":"HTTP TLS certificate verification may be disabled.",
    "B506":"Potentially unsafe YAML loading.",
    "B602":"Subprocess invocation may enable a shell.",
    "B608":"Potential SQL construction risk; verify parameter binding.",
}


class AnalyzerError(RuntimeError):
    """Fixed, non-sensitive error text."""


@dataclass(frozen=True)
class Finding:
    origin: str
    severity: str
    row: int
    fingerprint: str
    explanation: str
    suggestion: str

    def report(self,path):
        return {"path":path,"line":"new:"+str(self.row),"origin":self.origin,
                "severity":self.severity,"explanation":self.explanation,
                "suggestion":self.suggestion}


def _run(binary,args,work):
    try:
        result=subprocess.run([str(binary),*args],cwd=work,encoding="utf-8",
            errors="strict",capture_output=True,timeout=20,check=False,
            env={"PATH":"/usr/bin:/bin","HOME":str(work),"LC_ALL":"C.UTF-8",
                 "PYTHONNOUSERSITE":"1","PYTHONSAFEPATH":"1"})
    except (OSError,ValueError,subprocess.SubprocessError):
        raise AnalyzerError("Analyzer failed or timed out.") from None
    if max(len(result.stdout.encode("utf-8")),len(result.stderr.encode("utf-8")))>MAX_OUTPUT:
        raise AnalyzerError("Analyzer output exceeded budget.")
    return result


def _payload(result,codes):
    if result.returncode not in codes:
        raise AnalyzerError("Analyzer returned an unsuccessful exit status.")
    try:
        value=json.loads(result.stdout)
    except (ValueError,TypeError):
        raise AnalyzerError("Invalid analyzer JSON.") from None
    if not isinstance(value,dict):
        raise AnalyzerError("Invalid analyzer inventory.")
    return value


def _fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts,ensure_ascii=True).encode()).hexdigest()


def _bandit_item(item,lines):
    if not isinstance(item,dict):
        raise AnalyzerError("Invalid Bandit finding.")
    rule=item.get("test_id")
    row=item.get("line_number")
    severity=item.get("issue_severity")
    confidence=item.get("issue_confidence")
    if (rule not in BANDIT_RULES or type(row) is not int or not 1<=row<=len(lines)
            or severity not in ("LOW","MEDIUM","HIGH")
            or confidence not in ("LOW","MEDIUM","HIGH")):
        raise AnalyzerError("Invalid Bandit finding fields.")
    # Preserve possible risks as advisory at low confidence rather than
    # claiming a confirmed vulnerability.
    level=severity.lower() if confidence!="LOW" else "low"
    return Finding("bandit:"+rule,level,row,
        _fingerprint(rule,severity,confidence,lines[row-1].strip()),
        BANDIT_RULES[rule],"Review the indicated construct and its trust boundary; prefer safe APIs.")


def _bandit_results(result,lines):
    payload=_payload(result,(0,1))
    items=payload.get("results")
    if (payload.get("errors")!=[] or not isinstance(items,list)
            or len(items)>MAX_RESULTS or bool(items)!=(result.returncode==1)):
        raise AnalyzerError("Bandit did not return a complete scan.")
    return [_bandit_item(item,lines) for item in items]


def _radon_item(item,lines):
    if not isinstance(item,dict):
        raise AnalyzerError("Invalid Radon block.")
    kind=item.get("type")
    name=item.get("name")
    score=item.get("complexity")
    row=item.get("lineno")
    if (kind not in ("function","method","class") or not isinstance(name,str)
            or len(name)>512 or type(score) is not int or score<1
            or type(row) is not int or not 1<=row<=len(lines)):
        raise AnalyzerError("Invalid Radon block fields.")
    # Class aggregate scores are not a substitute for function complexity.
    if kind=="class" or score<=10:
        return None
    return Finding("radon:CC","low",row,
        _fingerprint(kind,item.get("classname",""),name,score,lines[row-1].strip()),
        "Cyclomatic complexity "+str(score)+" exceeds 10.",
        "Consider extracting coherent helpers and test all branches.")


def _validate_empty_radon(lines):
    # Radon omits sources without complexity blocks. Confirm independently
    # that neither a missing file entry nor an empty list hides such blocks.
    try:
        tree=ast.parse("\n".join(lines))
    except (SyntaxError,ValueError):
        raise AnalyzerError("Cannot validate empty Radon inventory.") from None
    if any(isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))
           for node in ast.walk(tree)):
        raise AnalyzerError("Radon omitted expected complexity blocks.")
    return []


def _radon_results(result,lines):
    payload=_payload(result,(0,))
    if not payload:
        return _validate_empty_radon(lines)
    if set(payload)!={"review.py"}:
        raise AnalyzerError("Unexpected Radon file inventory.")
    items=payload["review.py"]
    if not isinstance(items,list) or len(items)>MAX_RESULTS:
        raise AnalyzerError("Radon scan incomplete or oversized.")
    if not items:
        return _validate_empty_radon(lines)
    findings=[]
    for item in items:
        finding=_radon_item(item,lines)
        if finding is not None:
            findings.append(finding)
    return findings


class SecurityMetrics:
    def __init__(self,bandit,radon):
        self.bandit=Path(bandit)
        self.radon=Path(radon)
        with tempfile.TemporaryDirectory(prefix="guardian-version-") as work:
            for binary,version in ((self.bandit,BANDIT_VERSION),(self.radon,RADON_VERSION)):
                if not binary.is_absolute() or not binary.is_file():
                    raise AnalyzerError("Pinned analyzer executable unavailable.")
                result=_run(binary,["--version"],work)
                if result.returncode or not result.stdout.splitlines():
                    raise AnalyzerError("Analyzer version check failed.")
                first=result.stdout.splitlines()[0].strip()
                expected=binary.name+" "+version
                if first not in (expected,version):
                    raise AnalyzerError("Pinned analyzer version mismatch.")

    def analyze(self,source):
        if not isinstance(source,str) or len(source.encode("utf-8"))>MAX_SOURCE:
            raise AnalyzerError("Source exceeds analyzer budget.")
        if not source:
            return []
        lines=source.split("\n")
        with tempfile.TemporaryDirectory(prefix="guardian-metrics-") as work:
            Path(work,"review.py").write_text(source,encoding="utf-8")
            bandit=_run(self.bandit,["-q","-f","json","--ignore-nosec",
                        "-t",",".join(BANDIT_RULES),"review.py"],work)
            radon=_run(self.radon,["cc","-j","-s","review.py"],work)
        return _bandit_results(bandit,lines)+_radon_results(radon,lines)

    def new_findings(self,base,head):
        previous=Counter(item.fingerprint for item in self.analyze(base))
        findings=[]
        for item in self.analyze(head):
            if previous[item.fingerprint]:
                previous[item.fingerprint]-=1
            else:
                findings.append(item)
        return findings

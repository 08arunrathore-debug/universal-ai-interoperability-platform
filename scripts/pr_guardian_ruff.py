"""Pinned Ruff analysis over bounded Python text, never over a PR checkout."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


VERSION = "0.17.7"
MAX_SOURCE = 65536
MAX_OUTPUT = 4_000_000
MAX_FINDINGS = 500
# Deliberately narrow, reviewed rules; heuristics are not proof of a vulnerability.
RULES = {
    "F821": ("high", "Undefined name.", "Define or import the name in the correct scope."),
    "F823": ("high", "Local name used before assignment.", "Initialize the local variable before reading it."),
    "F811": ("medium", "Unused definition is redefined.", "Remove the conflicting definition or use distinct names."),
    "F401": ("low", "Unused import.", "Remove it if it is not an intentional public re-export."),
    "F841": ("low", "Unused local variable.", "Remove the unused assignment if it has no required side effect."),
    "B006": ("medium", "Mutable default argument.", "Use a fresh default value for each invocation."),
    "B008": ("medium", "Function call in a default argument.", "Review lifetime and initialization of the default."),
    "B018": ("low", "Useless expression.", "Remove the expression or implement the intended effect."),
    "C901": ("low", "Cyclomatic complexity exceeds the configured threshold.", "Extract coherent helpers and preserve behavior."),
    "S102": ("high", "Dynamic Python execution.", "Use a constrained data parser or explicit dispatch."),
    "S301": ("high", "Potentially unsafe pickle deserialization.", "Use a bounded data-only format or independently review the trust boundary."),
    "S307": ("high", "Potentially unsafe eval.", "Use a constrained parser or explicit dispatch."),
    "S501": ("high", "TLS verification disabled.", "Enable certificate verification."),
    "S602": ("high", "Subprocess with shell=True.", "Prefer a fixed executable and argument list."),
    "S506": ("high", "Potentially unsafe YAML loading.", "Use a safe loader for untrusted data."),
    "S608": ("medium", "Possible SQL string construction risk.", "Verify query construction and use parameter binding for values."),
}


class RuffError(RuntimeError):
    """Safe fixed messages; never attach raw process output."""


@dataclass(frozen=True)
class RuffFinding:
    code: str
    row: int
    fingerprint: str

    def report(self,path):
        severity,explanation,suggestion=RULES[self.code]
        return {"path":path,"line":"new:"+str(self.row),"severity":severity,
                "origin":"ruff:"+self.code,"explanation":explanation,"suggestion":suggestion}


def _process(binary,args,source=None):
    # Do not inherit GH_TOKEN, proxy settings, RUFF_* or PR configuration.
    with tempfile.TemporaryDirectory(prefix="guardian-ruff-") as work:
        try:
            result=subprocess.run([str(binary),*args],input=source,text=True,
                encoding="utf-8",errors="strict",capture_output=True,
                timeout=15,check=False,cwd=work,
                env={"PATH":"/usr/bin:/bin","HOME":work,"LC_ALL":"C.UTF-8"})
        except (OSError,ValueError,subprocess.SubprocessError):
            raise RuffError("Ruff process failed or timed out.") from None
    if len(result.stdout.encode("utf-8"))>MAX_OUTPUT or len(result.stderr.encode("utf-8"))>MAX_OUTPUT:
        raise RuffError("Ruff response exceeded the output budget.")
    return result


def _finding(item,lines):
    if not isinstance(item,dict) or item.get("code") not in RULES:
        raise RuffError("Unexpected Ruff diagnostic rule.")
    code=item["code"]
    loc=item.get("location")
    message=item.get("message")
    if not isinstance(loc,dict) or not isinstance(message,str) or len(message)>4096:
        raise RuffError("Malformed Ruff diagnostic.")
    row=loc.get("row")
    col=loc.get("column")
    if type(row) is not int or not 1<=row<=len(lines) or type(col) is not int or col<1:
        raise RuffError("Invalid Ruff diagnostic location.")
    # Match by rule, message and full diagnostic line, not by line number.
    # A multiset accounts for duplicates. Raw source and messages stay private.
    identity=json.dumps([code,message,lines[row-1].strip()],ensure_ascii=True)
    fingerprint=hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return RuffFinding(code,row,fingerprint)


class Ruff:
    def __init__(self,binary):
        self.binary=Path(binary)
        if not binary or not self.binary.is_absolute() or not self.binary.is_file():
            raise RuffError("Pinned Ruff executable is unavailable.")
        result=_process(self.binary,["--version"])
        if result.returncode!=0 or result.stdout.strip()!="ruff "+VERSION:
            raise RuffError("Pinned Ruff executable version mismatch.")

    def analyze(self,source):
        if not isinstance(source,str) or len(source.encode("utf-8"))>MAX_SOURCE:
            raise RuffError("Python source exceeds the Ruff analysis budget.")
        if not source:
            return []
        args=["check","--isolated","--no-cache","--no-fix","--ignore-noqa",
              "--target-version","py311","--select",",".join(RULES),
              "--output-format","json","--stdin-filename","review.py","-"]
        result=_process(self.binary,args,source)
        if result.returncode not in (0,1):
            raise RuffError("Ruff did not complete successfully.")
        try:
            payload=json.loads(result.stdout)
        except (TypeError,ValueError):
            raise RuffError("Ruff returned invalid JSON.") from None
        if not isinstance(payload,list) or len(payload)>MAX_FINDINGS:
            raise RuffError("Ruff diagnostic inventory is malformed or too large.")
        if bool(payload)!=(result.returncode==1):
            raise RuffError("Ruff exit status and diagnostics disagree.")
        lines=source.split("\n")
        return [_finding(item,lines) for item in payload]

    def new_findings(self,base,head):
        old=Counter(item.fingerprint for item in self.analyze(base))
        findings=[]
        for item in self.analyze(head):
            if old[item.fingerprint]:
                old[item.fingerprint]-=1
            else:
                findings.append(item)
        return findings

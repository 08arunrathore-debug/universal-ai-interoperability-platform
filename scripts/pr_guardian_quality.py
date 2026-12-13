"""Bounded deterministic source review. Never import or execute reviewed code."""
import ast
from collections import Counter
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Issue:
    rule: str
    severity: str
    line: int
    explanation: str
    suggestion: str
    fingerprint: str

    def report(self, path):
        return {"path":path,"line":"new:"+str(self.line),"severity":self.severity,
                "origin":"deterministic:"+self.rule,"explanation":self.explanation,
                "suggestion":self.suggestion}


# Match recognizable credential formats, not arbitrary strings or test data
# exemptions. Never include matched text in results, logs or fingerprints.
_SECRET = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    re.compile(r"(?<![\w])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})(?![\w])"),
    re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    re.compile(r"(?<![\w])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,255})(?![\w])"),
    re.compile(r"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis)://[^\s/:@]{1,256}:[^\s/@]{1,256}@"),
)


def contains_secret(value):
    return any(pattern.search(value) for pattern in _SECRET)


def redact_secrets(value):
    for pattern in _SECRET:
        value=pattern.sub("[credential redacted]",value)
    return value


def patch_secrets(patch):
    """Only added lines; no context or removed secret echoed back."""
    line=0
    results=[]
    for text in patch.splitlines():
        if text.startswith("@@"):
            match=re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@",text)
            if not match:
                raise ValueError("invalid patch hunk")
            line=int(match.group(1))
        elif text.startswith("+") and line:
            if contains_secret(text[1:]):
                results.append(Issue("SEC001","critical",line,
                    "Added text resembles a credential or private key.",
                    "Remove the value, use a secret reference and rotate any exposed credential.",
                    "credential-pattern"))
            line+=1
        elif text.startswith(" ") and line:
            line+=1
    return results


def _name(node, aliases):
    if isinstance(node,ast.Name):
        return aliases.get(node.id,node.id)
    if isinstance(node,ast.Attribute):
        return _name(node.value,aliases)+"."+node.attr
    return ""


def _aliases(tree):
    # Best-effort import alias resolution, not a full data-flow analysis.
    aliases={}
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]]=item.name if item.asname else item.name.split(".")[0]
        elif isinstance(node,ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                aliases[item.asname or item.name]=node.module+"."+item.name
    return aliases


def _issue(rule,severity,node,explanation,suggestion,*,fingerprint=None):
    return Issue(rule,severity,node.lineno,explanation,suggestion,
                 fingerprint if fingerprint is not None else ast.dump(node,include_attributes=False))


def analyze_python(source, *, test_file=False):
    if len(source.encode("utf-8"))>65536:
        raise ValueError("source exceeds analysis bound")
    tree=ast.parse(source)
    nodes=list(ast.walk(tree))
    if len(nodes)>20000:
        raise ValueError("AST exceeds analysis bound")
    aliases=_aliases(tree)
    issues=[]
    for node in nodes:
        if isinstance(node,ast.Call):
            name=_name(node.func,aliases)
            if name in ("eval","exec","builtins.eval","builtins.exec"):
                issues.append(_issue("SEC002","high",node,
                    "Dynamic Python execution can cross trust boundaries.",
                    "Use a constrained parser or explicit dispatch; require independent security review."))
            if name.startswith("subprocess.") and any(
                    k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True
                    for k in node.keywords):
                issues.append(_issue("SEC003","high",node,
                    "Subprocess invocation enables a shell.",
                    "Pass a fixed executable and argument list with shell disabled."))
            if any(k.arg in ("verify","ssl") and isinstance(k.value,ast.Constant)
                   and k.value.value is False for k in node.keywords) and name.startswith(
                       ("requests.","httpx.","aiohttp.","urllib3.")):
                issues.append(_issue("SEC004","high",node,
                    "HTTP client invocation explicitly disables TLS verification.",
                    "Use certificate verification and a trusted CA configuration."))
            if name in ("pickle.load","pickle.loads","dill.load","dill.loads"):
                issues.append(_issue("SEC005","high",node,
                    "Deserialization can execute Python code.",
                    "Use a bounded data-only format; review the source trust boundary."))
            if test_file and (name in ("unittest.skip","unittest.skipIf","unittest.skipUnless",
                                      "pytest.skip","pytest.mark.skip","pytest.mark.skipif",
                                      "pytest.xfail","pytest.mark.xfail")
                              or name.endswith(".skipTest")):
                issues.append(_issue("TEST001","high",node,
                    "A test skip or expected-failure mechanism was introduced.",
                    "Keep required tests active; independently review any opt-in integration conditions."))
        if isinstance(node,ast.ExceptHandler) and node.type is None:
            issues.append(_issue("REL001","medium",node,
                "Bare exception handler also catches cancellation and system exits.",
                "Catch the specific expected exception types and preserve cancellation."))
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            # This is a deliberately simple structural estimate, not Radon.
            branches=sum(isinstance(n,(ast.If,ast.For,ast.AsyncFor,ast.While,
                                       ast.ExceptHandler,ast.IfExp,ast.Match,ast.comprehension))
                         for n in ast.walk(node))
            length=(node.end_lineno or node.lineno)-node.lineno+1
            if branches>15 or length>100:
                issues.append(_issue("QUAL001","low",node,
                    f"Function has {branches} branch constructs across {length} lines.",
                    "Consider extracting coherent helpers; measure performance before optimizing.",
                    fingerprint=f"{node.name}:{branches}:{length}"))
    return sorted(issues,key=lambda item:(item.line,item.rule))


def new_python_issues(base, head, *, test_file=False):
    """Multiset comparison ignores unchanged preexisting issues despite line shifts."""
    old=Counter((i.rule,i.fingerprint) for i in analyze_python(base,test_file=test_file))
    result=[]
    for item in analyze_python(head,test_file=test_file):
        key=(item.rule,item.fingerprint)
        if old[key]:
            old[key]-=1
        else:
            result.append(item)
    return result

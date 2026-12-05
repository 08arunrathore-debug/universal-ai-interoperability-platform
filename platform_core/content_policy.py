"""Bounded deterministic secret/encoded-content checks and opt-in PII rules.

Rules detect a small set of recognizable credential formats. They cannot detect
all secrets, personal data, obfuscation, archives or malicious instructions.
No matches or payload excerpts are returned, logged or persisted by this module.
"""
import base64
import re
from urllib.parse import unquote_to_bytes


class ContentRejected(ValueError):
    """A publication contains a recognizable credential pattern."""


# ASCII byte expressions also scan binary artifacts without lossy text decoding.
# Deliberately limited formats; rule IDs are stable and contain no matched data.
_RULES = (
    ("private-key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("github-token", re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])")),
    ("aws-access-key", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("provider-token", re.compile(rb"(?<![A-Za-z0-9_])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,255}|hf_[A-Za-z0-9]{30,128}|xox[baprs]-[A-Za-z0-9-]{24,255})(?![A-Za-z0-9_])")),
    ("bearer-token", re.compile(rb"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/-]{32,8192}={0,2}")),
    ("credential-url", re.compile(rb"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis)://[^\s/:@]{1,256}:[^\s/@]{1,256}@")),
)


_BASE64 = re.compile(rb"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{40,65536}={0,2}(?![A-Za-z0-9+/_=-])")
_BASE64_PII = re.compile(rb"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{12,65536}={0,2}(?![A-Za-z0-9+/_=-])")
_SSN = re.compile(rb"(?<![0-9])([0-9]{3})-([0-9]{2})-([0-9]{4})(?![0-9])")
_CARD = re.compile(rb"(?<![0-9])[0-9](?:[ -]?[0-9]){12,18}(?![0-9])")


def _scan(value, personal_data):
    for rule_id, pattern in _RULES:
        if pattern.search(value):
            raise ContentRejected("Content rejected by secret policy: " + rule_id)
    if personal_data:
        for match in _SSN.finditer(value):
            area,group,serial=match.groups()
            if area not in (b'000',b'666') and not area.startswith(b'9') and group!=b'00' and serial!=b'0000':
                raise ContentRejected('Content rejected by personal-data policy: ssn')
        for match in _CARD.finditer(value):
            digits=[int(char) for char in match.group() if 48<=char<=57]
            if not 13<=len(digits)<=19 or len(set(digits))<2: continue
            total=0
            for index,digit in enumerate(reversed(digits)):
                if index%2: digit=digit*2; digit=digit-9 if digit>9 else digit
                total+=digit
            if total%10==0: raise ContentRejected('Content rejected by personal-data policy: payment-card')


def check_content(*values, personal_data=False):
    """Bounded secret checks with two decoding layers and optional PII rules.

    No excerpts, redaction or network requests. Too many encoded segments fail
    closed. Arbitrary encryption, compression and obfuscation are not supported.
    """
    if type(personal_data) is not bool: raise TypeError('personal_data must be boolean')
    for value in values:
        if isinstance(value,str): value=value.encode('utf-8')
        if not isinstance(value,bytes): raise TypeError('content policy accepts text or bytes')
        if len(value)>1048576: raise ValueError('content exceeds scanner limit')
        pending=[(value,0)]; decoded_total=0; segments=0
        while pending:
            current,depth=pending.pop(); _scan(current,personal_data)
            if depth>=2: continue
            candidates=[]
            if re.search(rb'%[0-9A-Fa-f]{2}',current): candidates.append(unquote_to_bytes(current))
            for match in (_BASE64_PII if personal_data else _BASE64).finditer(current):
                segments+=1
                if segments>64: raise ContentRejected('Content rejected: encoded scan budget exceeded')
                token=match.group()
                try: decoded=base64.b64decode(token+b'='*((-len(token))%4),altchars=b'-_',validate=True)
                except ValueError: continue
                candidates.append(decoded)
            for decoded in candidates:
                decoded_total+=len(decoded)
                if decoded_total>2097152: raise ContentRejected('Content rejected: decoded scan budget exceeded')
                if decoded!=current: pending.append((decoded,depth+1))

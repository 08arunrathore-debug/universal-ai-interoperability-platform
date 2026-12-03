"""Bounded, deterministic initial secret checks, not a comprehensive DLP engine.

Rules detect a small set of recognizable credential formats. They cannot detect
all secrets, personal data, encoded payloads, archives or malicious instructions.
No matches or payload excerpts are returned, logged or persisted by this module.
"""
import re


class ContentRejected(ValueError):
    """A publication contains a recognizable credential pattern."""


# ASCII byte expressions also scan binary artifacts without lossy text decoding.
# Deliberately limited formats; rule IDs are stable and contain no matched data.
_RULES = (
    ("private-key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("github-token", re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])")),
    ("aws-access-key", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("credential-url", re.compile(rb"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis)://[^\s/:@]{1,256}:[^\s/@]{1,256}@")),
)


def check_content(*values):
    """Reject recognizable secrets in bounded publication fields.

    Each field is scanned separately. Call after field validation and current
    authorization, before insertion, in the same transaction. No network access,
    provider validation, scanning exceptions or automatic redaction are provided.
    """
    for value in values:
        if isinstance(value, str):
            value = value.encode("utf-8")
        if not isinstance(value, bytes):
            raise TypeError("content policy accepts text or bytes")
        if len(value) > 1024 * 1024:
            raise ValueError("content exceeds scanner limit")
        for rule_id, pattern in _RULES:
            if pattern.search(value):
                raise ContentRejected("Content rejected by secret policy: " + rule_id)

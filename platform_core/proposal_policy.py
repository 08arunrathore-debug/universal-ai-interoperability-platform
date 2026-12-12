"""Shared trusted target and payload policy for text-only provider proposals."""
from dataclasses import dataclass
import re

from .content_policy import check_content
from .context_store import _text


@dataclass(frozen=True)
class ProposalTarget:
    model: str
    max_output_tokens: int

    def __post_init__(self):
        if not isinstance(self.model, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", self.model):
            raise ValueError("explicit provider model required")
        if type(self.max_output_tokens) is not int or not 128 <= self.max_output_tokens <= 4096:
            raise ValueError("explicit output ceiling between 128 and 4096 required")

    def validate(self, payload):
        if not isinstance(payload, dict) or set(payload) != {"model", "max_output_tokens", "objective", "context"}:
            raise ValueError("exact coding proposal payload required")
        if payload["model"] != self.model:
            raise ValueError("model does not match approved deployment")
        limit = payload["max_output_tokens"]
        if type(limit) is not int or not 128 <= limit <= self.max_output_tokens:
            raise ValueError("output limit exceeds deployment policy")
        _text(payload["objective"], "objective", 8192)
        if not isinstance(payload["context"], str) or len(payload["context"].encode("utf-8")) > 16384:
            raise ValueError("context exceeds limit")
        check_content(payload["objective"], payload["context"])


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate response field")
        result[key] = value
    return result



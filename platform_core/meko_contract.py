"""Read-only contract discovery and explicit pins for candidate Meko adapters.

Discovery does not call provider tools or validate receipt semantics. A pin
must be provisioned by a trusted operator after reviewing the observed schema
and independently verifying the provider behavior; never auto-approve a probe.
"""
import asyncio
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import json
import re

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .context_store import _identifier

_SEARCH = "knowledgebase_search"
_ARGUMENTS = {
    "read": {_SEARCH: {"datapack_id", "conversation_id", "query", "limit"}},
    "write": {
        "knowledgebase_upload_document": {"datapack_id", "conversation_id", "filename",
                                           "size", "content_hash", "content_head_base64"},
        "knowledgebase_document_status": {"datapack_id", "conversation_id", "document_key"},
        "knowledgebase_delete_document": {"datapack_id", "conversation_id", "document_id"},
    },
}
_MAX_TOOLS = 128
_MAX_SCHEMA = 64 * 1024
_DIGEST = r"sha256:[a-f0-9]{64}"


def _endpoint(value):
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/mcp", value) if type(value) is str else None
    if not match or int(match[1]) > 65535:
        raise ValueError("approved literal loopback endpoint required")


def _digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()
    if len(data) > _MAX_SCHEMA:
        raise ValueError("contract schema exceeds budget")
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inspect_contract(listed, mode):
    """Return only fixed tool names, digests and structural compatibility.

    A paginated, duplicate or oversized list cannot establish completeness.
    Provider descriptions, schemas, URLs and arbitrary tool names never leave
    this function in the report. No output schema proves real receipt content.
    """
    if mode not in _ARGUMENTS:
        raise ValueError("unsupported contract mode")
    tools = listed.tools
    if listed.nextCursor is not None or len(tools) > _MAX_TOOLS:
        raise ValueError("incomplete or oversized tool listing")
    indexed = {tool.name: tool for tool in tools}
    if len(indexed) != len(tools):
        raise ValueError("ambiguous tool listing")
    entries = []
    for name, sent in sorted(_ARGUMENTS[mode].items()):
        tool = indexed.get(name)
        if tool is None:
            entries.append({"name": name, "compatible": False, "digest": None, "output_schema": False})
            continue
        schema, output = tool.inputSchema, tool.outputSchema
        props, required = schema.get("properties"), schema.get("required", [])
        compatible = (schema.get("type") == "object" and isinstance(props, dict)
                      and sent <= props.keys() and isinstance(required, list)
                      and all(type(k) is str and k in sent for k in required)
                      and len(set(required)) == len(required))
        entries.append({"name": name, "compatible": compatible,
                        "digest": _digest([name, schema, output]), "output_schema": output is not None})
    return {"mode": mode, "compatible": all(e["compatible"] for e in entries),
            "tools": entries, "semantic_receipts_verified": False, "live_acceptance_verified": False}


@dataclass(frozen=True)
class MekoContractPin:
    endpoint: str
    datapack: str
    conversation_id: str
    mode: str
    digests: tuple[tuple[str, str], ...]

    def __post_init__(self):
        _endpoint(self.endpoint)
        _identifier(self.datapack, "trusted datapack")
        _identifier(self.conversation_id, "trusted conversation")
        if (self.mode not in _ARGUMENTS or type(self.digests) is not tuple
                or len(self.digests) != len(_ARGUMENTS[self.mode])
                or any(type(x) is not tuple or len(x) != 2 or type(x[0]) is not str
                       or type(x[1]) is not str or not re.fullmatch(_DIGEST, x[1]) for x in self.digests)
                or tuple(n for n, _ in self.digests) != tuple(sorted(_ARGUMENTS[self.mode]))):
            raise ValueError("exact ordered contract digests required")

    def check_context(self, endpoint, datapack, conversation_id, mode):
        if (endpoint, datapack, conversation_id, mode) != (
                self.endpoint, self.datapack, self.conversation_id, self.mode):
            raise ValueError("contract pin scope mismatch")

    def verify(self, listed):
        from .meko_provider import MekoUnavailable
        try:
            report = inspect_contract(listed, self.mode)
            if report["compatible"] and tuple((e["name"], e["digest"]) for e in report["tools"]) == self.digests:
                return
        except Exception:
            pass
        raise MekoUnavailable("Meko contract pin mismatch")


async def probe_contract(endpoint, *, token, mode, approved=False, timeout=10, transport=None):
    """Explicitly approved read-only MCP handshake and tools/list, no tools/call."""
    from .meko_provider import MekoUnavailable, _BoundTransport
    _endpoint(endpoint)
    if (approved is not True or mode not in _ARGUMENTS or type(timeout) is not int
            or not 1 <= timeout <= 30 or type(token) is not str or not 1 <= len(token) <= 4096
            or any(ord(c) < 33 or ord(c) > 126 for c in token)):
        raise ValueError("approved bounded contract probe requires a server-side bearer")
    try:
        async with asyncio.timeout(timeout):
            async with httpx.AsyncClient(
                transport=_BoundTransport(endpoint, transport or httpx.AsyncHTTPTransport(retries=0, trust_env=False)),
                trust_env=False, follow_redirects=False, timeout=timeout,
                headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity",
                         "User-Agent": "unified-ai-meko/1"},
            ) as client:
                async with streamable_http_client(endpoint, http_client=client) as streams:
                    async with ClientSession(streams[0], streams[1],
                        read_timeout_seconds=timedelta(seconds=timeout)) as session:
                        await session.initialize()
                        return inspect_contract(await session.list_tools(), mode)
    except Exception:
        raise MekoUnavailable("Meko contract discovery unavailable") from None

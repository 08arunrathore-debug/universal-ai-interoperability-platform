"""Opt-in, read-only Meko MCP adapter for a dedicated synthetic datapack.

Trusted composition only. No public routes, ingestion, promotion or approval
authority. Native promotion-aware get() remains the source of truth.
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

from .content_policy import check_content
from .context_store import AccessDenied, Principal, _identifier
from .meko_contract import MekoContractPin

_SEARCH = "knowledgebase_search"
_MAX_BYTES = 512 * 1024
_MAX_RESULTS = 10


class MekoUnavailable(RuntimeError):
    """Sanitized optional-provider failure; never fall back to broad recall."""


@dataclass(frozen=True)
class MekoDocument:
    document_id: str
    knowledge_id: str
    version: int
    content_hash: str
    promotion_binding: str

    def __post_init__(self):
        _identifier(self.document_id, "provider document")
        _identifier(self.knowledge_id, "knowledge")
        if type(self.version) is not int or self.version != 1:
            raise ValueError("expected immutable promoted reference version 1")
        for digest in (self.content_hash, self.promotion_binding):
            if not isinstance(digest, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
                raise ValueError("expected SHA-256 binding")


@dataclass(frozen=True)
class MekoConfig:
    enabled: bool = False
    isolated_datapack_approved: bool = False
    endpoint: str = ""
    tenant: str = ""
    project: str = ""
    namespace: str = ""
    datapack: str = ""
    principals: tuple[str, ...] = ()
    # Operator-pinned public synthetic query, not caller/model input.
    query: str = ""
    documents: tuple[MekoDocument, ...] = ()
    timeout: int = 10
    # Operator-pinned existing conversation; never request/model supplied.
    conversation_id: str = ""
    contract_pin: MekoContractPin | None = None

    def __post_init__(self):
        if type(self.enabled) is not bool or type(self.isolated_datapack_approved) is not bool:
            raise ValueError("expected explicit boolean configuration")
        if not self.enabled:
            return
        match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})/mcp", self.endpoint)
        if not self.isolated_datapack_approved or not match or int(match[1]) > 65535:
            raise ValueError("requires approved isolated literal loopback MCP endpoint")
        for value in (self.tenant, self.project, self.namespace, self.datapack):
            _identifier(value, "trusted scope")
        if type(self.principals) is not tuple or not 1 <= len(self.principals) <= 16:
            raise ValueError("expected pinned principals")
        for value in self.principals:
            _identifier(value, "trusted principal")
        if len(set(self.principals)) != len(self.principals):
            raise ValueError("duplicate principals")
        if not isinstance(self.query, str) or not 1 <= len(self.query) <= 256 or any(
            ord(c) < 32 or ord(c) == 127 for c in self.query
        ):
            raise ValueError("expected bounded approved synthetic query")
        check_content(self.query, personal_data=True)
        if type(self.documents) is not tuple or not 1 <= len(self.documents) <= _MAX_RESULTS:
            raise ValueError("expected pinned approved document mappings")
        if any(not isinstance(doc, MekoDocument) for doc in self.documents):
            raise ValueError("invalid document mapping")
        for field in ("document_id", "knowledge_id"):
            if len({getattr(doc, field) for doc in self.documents}) != len(self.documents):
                raise ValueError("duplicate document mapping")
        if type(self.timeout) is not int or not 1 <= self.timeout <= 30:
            raise ValueError("invalid timeout")
        if self.conversation_id != "":
            _identifier(self.conversation_id, "trusted conversation")
        if self.contract_pin is not None:
            if type(self.contract_pin) is not MekoContractPin:
                raise ValueError("trusted contract pin required")
            self.contract_pin.check_context(self.endpoint, self.datapack, self.conversation_id, "read")


class _BudgetStream(httpx.AsyncByteStream):
    def __init__(self, inner, budget):
        self._inner, self._budget = inner, budget

    async def __aiter__(self):
        async for chunk in self._inner:
            self._budget[0] -= len(chunk)
            if self._budget[0] < 0:
                raise MekoUnavailable("Meko response budget exceeded")
            yield chunk

    async def aclose(self):
        await self._inner.aclose()


class _BoundTransport(httpx.AsyncBaseTransport):
    """Enforce destination and total wire budget even across MCP session requests."""

    def __init__(self, endpoint, inner):
        self._endpoint = httpx.URL(endpoint)
        self._inner = inner
        self._budget = [_MAX_BYTES]

    async def handle_async_request(self, request):
        if request.url != self._endpoint or request.method not in ("POST", "GET", "DELETE"):
            raise MekoUnavailable("Meko destination denied")
        response = await self._inner.handle_async_request(request)
        # Never follow redirects or accept compressed bodies (decode expansion).
        if 300 <= response.status_code < 400 or response.headers.get(
            "content-encoding", "identity"
        ).lower() != "identity":
            await response.aclose()
            raise MekoUnavailable("Meko response refused")
        response.stream = _BudgetStream(response.stream, self._budget)
        return response

    async def aclose(self):
        await self._inner.aclose()


def _document_ids(result, limit):
    """Accept only successful bounded JSON results; never return provider text."""
    if result.isError:
        raise MekoUnavailable("Meko tool failed")
    data = result.structuredContent
    if data is None:
        if len(result.content) != 1 or result.content[0].type != "text":
            raise MekoUnavailable("Meko result format unsupported")
        data = json.loads(result.content[0].text)
    if not isinstance(data, dict) or any(key in data for key in ("error", "detail")):
        raise MekoUnavailable("Meko lookup failed")
    if data.get("success", True) is not True or data.get("complete", True) is not True:
        raise MekoUnavailable("Meko lookup incomplete")
    rows = data.get("results")
    if not isinstance(rows, list) or len(rows) > limit:
        raise MekoUnavailable("Meko result bound invalid")
    ids = []
    for row in rows:
        if not isinstance(row, dict):
            raise MekoUnavailable("Meko result invalid")
        ident = _identifier(row.get("document_id"), "provider document")
        if ident not in ids:
            ids.append(ident)
    return ids


class MekoProvider:
    """Read-only candidate ranking, then native live authorization and disclosure.

    The store must be a trusted promotion-aware store (SQLite or PostgreSQL).
    Endpoint, principals, public query, document mappings and token come solely
    from trusted composition, never HTTP/MCP/model arguments.
    """

    def __init__(self, config, store, *, token=None, transport=None, mapping_guard=None):
        if not isinstance(config, MekoConfig):
            raise TypeError("trusted MekoConfig required")
        if config.enabled and (
            not isinstance(token, str) or not 1 <= len(token) <= 4096
            or any(ord(c) < 33 or ord(c) > 126 for c in token)
        ):
            raise ValueError("server-side Meko bearer required")
        self._config, self._store, self._token = config, store, token
        self._transport = transport
        self._mapping_guard = mapping_guard

    def _authorize(self, principal, project):
        config = self._config
        if not isinstance(principal, Principal) or (
            principal.tenant_id != config.tenant or project != config.project
            or principal.user_id not in config.principals
        ):
            raise AccessDenied("Meko scope denied")
        if self._mapping_guard is not None and self._mapping_guard(config, principal) is not True:
            raise AccessDenied("Meko synchronized mapping denied")
        records = {}
        native = self._native_records(principal, project)
        for doc in config.documents:
            # Native promotion-aware get() verifies scope, source, approval,
            # retention and revocation; query no private namespace or old version.
            record = native[doc.knowledge_id]
            if (
                record.get("namespace_id") != config.namespace
                or record.get("knowledge_id") != doc.knowledge_id
                or record.get("classification") != "public"
                or record.get("author") != "approved-promotion"
                or type(record.get("version")) is not int
                or record["version"] != doc.version
                or record.get("promotion_binding") != doc.promotion_binding
                or record.get("content_hash") != doc.content_hash
                or not isinstance(record.get("content"), str)
                or not isinstance(record.get("title"), str)
            ):
                raise AccessDenied("Meko revision denied")
            check_content(record["title"], record["content"], personal_data=True)
            digest = "sha256:" + hashlib.sha256(record["content"].encode()).hexdigest()
            if digest != doc.content_hash:
                raise AccessDenied("Meko revision denied")
            records[doc.document_id] = {
                "namespace_id": config.namespace,
                "knowledge_id": doc.knowledge_id,
                "version": doc.version,
                "content_hash": digest,
                "title": record["title"],
                "content": record["content"],
                "trust_level": "untrusted",
            }
        return records

    def _native_records(self, principal, project):
        """Trusted backend hook; the common mapping/content checks still apply."""
        config = self._config
        return {doc.knowledge_id: self._store.get(principal, project, config.namespace, doc.knowledge_id)
                for doc in config.documents}

    async def _lookup(self):
        config = self._config
        inner = self._transport or httpx.AsyncHTTPTransport(retries=0, trust_env=False)
        transport = _BoundTransport(config.endpoint, inner)
        async with asyncio.timeout(config.timeout):
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
                timeout=config.timeout,
                headers={
                    "Authorization": "Bearer " + self._token,
                    "User-Agent": "unified-ai-meko/1",
                    "Accept-Encoding": "identity",
                },
            ) as client:
                async with streamable_http_client(config.endpoint, http_client=client) as streams:
                    async with ClientSession(
                        streams[0], streams[1], read_timeout_seconds=timedelta(seconds=config.timeout)
                    ) as session:
                        await session.initialize()
                        listed = await session.list_tools()
                        if listed.nextCursor is not None:
                            raise MekoUnavailable("Meko tool listing incomplete")
                        if config.contract_pin is not None:
                            config.contract_pin.verify(listed)
                        tools = [tool for tool in listed.tools if tool.name == _SEARCH]
                        if len(tools) != 1:
                            raise MekoUnavailable("Meko scoped tool unavailable")
                        arguments = {
                            "datapack_id": config.datapack,
                            "query": config.query,
                            "limit": len(config.documents),
                        }
                        if config.conversation_id:
                            arguments["conversation_id"] = config.conversation_id
                        schema = tools[0].inputSchema
                        properties = schema.get("properties", {})
                        if not isinstance(properties, dict) or not arguments.keys() <= properties.keys():
                            raise MekoUnavailable("Meko tool schema mismatch")
                        required = schema.get("required", [])
                        if not isinstance(required, list) or not all(
                            isinstance(key, str) and key in arguments for key in required
                        ):
                            raise MekoUnavailable("Meko required fields mismatch")
                        result = await session.call_tool(_SEARCH, arguments)
                        return _document_ids(result, len(config.documents))

    async def search(self, principal, project):
        """Return only live native records, or an explicit disabled status."""
        if not self._config.enabled:
            return {"status": "disabled", "items": []}
        try:
            before = self._authorize(principal, project)
            ids = await self._lookup()
            after = self._authorize(principal, project)
            if before != after or any(ident not in after for ident in ids):
                raise AccessDenied("Meko mapping changed or unknown")
            return {"status": "ok", "items": [after[ident] for ident in ids]}
        except AccessDenied:
            raise AccessDenied("Meko access denied") from None
        except Exception:
            # Never expose provider messages, URLs, tokens, unknown IDs or
            # native error bodies. Cancellation (BaseException) propagates.
            raise MekoUnavailable("Meko retrieval unavailable") from None

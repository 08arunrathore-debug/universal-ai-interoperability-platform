"""Opt-in MCP write gateway with a deliberately strict, candidate receipt contract.

Only trusted composition with MekoSync. No cloud upload, automatic retry,
provider-text disclosure or implicit deduplication ownership.
"""
import asyncio
import base64
from contextlib import asynccontextmanager
from datetime import timedelta
import json
import re

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .context_store import _identifier
from .meko_contract import MekoContractPin
from .meko_provider import MekoUnavailable, _BoundTransport
from .meko_sync import DeletedReceipt, IndexedReceipt, MekoSync, _hash

_UPLOAD = "knowledgebase_upload_document"
_STATUS = "knowledgebase_document_status"
_DELETE = "knowledgebase_delete_document"
_SCHEMA = """CREATE TABLE IF NOT EXISTS meko_wire_receipts (
    operation TEXT PRIMARY KEY REFERENCES meko_exports(operation),
    document_key TEXT UNIQUE NOT NULL,
    payload_hash TEXT NOT NULL,
    post_started INTEGER NOT NULL DEFAULT 0 CHECK(post_started IN (0,1)),
    document_id TEXT,
    delete_ack INTEGER NOT NULL DEFAULT 0 CHECK(delete_ack IN (0,1)))"""


def _result(result):
    if result.isError:
        raise MekoUnavailable("Meko tool failed")
    data = result.structuredContent
    if data is None:
        if len(result.content) != 1 or result.content[0].type != "text":
            raise MekoUnavailable("Meko receipt format unsupported")
        data = json.loads(result.content[0].text)
    if (not isinstance(data, dict) or "error" in data or "detail" in data
            or data.get("success", True) is not True):
        raise MekoUnavailable("Meko receipt unavailable")
    return data


class _MekoWireClient:
    """Trusted, bounded wire helpers shared by candidate gateways."""

    def _configure(self, scope, *, token, upload_prefix, conversation_id,
                   timeout, polls, transport_factory, contract_pin):
        if not isinstance(token, str) or not 1 <= len(token) <= 4096 or any(
            ord(c) < 33 or ord(c) > 126 for c in token
        ):
            raise ValueError("server-side Meko bearer required")
        if not isinstance(upload_prefix, str) or not re.fullmatch(
            r"/(?:[A-Za-z0-9_-]+/)+", upload_prefix
        ):
            raise ValueError("explicit literal upload path prefix required")
        _identifier(conversation_id, "trusted conversation")
        if contract_pin is not None:
            if type(contract_pin) is not MekoContractPin:
                raise ValueError("trusted contract pin required")
            contract_pin.check_context(scope.endpoint, scope.datapack, conversation_id, "write")
        self._contract_pin = contract_pin
        if type(timeout) is not int or not 1 <= timeout <= 30 or type(polls) is not int or not 1 <= polls <= 5:
            raise ValueError("invalid gateway budget")
        self._scope, self._token = scope, token
        self._prefix, self._conversation = upload_prefix, conversation_id
        self._timeout, self._polls, self._factory = timeout, polls, transport_factory

    def _transport(self):
        return self._factory() if self._factory else httpx.AsyncHTTPTransport(retries=0, trust_env=False)

    @asynccontextmanager
    async def _session(self):
        endpoint = self._scope.endpoint
        async with httpx.AsyncClient(
            transport=_BoundTransport(endpoint, self._transport()), trust_env=False,
            follow_redirects=False, timeout=self._timeout,
            headers={"Authorization": "Bearer " + self._token, "Accept-Encoding": "identity"},
        ) as client:
            async with streamable_http_client(endpoint, http_client=client) as streams:
                async with ClientSession(
                    streams[0], streams[1], read_timeout_seconds=timedelta(seconds=self._timeout)
                ) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    if listed.nextCursor is not None:
                        raise MekoUnavailable("Meko tool listing incomplete")
                    if self._contract_pin is not None:
                        self._contract_pin.verify(listed)
                    yield session, listed.tools

    async def _call(self, connection, name, args, authorize=None):
        session, tools = connection
        args = dict(args, datapack_id=self._scope.datapack, conversation_id=self._conversation)
        matching = [tool for tool in tools if tool.name == name]
        if len(matching) != 1:
            raise MekoUnavailable("Meko tool unavailable")
        schema = matching[0].inputSchema
        props, required = schema.get("properties"), schema.get("required", [])
        if not isinstance(props, dict) or not args.keys() <= props.keys() or not isinstance(required, list) or not all(
            isinstance(key, str) and key in args for key in required
        ):
            raise MekoUnavailable("Meko tool schema mismatch")
        if authorize is not None:
            authorize()
        return _result(await session.call_tool(name, args))

    def _url(self, raw):
        # Reject normalization tricks, credentials, fragments and encoded paths.
        origin = self._scope.endpoint.removesuffix("/mcp")
        if not isinstance(raw, str) or len(raw) > 4096 or not re.fullmatch(
            re.escape(origin + self._prefix) + r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*(?:\?[!-~]+)?", raw
        ) or "#" in raw or "\\" in raw:
            raise MekoUnavailable("Meko upload destination denied")
        return raw

    async def _post(self, url, payload, authorize):
        # Separate client: signed upload never receives the MCP bearer/cookies.
        async with httpx.AsyncClient(
            transport=_BoundTransport(url, self._transport()), trust_env=False,
            follow_redirects=False, timeout=self._timeout,
            headers={"Accept-Encoding": "identity"},
        ) as client:
            authorize()
            async with client.stream("POST", url, content=payload,
                                     headers={"Content-Type": "application/octet-stream"}) as response:
                if response.status_code not in (200, 201, 204):
                    raise MekoUnavailable("Meko upload not acknowledged")


class MekoWriteGateway(_MekoWireClient):
    """Use a pinned loopback MCP endpoint and an independently pinned upload path.

    The provider must attest document key, pack, digest and document ID explicitly.
    A provider version without those fields cannot activate mappings. Enable only
    after reviewing the installed provider contract; fixture support is not proof.
    """

    def __init__(self, sync, *, token, upload_prefix, conversation_id,
                 contract_approved=False, timeout=15, polls=3, transport_factory=None, contract_pin=None):
        if not isinstance(sync, MekoSync) or contract_approved is not True:
            raise ValueError("trusted sync and reviewed provider contract required")
        self._configure(sync.scope, token=token, upload_prefix=upload_prefix,
                        conversation_id=conversation_id, timeout=timeout, polls=polls,
                        transport_factory=transport_factory, contract_pin=contract_pin)
        self._sync = sync
        with sync._db() as db:
            db.execute(_SCHEMA)
            db.execute("CREATE TABLE IF NOT EXISTS meko_wire_scope (singleton INTEGER PRIMARY KEY CHECK(singleton=1), binding TEXT NOT NULL)")
            binding = _hash(json.dumps([sync.scope.binding, upload_prefix, conversation_id]).encode())
            db.execute("INSERT OR IGNORE INTO meko_wire_scope VALUES (1,?)", (binding,))
            if db.execute("SELECT binding FROM meko_wire_scope").fetchone()[0] != binding:
                raise ValueError("Meko wire scope mismatch")

    def _row(self, scope, operation, state):
        self._sync._gate(dispatch=True)
        if scope != self._sync.scope:
            raise MekoUnavailable("Meko scope denied")
        row = self._sync.status(operation)
        if row["state"] != state:
            raise MekoUnavailable("Meko operation state denied")
        return row

    def _wire(self, operation):
        with self._sync._db() as db:
            row = db.execute("SELECT * FROM meko_wire_receipts WHERE operation=?", (operation,)).fetchone()
            if row is None:
                raise MekoUnavailable("Meko receipt not recorded")
            return dict(row)

    def _upload_authorized(self, scope, operation, payload):
        row = self._row(scope, operation, "exporting")
        if self._sync._recheck(row) != payload:
            raise MekoUnavailable("Meko payload denied")

    def _delete_authorized(self, scope, operation, document):
        row = self._row(scope, operation, "deleting")
        if row["document_id"] != document:
            raise MekoUnavailable("Meko deletion target denied")
        self._sync._approved(self._sync._approve_delete, row)

    async def _indexed(self, connection, scope, operation):
        wire = self._wire(operation)
        if not wire["post_started"]:
            raise MekoUnavailable("Meko upload dispatch not recorded")
        for i in range(self._polls):
            result = await self._call(connection, _STATUS, {"document_key": wire["document_key"]})
            if (result.get("document_key"), result.get("datapack_id"), result.get("content_hash")) != (
                wire["document_key"], scope.datapack, wire["payload_hash"].removeprefix("sha256:")
            ):
                raise MekoUnavailable("Meko indexing identity unverified")
            status = result.get("status")
            if status == "completed":
                document = _identifier(result.get("document_id"), "provider document")
                with self._sync._db() as db:
                    updated = db.execute("""UPDATE meko_wire_receipts SET document_id=? WHERE operation=?
                        AND (document_id IS NULL OR document_id=?)""", (document, operation, document))
                    if updated.rowcount != 1:
                        raise MekoUnavailable("Meko document identity changed")
                return IndexedReceipt(operation, scope.datapack, document, wire["payload_hash"], True)
            if status not in ("awaiting_upload", "indexing"):
                break
            if i + 1 < self._polls:
                await asyncio.sleep(0.2)
        raise MekoUnavailable("Meko indexing unverified")

    async def upload(self, scope, operation, payload):
        try:
            self._upload_authorized(scope, operation, payload)
            digest = _hash(payload)
            async with asyncio.timeout(self._timeout), self._session() as connection:
                result = await self._call(connection, _UPLOAD, {
                    "filename": operation.removeprefix("sha256:") + ".json",
                    "size": len(payload), "content_hash": digest.removeprefix("sha256:"),
                    "content_head_base64": base64.b64encode(payload[:3072]).decode("ascii"),
                }, lambda: self._upload_authorized(scope, operation, payload))
                if result.get("already_uploaded", False) is not False:
                    raise MekoUnavailable("Meko deduplication ownership unverified")
                key = _identifier(result.get("document_key"), "provider document key")
                if result.get("datapack_id") != scope.datapack:
                    raise MekoUnavailable("Meko upload pack unverified")
                url = self._url(result.get("upload_url"))
                with self._sync._db() as db:
                    db.execute("INSERT INTO meko_wire_receipts(operation,document_key,payload_hash) VALUES (?,?,?)",
                               (operation, key, digest))
                def authorize_post():
                    self._upload_authorized(scope, operation, payload)
                    with self._sync._db() as db:
                        db.execute("UPDATE meko_wire_receipts SET post_started=1 WHERE operation=?", (operation,))
                await self._post(url, payload, authorize_post)
                return await self._indexed(connection, scope, operation)
        except Exception:
            raise MekoUnavailable("Meko upload unverified") from None

    async def reconcile(self, scope, operation):
        try:
            self._row(scope, operation, "reconciling")
            self._wire(operation)
            async with asyncio.timeout(self._timeout), self._session() as connection:
                return await self._indexed(connection, scope, operation)
        except Exception:
            raise MekoUnavailable("Meko indexing reconciliation unverified") from None

    async def delete(self, scope, operation, document_id):
        try:
            self._delete_authorized(scope, operation, document_id)
            wire = self._wire(operation)
            if wire["document_id"] != document_id or wire["delete_ack"]:
                raise MekoUnavailable("Meko deletion ownership unverified")
            async with asyncio.timeout(self._timeout), self._session() as connection:
                result = await self._call(connection, _DELETE, {"document_id": document_id},
                                          lambda: self._delete_authorized(scope, operation, document_id))
                if (result.get("datapack_id"), result.get("document_id")) != (scope.datapack, document_id) or result.get("deleted") is not True:
                    raise MekoUnavailable("Meko deletion unverified")
                with self._sync._db() as db:
                    db.execute("UPDATE meko_wire_receipts SET delete_ack=1 WHERE operation=?", (operation,))
                return DeletedReceipt(operation, scope.datapack, document_id, True)
        except Exception:
            raise MekoUnavailable("Meko deletion unverified") from None

    async def reconcile_delete(self, scope, operation, document_id):
        self._row(scope, operation, "reconciling")
        wire = self._wire(operation)
        # No undocumented "not found means deleted" inference or retry.
        if wire["document_id"] != document_id or wire["delete_ack"] != 1:
            raise MekoUnavailable("Meko positive deletion evidence unavailable")
        return DeletedReceipt(operation, scope.datapack, document_id, True)

"""Opt-in native Meko wire candidate, never mounted or activated by default.

Provider responses are observations, not independent evidence. Every reserved
attempt is fenced for reviewed recovery, including a positive wire result.
"""
import asyncio
import base64

from .context_store import _identifier
from .meko_contract import MekoContractPin
from .meko_provider import MekoUnavailable
from .meko_sync import DeletedReceipt, IndexedReceipt, _hash, _json
from .meko_write_gateway import _DELETE, _STATUS, _UPLOAD, _MekoWireClient
from .postgres_meko_dispatch import PostgresMekoDispatchGate


class PostgresMekoWriteGateway(_MekoWireClient):
    """One reservation, no retries, fresh native checks at every effect.

    A trusted operator must explicitly provision the reviewed contract pin.
    No raw provider response, signed URL, payload or token is persisted here.
    Positive receipts are returned only to the trusted worker, after moving
    to the uncertain state; only independent reviewed recovery can activate
    or tombstone a mapping. This is not provider-side fencing.
    """

    def __init__(self, gate, *, token, upload_prefix, conversation_id,
                 contract_pin, contract_approved=False, timeout=15, polls=3,
                 transport_factory=None):
        if (type(gate) is not PostgresMekoDispatchGate or contract_approved is not True
                or type(contract_pin) is not MekoContractPin):
            raise ValueError("explicit native gate and reviewed contract pin required")
        self._configure(gate.scope, token=token, upload_prefix=upload_prefix,
                        conversation_id=conversation_id, timeout=timeout,
                        polls=polls, transport_factory=transport_factory,
                        contract_pin=contract_pin)
        self._gate = gate
        self._wire_binding = _hash(_json(["meko-wire-contract-v1", gate.scope.binding,
                                          conversation_id, upload_prefix, contract_pin.digests]))

    async def _observe_indexed(self, connection, candidate, key, authorize):
        for index in range(self._polls):
            result = await self._call(connection, _STATUS, {"document_key": key}, authorize)
            if (result.get("document_key"), result.get("datapack_id"), result.get("content_hash")) != (
                    key, self._scope.datapack, candidate.payload_hash.removeprefix("sha256:")):
                raise MekoUnavailable("Meko indexing identity unverified")
            if result.get("status") == "completed":
                document = _identifier(result.get("document_id"), "provider document")
                return IndexedReceipt(candidate.operation, self._scope.datapack, document,
                                      candidate.payload_hash, True)
            if result.get("status") not in ("awaiting_upload", "indexing"):
                break
            if index + 1 < self._polls:
                await asyncio.sleep(0.2)
        raise MekoUnavailable("Meko indexing unverified")

    async def _upload(self, candidate, authorize, checkpoint):
        async with asyncio.timeout(self._timeout), self._session() as connection:
            result = await self._call(connection, _UPLOAD, {
                "filename": candidate.operation.removeprefix("sha256:") + ".json",
                "size": len(candidate.payload),
                "content_hash": candidate.payload_hash.removeprefix("sha256:"),
                "content_head_base64": base64.b64encode(candidate.payload[:3072]).decode("ascii"),
            }, lambda: checkpoint("prepare_started", self._wire_binding))
            if (result.get("already_uploaded", False) is not False
                    or result.get("datapack_id") != self._scope.datapack):
                raise MekoUnavailable("Meko upload ownership unverified")
            key = _identifier(result.get("document_key"), "provider document key")
            url = self._url(result.get("upload_url"))
            key_hash = _hash(_json(["meko-provider-key-v1", self._scope.binding, key]))
            checkpoint("upload_identified", key_hash)
            await self._post(url, candidate.payload, lambda: checkpoint("post_started", key_hash))
            receipt = await self._observe_indexed(connection, candidate, key, authorize)
            checkpoint("positive_observation", _hash(_json(["meko-indexed-observation-v1",
                self._scope.binding, receipt.operation, key_hash, receipt.datapack,
                receipt.document_id, receipt.payload_hash, receipt.indexed])))
            return receipt

    async def _delete(self, candidate, authorize, checkpoint):
        async with asyncio.timeout(self._timeout), self._session() as connection:
            result = await self._call(connection, _DELETE, {"document_id": candidate.document_id},
                                      lambda: checkpoint("delete_started", self._wire_binding))
            if (result.get("datapack_id"), result.get("document_id"), result.get("deleted")) != (
                    self._scope.datapack, candidate.document_id, True) or result.get("deleted") is not True:
                raise MekoUnavailable("Meko deletion unverified")
            receipt = DeletedReceipt(candidate.operation, self._scope.datapack, candidate.document_id, True)
            checkpoint("positive_observation", _hash(_json(["meko-deleted-observation-v1",
                self._scope.binding, receipt.operation, receipt.datapack, receipt.document_id, receipt.deleted])))
            return receipt

    @staticmethod
    async def _attempt(action, candidate, authorize, checkpoint, fence):
        # No transaction spans network I/O. Only the reservation winner reaches
        # this function. A crash/fence-write failure leaves the original claim
        # blocked; never retry an ambiguous write.
        try:
            authorize()
            receipt = await action(candidate, authorize, checkpoint)
        except asyncio.CancelledError:
            try:
                fence()
            except Exception:
                pass
            raise
        except Exception:
            try:
                fence()
            except Exception:
                pass
            raise MekoUnavailable("native Meko dispatch outcome unverified") from None
        try:
            fence()
        except Exception:
            raise MekoUnavailable("native Meko dispatch fencing unverified") from None
        return receipt

    async def export(self, principal, operation, claim):
        candidate = self._gate.reserve_export(principal, operation, claim)
        return await self._attempt(self._upload, candidate,
            lambda: self._gate.recheck_export(principal, claim, candidate),
            lambda phase, digest: self._gate.record_wire_step(principal, claim, candidate, "export", phase, digest),
            lambda: self._gate.journal.mark_uncertain(principal, operation, claim))

    async def delete(self, principal, operation, claim):
        candidate = self._gate.reserve_delete(principal, operation, claim)
        return await self._attempt(self._delete, candidate,
            lambda: self._gate.recheck_delete(principal, claim, candidate),
            lambda phase, digest: self._gate.record_wire_step(principal, claim, candidate, "delete", phase, digest),
            lambda: self._gate.deletion.mark_uncertain(principal, operation, claim))

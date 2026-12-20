"""Authenticated, coordinator-bound offline v20 billing metadata access.

An operator configures one immutable reviewed scope and receipt. The trusted
transport must provide VerifiedPeer from a verified TLS connection; do not
construct it from headers or untrusted request fields. This is not a network
listener and must not expose owner credentials to a production service.
"""
import asyncio
import time

from .context_store import AccessDenied, Principal
from .postgres_workload_api import NativeServiceBindings
from .postgres_v20_metadata_revocation_coordinator import MetadataRevocationCoordinator
from .postgres_v20_scoped_metadata_service import _validate, _open_receipt
from .token_verifier import TokenVerifier, InvalidToken
from .workload_identity import WorkloadRegistry, VerifiedPeer


class AuthenticatedMetadataReader:
    """Fixed-scope, independently authenticated, revocable offline read.

    The configured audience must be dedicated to this service. All policy,
    receipt, manifest and revocation pins are trusted operator inputs; neither
    the token nor the peer can select a project, policy, receipt or checkpoint.
    """
    def __init__(self, database, coordinator, *, upgrade_policy, scope,
                 manifest_key, receipt, receipt_sha256, verifier, bindings,
                 workloads, consent=False, max_rows=100000):
        if (type(coordinator) is not MetadataRevocationCoordinator
                or type(bindings) is not NativeServiceBindings
                or type(workloads) is not WorkloadRegistry
                or not isinstance(verifier, TokenVerifier)
                or verifier.config.required_scope != "platform.access"):
            raise ValueError("explicit offline metadata authentication configuration required")
        _validate(database, upgrade_policy, scope, manifest_key, consent, max_rows)
        _open_receipt(scope, receipt, receipt_sha256)
        self._database, self._coordinator = database, coordinator
        self._scope = scope
        self._principal = Principal(scope.tenant_id, scope.service_id)
        self._verifier, self._bindings, self._workloads = verifier, bindings, workloads
        self._authority = dict(upgrade_policy=upgrade_policy, manifest_key=manifest_key,
            receipt=receipt, receipt_sha256=receipt_sha256, consent=True, max_rows=max_rows)

    def _peer(self, peer):
        if type(peer) is not VerifiedPeer or self._workloads.resolve(peer) != self._principal:
            raise AccessDenied("authenticated scoped billing workload required")

    def _current(self, peer, claims):
        # Check expiry and live certificate registration again on the worker
        # thread, including after a queued/read operation. Native service
        # classification and policy are checked inside the owner's transaction.
        if time.time() >= claims.expires_at:
            raise AccessDenied("billing access token expired")
        self._peer(peer)

    def _read(self, peer, claims):
        self._current(peer, claims)
        result = self._coordinator.read(self._database, scope=self._scope,
            service=self._principal, **self._authority)
        self._current(peer, claims)
        return result

    async def read(self, *, access_token, peer):
        """Perform one authenticated read; never accept a caller-selected pin.

        OAuth introspection and the trusted certificate registry are separate
        checks. Unavailability propagates without returning any metadata.
        """
        await asyncio.to_thread(self._peer, peer)
        try:
            claims = await self._verifier.verify(access_token)
        except InvalidToken:
            raise AccessDenied("billing access token rejected") from None
        if ("billing.metadata.read" not in claims.scopes
                or self._bindings.resolve(claims.issuer, claims.subject) != self._principal):
            raise AccessDenied("billing access token scope or identity rejected")
        return await asyncio.to_thread(self._read, peer, claims)

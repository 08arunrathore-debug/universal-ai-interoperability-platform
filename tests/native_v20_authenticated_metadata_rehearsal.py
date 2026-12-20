"""Real disposable v20 PostgreSQL read through auth and both SQLite stores."""
import asyncio
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from platform_core.context_store import AccessDenied, ContextStore, IntegrityError, Principal
from platform_core.postgres_workload_api import NativeServiceBindings
from platform_core.postgres_v20_authenticated_metadata import AuthenticatedMetadataReader
from platform_core.postgres_v20_metadata_revocation import revocation_payload
from platform_core.postgres_v20_metadata_revocation_coordinator import MetadataRevocationCoordinator
from platform_core.postgres_v20_metadata_revocation_store import prepare_revocation_publication
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier, IntrospectionUnavailable
from platform_core.workload_identity import VerifiedPeer, WorkloadRegistry


class _Stream(httpx.AsyncByteStream):
    def __init__(self, value):
        import json
        self.body = json.dumps(value).encode("ascii")

    async def __aiter__(self):
        yield self.body


def verify_authenticated_metadata(test, source, *, scope, upgrade_policy, manifest_key,
                                  receipt, receipt_sha256, operator, reviewer, expected):
    with tempfile.TemporaryDirectory(prefix="uai-v20-authenticated-") as directory:
        root = Path(directory).resolve()
        for name in ("anchor", "enforcement"):
            (root/name).mkdir(mode=0o700)
        anchor, enforcement = root/"anchor"/"pins.db", root/"enforcement"/"heads.db"
        coordinator = MetadataRevocationCoordinator(anchor, enforcement)
        security_path = root/"security.db"
        security_path.touch(mode=0o600)
        security = ContextStore(security_path)
        security.provision_project(scope.tenant_id, scope.project_id)
        security.set_membership(scope.tenant_id, scope.project_id, scope.service_id, "writer")
        registry = WorkloadRegistry(security)
        fp, uri = "a"*64, "spiffe://fixture.example/v20-billing-metadata"
        registry.provision(fp, uri, scope.tenant_id, scope.service_id)
        now = time.time()
        peer = VerifiedPeer(fp, (uri,), now-30, now+600)
        issuer, audience = "https://issuer.example", "v20-billing-metadata"
        bindings = NativeServiceBindings({
            (issuer, "worker"): Principal(scope.tenant_id, scope.service_id),
            (issuer, "other"): Principal(scope.tenant_id, "writer"),
        })
        def introspect(request):
            token = parse_qs(request.content.decode()).get("token", [""])[0]
            if token == "outage":
                return httpx.Response(503)
            value = dict(active=token!="inactive", iss=issuer, aud=audience,
                sub="other" if token=="mismatch" else "worker",
                scope="platform.access" if token=="missing-scope" else "platform.access billing.metadata.read",
                token_type="Bearer", exp=time.time()+600)
            if token == "wrong-audience":
                value["aud"] = "other-service"
            return httpx.Response(200, stream=_Stream(value))

        verifier = TokenVerifier(IntrospectionConfig(issuer+"/introspect", "fixture", "fixture",
            issuer, audience, "platform.access"), transport=httpx.MockTransport(introspect))
        args = dict(upgrade_policy=upgrade_policy, scope=scope, manifest_key=manifest_key,
            receipt=receipt, receipt_sha256=receipt_sha256, verifier=verifier,
            bindings=bindings, workloads=registry, consent=True)
        def reader():
            return AuthenticatedMetadataReader(source, MetadataRevocationCoordinator(anchor, enforcement), **args)

        def stage(revoked, previous):
            head = dict(version=1, scope=scope.fingerprint(), generation=len(revoked), revoked=revoked)
            publication = prepare_revocation_publication(scope, head, previous_digest=previous,
                operator_signature=operator.sign(revocation_payload(scope, head, "operator")),
                reviewer_signature=reviewer.sign(revocation_payload(scope, head, "reviewer")))
            return coordinator.stage(scope, publication["publication"],
                expected_publication_sha256=publication["publication_sha256"])

        # The trusted peer metadata here is a fixture, not a new TLS listener.
        # OAuth claims are exercised through the actual verifier with a mock IdP.
        def read(token="valid", verified_peer=peer):
            return asyncio.run(reader().read(access_token=token, peer=verified_peer))

        with patch.object(source, "transaction", side_effect=AssertionError("denied read reached PostgreSQL")) as spy:
            with test.assertRaises(AccessDenied):
                read()
            first = stage([], None)
            with test.assertRaisesRegex(AccessDenied, "pending revocation"):
                read()
            spy.assert_not_called()
        test.assertEqual(coordinator.reconcile(scope), first)
        test.assertEqual(read(), expected)
        old_enforcement = enforcement.read_bytes()

        with patch.object(source, "transaction", side_effect=AssertionError("invalid identity reached PostgreSQL")) as spy:
            for token in ("inactive", "missing-scope", "mismatch", "wrong-audience"):
                with test.assertRaises(AccessDenied):
                    read(token)
            with test.assertRaises(IntrospectionUnavailable):
                read("outage")
            for invalid in (None, VerifiedPeer("b"*64, (uri,), now-30, now+600),
                            VerifiedPeer(fp, (uri,), now-30, now-1)):
                with test.assertRaises(AccessDenied):
                    read(verified_peer=invalid)
            registry.set_enabled(fp, False)
            try:
                with test.assertRaises(AccessDenied):
                    read()
            finally:
                registry.set_enabled(fp, True)
            spy.assert_not_called()

        current = stage([receipt_sha256], first)
        with patch.object(source, "transaction", side_effect=AssertionError("revoked receipt reached PostgreSQL")) as spy:
            with test.assertRaisesRegex(AccessDenied, "pending revocation"):
                read()
            test.assertEqual(coordinator.reconcile(scope), current)
            with test.assertRaisesRegex(AccessDenied, "metadata receipt revoked"):
                read()
            enforcement.write_bytes(old_enforcement)
            with test.assertRaises(IntegrityError):
                read()
            test.assertEqual(coordinator.reconcile(scope), current)
            with test.assertRaisesRegex(AccessDenied, "metadata receipt revoked"):
                read()
            spy.assert_not_called()

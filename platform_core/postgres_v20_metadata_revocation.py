"""Offline revocation checkpoint; trusted caller must retain the latest head.

No database grants or activation. An old checkpoint is not a freshness proof.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import re

from .context_store import AccessDenied, IntegrityError
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_v20_scoped_metadata_service import (
    ScopedMetadataPolicy, read_authorized_metadata,
)

_MAX_REVOKED = 1024


def revocation_payload(scope, checkpoint, signer):
    if type(scope) is not ScopedMetadataPolicy or signer not in ("operator", "reviewer"):
        raise ValueError("explicit revocation authority required")
    if type(checkpoint) is not dict or set(checkpoint) != {
        "version", "scope", "generation", "revoked"
    }:
        raise ValueError("invalid revocation checkpoint")
    revoked = checkpoint["revoked"]
    if (type(checkpoint["version"]) is not int or checkpoint["version"] != 1
            or checkpoint["scope"] != scope.fingerprint()
            or type(checkpoint["generation"]) is not int
            or not 0 <= checkpoint["generation"] <= _MAX_REVOKED
            or type(revoked) is not list or len(revoked) != checkpoint["generation"]
            or any(type(x) is not str or not re.fullmatch(r"[0-9a-f]{64}", x) for x in revoked)
            or revoked != sorted(set(revoked))):
        raise ValueError("invalid revocation inventory")
    return b"uai-v20-metadata-revocation-v1\x00" + _canonical(
        dict(signer=signer, checkpoint=checkpoint))


def verify_revocation(scope, checkpoint, *, expected_digest, operator_signature, reviewer_signature):
    for signer, key, signature in (
        ("operator", scope.approval.operator_key, operator_signature),
        ("reviewer", scope.approval.reviewer_key, reviewer_signature),
    ):
        payload = revocation_payload(scope, checkpoint, signer)
        if type(signature) is not bytes or len(signature) != 64:
            raise ValueError("dual revocation signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, payload)
        except InvalidSignature:
            raise IntegrityError("invalid revocation signature") from None
    if _sha(_canonical(checkpoint)) != expected_digest:
        raise IntegrityError("revocation head mismatch")
    return frozenset(checkpoint["revoked"])


def next_revocation(scope, checkpoint, *, receipt_sha256, expected_digest,
                    operator_signature, reviewer_signature):
    revoked = verify_revocation(scope, checkpoint, expected_digest=expected_digest,
        operator_signature=operator_signature, reviewer_signature=reviewer_signature)
    if receipt_sha256 in revoked or len(revoked) >= _MAX_REVOKED:
        raise AccessDenied("duplicate revocation or inventory exhausted")
    if type(receipt_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", receipt_sha256):
        raise ValueError("invalid receipt commitment")
    return dict(version=1, scope=scope.fingerprint(), generation=len(revoked)+1,
                revoked=sorted(revoked | {receipt_sha256}))


def read_revocable_metadata(database, *, checkpoint, expected_digest,
                            operator_signature, reviewer_signature, **read_args):
    """Caller must pin latest checkpoint and serialize reads with revocation publication.

    This wrapper does not replace the original offline reader or authenticate
    the caller. Never expose the original reader as a revocable endpoint.
    """
    revoked = verify_revocation(read_args["scope"], checkpoint,
        expected_digest=expected_digest, operator_signature=operator_signature,
        reviewer_signature=reviewer_signature)
    if read_args["receipt_sha256"] in revoked:
        raise AccessDenied("metadata receipt revoked")
    return read_authorized_metadata(database, **read_args)

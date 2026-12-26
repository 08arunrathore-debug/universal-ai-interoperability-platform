"""Native, explicitly approved coding actions using a fixed offline container.

Trusted composition only. No connector credentials, HTTP route, automatic
dispatch, image pull or host fallback. The native action journal remains the
authority for review, claims, results and uncertain-outcome recovery.
"""
from dataclasses import dataclass
import hashlib
from pathlib import Path

from .coding_actions import CodingAction
from .container_runtime import ContainerCodingRuntime
from .context_store import AccessDenied, Conflict, _identifier
from .postgres_approved_actions import HandlerBinding, PostgresApprovedActions
from .provenance import descriptor_hash, native_policy

KIND = "coding.run"
MAX_TIMEOUT = 15
_SOURCE_FILES = ("postgres_coding_actions.py", "coding_actions.py", "coding_runtime.py",
                 "container_runtime.py", "coding_worker.py", "provenance.py")


def _source_hashes():
    root = Path(__file__).resolve().parent
    hashes = {}
    try:
        for name in _SOURCE_FILES:
            with (root / name).open("rb") as source:
                raw = source.read(1048577)
            if not raw or len(raw) > 1048576:
                raise ValueError("invalid runtime source")
            hashes[name] = hashlib.sha256(raw).hexdigest()
    except (OSError, ValueError):
        raise Conflict("coding runtime source unavailable") from None
    return hashes


@dataclass(frozen=True)
class _CodingHandler:
    image: str

    def descriptor(self):
        return {"schema": "native-container-coding-v1", "image": self.image,
                "docker": "/usr/bin/docker", "network": "disabled",
                "max_timeout_seconds": MAX_TIMEOUT, "source_sha256": _source_hashes()}

    def validate(self, payload):
        if type(payload) is not dict:
            raise ValueError("exact coding payload required")
        # Construction validates configuration only; no Docker access during
        # submission, review or policy checks.
        CodingAction(ContainerCodingRuntime(self.image)).validate(payload)
        if payload["timeout_seconds"] > MAX_TIMEOUT:
            raise ValueError("native coding timeout exceeds limit")

    async def execute(self, payload):
        self.validate(payload)
        return await CodingAction(ContainerCodingRuntime(self.image)).execute(payload)


def coding_descriptor(image):
    """Operator signing input for the exact native coding runtime."""
    if not isinstance(image, str) or len(image) > 256:
        raise ValueError("bounded immutable image required")
    ContainerCodingRuntime(image)
    return _CodingHandler(image).descriptor()


class PostgresCodingActions(PostgresApprovedActions):
    """Native action service limited to explicitly configured coding projects.

    The operator must construct separate review and execution instances with
    identical image inventories and deployed sources. Only the latter may
    claim work; neither instance accepts runtime configuration from requests.
    """

    def __init__(self, database, images, *, execution_enabled=False, provenance=None):
        if type(execution_enabled) is not bool:
            raise ValueError("explicit coding execution mode required")
        if type(images) is not dict or not 1 <= len(images) <= 128:
            raise ValueError("bounded explicit coding image inventory required")
        self._provenance = native_policy(provenance)
        handlers = {}
        for scope, image in images.items():
            if type(scope) is not tuple or len(scope) != 2:
                raise ValueError("tenant/project coding scope required")
            for part in scope:
                _identifier(part, "coding scope")
            descriptor = coding_descriptor(image)
            handler = _CodingHandler(image)
            handlers[(*scope, KIND)] = HandlerBinding(
                "local offline Docker: " + image, self._config_digest(scope, descriptor), handler)
        super().__init__(database, handlers)
        self._execution_enabled = execution_enabled

    def _load(self, conn, principal, project, action):
        key, item = super()._load(conn, principal, project, action)
        # Never operate on a connector action through this separate service.
        if item["kind"] != KIND:
            raise AccessDenied("coding action required")
        return key, item

    def _config_digest(self, scope, descriptor):
        if self._provenance is None:
            return descriptor_hash(descriptor)
        receipt = self._provenance.receipt(*scope, "tool", KIND, descriptor)
        return descriptor_hash({"descriptor": descriptor, "signed_release": receipt})

    def _check_handler(self, conn, key, kind, handler):
        if (kind != KIND or type(handler.handler) is not _CodingHandler
                or self._config_digest(key, handler.handler.descriptor()) != handler.config_digest):
            raise Conflict("coding runtime descriptor changed")

    async def run(self, worker, project, action, *, approval_binding):
        if not self._execution_enabled:
            raise AccessDenied("coding execution listener required")
        return await super().run(worker, project, action, approval_binding=approval_binding)
